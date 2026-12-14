use super::{Class, Driver, Outcome, SqlState, count, deadline, fixture, insert};
use crate::postgresql::driver::DriverError;
use std::time::Duration;
use tokio::time::timeout;

#[tokio::test]
async fn preload_uses_one_consistent_read_only_view_without_an_ownership_guard() {
    let (db, driver) = fixture().await;
    assert_eq!(
        driver.request_snapshot_poll_interval(),
        Duration::from_secs(5)
    );
    let mut local = db.config().clone();
    local.request_snapshot_poll_interval = Duration::from_secs(60);
    let standby = Driver::new(&local);
    assert_eq!(
        standby.request_snapshot_poll_interval(),
        Duration::from_secs(60)
    );

    let writer = driver.begin(Class::Exclusive).await.unwrap();
    insert(&writer, 1).await;
    let reader = standby.begin(Class::Preload).await.unwrap();
    let settings = reader.query_typed_one(
        "SELECT current_setting('transaction_isolation'), current_setting('transaction_read_only'),
                current_setting('statement_timeout'), current_setting('idle_in_transaction_session_timeout'),
                count(*) FROM pg_catalog.pg_locks WHERE pid=pg_backend_pid() AND locktype='advisory'",
        &[],
    ).await.unwrap();
    assert_eq!(settings.get::<_, &str>(0), "repeatable read");
    assert_eq!(settings.get::<_, &str>(1), "on");
    assert_eq!(settings.get::<_, &str>(2), "30s");
    assert_eq!(settings.get::<_, &str>(3), "15s");
    assert_eq!(settings.get::<_, i64>(4), 0);
    assert_eq!(count(&reader).await, 0);
    writer.commit_if(|| true).await.unwrap();
    assert_eq!(count(&reader).await, 0);
    reader.commit().await.unwrap();

    let next = standby.begin(Class::Preload).await.unwrap();
    assert_eq!(count(&next).await, 1);
    let err = next
        .execute_typed("DELETE FROM event", &[])
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(&SqlState::READ_ONLY_SQL_TRANSACTION));
    assert!(next.commit().await.is_err());
}

#[tokio::test]
async fn stalled_preload_cannot_run_twice_or_block_control_and_other_pools() {
    let (_db, driver) = fixture().await;
    let tx = driver.begin(Class::Preload).await.unwrap();
    let mut slow = Box::pin(tx.stream::<DriverError>("SELECT pg_sleep(10)", |_| Ok(())));
    assert!(timeout(Duration::from_millis(50), &mut slow).await.is_err());
    assert_eq!(driver.pools.size(Class::Preload), 1);
    let blocked = driver
        .begin_until(Class::Preload, deadline(50))
        .await
        .unwrap_err();
    assert_eq!(blocked.outcome(), Outcome::Unavailable);
    for class in [
        Class::Renewal,
        Class::Control,
        Class::Read,
        Class::Offer,
        Class::Integrity,
        Class::Export,
    ] {
        let other = driver.begin(class).await.unwrap();
        assert_eq!(count(&other).await, 0);
        other.rollback().await.unwrap();
    }
    drop(slow);
    assert_eq!(driver.pools.size(Class::Preload), 0);
    assert_eq!(
        tx.commit().await.unwrap_err().outcome(),
        Outcome::NotApplied
    );
    let next = driver.begin(Class::Preload).await.unwrap();
    next.commit().await.unwrap();
}

#[tokio::test]
async fn preload_stream_stops_at_a_visitor_limit_and_discards_the_checkout() {
    let (_db, driver) = fixture().await;
    let tx = driver.begin(Class::Preload).await.unwrap();
    let mut visited = 0;
    let refused = tx
        .stream("SELECT generate_series(1, 10000)", |row| {
            visited += 1;
            assert_eq!(row.get::<_, i32>(0), visited);
            if visited > 256 {
                return Err(DriverError::not_applied());
            }
            Ok(())
        })
        .await
        .unwrap_err();
    assert_eq!(visited, 257);
    assert_eq!(refused.outcome(), Outcome::NotApplied);
    assert!(tx.query_typed("SELECT 1", &[]).await.is_err());
    assert_eq!(driver.pools.size(Class::Preload), 0);
    assert_eq!(
        tx.commit().await.unwrap_err().outcome(),
        Outcome::NotApplied
    );

    let tx = driver.begin(Class::Preload).await.unwrap();
    let mut seen = 0;
    tx.stream::<DriverError>("SELECT generate_series(1, 10000)", |row| {
        seen += 1;
        assert_eq!(row.get::<_, i32>(0), seen);
        Ok(())
    })
    .await
    .unwrap();
    assert_eq!(seen, 10000);
    tx.stream::<DriverError>("SELECT id FROM event", |_| panic!("empty stream"))
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn rejecting_an_oversized_row_preserves_every_other_pool() {
    let (_db, driver) = fixture().await;
    let backend = async |class| {
        let tx = driver.begin(class).await.unwrap();
        let id: i32 = tx
            .query_typed_one("SELECT pg_backend_pid()", &[])
            .await
            .unwrap()
            .get(0);
        tx.rollback().await.unwrap();
        id
    };
    let mut idle = Vec::new();
    for class in [
        Class::Read,
        Class::Renewal,
        Class::Offer,
        Class::Integrity,
        Class::Export,
    ] {
        idle.push((class, backend(class).await));
    }
    let epoch = driver.pool_epoch();
    let preload = backend(Class::Preload).await;
    let tx = driver.begin(Class::Preload).await.unwrap();
    // The first row alone exceeds the per-row budget. Leave more data
    // and a delayed tail in flight beyond the one-second rollback budget.
    let rejected = tx
        .stream(
            "SELECT repeat('x', 1048577) FROM generate_series(1, 2)
             UNION ALL SELECT 'tail' FROM pg_sleep(2)",
            |row| {
                assert!(row.raw_size_bytes() > 1024 * 1024);
                Err(DriverError::failed())
            },
        )
        .await
        .unwrap_err();
    assert_eq!(rejected.outcome(), Outcome::Failed);
    assert_eq!(
        tx.rollback().await.unwrap_err().outcome(),
        Outcome::NotApplied
    );
    assert_eq!(driver.pools.size(Class::Preload), 0);
    assert_eq!(driver.pool_epoch(), epoch);
    for (class, id) in idle {
        assert_eq!(backend(class).await, id, "{class:?}");
    }
    assert_ne!(backend(Class::Preload).await, preload);
}

#[tokio::test]
async fn partial_preload_on_server_error_cannot_commit() {
    let (_db, driver) = fixture().await;
    let tx = driver.begin(Class::Preload).await.unwrap();
    let mut seen = 0;
    let error = tx
        .stream::<DriverError>(
            "SELECT 1 / (10001 - i) FROM generate_series(1, 10001) i",
            |_| {
                seen += 1;
                Ok(())
            },
        )
        .await
        .unwrap_err();
    assert!(seen > 0, "rows must be streamed before the final error");
    assert_eq!(error.code(), Some(&SqlState::DIVISION_BY_ZERO));
    assert_eq!(tx.commit().await.unwrap_err(), error);
}

#[tokio::test]
async fn preload_stream_respects_deadlines_and_rejects_transaction_control() {
    let (_db, driver) = fixture().await;
    let ordinary = driver.begin(Class::Read).await.unwrap();
    assert!(
        ordinary
            .stream::<DriverError>("SELECT 1", |_| panic!("non-preload stream"))
            .await
            .is_err()
    );
    ordinary.rollback().await.unwrap();
    let tx = driver.begin(Class::Preload).await.unwrap();
    assert!(
        tx.stream::<DriverError>("COMMIT", |_| Ok(()))
            .await
            .is_err()
    );
    assert!(tx.commit().await.is_err());
    let tx = driver
        .begin_until(Class::Preload, deadline(300))
        .await
        .unwrap();
    let error = tx
        .stream::<DriverError>("SELECT pg_sleep(3)", |_| Ok(()))
        .await
        .unwrap_err();
    assert_eq!(error.outcome(), Outcome::NotApplied);
    assert!(tx.commit().await.is_err());
    assert_eq!(driver.pools.size(Class::Preload), 0);
}

use super::{Class, Driver, Outcome, SqlState, count, deadline, fixture, insert};
use crate::postgresql::{
    driver::DriverError,
    schema::{PolicyVersions, admit_snapshot_header},
    test_support::ManagedFixture,
};
use futures_util::FutureExt;
use std::time::Duration;
use tokio::time::timeout;
use uuid::Uuid;

#[tokio::test]
async fn polls_and_snapshot_headers_observe_the_same_committed_versions() {
    let store = ManagedFixture::new().await.store();
    let driver = store.driver();
    let writer = store.pg_client().await;
    let poll = async || {
        let row = driver.poll_request_snapshot_revision().await.unwrap();
        (
            row.get::<_, i64>(0),
            row.get::<_, Uuid>(1),
            PolicyVersions::decode(&row).unwrap(),
        )
    };
    let initial = poll().await;
    assert_eq!(
        initial.2,
        PolicyVersions {
            generation: 0,
            catalog: 0
        }
    );
    writer
        .batch_execute(
            "BEGIN;
         UPDATE main.policy_revisions SET generation = 7;
         UPDATE main.imported_catalog_revision SET revision = 3;",
        )
        .await
        .unwrap();
    assert_eq!(poll().await, initial);
    writer.batch_execute("COMMIT").await.unwrap();
    let expected = (
        initial.0,
        initial.1,
        PolicyVersions {
            generation: 7,
            catalog: 3,
        },
    );
    assert_eq!(poll().await, expected);
    let tx = driver.begin(Class::Preload).await.unwrap();
    for full in [true, false] {
        let (_, revision, tag, _, policy) = admit_snapshot_header(&tx, full).await.unwrap();
        assert_eq!((revision, tag, policy), expected);
    }
    tx.rollback().await.unwrap();
    writer
        .batch_execute("DELETE FROM main.imported_catalog_revision")
        .await
        .unwrap();
    assert!(driver.poll_request_snapshot_revision().await.is_err());
    let tx = driver.begin(Class::Preload).await.unwrap();
    assert!(admit_snapshot_header(&tx, false).await.is_err());
    tx.rollback().await.unwrap();
}

#[tokio::test]
async fn policy_check_can_bypass_busy_preload_but_never_queues_behind_requests() {
    let fixture = ManagedFixture::new().await;
    let mut config = fixture.config();
    config.max_data_connections = 1;
    let driver = Driver::new(&config);
    let preload = driver.begin(Class::Preload).await.unwrap();
    let check = || driver.try_policy_check(Duration::from_secs(5));
    let row = check().await.unwrap();
    assert_eq!(PolicyVersions::decode(&row).unwrap().generation, 0);
    let request = driver.begin(Class::Read).await.unwrap();
    let err = check().now_or_never().expect("must not queue").unwrap_err();
    assert_eq!(err.outcome(), Outcome::Unavailable);
    assert_eq!(driver.pools.size(Class::Renewal), 0);
    request.rollback().await.unwrap();
    assert!(driver.try_policy_check(Duration::ZERO).await.is_err());
    let blocker = fixture.store().pg_client().await;
    blocker
        .batch_execute("BEGIN; LOCK TABLE main.policy_revisions IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    let epoch = driver.pool_epoch();
    assert!(
        driver
            .try_policy_check(Duration::from_millis(100))
            .await
            .is_err()
    );
    assert_eq!(driver.pool_epoch(), epoch);
    assert_eq!(driver.pools.size(Class::Read), 0);
    blocker.batch_execute("ROLLBACK").await.unwrap();
    check().await.unwrap();
    preload.rollback().await.unwrap();
}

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

#[tokio::test]
async fn stream_batch_pipelines_queries_in_order_including_large_and_empty_sets() {
    let (_db, driver) = fixture().await;
    let tx = driver.begin(Class::Preload).await.unwrap();
    let mut last_query = 0usize;
    let mut counts = [0usize; 4];
    let mut sum_large = 0i64;
    tx.stream_batch::<DriverError>(
        &[
            "SELECT 42::bigint",
            "SELECT id FROM event",
            "SELECT generate_series(1, 5000)::bigint",
            "SELECT 99::bigint",
        ],
        |query_index, row| {
            assert!(
                query_index >= last_query,
                "out-of-order pipelined row: {query_index} after {last_query}"
            );
            last_query = query_index;
            counts[query_index] += 1;
            let val: i64 = row.get(0);
            match query_index {
                0 => assert_eq!(val, 42),
                1 => panic!("empty query must yield zero rows"),
                2 => {
                    assert_eq!(val, counts[2] as i64);
                    sum_large += val;
                }
                3 => assert_eq!(val, 99),
                _ => unreachable!(),
            }
            Ok(())
        },
    )
    .await
    .unwrap();
    assert_eq!(counts, [1, 0, 5000, 1]);
    assert_eq!(sum_large, 5000 * 5001 / 2);
    // Empty batch is a clean no-op.
    tx.stream_batch::<DriverError>(&[], |_, _| panic!("empty batch"))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(driver.pools.size(Class::Preload), 1);
}

#[tokio::test]
async fn stream_batch_refusal_sql_error_and_guards_preserve_other_pools() {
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

    // 1. Visitor refusal mid-batch discards only the preload checkout even with a slow tail query pipelined.
    let preload_pid = backend(Class::Preload).await;
    let tx = driver.begin(Class::Preload).await.unwrap();
    let mut visited = 0usize;
    let refused = tx
        .stream_batch(
            &[
                "SELECT generate_series(1, 5000)",
                "SELECT 'tail' FROM pg_sleep(2)",
            ],
            |query_index, _row| {
                assert_eq!(query_index, 0);
                visited += 1;
                if visited > 10 {
                    return Err(DriverError::failed());
                }
                Ok(())
            },
        )
        .await
        .unwrap_err();
    assert_eq!(visited, 11);
    assert_eq!(refused.outcome(), Outcome::Failed);
    assert_eq!(
        tx.rollback().await.unwrap_err().outcome(),
        Outcome::NotApplied
    );
    assert_eq!(driver.pools.size(Class::Preload), 0);
    assert_eq!(driver.pool_epoch(), epoch);
    for (class, id) in &idle {
        assert_eq!(backend(*class).await, *id, "{class:?}");
    }
    assert_ne!(backend(Class::Preload).await, preload_pid);

    // 2. SQL error on query 0 while query 1 is pipelined seals and latches the SQL error without invalidating other pools.
    let tx = driver.begin(Class::Preload).await.unwrap();
    let sql_err = tx
        .stream_batch::<DriverError>(&["SELECT 1 / 0", "SELECT 1"], |_, _| Ok(()))
        .await
        .unwrap_err();
    assert_eq!(sql_err.code(), Some(&SqlState::DIVISION_BY_ZERO));
    assert_eq!(tx.commit().await.unwrap_err(), sql_err);
    assert_eq!(driver.pools.size(Class::Preload), 0);
    assert_eq!(driver.pool_epoch(), epoch);

    // 3. Non-preload class, forbidden statement in batch, and deadline are all rejected cleanly.
    let ordinary = driver.begin(Class::Read).await.unwrap();
    assert!(
        ordinary
            .stream_batch::<DriverError>(&["SELECT 1"], |_, _| Ok(()))
            .await
            .is_err()
    );
    ordinary.rollback().await.unwrap();

    let tx = driver.begin(Class::Preload).await.unwrap();
    assert!(
        tx.stream_batch::<DriverError>(&["SELECT 1", "COMMIT"], |_, _| Ok(()))
            .await
            .is_err()
    );
    assert!(tx.commit().await.is_err());

    let tx = driver
        .begin_until(Class::Preload, deadline(300))
        .await
        .unwrap();
    let timed_out = tx
        .stream_batch::<DriverError>(&["SELECT 1", "SELECT pg_sleep(3)"], |_, _| Ok(()))
        .await
        .unwrap_err();
    assert_eq!(timed_out.outcome(), Outcome::NotApplied);
    assert!(tx.commit().await.is_err());
    assert_eq!(driver.pools.size(Class::Preload), 0);
}

#[tokio::test]
async fn max_data_connections_bounds_only_the_ordinary_data_pool() {
    let (db, _default_driver) = fixture().await;

    // 0. Minimum setting (= 1) supports ordinary reads, exclusive writes, and
    //    dedicated lanes concurrently while blocking a 2nd data checkout.
    let mut min_cfg = db.config().clone();
    min_cfg.max_data_connections = 1;
    let min_driver = Driver::new(&min_cfg);
    let writer = min_driver.begin(Class::Exclusive).await.unwrap();
    let blocked_second = min_driver
        .begin_until(Class::Read, deadline(100))
        .await
        .unwrap_err();
    assert_eq!(blocked_second.outcome(), Outcome::Unavailable);
    let preload = min_driver.begin(Class::Preload).await.unwrap();
    preload.rollback().await.unwrap();
    let control_read = min_driver.begin(Class::ControlRead).await.unwrap();
    control_read.rollback().await.unwrap();
    writer.rollback().await.unwrap();
    let control = min_driver.begin(Class::Control).await.unwrap();
    control.rollback().await.unwrap();

    // 1. Small data pool (= 2) blocks a 3rd concurrent data checkout while dedicated lanes remain available.
    let mut small_cfg = db.config().clone();
    small_cfg.max_data_connections = 2;
    let small = Driver::new(&small_cfg);
    let tx1 = small.begin(Class::Read).await.unwrap();
    let tx2 = small.begin(Class::Read).await.unwrap();
    let blocked = small
        .begin_until(Class::Read, deadline(100))
        .await
        .unwrap_err();
    assert_eq!(blocked.outcome(), Outcome::Unavailable);
    for dedicated in [
        Class::Control,
        Class::Preload,
        Class::Export,
        Class::Integrity,
        Class::Offer,
    ] {
        let tx = small.begin(dedicated).await.unwrap();
        tx.rollback().await.unwrap();
    }
    tx1.rollback().await.unwrap();
    tx2.rollback().await.unwrap();

    // 2. Expanded data pool (= 12) allows more than the default 8 concurrent data checkouts.
    let mut large_cfg = db.config().clone();
    large_cfg.max_data_connections = 12;
    let large = Driver::new(&large_cfg);
    let mut held = Vec::with_capacity(12);
    for _ in 0..12 {
        held.push(large.begin(Class::Read).await.unwrap());
    }
    assert_eq!(large.pools.size(Class::Read), 12);
    let blocked_13 = large
        .begin_until(Class::Read, deadline(100))
        .await
        .unwrap_err();
    assert_eq!(blocked_13.outcome(), Outcome::Unavailable);
    for tx in held {
        tx.rollback().await.unwrap();
    }
}

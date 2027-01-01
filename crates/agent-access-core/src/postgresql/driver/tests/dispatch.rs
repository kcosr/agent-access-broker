//! Exercise the actual send boundary with the production owner and schema.
use super::{Class, Driver, Outcome};
use crate::{
    ManagedStoreError,
    postgresql::{ownership::OwnershipError, test_support::ManagedFixture},
};
use uuid::Uuid;

#[tokio::test]
async fn dispatch_passes_a_busy_writer_but_stops_after_committed_displacement() {
    let store = ManagedFixture::new().await.store();
    let id = store.term().id();
    let driver = store.driver();
    for (holder, generation) in [
        (Uuid::new_v4(), id.generation),
        (id.holder_id, id.generation + 1),
    ] {
        let row = driver
            .dispatch_snapshot(holder, generation, None)
            .await
            .unwrap()
            .unwrap();
        assert!(!row.get::<_, bool>("owned"));
    }

    let tx = driver.begin(Class::Exclusive).await.unwrap();
    tx.execute_typed(
        "UPDATE main.broker_ownership SET generation=generation+1 WHERE singleton",
        &[],
    )
    .await
    .unwrap();
    // Both the common guard and the ownership row stay locked. Waiting on
    // either one here would hit lock_timeout before the writer can commit.
    let prior = store.start_transfer().await.unwrap();
    assert!(prior.can_dispatch());
    tx.commit_if(|| true).await.unwrap();
    assert!(matches!(
        store.start_transfer().await,
        Err(ManagedStoreError::StaleOwner)
    ));
    assert!(!prior.can_dispatch());
}

#[tokio::test]
async fn business_verification_samples_authority_only_after_the_guard_is_acquired() {
    let store = ManagedFixture::new().await.store();
    let observer = store.pg_client().await;
    let permit = store.term().admit().unwrap();
    let driver = store.driver();
    let tx = driver.begin(Class::Exclusive).await.unwrap();
    let read = driver.begin(Class::Read).await.unwrap();
    permit.check(&read).await.unwrap();
    read.rollback().await.unwrap();
    tx.execute_typed(
        "UPDATE main.broker_ownership SET generation=generation+1 WHERE singleton",
        &[],
    )
    .await
    .unwrap();
    let waiter = tokio::spawn({
        let driver = driver.clone();
        async move {
            let tx = driver.begin(Class::Usage).await.unwrap();
            permit.check(&tx).await
        }
    });
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            let waiting: bool = observer
                .query_one(
                    "SELECT EXISTS (SELECT FROM pg_locks WHERE locktype='advisory'
                 AND classid=1094795856 AND objid=1 AND NOT granted)",
                    &[],
                )
                .await
                .unwrap()
                .get(0);
            if waiting {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    tx.commit_if(|| true).await.unwrap();
    assert!(matches!(
        waiter.await.unwrap(),
        Err(OwnershipError::Replaced)
    ));
}

#[tokio::test]
async fn each_send_requires_an_unexpired_lease_and_current_reconciled_approval() {
    for change in [
        "UPDATE main.broker_ownership SET lease_until=clock_timestamp()",
        "UPDATE main.deployment_approval SET configuration_revision=configuration_revision+1",
        "UPDATE main.deployment_approval SET pending=true",
        "DELETE FROM main.deployment_approval",
        "DELETE FROM main.broker_ownership",
    ] {
        let store = ManagedFixture::new().await.store();
        let prior = store.start_transfer().await.unwrap();
        assert!(prior.can_dispatch());
        store.pg_client().await.batch_execute(change).await.unwrap();
        assert!(matches!(
            store.start_transfer().await,
            Err(ManagedStoreError::StaleOwner)
        ));
        assert!(!prior.can_dispatch());
    }
}

#[tokio::test]
async fn a_statement_error_discards_the_client_without_revoking_the_local_term() {
    let fixture = ManagedFixture::new().await;
    let store = fixture.store();
    let driver = Driver::new(&fixture.config());
    let permit = store.term().admit().unwrap();
    let observer = store.pg_client().await;
    permit.authorize_dispatch(&driver).await.unwrap();
    assert_eq!(driver.pools.size(Class::Read), 1);
    // A heavyweight DDL lock still conflicts with SELECT. The pipeline's
    // transaction-local lock timeout must apply to the read itself.
    observer
        .batch_execute("BEGIN; LOCK TABLE main.deployment_approval IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    let Err(OwnershipError::Driver(err)) = permit.authorize_dispatch(&driver).await else {
        panic!("expected a failed pre-dispatch read");
    };
    assert_eq!(err.outcome(), Outcome::NotApplied);
    assert_eq!(err.code().unwrap().code(), "55P03");
    assert_eq!(driver.pools.size(Class::Read), 0);
    observer.batch_execute("ROLLBACK").await.unwrap();
    permit.authorize_dispatch(&driver).await.unwrap();
    assert!(permit.start_transfer().unwrap().can_dispatch());
}

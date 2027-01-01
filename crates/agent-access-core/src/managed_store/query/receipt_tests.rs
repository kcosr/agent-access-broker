use super::*;
use crate::{
    StorageScope,
    managed_store::commit_fault::CommitFault,
    postgresql::{
        config::PostgresqlConfig,
        deployment::{DeploymentApproval, LocalDeployment},
        driver::FaultRelay,
        ownership::TestOwner,
        schema,
        test_support::{Database, ManagedFixture, test_client},
    },
};
use tokio::time::{Duration, sleep, timeout};

fn pending(store: &ManagedStore) -> Arc<Receipt> {
    store.binding.pending.0.lock().unwrap().clone().unwrap()
}

enum Mutation {
    Apply,
    Reject,
    Unchanged,
}

// Stop polling the caller once PostgreSQL has decided COMMIT and the relay
// has swallowed its reply. Recovery runs on the store's unaffected driver.
async fn lose_reply(
    store: &ManagedStore,
    config: &PostgresqlConfig,
    mutation: Mutation,
) -> std::pin::Pin<Box<impl Future<Output = Result<(), DriverError>> + use<>>> {
    let relay = FaultRelay::for_config(config).await;
    let fault = CommitFault::install(
        test_client(config).await,
        "INSERT OR UPDATE",
        "main.broker_mutation",
    )
    .await;
    let fault = if matches!(mutation, Mutation::Reject) {
        fault.reject().await
    } else {
        fault
    };
    let permit = store.term().admit().unwrap();
    let tx = relay.driver.begin(Class::Exclusive).await.unwrap();
    let session = store.attach(tx, permit).await.unwrap();
    if !matches!(mutation, Mutation::Unchanged) {
        session.raw().batch_execute(
            "INSERT INTO main.principals (principal_id,kind,status,display_name,created_at,updated_at,created_by)
             VALUES ('alice','user','active','x','t','t','admin')
             ON CONFLICT (principal_id) DO UPDATE SET display_name=principals.display_name || 'x'"
        ).await.unwrap();
    }
    let mut commit = Box::pin(session.commit());
    tokio::select! {
        result = &mut commit => panic!("expected lost COMMIT reply, got {result:?}"),
        () = fault.intercept(&relay) => {}
    }
    commit
}

async fn assert_applied_once(client: &tokio_postgres::Client) {
    let row = client
        .query_one(
            "SELECT display_name FROM main.principals WHERE principal_id='alice'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, String>(0), "x");
}

#[tokio::test]
async fn exact_empty_and_populated_predecessors_prove_rollback() {
    let store = ManagedFixture::new().await.store();
    let config = store.fixture().config();
    let first = lose_reply(&store, &config, Mutation::Reject).await;
    assert!(pending(&store).predecessor.is_none());
    assert_eq!(first.await.unwrap_err().outcome(), Outcome::NotApplied);

    let applied = lose_reply(&store, &config, Mutation::Apply).await;
    let receipt = pending(&store);
    assert!(receipt.predecessor.is_none());
    // Another writer can resolve and replace the marker before the caller wakes.
    store.test_writer().await.commit().await.unwrap();
    let next = Marker::decode(
        &store
            .pg_client()
            .await
            .query_one("SELECT * FROM main.broker_mutation", &[])
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(next != receipt.written);
    applied.await.unwrap();
    let rejected = lose_reply(&store, &config, Mutation::Reject).await;
    assert!(pending(&store).predecessor == Some(next));
    assert_eq!(rejected.await.unwrap_err().outcome(), Outcome::NotApplied);
    assert!(store.term().can_commit());
    assert_applied_once(&store.pg_client().await).await;
}

#[tokio::test]
async fn missing_or_displaced_proof_never_restores_the_cache_or_authorizes_a_writer() {
    for tamper in [
        "DELETE FROM main.broker_mutation",
        "UPDATE main.broker_mutation SET operation_id=gen_random_uuid()",
        "UPDATE main.broker_mutation SET generation=generation+1",
        "UPDATE main.broker_mutation SET holder_id=gen_random_uuid()",
    ] {
        let store = ManagedFixture::new().await.store();
        store.test_writer().await.commit().await.unwrap();
        store.refresh_request_snapshot().await.unwrap();
        assert!(store.with_request_view(|_| ()).is_some());
        let commit = lose_reply(&store, &store.fixture().config(), Mutation::Apply).await;
        let client = store.pg_client().await;
        client.batch_execute(tamper).await.unwrap();
        assert_eq!(
            commit.await.unwrap_err().outcome(),
            Outcome::Unknown,
            "{tamper}"
        );
        assert!(!store.term().can_commit());
        assert!(store.begin(Class::Exclusive).await.is_err());
        assert!(store.with_request_view(|_| ()).is_none());
        assert_eq!(pending(&store).result.load(Ordering::Acquire), INTERRUPTED);
        assert_applied_once(&client).await;
    }
}

#[tokio::test]
async fn interrupted_readback_recovers_without_a_following_write() {
    for cancel in [true, false] {
        let store = ManagedFixture::new().await.store();
        store.refresh_request_snapshot().await.unwrap();
        let commit = lose_reply(&store, &store.fixture().config(), Mutation::Apply).await;
        if cancel {
            drop(commit);
        } else {
            let lock = store.pg_client().await;
            lock.batch_execute("BEGIN; LOCK TABLE main.broker_mutation IN ACCESS EXCLUSIVE MODE")
                .await
                .unwrap();
            assert_eq!(commit.await.unwrap_err().outcome(), Outcome::Unknown);
            lock.batch_execute("ROLLBACK").await.unwrap();
        }
        assert!(store.term().can_commit());
        let receipt = pending(&store);
        assert!(store.with_request_view(|_| ()).is_none());
        recover_on_worker(&store, &receipt).await;
        assert_applied_once(&store.pg_client().await).await;
    }
}

#[tokio::test]
async fn cancelled_commit_without_a_revision_change_still_gets_checked() {
    let store = ManagedFixture::new().await.store();
    store.refresh_request_snapshot().await.unwrap();
    drop(lose_reply(&store, &store.fixture().config(), Mutation::Unchanged).await);
    let receipt = pending(&store);
    assert!(store.with_request_view(|_| ()).is_some());
    recover_on_worker(&store, &receipt).await;
}

async fn recover_on_worker(store: &ManagedStore, receipt: &Receipt) {
    assert_eq!(receipt.result.load(Ordering::Acquire), INTERRUPTED);
    tokio::select! {
        () = store.maintain_request_snapshots() => panic!("worker exited"),
        result = timeout(Duration::from_secs(10), async {
            while receipt.result.load(Ordering::Acquire) == INTERRUPTED
                || store.with_request_view(|_| ()).is_none()
            {
                sleep(Duration::from_millis(10)).await;
            }
        }) => result.unwrap()
    }
    assert_eq!(receipt.result.load(Ordering::Acquire), APPLIED);
}

#[tokio::test]
async fn publication_guard_settles_unchanged_interruption_before_considering_drift() {
    let store = ManagedFixture::new().await.store();
    store.install_test_versions(0, 0);
    drop(lose_reply(&store, &store.fixture().config(), Mutation::Unchanged).await);
    let receipt = pending(&store);
    assert_eq!(receipt.result.load(Ordering::Acquire), INTERRUPTED);
    store
        .pg_client()
        .await
        .batch_execute("UPDATE main.imported_catalog_revision SET revision = 1 WHERE singleton = 1")
        .await
        .unwrap();
    assert!(matches!(
        store.begin_publication(PublicationBasis::Policy).await,
        Err(ManagedStoreError::PublicationBehind {
            generation: 0,
            catalog: 1
        })
    ));
    assert_eq!(receipt.result.load(Ordering::Acquire), APPLIED);
    assert!(store.term().can_commit());
}

#[tokio::test]
async fn publication_guard_never_reclassifies_a_contradictory_receipt_as_drift() {
    let store = ManagedFixture::new().await.store();
    store.install_test_versions(0, 0);
    drop(lose_reply(&store, &store.fixture().config(), Mutation::Reject).await);
    store
        .pg_client()
        .await
        .batch_execute(
            "UPDATE main.policy_revisions SET generation = 1 WHERE id = 1;
         INSERT INTO main.broker_mutation VALUES (true, gen_random_uuid(), 1, gen_random_uuid())",
        )
        .await
        .unwrap();
    assert!(matches!(
        store.begin_publication(PublicationBasis::Catalog).await,
        Err(ManagedStoreError::StaleOwner)
    ));
    assert!(!store.term().can_commit());
}

#[tokio::test]
async fn later_writer_stops_before_business_sql_on_a_foreign_marker() {
    let store = ManagedFixture::new().await.store();
    let commit = lose_reply(&store, &store.fixture().config(), Mutation::Reject).await;
    assert!(pending(&store).predecessor.is_none());
    let client = store.pg_client().await;
    client
        .batch_execute("INSERT INTO main.broker_mutation VALUES (true, gen_random_uuid(), 1, gen_random_uuid())")
        .await
        .unwrap();
    assert!(matches!(
        store.begin(Class::Exclusive).await,
        Err(ManagedStoreError::StaleOwner)
    ));
    assert_eq!(commit.await.unwrap_err().outcome(), Outcome::Unknown);
    assert!(!store.term().can_commit());
    assert!(
        client
            .query_opt(
                "SELECT 1 FROM main.principals WHERE principal_id='alice'",
                &[]
            )
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn reload_shares_pending_proof_but_cannot_revive_the_original_permit() {
    let store = ManagedFixture::new().await.store();
    let commit = lose_reply(&store, &store.fixture().config(), Mutation::Apply).await;
    let receipt = pending(&store);
    let reloaded = store.for_reload();
    let mut next = (*store.term().local()).clone();
    next.configuration_revision += 1;
    next.settings_digest = [2; 32];
    store
        .term()
        .apply_reload(
            store.driver(),
            Arc::new(next),
            async { Ok::<_, ()>(()) },
            |_| Ok(()),
        )
        .await
        .unwrap()
        .unwrap();
    reloaded.test_writer().await.commit().await.unwrap();
    assert_eq!(receipt.result.load(Ordering::Acquire), APPLIED);
    assert_eq!(commit.await.unwrap_err().outcome(), Outcome::Unknown);
    assert_applied_once(&store.pg_client().await).await;
}

#[tokio::test]
async fn takeover_observes_the_old_row_without_inheriting_its_waiter() {
    let db = Database::new().await;
    let driver = Driver::new(db.config());
    let local = LocalDeployment::fixture();
    schema::initialize(&driver, &DeploymentApproval::initial(&local).unwrap())
        .await
        .unwrap();
    let scope = Arc::new(StorageScope::new(driver.clone()));
    let first = TestOwner::start(driver.clone(), local.clone())
        .await
        .unwrap();
    let old = scope.bind(first.term());
    drop(lose_reply(&old, db.config(), Mutation::Apply).await);
    let prior = pending(&old);
    first.shutdown().await.unwrap();

    let second = TestOwner::start(driver, local).await.unwrap();
    let new = scope.bind(second.term());
    assert!(new.term().id().generation > prior.written.term.generation);
    assert!(old.begin(Class::Exclusive).await.is_err());
    let rejected = lose_reply(&new, db.config(), Mutation::Reject).await;
    assert!(pending(&new).predecessor == Some(prior.written));
    assert_eq!(rejected.await.unwrap_err().outcome(), Outcome::NotApplied);
    new.test_writer().await.commit().await.unwrap();
    assert_eq!(prior.result.load(Ordering::Acquire), INTERRUPTED);
    assert_applied_once(&test_client(db.config()).await).await;
    second.shutdown().await.unwrap();
}

use super::*;

#[test]
fn original_postgresql_checksum_is_immutable() {
    assert_eq!(
        baseline_checksum(),
        "ab46408bf9c17795cc87fa8f4a9f23b58fbf42881150d38dee6000ddbce10cbe"
    );
    assert_eq!(
        snapshot_checksum(),
        "430dc48dee8877d0c2dc7d24e2284ccae0400b09f46ac455bc0bea63d4bda829"
    );
    assert_ne!(snapshot_checksum(), checksum());
}

async fn predecessor(owner: &Driver, approval: &DeploymentApproval) -> SchemaInfo {
    let tx = owner.begin(Class::Offline).await.unwrap();
    let digest = initialize_baseline(&tx, approval).await.unwrap();
    let first = Record::install_baseline(&tx, digest).await.unwrap();
    tx.commit().await.unwrap();
    first.info
}

/// Use the original 001 and 002 SQL and catalog linkage to create an
/// installation with a real, nonzero revision and two operation IDs.
async fn snapshot_predecessor(
    owner: &Driver,
    approval: &DeploymentApproval,
) -> (SchemaInfo, SchemaInfo) {
    let first = predecessor(owner, approval).await;
    let tx = owner.begin(Class::Offline).await.unwrap();
    let ledger = Ledger::read(&tx).await.unwrap();
    tx.batch_execute(REQUEST_SNAPSHOT).await.unwrap();
    tx.batch_execute(PRIVILEGES).await.unwrap();
    let second = ledger.baseline.install_snapshot(&tx).await.unwrap();
    tx.batch_execute(
        "INSERT INTO main.principals(principal_id,kind,status,created_at,updated_at,created_by)
         VALUES ('alice','user','active','t','t','admin');
         INSERT INTO main.oauth_registrations VALUES ('r','old')",
    )
    .await
    .unwrap();
    // OAuth registration changes first enter the request view in 003.
    assert_eq!(revision(&tx).await.unwrap(), 1);
    tx.commit().await.unwrap();
    (first, second.info)
}

#[tokio::test]
async fn stopped_snapshot_upgrade_preserves_both_records_and_the_existing_revision() {
    let (_db, driver, approval) = empty().await;
    let (first, second) = snapshot_predecessor(&driver, &approval).await;
    assert!(matches!(
        verify(&driver).await,
        Err(SchemaError::Incompatible)
    ));
    let tx = driver.begin(Class::Offline).await.unwrap();
    let initial = super::revision::stamp(&tx).await;
    let term = ownership::claim(&tx, Uuid::new_v4(), "owner")
        .await
        .unwrap()
        .unwrap();
    tx.commit().await.unwrap();
    assert!(matches!(
        migrate(&driver, approval.deployment_id).await,
        Err(SchemaError::Active)
    ));
    let tx = driver.begin(Class::Offline).await.unwrap();
    ownership::surrender(&tx, term).await.unwrap();
    tx.commit().await.unwrap();

    // Losing the commit permit after all DDL must leave the exact prior
    // program and ledger. No partial set of triggers is runnable.
    let tx = driver.begin(Class::Offline).await.unwrap();
    let ledger = Ledger::read(&tx).await.unwrap();
    upgrade(&tx, &ledger.baseline, ledger.snapshot)
        .await
        .unwrap();
    assert!(tx.commit_if(|| false).await.is_err());
    let tx = driver.begin(Class::Offline).await.unwrap();
    let ledger = Ledger::read(&tx).await.unwrap();
    assert!(ledger.current.is_none());
    ledger.check_catalog(&tx).await.unwrap();
    tx.batch_execute("UPDATE main.oauth_registrations SET fingerprint='interrupted'")
        .await
        .unwrap();
    assert_eq!(super::revision::stamp(&tx).await, initial);
    tx.rollback().await.unwrap();

    let current = migrate(&driver, approval.deployment_id).await.unwrap();
    assert_eq!(current.version, VERSION);
    assert_eq!(verify(&driver).await.unwrap(), current);
    let tx = driver.begin(Class::Offline).await.unwrap();
    let ledger = Ledger::read(&tx).await.unwrap();
    assert_eq!(ledger.baseline.info, first);
    assert_eq!(ledger.snapshot.unwrap().info, second);
    assert_eq!(ledger.current.unwrap().info, current);
    assert_eq!(super::revision::stamp(&tx).await, initial);
    tx.batch_execute("UPDATE main.oauth_registrations SET fingerprint='after'")
        .await
        .unwrap();
    let advanced = super::revision::stamp(&tx).await;
    assert_eq!(advanced.0, initial.0 + 1);
    assert_ne!(advanced.1, initial.1);
    tx.commit().await.unwrap();
    assert_eq!(
        migrate(&driver, approval.deployment_id).await.unwrap(),
        current
    );
}

#[tokio::test]
async fn snapshot_upgrade_rejects_a_damaged_predecessor_before_replacing_its_functions() {
    let (_db, driver, approval) = empty().await;
    snapshot_predecessor(&driver, &approval).await;
    let tx = driver.begin(Class::Offline).await.unwrap();
    // The upgrade replaces this function, but must never repair a drifted one.
    tx.batch_execute("ALTER FUNCTION main.request_snapshot_broker_tokens() SECURITY DEFINER")
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(matches!(
        migrate(&driver, approval.deployment_id).await,
        Err(SchemaError::Drift)
    ));
    let tx = driver.begin(Class::Read).await.unwrap();
    assert!(Ledger::read(&tx).await.unwrap().current.is_none());
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn only_the_offline_command_advances_an_intact_baseline() {
    let (_db, driver, approval) = empty().await;
    let initial = predecessor(&driver, &approval).await;
    assert_eq!(initial.version, ledger::BASELINE);
    assert!(matches!(
        verify(&driver).await,
        Err(SchemaError::Incompatible)
    ));
    assert!(matches!(
        migrate(&driver, Uuid::new_v4()).await,
        Err(SchemaError::Deployment)
    ));
    let tx = driver.begin(Class::Offline).await.unwrap();
    assert!(matches!(
        check_ledger(&tx).await,
        Err(SchemaError::Incompatible)
    ));
    let term = ownership::claim(&tx, Uuid::new_v4(), "owner")
        .await
        .unwrap()
        .unwrap();
    tx.batch_execute(
        "INSERT INTO main.principals(principal_id,kind,status,created_at,updated_at,created_by)
         VALUES ('alice','user','active','t','t','admin');
         INSERT INTO main.broker_mutation
            SELECT true, holder_id, generation, gen_random_uuid() FROM main.broker_ownership",
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert!(matches!(
        migrate(&driver, approval.deployment_id).await,
        Err(SchemaError::Active)
    ));
    let tx = driver.begin(Class::Offline).await.unwrap();
    ownership::surrender(&tx, term).await.unwrap();
    tx.commit().await.unwrap();
    let current = migrate(&driver, approval.deployment_id).await.unwrap();
    assert_eq!(current.version, VERSION);
    assert_ne!(initial.operation_id, current.operation_id);
    assert_eq!(verify(&driver).await.unwrap(), current);
    assert_eq!(
        migrate(&driver, approval.deployment_id).await.unwrap(),
        current
    );
    let tx = driver.begin(Class::Offline).await.unwrap();
    assert_eq!(Ledger::read(&tx).await.unwrap().baseline.info, initial);
    assert_eq!(DeploymentApproval::read(&tx).await.unwrap(), approval);
    assert_eq!(revision(&tx).await.unwrap(), 0);
    assert!(
        tx.query_typed_one(
            "SELECT EXISTS (SELECT FROM main.broker_mutation WHERE generation=1)
            AND EXISTS (SELECT FROM main.principals WHERE principal_id='alice')",
            &[]
        )
        .await
        .unwrap()
        .get::<_, bool>(0)
    );
    tx.batch_execute("UPDATE main.principals SET status='disabled'")
        .await
        .unwrap();
    assert_eq!(revision(&tx).await.unwrap(), 1);
    tx.commit().await.unwrap();
    assert_eq!(
        migrate(&driver, approval.deployment_id).await.unwrap(),
        current
    );
    let tx = driver.begin(Class::Read).await.unwrap();
    assert_eq!(revision(&tx).await.unwrap(), 1);
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn pending_unsealed_and_drifted_installations_cannot_be_adopted() {
    let (_db, driver, approval) = empty().await;
    let tx = driver.begin(Class::Offline).await.unwrap();
    let digest = initialize_baseline(&tx, &approval).await.unwrap();
    tx.commit().await.unwrap();
    assert!(matches!(
        migrate(&driver, approval.deployment_id).await,
        Err(SchemaError::Incomplete)
    ));

    let tx = driver.begin(Class::Offline).await.unwrap();
    let baseline = Record::install_baseline(&tx, digest).await.unwrap();
    tx.batch_execute("UPDATE main.deployment_approval SET pending=true")
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(matches!(
        migrate(&driver, approval.deployment_id).await,
        Err(SchemaError::Deployment)
    ));

    let tx = driver.begin(Class::Offline).await.unwrap();
    tx.batch_execute(
        "UPDATE main.deployment_approval SET pending=false;
        ALTER TABLE main.principals DISABLE TRIGGER principal_identity_access_on_user_create",
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert!(matches!(
        migrate(&driver, approval.deployment_id).await,
        Err(SchemaError::Drift)
    ));

    let tx = driver.begin(Class::Offline).await.unwrap();
    assert_eq!(
        Ledger::read(&tx).await.unwrap().baseline.info,
        baseline.info
    );
    assert!(
        tx.query_typed_one(
            "SELECT to_regclass('main.request_snapshot_revision') IS NULL
            AND (SELECT count(*)=1 FROM main.schema_migrations)",
            &[]
        )
        .await
        .unwrap()
        .get::<_, bool>(0)
    );
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn a_named_runtime_role_can_advance_the_revision_but_cannot_install_it() {
    let (db, owner, approval) = empty().await;
    let tx = owner.begin(Class::Offline).await.unwrap();
    tx.batch_execute(
        "CREATE SCHEMA main;
         GRANT USAGE ON SCHEMA main TO broker_service;
         ALTER DEFAULT PRIVILEGES IN SCHEMA main GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO broker_service;
         ALTER DEFAULT PRIVILEGES IN SCHEMA main GRANT USAGE, SELECT ON SEQUENCES TO broker_service;
         ALTER DEFAULT PRIVILEGES IN SCHEMA main GRANT EXECUTE ON FUNCTIONS TO broker_service"
    ).await.unwrap();
    tx.commit().await.unwrap();
    predecessor(&owner, &approval).await;
    let mut config = db.config().clone();
    config.user = "broker_service".into();
    let service = Driver::new(&config);
    assert!(matches!(
        migrate(&service, approval.deployment_id).await,
        Err(SchemaError::Owner)
    ));
    let current = migrate(&owner, approval.deployment_id).await.unwrap();
    assert_eq!(verify(&service).await.unwrap(), current);
    let tx = owner.begin(Class::Offline).await.unwrap();
    tx.batch_execute(
        "REVOKE UPDATE,INSERT,DELETE ON main.request_snapshot_revision FROM broker_service",
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let tx = service.begin(Class::Offline).await.unwrap();
    let change =
        "INSERT INTO main.groups(group_id,status,created_at,created_by,updated_at,updated_by)
        VALUES ('g','active','t','admin','t','admin')";
    rejected(&tx, change, "42501").await;
    let register = "INSERT INTO main.oauth_registrations VALUES ('r','fp')";
    rejected(&tx, register, "42501").await;
    assert_eq!(revision(&tx).await.unwrap(), 0);
    tx.commit().await.unwrap();
    let tx = owner.begin(Class::Offline).await.unwrap();
    tx.batch_execute(
        "GRANT UPDATE (revision,tag) ON main.request_snapshot_revision TO broker_service",
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let tx = service.begin(Class::Offline).await.unwrap();
    tx.batch_execute(change).await.unwrap();
    assert_eq!(revision(&tx).await.unwrap(), 1);
    tx.batch_execute(register).await.unwrap();
    assert_eq!(revision(&tx).await.unwrap(), 2);
    rejected(&tx, "DELETE FROM main.request_snapshot_revision", "42501").await;
    rejected(
        &tx,
        "DROP TRIGGER request_snapshot_insert ON main.groups",
        "42501",
    )
    .await;
    tx.commit().await.unwrap();
    assert_eq!(verify(&service).await.unwrap(), current);
}

#[tokio::test]
async fn interrupted_upgrade_keeps_the_old_baseline_and_expired_term_retryable() {
    let (db, driver, approval) = empty().await;
    let original = predecessor(&driver, &approval).await;
    let tx = driver.begin(Class::Offline).await.unwrap();
    ownership::claim(&tx, Uuid::new_v4(), "stopped")
        .await
        .unwrap()
        .unwrap();
    tx.batch_execute(
        "UPDATE main.broker_ownership SET lease_until=clock_timestamp()-interval '1 hour'",
    )
    .await
    .unwrap();
    let stopped = OfflineOwner::read(&tx).await.unwrap();
    assert!(stopped.holder.is_some());
    tx.commit().await.unwrap();

    let tx = driver.begin(Class::Offline).await.unwrap();
    let ledger = Ledger::read(&tx).await.unwrap();
    let uncommitted = upgrade(&tx, &ledger.baseline, None).await.unwrap();
    assert!(
        confirm(tx, &driver, &approval, stopped, uncommitted, || false)
            .await
            .is_err()
    );
    let tx = driver.begin(Class::Offline).await.unwrap();
    let ledger = Ledger::read(&tx).await.unwrap();
    assert!(ledger.current.is_none());
    assert_eq!(ledger.baseline.info, original);
    ledger.check_catalog(&tx).await.unwrap();
    tx.commit().await.unwrap();

    // Interrupt only the successful COMMIT response after PostgreSQL has
    // installed the whole migration. Confirm the exact original expired term.
    let route = crate::postgresql::driver::FaultRelay::new(&db).await;
    let tx = route
        .driver
        .begin_until(
            Class::Offline,
            tokio::time::Instant::now() + std::time::Duration::from_secs(3),
        )
        .await
        .unwrap();
    let installed = upgrade(&tx, &ledger.baseline, None).await.unwrap();
    route.lose_commit_reply();
    let settled = confirm(
        tx,
        &route.driver,
        &approval,
        stopped,
        installed.clone(),
        || true,
    )
    .await
    .unwrap();
    assert_eq!(settled, installed);
    assert_eq!(verify(&driver).await.unwrap(), installed);
    let tx = driver.begin(Class::Read).await.unwrap();
    assert!(stopped == OfflineOwner::read(&tx).await.unwrap());
    tx.commit().await.unwrap();
}

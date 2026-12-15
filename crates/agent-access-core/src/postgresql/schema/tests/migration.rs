use super::*;

#[test]
fn baseline_version_and_checksum_are_well_formed() {
    assert_eq!(VERSION, "001_managed_postgresql");
    assert_eq!(checksum().len(), 64);
    assert!(checksum().bytes().all(|b| b.is_ascii_hexdigit()));
}

#[tokio::test]
async fn pending_unsealed_drifted_and_incompatible_installations_cannot_be_migrated() {
    let (_db, driver, approval) = empty().await;
    let tx = driver.begin(Class::Offline).await.unwrap();
    let digest = initialize_baseline(&tx, &approval).await.unwrap();
    tx.commit().await.unwrap();
    assert!(matches!(
        migrate(&driver, approval.deployment_id).await,
        Err(SchemaError::Incomplete)
    ));

    let tx = driver.begin(Class::Offline).await.unwrap();
    let installed = Record::install(&tx, digest).await.unwrap();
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
    tx.batch_execute(
        "ALTER TABLE main.principals ENABLE TRIGGER principal_identity_access_on_user_create;
         ALTER FUNCTION main.request_snapshot_principal_identity_access() SECURITY DEFINER",
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert!(matches!(
        migrate(&driver, approval.deployment_id).await,
        Err(SchemaError::Drift)
    ));

    let tx = driver.begin(Class::Offline).await.unwrap();
    tx.batch_execute(
        "ALTER FUNCTION main.request_snapshot_principal_identity_access() SECURITY INVOKER;
         INSERT INTO main.schema_migrations(version,checksum,catalog_digest,operation_id)
         SELECT '002_future',checksum,catalog_digest,gen_random_uuid() FROM main.schema_migrations LIMIT 1",
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert!(matches!(
        migrate(&driver, approval.deployment_id).await,
        Err(SchemaError::Incompatible)
    ));

    let tx = driver.begin(Class::Offline).await.unwrap();
    tx.batch_execute("DELETE FROM main.schema_migrations WHERE version = '002_future'")
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        migrate(&driver, approval.deployment_id).await.unwrap(),
        installed
    );
}

#[tokio::test]
async fn a_named_runtime_role_can_advance_the_revision_but_cannot_migrate() {
    let (db, owner, approval) = empty().await;
    let tx = owner.begin(Class::Offline).await.unwrap();
    tx.batch_execute(
        "CREATE SCHEMA main;
         GRANT USAGE ON SCHEMA main TO broker_service;
         ALTER DEFAULT PRIVILEGES IN SCHEMA main GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO broker_service;
         ALTER DEFAULT PRIVILEGES IN SCHEMA main GRANT USAGE, SELECT ON SEQUENCES TO broker_service;
         ALTER DEFAULT PRIVILEGES IN SCHEMA main GRANT EXECUTE ON FUNCTIONS TO broker_service",
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let current = initialize(&owner, &approval).await.unwrap();

    let mut config = db.config().clone();
    config.user = "broker_service".into();
    let service = Driver::new(&config);
    assert!(matches!(
        migrate(&service, approval.deployment_id).await,
        Err(SchemaError::Owner)
    ));
    assert_eq!(verify(&service).await.unwrap(), current);
    assert_eq!(
        migrate(&owner, approval.deployment_id).await.unwrap(),
        current
    );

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
    assert_eq!(current_revision(&tx).await.unwrap().0, 0);
    tx.commit().await.unwrap();

    let tx = owner.begin(Class::Offline).await.unwrap();
    tx.batch_execute(
        "GRANT UPDATE (revision,tag,identities_revision,attested_revision,oauth_revision,
                       imports_revision,resources_revision,credentials_revision,limits_revision)
         ON main.request_snapshot_revision TO broker_service",
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let tx = service.begin(Class::Offline).await.unwrap();
    tx.batch_execute(change).await.unwrap();
    assert_eq!(current_revision(&tx).await.unwrap().0, 1);
    tx.batch_execute(register).await.unwrap();
    assert_eq!(current_revision(&tx).await.unwrap().0, 2);
    rejected(&tx, "DELETE FROM main.request_snapshot_revision", "42501").await;
    rejected(
        &tx,
        "DROP TRIGGER request_snapshot_insert ON main.groups",
        "42501",
    )
    .await;
    tx.commit().await.unwrap();
    assert_eq!(verify(&service).await.unwrap(), current);
    assert_eq!(
        migrate(&owner, approval.deployment_id).await.unwrap(),
        current
    );
    let tx = service.begin(Class::Read).await.unwrap();
    assert_eq!(current_revision(&tx).await.unwrap().0, 2);
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn migrate_accepts_expired_stopped_term_and_confirms_lost_commit_reply() {
    let (db, driver, approval) = empty().await;
    let current = initialize(&driver, &approval).await.unwrap();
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

    assert_eq!(
        migrate(&driver, approval.deployment_id).await.unwrap(),
        current
    );

    let route = crate::postgresql::driver::FaultRelay::new(&db).await;
    let tx = route
        .driver
        .begin_until(
            Class::Offline,
            tokio::time::Instant::now() + std::time::Duration::from_secs(3),
        )
        .await
        .unwrap();
    route.lose_commit_reply();
    let settled = confirm(
        tx,
        &route.driver,
        &approval,
        stopped,
        current.clone(),
        || true,
    )
    .await
    .unwrap();
    assert_eq!(settled, current);
    assert_eq!(verify(&driver).await.unwrap(), current);
    let tx = driver.begin(Class::Read).await.unwrap();
    assert!(stopped == OfflineOwner::read(&tx).await.unwrap());
    tx.commit().await.unwrap();
}

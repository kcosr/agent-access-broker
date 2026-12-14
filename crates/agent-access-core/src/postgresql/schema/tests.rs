use super::*;
use crate::postgresql::{deployment::LocalDeployment, test_support::Database};

async fn empty() -> (Database, Driver, DeploymentApproval) {
    let db = Database::new().await;
    let driver = Driver::new(db.config());
    let approval = DeploymentApproval::initial(&LocalDeployment::fixture()).unwrap();
    (db, driver, approval)
}

#[tokio::test]
async fn fresh_store_is_explicit_once_and_refuses_a_live_migration() {
    let (_db, driver, approval) = empty().await;
    assert!(matches!(
        verify(&driver).await,
        Err(SchemaError::Incomplete)
    ));
    assert!(matches!(
        migrate(&driver).await,
        Err(SchemaError::Incomplete)
    ));
    let tx = driver.begin(Class::Offline).await.unwrap();
    tx.batch_execute("CREATE SCHEMA main").await.unwrap();
    tx.commit().await.unwrap();

    let info = initialize(&driver, &approval).await.unwrap();
    assert_eq!(info.version, VERSION);
    assert_eq!(info.checksum.len(), 64);
    assert!(!info.operation_id.is_nil());
    assert_eq!(verify(&driver).await.unwrap(), info);
    assert_eq!(migrate(&driver).await.unwrap(), info);
    assert!(matches!(
        initialize(&driver, &approval).await,
        Err(SchemaError::Nonempty)
    ));

    let tx = driver.begin(Class::Control).await.unwrap();
    assert_eq!(admit(&tx).await.unwrap(), info);
    assert_eq!(check_ledger(&tx).await.unwrap(), info);
    assert_eq!(DeploymentApproval::read(&tx).await.unwrap(), approval);
    let row = tx
        .query_typed_one(
            "SELECT length(stream_id)=32 AND generation=decode(repeat('00',8),'hex')
             AND (SELECT generation=0 FROM main.policy_revisions)
             AND (SELECT revision=0 FROM main.imported_catalog_revision)
             AND NOT EXISTS(SELECT FROM main.principals)
             AND NOT EXISTS(SELECT FROM main.broker_mutation)
             AND NOT EXISTS(SELECT FROM main.oauth_refresh_permits)
             AND NOT EXISTS(SELECT FROM main.oauth_refresh_results)
         FROM main.access_key_snapshot_sequence",
            &[],
        )
        .await
        .unwrap();
    assert!(row.get::<_, bool>(0));
    let term = ownership::claim(&tx, Uuid::new_v4(), "active")
        .await
        .unwrap()
        .unwrap();
    tx.commit().await.unwrap();
    assert!(matches!(migrate(&driver).await, Err(SchemaError::Active)));
    assert_eq!(verify(&driver).await.unwrap(), info);
    let tx = driver.begin(Class::Control).await.unwrap();
    ownership::surrender(&tx, term).await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(migrate(&driver).await.unwrap(), info);
}

#[tokio::test]
async fn changed_objects_ledger_and_missing_singletons_fail_admission() {
    let (_db, driver, approval) = empty().await;
    let info = initialize(&driver, &approval).await.unwrap();
    let tx = driver.begin(Class::Offline).await.unwrap();
    tx.query_typed_one(
        "SELECT set_config('IntervalStyle','iso_8601',true),
                                set_config('quote_all_identifiers','on',true)",
        &[],
    )
    .await
    .unwrap();
    assert_eq!(admit(&tx).await.unwrap(), info);
    tx.rollback().await.unwrap();
    for sql in [
        "CREATE TABLE main.unexpected(id bigint)",
        "ALTER TABLE main.groups ALTER COLUMN agent_token_issuance SET DEFAULT 'read_only'",
        "ALTER TABLE main.principals DISABLE TRIGGER principal_identity_access_on_user_create",
        "DROP INDEX main.imported_actions_live_source",
        "ALTER SEQUENCE main.oidc_authorization_flows_flow_sequence_seq CACHE 2",
        "ALTER FUNCTION main.value_digest(text) VOLATILE",
        "GRANT CREATE ON SCHEMA main TO PUBLIC",
        "ALTER TABLE main.principals ENABLE ROW LEVEL SECURITY",
    ] {
        let tx = driver.begin(Class::Offline).await.unwrap();
        tx.batch_execute(sql).await.unwrap();
        let result = admit(&tx).await;
        assert!(
            matches!(result, Err(SchemaError::Drift)),
            "{sql} yielded {result:?}"
        );
        tx.rollback().await.unwrap();
    }
    for sql in [
        "UPDATE main.schema_migrations SET checksum=repeat('0',64)",
        "UPDATE main.schema_migrations SET version='unknown'",
        "INSERT INTO main.schema_migrations(version,checksum,catalog_digest,operation_id)
         SELECT '002_future',checksum,catalog_digest,gen_random_uuid() FROM main.schema_migrations",
    ] {
        let tx = driver.begin(Class::Offline).await.unwrap();
        tx.batch_execute(sql).await.unwrap();
        assert!(matches!(
            check_ledger(&tx).await,
            Err(SchemaError::Incompatible)
        ));
        tx.rollback().await.unwrap();
    }
    for table in [
        "access_key_snapshot_sequence",
        "policy_revisions",
        "imported_catalog_revision",
        "broker_ownership",
        "deployment_approval",
    ] {
        let tx = driver.begin(Class::Offline).await.unwrap();
        tx.batch_execute(&format!("DELETE FROM main.{table}"))
            .await
            .unwrap();
        assert!(matches!(admit(&tx).await, Err(SchemaError::Integrity)));
        tx.rollback().await.unwrap();
    }
    assert_eq!(verify(&driver).await.unwrap(), info);
}

async fn rejected(tx: &Transaction, sql: &str, code: &str) {
    tx.savepoint().await.unwrap();
    let result = tx.execute_typed(sql, &[]).await.unwrap_err();
    assert_eq!(result.code().unwrap().code(), code);
    tx.rollback_to().await.unwrap();
    tx.release_savepoint().await.unwrap();
}

#[tokio::test]
async fn multirow_identity_hooks_and_nullable_unique_fingerprints() {
    let (_db, driver, approval) = empty().await;
    initialize(&driver, &approval).await.unwrap();
    let tx = driver.begin(Class::Offline).await.unwrap();
    tx.batch_execute(
        "INSERT INTO main.principals(principal_id,kind,status,created_at,updated_at,created_by)
         VALUES ('alice','user','active','t','t','admin'),('bob','user','active','t','t','admin'),
                ('agent-1','service_account','active','t','t','admin');
         UPDATE main.principals SET status='disabled',updated_at='t2' WHERE kind='user';",
    )
    .await
    .unwrap();
    let row = tx
        .query_typed_one(
            "SELECT count(*)=2 AND count(DISTINCT incarnation)=2 AND bool_and(version=2)
            AND bool_and(updated_at='t2' AND updated_by='system:principal_status')
            AND (SELECT count(*)=2 FROM main.principal_identity_tokens WHERE fingerprint IS NULL)
            AND (SELECT account_username='agent-1' FROM main.account_usernames)
         FROM main.principal_identity_access",
            &[],
        )
        .await
        .unwrap();
    assert!(row.get::<_, bool>(0));
    integrity(&tx).await.unwrap();
    rejected(
        &tx,
        "UPDATE main.principals SET kind='system' WHERE principal_id='bob'",
        "23514",
    )
    .await;
    tx.batch_execute("DELETE FROM main.principal_identity_access WHERE principal_id='alice'")
        .await
        .unwrap();
    rejected(
        &tx,
        "UPDATE main.principals SET status='active' WHERE kind='user'",
        "23514",
    )
    .await;
    let row = tx
        .query_typed_one(
            "SELECT bool_and(status='disabled') FROM main.principals WHERE kind='user'",
            &[],
        )
        .await
        .unwrap();
    assert!(row.get::<_, bool>(0));
    assert!(matches!(integrity(&tx).await, Err(SchemaError::Integrity)));
    tx.rollback().await.unwrap();
}

#[tokio::test]
async fn digest_indexes_store_full_long_keys_and_scope_active_sources() {
    let (_db, driver, approval) = empty().await;
    initialize(&driver, &approval).await.unwrap();
    let tx = driver.begin(Class::Offline).await.unwrap();
    // One valid selector with 64 independently varying 64-byte components.
    let selector = (0..64)
        .map(|i| format!("{:x}", Sha256::digest([i])))
        .collect::<Vec<_>>()
        .join("/");
    assert_eq!(selector.len(), 4159);
    tx.execute_typed(
        "INSERT INTO main.resources
            (resource_id, resource_type, selector_kind, selector_value, allowed_execution_contexts_json,
             enabled,version,created_at,created_by,updated_at,updated_by)
         VALUES ('one','git_repository','exact',$1,'[]',1,1,'t','admin','t','admin')",
        &[(&selector,Type::TEXT)]
    ).await.unwrap();
    rejected(&tx,"INSERT INTO main.resources SELECT 'two',resource_type,selector_kind,selector_value,
            display_name,allowed_execution_contexts_json,enabled,version,created_at,created_by,updated_at,
            updated_by,browser_url FROM main.resources","23505").await;
    let row=tx.query_typed_one(
        "SELECT resource_id FROM main.resources WHERE resource_type='git_repository' AND selector_kind='exact'
         AND main.value_digest(selector_value)=main.value_digest($1) AND selector_value=$1",
        &[(&selector,Type::TEXT)]
    ).await.unwrap();
    assert_eq!(row.get::<_, String>(0), "one");
    tx.batch_execute(
        "INSERT INTO main.imported_services(service,definition_json,status,version,created_at,created_by,updated_at,updated_by)
             VALUES ('service','{}','draft',1,'t','admin','t','admin')"
    ).await.unwrap();
    let source = serde_json::to_string(&selector).unwrap();
    tx.execute_typed(
        "INSERT INTO main.imported_actions
         SELECT 'service',a,$1,'{}',encode(main.value_digest('{}'),'hex'),s,1
         FROM (VALUES ('old','retired'),('current','quarantined')) AS v(a,s)",
        &[(&source, Type::TEXT)],
    )
    .await
    .unwrap();
    rejected(
        &tx,
        "UPDATE main.imported_actions SET status='disabled' WHERE action='old'",
        "23505",
    )
    .await;
    integrity(&tx).await.unwrap();
    tx.rollback().await.unwrap();
}

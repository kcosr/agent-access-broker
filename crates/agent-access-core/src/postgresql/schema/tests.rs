use super::*;
use crate::postgresql::{deployment::LocalDeployment, test_support::Database};

mod migration;
mod revision;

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
        migrate(&driver, approval.deployment_id).await,
        Err(SchemaError::Incomplete)
    ));
    let tx = driver.begin(Class::Offline).await.unwrap();
    tx.batch_execute("CREATE SCHEMA main").await.unwrap();
    tx.commit().await.unwrap();

    let info = initialize(&driver, &approval).await.unwrap();
    assert_eq!(info.version, VERSION);
    assert_eq!(info.checksum.len(), 64);
    assert!(!info.operation_id.is_nil());
    assert!(matches!(
        migrate(&driver, Uuid::new_v4()).await,
        Err(SchemaError::Deployment)
    ));
    assert_eq!(verify(&driver).await.unwrap(), info);
    assert_eq!(
        migrate(&driver, approval.deployment_id).await.unwrap(),
        info
    );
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
             AND (SELECT revision=0 AND tag IS NOT NULL
                     AND identities_revision=0 AND attested_revision=0 AND oauth_revision=0
                     AND imports_revision=0 AND resources_revision=0
                     AND credentials_revision=0 AND limits_revision=0
                    FROM main.request_snapshot_revision)
             AND (SELECT count(*)=2 FROM main.schema_migrations)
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
    assert!(matches!(
        migrate(&driver, approval.deployment_id).await,
        Err(SchemaError::Active)
    ));
    assert_eq!(verify(&driver).await.unwrap(), info);
    let tx = driver.begin(Class::Control).await.unwrap();
    ownership::surrender(&tx, term).await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        migrate(&driver, approval.deployment_id).await.unwrap(),
        info
    );
}

#[tokio::test]
async fn logical_restore_of_check_constraints_preserves_the_catalog_digest() {
    let (db, driver, approval) = empty().await;
    let info = initialize(&driver, &approval).await.unwrap();
    // Reparse the same definitions used by pg_dump, without requiring client
    // binaries. The ledger and its structural fingerprint must stay untouched.
    crate::postgresql::test_support::test_client(db.config())
        .await
        .batch_execute(
            "DO $$
             DECLARE c record;
             BEGIN
               FOR c IN SELECT conrelid::regclass AS relation, conname,
                               pg_get_constraintdef(oid) AS definition
                        FROM pg_constraint
                        WHERE connamespace='main'::regnamespace AND contype='c'
               LOOP
                 EXECUTE format('ALTER TABLE %s DROP CONSTRAINT %I, ADD CONSTRAINT %I %s',
                                c.relation, c.conname, c.conname, c.definition);
               END LOOP;
             END $$",
        )
        .await
        .unwrap();
    assert_eq!(verify(&driver).await.unwrap(), info);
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
        "ALTER TABLE main.credentials DISABLE TRIGGER request_snapshot_update",
        "DROP TRIGGER request_snapshot_update ON main.external_principal_groups",
        "ALTER FUNCTION main.request_snapshot_oauth_slots() SECURITY DEFINER",
        "DROP TRIGGER request_snapshot_insert ON main.principal_login_methods",
        "ALTER FUNCTION main.request_snapshot_broker_tokens() SECURITY DEFINER",
        "GRANT SELECT ON main.request_snapshot_revision TO PUBLIC",
        "UPDATE main.schema_migrations SET catalog_digest=sha256(''::bytea) WHERE version LIKE '001%'",
        "UPDATE main.schema_migrations SET catalog_digest=sha256(''::bytea) WHERE version LIKE '002%'",
        "UPDATE main.schema_migrations SET operation_id=gen_random_uuid() WHERE version LIKE '001%'",
        "ALTER FUNCTION main.request_snapshot_imported_services() SECURITY DEFINER",
        "DROP TRIGGER request_snapshot_update ON main.principal_identity_tokens",
        "ALTER FUNCTION main.request_snapshot_principal_username_bindings() SECURITY DEFINER",
        "DROP INDEX main.idx_broker_tokens_active_agent_invoke",
        "DROP INDEX main.imported_actions_live_source",
        "ALTER SEQUENCE main.oidc_authorization_flows_flow_sequence_seq CACHE 2",
        "ALTER FUNCTION main.value_digest(text) VOLATILE",
        "GRANT CREATE ON SCHEMA main TO PUBLIC",
        "GRANT USAGE ON SCHEMA main TO PUBLIC",
        "ALTER DEFAULT PRIVILEGES IN SCHEMA main GRANT SELECT ON TABLES TO PUBLIC",
        "ALTER DEFAULT PRIVILEGES IN SCHEMA main GRANT USAGE ON SEQUENCES TO PUBLIC",
        "ALTER DEFAULT PRIVILEGES IN SCHEMA main GRANT EXECUTE ON FUNCTIONS TO PUBLIC",
        "ALTER DEFAULT PRIVILEGES GRANT SELECT ON TABLES TO PUBLIC",
        "GRANT SELECT ON main.principals TO PUBLIC",
        "GRANT UPDATE(status) ON main.principals TO PUBLIC",
        "GRANT USAGE ON SEQUENCE main.oidc_authorization_flows_flow_sequence_seq TO PUBLIC",
        "GRANT EXECUTE ON FUNCTION main.value_digest(text) TO PUBLIC",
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
        "UPDATE main.schema_migrations SET checksum=repeat('0',64) WHERE version LIKE '001%'",
        "UPDATE main.schema_migrations SET operation_id='00000000-0000-0000-0000-000000000000' WHERE version LIKE '001%'",
        "UPDATE main.schema_migrations SET version='unknown' WHERE version LIKE '001%'",
        "DELETE FROM main.schema_migrations WHERE version LIKE '001%'",
        "UPDATE main.schema_migrations SET checksum=repeat('0',64) WHERE version LIKE '002%'",
        "DELETE FROM main.schema_migrations WHERE version LIKE '002%'",
        "INSERT INTO main.schema_migrations(version,checksum,catalog_digest,operation_id)
         SELECT '002_future',checksum,catalog_digest,gen_random_uuid() FROM main.schema_migrations LIMIT 1",
    ] {
        let tx = driver.begin(Class::Offline).await.unwrap();
        tx.batch_execute(sql).await.unwrap();
        assert!(matches!(
            check_ledger(&tx).await,
            Err(SchemaError::Incompatible | SchemaError::Incomplete)
        ));
        tx.rollback().await.unwrap();
    }
    for table in [
        "access_key_snapshot_sequence",
        "policy_revisions",
        "imported_catalog_revision",
        "request_snapshot_revision",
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
    let row = tx.query_typed_one(
        "SELECT resource_id FROM main.resources WHERE resource_type='git_repository' AND selector_kind='exact'
         AND main.value_digest(selector_value)=main.value_digest($1) AND selector_value=$1",
        &[(&selector,Type::TEXT)]
    ).await.unwrap();
    assert_eq!(row.get::<_, String>(0), "one");
    tx.batch_execute(
        "INSERT INTO main.imported_services(service,definition_json,status,version,execution_version,created_at,created_by,updated_at,updated_by)
             VALUES ('service','{}','draft',1,1,'t','admin','t','admin')"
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

#[tokio::test]
async fn prepared_default_privileges_admit_a_service_role_without_ddl_rights() {
    let (db, owner, approval) = empty().await;
    let tx = owner.begin(Class::Offline).await.unwrap();
    tx.batch_execute(
        "CREATE SCHEMA main;
         GRANT USAGE ON SCHEMA main TO broker_service;
         ALTER DEFAULT PRIVILEGES IN SCHEMA main GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO broker_service;
         ALTER DEFAULT PRIVILEGES IN SCHEMA main GRANT USAGE, SELECT ON SEQUENCES TO broker_service;
         ALTER DEFAULT PRIVILEGES IN SCHEMA main GRANT EXECUTE ON FUNCTIONS TO broker_service",
    ).await.unwrap();
    tx.commit().await.unwrap();
    let info = initialize(&owner, &approval).await.unwrap();
    let mut config = db.config().clone();
    config.user = "broker_service".into();
    let service = Driver::new(&config);
    assert_eq!(verify(&service).await.unwrap(), info);
    let tx = service.begin(Class::Offline).await.unwrap();
    let rights = tx
        .query_typed_one(
            "SELECT current_user='broker_service' AND NOT has_schema_privilege('main','CREATE')
            AND NOT has_table_privilege('main.principals','TRUNCATE')
            AND has_sequence_privilege('main.oidc_authorization_flows_flow_sequence_seq','USAGE')
            AND has_function_privilege('main.new_incarnation()','EXECUTE')",
            &[],
        )
        .await
        .unwrap();
    assert!(rights.get::<_, bool>(0));
    tx.batch_execute(
        "INSERT INTO main.principals(principal_id,kind,status,created_at,updated_at,created_by)
         VALUES ('actor','user','active','t','t','admin')",
    )
    .await
    .unwrap();
    integrity(&tx).await.unwrap();
    // Inserting a user also inserts its identity access gate and token inventory row.
    assert_eq!(current_revision(&tx).await.unwrap().0, 3);
    rejected(&tx, "CREATE TABLE main.accidental(id bigint)", "42501").await;
    rejected(&tx, "DROP TABLE main.broker_mutation", "42501").await;
    tx.commit().await.unwrap();
    assert_eq!(verify(&service).await.unwrap(), info);
    let tx = owner.begin(Class::Offline).await.unwrap();
    tx.batch_execute("GRANT EXECUTE ON FUNCTION main.new_incarnation() TO PUBLIC")
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(matches!(verify(&service).await, Err(SchemaError::Drift)));
}

#[tokio::test]
async fn enrollment_rejects_binding_an_enrolled_principal_on_insert_and_update() {
    let (_db, driver, approval) = empty().await;
    initialize(&driver, &approval).await.unwrap();
    let tx = driver.begin(Class::Offline).await.unwrap();
    tx.batch_execute(
        "INSERT INTO main.principals(principal_id,kind,status,created_at,updated_at,created_by)
         VALUES ('alice','user','active','t','t','admin'),('bob','user','active','t','t','admin');
         INSERT INTO main.pending_microsoft_enrollments
             (enrollment_id,principal_id,tenant_id,match_email,revision,created_at,updated_at,created_by,updated_by)
         VALUES ('pending','alice','t','a@example.test',1,'t','t','admin','admin')",
    ).await.unwrap();
    let login = "INSERT INTO main.principal_login_methods
             (login_method_id,principal_id,method,external_provider,external_subject,status,
              created_at,updated_at,created_by,updated_by)
         VALUES ('oidc','alice','oidc','microsoft','subject','active','t','t','admin','admin')";
    rejected(&tx, login, "23514").await;
    tx.batch_execute(&login.replace("'alice'", "'bob'"))
        .await
        .unwrap();
    rejected(
        &tx,
        "UPDATE main.principal_login_methods SET principal_id='alice'",
        "23514",
    )
    .await;
    rejected(
        &tx,
        "UPDATE main.principals SET kind='system' WHERE principal_id='alice'",
        "23514",
    )
    .await;
    integrity(&tx).await.unwrap();
    tx.rollback().await.unwrap();
}

#[tokio::test]
async fn integrity_detects_origin_or_username_conflicts_and_regressed_counters() {
    let (_db, driver, approval) = empty().await;
    initialize(&driver, &approval).await.unwrap();
    for invalid in [
        "DELETE FROM main.account_usernames WHERE principal_id='robot';
         INSERT INTO main.account_usernames(account_username,principal_id,holder_kind,incarnation,
                  origin,assigned_at,assigned_by)
         VALUES('robot','alice','user','inc','administrator','t','admin')",
        "INSERT INTO main.access_keys(key_id,key_hash,principal_id,name,origin,username_incarnation,created_at,created_by)
          VALUES('ak_1',repeat('x',43),'robot','test','administrator','inc','t','admin');
         INSERT INTO main.access_key_type_links(key_id,access_key_type,access_key_type_order) VALUES('ak_1','test',0);
         UPDATE main.principals SET kind='system' WHERE principal_id='robot'",
        "INSERT INTO main.oidc_subject_flow_watermarks VALUES(repeat('a',82),1,'t')",
        "INSERT INTO main.application_authorization_requests
          (request_sequence,request_hash,application_id,client_id,client_type,encrypted_payload,encryption_nonce,created_at,expires_at)
          VALUES(5,decode(repeat('00',32),'hex'),'app','id','public',decode(repeat('a1',32),'hex'),
                 decode(repeat('00',12),'hex'),'t1','t2')",
    ] {
        let tx = driver.begin(Class::Offline).await.unwrap();
        tx.batch_execute("INSERT INTO main.principals(principal_id,kind,status,created_at,updated_at,created_by)
                VALUES ('alice','user','active','t','t','admin'),('robot','service_account','active','t','t','admin')").await.unwrap();
        integrity(&tx).await.unwrap();
        tx.batch_execute(invalid).await.unwrap();
        assert!(matches!(integrity(&tx).await,Err(SchemaError::Integrity)),"{invalid}");
        tx.rollback().await.unwrap();
    }
}

#[tokio::test]
async fn lost_final_commit_reply_requires_an_exact_ordered_readback() {
    use crate::postgresql::driver::FaultRelay;
    use std::time::Duration;
    use tokio::time::Instant;

    async fn replace_current(tx: &Transaction) -> SchemaInfo {
        tx.batch_execute("DELETE FROM main.schema_migrations WHERE version LIKE '002%'")
            .await
            .unwrap();
        Ledger::read(tx)
            .await
            .unwrap()
            .baseline
            .install_current(tx)
            .await
            .unwrap()
    }

    let (db, owner, approval) = empty().await;
    let initial = initialize(&owner, &approval).await.unwrap();
    // A permit lost at the commit boundary must roll back the seal and
    // leave the last known complete operation untouched.
    let tx = owner.begin(Class::Offline).await.unwrap();
    let candidate = replace_current(&tx).await;
    assert!(
        commit(tx, &owner, &approval, 0, candidate, || false)
            .await
            .is_err()
    );
    assert_eq!(verify(&owner).await.unwrap(), initial);

    for variant in ["exact", "operation", "generation", "deployment"] {
        let route = FaultRelay::new(&db).await;
        let tx = route
            .driver
            .begin_until(Class::Offline, Instant::now() + Duration::from_secs(2))
            .await
            .unwrap();
        let term = ownership::claim(&tx, Uuid::new_v4(), "offline-import")
            .await
            .unwrap()
            .unwrap();
        let actual = replace_current(&tx).await;
        ownership::surrender(&tx, term).await.unwrap();
        let mut expected = actual.clone();
        let mut deployment = approval.clone();
        let mut generation = term.generation;
        match variant {
            "operation" => expected.operation_id = Uuid::new_v4(),
            "generation" => generation += 1,
            "deployment" => deployment.deployment_id = Uuid::new_v4(),
            _ => (),
        }
        route.lose_commit_reply();
        let settled = commit(tx, &route.driver, &deployment, generation, expected, || {
            true
        })
        .await;
        if variant == "exact" {
            assert_eq!(settled.unwrap(), actual);
        } else {
            assert!(
                matches!(settled, Err(SchemaError::Unconfirmed)),
                "{variant}"
            );
        }
        assert_eq!(verify(&owner).await.unwrap(), actual);
    }
}

#[tokio::test]
async fn application_identity_and_private_key_links_cannot_be_redirected() {
    let (_db, driver, approval) = empty().await;
    initialize(&driver, &approval).await.unwrap();
    let tx = driver.begin(Class::Offline).await.unwrap();
    tx.batch_execute(
        "INSERT INTO main.principals(principal_id,kind,status,created_at,updated_at,created_by)
           VALUES ('alice','user','active','t','t','admin'),
                  ('robot','service_account','active','t','t','admin');
         INSERT INTO main.application_access
             (access_id,principal_id,application_id,enabled,read_only,version,created_at,connected_at,
              updated_at,updated_by)
           VALUES ('id','alice','runner',1,0,1,'t','t','t','alice');
         INSERT INTO main.access_keys
             (key_id,key_hash,principal_id,name,origin,username_incarnation,created_at,created_by,
              application_access_id,broker_tools_fingerprint)
           VALUES ('ak_app',repeat('b',43),'alice','runner','application','inc','t','alice',
                   'removed-access','sha256:'||repeat('a',64));"
    ).await.unwrap();
    for statement in [
        "INSERT INTO main.application_access
             (access_id,principal_id,application_id,enabled,read_only,version,created_at,connected_at,
              updated_at,updated_by)
           VALUES ('service','robot','runner',1,0,1,'t','t','t','admin')",
        "UPDATE main.application_access SET application_id='other'",
        "UPDATE main.access_keys SET application_access_id=NULL",
        "UPDATE main.access_keys SET application_access_id='other'",
        "UPDATE main.access_keys SET broker_tools_fingerprint=NULL",
        "UPDATE main.access_keys SET broker_tools_fingerprint='changed'",
        "INSERT INTO main.access_keys
             (key_id,key_hash,principal_id,name,origin,username_incarnation,created_at,created_by,
              broker_tools_fingerprint)
           VALUES ('ak_invalid',repeat('d',43),'alice','test','administrator','inc','t','admin',
                   'sha256:'||repeat('d',64))",
    ]{
        rejected(&tx,statement,"23514").await;
    }
    rejected(
        &tx,
        "INSERT INTO main.access_keys
             (key_id,key_hash,principal_id,name,origin,username_incarnation,created_at,created_by,
              broker_tools_fingerprint)
           VALUES ('ak_duplicate',repeat('c',43),'alice','runner','application','inc','t','alice',
                   'sha256:'||repeat('a',64))",
        "23505",
    )
    .await;
    integrity(&tx).await.unwrap();
    tx.rollback().await.unwrap();
}

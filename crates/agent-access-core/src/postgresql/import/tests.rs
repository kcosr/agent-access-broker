mod access;
mod grants;
mod material;

use std::fs;

use rusqlite::Connection;
use tempfile::TempDir;

use super::*;
use crate::postgresql::{
    deployment::LocalDeployment, driver::Class, schema, test_support::Database,
};

struct Backup {
    _root: TempDir,
    path: PathBuf,
}

impl Backup {
    fn new() -> Self {
        let root = TempDir::new().unwrap();
        let path = root.path().join("source.sqlite");
        create_test_source(&path);
        Self { _root: root, path }
    }

    fn change(&self, sql: &str) {
        Connection::open(&self.path)
            .unwrap()
            .execute_batch(sql)
            .unwrap();
    }
}

#[tokio::test]
async fn source_preflight_never_repairs_or_displays_nul_bearing_text() {
    let copy = Backup::new();
    copy.change(
        "INSERT INTO principals(principal_id,kind,status,external_subject,created_at,updated_at,created_by)
         VALUES ('private-principal','user','active','private'||char(0)||'subject','t','t','admin');
         INSERT INTO rights(right_id,principal_id,right_name,created_by,created_at,reason)
         VALUES ('private-right','private-principal','read','admin','t','private'||char(0)||'reason')"
    );
    let before = fs::read(&copy.path).unwrap();
    let error = verify_source(copy.path.clone(), None).await.unwrap_err();
    assert!(!error.to_string().contains("private"));
    assert!(!format!("{error:?}").contains("private"));
    let ImportError::Rows(issues) = error else {
        panic!("{error}")
    };
    assert_eq!(issues.0.len(), 2);
    for (table, column) in [("principals", "external_subject"), ("rights", "reason")] {
        assert!(issues.0.iter().any(|issue| issue.table == table
            && issue.column == column
            && issue.count == 1
            && issue.first_row == 1
            && issue.kind == IssueKind::Nul));
    }
    assert_eq!(fs::read(&copy.path).unwrap(), before);
}

const ALICE: &str =
    "INSERT INTO principals(principal_id,kind,status,created_at,updated_at,created_by)
      VALUES ('alice','user','active','2026-10-13T00:00:00.123456789Z',
              '2026-10-13T00:00:00+00:00','admin')";

// Frozen 808326b stored-credential vector. Never regenerate it with the
// implementation under test. Imported ciphertext must authenticate as-is.
const JIRA: &str = r#"
    INSERT INTO credentials
        (credential_id, owner_principal_id, owner_kind, service, name, profile,
         credential_kind, metadata_json, secret_backend, secret_ref, material_version,
         status, created_at, updated_at, created_by, updated_by, verification_status)
    VALUES ('1f5455b1-7a4d-485d-9f44-764a44e0e986','alice','user','jira','default',
            'jira-cloud-api-token','basic_api_token','{"displayName":"Golden jira"}',
            'sqlite_encrypted','sqlite:804ab3da-42ba-4b0b-8144-16289ad01822',
            '04bd9663-c38d-4ed3-8af0-3ad5cdd521b8','active',
            '2026-10-13T00:00:00Z','2026-10-13T00:00:00Z','admin','admin','not_verified');
    INSERT INTO credential_secret_material
        (secret_ref, credential_id, backend,secret_ciphertext,secret_nonce,key_id,created_at,updated_at)
    VALUES ('sqlite:804ab3da-42ba-4b0b-8144-16289ad01822','1f5455b1-7a4d-485d-9f44-764a44e0e986',
            'sqlite_encrypted',
            X'cc4adac920f93242c9a1e1dbf7ec3226fc67220a56737606ee4d2a31315be67a1ef7297d7233ed0614f9282a29500765065578a7d04ab841b60006e1747fe41284d592235afba21ff237aa6dfd4b6e05e61ddcce',
            X'33c2e817be12209e69112325','k1','2026-10-13T00:00:00Z','2026-10-13T00:00:00Z')
"#;

fn ring(byte: u8) -> CredentialKeyRing {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

    let temp = TempDir::new().unwrap();
    let path = temp.path().join("k1");
    fs::write(&path, URL_SAFE_NO_PAD.encode([byte; 32])).unwrap();
    CredentialKeyRing::load(&crate::CredentialEncryptionConfig {
        active_key: "k1".into(),
        keys: vec![crate::CredentialEncryptionKeyConfig {
            id: "k1".into(),
            provider: "file".into(),
            env: None,
            path: Some(path.display().to_string()),
        }],
    })
    .unwrap()
}

async fn empty() -> (Database, Driver, DeploymentApproval) {
    let db = Database::new().await;
    let driver = Driver::new(db.config());
    let deployment = DeploymentApproval::initial(&LocalDeployment::fixture()).unwrap();
    (db, driver, deployment)
}

#[tokio::test]
async fn verified_import_preserves_exact_rows_across_pages_and_surviving_high_water() {
    let copy = Backup::new();
    copy.change(ALICE);
    copy.change(JIRA);
    imported_service(&copy);
    copy.change(r#"
        UPDATE credentials SET metadata_json='{ "displayName":"Golden jira", "expiresAt":"2027-01-08T12:00:00.123456789+05:30" }';
        UPDATE principal_identity_access SET incarnation='existing-incarnation',paused=1,version=31;
        UPDATE principal_identity_tokens SET revision=19,enabled=0;
        UPDATE access_key_snapshot_sequence SET stream_id='00112233445566778899aabbccddeeff',generation=X'ffffffffffffffff';
        UPDATE imported_catalog_revision SET revision=39;
        UPDATE policy_revisions SET generation=101;
        INSERT INTO broker_tokens(token_id,token_hash,principal_id,name,token_class,scopes_json,created_at,created_by)
            VALUES ('token','dummy','alice','test','agent_invoke','[ "a\u0000b", "É" ]','t','admin');
        WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<259)
        INSERT INTO groups(group_id,status,created_at,created_by,updated_at,updated_by)
            SELECT (CASE x%3 WHEN 0 THEN 'a' WHEN 1 THEN 'Z' ELSE 'é' END)||x,
                   'active','t','admin','t','admin' FROM n;
        INSERT INTO principal_groups(principal_id,group_id,created_at,created_by)
            SELECT 'alice',group_id,'t','admin' FROM groups;
        INSERT INTO oidc_authorization_flows
          (flow_sequence,state_hash,browser_binding_hash,provider_generation,encrypted_payload,
           encryption_nonce,return_path,created_at,expires_at)
          VALUES (9007199254740993,zeroblob(32),zeroblob(32),1,zeroblob(32),zeroblob(12),'/','t1','t2');
        DELETE FROM oidc_authorization_flows;
        INSERT INTO application_authorization_requests
          (request_sequence,request_hash,application_id,client_id,client_type,encrypted_payload,
           encryption_nonce,created_at,expires_at)
          VALUES (9007199254740994,zeroblob(32),'app','id','public',zeroblob(32),zeroblob(12),'t1','t2');
        DELETE FROM application_authorization_requests;
    "#);
    let before = fs::read(&copy.path).unwrap();
    let expected = verify_source(copy.path.clone(), Some(ring(7)))
        .await
        .unwrap();
    assert_eq!(expected.tables.len(), 54);
    assert!(expected.schema.is_none());
    assert_eq!(
        expected.counters,
        Counters {
            flow: 9007199254740993,
            request: 9007199254740994
        }
    );
    assert_eq!(expected.rows, 531);
    let (_db, driver, approval) = empty().await;
    for wrong in [None, Some(ring(8))] {
        let error = import_sqlite(&driver, &approval, copy.path.clone(), wrong)
            .await
            .unwrap_err();
        assert!(matches!(error, ImportError::Material));
        assert!(matches!(
            schema::verify(&driver).await,
            Err(SchemaError::Incomplete)
        ));
    }
    let report = import_sqlite(&driver, &approval, copy.path.clone(), Some(ring(7)))
        .await
        .unwrap();
    assert_eq!(fs::read(&copy.path).unwrap(), before);
    assert!(expected.tables == report.tables);
    assert_eq!(
        report.schema.unwrap(),
        schema::verify(&driver).await.unwrap()
    );
    let tx = driver.begin(Class::Snapshot).await.unwrap();
    let valid = tx.query_typed_one(
        "SELECT (SELECT holder_id IS NULL AND generation=1 FROM main.broker_ownership)
              AND (SELECT count(*)=2 FROM main.schema_migrations)
              AND (SELECT version=8 AND execution_version=8 FROM main.imported_services WHERE service='inventory')
              AND (SELECT revision=39 FROM main.imported_catalog_revision)
              AND (SELECT revision=0 AND tag IS NOT NULL
                      AND identities_revision=0 AND attested_revision=0 AND oauth_revision=0
                      AND imports_revision=0 AND resources_revision=0
                      AND credentials_revision=0 AND limits_revision=0
                     FROM main.request_snapshot_revision)
              AND (SELECT last_value=9007199254740994 AND NOT is_called FROM main.oidc_authorization_flows_flow_sequence_seq)
              AND (SELECT last_value=9007199254740995 AND NOT is_called FROM main.application_authorization_requests_request_sequence_seq)
              AND (SELECT generation=decode('ffffffffffffffff','hex') FROM main.access_key_snapshot_sequence)
              AND (SELECT incarnation='existing-incarnation' AND paused=1 AND version=31 FROM main.principal_identity_access)
              AND (SELECT revision=19 AND enabled=0 FROM main.principal_identity_tokens)
              AND (SELECT created_at='2026-10-13T00:00:00.123456789Z' AND updated_at='2026-10-13T00:00:00+00:00'
                   FROM main.principals)
              AND (SELECT count(*)=259 FROM main.principal_groups)
              AND (SELECT scopes_json='[ \"a\\u0000b\", \"É\" ]' FROM main.broker_tokens)
              AND (SELECT encode(secret_nonce,'hex')='33c2e817be12209e69112325' FROM main.credential_secret_material)",
        &[]
    ).await.unwrap();
    assert!(valid.get::<_, bool>(0));
    tx.commit().await.unwrap();
    assert!(matches!(
        import_sqlite(&driver, &approval, copy.path.clone(), Some(ring(7))).await,
        Err(ImportError::Schema(SchemaError::Nonempty))
    ));
}

#[test]
fn source_field_diagnostics_cover_every_incompatible_cell_and_no_values() {
    let copy = Backup::new();
    copy.change(ALICE);
    copy.change(
        "UPDATE principals SET display_name=CAST(X'c080' AS TEXT),email=X'7fff';
         INSERT INTO rights(right_id,principal_id,right_name,resource_scope_json,created_by,created_at)
         VALUES (NULL,'alice','read','{secret','admin','t'),('other','alice','write','[','admin','t'),
                ('overflow','alice','read','1e900','admin','t'),
                ('surrogate','alice','read','\"\\ud800\"','admin','t')"
    );
    let Err(ImportError::Rows(issues)) = Source::prepare(&copy.path, None) else {
        panic!("invalid source admitted")
    };
    assert_eq!(issues.0.len(), 4);
    for (column, kind, count) in [
        ("display_name", IssueKind::Utf8, 1),
        ("email", IssueKind::Storage, 1),
        ("right_id", IssueKind::Null, 1),
        ("resource_scope_json", IssueKind::Json, 4),
    ] {
        assert!(
            issues
                .0
                .iter()
                .any(|i| i.column == column && i.kind == kind && i.count == count)
        );
    }
    assert!(!issues.to_string().contains("secret"));
}

#[test]
fn source_refuses_older_newer_reordered_or_modified_schema_without_upgrading() {
    let copy = Backup::new();
    let db = Connection::open(&copy.path).unwrap();
    for sql in [
        "DELETE FROM schema_migrations WHERE version >= '037'",
        "DELETE FROM schema_migrations WHERE version >= '041'",
        "DELETE FROM schema_migrations WHERE version >= '042'",
        "DELETE FROM schema_migrations WHERE version >= '043'",
        "DELETE FROM schema_migrations WHERE version >= '044'",
        "DELETE FROM schema_migrations WHERE version >= '045'",
        "DELETE FROM schema_migrations WHERE version LIKE '046_%'",
        "DELETE FROM schema_migrations WHERE version LIKE '033_%'",
        "INSERT INTO schema_migrations VALUES('047_unknown','future','now')",
        "UPDATE schema_migrations SET checksum='invalid' WHERE version LIKE '014_%'",
        "UPDATE schema_migrations SET applied_at=char(0) WHERE version LIKE '023_%'",
        "UPDATE schema_migrations SET version=NULL WHERE version LIKE '043_%'",
        "DROP TRIGGER principal_identity_access_on_user_create",
        "DROP INDEX imported_actions_live_source",
        "CREATE TABLE unexpected(what TEXT)",
        "ALTER TABLE principals ADD COLUMN unexpected TEXT",
    ] {
        let variant = Backup::new();
        variant.change(sql);
        let before = fs::read(&variant.path).unwrap();
        assert!(
            matches!(
                Source::prepare(&variant.path, None),
                Err(ImportError::Format)
            ),
            "{sql}"
        );
        assert!(fs::read(&variant.path).unwrap() == before);
    }
    // On a complete, empty source no key is necessary. Neither allocation
    // high-water may be invented when there is no evidence of prior use.
    db.execute_batch("DELETE FROM sqlite_sequence").unwrap();
    let valid = Source::prepare(&copy.path, None).unwrap();
    assert_eq!(valid.plan.report.rows, 3);
    assert_eq!(
        valid.plan.report.counters,
        Counters {
            flow: 0,
            request: 0
        }
    );
}

#[test]
fn source_rejects_regressed_exhausted_or_ambiguous_allocators() {
    for sql in [
        "INSERT INTO sqlite_sequence VALUES('oidc_authorization_flows',9223372036854775807)",
        "INSERT INTO sqlite_sequence VALUES('application_authorization_requests',-1)",
        "INSERT INTO sqlite_sequence VALUES('application_authorization_requests','4')",
        "INSERT INTO sqlite_sequence VALUES('application_authorization_requests',4.5)",
        "INSERT INTO sqlite_sequence VALUES('oidc_authorization_flows',1),('oidc_authorization_flows',1)",
        "INSERT INTO sqlite_sequence VALUES('unexpected',2)",
        "INSERT INTO oidc_subject_flow_watermarks VALUES(printf('%082d',1),7,'t')",
        "INSERT INTO sqlite_sequence VALUES('oidc_authorization_flows',6);
         INSERT INTO oidc_subject_flow_watermarks VALUES(printf('%082d',1),7,'t')",
        "INSERT INTO application_authorization_requests
          (request_sequence,request_hash,application_id,client_id,client_type,encrypted_payload,
           encryption_nonce,created_at,expires_at)
          VALUES (15,zeroblob(32),'app','id','public',zeroblob(32),zeroblob(12),'t1','t2');
         UPDATE sqlite_sequence SET seq=14",
    ] {
        let copy = Backup::new();
        copy.change("DELETE FROM sqlite_sequence");
        copy.change(sql);
        assert!(
            matches!(
                Source::prepare(&copy.path, None),
                Err(ImportError::Sequence)
            ),
            "{sql}"
        );
    }
}

#[test]
fn source_refuses_missing_gates_invalid_contexts_or_broken_links() {
    for sql in [
        "INSERT INTO principals(principal_id,kind,status,created_at,updated_at,created_by)
          VALUES('robot','service_account','active','t','t','admin');
         DELETE FROM account_usernames WHERE principal_id='robot';
         INSERT INTO account_usernames(account_username,principal_id,holder_kind,incarnation,
                  origin,assigned_at,assigned_by)
         VALUES('robot','alice','user','inc','administrator','t','admin')",
        "INSERT INTO principals(principal_id,kind,status,created_at,updated_at,created_by)
          VALUES('robot','service_account','active','t','t','admin');
         INSERT INTO access_keys(key_id,key_hash,principal_id,name,origin,username_incarnation,created_at,created_by)
          VALUES('ak_1',printf('%043d',1),'robot','test','administrator','inc','t','admin');
         INSERT INTO access_key_type_links(key_id,access_key_type,access_key_type_order) VALUES('ak_1','test',0);
         UPDATE principals SET kind='system' WHERE principal_id='robot'",
        "DELETE FROM principal_identity_access",
        "DELETE FROM principal_identity_tokens",
        "UPDATE principals SET agent_token_issuance='read_only'",
        "INSERT INTO principal_agent_token_issuance_contexts VALUES('alice','read')",
        "DELETE FROM policy_revisions",
        "DELETE FROM imported_catalog_revision",
        "DELETE FROM access_key_snapshot_sequence",
        "PRAGMA foreign_keys=OFF; INSERT INTO principal_groups VALUES('alice','missing','t','admin')",
        "INSERT INTO application_authorization_requests
          (request_hash,application_id,client_id,client_type,encrypted_payload,encryption_nonce,created_at,expires_at)
          VALUES (zeroblob(32),'app','id','public',zeroblob(1),zeroblob(12),'t1','t2')",
        "INSERT INTO broker_tokens(token_id,token_hash,principal_id,name,token_class,scopes_json,
                                   created_at,created_by,application_access_id)
            VALUES ('token','dummy','alice','test','admin','[]','t','admin','missing')",
    ] {
        let copy = Backup::new();
        copy.change(ALICE);
        copy.change(sql);
        assert!(matches!(Source::prepare(&copy.path,None),Err(ImportError::Integrity)),"{sql}");
    }
}

#[test]
fn frozen_credential_import_preserves_old_dates_and_rejects_a_never_declaration() {
    let copy = Backup::new();
    copy.change(ALICE);
    copy.change(JIRA);
    let keys = ring(7);
    for metadata in [
        "{}",
        r#"{"expiresAt":null}"#,
        r#"{"expiresAt":"2027-01-08T12:00:00.123456789+05:30"}"#,
        r#"{"expiresAt":false}"#,
        r#"{"expiresAt":42}"#,
        r#"{"source":{"neverExpires":true}}"#,
    ] {
        copy.change(&format!(
            "UPDATE credentials SET metadata_json='{metadata}'"
        ));
        Source::prepare(&copy.path, Some(&keys)).unwrap();
    }
    for (status, value) in [
        ("active", "true"),
        ("active", "null"),
        ("disabled", "false"),
    ] {
        copy.change(&format!(
            r#"UPDATE credentials SET status='{status}',metadata_json='{{"neverExpires":{value}}}'"#
        ));
        assert!(matches!(
            Source::prepare(&copy.path, Some(&keys)),
            Err(ImportError::Integrity)
        ));
    }
}

#[test]
fn source_rejects_authentication_failure_for_retained_material() {
    let copy = Backup::new();
    copy.change(ALICE);
    copy.change(JIRA);
    copy.change("UPDATE credentials SET service='other'");
    assert!(matches!(
        Source::prepare(&copy.path, Some(&ring(7))),
        Err(ImportError::Material)
    ));
    copy.change("UPDATE credentials SET service='jira'; UPDATE credential_secret_material SET secret_ciphertext=zeroblob(128)");
    assert!(matches!(
        Source::prepare(&copy.path, Some(&ring(7))),
        Err(ImportError::Material)
    ));
    copy.change("DELETE FROM credential_secret_material");
    assert!(matches!(
        Source::prepare(&copy.path, Some(&ring(7))),
        Err(ImportError::Integrity)
    ));
}

#[cfg(unix)]
#[test]
fn source_rejects_links_and_missing_files() {
    let copy = Backup::new();
    let link = copy.path.with_extension("link");
    assert!(matches!(
        Source::prepare(&link, None),
        Err(ImportError::Open)
    ));
    assert!(!link.exists());
    std::os::unix::fs::symlink(&copy.path, &link).unwrap();
    assert!(matches!(
        Source::prepare(&link, None),
        Err(ImportError::Open)
    ));
    fs::remove_file(&link).unwrap();
    fs::hard_link(&copy.path, &link).unwrap();
    assert!(matches!(
        Source::prepare(&copy.path, None),
        Err(ImportError::Open)
    ));
    fs::remove_file(&link).unwrap();
    let wal = copy.path.with_extension("sqlite-wal");
    std::os::unix::fs::symlink(&copy.path, &wal).unwrap();
    assert!(matches!(
        Source::prepare(&copy.path, None),
        Err(ImportError::Open)
    ));
}

#[tokio::test]
async fn unverified_targets_are_ineligible_and_never_resumed() {
    let (_db, driver, approval) = empty().await;
    let copy = Backup::new();
    let source = Source::prepare(&copy.path, None).unwrap();
    let plan = Arc::clone(&source.plan);
    let target = target::Target::start(&driver, &approval).await.unwrap();
    assert!(matches!(
        schema::verify(&driver).await,
        Err(SchemaError::Incomplete)
    ));
    assert!(matches!(
        schema::initialize(&driver, &approval).await,
        Err(SchemaError::Nonempty)
    ));
    let (sender, mut receiver) = mpsc::channel(1);
    let reader = spawn_blocking(move || source.stream(sender));
    while let Some(batch) = receiver.recv().await {
        target.write(batch).await.unwrap();
    }
    reader.await.unwrap().unwrap();
    // Simulate an altered page, even though the row still satisfies all
    // constraints and its count is unchanged.
    let tx = driver.begin(Class::Offline).await.unwrap();
    tx.batch_execute("UPDATE main.policy_revisions SET generation=11")
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(
        matches!(target.finish(&plan).await,Err(ImportError::Mismatch(name)) if name=="policy_revisions")
    );
    assert!(matches!(
        schema::verify(&driver).await,
        Err(SchemaError::Incomplete)
    ));
    assert!(matches!(
        schema::migrate(&driver, approval.deployment_id).await,
        Err(SchemaError::Incomplete)
    ));
    assert!(matches!(
        import_sqlite(&driver, &approval, copy.path.clone(), None).await,
        Err(ImportError::Schema(SchemaError::Nonempty))
    ));
    let tx = driver.begin(Class::Snapshot).await.unwrap();
    let row = tx
        .query_typed_one(
            "SELECT generation=11 AND NOT EXISTS(SELECT FROM main.schema_migrations)
         FROM main.policy_revisions",
            &[],
        )
        .await
        .unwrap();
    assert!(row.get::<_, bool>(0));
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn server_index_limit_refuses_a_page_without_logging_values_or_admitting_the_target() {
    let copy = Backup::new();
    copy.change(
        "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<129)
         INSERT INTO groups(group_id,status,created_at,created_by,updated_at,updated_by)
            SELECT 'a'||x,'active','t','admin','t','admin' FROM n;
         INSERT INTO groups(group_id,status,created_at,created_by,updated_at,updated_by)
            VALUES ('zz-private-'||hex(randomblob(16384)), 'active','t','admin','t','admin');",
    );
    let before = fs::read(&copy.path).unwrap();
    let (_db, driver, approval) = empty().await;
    let error = import_sqlite(&driver, &approval, copy.path.clone(), None)
        .await
        .unwrap_err();
    assert!(!format!("{error:?} {error}").contains("zz-private-"));
    assert!(
        matches!(error, ImportError::RejectedPage { ref table, first:129,last:130 } if table=="groups"),
        "{error}"
    );
    assert!(matches!(
        schema::verify(&driver).await,
        Err(SchemaError::Incomplete)
    ));
    assert_eq!(fs::read(&copy.path).unwrap(), before);
}

#[tokio::test]
async fn losing_the_import_term_stops_before_the_next_page() {
    let (_db, driver, approval) = empty().await;
    let copy = Backup::new();
    let source = Source::prepare(&copy.path, None).unwrap();
    let target = target::Target::start(&driver, &approval).await.unwrap();
    let tx = driver.begin(Class::Offline).await.unwrap();
    tx.batch_execute(
        "UPDATE main.broker_ownership SET holder_id=gen_random_uuid(),generation=generation+1",
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let (sender, mut receiver) = mpsc::channel(1);
    let reader = spawn_blocking(move || source.stream(sender));
    let page = receiver.recv().await.unwrap();
    drop(receiver);
    assert!(matches!(
        reader.await.unwrap(),
        Err(ImportError::Interrupted)
    ));
    assert!(matches!(
        target.write(page).await,
        Err(ImportError::Ownership)
    ));
    let tx = driver.begin(Class::Snapshot).await.unwrap();
    let row = tx
        .query_typed_one(
            "SELECT NOT EXISTS(SELECT FROM main.schema_migrations)
             AND NOT EXISTS(SELECT FROM main.policy_revisions)
             AND NOT EXISTS(SELECT FROM main.imported_catalog_revision)
             AND NOT EXISTS(SELECT FROM main.access_key_snapshot_sequence)",
            &[],
        )
        .await
        .unwrap();
    assert!(row.get::<_, bool>(0));
    tx.commit().await.unwrap();
}

#[test]
fn real_wal_requires_a_checkpointed_backup_without_mutating_any_files() {
    let copy = Backup::new();
    let writer = Connection::open(&copy.path).unwrap();
    writer
        .execute_batch("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;")
        .unwrap();
    writer.execute_batch(ALICE).unwrap();
    let wal = copy.path.with_extension("sqlite-wal");
    let shm = copy.path.with_extension("sqlite-shm");
    let bytes = || [&copy.path, &wal, &shm].map(|path| fs::read(path).unwrap());
    let before = bytes();
    assert!(!before[1].is_empty());
    assert!(matches!(
        Source::prepare(&copy.path, None),
        Err(ImportError::Unstable)
    ));
    assert!(before == bytes());
    drop(writer); // SQLite itself checkpoints the committed WAL on close.
    assert!(!wal.exists() && !shm.exists());
    let before = fs::read(&copy.path).unwrap();
    let source = Source::prepare(&copy.path, None).unwrap();
    assert_eq!(source.plan.report.rows, 6);
    drop(source);
    assert!(before == fs::read(&copy.path).unwrap());
    assert!(!wal.exists() && !shm.exists());

    for suffix in ["wal", "shm", "journal"] {
        let sidecar = copy.path.with_extension(format!("sqlite-{suffix}"));
        fs::write(&sidecar, b"fixture").unwrap();
        assert!(matches!(
            Source::prepare(&copy.path, None),
            Err(ImportError::Unstable)
        ));
        assert_eq!(fs::read(&sidecar).unwrap(), b"fixture");
        fs::remove_file(sidecar).unwrap();
    }
}

#[cfg(unix)]
#[test]
fn source_uri_escapes_path_and_holds_shared_lock_until_the_last_scan() {
    let copy = Backup::new();
    let name = copy
        .path
        .with_file_name("backup ?mode=rw#literal%00.sqlite");
    fs::rename(&copy.path, &name).unwrap();
    let writer = fs::File::open(&name).unwrap();
    writer.try_lock().unwrap();
    assert!(matches!(
        Source::prepare(&name, None),
        Err(ImportError::Unstable)
    ));
    writer.unlock().unwrap();

    let held = Source::prepare(&name, None).unwrap();
    assert!(writer.try_lock().is_err());
    // Simulate an uncooperative replacement between preflight and scanning.
    fs::rename(&name, &copy.path).unwrap();
    create_test_source(&name);
    let (sender, mut receiver) = mpsc::channel(1);
    assert!(matches!(held.stream(sender), Err(ImportError::Unstable)));
    assert!(receiver.blocking_recv().is_none());
    writer.try_lock().unwrap();
}

#[cfg(unix)]
#[test]
fn private_read_only_backup_is_valid_and_permission_errors_never_chmod() {
    use std::os::unix::fs::PermissionsExt;
    let copy = Backup::new();
    fs::set_permissions(&copy.path, fs::Permissions::from_mode(0o400)).unwrap();
    Source::prepare(&copy.path, None).unwrap();
    assert_eq!(
        fs::metadata(&copy.path).unwrap().permissions().mode() & 0o777,
        0o400
    );
    fs::set_permissions(&copy.path, fs::Permissions::from_mode(0o640)).unwrap();
    assert!(matches!(
        Source::prepare(&copy.path, None),
        Err(ImportError::Open)
    ));
    assert_eq!(
        fs::metadata(&copy.path).unwrap().permissions().mode() & 0o777,
        0o640
    );
}

fn imported_service(copy: &Backup) {
    use rusqlite::params;
    use sha2::{Digest, Sha256};
    let db = Connection::open(&copy.path).unwrap();
    let service = r#"{"service":"inventory","displayName":"Inventory","adapterKind":"mcp","endpoint":"https://example.test","executionBindings":[],"discovery":{"kind":"anonymous"}}"#;
    db.execute(
        "INSERT INTO imported_services(service,definition_json,status,version,created_at,created_by,updated_at,updated_by)
         VALUES('inventory',?1,'retired',8,'t','admin','u','admin')", [service]
    ).unwrap();
    let source = r#"{"toolName":"search"}"#;
    let definition = r#"{"action":"find","source":{"toolName":"search"},"description":"Find","inputSchema":{},"annotations":null,"readOnly":true}"#;
    let hash = |bytes: &[u8]| format!("{:x}", Sha256::digest(bytes));
    db.execute(
        "INSERT INTO imported_actions(service,action,source_json,definition_json,definition_hash,status,version)
         VALUES('inventory','find',?1,?2,?3,'retired',87)",
        params![source,definition,hash(definition.as_bytes())]
    ).unwrap();
    let routes = r#"{"version":1,"data":{}}"#;
    db.execute(
        "INSERT INTO imported_gateway_routes VALUES('inventory',?1,?2,15)",
        params![routes, hash(routes.as_bytes())],
    )
    .unwrap();
    let content = b"{\r\n    \"example\" : 42\r\n}";
    db.execute(
        "INSERT INTO imported_source_documents VALUES('inventory','original.json',?1,?2,?3)",
        params![content.len() as i64, hash(content), content.as_slice()],
    )
    .unwrap();
}

#[test]
fn retained_catalog_requires_valid_persisted_shapes_and_exact_hashes() {
    let copy = Backup::new();
    imported_service(&copy);
    Source::prepare(&copy.path, None).unwrap();
    for sql in [
        "UPDATE imported_actions SET definition_hash='wrong'",
        "UPDATE imported_actions SET source_json='{}'",
        "UPDATE imported_actions SET action='someone-else'",
        "UPDATE imported_services SET definition_json='{}'",
        "UPDATE imported_services SET accepted_metadata_json='[]'",
        "UPDATE imported_gateway_routes SET manifest_json='{}'",
        "UPDATE imported_source_documents SET filename='../file'",
        "UPDATE imported_source_documents SET content=zeroblob(byte_length)",
    ] {
        let variant = Backup::new();
        imported_service(&variant);
        variant.change(sql);
        assert!(
            matches!(
                Source::prepare(&variant.path, None),
                Err(ImportError::Integrity)
            ),
            "{sql}"
        );
    }
}

#[tokio::test]
async fn unexpected_postgresql_control_state_never_receives_a_seal() {
    let (_db, driver, approval) = empty().await;
    let copy = Backup::new();
    let source = Source::prepare(&copy.path, None).unwrap();
    let plan = Arc::clone(&source.plan);
    let target = target::Target::start(&driver, &approval).await.unwrap();
    let (sender, mut receiver) = mpsc::channel(1);
    let reader = spawn_blocking(move || source.stream(sender));
    while let Some(batch) = receiver.recv().await {
        target.write(batch).await.unwrap();
    }
    reader.await.unwrap().unwrap();
    let tx = driver.begin(Class::Offline).await.unwrap();
    tx.batch_execute(
        "INSERT INTO main.broker_mutation (singleton,holder_id,generation,operation_id)
        VALUES(true,gen_random_uuid(),1,gen_random_uuid())",
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert!(matches!(
        target.finish(&plan).await,
        Err(ImportError::Schema(SchemaError::Integrity))
    ));
    assert!(matches!(
        schema::verify(&driver).await,
        Err(SchemaError::Incomplete)
    ));
}

#[test]
fn formatting_changes_cannot_hide_different_quoted_values_in_the_backup() {
    for (replacement, valid) in [
        ("kind    text", true),
        ("kind TEXT", true),
        ("kind TEX T", false),
    ] {
        let copy = Backup::new();
        copy.change(&format!(
            "PRAGMA writable_schema=ON;
             UPDATE sqlite_schema SET sql=replace(sql,'kind TEXT','{replacement}')
             WHERE type='table' AND name='principals';
             PRAGMA writable_schema=OFF"
        ));
        assert_eq!(
            Source::prepare(&copy.path, None).is_ok(),
            valid,
            "{replacement}"
        );
    }
    for changed in ["'USER'", "'us er'"] {
        let copy = Backup::new();
        let db = Connection::open(&copy.path).unwrap();
        db.execute_batch("PRAGMA writable_schema=ON").unwrap();
        assert_eq!(
            db.execute(
                "UPDATE sqlite_schema SET sql=replace(sql,?1,?2)
                  WHERE type='table' AND name='principals'",
                ["'user'", changed]
            )
            .unwrap(),
            1
        );
        drop(db);
        assert!(matches!(
            Source::prepare(&copy.path, None),
            Err(ImportError::Format)
        ));
    }
}

/// A 046 backup with live and expired pre-fingerprint rows for the
/// end-to-end access-key resolution snapshot regression.
pub(crate) fn legacy_snapshot(path: &std::path::Path, raw: &str, expired: &str) {
    use chrono::{Duration, SecondsFormat, Utc};
    create_test_source(path);
    let id = "ak_legacy";
    let now = (Utc::now() - Duration::minutes(1)).to_rfc3339_opts(SecondsFormat::Secs, true);
    {
        let source = Connection::open(path).unwrap();
        source
            .execute(
                "INSERT INTO principals
             (principal_id, kind, status, created_at, updated_at, created_by, role,
              self_service_enabled, agent_token_issuance)
             VALUES ('robot','service_account','active',?1,?1,'admin','user',0,'disabled')",
                [&now],
            )
            .unwrap();
        source.execute_batch(
            "INSERT INTO principal_access_key_types VALUES('robot','batch','allow'),('robot','inference','allow')"
        ).unwrap();
        source.execute(
            "INSERT INTO access_keys(key_id,key_hash,principal_id,name,origin,username_incarnation,created_at,created_by)
             SELECT ?1,?2,'robot','test','administrator',incarnation,?3,'admin'
               FROM account_usernames WHERE principal_id='robot'",
            rusqlite::params![id,crate::test_token_hasher().hash(raw).unwrap(),now],
        ).unwrap();
        source.execute(
            "INSERT INTO access_keys(key_id,key_hash,principal_id,name,origin,username_incarnation,
                                     created_at,created_by,expires_at)
             SELECT 'ak_expired',?1,'robot','test','administrator',incarnation,?2,'admin',?3
               FROM account_usernames WHERE principal_id='robot'",
            rusqlite::params![crate::test_token_hasher().hash(expired).unwrap(),
                 (Utc::now()-Duration::hours(2)).to_rfc3339_opts(SecondsFormat::Secs,true),now],
        ).unwrap();
        source.execute_batch(
            "INSERT INTO access_key_type_links VALUES ('ak_expired','batch',0),('ak_legacy','inference',0)"
        ).unwrap();
    }
}

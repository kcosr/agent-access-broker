use super::*;
use crate::postgresql::test_support::{Database, test_client};

pub(crate) async fn fixture() -> (Database, AuditPostgresqlConfig, Uuid) {
    let db = Database::new().await;
    let mut config = AuditPostgresqlConfig::from(db.config());
    let id = Uuid::new_v4();
    init(&config, id).await.unwrap();
    test_client(db.config())
        .await
        .batch_execute(
            "GRANT USAGE ON SCHEMA broker_audit TO broker_service;
         GRANT SELECT ON broker_audit.schema_migrations, broker_audit.events TO broker_service;
         GRANT INSERT ON broker_audit.events TO broker_service",
        )
        .await
        .unwrap();
    config.user = "broker_service".into();
    (db, config, id)
}

#[test]
fn endpoint_has_no_managed_options_or_inline_credentials() {
    let base = "host='audit.example.test'\ndatabase='private'\nuser='service'\n";
    let cfg: AuditPostgresqlConfig = toml::from_str(base).unwrap();
    assert_eq!(cfg.port, 5432);
    cfg.validate(true).unwrap();
    for value in ["audit.example.test", "service", "private"] {
        assert!(!format!("{cfg:?}").contains(value));
    }
    for extra in [
        "password='secret'",
        "max_data_connections=50",
        "request_snapshot_poll_interval='2s'",
        "request_snapshot_refresh_interval='4m'",
        "request_snapshot_max_age='5m'",
        "policy_max_age='2m'",
        "store_id='not-an-endpoint-option'",
    ] {
        assert!(toml::from_str::<AuditPostgresqlConfig>(&format!("{base}{extra}")).is_err());
    }
    let plaintext: AuditPostgresqlConfig = toml::from_str(&format!("{base}tls='off'")).unwrap();
    plaintext.validate(false).unwrap();
    assert!(
        plaintext
            .validate(true)
            .unwrap_err()
            .errors()
            .iter()
            .any(|e| e.contains("audit.postgresql.tls"))
    );
}

#[tokio::test]
async fn ledger_identity_catalog_and_roles_are_checked_before_every_operation() {
    let (db, runtime, id) = fixture().await;
    let owner = AuditPostgresqlConfig::from(db.config());
    verify(&runtime, id).await.unwrap();
    verify(&owner, id).await.unwrap();
    migrate(&owner, id).await.unwrap();
    assert!(matches!(
        migrate(&runtime, id).await,
        Err(AuditError::Privileges)
    ));
    assert!(matches!(
        init(&owner, Uuid::new_v4()).await,
        Err(AuditError::Nonempty)
    ));
    assert!(matches!(
        init(&owner, Uuid::nil()).await,
        Err(AuditError::InvalidId)
    ));
    let writer = runtime.writer_driver();
    let reader = runtime.reader_driver();
    let deadline = || Instant::now() + Duration::from_secs(5);
    assert!(matches!(
        begin_write(&writer, Uuid::new_v4(), deadline()).await,
        Err(AuditError::Identity)
    ));
    assert!(matches!(
        begin_read(&reader, Uuid::new_v4(), deadline()).await,
        Err(AuditError::Identity)
    ));
    assert!(matches!(
        begin_write(&owner.writer_driver(), id, deadline()).await,
        Err(AuditError::Privileges)
    ));
    let client = test_client(db.config()).await;
    client
        .batch_execute("GRANT UPDATE (principal) ON broker_audit.events TO broker_service")
        .await
        .unwrap();
    assert!(matches!(
        begin_write(&writer, id, deadline()).await,
        Err(AuditError::Privileges)
    ));
    client
        .batch_execute(
            "REVOKE UPDATE (principal) ON broker_audit.events FROM broker_service;
                          REVOKE INSERT ON broker_audit.events FROM broker_service",
        )
        .await
        .unwrap();
    assert!(matches!(
        begin_write(&writer, id, deadline()).await,
        Err(AuditError::Privileges)
    ));
    begin_read(&reader, id, deadline())
        .await
        .unwrap()
        .commit()
        .await
        .unwrap();
    client
        .batch_execute(
            "GRANT INSERT ON broker_audit.events TO broker_service;
                          GRANT SELECT ON broker_audit.events TO PUBLIC",
        )
        .await
        .unwrap();
    assert!(matches!(
        verify(&runtime, id).await,
        Err(AuditError::Schema)
    ));
    client
        .batch_execute(
            "REVOKE SELECT ON broker_audit.events FROM PUBLIC;
                          UPDATE broker_audit.schema_migrations SET checksum = repeat('0', 64)",
        )
        .await
        .unwrap();
    assert!(matches!(migrate(&owner, id).await, Err(AuditError::Schema)));
    client
        .execute(
            "UPDATE broker_audit.schema_migrations SET checksum=$1",
            &[&checksum()],
        )
        .await
        .unwrap();
    verify(&runtime, id).await.unwrap();
    client
        .batch_execute("DROP INDEX broker_audit.events_time")
        .await
        .unwrap();
    assert!(matches!(
        begin_write(&writer, id, deadline()).await,
        Err(AuditError::Schema)
    ));
    assert!(matches!(
        begin_read(&reader, id, deadline()).await,
        Err(AuditError::Schema)
    ));
}

#[tokio::test]
async fn audit_and_managed_pools_guards_and_transactions_are_independent() {
    let (db, runtime, id) = fixture().await;
    let owner = AuditPostgresqlConfig::from(db.config());
    let managed = Driver::new(db.config());
    let writer = runtime.writer_driver();
    let reader = runtime.reader_driver();
    assert!(!writer.shares_pools_with(&managed));
    assert!(!reader.shares_pools_with(&managed));
    assert!(!reader.shares_pools_with(&writer));
    let managed_guard = managed.begin(Class::Exclusive).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let write = begin_write(&writer, id, deadline).await.unwrap();
    let read = begin_read(&reader, id, deadline).await.unwrap();
    assert_eq!(
        write
            .query_typed_one("SHOW synchronous_commit", &[])
            .await
            .unwrap()
            .get::<_, &str>(0),
        "on"
    );
    assert_eq!(
        read.query_typed_one("SHOW transaction_read_only", &[])
            .await
            .unwrap()
            .get::<_, &str>(0),
        "on"
    );
    assert!(matches!(migrate(&owner, id).await, Err(AuditError::Busy)));
    read.commit().await.unwrap();
    write.commit().await.unwrap();
    writer.invalidate_pools_for_test();
    assert_eq!(reader.pool_epoch(), 0);
    assert_eq!(managed.pool_epoch(), 0);
    migrate(&owner, id).await.unwrap();
    managed_guard.rollback().await.unwrap();
}

#[tokio::test]
async fn retention_is_separately_authorized_and_bounded_by_date_and_row_count() {
    let (db, config, id) = fixture().await;
    let owner = AuditPostgresqlConfig::from(db.config());
    assert!(matches!(
        prune(&config, id, 1).await,
        Err(AuditError::Privileges)
    ));
    assert!(matches!(
        prune(&owner, id, 1).await,
        Err(AuditError::Privileges)
    ));
    let client = test_client(db.config()).await;
    client
        .batch_execute(
            "INSERT INTO broker_audit.events(
            audit_id,node_id,ts_us,broker_request_id,agent_request_id,
            principal,service,action,decision,remote,record_json,search_text)
         SELECT gen_random_uuid(),'node',
                (extract(epoch FROM statement_timestamp()) * 1000000)::bigint
                    - CASE WHEN i=0 THEN 0 ELSE 172800000000 END,
                '','','broker','broker','test','allow','unknown','{}',' test '
         FROM generate_series(0,2001) AS i;
         GRANT DELETE ON broker_audit.events TO broker_service",
        )
        .await
        .unwrap();
    // This private fixture has one non-owner login. Changing its grants
    // models moving from a serving to a separate maintenance credential.
    assert!(matches!(
        prune(&config, id, 1).await,
        Err(AuditError::Privileges)
    ));
    client
        .batch_execute("REVOKE INSERT ON broker_audit.events FROM broker_service")
        .await
        .unwrap();
    assert!(matches!(
        prune(&config, id, 0).await,
        Err(AuditError::Retention)
    ));
    assert!(matches!(
        prune(&config, Uuid::new_v4(), 1).await,
        Err(AuditError::Identity)
    ));
    assert_eq!(prune(&config, id, 1).await.unwrap(), 2000);
    assert_eq!(prune(&config, id, 1).await.unwrap(), 1);
    assert_eq!(prune(&config, id, 1).await.unwrap(), 0);
    assert_eq!(
        client
            .query_one("SELECT count(*) FROM broker_audit.events", &[])
            .await
            .unwrap()
            .get::<_, i64>(0),
        1
    );
}

use super::*;
use crate::{
    postgresql::{
        audit::fixture,
        driver::FaultRelay,
        test_support::{Database, test_client},
    },
    runtime::{AuditAppendKind, StampedAuditRecord, tests::test_audit_record},
};

fn event(node: &str) -> StampedAuditRecord {
    StampedAuditRecord::new(test_audit_record(), node)
}

fn entry(record: &StampedAuditRecord) -> AuditAppendEntry<'_> {
    AuditAppendEntry {
        kind: AuditAppendKind::Regular,
        record,
        deadline: None,
    }
}

async fn prepared(record: StampedAuditRecord) -> [Event; 1] {
    tokio::task::spawn_blocking(move || {
        [Event::new(0, &record, &mut Tokenizer::new().unwrap()).unwrap()]
    })
    .await
    .unwrap()
}

#[test]
fn ordinary_expiry_can_retry_but_reveals_keep_their_single_absolute_deadline() {
    let record = event("node-one");
    let ordinary = Attempt::for_entries(&[entry(&record)]);
    assert_eq!(ordinary.expired().kind(), ErrorKind::Interrupted);
    let deadline = Instant::now() + crate::runtime::audit_delivery::REVEAL_WAIT;
    let reveal = Attempt::for_entries(&[AuditAppendEntry {
        deadline: Some(deadline),
        ..entry(&record)
    }]);
    assert_eq!(reveal.deadline(), deadline);
    assert_eq!(reveal.expired().kind(), ErrorKind::TimedOut);
}

#[tokio::test]
async fn temporary_resource_and_io_errors_retry_without_widening_managed_recovery() {
    use crate::postgresql::driver::Class;
    use tokio_postgres::types::Type;

    let db = Database::new().await;
    let driver = Driver::new(db.config());
    test_client(db.config())
        .await
        .batch_execute(
            "CREATE SCHEMA fixture;
         CREATE FUNCTION fixture.raise_state(code text) RETURNS void LANGUAGE plpgsql AS $fn$
           BEGIN RAISE EXCEPTION USING ERRCODE = code, MESSAGE = 'private-marker'; END;
         $fn$",
        )
        .await
        .unwrap();
    for (code, kind) in [
        ("53000", ErrorKind::Interrupted),
        ("53100", ErrorKind::Interrupted),
        ("53200", ErrorKind::Interrupted),
        ("53300", ErrorKind::Interrupted),
        ("58030", ErrorKind::Interrupted),
        ("40001", ErrorKind::Interrupted),
        ("40P01", ErrorKind::Interrupted),
        ("55P03", ErrorKind::Interrupted),
        ("57014", ErrorKind::Interrupted),
        ("53400", ErrorKind::Interrupted),
        ("58P01", ErrorKind::Interrupted),
        ("08004", ErrorKind::Interrupted),
        ("08P01", ErrorKind::Interrupted),
        ("42501", ErrorKind::Other),
    ] {
        let tx = driver.begin(Class::Auxiliary).await.unwrap();
        let err = tx
            .query_typed_one("SELECT fixture.raise_state($1)", &[(&code, Type::TEXT)])
            .await
            .unwrap_err();
        let _ = tx.rollback().await;
        assert_eq!(err.code().unwrap().code(), code);
        if matches!(code, "53100" | "58030") {
            assert!(!err.is_transient_contact_failure());
        }
        let error = failure(err.into());
        assert_eq!(error.kind(), kind, "{code}");
        assert!(!error.to_string().contains("private-marker"));
    }

    // Connection startup uses a separate driver mapping. An unapproved
    // login or missing credential file must not consume a retry budget.
    let mut invalid = db.config().clone();
    invalid.user = "denied".into();
    let denied = Driver::new(&invalid)
        .begin(Class::Auxiliary)
        .await
        .unwrap_err();
    assert_eq!(failure(denied.into()).kind(), ErrorKind::PermissionDenied);
    invalid.password_file = Some(invalid.password_file.unwrap().with_extension("absent"));
    let missing = Driver::new(&invalid)
        .begin(Class::Auxiliary)
        .await
        .unwrap_err();
    assert_eq!(failure(missing.into()).kind(), ErrorKind::PermissionDenied);
}

#[tokio::test]
async fn writer_preserves_exact_json_rejects_conflicts_and_skips_poison_and_expired_attempts() {
    let (db, config, id) = fixture().await;
    let mut first = event("node-one");
    first.record.provider_audit =
        Some(serde_json::json!({"note":"Été jira.test, quoted \"this\""}));
    let payload = serde_json::to_string(&first).unwrap();
    let mut conflict = first.clone();
    conflict.record.principal = "private-conflicting-actor-sentinel".into();
    let second = event("node-two");
    let mut poison = event("node-two");
    poison.record.agent_request_id = "bad\0projection".into();
    let expired = event("node-two");
    tokio::task::spawn_blocking(move || {
        let mut storage = Storage::new(&config, id);
        let clean = AuditFailureSet::EMPTY;
        let skipped = AuditAppendEntry {
            deadline: Some(Instant::now()),
            ..entry(&expired)
        };
        let mut before_open = storage.append_batch(&[skipped], clean);
        assert_eq!(
            before_open.entries.remove(0).result.unwrap_err().kind(),
            ErrorKind::TimedOut
        );
        assert!(storage.runtime.is_none());
        storage.probe(clean).result.unwrap();
        let mut initial = storage
            .append_batch(&[entry(&first), entry(&poison)], clean)
            .entries
            .into_iter();
        initial.next().unwrap().result.unwrap();
        assert_eq!(
            initial.next().unwrap().result.unwrap_err().kind(),
            ErrorKind::InvalidData
        );
        let mut results = storage
            .append_batch(&[entry(&first), entry(&conflict), entry(&second)], clean)
            .entries
            .into_iter();
        results.next().unwrap().result.unwrap();
        let error = results.next().unwrap().result.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
        assert!(
            !error
                .to_string()
                .contains("private-conflicting-actor-sentinel")
        );
        results.next().unwrap().result.unwrap();
        storage.close().unwrap();
    })
    .await
    .unwrap();
    let client = test_client(db.config()).await;
    let rows = client
        .query(
            "SELECT node_id,record_json,search_text FROM broker_audit.events ORDER BY node_id",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].get::<_, &str>(0), "node-one");
    assert_eq!(rows[0].get::<_, &str>(1), payload);
    assert!(
        rows[0]
            .get::<_, &str>(2)
            .contains(" ete jira test quoted this ")
    );
    assert_eq!(rows[1].get::<_, &str>(0), "node-two");
}

#[tokio::test]
async fn lost_commit_reply_retries_only_identical_stamped_audit_events() {
    let (db, config, id) = fixture().await;
    let mut endpoint = db.config().clone();
    endpoint.user = config.user.clone();
    let relay = FaultRelay::for_config(&endpoint).await;
    let events = prepared(event("node-one")).await;
    let tx = audit::begin_write(
        &relay.driver,
        id,
        tokio::time::Instant::now() + Duration::from_secs(1),
    )
    .await
    .unwrap();
    assert_eq!(append::insert(&tx, &events).await.unwrap(), [true]);
    relay.lose_commit_reply();
    let (result, _) = tokio::join!(tx.commit(), relay.observed());
    assert_eq!(
        failure(result.unwrap_err().into()).kind(),
        ErrorKind::WouldBlock
    );
    let client = test_client(db.config()).await;
    let count = "SELECT count(*) FROM broker_audit.events";
    assert_eq!(
        client.query_one(count, &[]).await.unwrap().get::<_, i64>(0),
        1
    );
    let deadline = Instant::now() + Duration::from_secs(2);
    assert_eq!(
        append::write(&relay.driver, id, &events, Attempt::Deferred(deadline))
            .await
            .unwrap(),
        [true]
    );
    assert_eq!(
        client.query_one(count, &[]).await.unwrap().get::<_, i64>(0),
        1
    );
}

#[tokio::test]
async fn retiring_writer_can_finish_after_another_node_has_already_committed() {
    let (db, config, id) = fixture().await;
    let old = config.writer_driver();
    let new = config.writer_driver();
    let older = prepared(event("old")).await;
    let newer = prepared(event("new")).await;
    let deadline = Instant::now() + Duration::from_secs(4);
    let previous = audit::begin_write(&old, id, deadline.into()).await.unwrap();
    append::insert(&previous, &older).await.unwrap();
    assert_eq!(
        append::write(&new, id, &newer, Attempt::Deferred(deadline))
            .await
            .unwrap(),
        [true]
    );
    let client = test_client(db.config()).await;
    let select = "SELECT node_id FROM broker_audit.events ORDER BY node_id";
    assert_eq!(
        client
            .query_one(select, &[])
            .await
            .unwrap()
            .get::<_, &str>(0),
        "new"
    );
    previous.commit().await.unwrap();
    let rows = client.query(select, &[]).await.unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1].get::<_, &str>(0), "old");
}

#[tokio::test]
async fn audit_outage_recovers_with_the_original_identity_and_no_managed_pool_reset() {
    let (mut db, config, id) = fixture().await;
    let managed_db = Database::new().await;
    let managed = Driver::new(managed_db.config());
    managed.probe().await.unwrap();
    let driver = config.writer_driver();
    let events = prepared(event("one")).await;
    let deadline = || Instant::now() + Duration::from_secs(2);
    db.stop();
    let err = append::write(&driver, id, &events, Attempt::Deferred(deadline()))
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Interrupted);
    managed.probe().await.unwrap();
    assert_eq!(managed.pool_epoch(), 0);
    db.start();
    assert_eq!(
        append::write(
            &driver,
            Uuid::new_v4(),
            &events,
            Attempt::Deferred(deadline())
        )
        .await
        .unwrap_err()
        .kind(),
        ErrorKind::PermissionDenied
    );
    assert_eq!(
        append::write(&driver, id, &events, Attempt::Deferred(deadline()))
            .await
            .unwrap(),
        [true]
    );
}

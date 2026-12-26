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
        append::write(&relay.driver, id, &events, deadline)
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
        append::write(&new, id, &newer, deadline).await.unwrap(),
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
    let err = append::write(&driver, id, &events, deadline())
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Interrupted);
    managed.probe().await.unwrap();
    assert_eq!(managed.pool_epoch(), 0);
    db.start();
    assert_eq!(
        append::write(&driver, Uuid::new_v4(), &events, deadline())
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::PermissionDenied
    );
    assert_eq!(
        append::write(&driver, id, &events, deadline())
            .await
            .unwrap(),
        [true]
    );
}

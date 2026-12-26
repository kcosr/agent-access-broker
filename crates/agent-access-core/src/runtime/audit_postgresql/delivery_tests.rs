//! Exercise both live writers and their actual reader pools at the same
//! boundary used by the runtime, including reload and idle recovery.
use std::{sync::Arc, time::Duration};

use chrono::{SecondsFormat, Utc};
use serde_json::{Value, json, value::RawValue};
use tokio::time::{sleep, timeout};
use uuid::Uuid;

use crate::{
    AuditConfig, AuditEventFilters, AuditEventsQuery, AuditListRoute, AuditStoreType,
    AuditVisibility, parse_audit_list_query,
    postgresql::{
        audit::{AuditPostgresqlConfig, fixture},
        test_support::test_client,
    },
    runtime::{
        AuditOpenMode, AuditRuntimeRegistry, AuditSink,
        tests::{test_audit_record, test_limits},
    },
};

fn settings(endpoint: &AuditPostgresqlConfig, id: Uuid) -> AuditConfig {
    toml::from_str(&format!(
        r#"type = "postgresql"
store_id = "{id}"
[postgresql]
host = {:?}
port = {}
database = {:?}
user = {:?}
ca_file = {:?}
password_file = {:?}"#,
        endpoint.host,
        endpoint.port,
        endpoint.database,
        endpoint.user,
        endpoint.ca_file.as_ref().unwrap(),
        endpoint.password_file.as_ref().unwrap()
    ))
    .unwrap()
}

fn open(
    config: &AuditConfig,
    registry: &Arc<AuditRuntimeRegistry>,
    mode: AuditOpenMode,
) -> AuditSink {
    AuditSink::new(
        Some(config),
        &test_limits(),
        registry.clone(),
        "node-one",
        mode,
    )
    .unwrap()
}

async fn drain(sink: &AuditSink) {
    let writer = sink.writer.as_ref().unwrap().clone();
    tokio::task::spawn_blocking(move || writer.flush_for_tests())
        .await
        .unwrap();
}

// auditId is allocated independently for each submission. Compare all
// other fields, including the redacted payload and node, in returned order.
fn payloads(rows: Vec<Box<RawValue>>) -> Vec<Value> {
    rows.into_iter()
        .map(|row| {
            let mut value: Value = serde_json::from_str(row.get()).unwrap();
            let id = value.as_object_mut().unwrap().remove("auditId").unwrap();
            assert!(Uuid::parse_str(id.as_str().unwrap()).is_ok());
            value
        })
        .collect()
}

async fn history(sink: &AuditSink, raw: &str, visibility: AuditVisibility) -> Vec<Value> {
    let params = parse_audit_list_query(Some(raw), AuditListRoute::Admin).unwrap();
    let mut query = AuditEventsQuery {
        visibility,
        filters: AuditEventFilters::from_params(params.filters, AuditListRoute::Admin).unwrap(),
        after: None,
        limit: params.limit,
    };
    let store = sink.store.as_ref().unwrap();
    let mut rows = Vec::new();
    // Walk each backend's own keyset. Their tie breakers are different.
    for _ in 0..8 {
        let page = store.list_events(query.clone()).await.unwrap();
        rows.extend(payloads(page.items));
        if page.next.is_none() {
            return rows;
        }
        query.after = page.next;
    }
    panic!("history cursor did not advance");
}

#[tokio::test]
async fn sqlite_and_postgresql_return_the_same_history_and_scoped_timeline() {
    let (_db, pg, id) = fixture().await;
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("private/history.db");
    let local = AuditConfig::new(AuditStoreType::Sqlite, path.display().to_string());
    let registry = Arc::new(AuditRuntimeRegistry::new());
    let sqlite = open(&local, &registry, AuditOpenMode::Startup);
    let shared = open(&settings(&pg, id), &registry, AuditOpenMode::Startup);
    let request = Uuid::new_v4().to_string();
    let start = Utc::now() - chrono::Duration::minutes(1);
    let mut one = test_audit_record();
    one.provider_audit = Some(json!({"note": "Été issue.view summary", "nested": "alpha\0tail"}));
    let mut two = test_audit_record();
    two.principal = "bob".into();
    two.service = "jira".into();
    two.action = "project.view".into();
    two.provider_audit = Some(json!({"note": "view issue Jiraworkflow"}));
    let mut three = test_audit_record();
    three.service = "broker".into();
    three.action = "admin.policy.grants.create".into();
    three.provider_audit = Some(json!({"management": {
        "operation": "admin.policy.grants.create", "targetService": "fake", "phase": "preflight"
    }}));
    let mut four = test_audit_record();
    four.service = "broker".into();
    four.action = "tokens.list".into();
    four.provider_audit = Some(json!({"note": "near a or b col x unbalanced"}));
    for (i, mut record) in [one, two, three, four].into_iter().enumerate() {
        record.timestamp = (start + chrono::Duration::seconds(i as i64))
            .to_rfc3339_opts(SecondsFormat::Micros, true);
        record.agent_request_id = format!("agent-{i}");
        record.broker_request_id = request.clone();
        sqlite.append_for_test(record.clone()).await.unwrap();
        shared.append_for_test(record).await.unwrap();
    }

    for (raw, count) in [
        ("limit=1", 4),
        ("q=ETE", 1),
        ("q=issue+view&limit=1", 2),
        ("q=%22issue+view%22", 1),
        ("q=issue.vie*", 1),
        ("q=jiraw", 0),
        ("q=jiraw*", 1),
        ("q=*", 0),
        ("q=issue+*", 2),
        ("q=issue+!!!", 2),
        ("q=!!!+issue", 2),
        ("q=note:issue", 0),
        ("q=NEAR(+a+OR+b+)+col:x+%22unbalanced", 1),
        ("action=admin.policy.*&phase=preflight", 1),
        ("node=node-one&scopeService=fake", 2),
    ] {
        let expected = history(&sqlite, raw, AuditVisibility::Global).await;
        assert_eq!(expected.len(), count, "{raw}");
        assert_eq!(
            history(&shared, raw, AuditVisibility::Global).await,
            expected,
            "{raw}"
        );
    }

    for (visibility, expected_ids) in [
        (
            AuditVisibility::Global,
            vec!["agent-0", "agent-1", "agent-2", "agent-3"],
        ),
        (
            AuditVisibility::Principal("alice".into()),
            vec!["agent-0", "agent-2", "agent-3"],
        ),
        (
            AuditVisibility::Services(["fake".into()].into()),
            vec!["agent-0", "agent-2"],
        ),
        (AuditVisibility::Services(Default::default()), vec![]),
    ] {
        let mut expected = payloads(
            sqlite
                .store
                .as_ref()
                .unwrap()
                .request_timeline(&request, visibility.clone())
                .await
                .unwrap(),
        );
        let timeline = payloads(
            shared
                .store
                .as_ref()
                .unwrap()
                .request_timeline(&request, visibility.clone())
                .await
                .unwrap(),
        );
        assert_eq!(timeline, expected);
        assert_eq!(
            timeline
                .iter()
                .map(|row| row["agentRequestId"].as_str().unwrap())
                .collect::<Vec<_>>(),
            expected_ids
        );
        if let Some(first) = timeline.first() {
            assert_eq!(first["providerAudit"]["nested"], "alpha\0tail");
        }
        expected.reverse();
        assert_eq!(history(&shared, "limit=1", visibility).await, expected);
    }
    for sink in [sqlite, shared] {
        sink.shutdown_and_drain(Duration::from_secs(5))
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn revoked_writes_preserve_reads_and_reload_then_idle_recovery_writes_one_gap() {
    let (db, pg, id) = fixture().await;
    let cfg = settings(&pg, id);
    let registry = Arc::new(AuditRuntimeRegistry::new());
    let sink = open(&cfg, &registry, AuditOpenMode::Startup);
    sink.append_for_test(test_audit_record()).await.unwrap();
    let owner = test_client(db.config()).await;
    owner
        .batch_execute("REVOKE INSERT ON broker_audit.events FROM broker_service")
        .await
        .unwrap();
    let mut protected = test_audit_record();
    protected.service = "broker".into();
    protected.action = "admin.principals.identity_token.reveal".into();
    protected.agent_request_id = "synthetic-omitted-request".into();
    assert!(sink.append_required(protected.clone()).await.is_err());

    let writer = sink.writer.as_ref().unwrap();
    assert!(!writer.health.recorded().is_empty());
    let next = open(&cfg, &registry, AuditOpenMode::Reload);
    assert!(Arc::ptr_eq(writer, next.writer.as_ref().unwrap()));
    let visible = history(&next, "", AuditVisibility::Global).await;
    assert_eq!(visible.len(), 1);
    assert_eq!(visible[0]["action"], "echo");
    assert_eq!(writer.delivery.losses(), (1, 0));
    owner
        .batch_execute("GRANT INSERT ON broker_audit.events TO broker_service")
        .await
        .unwrap();
    // No new request or readiness probe drives recovery. Observe the
    // database independently of the broker while the writer is idle.
    let gap = timeout(Duration::from_secs(6), async {
        loop {
            if let Some(row) = owner
                .query_opt(
                    "SELECT record_json FROM broker_audit.events WHERE action = 'audit.gap'",
                    &[],
                )
                .await
                .unwrap()
            {
                break row.get::<_, String>(0);
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert!(!gap.contains("synthetic-omitted-request"));
    let value: Value = serde_json::from_str(&gap).unwrap();
    assert_eq!(value["providerAudit"], json!({"dropped":1, "uncertain":0}));
    assert!(writer.health.recorded().is_empty());
    assert!(
        history(
            &next,
            "action=audit.gap",
            AuditVisibility::Principal("broker".into())
        )
        .await
        .is_empty()
    );
    next.append_required(protected).await.unwrap();
    next.shutdown_and_drain(Duration::from_secs(5))
        .await
        .unwrap();
    let counts = owner
        .query_one(
            "SELECT count(*), count(*) FILTER (WHERE action='audit.gap'),
                count(*) FILTER (WHERE action='admin.principals.identity_token.reveal')
         FROM broker_audit.events",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(counts.get::<_, i64>(0), 3);
    assert_eq!(counts.get::<_, i64>(1), 1);
    assert_eq!(counts.get::<_, i64>(2), 1);
}

#[tokio::test]
async fn reveal_reconnects_after_idle_disconnect_but_never_replays_a_dispatched_insert() {
    let (db, pg, id) = fixture().await;
    let registry = Arc::new(AuditRuntimeRegistry::new());
    let sink = open(&settings(&pg, id), &registry, AuditOpenMode::Startup);
    sink.append_for_test(test_audit_record()).await.unwrap();
    let mut login = db.config().clone();
    login.user = pg.user.clone();
    let service = test_client(&login).await;
    // The private writer runtime parks between batches. The first request
    // after this idle disconnect is itself a protected reveal.
    assert!(
        service
            .query_one(
                "SELECT pg_terminate_backend(pid, 5000) FROM pg_stat_activity
         WHERE datname = current_database() AND usename = current_user
           AND pid <> pg_backend_pid() AND backend_type = 'client backend'",
                &[],
            )
            .await
            .unwrap()
            .get::<_, bool>(0)
    );
    let mut reveal = test_audit_record();
    reveal.service = "broker".into();
    reveal.action = "admin.principals.identity_token.reveal".into();
    reveal.agent_request_id = "after-idle".into();
    sink.append_required(reveal.clone()).await.unwrap();
    let writer = sink.writer.as_ref().unwrap();
    assert_eq!(writer.delivery.losses(), (0, 0));
    assert!(writer.health.recorded().is_empty());

    // Repeat the same disconnect after PostgreSQL has received the INSERT.
    // The lock proves actual dispatch and is released immediately after the
    // disconnect, so an erroneous reconnect could now disclose plaintext.
    let owner = test_client(db.config()).await;
    owner
        .batch_execute("BEGIN; LOCK TABLE broker_audit.events IN SHARE MODE")
        .await
        .unwrap();
    reveal.agent_request_id = "during-insert".into();
    let pending = tokio::spawn({
        let sink = sink.clone();
        async move { sink.append_required(reveal).await }
    });
    let terminated = timeout(Duration::from_secs(3), async {
        loop {
            if let Some(row) = service
                .query_opt(
                    "SELECT pg_terminate_backend(pid, 5000) FROM pg_locks WHERE NOT granted
                   AND relation = 'broker_audit.events'::regclass AND mode = 'RowExclusiveLock'",
                    &[],
                )
                .await
                .unwrap()
            {
                break row.get::<_, bool>(0);
            }
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    owner.batch_execute("ROLLBACK").await.unwrap();
    assert!(terminated);
    assert!(pending.await.unwrap().is_err());
    drain(&sink).await;
    assert_eq!(writer.delivery.losses(), (1, 0));
    let row = owner
        .query_one(
            "SELECT agent_request_id FROM broker_audit.events
         WHERE action = 'admin.principals.identity_token.reveal'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, &str>(0), "after-idle");
    sink.shutdown_and_drain(Duration::from_secs(5))
        .await
        .unwrap();
}

#[tokio::test]
async fn stalled_insert_cannot_confirm_a_reveal_or_block_the_independent_reader() {
    let (db, pg, id) = fixture().await;
    let registry = Arc::new(AuditRuntimeRegistry::new());
    let sink = open(&settings(&pg, id), &registry, AuditOpenMode::Startup);
    sink.append_for_test(test_audit_record()).await.unwrap();
    let owner = test_client(db.config()).await;
    owner
        .batch_execute("BEGIN; LOCK TABLE broker_audit.events IN SHARE MODE")
        .await
        .unwrap();
    let mut protected = test_audit_record();
    protected.service = "broker".into();
    protected.action = "admin.policy.resources.attribute.reveal".into();
    let pending = tokio::spawn({
        let sink = sink.clone();
        async move { sink.append_required(protected).await }
    });
    // Wait for the writer's real INSERT to be blocked by the independent
    // session. A SELECT from the audit reader can still make progress.
    timeout(Duration::from_secs(3), async {
        loop {
            if owner
                .query_one(
                    "SELECT EXISTS (SELECT FROM pg_locks WHERE NOT granted
                  AND relation = 'broker_audit.events'::regclass
                  AND mode = 'RowExclusiveLock')",
                    &[],
                )
                .await
                .unwrap()
                .get::<_, bool>(0)
            {
                break;
            }
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let mut ordinary = test_audit_record();
    ordinary.agent_request_id = "during-stall".into();
    sink.submit(ordinary);
    assert_eq!(history(&sink, "", AuditVisibility::Global).await.len(), 1);
    let confirmation = timeout(Duration::from_secs(2), pending)
        .await
        .unwrap()
        .unwrap();
    assert!(confirmation.is_err());
    owner.batch_execute("ROLLBACK").await.unwrap();
    drain(&sink).await;
    let writer = sink.writer.as_ref().unwrap();
    assert_eq!(writer.delivery.losses(), (1, 0));
    assert_eq!(writer.delivery.status(true)["droppedPrivileged"], 1);
    sink.shutdown_and_drain(Duration::from_secs(5))
        .await
        .unwrap();
    let counts = owner
        .query_one(
            "SELECT count(*) FILTER (WHERE action='admin.policy.resources.attribute.reveal'),
                count(*) FILTER (WHERE agent_request_id='during-stall')
           FROM broker_audit.events",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(counts.get::<_, i64>(0), 0);
    assert_eq!(counts.get::<_, i64>(1), 1);
}

#[tokio::test]
async fn temporary_audit_lock_retries_completion_and_releases_the_original_permits() {
    let (db, pg, id) = fixture().await;
    let registry = Arc::new(AuditRuntimeRegistry::new());
    let sink = open(&settings(&pg, id), &registry, AuditOpenMode::Startup);
    sink.append_for_test(test_audit_record()).await.unwrap();
    let owner = test_client(db.config()).await;
    owner
        .batch_execute("BEGIN; SELECT pg_advisory_xact_lock(1094795856, 2)")
        .await
        .unwrap();
    let writer = sink.writer.as_ref().unwrap();
    let mut record = test_audit_record();
    record.agent_request_id = "retried".into();
    sink.terminal().send(record);
    timeout(Duration::from_secs(3), async {
        while writer.health.recorded().is_empty() {
            sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .unwrap();
    let pending = writer.delivery.status(false);
    owner.batch_execute("ROLLBACK").await.unwrap();
    assert_eq!(pending["pending"], 1);
    assert!(pending["pendingBytes"].as_u64().unwrap() > 0);
    drain(&sink).await;
    assert!(writer.health.recorded().is_empty());
    let status = writer.delivery.status(true);
    assert!(status["retries"].as_u64().unwrap() >= 1);
    assert_eq!(status["pending"], 0);
    assert_eq!(status["pendingBytes"], 0);
    assert_eq!(writer.delivery.losses(), (0, 0));
    assert_eq!(
        history(&sink, "requestId=retried", AuditVisibility::Global)
            .await
            .len(),
        1
    );
    sink.shutdown_and_drain(Duration::from_secs(5))
        .await
        .unwrap();
}

//! A second private PostgreSQL server holds the audit history across activations.
use super::*;
use agent_access_core::postgresql::{audit, test_support::test_client};

const EVENTS: &str = "/v1/admin/audit/events";
const REVEAL: &str = "/v1/admin/principals/alice/identity-token/reveal";

async fn configure_history(site: &Site, history: &Database) -> (PathBuf, tokio_postgres::Client) {
    let id = uuid::Uuid::new_v4();
    let pg = history.config();
    let mut destination: toml::Value = toml::from_str(&format!(
        r#"type = "postgresql"
store_id = "{id}"
[postgresql]
host = {:?}
port = {}
database = {:?}
user = {:?}
ca_file = {:?}
password_file = {:?}"#,
        pg.host,
        pg.port,
        pg.database,
        pg.user,
        pg.ca_file.as_ref().unwrap(),
        pg.password_file.as_ref().unwrap()
    ))
    .unwrap();
    let owner: audit::AuditPostgresqlConfig = destination["postgresql"].clone().try_into().unwrap();
    audit::init(&owner, id).await.unwrap();
    let control = test_client(pg).await;
    control
        .batch_execute(
            "GRANT USAGE ON SCHEMA broker_audit TO broker_service;
         GRANT SELECT ON broker_audit.schema_migrations, broker_audit.events TO broker_service;
         GRANT INSERT ON broker_audit.events TO broker_service",
        )
        .await
        .unwrap();
    // Both brokers use the restricted service login. The fixture's owner
    // connection remains independent so the test can change privileges.
    destination["postgresql"]["user"] = "broker_service".into();
    let mut config: toml::Table =
        toml::from_str(&std::fs::read_to_string(&site.config_path).unwrap()).unwrap();
    config["audit"] = destination;
    let standby = temp_path("standby.toml");
    for (node, path) in [("primary", &site.config_path), ("standby", &standby)] {
        config["deployment"]
            .as_table_mut()
            .unwrap()
            .insert("node_id".into(), node.into());
        config["limits"]["upload_spool_dir"] =
            temp_path("upload-spool").display().to_string().into();
        std::fs::write(path, toml::to_string(&config).unwrap()).unwrap();
    }
    (standby, control)
}

async fn echo(broker: &TestBroker, request: &str) -> String {
    let response = invoke_fake_project(broker.app(), "127.0.0.1:41012", request, "TEST").await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = response_json(response).await;
    assert_eq!(body["result"]["message"], "hello");
    body["brokerRequestId"].as_str().unwrap().to_owned()
}

async fn history_page(broker: &TestBroker, query: &str) -> Value {
    let response = admin_request(
        broker.app(),
        Method::GET,
        &format!("{EVENTS}?{query}"),
        Some("history-list"),
        Some("admin-token"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    response_json(response).await["result"].take()
}

async fn assert_writer_failure(broker: &TestBroker) {
    let runtime = broker.runtime();
    runtime.flush_audit_for_tests().await;
    let status = runtime.audit_delivery_status();
    assert_eq!(status["healthy"], false);
    assert!(status["dropped"].as_u64().unwrap() > 0);
}

#[tokio::test]
async fn retirement_releases_the_remote_audit_writer() {
    let site = Site::new().await;
    let history = Database::new().await;
    let (_, control) = configure_history(&site, &history).await;
    let broker = ManagedProcess::start(&site).await;
    wait_ready(&broker.app).await;
    let reply = invoke_fake_project(
        broker.app.clone(),
        "127.0.0.1:41015",
        "retire-remote",
        "TEST",
    )
    .await;
    assert_eq!(reply.status(), StatusCode::OK);
    drop(reply);

    // Only the writer has used this dedicated history database. Wait for its
    // commit before recording the session that the retiring term must close.
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut poll = tokio::time::interval(Duration::from_millis(20));
        loop {
            poll.tick().await;
            let committed: bool = control.query_one(
                "SELECT EXISTS (SELECT 1 FROM broker_audit.events WHERE agent_request_id = 'retire-remote')",
                &[],
            ).await.unwrap().get(0);
            if committed { break; }
        }
    }).await.expect("the first term commits its event");
    let pid: i32 = control.query_one(
        "SELECT pid FROM pg_stat_activity WHERE usename = 'broker_service' AND pid <> pg_backend_pid()",
        &[],
    ).await.unwrap().get(0);
    broker.first.withdraw();
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut poll = tokio::time::interval(Duration::from_millis(20));
        loop {
            poll.tick().await;
            let connected: bool = control
                .query_one(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE pid = $1)",
                    &[&pid],
                )
                .await
                .unwrap()
                .get(0);
            if !connected {
                break;
            }
        }
    })
    .await
    .expect("the retired remote writer releases its session before process shutdown");
    broker.stop().await;
}

#[tokio::test]
async fn shared_audit_survives_takeover_during_writer_outage() {
    let site = Site::new().await;
    let history = Database::new().await;
    let (config, control) = configure_history(&site, &history).await;
    let primary = site.start().await;
    wait_ready(&primary.app()).await;
    let term = primary.runtime().managed_store().unwrap().term().clone();
    let first = term.id();

    let mut expected = BTreeSet::from([
        echo(&primary, "before-one").await,
        echo(&primary, "before-two").await,
    ]);
    primary.runtime().flush_audit_for_tests().await;
    let page = history_page(&primary, "service=fake&limit=1").await;
    assert_eq!(page["items"].as_array().unwrap().len(), 1);
    let item = &page["items"][0];
    assert_eq!(item["nodeId"], "primary");
    assert!(expected.remove(item["brokerRequestId"].as_str().unwrap()));
    let cursor = page["nextCursor"].as_str().unwrap();

    // A managed write still commits and creates encrypted inventory. Its
    // plaintext reveal alone requires a confirmed audit preflight.
    control
        .batch_execute("REVOKE INSERT ON broker_audit.events FROM broker_service")
        .await
        .unwrap();
    let created = authed_json_request(
        primary.app(),
        Method::POST,
        "/v1/admin/principals",
        "create-during-outage",
        "Authorization",
        "Bearer admin-token",
        Some(r#"{"principalId":"alice","kind":"user"}"#),
    )
    .await;
    assert_eq!(created.status(), StatusCode::OK);
    drop(created);
    assert_writer_failure(&primary).await;
    let denied = admin_request(
        primary.app(),
        Method::POST,
        REVEAL,
        Some("denied-reveal"),
        Some("admin-token"),
    )
    .await;
    assert_eq!(denied.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = response_json(denied).await;
    assert_eq!(body["reasonCode"], "audit_unavailable");
    assert!(body.get("result").is_none());

    let confirmation = term.confirmed();
    term.reconfirm();
    wait_ready(&primary.app()).await;
    assert!(term.confirmed() > confirmation);
    assert_eq!(
        primary.runtime().managed_store().unwrap().term().id(),
        first
    );
    echo(&primary, "primary-outage").await;

    // Both brokers share the same degraded audit destination. The new
    // activation must be able to publish before the operator restores it.
    let peer = TestBroker::builder_at(config).body_hard_cap(4096);
    let (report, successor) = tokio::time::timeout(Duration::from_secs(40), async {
        tokio::join!(primary.stop(), TestBroker::start_with(peer))
    })
    .await
    .expect("planned handoff despite audit write failure");
    assert!(report.is_clean(), "{report:?}");
    wait_ready(&successor.app()).await;
    let next = successor.runtime().managed_store().unwrap().term().id();
    assert_eq!(next.generation, first.generation + 1);
    assert_ne!(next.holder_id, first.holder_id);
    assert!(term.admit().is_err());
    echo(&successor, "successor-outage").await;
    assert_writer_failure(&successor).await;

    // Losing history access is explicit. Restoring SELECT alone allows
    // the same cursor to continue even though the writer is still down.
    control
        .batch_execute("REVOKE SELECT ON broker_audit.events FROM broker_service")
        .await
        .unwrap();
    let query = format!("cursor={cursor}");
    let unavailable = admin_request(
        successor.app(),
        Method::GET,
        &format!("{EVENTS}?{query}"),
        Some("history-outage"),
        Some("admin-token"),
    )
    .await;
    assert_eq!(unavailable.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        response_json(unavailable).await["reasonCode"],
        "audit_store_unavailable"
    );
    assert_eq!(probe(&successor.app(), "/v1/readyz").await, StatusCode::OK);
    control
        .batch_execute("GRANT SELECT ON broker_audit.events TO broker_service")
        .await
        .unwrap();
    let rest = history_page(&successor, &query).await;
    assert!(rest["nextCursor"].is_null());
    assert_eq!(rest["items"].as_array().unwrap().len(), 1);
    let item = &rest["items"][0];
    assert_eq!(item["nodeId"], "primary");
    assert!(expected.remove(item["brokerRequestId"].as_str().unwrap()));
    assert!(expected.is_empty());
    assert_writer_failure(&successor).await;

    control
        .batch_execute("GRANT INSERT ON broker_audit.events TO broker_service")
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        while successor.runtime().audit_delivery_status()["healthy"] != true {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("idle recovery of the successor's writer");

    let revealed = admin_request(
        successor.app(),
        Method::POST,
        REVEAL,
        Some("confirmed-reveal"),
        Some("admin-token"),
    )
    .await;
    assert_eq!(revealed.status(), StatusCode::OK);
    assert_eq!(revealed.headers()[CACHE_CONTROL], "no-store");
    let body = response_json(revealed).await;
    let secret = body["result"]["token"].as_str().unwrap();
    assert!(uuid::Uuid::parse_str(secret).is_ok());
    // Direct observation without a queue barrier checks the committed,
    // redacted preflight at the time of disclosure.
    let record: String = control
        .query_one(
            "SELECT record_json FROM broker_audit.events
         WHERE broker_request_id = $1 AND node_id = 'standby'
           AND action = 'admin.principals.identity_token.reveal' AND phase = 'preflight'",
            &[&body["brokerRequestId"].as_str().unwrap()],
        )
        .await
        .unwrap()
        .get(0);
    assert!(!record.contains(secret));

    let request = echo(&successor, "after-recovery").await;
    successor.runtime().flush_audit_for_tests().await;
    let recovered = history_page(&successor, "service=fake&node=standby").await;
    assert_eq!(recovered["items"].as_array().unwrap().len(), 1);
    assert_eq!(recovered["items"][0]["brokerRequestId"], request);
    let gaps = history_page(&successor, "service=broker&action=audit.gap&node=standby").await;
    assert!(
        gaps["items"][0]["providerAudit"]["dropped"]
            .as_u64()
            .unwrap()
            > 0
    );
    assert_eq!(
        successor.runtime().managed_store().unwrap().term().id(),
        next
    );
    assert_eq!(probe(&successor.app(), "/v1/readyz").await, StatusCode::OK);
    assert!(successor.stop().await.is_clean());
}

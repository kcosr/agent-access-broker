//! Commission the real supervisor. Domain fixtures elsewhere retain their
//! own single term and therefore cannot exercise these role transitions.

use super::*;
use agent_access_core::postgresql::{
    deployment::DeploymentApproval, driver::Driver, test_support::Database,
};

mod audit_postgresql;

struct Barrier(Arc<crate::state::McpBlockingBarrier>);

impl Drop for Barrier {
    fn drop(&mut self) {
        self.0.release();
    }
}

async fn probe(app: &Router, route: &str) -> StatusCode {
    admin_request(app.clone(), Method::GET, route, None, None)
        .await
        .status()
}

async fn wait_ready(app: &Router) {
    tokio::time::timeout(Duration::from_secs(15), async {
        while probe(app, "/v1/readyz").await != StatusCode::OK {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("a matching active readiness sweep");
}

async fn status(app: &Router) -> Value {
    let reply = admin_request(
        app.clone(),
        Method::GET,
        "/v1/admin/config/status",
        Some("ownership-status"),
        Some("admin-token"),
    )
    .await;
    assert_eq!(reply.status(), StatusCode::OK);
    response_json(reply).await["result"].clone()
}

pub(crate) struct Site {
    config_path: PathBuf,
    service_token: PathBuf,
    id: uuid::Uuid,
    db: Database,
    audit: PathBuf,
}

impl Site {
    pub(crate) async fn new() -> Self {
        let config_path = temp_path("ownership.toml");
        let audit = temp_path("ownership.audit.sqlite");
        let token = temp_path("ownership.service-token");
        let spool = temp_path("ownership.spool");
        let db = Database::new().await;
        let id = uuid::Uuid::new_v4();
        std::fs::write(&token, "service-token").unwrap();
        write_reload_config_with_managed_store(&config_path, &audit, &token, &spool, &db, id);
        Self {
            config_path,
            service_token: token,
            id,
            db,
            audit,
        }
    }

    pub(crate) async fn start(&self) -> TestBroker {
        tokio::time::timeout(
            Duration::from_secs(40),
            TestBroker::start_with(
                TestBroker::builder_at(&self.config_path)
                    .body_hard_cap(4096)
                    .initialize_managed(),
            ),
        )
        .await
        .expect("the commissioned broker publishes")
    }

    async fn approval(&self) -> DeploymentApproval {
        DeploymentApproval::inspect(&Driver::new(self.db.config()), self.id)
            .await
            .unwrap()
    }
}

// RunningBroker retains the initial snapshot for in-process controls. These
// tests must let that snapshot go so it cannot keep a retired writer alive.
struct ManagedProcess {
    app: Router,
    first: Arc<agent_access_core::postgresql::ownership::Term>,
    first_locks: std::sync::Weak<StateLockSet>,
    reload: tokio::sync::mpsc::UnboundedSender<crate::lifecycle::ReloadRequest>,
    shutdown: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<anyhow::Result<crate::lifecycle::DrainReport>>,
}

impl ManagedProcess {
    async fn start(site: &Site) -> Self {
        Self::start_inner(site, None).await.0
    }

    async fn start_inner(
        site: &Site,
        config: Option<&BrokerConfig>,
    ) -> (Self, crate::lifecycle::Listening, Option<String>) {
        let gateway = config.is_some();
        use crate::lifecycle::{
            self, LoggingMode, ServeControl, ServeOptions, SignalSource, StartupHooks,
        };
        let options = ServeOptions {
            config_path: site.config_path.clone(),
            release_approval: None,
            listen: "127.0.0.1:0".parse().unwrap(),
            gateway_listen: gateway.then(|| "127.0.0.1:0".parse().unwrap()),
            local_socket: None,
            listener_tls_files: Default::default(),
            body_hard_cap: Some(if gateway { 64 * 1024 * 1024 } else { 4096 }),
            reload_timeout: TestBroker::RELOAD_TIMEOUT,
            shutdown_timeout: Duration::from_secs(10),
        };
        let composition = crate::test_composition::composition();
        let (name, version) = crate::test_composition::TEST_ASSEMBLY;
        let identity = crate::AssemblyIdentity::new(name, version);
        let local = lifecycle::initialize_test_service(&composition, &identity, &options)
            .await
            .unwrap();
        // TOML grants are validated against the principal inventory during
        // activation. Seed it under a commissioned owner, then surrender.
        let token = if let Some(config) = config {
            let driver = Driver::new(site.db.config());
            let owner =
                agent_access_core::postgresql::ownership::TestOwner::start(driver.clone(), local)
                    .await
                    .unwrap();
            let store = Arc::new(agent_access_core::StorageScope::new(driver)).bind(owner.term());
            let token = owner
                .term()
                .admit()
                .unwrap()
                .scope(issue_gateway_token(config, &store))
                .await;
            drop(store);
            owner.shutdown().await.unwrap();
            Some(token)
        } else {
            None
        };
        let (shutdown, stop) = tokio::sync::oneshot::channel();
        let (requests, reload) = tokio::sync::mpsc::unbounded_channel();
        let (listening, started) = tokio::sync::oneshot::channel();
        let control = ServeControl {
            signals: SignalSource::controlled(stop, reload),
            logging: LoggingMode::Ambient,
            startup: StartupHooks {
                listening: Some(listening),
                ..Default::default()
            },
        };
        let task = tokio::spawn(lifecycle::serve(composition, identity, options, control));
        let served = tokio::time::timeout(Duration::from_secs(40), started)
            .await
            .unwrap()
            .unwrap();
        let first = served
            .state
            .current()
            .runtime
            .managed_store()
            .unwrap()
            .term()
            .clone();
        (
            Self {
                app: served.public_app.clone(),
                first,
                first_locks: Arc::downgrade(&served.state.current().state_locks),
                reload: requests,
                shutdown,
                task,
            },
            served,
            token,
        )
    }

    async fn stage(&self) {
        let (outcome, result) = tokio::sync::oneshot::channel();
        assert!(
            self.reload
                .send(crate::lifecycle::ReloadRequest {
                    outcome: Some(outcome)
                })
                .is_ok()
        );
        let response = tokio::time::timeout(Duration::from_secs(10), result)
            .await
            .expect("standby reload completes")
            .unwrap();
        assert_eq!(response.status, StatusCode::OK);
        assert!(
            response.result.is_null(),
            "the standby only stages the change"
        );
    }

    async fn stop(self) {
        self.shutdown.send(()).unwrap();
        let report = tokio::time::timeout(Duration::from_secs(15), self.task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(report.is_clean(), "{report:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn managed_gateway_retires_and_reactivates_while_an_expired_writer_is_blocked() {
    use super::lingering_close::{
        EarlyAnswer, EarlyOrigin, check_stalled_refusal, configure_early_origin,
        push_request_through_router, ready_pack, wait_until,
    };
    use crate::handlers::gateway::detached_uploads;
    use crate::http_server::ConnectionTasks;
    use tokio_util::task::TaskTracker;

    let mut origin = EarlyOrigin::start(EarlyAnswer::RefuseThenStall);
    let site = Site::new().await;
    let mut config = git_gateway_config(&site.audit, true, &["repo.fetch", "repo.push"]);
    config.limits.max_http_body_bytes = 64 * 1024 * 1024;
    // The real supervisor verifies all service material before activation.
    config
        .credentials
        .service
        .get_mut("fake")
        .unwrap()
        .token_ref = Some(format!("file:{}", site.service_token.display()));
    config.postgresql = Some(site.db.config().clone());
    config.managed_store = Some(agent_access_core::ManagedStoreConfig {
        kind: "postgresql".into(),
        deployment_id: Some(site.id),
        configuration_revision: 1,
        key_set_revision: 1,
        require_registered_principal_for_invocation: false,
    });
    configure_early_origin(&mut config, &origin);
    std::fs::write(&site.config_path, ConfigDoc::from_config(&config).render()).unwrap();

    let (broker, served, token) = ManagedProcess::start_inner(&site, Some(&config)).await;
    wait_ready(&broker.app).await;
    let token = token.unwrap();
    let guards = served.state.shared_ingress.clone();
    let gateway = served.gateway_app.clone().unwrap();
    drop(served);
    let tracker = TaskTracker::new();
    let tasks = ConnectionTasks::tracked_by(tracker.clone());
    let response = gateway
        .oneshot(push_request_through_router(
            "managed-stall",
            &token,
            ready_pack(),
            &tasks,
        ))
        .await
        .unwrap();
    check_stalled_refusal(response).await;
    assert!(broker.first.outstanding() > 0);
    assert_eq!(guards.global_in_flight_requests(), 1);
    tracker.close();
    tokio::time::timeout(Duration::from_secs(7), tracker.wait())
        .await
        .unwrap();
    assert_eq!(guards.global_in_flight_requests(), 0);
    assert_eq!(guards.principal_in_flight_requests("gateway-user"), 0);
    assert!(detached_uploads() > 0);
    wait_until(|| {
        read_audit_records(&site.audit).iter().any(|r| {
            r["agentRequestId"] == "managed-stall"
                && r["upstreamStatus"] == 413
                && r["reasonCode"] == "gateway_request_body_denied"
        })
    })
    .await;

    // The listener stays up across terms. Neither the transfer registration
    // nor the request owner may keep the retiring runtime alive.
    broker.first.withdraw();
    wait_ready(&broker.app).await;
    assert!(!broker.first.serving());
    assert_eq!(broker.first.outstanding(), 0);
    let observer = agent_access_core::postgresql::test_support::test_client(site.db.config()).await;
    let next: i64 = observer
        .query_one(
            "SELECT generation FROM main.broker_ownership WHERE holder_id IS NOT NULL",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(next, broker.first.id().generation + 1);
    drop(observer);
    assert!(detached_uploads() > 0);
    origin.close();
    wait_until(|| detached_uploads() == 0).await;
    broker.stop().await;
    let records = require_audit_request(&site.audit, "managed-stall", "gitlab_git", "repo.push");
    assert_eq!(records.len(), 2);
    assert_eq!(records[1]["providerAudit"]["gateway"]["phase"], "failed");
}

#[tokio::test]
async fn managed_discovery_idle_reader_allows_retirement_and_reactivation() {
    use http_body_util::BodyExt;

    let site = Site::new().await;
    edit_reload_config(&site.config_path, |raw| {
        raw.replace("[limits]", "[limits]\nstreaming_idle_timeout_ms = 500")
    });
    let broker = ManagedProcess::start(&site).await;
    wait_ready(&broker.app).await;
    let reply = services_request(broker.app.clone(), "127.0.0.1:41010", "held-document").await;
    assert_eq!(reply.status(), StatusCode::OK);
    let mut held = reply.into_body();
    assert!(broker.first.outstanding() > 0);
    broker.first.withdraw();
    // Do not poll the body, even for the first byte. Expiry must release the
    // owner and transfer before the supervisor reaches its drain cutoff.
    // The supervisor owns the single drain notification.
    tokio::time::timeout(Duration::from_secs(5), async {
        while broker.first.outstanding() != 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the old admission should drain before transfer interruption");
    wait_ready(&broker.app).await;
    assert!(!broker.first.serving());
    let error = held.frame().await.unwrap().unwrap_err();
    assert!(error.to_string().contains("discovery response stalled"));
    assert!(held.frame().await.is_none());
    broker.stop().await;
}

#[tokio::test]
async fn standby_reload_reuses_the_parked_audit_lock_after_staging_another_path() {
    use agent_access_core::postgresql::test_support::test_client;

    let site = Site::new().await;
    let broker = ManagedProcess::start(&site).await;
    wait_ready(&broker.app).await;
    let observer = test_client(site.db.config()).await;
    broker.first.withdraw();
    // Lock only the surrendered row. A fresh claim cannot race either
    // standby reload, even when staging the local files takes a long time.
    observer.batch_execute("BEGIN").await.unwrap();
    tokio::time::timeout(Duration::from_secs(15), async {
        let mut poll = tokio::time::interval(Duration::from_millis(20));
        loop {
            poll.tick().await;
            if observer.query_opt(
                "SELECT generation FROM main.broker_ownership WHERE holder_id IS NULL FOR UPDATE", &[]
            ).await.unwrap().is_some() { break; }
        }
    }).await.expect("the first owner surrenders its lease");
    let other = temp_path("standby-other.audit.sqlite");
    let original = std::fs::read_to_string(&site.config_path).unwrap();
    edit_reload_config(&site.config_path, |raw| {
        raw.replace(site.audit.to_str().unwrap(), other.to_str().unwrap())
    });
    broker.stage().await;
    assert!(!other.exists());
    tokio::time::timeout(Duration::from_secs(5), async {
        while broker.first_locks.upgrade().is_some() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the original snapshot and staged locks have been released");
    // Only the parked writer can retain the first path's exclusive lock.
    let first = fake_config(site.audit.to_str().unwrap());
    let conflict =
        StateLockSet::acquire_audit_for_config(&first, &site.config_path, &TEST_LOCK_HOLDER)
            .unwrap_err();
    assert_eq!(conflict.kind(), StateLockFailureKind::Held);
    std::fs::write(&site.config_path, original).unwrap();
    broker.stage().await;
    assert_eq!(
        probe(&broker.app, "/v1/readyz").await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    observer.batch_execute("ROLLBACK").await.unwrap();

    wait_ready(&broker.app).await;
    let reply = invoke_fake_project(
        broker.app.clone(),
        "127.0.0.1:41010",
        "restaged-audit",
        "TEST",
    )
    .await;
    assert_eq!(reply.status(), StatusCode::OK);
    drop(reply);
    assert_eq!(
        require_audit_request(&site.audit, "restaged-audit", "fake", "echo").len(),
        1
    );
    assert!(!other.exists());
    broker.stop().await;
    StateLockSet::acquire_audit_for_config(&first, &site.config_path, &TEST_LOCK_HOLDER).unwrap();
}

#[tokio::test]
async fn failed_activation_retains_local_audit_for_the_next_claim() {
    use agent_access_core::postgresql::test_support::test_client;

    let site = Site::new().await;
    let audit = temp_path("activation.audit.jsonl");
    edit_reload_config(&site.config_path, |raw| {
        raw.replace("type = \"sqlite\"", "type = \"jsonl\"")
            .replace(site.audit.to_str().unwrap(), audit.to_str().unwrap())
    });
    let broker = ManagedProcess::start(&site).await;
    wait_ready(&broker.app).await;
    let observer = test_client(site.db.config()).await;
    // Keep the schema fingerprint eligible for election. Deny only the
    // grant read in startup reconciliation, after acquisition of the writer.
    observer
        .batch_execute("REVOKE SELECT ON main.application_grants FROM broker")
        .await
        .unwrap();
    broker.first.withdraw();
    tokio::time::timeout(Duration::from_secs(30), async {
        let mut poll = tokio::time::interval(Duration::from_millis(20));
        loop {
            poll.tick().await;
            if read_audit_records(&audit).iter().any(|event| {
                event["action"] == "applications.tokens.reconciled"
                    && event["decision"] == "error"
                    && event["providerAudit"]["application"]["trigger"] == "startup"
                    && event["providerAudit"]["application"]["reason"] == "reconciliation_failed"
            }) {
                break;
            }
        }
    })
    .await
    .expect("a second claim tried to reconcile the managed store");
    assert_eq!(
        probe(&broker.app, "/v1/readyz").await,
        StatusCode::SERVICE_UNAVAILABLE
    );

    let saved = audit.with_extension("saved");
    std::fs::rename(&audit, &saved).unwrap();
    std::fs::create_dir(&audit).unwrap();
    observer
        .batch_execute("GRANT SELECT ON main.application_grants TO broker")
        .await
        .unwrap();
    // A fresh open would reject the directory. The next term can still
    // serve while the original writer is offline.
    wait_ready(&broker.app).await;
    let generation = status(&broker.app).await["ownership"]["generation"]
        .as_i64()
        .unwrap();
    assert!(generation >= broker.first.id().generation + 2);
    let reply = invoke_fake_project(
        broker.app.clone(),
        "127.0.0.1:41008",
        "during-audit-outage",
        "TEST",
    )
    .await;
    assert_eq!(reply.status(), StatusCode::OK);
    assert_eq!(response_json(reply).await["result"]["message"], "hello");
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut poll = tokio::time::interval(Duration::from_millis(50));
        loop {
            poll.tick().await;
            let audit = &status(&broker.app).await["audit"]["delivery"];
            if audit["healthy"] == false && audit["dropped"].as_u64().unwrap() > 0 {
                break;
            }
        }
    })
    .await
    .expect("the original writer reports an actual failed append");
    std::fs::remove_dir(&audit).unwrap();
    std::fs::rename(saved, &audit).unwrap();
    let reply = invoke_fake_project(
        broker.app.clone(),
        "127.0.0.1:41009",
        "after-audit-outage",
        "TEST",
    )
    .await;
    assert_eq!(reply.status(), StatusCode::OK);
    drop(reply);
    assert_eq!(
        require_audit_request(&audit, "after-audit-outage", "fake", "echo").len(),
        1
    );
    broker.stop().await;
}

#[tokio::test]
async fn request_snapshot_poll_interval_reload_compares_effective_durations() {
    let site = Site::new().await;
    let broker = site.start().await;
    let original = site.approval().await;
    edit_reload_config(&site.config_path, |raw| {
        raw.replace(
            "[postgresql]",
            "[postgresql]\nrequest_snapshot_poll_interval = \"5s\"\nrequest_snapshot_refresh_interval = \"4m\"\nrequest_snapshot_max_age = \"300s\"",
        )
    });
    let equivalent = broker.running().reload().await.unwrap();
    assert!(equivalent.is_success(), "{equivalent:?}");
    for (key, default, changed) in [
        ("request_snapshot_poll_interval", "5s", "20m"),
        ("request_snapshot_refresh_interval", "4m", "2m"),
        ("request_snapshot_max_age", "300s", "10m"),
    ] {
        let from = format!(r#"{key} = "{default}""#);
        let to = format!(r#"{key} = "{changed}""#);
        edit_reload_config(&site.config_path, |raw| raw.replace(&from, &to));
        let denied = broker.running().reload().await.unwrap();
        assert!(!denied.is_success(), "{denied:?}");
        assert_eq!(denied.reason_code(), Some("config_admission_failed"));
        let reason = denied.message().unwrap();
        assert!(reason.contains("PostgreSQL") && reason.contains("restart"));
        edit_reload_config(&site.config_path, |raw| raw.replace(&to, &from));
    }
    assert_eq!(site.approval().await, original);
    assert_eq!(
        broker
            .state()
            .current()
            .runtime
            .config()
            .postgresql
            .as_ref()
            .unwrap()
            .request_snapshot_poll_interval,
        Duration::from_secs(5)
    );
    assert!(broker.stop().await.is_clean());
}

#[tokio::test]
async fn max_data_connections_reload_accepts_default_and_requires_restart_on_change() {
    let site = Site::new().await;
    let broker = site.start().await;
    let original = site.approval().await;
    edit_reload_config(&site.config_path, |raw| {
        raw.replace("[postgresql]", "[postgresql]\nmax_data_connections = 8")
    });
    let equivalent = broker.running().reload().await.unwrap();
    assert!(equivalent.is_success(), "{equivalent:?}");
    edit_reload_config(&site.config_path, |raw| {
        raw.replace("max_data_connections = 8", "max_data_connections = 16")
    });
    let denied = broker.running().reload().await.unwrap();
    assert!(!denied.is_success(), "{denied:?}");
    assert_eq!(denied.reason_code(), Some("config_admission_failed"));
    assert!(denied.message().unwrap().contains("restart"));
    assert_eq!(site.approval().await, original);
    assert_eq!(
        broker
            .state()
            .current()
            .runtime
            .config()
            .postgresql
            .as_ref()
            .unwrap()
            .max_data_connections,
        8
    );
    assert!(broker.stop().await.is_clean());
}

#[tokio::test]
async fn only_an_approved_reconciled_target_is_published_and_ready() {
    let site = Site::new().await;
    let broker = site.start().await;
    let app = broker.app();
    wait_ready(&app).await;
    let before = status(&app).await;
    assert_eq!(before["ownership"]["role"], "serving");
    assert_eq!(before["ownership"]["generation"], 1);
    assert_eq!(before["ownership"]["approvedConfigurationRevision"], 1);
    assert_eq!(before["ownership"]["appliedConfigurationRevision"], 1);
    let storage = &before["managedStorage"];
    chrono::DateTime::parse_from_rfc3339(storage["sampledAt"].as_str().unwrap()).unwrap();
    assert_eq!(storage["dataPool"]["maxSize"], 8);
    assert_eq!(storage["requestSnapshot"]["pollIntervalMs"], 5000);
    assert_eq!(storage.get("policyConfirmation"), Some(&Value::Null));
    let state = broker.state();
    let first = state.current();
    let term = first.runtime.managed_store().unwrap().term().clone();
    assert!(
        !before
            .to_string()
            .contains(&term.id().holder_id.to_string())
    );
    let old = term.admit().unwrap();
    edit_reload_config(&site.config_path, |raw| {
        raw.replace("value = \"TEST\"", "value = \"NEXT\"")
    });
    let denied = broker.running().reload().await.unwrap();
    assert!(!denied.is_success(), "{denied:?}");
    assert_eq!(denied.reason_code(), Some("config_admission_failed"));
    let diagnostic = denied.message().unwrap();
    assert!(diagnostic.contains("differ from approved revision 1"));
    assert!(diagnostic.contains("candidate also uses revision 1"));
    assert!(diagnostic.contains("set configuration_revision to 2"));
    assert_eq!(
        status(&app).await["lastReloadAttempt"]["message"],
        diagnostic
    );

    let captured = install_trace_capture().start();
    captured.run(old.scope(state.reload_from_signal())).await;
    let response = captured
        .run(admin_request(
            app.clone(),
            Method::POST,
            "/v1/admin/config/reload",
            Some("owner-revision"),
            Some("admin-token"),
        ))
        .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = response_json(response).await;
    assert_eq!(body["reasonCode"], "config_admission_failed");
    assert_eq!(body["error"]["message"], diagnostic);
    let events = captured.take_events();
    for request in ["signal", "owner-revision"] {
        let failed = event_by_name_and_agent(&events, "config_reload_failed", request);
        assert_eq!(string_field(failed, "revisionDiagnostic"), Some(diagnostic));
    }
    assert!(old.can_dispatch());
    assert_eq!(site.approval().await.configuration_revision, 1);
    assert!(
        !read_audit_records(&site.audit)
            .iter()
            .any(|record| { record["action"] == "config.reload" && record["decision"] == "allow" })
    );

    let barrier = Barrier(Arc::default());
    *state.application_reconciliation_barrier.lock().unwrap() = Some(barrier.0.clone());
    edit_reload_config(&site.config_path, |raw| {
        raw.replace("configuration_revision = 1", "configuration_revision = 2")
    });
    let reload = tokio::spawn(admin_request(
        app.clone(),
        Method::POST,
        "/v1/admin/config/reload",
        Some("ownership-change"),
        Some("admin-token"),
    ));
    tokio::time::timeout(Duration::from_secs(20), barrier.0.reached.notified())
        .await
        .expect("pending target reaches reconciliation");
    let pending = site.approval().await;
    assert!(pending.pending);
    assert_eq!(pending.configuration_revision, 2);
    assert_eq!(state.current().generation, 1);
    assert!(!old.can_commit());
    assert!(!old.can_dispatch());
    assert_eq!(probe(&app, "/v1/healthz").await, StatusCode::OK);
    assert_eq!(
        probe(&app, "/v1/readyz").await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        probe(&app, "/v1/admin/config/status").await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    let business =
        invoke_fake_project(app.clone(), "127.0.0.1:41000", "pending-denied", "TEST").await;
    assert_eq!(business.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        response_json(business).await["result"],
        serde_json::json!({"executionState": "not_dispatched", "retrySafe": true})
    );
    drop(barrier);
    let accepted = reload.await.unwrap();
    let code = accepted.status();
    let body = response_json(accepted).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    assert!(!old.can_dispatch());
    drop(old);
    let published = state.current();
    assert!(!Arc::ptr_eq(
        &first.readiness_cache,
        &published.readiness_cache
    ));
    assert!(published.verified_material_at().unwrap() > first.verified_material_at().unwrap());
    assert_eq!(probe(&app, "/v1/readyz").await, StatusCode::OK);
    drop(published);
    let after = status(&app).await;
    assert_eq!(after["generation"], 2);
    assert_eq!(after["ownership"]["generation"], 1);
    assert_eq!(after["ownership"]["appliedConfigurationRevision"], 2);
    assert_eq!(after["ownership"]["approvedConfigurationRevision"], 2);
    assert_eq!(after["ownership"]["reconciliation"], "complete");
    assert!(!site.approval().await.pending);
    let before = invoke_fake_project(app.clone(), "127.0.0.1:41000", "old-denied", "TEST").await;
    assert_eq!(before.status(), StatusCode::FORBIDDEN);
    let after = invoke_fake_project(app.clone(), "127.0.0.1:41001", "new-allowed", "NEXT").await;
    assert_eq!(after.status(), StatusCode::OK);
    drop((before, after, app, state, first));
    let report = broker.stop().await;
    assert!(report.is_clean(), "{report:?}");
    assert!(!term.serving());
}

#[tokio::test]
async fn reload_refuses_missing_or_replaced_encryption_keys_before_approval() {
    let site = Site::new().await;
    let broker = site.start().await;
    let app = broker.app();
    wait_ready(&app).await;
    let snapshot = broker.state().current();
    let store = snapshot.runtime.managed_store().unwrap();
    let permit = store.term().admit().unwrap();
    // Creating a human also writes an encrypted identity token. No
    // provider or imported service needs to be enabled to retain a key.
    store
        .create_principal(
            agent_access_core::PrincipalWriteRequest {
                principal_id: "alice".to_owned(),
                kind: "user".to_owned(),
                role: agent_access_core::PrincipalRole::User,
                self_service_enabled: None,
                display_name: None,
                email: None,
                external_subject: None,
                created_by: "admin".to_owned(),
                agent_token_issuance: Default::default(),
            },
            &agent_access_core::ConfiguredExecutionContexts::from_config(None).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        store.active_credential_key_ids().await.unwrap(),
        ["fixture"]
    );
    let original = std::fs::read_to_string(&site.config_path).unwrap();
    let next = original
        .replace("configuration_revision = 1", "configuration_revision = 2")
        .replace("key_set_revision = 1", "key_set_revision = 2");
    let key_path = site.config_path.with_extension("identity-key");
    let key = std::fs::read(&key_path).unwrap();
    for (candidate, reason) in [
        (
            next.replace("\"fixture\"", "\"replacement\""),
            "encryption key is missing: fixture",
        ),
        (next.clone(), "material changed for referenced key fixture"),
    ] {
        std::fs::write(&site.config_path, candidate).unwrap();
        std::fs::write(
            &key_path,
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([25_u8; 32]),
        )
        .unwrap();
        let result = broker.running().reload().await.unwrap();
        assert!(!result.is_success(), "{result:?}");
        assert!(result.message().unwrap().contains(reason), "{result:?}");
        let approval = site.approval().await;
        assert_eq!(approval.configuration_revision, 1);
        assert!(!approval.pending);
        assert!(permit.can_dispatch());
        assert_eq!(probe(&app, "/v1/readyz").await, StatusCode::OK);
        assert!(snapshot.verified_material_at().is_some());
    }
    // The same change with the correct bytes can be approved and served.
    std::fs::write(&key_path, key).unwrap();
    let result = broker.running().reload().await.unwrap();
    assert!(result.is_success(), "{result:?}");
    assert_eq!(site.approval().await.configuration_revision, 2);
    assert_eq!(probe(&app, "/v1/readyz").await, StatusCode::OK);
    drop((app, permit, snapshot));
    assert!(broker.stop().await.is_clean());
}

#[tokio::test]
async fn a_lost_integrity_reader_during_reload_can_recover_in_the_pending_revision() {
    let site = Site::new().await;
    let broker = site.start().await;
    let app = broker.app();
    wait_ready(&app).await;
    let barrier = Barrier(Arc::default());
    *broker
        .state()
        .application_reconciliation_barrier
        .lock()
        .unwrap() = Some(barrier.0.clone());
    edit_reload_config(&site.config_path, |raw| {
        raw.replace("configuration_revision = 1", "configuration_revision = 2")
            .replace("value = \"TEST\"", "value = \"NEXT\"")
    });
    let reload = tokio::spawn(admin_request(
        app.clone(),
        Method::POST,
        "/v1/admin/config/reload",
        Some("reader-disconnected"),
        Some("admin-token"),
    ));
    tokio::time::timeout(Duration::from_secs(20), barrier.0.reached.notified())
        .await
        .expect("approval precedes the final integrity scan");
    assert!(site.approval().await.pending);
    let holder = agent_access_core::postgresql::test_support::test_client(site.db.config()).await;
    holder
        .batch_execute(
            "BEGIN; SET LOCAL idle_in_transaction_session_timeout='30s';
             LOCK TABLE main.credential_secret_material IN ACCESS EXCLUSIVE MODE",
        )
        .await
        .unwrap();
    drop(barrier);
    // Interrupt only the connection actually waiting for this fixture's
    // table. The one-slot integrity reader must be replaced for a retry.
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(row) = holder
                .query_opt(
                    "SELECT pg_terminate_backend(pid) FROM pg_locks
                     WHERE relation='main.credential_secret_material'::regclass AND NOT granted
                       AND pg_backend_pid() = ANY(pg_blocking_pids(pid))",
                    &[],
                )
                .await
                .unwrap()
            {
                assert!(row.get::<_, bool>(0));
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("observed and interrupted the first scan");
    holder.batch_execute("ROLLBACK").await.unwrap();
    let response = reload.await.unwrap();
    let code = response.status();
    let body = response_json(response).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    let after = status(&app).await;
    assert_eq!(after["generation"], 2);
    assert_eq!(after["ownership"]["generation"], 1);
    assert_eq!(after["ownership"]["appliedConfigurationRevision"], 2);
    assert!(!site.approval().await.pending);
    assert_eq!(probe(&app, "/v1/readyz").await, StatusCode::OK);
    drop(app);
    assert!(broker.stop().await.is_clean());
}

#[tokio::test]
async fn a_streamed_response_holds_its_term_and_prevents_an_early_release() {
    let site = Site::new().await;
    let broker = site.start().await;
    let app = broker.app();
    let snap = broker.state().current();
    let term = snap.runtime.managed_store().unwrap().term().clone();
    let response =
        invoke_fake_project(app.clone(), "127.0.0.1:41003", "held-response", "TEST").await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(term.outstanding() > 0);
    let shutdown = tokio::spawn(broker.stop());
    tokio::time::timeout(Duration::from_secs(5), async {
        while term.serving() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("stop closes admission");
    assert!(!shutdown.is_finished());
    assert_eq!(
        probe(&app, "/v1/readyz").await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(term.outstanding() > 0);
    drop((response, app, snap));
    let report = shutdown.await.unwrap();
    assert!(report.is_clean(), "{report:?}");
    assert_eq!(term.outstanding(), 0);
}

#[tokio::test]
async fn audit_write_failure_allows_reconfirmation_and_planned_handoff() {
    use agent_access_core::postgresql::test_support::test_client;

    let site = Site::new().await;
    let primary = site.start().await;
    let app = primary.app();
    wait_ready(&app).await;
    let runtime = primary.runtime();
    let term = runtime.managed_store().unwrap().term().clone();
    let first = term.id();
    let observer = test_client(site.db.config()).await;

    // Block only this owner's local audit writes. Keep the transaction open
    // until the peer has taken over and answered a business request.
    let path = site.audit.clone();
    let blocker = tokio::task::spawn_blocking(move || {
        let db = rusqlite::Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE,
        )
        .unwrap();
        db.busy_timeout(Duration::from_secs(5)).unwrap();
        db.execute_batch("BEGIN IMMEDIATE").unwrap();
        db
    })
    .await
    .unwrap();
    assert_eq!(runtime.audit_delivery_status()["healthy"], true);
    let response =
        invoke_fake_project(app.clone(), "127.0.0.1:41005", "blocked-audit", "TEST").await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response_json(response).await["result"]["message"], "hello");
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let delivery = runtime.audit_delivery_status();
            if delivery["healthy"] == false && delivery["dropped"].as_u64().unwrap() > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the SQLite writer observed and reported the failed append");

    // Invalidate cached readiness and force the real supervisor to renew
    // and recheck this activation while audit storage remains unavailable.
    let confirmation = term.confirmed();
    let admission = term.admission_generation();
    term.reconfirm();
    wait_ready(&app).await;
    assert!(term.serving());
    assert!(term.confirmed() > confirmation);
    assert!(term.admission_generation() > admission);
    assert_eq!(
        primary.runtime().managed_store().unwrap().term().id(),
        first
    );
    assert_eq!(runtime.audit_delivery_status()["healthy"], false);

    // The second listener serves probes in standby. Its startup future
    // resolves only after publishing a new, approved activation.
    let config = temp_path("standby.toml");
    let token = temp_path("standby.service-token");
    std::fs::write(&token, "service-token").unwrap();
    write_reload_config_with_managed_store(
        &config,
        &temp_path("standby.audit.sqlite"),
        &token,
        &temp_path("standby.spool"),
        &site.db,
        site.id,
    );
    edit_reload_config(&config, |raw| {
        raw.replace("[deployment]", "[deployment]\nnode_id = \"standby\"")
    });
    let peer = TestBroker::builder_at(config).body_hard_cap(4096);
    let url = format!("{}/v1/readyz", peer.public_url());
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(15))
        .build()
        .unwrap();
    let standby = TestBroker::start_with(peer);
    tokio::pin!(standby);
    tokio::select! {
        _ = &mut standby => panic!("peer activated while the primary was serving"),
        response = client.get(url).send() => {
            assert_eq!(response.unwrap().status(), StatusCode::SERVICE_UNAVAILABLE);
        }
    }

    // A real response owner must still drain before surrender.
    let held = invoke_fake_project(app.clone(), "127.0.0.1:41006", "held-on-primary", "TEST").await;
    assert_eq!(held.status(), StatusCode::OK);
    primary.running().shutdown();
    tokio::time::timeout(Duration::from_secs(5), async {
        while term.serving() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("stop closes primary admission");
    assert!(term.outstanding() > 0);
    let lease_until: SystemTime = observer
        .query_one(
            "SELECT lease_until FROM main.broker_ownership
              WHERE holder_id = $1 AND generation = $2",
            &[&first.holder_id, &first.generation],
        )
        .await
        .unwrap()
        .get(0);
    drop((held, runtime, app));

    let successor = tokio::time::timeout(Duration::from_secs(40), standby)
        .await
        .expect("the standby publishes after planned surrender");
    wait_ready(&successor.app()).await;
    let next = successor.runtime().managed_store().unwrap().term().id();
    assert_eq!(next.generation, first.generation + 1);
    assert_ne!(next.holder_id, first.holder_id);
    assert_eq!(term.outstanding(), 0);
    assert!(term.admit().is_err());
    // Compare timestamps from the same PostgreSQL server. A claim after
    // expiry would pass a readiness-only test even if surrender failed.
    let claimed_at: SystemTime = observer
        .query_one(
            "SELECT claimed_at FROM main.broker_ownership WHERE holder_id = $1 AND generation = $2",
            &[&next.holder_id, &next.generation],
        )
        .await
        .unwrap()
        .get(0);
    assert!(
        claimed_at < lease_until,
        "standby had to wait for lease expiry"
    );
    let response =
        invoke_fake_project(successor.app(), "127.0.0.1:41007", "after-handoff", "TEST").await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response_json(response).await["result"]["message"], "hello");
    tokio::task::spawn_blocking(move || blocker.execute_batch("ROLLBACK"))
        .await
        .unwrap()
        .unwrap();
    assert!(primary.stop().await.is_clean());
    assert!(successor.stop().await.is_clean());
}

#[tokio::test]
async fn a_blocked_surrender_shares_the_absolute_service_shutdown_deadline() {
    use agent_access_core::postgresql::{ownership::OwnershipError, test_support::test_client};

    let site = Site::new().await;
    let broker = TestBroker::builder_at(&site.config_path)
        .body_hard_cap(4096)
        .shutdown_timeout(Duration::from_millis(300))
        .initialize_managed()
        .start()
        .await
        .unwrap();
    let term = broker
        .reloadable_state()
        .current()
        .runtime
        .managed_store()
        .unwrap()
        .term()
        .clone();
    let holder = test_client(site.db.config()).await;
    holder
        .batch_execute("BEGIN; SELECT 1 FROM main.broker_ownership FOR UPDATE")
        .await
        .unwrap();
    broker.shutdown();
    let result = tokio::time::timeout(Duration::from_secs(3), broker.join())
        .await
        .expect("a pending guard cannot stall service shutdown indefinitely");
    assert!(matches!(
        result.unwrap_err().downcast_ref::<OwnershipError>(),
        Some(OwnershipError::IncompleteDrain)
    ));
    assert!(term.admit().is_err());
    holder.batch_execute("ROLLBACK").await.unwrap();
    let generation: i64 = holder
        .query_one(
            "SELECT generation FROM main.broker_ownership WHERE holder_id IS NOT NULL",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(generation, term.id().generation);
}

#[tokio::test]
async fn probes_do_not_scan_encrypted_tables_and_a_failed_sweep_closes_readiness() {
    let site = Site::new().await;
    let broker = site.start().await;
    let app = broker.app();
    wait_ready(&app).await;
    let holder = agent_access_core::postgresql::test_support::test_client(site.db.config()).await;
    holder
        .batch_execute(
            "BEGIN; SET LOCAL idle_in_transaction_session_timeout='30s';
         LOCK TABLE main.credential_secret_material IN ACCESS EXCLUSIVE MODE",
        )
        .await
        .unwrap();

    // Expire the cheap dependency check. Fetching even an empty encrypted
    // table here would wait for the lock and fail the one-second check.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let replies = futures_util::future::join_all((0..32).map(|_| probe(&app, "/v1/readyz"))).await;
    assert!(
        replies.iter().all(|reply| *reply == StatusCode::OK),
        "{replies:?}"
    );

    // A full pass waits for the lock. A single failed lock wait is not
    // evidence of bad ciphertext and cannot discard the previous result.
    let runtime = broker.runtime();
    let store = runtime.managed_store().unwrap();
    let generation = store.integrity_generation();
    let (full, cheap) = tokio::join!(runtime.managed_integrity(), probe(&app, "/v1/readyz"));
    assert!(full.is_err());
    assert_eq!(cheap, StatusCode::OK);
    assert_eq!(store.integrity_generation(), generation);
    assert_eq!(probe(&app, "/v1/readyz").await, StatusCode::OK);
    holder.batch_execute("ROLLBACK").await.unwrap();

    // A known schema error closes readiness immediately, including hits
    // in the cheap cache. Recovery requires a successful background pass.
    holder
        .batch_execute("CREATE TABLE main.unexpected_material (id bigint PRIMARY KEY)")
        .await
        .unwrap();
    assert!(runtime.managed_integrity().await.is_err());
    assert!(store.integrity_generation() > generation);
    assert_eq!(
        probe(&app, "/v1/readyz").await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(probe(&app, "/v1/healthz").await, StatusCode::OK);
    holder
        .batch_execute("DROP TABLE main.unexpected_material")
        .await
        .unwrap();
    wait_ready(&app).await;
    assert_eq!(status(&app).await["ownership"]["generation"], 1);
    drop((app, runtime));
    assert!(broker.stop().await.is_clean());
}

#[tokio::test]
async fn import_publication_keeps_the_verified_settings_and_keys_ready() {
    let site = Site::new().await;
    let hash = site.config_path.with_extension("token-key");
    std::fs::write(
        &hash,
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([77_u8; 32]),
    )
    .unwrap();
    edit_reload_config(&site.config_path, |raw| {
        let mut config: toml::Table = toml::from_str(&raw).unwrap();
        let imports: toml::Table = toml::from_str(&format!(
            r#"
[identity]
mode = "required"
authority = "managed"

[[identity.sources]]
name = "broker"
type = "broker_tokens"
header = "Authorization"
scheme = "Bearer"

[broker_tokens]
hash_key_ref = "file:{}"

[management]
enabled = true

[policy]
authority = "managed"
default_decision = "deny"

[imports]
enabled = true
allowed_kinds = ["mcp_http"]
allowed_endpoints = ["https://synthetic.invalid/mcp"]
"#,
            hash.display()
        ))
        .unwrap();
        config.extend(imports);
        let postgres = config
            .get_mut("postgresql")
            .unwrap()
            .as_table_mut()
            .unwrap();
        postgres.insert("request_snapshot_poll_interval".into(), "1s".into());
        postgres.insert("policy_max_age".into(), "30s".into());
        toml::to_string(&config).unwrap()
    });
    let broker = site.start().await;
    let app = broker.app();
    wait_ready(&app).await;
    let state = broker.state();
    let first = state.current();
    let completed = first.verified_material_at().unwrap();
    tokio::time::timeout(Duration::from_secs(15), async {
        while !first.runtime.policy_available() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("initial policy confirmation");
    let confirmed = first.runtime.policy_confirmation_status();
    assert_eq!(confirmed["available"], true);
    assert_eq!(confirmed["maxAgeMs"], 30000);
    assert!(confirmed["ageMs"].is_number());
    let store = first.runtime.managed_store().unwrap();
    let permit = store.term().admit().unwrap();
    // The import writer rechecks the actor inside its own transaction.
    permit
        .scope(
            store.create_principal(
                PrincipalWriteRequest {
                    principal_id: "admin".into(),
                    kind: "user".into(),
                    role: agent_access_core::PrincipalRole::Admin,
                    self_service_enabled: None,
                    agent_token_issuance: Default::default(),
                    display_name: None,
                    email: None,
                    external_subject: None,
                    created_by: "test".into(),
                },
                &agent_access_core::ConfiguredExecutionContexts::from_config(
                    first.runtime.config().execution_context.as_ref(),
                )
                .unwrap(),
            ),
        )
        .await
        .unwrap();
    permit
        .scope(
            state.imported_service_mutation(first.clone(), |runtime| async move {
                let mut definition = super::imports_foundation::definition();
                definition.adapter_kind = "mcp_http".into();
                let draft = super::imports_foundation::commit_draft(&runtime, definition).await?;
                // Let the host publish both versions and the runtime together.
                // Force a read in the commit-to-publication gap. The
                // mutation guard protects the in-progress catalog swap.
                let store = runtime.managed_store().unwrap();
                store.activate_request_snapshot().await;
                assert!(runtime.policy_available());
                Ok((draft, ()))
            }),
        )
        .await
        .unwrap();
    let next = state.current();
    assert!(!Arc::ptr_eq(&first, &next));
    assert!(
        next.runtime
            .imported_catalog()
            .service("observability")
            .is_some()
    );
    assert_eq!(next.verified_material_at(), Some(completed));
    assert!(
        first
            .runtime
            .imported_catalog()
            .service("observability")
            .is_none()
    );
    assert!(first.runtime.policy_available());
    assert!(next.runtime.policy_available());
    store.activate_request_snapshot().await;
    assert!(next.runtime.policy_available());
    assert!(store.term().serving());
    assert_eq!(probe(&app, "/v1/readyz").await, StatusCode::OK);
    drop((first, next, permit, state, app));
    assert!(broker.stop().await.is_clean());
}

#[tokio::test]
async fn same_term_recovery_keeps_the_scan_timestamp_without_an_extra_connection() {
    let site = Site::new().await;
    let broker = site.start().await;
    let app = broker.app();
    wait_ready(&app).await;
    let runtime = broker.runtime();
    let store = runtime.managed_store().unwrap();
    let term = store.term().clone();
    let original = term.id();
    let holder = agent_access_core::postgresql::test_support::test_client(site.db.config()).await;
    // Reconnect still runs schema admission. Only the material scan can
    // be reused. No new connection may start during the recoveries.
    let completed = broker.state().current().verified_material_at().unwrap();
    holder
        .batch_execute("ALTER DATABASE broker_test CONNECTION LIMIT 0")
        .await
        .unwrap();
    assert!(
        store
            .driver()
            .probe()
            .await
            .unwrap_err()
            .is_connection_limit()
    );
    for _ in 0..2 {
        let old = term.admit().unwrap();
        term.reconfirm();
        assert!(!old.can_dispatch());
        wait_ready(&app).await;
        assert!(term.serving());
        assert!(!old.can_dispatch());
        assert!(term.admission_generation() > old.generation());
        assert_eq!(
            broker.state().current().verified_material_at(),
            Some(completed)
        );
        assert_eq!(
            broker.runtime().managed_store().unwrap().term().id(),
            original
        );
    }
    holder
        .batch_execute("ALTER DATABASE broker_test CONNECTION LIMIT -1")
        .await
        .unwrap();
    store.driver().probe().await.unwrap();
    drop((app, runtime));
    assert!(broker.stop().await.is_clean());
}

#[tokio::test]
async fn single_data_connection_host_serves_startup_admin_writes_and_reloads() {
    let site = Site::new().await;
    edit_reload_config(&site.config_path, |raw| {
        raw.replace("[postgresql]", "[postgresql]\nmax_data_connections = 1")
    });
    let broker = site.start().await;
    let app = broker.app();
    wait_ready(&app).await;

    let runtime = broker.runtime();
    let store = runtime.managed_store().unwrap();
    assert_eq!(status(&app).await["ownership"]["generation"], 1);

    // Exercise admin HTTP reads + store mutations + background snapshot worker
    // under a 1-connection ordinary data pool (verifying no store/host path
    // holds two ordinary data checkouts simultaneously).
    store
        .create_principal(
            agent_access_core::PrincipalWriteRequest {
                principal_id: "single-conn-user".into(),
                kind: "user".into(),
                display_name: None,
                email: None,
                external_subject: None,
                created_by: "admin".into(),
                role: agent_access_core::PrincipalRole::User,
                self_service_enabled: None,
                agent_token_issuance: Default::default(),
            },
            &agent_access_core::ConfiguredExecutionContexts::from_config(None).unwrap(),
        )
        .await
        .unwrap();

    let principals = admin_request(
        app.clone(),
        Method::GET,
        "/v1/admin/principals",
        Some("single-conn-list"),
        Some("admin-token"),
    )
    .await;
    assert_eq!(principals.status(), StatusCode::OK);
    let body = response_json(principals).await;
    assert!(body["result"].to_string().contains("single-conn-user"));

    store
        .upsert_principal_service_limit(agent_access_core::PrincipalServiceLimitWriteRequest {
            principal_id: "single-conn-user".into(),
            service: "gitlab".into(),
            actor: "admin".into(),
            limit: agent_access_core::InvocationLimit::new(15, 60).unwrap(),
        })
        .await
        .unwrap();
    let limit = store
        .principal_service_limit("single-conn-user", "gitlab")
        .await
        .unwrap()
        .expect("saved limit");
    assert_eq!(limit.requests, 15);
    assert_eq!(probe(&app, "/v1/readyz").await, StatusCode::OK);

    drop((app, runtime));
    assert!(broker.stop().await.is_clean());
}

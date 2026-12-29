//! Test-only peer commits on a private primary. Production changes go
//! through the broker's mutation APIs.
use super::*;
use tokio::sync::Mutex as PublicationLock;

async fn fixture() -> BrokerRuntime {
    let mut config = managed_policy_fake_config().await;
    config.credentials.service.insert(
        "fake".into(),
        fake_service_credential(format!(
            "file:{}",
            write_temp_secret("fake-token").display()
        )),
    );
    seed_managed_policy_grant(
        &config,
        ManagedPolicyGrantSeed {
            grant_id: "grant-active",
            grant_order: 0,
            subjects: vec!["group:anonymous"],
            service: "fake",
            actions: vec!["echo"],
            resources: json!({"resourceIds":["fake-project-TEST"]}),
            credential_mode: "service",
            priority: Some(5),
            version: 2,
            generation: 7,
        },
    )
    .await;
    let runtime = BrokerRuntime::new(config).await.unwrap();
    runtime.publish_policy_versions();
    runtime
        .managed_store()
        .unwrap()
        .activate_request_snapshot()
        .await;
    assert_eq!(runtime.policy_confirmation_status()["state"], "confirmed");
    runtime
}

// Exercise the same caller selection as the catalog endpoint. In particular,
// a successful resolve before publication must never survive a removed grant.
async fn stdio_resolves_echo(
    runtime: &BrokerRuntime,
) -> Result<bool, agent_access_provider::ProviderReason> {
    use crate::mcp::{
        McpView, OutputSchemas, StdioOperation, StdioReply, StdioRequest, StdioResult, StdioTarget,
    };
    let selection = runtime
        .discovery_selection()
        .map_err(|error| error.reason_code())?;
    let document = selection
        .stdio_document(
            &IdentityContext::anonymous(),
            Some(&ExecutionContext::new("default").unwrap()),
            &StdioRequest {
                view: McpView::Aggregate,
                schemas: OutputSchemas::Off,
                preference: None,
                operation: StdioOperation::Resolve {
                    name: "fake_echo".into(),
                },
            },
        )
        .await
        .unwrap();
    let bytes: Vec<_> = document.into_chunks().flatten().collect();
    let result = serde_json::from_slice::<StdioReply<Value>>(&bytes)
        .unwrap()
        .result;
    match result {
        StdioResult::Resolve {
            target: StdioTarget::Unavailable,
            ..
        } => Ok(false),
        StdioResult::Resolve {
            target: StdioTarget::Action(action),
            ..
        } => {
            assert_eq!(action.service, "fake");
            assert_eq!(action.action, "echo");
            Ok(true)
        }
        _ => panic!("unexpected response to stdio resolve"),
    }
}

async fn invoke(runtime: &BrokerRuntime) -> u16 {
    runtime
        .invoke(
            governed(OperationContext {
                agent_request_id: "agent-request".into(),
                broker_request_id: "broker-request".into(),
                identity: IdentityContext::anonymous(),
                service: "fake".into(),
                action: "echo".into(),
                source: SourceContext::unknown(),
            }),
            InvokeRequest::new(json!({"project": "TEST", "message": "hello"})),
        )
        .await
        .status
}

#[tokio::test]
async fn policy_refresh_keeps_serving_through_a_locked_reader_then_enforces_the_removal() {
    let runtime = fixture().await;
    let store = runtime.managed_store().unwrap();
    let db = store.pg_client().await;
    db.batch_execute(
        "BEGIN;
        UPDATE policy_grants SET status='disabled',version=3 WHERE grant_id='grant-active';
        UPDATE policy_revisions SET generation=8 WHERE id=1;
        COMMIT;
        BEGIN;
        LOCK TABLE policy_grants IN ACCESS EXCLUSIVE MODE",
    )
    .await
    .unwrap();
    store.activate_request_snapshot().await;
    assert_eq!(runtime.policy_confirmation_status()["state"], "delayed");
    let publication = PublicationLock::new(());
    let monitor = store.monitor_policy(
        &publication,
        || runtime.clone(),
        |_, _| panic!("unexpected catalog change"),
    );
    let check = async {
        // Observe the real blocked reader, then hold through its lock timeout.
        reader_waiting(&db).await;
        assert_eq!(invoke(&runtime).await, 200);
        tokio::time::sleep(Duration::from_millis(1200)).await;
        assert_eq!(runtime.policy_generation(), 7);
        assert_eq!(invoke(&runtime).await, 200);
        db.batch_execute("ROLLBACK").await.unwrap();
        store.await_policy_catch_up(8, 0).await.unwrap();
        assert!(store.term().accepts_work());
        assert_eq!(runtime.policy_confirmation_status()["state"], "confirmed");
        assert_eq!(invoke(&runtime).await, 403);
    };
    tokio::select! {
        _ = monitor => panic!("valid change retired the owner"),
        result = tokio::time::timeout(Duration::from_secs(12), check) => result.unwrap(),
    }
}

#[tokio::test]
async fn policy_refresh_rejects_a_confirmed_invalid_graph_until_a_local_repair() {
    let runtime = fixture().await;
    let store = runtime.managed_store().unwrap();
    let db = store.pg_client().await;
    db.batch_execute(
        r#"BEGIN;
        UPDATE policy_grants SET actions_json='["unknown"]',version=3 WHERE grant_id='grant-active';
        UPDATE policy_revisions SET generation=8 WHERE id=1;
        COMMIT"#,
    )
    .await
    .unwrap();
    let publication = PublicationLock::new(());
    let check = async {
        assert!(matches!(
            store.await_policy_catch_up(8, 0).await,
            Err(ManagedStoreError::PolicyAuthorityUnavailable(_))
        ));
        assert_eq!(runtime.policy_generation(), 7);
        assert!(!runtime.policy_available());
        assert_eq!(invoke(&runtime).await, 503);
        assert_eq!(
            stdio_resolves_echo(&runtime).await,
            Err(ReasonCode::ManagedStoreUnavailable.into())
        );
        let _guard = publication.lock().await;
        runtime
            .disable_managed_policy_grant(ManagedPolicyGrantStatusRequest {
                grant_id: "grant-active".into(),
                expected_version: 3,
                updated_by: "admin".into(),
            })
            .await
            .unwrap();
        assert_eq!(runtime.policy_generation(), 9);
        assert!(store.term().accepts_work());
        assert!(runtime.policy_available());
        assert_eq!(invoke(&runtime).await, 403);
    };
    tokio::select! {
        _ = store.monitor_policy(&publication, || runtime.clone(), |_, _| panic!("unexpected catalog change")) => panic!("repairable error retired the owner"),
        result = tokio::time::timeout(Duration::from_secs(12), check) => result.unwrap(),
    }
}

#[tokio::test]
async fn policy_refresh_retires_on_confirmed_history_regression() {
    let runtime = fixture().await;
    let store = runtime.managed_store().unwrap();
    store
        .pg_client()
        .await
        .batch_execute("UPDATE policy_revisions SET generation=6 WHERE id=1")
        .await
        .unwrap();
    store.activate_request_snapshot().await;
    assert!(runtime.policy_available());
    let publication = PublicationLock::new(());
    tokio::time::timeout(
        Duration::from_secs(10),
        store.monitor_policy(
            &publication,
            || runtime.clone(),
            |_, _| panic!("unexpected catalog change"),
        ),
    )
    .await
    .unwrap();
    assert!(!store.term().serving());
    assert_eq!(runtime.policy_generation(), 7);
}

#[tokio::test]
async fn policy_refresh_publishes_joint_catalog_and_policy_in_one_owner() {
    let runtime = fixture().await;
    let store = runtime.managed_store().unwrap();
    assert_eq!(stdio_resolves_echo(&runtime).await, Ok(true));
    store
        .pg_client()
        .await
        .batch_execute(
            "BEGIN;
         UPDATE policy_grants SET status='disabled',version=3 WHERE grant_id='grant-active';
         UPDATE policy_revisions SET generation=8 WHERE id=1;
         UPDATE imported_catalog_revision SET revision=revision+1 WHERE singleton=1;
         COMMIT",
        )
        .await
        .unwrap();
    store.activate_request_snapshot().await;
    assert_eq!(invoke(&runtime).await, 200);
    let publication = PublicationLock::new(());
    let installed = ArcSwap::from_pointee(runtime.clone());
    let monitor = store.monitor_policy(
        &publication,
        || (*installed.load_full()).clone(),
        |next, evidence| {
            let next = Arc::new(next);
            evidence.try_publish(&next, || installed.store(next.clone()))
        },
    );
    let check = async {
        store.await_policy_catch_up(8, 1).await.unwrap();
        let current = installed.load_full();
        assert!(store.term().accepts_work());
        assert_eq!(current.policy_generation(), 8);
        assert_eq!(current.import_catalog_revision(), 1);
        assert_eq!(invoke(&current).await, 403);
        assert_eq!(stdio_resolves_echo(&current).await, Ok(false));
    };
    tokio::select! {
        _ = monitor => panic!("valid catalog change retired the owner"),
        result = tokio::time::timeout(Duration::from_secs(12),check) => result.unwrap(),
    }
}

async fn reader_waiting(db: &tokio_postgres::Client) {
    loop {
        let waiting: bool = db.query_one(
                "SELECT EXISTS(SELECT FROM pg_locks WHERE relation='policy_grants'::regclass AND NOT granted)",
                &[],
            ).await.unwrap().get(0);
        if waiting {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn policy_refresh_publishes_intermediate_reads_but_never_overwrites_a_local_winner() {
    for local in [false, true] {
        let runtime = fixture().await;
        let store = runtime.managed_store().unwrap();
        let db = store.pg_client().await;
        db.batch_execute(
            "BEGIN;
             UPDATE policy_revisions SET generation=8 WHERE id=1;
             COMMIT;
             BEGIN;
             LOCK TABLE policy_grants IN ACCESS EXCLUSIVE MODE",
        )
        .await
        .unwrap();
        store.activate_request_snapshot().await;
        assert_eq!(runtime.policy_confirmation_status()["state"], "delayed");
        let publication = PublicationLock::new(());
        let observed = std::sync::Mutex::new(Vec::new());
        let current = || {
            observed.lock().unwrap().push(runtime.policy_generation());
            runtime.clone()
        };
        let check = async {
            reader_waiting(&db).await;
            let hold = publication.lock().await;
            db.batch_execute("COMMIT").await.unwrap();
            if local {
                runtime
                    .disable_managed_policy_grant(ManagedPolicyGrantStatusRequest {
                        grant_id: "grant-active".into(),
                        expected_version: 2,
                        updated_by: "admin".into(),
                    })
                    .await
                    .unwrap();
                assert_eq!(runtime.policy_generation(), 9);
                assert_eq!(invoke(&runtime).await, 403);
            } else {
                db.batch_execute("UPDATE policy_revisions SET generation=9 WHERE id=1")
                    .await
                    .unwrap();
                store.activate_request_snapshot().await;
                assert_eq!(runtime.policy_generation(), 7);
                assert_eq!(invoke(&runtime).await, 200);
            }
            drop(hold);
            // The observer consults the host once to capture a ticket, then
            // once to publish. No further poll is needed to reach generation 9.
            while observed.lock().unwrap().len() < if local { 2 } else { 4 } {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(runtime.policy_generation(), 9);
            assert!(store.term().accepts_work());
            assert_eq!(invoke(&runtime).await, if local { 403 } else { 200 });
            if !local {
                assert!(observed.lock().unwrap().contains(&8));
            }
        };
        tokio::select! {
            _ = store.monitor_policy(&publication, current, |_, _| panic!("unexpected catalog change")) => panic!("ordinary race retired the owner"),
            result = tokio::time::timeout(Duration::from_secs(12),check) => result.unwrap(),
        }
    }
}

#[tokio::test]
async fn policy_refresh_repairs_bad_catalog_and_retries_superseded_publication() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let runtime = fixture().await;
    let store = runtime.managed_store().unwrap();
    let db = store.pg_client().await;
    // Fault injection only. Service records cannot be created like this through the API.
    db.batch_execute(
        "BEGIN;
         INSERT INTO imported_services(service,definition_json,status,version,execution_version,
             created_at,created_by,updated_at,updated_by)
             VALUES ('bad','{}','draft',1,1,'t','admin','t','admin');
         UPDATE imported_catalog_revision SET revision=1 WHERE singleton=1;
         COMMIT",
    )
    .await
    .unwrap();
    let publication = PublicationLock::new(());
    let installed = ArcSwap::from_pointee(runtime.clone());
    let supersede = AtomicBool::new(true);
    let monitor = store.monitor_policy(
        &publication,
        || (*installed.load_full()).clone(),
        |next, evidence| {
            if supersede.swap(false, Ordering::SeqCst) {
                store.driver().invalidate_pools_for_test();
                assert!(!evidence.try_publish(&next, || panic!("stale evidence swapped")));
                assert_eq!(installed.load().import_catalog_revision(), 0);
                assert!(!runtime.policy_available());
                return false;
            }
            let next = Arc::new(next);
            evidence.try_publish(&next, || installed.store(next.clone()))
        },
    );
    let check = async {
        assert!(matches!(
            store.await_policy_catch_up(7, 1).await,
            Err(ManagedStoreError::PolicyAuthorityUnavailable(_))
        ));
        assert_eq!(invoke(&runtime).await, 503);
        db.batch_execute(
            "BEGIN;
             DELETE FROM imported_services WHERE service='bad';
             UPDATE imported_catalog_revision SET revision=2 WHERE singleton=1;
             COMMIT",
        )
        .await
        .unwrap();
        store.await_policy_catch_up(7, 2).await.unwrap();
        assert!(!supersede.load(Ordering::SeqCst));
        let current = installed.load_full();
        assert!(store.term().accepts_work());
        assert_eq!(current.import_catalog_revision(), 2);
        assert_eq!(invoke(&current).await, 200);
    };
    tokio::select! {
        _ = monitor => panic!("repairable catalog change retired the owner"),
        result = tokio::time::timeout(Duration::from_secs(15),check) => result.unwrap(),
    }
}

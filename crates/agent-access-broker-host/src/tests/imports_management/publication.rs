//! Hold real portal requests after preparation and before taking the policy lock.
use super::*;
use crate::state::McpAdmissionBarrier;
use tokio::time::timeout;

const SERVICE: &str = "/v1/admin/imports/observability";
const WAIT: Duration = Duration::from_secs(10);

struct HeldEdit {
    barrier: Arc<McpAdmissionBarrier>,
    response: tokio::task::JoinHandle<(StatusCode, Value)>,
}

impl HeldEdit {
    async fn begin(
        broker: &TestBroker,
        token: &str,
        method: Method,
        path: &'static str,
        body: Value,
    ) -> Self {
        let barrier = Arc::new(McpAdmissionBarrier {
            reached: tokio::sync::Notify::new(),
            release: tokio::sync::Semaphore::new(0),
        });
        *broker.state().before_import_commit.lock().unwrap() = Some(barrier.clone());
        let app = broker.app();
        let token = token.to_owned();
        let mut response =
            tokio::spawn(async move { request(&app, &token, method, path, Some(body)).await });
        tokio::select! {
            ready = timeout(WAIT, barrier.reached.notified()) => ready.expect("offline preparation must finish"),
            result = &mut response => panic!("import finished before commit barrier: {result:?}"),
        }
        assert!(broker.state().policy_mutation_lock.try_lock().is_ok());
        Self { barrier, response }
    }

    async fn rename(broker: &TestBroker, token: &str) -> Self {
        let current = detail(&broker.app(), token, "observability").await;
        let mut body = versions(&current);
        body["definition"] = current["service"]["definition"].clone();
        body["definition"]["displayName"] = json!("New observations");
        Self::begin(broker, token, Method::PATCH, SERVICE, body).await
    }

    async fn finish(self) -> (StatusCode, Value) {
        self.barrier.release.add_permits(1);
        timeout(WAIT, self.response).await.unwrap().unwrap()
    }
}

#[tokio::test]
async fn grant_disable_commits_during_preparation_and_survives_catalog_publication() {
    let fixture = fixture();
    let token = admin_token(&fixture);
    let broker = import_broker(&fixture.config).await;
    let app = broker.app();
    let first = broker.state().current();
    let held = HeldEdit::rename(&broker, &token).await;
    let (status, disabled) = timeout(
        WAIT,
        request(
            &app,
            &token,
            Method::POST,
            "/v1/admin/policy/grants/import-alice/disable",
            Some(json!({"expectedVersion":1})),
        ),
    )
    .await
    .unwrap();
    assert_eq!(status, StatusCode::OK, "{disabled}");
    assert!(Arc::ptr_eq(&first, &broker.state().current()));
    let (status, changed) = held.finish().await;
    assert_eq!(status, StatusCode::OK, "{changed}");
    let current = broker.runtime();
    assert_eq!(
        current.import_catalog_revision(),
        first.runtime.import_catalog_revision() + 1
    );
    assert_eq!(
        current.policy_generation(),
        disabled["result"]["revision"]["generation"]
            .as_u64()
            .unwrap()
    );
    for (principal, expected) in [("alice", StatusCode::FORBIDDEN), ("bob", StatusCode::OK)] {
        let (status, body) = request(
            &app,
            &fixture.tokens[principal],
            Method::POST,
            "/v1/invoke/observability/inspect",
            Some(json!({"inputs":{"message":"synthetic"}})),
        )
        .await;
        assert_eq!(status, expected, "{body}");
    }
    drop((first, current, app));
    broker.stop().await;
}

#[tokio::test]
async fn uncontended_preparation_does_not_outlive_its_admin_token() {
    let fixture = fixture();
    let token = admin_token(&fixture);
    let broker = import_broker(&fixture.config).await;
    let first = broker.state().current();
    let store = first.runtime.managed_store().unwrap();
    let id = store
        .resolve_broker_token(
            &BrokerTokenHasher::load(fixture.config.broker_tokens.as_ref().unwrap()).unwrap(),
            &token,
        )
        .unwrap()
        .token_id;
    let held = HeldEdit::rename(&broker, &token).await;
    store.revoke_broker_token(&id, "admin").unwrap();
    let (status, body) = held.finish().await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["reasonCode"], "broker_token_revoked");
    assert!(Arc::ptr_eq(&first, &broker.state().current()));
    assert_eq!(
        store.imported_catalog().unwrap(),
        *first.runtime.imported_catalog()
    );
    drop(first);
    broker.stop().await;
}

#[tokio::test]
async fn winning_file_reload_rejects_the_prepared_import_before_commit() {
    let fixture = fixture();
    let token = admin_token(&fixture);
    let broker = import_broker(&fixture.config).await;
    let first = broker.state().current();
    let held = HeldEdit::rename(&broker, &token).await;
    let mut config = fixture.config.clone();
    config.limits.max_concurrent_requests += 1;
    timeout(WAIT, broker.reload_config(&config)).await.unwrap();
    let (status, body) = held.finish().await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["reasonCode"], "version_conflict");
    let current = broker.state().current();
    assert!(current.generation > first.generation);
    assert_eq!(
        current.runtime.imported_catalog(),
        first.runtime.imported_catalog()
    );
    assert_eq!(
        current
            .runtime
            .managed_store()
            .unwrap()
            .imported_catalog()
            .unwrap(),
        *first.runtime.imported_catalog()
    );
    drop((first, current));
    broker.stop().await;
}

#[tokio::test]
async fn unconfirmed_acceptance_checks_grants_added_during_preparation() {
    let fixture = fixture();
    let token = admin_token(&fixture);
    for grant in fixture
        .runtime
        .managed_store()
        .unwrap()
        .policy_grants()
        .unwrap()
    {
        fixture
            .runtime
            .delete_managed_policy_grant(ManagedPolicyGrantStatusRequest {
                grant_id: grant.grant_id,
                expected_version: grant.version,
                updated_by: "admin".into(),
            })
            .unwrap();
    }
    let broker = import_broker(&fixture.config).await;
    let app = broker.app();
    let current = detail(&app, &token, "observability").await;
    let (status, discovered) = request(
        &app,
        &token,
        Method::POST,
        "/v1/admin/imports/observability/discover",
        Some(versions(&current)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{discovered}");
    let preview = &discovered["result"];
    let mut accept = versions(preview);
    accept["manifestHash"] = preview["preview"]["manifestHash"].clone();
    accept["selections"] = json!([selection(preview, false)]);
    let first = broker.state().current();
    let held = HeldEdit::begin(
        &broker,
        &token,
        Method::POST,
        "/v1/admin/imports/observability/accept",
        accept,
    )
    .await;
    timeout(
        WAIT,
        broker
            .state()
            .managed_policy_mutation_from_snapshot(first.clone(), |runtime| {
                runtime
                    .create_managed_policy_grant(ManagedPolicyGrantCreateRequest {
                        grant_id: Some("pending-inspect".into()),
                        subjects: vec!["user:alice".into()],
                        execution_contexts: vec!["default".into()],
                        service: "observability".into(),
                        actions: vec!["inspect".into()],
                        resources: ResourceSelection::default(),
                        credential_mode: "service".into(),
                        priority: None,
                        status: Some("disabled".into()),
                        description: None,
                        created_by: "admin".into(),
                    })
                    .map(|_| ())
            }),
    )
    .await
    .unwrap()
    .unwrap();
    let (status, body) = held.finish().await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("confirmAffectedGrants")
    );
    assert_eq!(
        body["target"]["classificationChanges"][0]["action"],
        "inspect"
    );
    assert!(Arc::ptr_eq(&first, &broker.state().current()));
    assert_eq!(
        first
            .runtime
            .managed_store()
            .unwrap()
            .imported_catalog()
            .unwrap(),
        *first.runtime.imported_catalog()
    );
    drop((first, app));
    broker.stop().await;
}

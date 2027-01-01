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
    let fixture = fixture().await;
    let token = admin_token(&fixture).await;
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
    assert_alice_revoked_and_bob_retained(&app, &fixture).await;
    drop((first, current, app));
    broker.stop().await;
}

async fn assert_alice_revoked_and_bob_retained(app: &Router, fixture: &Fixture) {
    for (principal, expected) in [("alice", StatusCode::FORBIDDEN), ("bob", StatusCode::OK)] {
        let (status, body) = request(
            app,
            &fixture.tokens[principal],
            Method::POST,
            "/v1/invoke/observability/inspect",
            Some(json!({"inputs":{"message":"synthetic"}})),
        )
        .await;
        assert_eq!(status, expected, "{body}");
    }
}

// The managed fixture owns its term but starts no background monitor.
// Drive the real observer until the peer commit is visible to the host,
// while the prepared PATCH still holds the local import turn.
async fn observe_peer_commit(
    state: &crate::state::ReloadableState,
    store: &ManagedStore,
    generation: u64,
    catalog: u64,
) {
    tokio::select! {
        result = timeout(WAIT, store.await_policy_catch_up(generation, catalog)) => {
            result.expect("peer publication timed out").unwrap();
        }
        () = store.monitor_policy(
            &state.policy_mutation_lock,
            || state.current().runtime.clone(),
            |runtime, evidence| {
                let Some(next) = state.publish_managed_catalog(&state.current(), runtime, Some(evidence))
                else { return false; };
                next.runtime.warn_aggregate_mcp_names();
                true
            },
        ) => panic!("monitor stopped before publication"),
    }
    assert!(state.portal_import_publishers.try_lock().is_err());
    let current = state.current();
    assert_eq!(current.runtime.policy_generation(), generation);
    assert_eq!(current.runtime.import_catalog_revision(), catalog);
}

async fn last_receipt(store: &ManagedStore) -> String {
    store
        .pg_client()
        .await
        .query_one(
            "SELECT operation_id::text FROM main.broker_mutation WHERE singleton",
            &[],
        )
        .await
        .unwrap()
        .get(0)
}

#[tokio::test]
async fn versioned_edit_rejects_an_observed_catalog_winner_without_a_commit() {
    let fixture = fixture().await;
    let token = admin_token(&fixture).await;
    let broker = import_broker(&fixture.config).await;
    let state = broker.state();
    let initial = state.current();
    initial.runtime.publish_policy_versions();
    let store = initial.runtime.managed_store().unwrap();
    let generation = initial.runtime.policy_generation();
    let catalog = initial.runtime.import_catalog_revision();
    let held = HeldEdit::rename(&broker, &token).await;

    // A different service moves only the catalog precondition. The edited
    // service's version remains correct, so it alone cannot detect this race.
    let mut peer = definition();
    peer.service = "toolbox".into();
    store
        .create_imported_service(peer, "admin", |_| Ok(()))
        .await
        .unwrap();
    assert!(Arc::ptr_eq(&initial, &state.current()));
    observe_peer_commit(&state, store, generation, catalog + 1).await;
    let observed = state.current();
    assert!(!Arc::ptr_eq(&initial, &observed));
    assert!(observed.same_lifecycle(&initial));
    let winner = observed.runtime.imported_catalog();
    assert!(winner.service("toolbox").is_some());
    assert_eq!(
        winner.service("observability"),
        initial.runtime.imported_catalog().service("observability")
    );
    let receipt = last_receipt(store).await;

    let (status, body) = held.finish().await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["reasonCode"], "version_conflict");
    assert!(Arc::ptr_eq(&observed, &state.current()));
    assert!(last_receipt(store).await == receipt);
    assert_eq!(store.imported_catalog().await.unwrap(), *winner);
    drop((initial, observed, state));
    broker.stop().await;
}

#[tokio::test]
async fn versioned_edit_keeps_an_observed_policy_winner_and_commits_once() {
    let fixture = fixture().await;
    let token = admin_token(&fixture).await;
    let broker = import_broker(&fixture.config).await;
    let state = broker.state();
    let initial = state.current();
    initial.runtime.publish_policy_versions();
    let store = initial.runtime.managed_store().unwrap();
    let generation = initial.runtime.policy_generation();
    let catalog = initial.runtime.import_catalog_revision();
    let version = initial
        .runtime
        .imported_catalog()
        .service("observability")
        .unwrap()
        .version;
    let held = HeldEdit::rename(&broker, &token).await;

    // Commit through the store without the host's local publication.
    store
        .disable_policy_grant(
            ManagedPolicyGrantStatusRequest {
                grant_id: "import-alice".into(),
                expected_version: 1,
                updated_by: "admin".into(),
            },
            |_, _, _, _| Ok(()),
        )
        .await
        .unwrap();
    assert_eq!(initial.runtime.policy_generation(), generation);
    observe_peer_commit(&state, store, generation + 1, catalog).await;
    assert!(Arc::ptr_eq(&initial, &state.current()));
    let receipt = last_receipt(store).await;

    let (status, body) = held.finish().await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(last_receipt(store).await != receipt);
    let current = state.current();
    assert_eq!(current.runtime.policy_generation(), generation + 1);
    assert_eq!(current.runtime.import_catalog_revision(), catalog + 1);
    let published = current.runtime.imported_catalog();
    let edited = published.service("observability").unwrap();
    assert_eq!(edited.version, version + 1);
    assert_eq!(edited.definition.display_name, "New observations");
    assert_eq!(store.imported_catalog().await.unwrap(), *published);
    let grant = store.policy_grant("import-alice").await.unwrap();
    assert_eq!(grant.version, 2);
    assert_eq!(grant.status, "disabled");
    assert_alice_revoked_and_bob_retained(&broker.app(), &fixture).await;
    drop((initial, current, state));
    broker.stop().await;
}

#[tokio::test]
async fn uncontended_preparation_does_not_outlive_its_admin_token() {
    let fixture = fixture().await;
    let token = admin_token(&fixture).await;
    let broker = import_broker(&fixture.config).await;
    let first = broker.state().current();
    let store = first.runtime.managed_store().unwrap();
    let id = store
        .resolve_broker_token(
            &BrokerTokenHasher::load(fixture.config.broker_tokens.as_ref().unwrap()).unwrap(),
            &token,
        )
        .await
        .unwrap()
        .token_id;
    let held = HeldEdit::rename(&broker, &token).await;
    store.revoke_broker_token(&id, "admin").await.unwrap();
    let (status, body) = held.finish().await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["reasonCode"], "broker_token_revoked");
    assert!(Arc::ptr_eq(&first, &broker.state().current()));
    assert_eq!(
        store.imported_catalog().await.unwrap(),
        *first.runtime.imported_catalog()
    );
    drop(first);
    broker.stop().await;
}

#[tokio::test]
async fn winning_file_reload_rejects_the_prepared_import_before_commit() {
    let fixture = fixture().await;
    let token = admin_token(&fixture).await;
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
            .await
            .unwrap(),
        *first.runtime.imported_catalog()
    );
    drop((first, current));
    broker.stop().await;
}

#[tokio::test]
async fn unconfirmed_acceptance_checks_grants_added_during_preparation() {
    let fixture = fixture().await;
    let token = admin_token(&fixture).await;
    for grant in fixture
        .runtime
        .managed_store()
        .unwrap()
        .policy_grants()
        .await
        .unwrap()
    {
        fixture
            .runtime
            .delete_managed_policy_grant(ManagedPolicyGrantStatusRequest {
                grant_id: grant.grant_id,
                expected_version: grant.version,
                updated_by: "admin".into(),
            })
            .await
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
            .managed_policy_mutation_from_snapshot(first.clone(), |runtime| async move {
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
                    .await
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
            .await
            .unwrap(),
        *first.runtime.imported_catalog()
    );
    drop((first, app));
    broker.stop().await;
}

/// Receiving the control body and fetching the definition have different
/// budgets. The successful observation must still publish exactly once.
#[tokio::test]
async fn remote_discovery_can_publish_after_the_request_body_deadline() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let api = format!("{}/api", server.uri());
    let document = format!("{}/definition.json", server.uri());
    let specification = json!({
        "openapi":"3.1.1", "info":{"title":"Inventory","version":"1"},
        "components":{"securitySchemes":{"access":{"type":"http","scheme":"bearer"}}},
        "security":[{"access":[]}],
        "paths":{"/items":{"get":{"operationId":"read_item","responses":{"204":{"description":"Empty"}}}}}
    });
    Mock::given(method("GET"))
        .and(path("/definition.json"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(400))
                .set_body_json(specification),
        )
        .expect(1)
        .mount(&server)
        .await;
    let mut fixture = fixture().await;
    fixture.config.limits.request_body_timeout_ms = 200;
    fixture
        .config
        .imports
        .allowed_kinds
        .push("openapi_http".into());
    fixture
        .config
        .imports
        .allowed_endpoints
        .extend([api.clone(), document.clone()]);
    let token = admin_token(&fixture).await;
    let broker = import_broker(&fixture.config).await;
    let app = broker.app();
    let mut record = definition();
    record.service = "documents".into();
    record.adapter_kind = "openapi_http".into();
    record.endpoint = api;
    record.connection_settings = BTreeMap::from([
        ("definitionUrl".into(), document),
        ("securityScheme".into(), "access".into()),
    ]);
    record.discovery = ImportedDiscoveryCredential::Anonymous;
    let (status, created) = request(
        &app,
        &token,
        Method::POST,
        "/v1/admin/imports",
        Some(json!(record)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let before = broker.runtime().import_catalog_revision();
    let (status, response) = request(
        &app,
        &token,
        Method::POST,
        "/v1/admin/imports/documents/discover",
        Some(versions(&created["result"])),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{response}");
    assert!(response["result"]["preview"]["manifestHash"].is_string());
    assert_eq!(broker.runtime().import_catalog_revision(), before + 1);
    server.verify().await;
    drop(app);
    broker.stop().await;
}

/// With imports turned off, a configured classless administrator can still
/// clean up an existing import. This also requires the active database role.
#[tokio::test]
async fn classless_cleanup_still_requires_the_active_store_admin() {
    let mut fixture = fixture().await;
    let config = &mut fixture.config;
    config.imports.enabled = false;
    config.identity.authority = "toml".into();
    config.policy.authority = "toml".into();
    config.management.allow_classless_admin_identities = true;
    config.management.admin_principals = vec!["admin".into(), "alice".into()];
    let directory = tempfile::tempdir().unwrap();
    let principals = ["admin", "alice"]
        .into_iter()
        .map(|name| {
            let file = directory.path().join(name);
            std::fs::write(&file, format!("fixture-static-{name}")).unwrap();
            StaticPrincipalConfig {
                principal: name.into(),
                token_refs: vec![format!("file:{}", file.display())],
            }
        })
        .collect();
    config.identity.sources = vec![IdentitySourceConfig {
        name: "maintenance".into(),
        kind: "static_principals".into(),
        header: "Authorization".into(),
        scheme: "Bearer".into(),
        principals,
    }];
    let broker = import_broker(config).await;
    let app = broker.app();
    let mut body = versions(&detail(&app, "fixture-static-admin", "observability").await);
    body["status"] = json!("disabled");
    let path = "/v1/admin/imports/observability/status";
    let (status, denied) = request(
        &app,
        "fixture-static-alice",
        Method::POST,
        path,
        Some(body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{denied}");
    assert_eq!(denied["reasonCode"], "right_missing");
    let (status, saved) =
        request(&app, "fixture-static-admin", Method::POST, path, Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["result"]["service"]["status"], "disabled");
    drop(app);
    broker.stop().await;
}

#[tokio::test]
async fn service_detail_pairs_the_live_limit_with_the_selected_catalog_and_rejects_retirement() {
    let fixture = fixture().await;
    let token = admin_token(&fixture).await;
    let broker = import_broker(&fixture.config).await;
    let admitted = broker.state().current();
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(
        AUTHORIZATION,
        format!("Bearer {}", fixture.tokens["alice"])
            .parse()
            .unwrap(),
    );
    let permit = admitted
        .runtime
        .managed_store()
        .unwrap()
        .term()
        .admit()
        .unwrap();
    let identity = permit
        .scope(admitted.runtime.resolve_identity(&headers))
        .await
        .unwrap();
    let context = ExecutionContext::new("default").unwrap();
    let select = || {
        permit.scope(crate::handlers::data::select_service_detail(
            &admitted.runtime,
            &identity,
            &context,
            "observability",
            "held-detail".into(),
        ))
    };
    let current = detail(&broker.app(), &token, "observability").await;
    let mut patch = versions(&current);
    patch["definition"] = current["service"]["definition"].clone();
    patch["definition"]["displayName"] = json!("Rate-limited observations");
    patch["definition"]["invocationLimit"] = json!({"requests":7, "windowSeconds":60});
    let (status, result) =
        request(&broker.app(), &token, Method::PATCH, SERVICE, Some(patch)).await;
    assert_eq!(status, StatusCode::OK, "{result}");

    // The host still owns the earlier admission. Selection follows the active
    // catalog and carries its rate resolver into the subsequent live read.
    let (selected, capabilities) = select().await.unwrap();
    assert_eq!(
        serde_json::to_value(capabilities).unwrap()["displayName"],
        "Rate-limited observations"
    );
    let limit = |runtime: &BrokerRuntime| {
        runtime
            .configured_invocation_limits()
            .service_limit("observability")
            .requests()
    };
    assert_ne!(limit(&admitted.runtime), 7);
    assert_eq!(limit(&selected), 7);
    let mut config = fixture.config.clone();
    config.limits.max_concurrent_requests += 1;
    timeout(WAIT, broker.reload_config(&config)).await.unwrap();
    let retired = select()
        .await
        .err()
        .expect("admitted catalog is no longer current");
    assert_eq!(retired.status(), StatusCode::CONFLICT);
    assert_eq!(
        response_json(*retired).await["reasonCode"],
        "version_conflict"
    );
    drop((selected, admitted, permit));
    broker.stop().await;
}

#[tokio::test]
async fn disconnected_import_waiter_keeps_its_turn_until_publication() {
    let fixture = fixture().await;
    let token = admin_token(&fixture).await;
    let broker = import_broker(&fixture.config).await;
    let state = broker.state();
    let before = state.current();
    let held = HeldEdit::rename(&broker, &token).await;
    held.response.abort();
    assert!(held.response.await.unwrap_err().is_cancelled());
    assert!(state.portal_import_publishers.try_lock().is_err());
    assert!(state.policy_mutation_lock.try_lock().is_ok());
    held.barrier.release.add_permits(1);
    let turn = timeout(WAIT, state.portal_import_publishers.lock())
        .await
        .unwrap();
    let current = state.current();
    assert_eq!(
        current.runtime.import_catalog_revision(),
        before.runtime.import_catalog_revision() + 1
    );
    assert_eq!(
        current
            .runtime
            .imported_catalog()
            .service("observability")
            .unwrap()
            .definition
            .display_name,
        "New observations"
    );
    assert_eq!(
        current
            .runtime
            .managed_store()
            .unwrap()
            .imported_catalog()
            .await
            .unwrap(),
        *current.runtime.imported_catalog()
    );
    drop(turn);
    drop((current, before, state));
    broker.stop().await;
}

#[tokio::test]
async fn unversioned_create_reprepares_if_another_catalog_wins_during_preparation() {
    let fixture = fixture().await;
    let token = admin_token(&fixture).await;
    let broker = import_broker(&fixture.config).await;
    let state = broker.state();
    let before = state.current();
    let revision = before.runtime.import_catalog_revision();
    let mut draft = definition();
    draft.service = "toolbox".into();
    let held = HeldEdit::begin(
        &broker,
        &token,
        Method::POST,
        "/v1/admin/imports",
        json!(draft),
    )
    .await;
    // Simulate a catalog publication outside the local portal queue.
    state
        .imported_service_mutation(before, |runtime| async move {
            let mut other = runtime
                .imported_catalog()
                .service("observability")
                .unwrap()
                .clone();
            other.definition.service = "other_import".into();
            other.status = ImportedServiceStatus::Draft;
            other.actions.clear();
            other.slot_versions.clear();
            let providers = runtime
                .prepare_imported_service_change(other.clone(), None)
                .await?;
            let winner = runtime
                .managed_store()
                .unwrap()
                .create_imported_service(other.definition, "admin", |catalog| {
                    runtime.with_imported_catalog(catalog.clone(), providers)
                })
                .await?;
            Ok((winner.value, ()))
        })
        .await
        .unwrap();
    let (status, body) = held.finish().await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let current = state.current();
    assert_eq!(current.runtime.import_catalog_revision(), revision + 2);
    for service in ["toolbox", "other_import"] {
        assert!(
            current
                .runtime
                .imported_catalog()
                .service(service)
                .is_some()
        );
    }
    drop((current, state));
    broker.stop().await;
}

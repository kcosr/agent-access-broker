use super::*;
use crate::state::{GatewayDispatchPhase, McpAdmissionBarrier};
use agent_access_core::imports::ImportedCredentialMode;

const ROTATED: &str = "synthetic-rotated-upstream-material";
const NEXT_HOST: &str = "inventory-next.gateway.example.test";

pub(super) struct PausedRequest {
    barrier: Arc<McpAdmissionBarrier>,
    pending: tokio::task::JoinHandle<reqwest::Response>,
}

impl PausedRequest {
    async fn start(fixture: &Fixture, phase: GatewayDispatchPhase, id: &str) -> Self {
        Self::start_with_request(
            fixture,
            phase,
            fixture.gateway(Method::GET, "/items/alpha", id),
        )
        .await
    }

    pub(super) async fn start_with_request(
        fixture: &Fixture,
        phase: GatewayDispatchPhase,
        request: reqwest::RequestBuilder,
    ) -> Self {
        let barrier = Arc::new(McpAdmissionBarrier {
            reached: tokio::sync::Notify::new(),
            release: tokio::sync::Semaphore::new(0),
        });
        *fixture
            .broker
            .state()
            .gateway_dispatch_barrier
            .lock()
            .unwrap() = Some((phase, barrier.clone()));
        let mut pending = tokio::spawn(async move { request.send().await.unwrap() });
        tokio::time::timeout(Duration::from_secs(10), async {
            tokio::select! {
                () = barrier.reached.notified() => {}
                completed = &mut pending => {
                    let response = completed.unwrap();
                    panic!("gateway completed before dispatch barrier: {} {}", response.status(), response.text().await.unwrap());
                }
            }
        }).await.expect("gateway reaches the selected dispatch phase");
        Self { barrier, pending }
    }

    pub(super) async fn release(mut self) -> reqwest::Response {
        self.barrier.release.add_permits(1);
        tokio::time::timeout(Duration::from_secs(10), &mut self.pending)
            .await
            .expect("paused request completes after release")
            .unwrap()
    }
}

async fn assert_identity_unavailable(
    fixture: &Fixture,
    id: &str,
    response: reqwest::Response,
) -> Value {
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{id}");
    assert_eq!(
        response.headers()[REASON_CODE_HEADER],
        "identity_unavailable"
    );
    assert_eq!(response.headers()[CACHE_CONTROL], "private, no-store");
    assert!(!response.headers().contains_key(WWW_AUTHENTICATE));
    let body = response.text().await.unwrap();
    let audit = fixture.terminal(id).await;
    assert_eq!(audit["decision"], "error");
    assert_eq!(audit["reasonCode"], "identity_unavailable");
    for private in ["private-token-lookup-failure", fixture.agent.as_str()] {
        assert!(!body.contains(private));
        assert!(!audit.to_string().contains(private));
    }
    audit
}

#[tokio::test]
async fn openapi_gateway_token_outage_blocks_admission_and_final_dispatch_without_challenge() {
    let upstream = Upstream::start().await;
    let fixture = Fixture::ready(&upstream, UpstreamAuth::Anonymous, &["update_item"]).await;
    let write = |id: &str| {
        fixture
            .gateway_request(Method::POST, "/items/alpha", id)
            .header(CONTENT_TYPE, "application/json")
            .body("{}")
    };
    let waiting = PausedRequest::start_with_request(
        &fixture,
        GatewayDispatchPhase::AfterMaterialRecheck,
        write("before-send").bearer_auth(&fixture.agent),
    )
    .await;
    let conn = rusqlite::Connection::open(fixture.broker.runtime().managed_store().unwrap().path())
        .unwrap();
    fail_token_lookup(&conn);
    let audit = assert_identity_unavailable(&fixture, "before-send", waiting.release().await).await;
    assert_eq!(audit["principal"], "alice");
    assert_eq!(audit["providerAudit"]["gateway"]["phase"], "failed");

    for (id, request) in [
        ("bearer", write("bearer").bearer_auth(&fixture.agent)),
        (
            "basic",
            write("basic").basic_auth("agent-access", Some(&fixture.agent)),
        ),
    ] {
        let audit = assert_identity_unavailable(&fixture, id, request.send().await.unwrap()).await;
        assert_eq!(audit["principal"], "anonymous");
    }
    assert!(upstream.api_requests().is_empty());
    assert_eq!(upstream.writes(), 0);

    restore_token_lookup(&conn);
    let response = write("recovered")
        .bearer_auth(&fixture.agent)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.bytes().await.unwrap();
    assert_eq!(upstream.writes(), 1);
    fixture.stop().await;
}

#[tokio::test]
async fn openapi_gateway_token_outage_after_rate_wait_keeps_admission_audit() {
    let upstream = Upstream::start().await;
    let fixture = Fixture::ready_with(
        &upstream,
        UpstreamAuth::Anonymous,
        &["read_item"],
        |config| {
            config.limits.request_body_timeout_ms = 30_000;
            config.limits.invocations.default = Some(agent_access_core::InvocationLimitConfig {
                requests: 1,
                window: "10s".into(),
                max_wait: Some("20s".into()),
            });
        },
    )
    .await;
    let read = |id: &str| fixture.gateway(Method::GET, "/items/alpha", id);
    let seed = read("seed").send().await.unwrap();
    assert_eq!(seed.status(), StatusCode::OK);
    seed.bytes().await.unwrap();
    let request = read("waiter");
    let waiting = tokio::spawn(async move { request.send().await.unwrap() });
    fixture.wait_for_queue("alice", 1).await;

    let runtime = fixture.broker.runtime();
    let store = runtime.managed_store().unwrap();
    let conn = rusqlite::Connection::open(store.path()).unwrap();
    fail_token_lookup(&conn);
    // Wake the queued request through the same live update fence as management.
    let update = fixture
        .broker
        .state()
        .shared_invocations
        .begin_update("alice", SERVICE);
    store
        .upsert_principal_service_limit(agent_access_core::PrincipalServiceLimitWriteRequest {
            principal_id: "alice".into(),
            service: SERVICE.into(),
            limit: agent_access_core::InvocationLimit::new(3, 10).unwrap(),
            actor: "admin".into(),
        })
        .unwrap();
    update.finish(true);
    let audit = assert_identity_unavailable(&fixture, "waiter", waiting.await.unwrap()).await;
    assert_eq!(audit["principal"], "anonymous");
    assert_eq!(audit["providerAudit"]["admission"]["waited"], true);
    assert_eq!(audit["providerAudit"]["admission"]["outcome"], "admitted");
    assert_eq!(upstream.api_requests().len(), 1);

    restore_token_lookup(&conn);
    let response = read("recovered").send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.bytes().await.unwrap();
    assert_eq!(upstream.api_requests().len(), 2);
    drop(runtime);
    fixture.stop().await;
}

#[tokio::test]
async fn openapi_gateway_revoked_broker_identity_is_rechecked_after_started_audit_before_send() {
    for phase in [
        GatewayDispatchPhase::BeforeSend,
        GatewayDispatchPhase::AfterMaterialRecheck,
    ] {
        let upstream = Upstream::start().await;
        let fixture = Fixture::ready(&upstream, UpstreamAuth::Anonymous, &["read_item"]).await;
        let waiting = PausedRequest::start(&fixture, phase, "token-revoked-before-send").await;
        let runtime = fixture.broker.runtime();
        let store = runtime.managed_store().unwrap();
        let tokens = store.list_broker_tokens_for_principal("alice").unwrap();
        let token = tokens
            .iter()
            .find(|token| token.name == "gateway acceptance")
            .unwrap();
        store.revoke_broker_token(&token.token_id, "admin").unwrap();
        let response = waiting.release().await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            response.headers()[REASON_CODE_HEADER],
            "gateway_auth_invalid"
        );
        response.bytes().await.unwrap();
        assert!(upstream.api_requests().is_empty());
        assert_eq!(
            fixture.terminal("token-revoked-before-send").await["reasonCode"],
            "gateway_auth_invalid"
        );
        let fresh = fixture.issue_agent(false);
        let response = fixture
            .gateway_as(
                &fresh,
                Method::GET,
                "/items/alpha",
                "new-token-after-revoke",
            )
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        response.bytes().await.unwrap();
        assert_eq!(upstream.api_requests().len(), 1);
        drop(runtime);
        fixture.stop().await;
    }
}

#[tokio::test]
async fn openapi_gateway_database_switch_rejects_original_token_and_personal_material() {
    for revoke_token in [true, false] {
        let upstream = Upstream::start().await;
        let fixture = Fixture::start(&upstream, |_| {}).await;
        let source = document(
            Dialect::OpenApi31,
            UpstreamAuth::Bearer,
            &upstream.endpoint(),
        );
        let preview = fixture
            .create_and_discover_with_bindings(
                DefinitionSource::Upload,
                UpstreamAuth::Bearer,
                &source,
                &[
                    ImportedCredentialMode::Service,
                    ImportedCredentialMode::PerUser,
                ],
            )
            .await;
        fixture.accept(&preview, &["read_item"]).await;
        fixture.enable().await;
        fixture
            .grant_for("alice", &["read_item"], "service", Some(-1))
            .await;
        fixture
            .grant_for("alice", &["read_item"], "per_user", Some(1))
            .await;
        fixture
            .put_personal("alice", UpstreamAuth::Bearer, "synthetic-original-personal")
            .await;
        let before_catalog = fixture.detail().await["catalogRevision"].clone();
        let waiting = PausedRequest::start(
            &fixture,
            GatewayDispatchPhase::BeforeSend,
            "database-switch-before-send",
        )
        .await;
        assert!(upstream.api_requests().is_empty());

        // Copy the live database through SQLite, including its committed WAL
        // state. Only the replacement loses authority; the retained old store
        // and its identical catalog remain usable to expose stale-store checks.
        let original_runtime = fixture.broker.runtime();
        let original_store = original_runtime.managed_store().unwrap();
        let replacement_path = original_store.path().with_file_name("replacement.sqlite");
        rusqlite::Connection::open(original_store.path())
            .unwrap()
            .execute("VACUUM INTO ?1", [replacement_path.to_str().unwrap()])
            .unwrap();
        let mut config = fixture.seed.config.clone();
        config.managed_store.as_mut().unwrap().path = replacement_path.display().to_string();
        let replacement_runtime = BrokerRuntime::new(config.clone()).unwrap();
        let replacement_store = replacement_runtime.managed_store().unwrap();
        if revoke_token {
            let token = original_store
                .list_broker_tokens_for_principal("alice")
                .unwrap()
                .into_iter()
                .find(|token| token.name == "gateway acceptance")
                .unwrap();
            assert!(token.revoked_at.is_none());
            replacement_store
                .revoke_broker_token(&token.token_id, "admin")
                .unwrap();
            assert!(
                original_store
                    .list_broker_tokens_for_principal("alice")
                    .unwrap()
                    .iter()
                    .find(|current| current.token_id == token.token_id)
                    .unwrap()
                    .revoked_at
                    .is_none()
            );
        } else {
            replacement_store
                .delete_user_credential(
                    "alice",
                    SERVICE,
                    agent_access_core::CONNECTION_CREDENTIAL_NAME,
                    agent_access_core::CredentialManagementPurpose::Administrative,
                )
                .unwrap();
            assert!(
                original_store
                    .list_credentials(Some("alice"))
                    .unwrap()
                    .iter()
                    .any(|credential| credential.service == SERVICE)
            );
            assert!(
                replacement_store
                    .list_credentials(Some("alice"))
                    .unwrap()
                    .is_empty()
            );
        }
        fixture.broker.reload_config(&config).await;
        assert_eq!(fixture.detail().await["catalogRevision"], before_catalog);
        assert_eq!(
            fixture.broker.runtime().managed_store().unwrap().path(),
            replacement_path
        );
        let response = waiting.release().await;
        let expected_reason = if revoke_token {
            "gateway_auth_invalid"
        } else {
            "service_action_denied"
        };
        assert_eq!(
            response.status(),
            if revoke_token {
                StatusCode::UNAUTHORIZED
            } else {
                StatusCode::FORBIDDEN
            }
        );
        assert_eq!(response.headers()[REASON_CODE_HEADER], expected_reason);
        response.bytes().await.unwrap();
        assert!(
            upstream.api_requests().is_empty(),
            "prepared request used the retained old database"
        );
        let terminal = fixture.terminal("database-switch-before-send").await;
        assert_eq!(terminal["reasonCode"], expected_reason);
        assert_eq!(terminal["credentialMode"], "per_user");

        let response = fixture
            .gateway(Method::GET, "/items/alpha", "database-switch-fresh")
            .send()
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            if revoke_token {
                StatusCode::UNAUTHORIZED
            } else {
                StatusCode::FORBIDDEN
            }
        );
        assert_eq!(
            response.headers()[REASON_CODE_HEADER],
            if revoke_token {
                "gateway_auth_invalid"
            } else {
                "credential_not_provisioned"
            }
        );
        response.bytes().await.unwrap();
        assert!(
            upstream.api_requests().is_empty(),
            "missing personal material must not fall back to the copied shared slot"
        );
        drop(replacement_runtime);
        drop(original_runtime);
        fixture.stop().await;
    }
}

#[tokio::test]
async fn openapi_gateway_same_store_reload_is_allowed_before_identity_recheck_but_fenced_afterward()
{
    for phase in [
        GatewayDispatchPhase::BeforeSend,
        GatewayDispatchPhase::AfterIdentityRecheck,
    ] {
        let upstream = Upstream::start().await;
        let fixture = Fixture::ready(&upstream, UpstreamAuth::Anonymous, &["read_item"]).await;
        let original = fixture.broker.state().current();
        let original_catalog = fixture.detail().await["catalogRevision"].clone();
        let waiting = PausedRequest::start(&fixture, phase, "same-store-reload").await;
        let mut config = fixture.seed.config.clone();
        assert!(config.mcp.session_idle_timeout_ms > 1);
        config.mcp.session_idle_timeout_ms -= 1;
        fixture.broker.reload_config(&config).await;
        let current = fixture.broker.state().current();
        assert!(!Arc::ptr_eq(&original, &current));
        assert_eq!(
            original.runtime.managed_store().unwrap().path(),
            current.runtime.managed_store().unwrap().path()
        );
        assert_eq!(
            current.runtime.config().mcp.session_idle_timeout_ms,
            config.mcp.session_idle_timeout_ms
        );
        assert_eq!(fixture.detail().await["catalogRevision"], original_catalog);
        let response = waiting.release().await;
        if matches!(phase, GatewayDispatchPhase::BeforeSend) {
            assert_eq!(response.status(), StatusCode::OK);
            response.bytes().await.unwrap();
            assert_eq!(upstream.api_requests().len(), 1);
            assert_eq!(
                fixture.terminal("same-store-reload").await["decision"],
                "allow"
            );
        } else {
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(
                response.headers()[REASON_CODE_HEADER],
                "gateway_auth_invalid"
            );
            response.bytes().await.unwrap();
            assert!(
                upstream.api_requests().is_empty(),
                "identity proof was published from a replaced snapshot"
            );
            assert_eq!(
                fixture.terminal("same-store-reload").await["reasonCode"],
                "gateway_auth_invalid"
            );
            let response = fixture
                .gateway(Method::GET, "/items/alpha", "same-store-fresh")
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            response.bytes().await.unwrap();
            assert_eq!(upstream.api_requests().len(), 1);
        }
        drop(current);
        drop(original);
        fixture.stop().await;
    }
}

impl Drop for PausedRequest {
    fn drop(&mut self) {
        // Also release a request when a mutation assertion panics.
        self.barrier.release.add_permits(1);
    }
}

#[derive(Clone, Copy, Debug)]
enum PublicationChange {
    RotateShared,
    DisableService,
    RetireService,
    RetireAction,
    QuarantineAction,
    ExtendGuardManifest,
    ChangeHost,
    RemoveBinding,
}

async fn rotate_shared(fixture: &Fixture) {
    let mut secret = versions(&fixture.detail().await);
    secret["token"] = json!(ROTATED);
    fixture
        .admin_ok(
            Method::PUT,
            "/v1/admin/imports/inventory/credentials/execution",
            Some(secret),
        )
        .await;
}

async fn action_status(fixture: &Fixture, action: &str, status: &str) {
    let mut change = versions(&fixture.detail().await);
    change["status"] = json!(status);
    change["confirm"] = json!(true);
    fixture
        .admin_ok(
            Method::POST,
            &format!("/v1/admin/imports/inventory/actions/{action}/status"),
            Some(change),
        )
        .await;
}

impl PublicationChange {
    async fn apply(self, fixture: &Fixture, upstream: &Upstream) {
        match self {
            Self::RotateShared => rotate_shared(fixture).await,
            Self::DisableService | Self::RetireService => {
                let mut change = versions(&fixture.detail().await);
                change["status"] = json!(if matches!(self, Self::RetireService) {
                    "retired"
                } else {
                    "disabled"
                });
                change["confirm"] = json!(true);
                fixture
                    .admin_ok(
                        Method::POST,
                        "/v1/admin/imports/inventory/status",
                        Some(change),
                    )
                    .await;
            }
            Self::RetireAction => action_status(fixture, "read_item", "retired").await,
            Self::QuarantineAction | Self::ExtendGuardManifest => {
                let mut source = document(
                    Dialect::OpenApi31,
                    UpstreamAuth::Bearer,
                    &upstream.endpoint(),
                );
                if matches!(self, Self::QuarantineAction) {
                    source["paths"]["/items/{id}"]["get"]["parameters"].as_array_mut().unwrap().push(
                        json!({"name":"revision","in":"query","required":true,"schema":{"type":"integer","minimum":1}}),
                    );
                } else {
                    source["paths"]["/items/future"] = json!({"get":{"operationId":"future_item","responses":{"200":{"description":"Future item"}}}});
                }
                let preview = fixture.upload(&source).await;
                let action = preview["service"]["actions"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|action| action["definition"]["action"] == "read_item")
                    .unwrap();
                assert_eq!(
                    action["status"],
                    if matches!(self, Self::QuarantineAction) {
                        "quarantined"
                    } else {
                        "enabled"
                    }
                );
            }
            Self::ChangeHost | Self::RemoveBinding => {
                let mut config = fixture.seed.config.clone();
                if matches!(self, Self::ChangeHost) {
                    config
                        .imports
                        .gateway_bindings
                        .get_mut(SERVICE)
                        .unwrap()
                        .broker_hosts = vec![NEXT_HOST.into()];
                } else {
                    config.imports.gateway_bindings.remove(SERVICE);
                }
                fixture.broker.reload_config(&config).await;
            }
        }
    }
}

#[tokio::test]
async fn openapi_gateway_publication_during_upload_preflight_is_a_generation_denial() {
    for change in [
        PublicationChange::RotateShared,
        PublicationChange::DisableService,
        PublicationChange::RetireAction,
        PublicationChange::ChangeHost,
    ] {
        let upstream = Upstream::start().await;
        let fixture = Fixture::ready(&upstream, UpstreamAuth::Bearer, &["upload_bytes"]).await;
        let waiting = PausedRequest::start_with_request(
            &fixture,
            GatewayDispatchPhase::BeforePrepare,
            fixture
                .gateway(Method::POST, "/upload", "preflight-generation-fenced")
                .header(CONTENT_TYPE, "application/octet-stream")
                .body(BLOB.to_vec()),
        )
        .await;
        assert!(upstream.api_requests().is_empty());
        assert_eq!(upstream.writes(), 0);
        if matches!(change, PublicationChange::RetireAction) {
            action_status(&fixture, "upload_bytes", "retired").await;
        } else {
            change.apply(&fixture, &upstream).await;
        }
        let response = waiting.release().await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{change:?}");
        assert_eq!(
            response.headers()[REASON_CODE_HEADER],
            "service_action_denied",
            "{change:?}"
        );
        response.bytes().await.unwrap();
        assert!(upstream.api_requests().is_empty(), "{change:?}");
        assert_eq!(upstream.writes(), 0, "{change:?}");
        let terminal = fixture.terminal("preflight-generation-fenced").await;
        assert_eq!(
            terminal["reasonCode"], "service_action_denied",
            "{change:?}"
        );
        assert_ne!(terminal["providerAudit"]["gateway"]["phase"], "started");
        let records =
            read_audit_records(Path::new(&fixture.seed.config.audit.as_ref().unwrap().path));
        assert_eq!(
            records
                .iter()
                .filter(|row| row["agentRequestId"] == "preflight-generation-fenced")
                .count(),
            1
        );
        fixture.stop().await;
    }
}

#[tokio::test]
async fn openapi_gateway_publication_changes_reject_original_prepared_and_pre_send_authority() {
    for phase in [
        GatewayDispatchPhase::AfterPrepare,
        GatewayDispatchPhase::BeforeSend,
    ] {
        for change in [
            PublicationChange::RotateShared,
            PublicationChange::DisableService,
            PublicationChange::RetireService,
            PublicationChange::RetireAction,
            PublicationChange::QuarantineAction,
            PublicationChange::ExtendGuardManifest,
            PublicationChange::ChangeHost,
            PublicationChange::RemoveBinding,
        ] {
            let upstream = Upstream::start().await;
            let fixture = Fixture::ready(&upstream, UpstreamAuth::Bearer, &["read_item"]).await;
            let waiting = PausedRequest::start(&fixture, phase, "publication-fenced").await;
            assert!(upstream.api_requests().is_empty(), "{phase:?} {change:?}");
            change.apply(&fixture, &upstream).await;
            let response = waiting.release().await;
            assert_eq!(
                response.status(),
                StatusCode::FORBIDDEN,
                "{phase:?} {change:?}"
            );
            assert_eq!(
                response.headers()[REASON_CODE_HEADER],
                "service_action_denied",
                "{phase:?} {change:?}"
            );
            response.bytes().await.unwrap();
            assert!(
                upstream.api_requests().is_empty(),
                "old request used replacement authority: {phase:?} {change:?}"
            );
            let terminal = fixture.terminal("publication-fenced").await;
            assert_eq!(terminal["reasonCode"], "service_action_denied");
            assert_ne!(terminal["decision"], "allow");
            fixture.stop().await;
        }
    }
}

#[tokio::test]
async fn openapi_gateway_selected_personal_material_is_fenced_after_rotation_removal_and_replacement()
 {
    for phase in [
        GatewayDispatchPhase::AfterPrepare,
        GatewayDispatchPhase::BeforeSend,
        GatewayDispatchPhase::AfterMaterialRecheck,
    ] {
        for mutation in ["rotate", "remove", "replace"] {
            let upstream = Upstream::start().await;
            let fixture = Fixture::start(&upstream, |_| {}).await;
            let source = document(
                Dialect::OpenApi31,
                UpstreamAuth::Bearer,
                &upstream.endpoint(),
            );
            let preview = fixture
                .create_and_discover_with_bindings(
                    DefinitionSource::Upload,
                    UpstreamAuth::Bearer,
                    &source,
                    &[
                        ImportedCredentialMode::Service,
                        ImportedCredentialMode::PerUser,
                    ],
                )
                .await;
            fixture.accept(&preview, &["read_item"]).await;
            fixture.enable().await;
            fixture
                .grant_for("alice", &["read_item"], "service", Some(-1))
                .await;
            fixture
                .grant_for("alice", &["read_item"], "per_user", Some(1))
                .await;
            fixture
                .put_personal("alice", UpstreamAuth::Bearer, "synthetic-original-personal")
                .await;
            let waiting = PausedRequest::start(&fixture, phase, "personal-material-fenced").await;
            assert!(upstream.api_requests().is_empty());
            if mutation != "rotate" {
                fixture.remove_personal("alice").await;
            }
            if mutation != "remove" {
                fixture
                    .put_personal("alice", UpstreamAuth::Bearer, ROTATED)
                    .await;
            }
            let response = waiting.release().await;
            assert_eq!(
                response.status(),
                StatusCode::FORBIDDEN,
                "{phase:?} {mutation}"
            );
            assert_eq!(
                response.headers()[REASON_CODE_HEADER],
                "credential_invalid",
                "{phase:?} {mutation}"
            );
            response.bytes().await.unwrap();
            assert!(
                upstream.api_requests().is_empty(),
                "stale request used replacement or lower shared credential"
            );
            let terminal = fixture.terminal("personal-material-fenced").await;
            assert_eq!(terminal["reasonCode"], "credential_invalid");
            assert_eq!(terminal["credentialMode"], "per_user");

            // A fresh request may select current material; the old request
            // must never be silently refreshed into that new authority.
            let response = fixture
                .gateway(Method::GET, "/items/alpha", "personal-fresh")
                .send()
                .await
                .unwrap();
            if mutation == "remove" {
                assert_eq!(
                    response.headers()[REASON_CODE_HEADER],
                    "credential_not_provisioned"
                );
                response.bytes().await.unwrap();
                assert!(upstream.api_requests().is_empty());
            } else {
                assert_eq!(response.status(), StatusCode::OK);
                response.bytes().await.unwrap();
                assert_eq!(upstream.api_requests().len(), 1);
                assert_eq!(
                    upstream.api_requests()[0].headers[AUTHORIZATION],
                    format!("Bearer {ROTATED}")
                );
            }
            fixture.stop().await;
        }
    }
}

#[tokio::test]
async fn openapi_gateway_incompatible_publication_refuses_queued_original_requests() {
    for change in [
        PublicationChange::RotateShared,
        PublicationChange::DisableService,
        PublicationChange::RetireService,
        PublicationChange::RetireAction,
        PublicationChange::QuarantineAction,
        PublicationChange::ExtendGuardManifest,
    ] {
        let upstream = Upstream::start().await;
        let fixture =
            Fixture::ready_with(&upstream, UpstreamAuth::Bearer, &["read_item"], |config| {
                config.limits.request_body_timeout_ms = 30_000;
                config.limits.invocations.default =
                    Some(agent_access_core::InvocationLimitConfig {
                        requests: 1,
                        window: "10s".into(),
                        max_wait: Some("20s".into()),
                    });
            })
            .await;
        let response = fixture
            .gateway(Method::GET, "/items/alpha", "publication-queue-seed")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        response.bytes().await.unwrap();
        let request = fixture.gateway(Method::GET, "/items/alpha", "publication-queue-waiter");
        let pending = tokio::spawn(async move { request.send().await.unwrap() });
        fixture.wait_for_queue("alice", 1).await;
        change.apply(&fixture, &upstream).await;
        let response = tokio::time::timeout(Duration::from_secs(5), pending)
            .await
            .unwrap()
            .unwrap();
        assert!(!response.status().is_success(), "{change:?}");
        assert_eq!(
            response.headers()[REASON_CODE_HEADER],
            "service_action_denied",
            "{change:?}"
        );
        response.bytes().await.unwrap();
        assert_eq!(upstream.api_requests().len(), 1, "{change:?}");
        let terminal = fixture.terminal("publication-queue-waiter").await;
        assert_eq!(terminal["reasonCode"], "service_action_denied");
        fixture.stop().await;
    }
}

#[tokio::test]
async fn openapi_gateway_stream_already_forwarding_finishes_its_original_snapshot_after_publication()
 {
    let upstream = Upstream::start().await;
    let fixture = Fixture::ready_with(
        &upstream,
        UpstreamAuth::Bearer,
        &["stream_blob", "download_blob"],
        |config| {
            config
                .imports
                .gateway_bindings
                .get_mut(SERVICE)
                .unwrap()
                .streaming_idle_timeout_ms = Some(30_000);
        },
    )
    .await;
    let mut response = fixture
        .gateway(Method::GET, "/stream", "original-stream")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.chunk().await.unwrap().unwrap().as_ref(),
        b"first-chunk"
    );
    assert_eq!(
        upstream.api_requests()[0].headers[AUTHORIZATION],
        format!("Bearer {UPSTREAM_TOKEN}")
    );
    rotate_shared(&fixture).await;
    action_status(&fixture, "stream_blob", "retired").await;
    let mut config = fixture.seed.config.clone();
    config
        .imports
        .gateway_bindings
        .get_mut(SERVICE)
        .unwrap()
        .broker_hosts = vec![NEXT_HOST.into()];
    fixture.broker.reload_config(&config).await;
    upstream.release_stream();
    assert_eq!(response.bytes().await.unwrap().as_ref(), b"last-chunk");
    let terminal = fixture.terminal("original-stream").await;
    assert_eq!(terminal["decision"], "allow");
    assert_eq!(terminal["providerAudit"]["gateway"]["phase"], "completed");
    assert_eq!(terminal["providerAudit"]["gateway"]["responseBytes"], 21);
    assert_eq!(upstream.api_requests().len(), 1);

    let response = fixture
        .gateway_on_host(NEXT_HOST, Method::GET, "/stream", "retired-after-stream")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        response.headers()[REASON_CODE_HEADER],
        "gateway_rule_not_found"
    );
    let response = fixture
        .gateway_on_host(NEXT_HOST, Method::GET, "/blob", "new-snapshot")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.bytes().await.unwrap().as_ref(), BLOB);
    assert_eq!(upstream.api_requests().len(), 2);
    assert_eq!(
        upstream.api_requests()[1].headers[AUTHORIZATION],
        format!("Bearer {ROTATED}")
    );
    fixture.stop().await;
}

#[tokio::test]
async fn openapi_gateway_keeps_waiter_across_label_and_rate_edits() {
    let upstream = Upstream::start().await;
    let fixture = Fixture::ready_with(&upstream, UpstreamAuth::Bearer, &["read_item"], |config| {
        config.limits.request_body_timeout_ms = 30_000;
        config.limits.invocations.default = Some(agent_access_core::InvocationLimitConfig {
            requests: 1,
            window: "10s".into(),
            max_wait: Some("20s".into()),
        });
    })
    .await;
    let seed = fixture
        .gateway(Method::GET, "/items/alpha", "continuity-seed")
        .send()
        .await
        .unwrap();
    assert_eq!(seed.status(), StatusCode::OK);
    seed.bytes().await.unwrap();
    let request = fixture.gateway(Method::GET, "/items/alpha", "continuity-waiter");
    let pending = tokio::spawn(async move { request.send().await.unwrap() });
    fixture.wait_for_queue("alice", 1).await;
    for step in 0..3 {
        let detail = fixture.detail().await;
        let mut edit = versions(&detail);
        edit["definition"] = detail["service"]["definition"].clone();
        if step < 2 {
            edit["definition"]["displayName"] = json!(format!("Edited label {step}"));
        } else {
            edit["definition"]["invocationLimit"] = json!({"requests":2,"windowSeconds":10});
        }
        fixture
            .admin_ok(Method::PATCH, "/v1/admin/imports/inventory", Some(edit))
            .await;
        if step < 2 {
            assert!(
                !pending.is_finished(),
                "label edit removed the queued request"
            );
            assert_eq!(upstream.api_requests().len(), 1);
        }
    }
    let response = tokio::time::timeout(Duration::from_secs(4), pending)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.bytes().await.unwrap();
    assert_eq!(upstream.api_requests().len(), 2);
    fixture.stop().await;
}

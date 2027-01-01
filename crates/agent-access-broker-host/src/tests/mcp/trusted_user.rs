//! HTTP MCP sessions bind the admitted human, gate, mapping, and caller epoch.
use super::*;
use agent_access_core::{
    BrokerTokensConfig, CredentialKeyRing, ManagedStore, PrincipalRole, TrustedCallerConfig,
    TrustedCallerContextMode, TrustedCallerCredentialTransport, UsernameBindingUpdate,
};
use agent_access_provider::{ScopeRequest, ScopeResolution};
use axum::http::HeaderMap;
use http_body_util::BodyExt;
use sha2::{Digest, Sha256};

const DIRECT: &str = "trusted-user-direct-secret-0123456789";
const RELAY: &str = "trusted-user-relay-secret-0123456789";
const USER: &str = "x-agent-access-user";
const CALLER: &str = "x-agent-access-caller-authorization";

struct ReleaseBlockingOnDrop(Arc<crate::state::McpBlockingBarrier>);
impl Drop for ReleaseBlockingOnDrop {
    fn drop(&mut self) {
        self.0.release();
    }
}

struct UserProvider {
    executions: AtomicUsize,
    writes: AtomicUsize,
    write_mode: std::sync::atomic::AtomicBool,
    block: std::sync::atomic::AtomicBool,
    pause_before_dispatch: std::sync::atomic::AtomicBool,
    entered: tokio::sync::Semaphore,
    release: tokio::sync::Semaphore,
}
impl UserProvider {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            executions: AtomicUsize::new(0),
            writes: AtomicUsize::new(0),
            write_mode: std::sync::atomic::AtomicBool::new(true),
            block: std::sync::atomic::AtomicBool::new(false),
            pause_before_dispatch: std::sync::atomic::AtomicBool::new(false),
            entered: tokio::sync::Semaphore::new(0),
            release: tokio::sync::Semaphore::new(0),
        })
    }
}
impl agent_access_provider::test_support::DescribedProvider for UserProvider {
    fn descriptor(&self) -> ServiceDescriptor {
        let mut descriptor = agent_access_fake::fake_descriptor();
        descriptor.actions[0].read_only = !self.write_mode.load(Ordering::SeqCst);
        descriptor
    }
}
#[async_trait::async_trait]
impl Provider for UserProvider {
    async fn resolve_scopes(
        &self,
        request: ScopeRequest<'_>,
    ) -> Result<ScopeResolution, ProviderError> {
        if self.pause_before_dispatch.load(Ordering::SeqCst) {
            self.entered.add_permits(1);
            self.release.acquire().await.unwrap().forget();
        }
        agent_access_fake::FakeProvider
            .echo_scopes("echo", request.inputs())
            .map(ScopeResolution::resources)
    }
    async fn invoke(&self, request: ProviderInvocation) -> Result<ProviderResult, ProviderError> {
        self.executions.fetch_add(1, Ordering::SeqCst);
        if self.write_mode.load(Ordering::SeqCst) {
            self.writes.fetch_add(1, Ordering::SeqCst);
        }
        if self.block.load(Ordering::SeqCst) {
            self.entered.add_permits(1);
            self.release.acquire().await.unwrap().forget();
        }
        agent_access_fake::FakeProvider.invoke(request).await
    }
}

async fn fixture(max_sessions: usize) -> (Fixture, ManagedStore, Arc<UserProvider>) {
    fixture_with(max_sessions, |application| application).await
}

/// [`fixture`] with additions to the isolated broker application.
async fn fixture_with(
    max_sessions: usize,
    customize: impl FnOnce(IsolatedBroker) -> IsolatedBroker,
) -> (Fixture, ManagedStore, Arc<UserProvider>) {
    let provider = UserProvider::new();
    let database = agent_access_core::postgresql::test_support::ManagedFixture::new().await;
    let store = database.store();
    for principal in ["alice", "bob"] {
        store
            .create_principal(
                PrincipalWriteRequest {
                    agent_token_issuance: Default::default(),
                    principal_id: principal.into(),
                    kind: "user".into(),
                    role: PrincipalRole::User,
                    self_service_enabled: None,
                    display_name: None,
                    email: None,
                    external_subject: None,
                    created_by: "fixture".into(),
                },
                &agent_access_core::ConfiguredExecutionContexts::from_config(None).unwrap(),
            )
            .await
            .unwrap();
        store
            .create_username_binding(principal, "linux", principal, false, "fixture")
            .await
            .unwrap();
    }
    let fixture = Fixture::start(
        |config| {
            let directory = PathBuf::from(&config.limits.upload_spool_dir);
            let directory = directory.parent().unwrap();
            config.identity.authority = "managed".into();
            config.identity.sources = vec![IdentitySourceConfig {
                name: "broker".into(),
                kind: "broker_tokens".into(),
                header: "Authorization".into(),
                scheme: "Bearer".into(),
                principals: vec![],
            }];
            database.configure(config, true);
            config.broker_tokens = Some(BrokerTokensConfig {
                hash_key_ref: format!(
                    "file:{}",
                    config.credential_encryption.as_ref().unwrap().keys[0]
                        .path
                        .as_ref()
                        .unwrap()
                ),
                ..Default::default()
            });
            for (name, secret, transport) in [
                (
                    "direct",
                    DIRECT,
                    TrustedCallerCredentialTransport::AuthorizationUser,
                ),
                (
                    "relay",
                    RELAY,
                    TrustedCallerCredentialTransport::CallerAuthorization,
                ),
            ] {
                let path = directory.join(name);
                std::fs::write(&path, secret).unwrap();
                config.identity.trusted_callers.insert(
                    name.into(),
                    TrustedCallerConfig {
                        credential_ref: format!("file:{}", path.display()),
                        credential_transport: transport,
                        username_namespace: Some("linux".into()),
                        context_mode: TrustedCallerContextMode::Fixed,
                        execution_context: Some("default".into()),
                        allowed_execution_contexts: None,
                        allow_forwarded_identity: name == "relay",
                        allow_access_key_resolution: false,
                        access_key_snapshot_types: Vec::new(),
                        allow_identity_token_resolution: false,
                    },
                );
            }
            config.mcp.max_sessions = max_sessions;
            config.mcp.max_sessions_per_principal = max_sessions;
            config.policy.grants[0].subjects = vec!["user:alice".into(), "user:bob".into()];
        },
        {
            let provider = provider.clone();
            move |application| customize(with_provider_instances(application, vec![provider]))
        },
    )
    .await;
    // The fixture inserts both principals before the Broker loads its
    // encryption keys. Populate their encrypted token rows once the
    // runtime can supply the same ring used by the fingerprint path.
    let snapshot = fixture.state.current();
    let store = snapshot.runtime.managed_store().unwrap().clone();
    let ring = snapshot.runtime.credential_key_ring().unwrap();
    for principal in ["alice", "bob"] {
        store
            .set_identity_token(principal, &uuid::Uuid::new_v4().to_string(), ring)
            .await
            .unwrap();
    }
    (fixture, store, provider)
}

fn user_request(relayed: bool, session: Option<&str>, message: Value) -> Request<Body> {
    let mut request = request(
        Method::POST,
        (!relayed).then_some(DIRECT),
        session,
        Some(message),
    );
    request
        .headers_mut()
        .insert(USER, HeaderValue::from_static("alice"));
    if relayed {
        request.headers_mut().insert(
            CALLER,
            HeaderValue::from_str(&format!("Bearer {RELAY}")).unwrap(),
        );
    }
    request
}
fn init() -> Value {
    json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
        "protocolVersion":VERSION,"capabilities":{},"clientInfo":{"name":"identity-proof","version":"1"}
    }})
}
fn call(id: u64) -> Value {
    json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{
        "name":agent_access_core::mcp::tool_name("fake","echo"),
        "arguments":{"inputs":{"project":"TEST","message":"synthetic identity test"}}
    }})
}
async fn initialize(fixture: &Fixture, relayed: bool) -> String {
    let response = fixture.send(user_request(relayed, None, init())).await;
    let status = response.status();
    let session = response
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body = rpc_body(response).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let session = session.expect("initialized session header");
    assert_eq!(
        fixture
            .send(user_request(
                relayed,
                Some(&session),
                json!({
                    "jsonrpc":"2.0","method":"notifications/initialized"
                })
            ))
            .await
            .status(),
        StatusCode::ACCEPTED
    );
    session
}

#[tokio::test]
async fn trusted_caller_mcp_uses_application_defaults_only_for_a_relayed_application_token() {
    use crate::tests::application_identity as application;

    const FINGERPRINT: &str = "x-aw-identity-token-sha256";
    let (fixture, store, _) = fixture(4).await;
    store
        .patch_principal_access(
            agent_access_core::PrincipalAccessPatchRequest {
                agent_token_issuance: None,
                principal_id: "bob".into(),
                role: Some(PrincipalRole::Admin),
                self_service_enabled: None,
                actor: "fixture".into(),
            },
            &agent_access_core::ConfiguredExecutionContexts::from_config(None).unwrap(),
        )
        .await
        .unwrap();
    publish_reload(&fixture, |config| {
        config.management.enabled = true;
        let relay = config.identity.trusted_callers.get_mut("relay").unwrap();
        relay.context_mode = TrustedCallerContextMode::Asserted;
        relay.execution_context = None;
        relay.allowed_execution_contexts = Some(vec!["default".into()]);
        application::configure(config, &["fake"]);
        config.mcp.output_schemas = OutputSchemas::Off;
        config.mcp.include_text_copy = true;
        config.applications.get_mut(application::APP).unwrap().mcp =
            Some(agent_access_core::ApplicationMcpConfig {
                output_schemas: Some(OutputSchemas::On),
                include_text_copy: Some(false),
                preferred_output_content_format: None,
            });
    })
    .await;

    let snapshot = fixture.state.current();
    let connected = application::connect(&snapshot.runtime, "alice").await;
    let key = application::mint(&snapshot.runtime, &connected, true).await;
    let key_fingerprint = application::fingerprint(&key.issued.key);
    let ring = CredentialKeyRing::load(
        snapshot
            .runtime
            .config()
            .credential_encryption
            .as_ref()
            .unwrap(),
    )
    .unwrap();
    let identity = store.reveal_identity_token("alice", &ring).await.unwrap();
    let identity_fingerprint = application::fingerprint(&identity);
    let relayed = |token: Option<&str>,
                   assertion: Option<(&str, &str)>,
                   session: Option<&str>,
                   message: Value| {
        let mut request = request(Method::POST, token, session, Some(message));
        let headers = request.headers_mut();
        headers.insert(
            CALLER,
            HeaderValue::from_str(&format!("Bearer {RELAY}")).unwrap(),
        );
        headers.insert(
            "x-agent-access-context",
            HeaderValue::from_static("default"),
        );
        if let Some((name, value)) = assertion {
            headers.insert(
                axum::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        request
    };

    for (case, token, assertion, use_application) in [
        (
            "relayed application token",
            Some(connected.token.as_str()),
            None,
            true,
        ),
        ("forwarded username", None, Some((USER, "alice")), false),
        (
            "forwarded identity",
            None,
            Some((FINGERPRINT, identity_fingerprint.as_str())),
            false,
        ),
    ] {
        let response = fixture.send(relayed(token, assertion, None, init())).await;
        assert_eq!(response.status(), StatusCode::OK, "{case}");
        let session = response.headers()["mcp-session-id"]
            .to_str()
            .unwrap()
            .to_owned();
        rpc_body(response).await;
        let notification = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
        assert_eq!(
            fixture
                .send(relayed(token, assertion, Some(&session), notification))
                .await
                .status(),
            StatusCode::ACCEPTED,
            "{case}",
        );
        let query = if use_application {
            "/mcp?outputSchemas=off&includeTextCopy=true"
        } else {
            "/mcp?outputSchemas=on&includeTextCopy=false"
        };
        for (uri, schemas, text) in [
            ("/mcp", use_application, !use_application),
            (query, !use_application, use_application),
        ] {
            let list = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}});
            let listed = fixture
                .send(at_uri(uri, relayed(token, assertion, Some(&session), list)))
                .await;
            assert_eq!(listed.status(), StatusCode::OK, "{case} {uri}");
            let listed = rpc_body(listed).await;
            let tool = listed["result"]["tools"]
                .as_array()
                .unwrap()
                .iter()
                .find(|tool| tool["name"] == "fake_echo")
                .unwrap();
            assert_eq!(tool.get("outputSchema").is_some(), schemas, "{case} {uri}");
            let result = fixture
                .send(at_uri(
                    uri,
                    relayed(token, assertion, Some(&session), call(3)),
                ))
                .await;
            assert_eq!(result.status(), StatusCode::OK, "{case} {uri}");
            let result = rpc_body(result).await;
            assert_eq!(result["result"]["isError"], false, "{result}");
            assert_eq!(
                result["result"]["content"].as_array().unwrap().is_empty(),
                !text,
                "{case} {uri}",
            );
        }
    }

    // A forwarded key linked to the same grant is refused before MCP presentation.
    let response = fixture
        .send(relayed(
            None,
            Some((FINGERPRINT, &key_fingerprint)),
            None,
            init(),
        ))
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

async fn gate_aba(store: &ManagedStore) {
    let gate = store.identity_access("alice").await.unwrap();
    let paused = store
        .set_identity_access_paused("alice", true, gate.version, "fixture")
        .await
        .unwrap();
    store
        .set_identity_access_paused("alice", false, paused.version, "fixture")
        .await
        .unwrap();
}
async fn mapping_aba(store: &ManagedStore) {
    let binding = store
        .list_username_bindings("alice")
        .await
        .unwrap()
        .pop()
        .unwrap();
    store
        .delete_username_binding("alice", &binding.binding_id, binding.version)
        .await
        .unwrap();
    store
        .create_username_binding("alice", "linux", "alice", false, "fixture")
        .await
        .unwrap();
}
async fn binding_enabled_aba(store: &ManagedStore) {
    let binding = store
        .list_username_bindings("alice")
        .await
        .unwrap()
        .pop()
        .unwrap();
    let (_, disabled) = store
        .update_username_binding(
            "alice",
            &binding.binding_id,
            UsernameBindingUpdate {
                enabled: Some(false),
                read_only: None,
            },
            binding.version,
            "fixture",
        )
        .await
        .unwrap();
    store
        .update_username_binding(
            "alice",
            &binding.binding_id,
            UsernameBindingUpdate {
                enabled: Some(true),
                read_only: None,
            },
            disabled.version,
            "fixture",
        )
        .await
        .unwrap();
}
/// Reloads the fixture's configuration, changed by `change`; the user
/// provider keeps serving `fake` in the new generation.
async fn reload(fixture: &Fixture, change: impl FnOnce(&mut BrokerConfig)) {
    publish_reload(fixture, change).await;
}
async fn assert_assertion_denied(response: axum::response::Response) {
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert!(!response.headers().contains_key("www-authenticate"));
    let body = rpc_body(response).await;
    assert_eq!(body["service"], "broker", "{body}");
    assert_eq!(body["action"], "identity.authenticate");
    assert_eq!(body["reasonCode"], "identity_assertion_denied");
}

#[tokio::test]
async fn trusted_user_content_preferences_preserve_valid_admission_and_audited_query_denials() {
    let (fixture, _store, provider) = fixture(16).await;
    let mut denied_ids = Vec::new();
    let mut completed = 0;
    for relayed in [false, true] {
        for (path, format) in [
            ("/mcp", if relayed { "adf" } else { "markdown" }),
            ("/mcp/fake", if relayed { "storage" } else { "text" }),
        ] {
            let uri = format!(
                "{path}?outputSchemas=on&preferredOutputContentFormat={format}&includeTextCopy=false"
            );
            let tool_call = |id| {
                let mut message = call(id);
                if path != "/mcp" {
                    message["params"]["name"] = json!("echo");
                }
                message
            };
            let mut initialize = user_request(relayed, None, init());
            *initialize.uri_mut() = uri.parse().unwrap();
            let response = fixture.send(initialize).await;
            assert_eq!(response.status(), StatusCode::OK);
            let session = response.headers()["mcp-session-id"]
                .to_str()
                .unwrap()
                .to_owned();
            let _ = rpc_body(response).await;
            let mut notification = user_request(
                relayed,
                Some(&session),
                json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            );
            *notification.uri_mut() = uri.parse().unwrap();
            assert_eq!(
                fixture.send(notification).await.status(),
                StatusCode::ACCEPTED
            );
            let mut valid = user_request(relayed, Some(&session), tool_call(10));
            *valid.uri_mut() = uri.parse().unwrap();
            let response = fixture.send(valid).await;
            assert_eq!(response.status(), StatusCode::OK);
            let response = rpc_body(response).await;
            assert!(response.get("error").is_none(), "{response}");
            let envelope = &response["result"]["structuredContent"];
            assert_eq!(envelope["decision"], "allow", "{response}");
            assert_eq!(envelope["result"]["principal"], "alice");
            assert_eq!(response["result"]["content"], json!([]));
            completed += 1;
            assert_eq!(provider.executions.load(Ordering::SeqCst), completed);

            for query in [
                "",
                "preferredOutputContentFormat=",
                "preferredOutputContentFormat=markdown&preferredOutputContentFormat=text",
                "preferred%4futputContentFormat=text",
                "preferredOutputContentFormat=%74ext",
                "preferredOutputContentFormat=native",
                "unknown=query-private-marker",
                "includeTextCopy=FALSE",
                "includeTextCopy=false&includeTextCopy=true",
                "%69ncludeTextCopy=false",
                "includeTextCopy=%66alse",
                "includeTextCopy=false&",
                "includeTextCopy=false&preferredOutputContentFormat=",
                "outputSchemas=on&includeTextCopy=false&outputSchemas=off",
                "preferredOutputContentFormat=text&outputSchemas=query-private-marker",
            ] {
                let id = format!("invalid-content-preference-{}", denied_ids.len());
                let mut invalid = user_request(relayed, Some(&session), tool_call(11));
                *invalid.uri_mut() = format!("{path}?{query}").parse().unwrap();
                invalid.headers_mut().insert(
                    agent_access_provider::REQUEST_ID_HEADER,
                    HeaderValue::from_str(&id).unwrap(),
                );
                let response = fixture.send(invalid).await;
                assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{query}");
                assert_eq!(response.headers()["cache-control"], "no-store");
                assert!(!response.headers().contains_key("www-authenticate"));
                let response = rpc_body(response).await;
                assert_eq!(response["agentRequestId"], id);
                assert_eq!(response["service"], "broker");
                assert_eq!(response["action"], "identity.authenticate");
                assert_eq!(response["decision"], "deny");
                assert_eq!(response["reasonCode"], "identity_assertion_invalid");
                assert!(response.get("result").is_none_or(Value::is_null));
                assert!(!response.to_string().contains("query-private-marker"));
                assert_eq!(provider.executions.load(Ordering::SeqCst), completed);
                denied_ids.push(id);
            }
        }
    }
    let records = read_audit_records_without_reloads(&fixture.audit_path);
    let denials: Vec<_> = records
        .iter()
        .filter(|record| record["reasonCode"] == "identity_assertion_invalid")
        .collect();
    assert_eq!(denials.len(), denied_ids.len());
    for id in denied_ids {
        let matching: Vec<_> = denials
            .iter()
            .filter(|record| record["agentRequestId"] == id)
            .collect();
        assert_eq!(matching.len(), 1, "{id}");
        // The existing admission helper audits caller authentication before
        // projecting the failure-specific action into the HTTP envelope.
        assert_eq!(matching[0]["action"], "caller.authenticate");
        assert_eq!(matching[0]["decision"], "deny");
    }
    for record in records {
        let serialized = record.to_string();
        for withheld in [DIRECT, RELAY, "query-private-marker"] {
            assert!(!serialized.contains(withheld));
        }
    }
}

#[tokio::test]
async fn trusted_user_read_and_write_dispatch_as_mapped_human_for_both_transports() {
    let (fixture, store, provider) = fixture(8).await;
    store.remove_identity_token("alice").await.unwrap();
    for relayed in [false, true] {
        let session = initialize(&fixture, relayed).await;
        for (id, write) in [(10, false), (11, true)] {
            provider.write_mode.store(write, Ordering::SeqCst);
            reload(&fixture, |_| {}).await;
            let listing = rpc_body(
                fixture
                    .send(user_request(
                        relayed,
                        Some(&session),
                        json!({
                            "jsonrpc":"2.0","id":9,"method":"tools/call","params":{
                                "name":"actions_describe","arguments":{"service":"fake","action":"echo"}
                            }
                        }),
                    ))
                    .await,
            )
            .await;
            assert_eq!(structured(&listing)["readOnly"], !write, "{listing}");
            let response = fixture
                .send(user_request(relayed, Some(&session), call(id)))
                .await;
            assert_eq!(response.status(), StatusCode::OK);
            let result = rpc_body(response).await;
            let envelope = structured(&result);
            assert_eq!(envelope["decision"], "allow", "{result}");
            assert_eq!(envelope["result"]["principal"], "alice");
        }
    }
    assert_eq!(provider.executions.load(Ordering::SeqCst), 4);
    assert_eq!(provider.writes.load(Ordering::SeqCst), 2);
    let records = read_audit_records_without_reloads(&fixture.audit_path);
    assert_eq!(
        records.iter().filter(|r| r["decision"] == "allow").count(),
        4
    );
    for record in records {
        let serialized = record.to_string();
        assert!(!serialized.contains(DIRECT));
        assert!(!serialized.contains(RELAY));
        assert_eq!(record["identitySource"]["type"], "trusted_user");
        assert_eq!(record["identitySource"]["namespace"], "linux");
        assert!(record["identitySource"]["bindingId"].is_string());
        assert!(record["identitySource"].get("tokenId").is_none());
        assert!(["direct", "relay"].contains(&record["callerId"].as_str().unwrap()));
        assert!(!serialized.contains("gateVersion"));
        assert!(!serialized.contains("fingerprint"));
    }
}

#[tokio::test]
async fn trusted_user_old_sessions_never_revive_after_gate_and_mapping_aba_at_capacity() {
    let (fixture, store, _) = fixture(1).await;
    let mut session = initialize(&fixture, false).await;
    for change in 0..3 {
        match change {
            0 => gate_aba(&store).await,
            1 => mapping_aba(&store).await,
            _ => binding_enabled_aba(&store).await,
        }
        let stale = fixture
            .send(user_request(
                false,
                Some(&session),
                json!({"jsonrpc":"2.0","id":9,"method":"ping"}),
            ))
            .await;
        assert_eq!(stale.status(), StatusCode::NOT_FOUND);
        // Pruning occurs before the one-session capacity decision.
        session = initialize(&fixture, false).await;
    }
}

#[tokio::test]
async fn trusted_user_body_intake_cannot_rebind_to_replacement_human() {
    let (fixture, store, provider) = fixture(4).await;
    let session = initialize(&fixture, false).await;
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let payload = call(20).to_string();
    let stream = futures_util::stream::once(async move {
        entered_tx.send(()).unwrap();
        release_rx.await.unwrap();
        Ok::<_, std::io::Error>(bytes::Bytes::from(payload))
    });
    let mut request = user_request(false, Some(&session), Value::Null);
    *request.body_mut() = Body::from_stream(stream);
    let app = fixture.app.clone();
    let pending = tokio::spawn(async move { app.oneshot(request).await.unwrap() });
    tokio::time::timeout(Duration::from_secs(5), entered_rx)
        .await
        .unwrap()
        .unwrap();
    let binding = store
        .list_username_bindings("alice")
        .await
        .unwrap()
        .pop()
        .unwrap();
    store
        .delete_username_binding("alice", &binding.binding_id, binding.version)
        .await
        .unwrap();
    store
        .create_username_binding("bob", "linux", "alice", false, "fixture")
        .await
        .unwrap();
    release_tx.send(()).unwrap();
    assert_assertion_denied(pending.await.unwrap()).await;
    assert_eq!(provider.executions.load(Ordering::SeqCst), 0);
    let session = initialize(&fixture, false).await;
    let result = rpc_body(
        fixture
            .send(user_request(false, Some(&session), call(21)))
            .await,
    )
    .await;
    assert_eq!(structured(&result)["result"]["principal"], "bob");
    assert_eq!(provider.writes.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn trusted_user_final_admission_rechecks_gate_mapping_and_caller_aba() {
    for mutation in 0..3 {
        // The endpoint's background sweep would prune the session, whose
        // proof the mutations make stale, and end the held request's stream
        // before final admission answers it.
        let (fixture, store, provider) = fixture_with(4, IsolatedBroker::pause_mcp_cleanup).await;
        let session = initialize(&fixture, false).await;
        let barrier = Arc::new(crate::state::McpAdmissionBarrier {
            reached: tokio::sync::Notify::new(),
            release: tokio::sync::Semaphore::new(0),
        });
        *fixture.state.mcp_admission_barrier.lock().unwrap() = Some(barrier.clone());
        let response = fixture
            .send(user_request(false, Some(&session), call(30)))
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        tokio::time::timeout(Duration::from_secs(5), barrier.reached.notified())
            .await
            .unwrap();
        match mutation {
            0 => gate_aba(&store).await,
            1 => mapping_aba(&store).await,
            _ => {
                reload(&fixture, |config| {
                    config
                        .identity
                        .trusted_callers
                        .get_mut("direct")
                        .unwrap()
                        .username_namespace = Some("other".into())
                })
                .await;
                reload(&fixture, |config| {
                    config
                        .identity
                        .trusted_callers
                        .get_mut("direct")
                        .unwrap()
                        .username_namespace = Some("linux".into())
                })
                .await;
            }
        }
        barrier.release.add_permits(1);
        let result = rpc_body(response).await;
        let envelope = structured(&result);
        assert_eq!(envelope["service"], "broker", "{result}");
        assert_eq!(envelope["action"], "identity.authenticate");
        assert_eq!(envelope["reasonCode"], "identity_assertion_denied");
        assert_eq!(provider.executions.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn trusted_user_session_reaping_does_not_cancel_already_admitted_write() {
    let (fixture, store, provider) = fixture(1).await;
    let session = initialize(&fixture, false).await;
    provider.block.store(true, Ordering::SeqCst);
    let response = fixture
        .send(user_request(false, Some(&session), call(40)))
        .await;
    tokio::time::timeout(Duration::from_secs(5), provider.entered.acquire())
        .await
        .unwrap()
        .unwrap()
        .forget();
    gate_aba(&store).await;
    let stale_cancel = fixture
        .send(user_request(
            false,
            Some(&session),
            json!({
                "jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":40}
            }),
        ))
        .await;
    assert_eq!(stale_cancel.status(), StatusCode::NOT_FOUND);
    let mut stale_delete = user_request(false, Some(&session), Value::Null);
    *stale_delete.method_mut() = Method::DELETE;
    *stale_delete.body_mut() = Body::empty();
    assert_eq!(
        fixture.send(stale_delete).await.status(),
        StatusCode::NOT_FOUND
    );
    let _replacement = initialize(&fixture, false).await;
    provider.release.add_permits(1);
    // Session transport may close, but the independent operation completes once.
    drop(response);
    assert_eq!(
        fixture
            .state
            .operations
            .shutdown(Duration::from_secs(5))
            .await,
        0
    );
    assert_eq!(provider.executions.load(Ordering::SeqCst), 1);
    assert_eq!(provider.writes.load(Ordering::SeqCst), 1);
    let records = read_audit_records(&fixture.audit_path);
    assert_eq!(
        records.iter().filter(|r| r["decision"] == "allow").count(),
        1
    );
}

#[tokio::test]
async fn trusted_user_unchanged_caller_reload_preserves_session_but_loaded_secret_aba_does_not() {
    let (fixture, _, _) = fixture(1).await;
    let session = initialize(&fixture, false).await;
    let epoch = fixture.state.current().caller_security_epoch;
    reload(&fixture, |_| {}).await;
    assert_eq!(fixture.state.current().caller_security_epoch, epoch);
    assert_eq!(
        fixture
            .send(user_request(
                false,
                Some(&session),
                json!({"jsonrpc":"2.0","id":2,"method":"ping"})
            ))
            .await
            .status(),
        StatusCode::OK
    );
    let path = fixture
        .state
        .current()
        .runtime
        .config()
        .identity
        .trusted_callers["direct"]
        .credential_ref
        .strip_prefix("file:")
        .unwrap()
        .to_owned();
    std::fs::write(&path, "rotated-caller-secret-0123456789").unwrap();
    reload(&fixture, |_| {}).await;
    std::fs::write(&path, DIRECT).unwrap();
    reload(&fixture, |_| {}).await;
    assert_eq!(fixture.state.current().caller_security_epoch, epoch + 2);
    assert_eq!(
        fixture
            .send(user_request(
                false,
                Some(&session),
                json!({"jsonrpc":"2.0","id":3,"method":"ping"})
            ))
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    initialize(&fixture, false).await;
}

#[tokio::test]
async fn trusted_user_unavailable_cleanup_retains_unconfirmed_sessions() {
    use futures_util::FutureExt;

    let (fixture, _, _) = fixture(1).await;
    let session = initialize(&fixture, false).await;
    let connection = fixture
        .state
        .current()
        .runtime
        .managed_store()
        .unwrap()
        .pg_client()
        .await;
    connection
        .batch_execute(
            "ALTER TABLE principal_identity_access RENAME TO unavailable_identity_access",
        )
        .await
        .unwrap();
    // Discard any stored completion: that pass may have read the table first.
    let _ = fixture
        .state
        .mcp_cleanup_completed
        .notified()
        .now_or_never();
    assert_eq!(
        fixture
            .send(user_request(false, None, init()))
            .await
            .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    // Observe completed cleanup passes, including one that must have started
    // after the table became unavailable; no timing assumption establishes it.
    for _ in 0..2 {
        tokio::time::timeout(
            Duration::from_secs(5),
            fixture.state.mcp_cleanup_completed.notified(),
        )
        .await
        .unwrap();
    }
    connection
        .batch_execute(
            "ALTER TABLE unavailable_identity_access RENAME TO principal_identity_access",
        )
        .await
        .unwrap();
    let response = fixture
        .send(user_request(
            false,
            Some(&session),
            json!({"jsonrpc":"2.0","id":4,"method":"ping"}),
        ))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        fixture
            .send(user_request(false, None, init()))
            .await
            .status(),
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn mcp_ordinary_and_fingerprint_reject_declared_and_actual_trailers() {
    let ordinary = Fixture::new(|_| {}).await;
    let (managed, store, _) = fixture(4).await;
    let ring = CredentialKeyRing::load(
        managed
            .state
            .current()
            .runtime
            .config()
            .credential_encryption
            .as_ref()
            .unwrap(),
    )
    .unwrap();
    let token = store.reveal_identity_token("alice", &ring).await.unwrap();
    let fingerprint = format!("sha256:{:x}", Sha256::digest(token.as_bytes()));
    for fixture in [&ordinary, &managed] {
        for declared in [true, false] {
            let mut request = request(
                Method::POST,
                std::ptr::eq(fixture, &ordinary).then_some(TOKEN_A),
                None,
                Some(init()),
            );
            if std::ptr::eq(fixture, &managed) {
                request.headers_mut().insert(
                    CALLER,
                    HeaderValue::from_str(&format!("Bearer {RELAY}")).unwrap(),
                );
                request.headers_mut().insert(
                    "x-aw-identity-token-sha256",
                    HeaderValue::from_str(&fingerprint).unwrap(),
                );
            }
            if declared {
                request
                    .headers_mut()
                    .insert("trailer", HeaderValue::from_static("X-Other"));
            } else {
                let body = http_body_util::Full::new(bytes::Bytes::from(init().to_string()))
                    .with_trailers(async {
                        Some(Ok::<_, std::convert::Infallible>(HeaderMap::new()))
                    });
                *request.body_mut() = Body::new(body);
            }
            let response = fixture.send(request).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            assert_eq!(response.headers()["cache-control"], "no-store");
            assert!(!response.headers().contains_key("www-authenticate"));
            assert_eq!(
                rpc_body(response).await,
                json!({"error":"MCP request trailers are not supported"})
            );
        }
    }
}

#[tokio::test]
async fn trusted_user_discovery_queue_rechecks_the_original_mapping() {
    for method in ["tools/list", "tools/call"] {
        let (fixture, store, provider) = fixture(4).await;
        let session = initialize(&fixture, false).await;
        let barrier = Arc::new(crate::state::McpAdmissionBarrier {
            reached: tokio::sync::Notify::new(),
            release: tokio::sync::Semaphore::new(0),
        });
        *fixture.state.mcp_discovery_barrier.lock().unwrap() = Some(barrier.clone());
        let request = user_request(
            false,
            Some(&session),
            json!({
                "jsonrpc":"2.0","id":60,"method":method,
                "params": if method == "tools/call" {json!({"name":"services_list","arguments":{}})} else {json!({})}
            }),
        );
        let app = fixture.app.clone();
        let pending = tokio::spawn(async move { app.oneshot(request).await.unwrap() });
        tokio::time::timeout(Duration::from_secs(5), barrier.reached.notified())
            .await
            .unwrap();
        mapping_aba(&store).await;
        barrier.release.add_permits(1);
        assert_assertion_denied(pending.await.unwrap()).await;
        assert_eq!(provider.executions.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn trusted_user_inventory_changes_preserve_username_sessions_and_expire_fingerprint_sessions()
{
    let (fixture, store, _) = fixture(4).await;
    let ring = CredentialKeyRing::load(
        fixture
            .state
            .current()
            .runtime
            .config()
            .credential_encryption
            .as_ref()
            .unwrap(),
    )
    .unwrap();
    let token = store.reveal_identity_token("alice", &ring).await.unwrap();
    let fingerprint = format!("sha256:{:x}", Sha256::digest(token.as_bytes()));
    let fingerprint_request = |session: Option<&str>, body| {
        let mut request = request(Method::POST, None, session, Some(body));
        request.headers_mut().insert(
            CALLER,
            HeaderValue::from_str(&format!("Bearer {RELAY}")).unwrap(),
        );
        request.headers_mut().insert(
            "x-aw-identity-token-sha256",
            HeaderValue::from_str(&fingerprint).unwrap(),
        );
        request
    };
    let username_session = initialize(&fixture, false).await;
    let response = fixture.send(fingerprint_request(None, init())).await;
    assert_eq!(response.status(), StatusCode::OK);
    let fingerprint_session = response.headers()["mcp-session-id"]
        .to_str()
        .unwrap()
        .to_owned();
    rpc_body(response).await;
    let initialized = json!({"jsonrpc":"2.0","method":"notifications/initialized"});
    assert_eq!(
        fixture
            .send(fingerprint_request(Some(&fingerprint_session), initialized))
            .await
            .status(),
        StatusCode::ACCEPTED
    );
    store.remove_identity_token("alice").await.unwrap();
    store
        .set_identity_token("alice", &token, &ring)
        .await
        .unwrap();
    let ping = json!({"jsonrpc":"2.0","id":70,"method":"ping"});
    assert_eq!(
        fixture
            .send(user_request(false, Some(&username_session), ping.clone()))
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        fixture
            .send(fingerprint_request(Some(&fingerprint_session), ping))
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn trusted_user_service_scoped_sessions_keep_original_tool_names_and_view_ownership() {
    let (fixture, _, provider) = fixture(4).await;
    for relayed in [false, true] {
        let scoped = |session: Option<&str>, message| {
            let mut request = user_request(relayed, session, message);
            *request.uri_mut() = "/mcp/fake".parse().unwrap();
            request
        };
        let response = fixture.send(scoped(None, init())).await;
        assert_eq!(response.status(), StatusCode::OK);
        let session = response.headers()["mcp-session-id"]
            .to_str()
            .unwrap()
            .to_owned();
        rpc_body(response).await;
        assert_eq!(
            fixture
                .send(scoped(
                    Some(&session),
                    json!({"jsonrpc":"2.0","method":"notifications/initialized"})
                ))
                .await
                .status(),
            StatusCode::ACCEPTED
        );
        for (id, write) in [(80, false), (81, true)] {
            provider.write_mode.store(write, Ordering::SeqCst);
            reload(&fixture, |_| {}).await;
            let mut message = call(id);
            message["params"]["name"] = json!("echo");
            let result = rpc_body(fixture.send(scoped(Some(&session), message)).await).await;
            assert_eq!(structured(&result)["decision"], "allow", "{result}");
            assert_eq!(structured(&result)["result"]["principal"], "alice");
        }
        let ping = json!({"jsonrpc":"2.0","id":82,"method":"ping"});
        assert_eq!(
            fixture
                .send(user_request(relayed, Some(&session), ping.clone()))
                .await
                .status(),
            StatusCode::NOT_FOUND
        );
        let mut wrong_caller = user_request(!relayed, Some(&session), ping);
        *wrong_caller.uri_mut() = "/mcp/fake".parse().unwrap();
        assert_eq!(
            fixture.send(wrong_caller).await.status(),
            StatusCode::NOT_FOUND
        );
    }
    assert_eq!(provider.executions.load(Ordering::SeqCst), 4);
    assert_eq!(provider.writes.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn trusted_user_aliases_share_principal_capacity_without_sharing_session_owners() {
    let (fixture, store, _) = fixture(1).await;
    store
        .create_username_binding("alice", "linux", "alias", false, "fixture")
        .await
        .unwrap();
    let session = initialize(&fixture, false).await;
    let mut alias_init = user_request(false, None, init());
    alias_init
        .headers_mut()
        .insert(USER, HeaderValue::from_static("alias"));
    assert_eq!(
        fixture.send(alias_init).await.status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    let mut alias_ping = user_request(
        false,
        Some(&session),
        json!({"jsonrpc":"2.0","id":90,"method":"ping"}),
    );
    alias_ping
        .headers_mut()
        .insert(USER, HeaderValue::from_static("alias"));
    assert_eq!(
        fixture.send(alias_ping).await.status(),
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn trusted_user_remapped_human_reclaims_stale_global_capacity_immediately() {
    let (fixture, store, _) = fixture(1).await;
    let _old_session = initialize(&fixture, false).await;
    let binding = store
        .list_username_bindings("alice")
        .await
        .unwrap()
        .pop()
        .unwrap();
    store
        .delete_username_binding("alice", &binding.binding_id, binding.version)
        .await
        .unwrap();
    store
        .create_username_binding("bob", "linux", "alice", false, "fixture")
        .await
        .unwrap();
    // The stale Alice session occupied the only global slot. Bob must not wait
    // for background expiry merely because the old binding names another human.
    initialize(&fixture, false).await;
}

#[tokio::test]
async fn trusted_user_cancelled_post_body_waiter_retains_principal_store_work_capacity() {
    let (fixture, _, _) = fixture(4).await;
    reload(&fixture, |config| {
        config.mcp.max_control_requests = 2;
        config.mcp.max_control_requests_per_principal = 1;
    })
    .await;
    let session = initialize(&fixture, false).await;
    let barrier = Arc::new(crate::state::McpBlockingBarrier::default());
    struct ReleaseOnDrop(Arc<crate::state::McpBlockingBarrier>);
    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            self.0.release();
        }
    }
    let release = ReleaseOnDrop(barrier.clone());
    *fixture.state.mcp_intake_barrier.lock().unwrap() = Some(barrier.clone());
    let ping = json!({"jsonrpc":"2.0","id":95,"method":"ping"});
    let request = user_request(false, Some(&session), ping.clone());
    let app = fixture.app.clone();
    let pending = tokio::spawn(async move { app.oneshot(request).await.unwrap() });
    tokio::time::timeout(Duration::from_secs(5), barrier.reached.notified())
        .await
        .unwrap();
    pending.abort();
    assert!(pending.await.unwrap_err().is_cancelled());
    let denied = fixture
        .send(user_request(false, Some(&session), ping.clone()))
        .await;
    assert_eq!(denied.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        rpc_body(denied).await,
        json!({"error":"MCP caller capacity exhausted"})
    );
    // The second global slot remains usable by another human while Alice's
    // cancelled request still owns Alice's authoritative proof worker.
    let mut other = user_request(false, None, init());
    other
        .headers_mut()
        .insert(USER, HeaderValue::from_static("bob"));
    let other = fixture.send(other).await;
    assert_eq!(other.status(), StatusCode::OK);
    rpc_body(other).await;
    drop(release);
    tokio::time::timeout(Duration::from_secs(5), barrier.completed.notified())
        .await
        .unwrap();
    assert_eq!(
        fixture
            .send(user_request(false, Some(&session), ping))
            .await
            .status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn trusted_user_live_cancellation_and_delete_work_for_each_transport_and_view() {
    for relayed in [false, true] {
        for path in ["/mcp", "/mcp/fake"] {
            let (fixture, _, provider) = fixture(1).await;
            let send = |session: Option<&str>, message: Value| {
                let mut request = user_request(relayed, session, message);
                *request.uri_mut() = path.parse().unwrap();
                request
            };
            let initialized = fixture.send(send(None, init())).await;
            assert_eq!(initialized.status(), StatusCode::OK);
            let session = initialized.headers()["mcp-session-id"]
                .to_str()
                .unwrap()
                .to_owned();
            rpc_body(initialized).await;
            assert_eq!(
                fixture
                    .send(send(
                        Some(&session),
                        json!({"jsonrpc":"2.0","method":"notifications/initialized"})
                    ))
                    .await
                    .status(),
                StatusCode::ACCEPTED
            );
            assert_eq!(
                fixture.send(send(None, init())).await.status(),
                StatusCode::TOO_MANY_REQUESTS
            );
            provider.pause_before_dispatch.store(true, Ordering::SeqCst);
            let mut operation = call(100);
            if path == "/mcp/fake" {
                operation["params"]["name"] = json!("echo");
            }
            let response = fixture.send(send(Some(&session), operation)).await;
            assert_eq!(response.status(), StatusCode::OK);
            tokio::time::timeout(Duration::from_secs(5), provider.entered.acquire())
                .await
                .unwrap()
                .unwrap()
                .forget();
            let cancelled = fixture.send(send(Some(&session), json!({
                "jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":100}
            }))).await;
            assert_eq!(cancelled.status(), StatusCode::ACCEPTED);
            // The SDK closes this request's SSE channel on cancellation. The
            // independently owned Broker operation records the final outcome.
            drop(response);
            assert_eq!(
                fixture
                    .state
                    .operations
                    .shutdown(Duration::from_secs(5))
                    .await,
                0
            );
            assert_eq!(provider.executions.load(Ordering::SeqCst), 0);
            let records = read_audit_records(&fixture.audit_path);
            assert_eq!(records.len(), 1, "{records:?}");
            let cancelled = records
                .iter()
                .filter(|record| record["reasonCode"] == "operation_cancelled")
                .collect::<Vec<_>>();
            assert_eq!(cancelled.len(), 1, "{records:?}");
            assert_eq!(cancelled[0]["principal"], "alice");
            assert_eq!(cancelled[0]["identitySource"]["type"], "trusted_user");
            assert_eq!(
                cancelled[0]["callerId"],
                if relayed { "relay" } else { "direct" }
            );
            let mut deletion = send(Some(&session), Value::Null);
            *deletion.method_mut() = Method::DELETE;
            *deletion.body_mut() = Body::empty();
            let deleted = fixture.send(deletion).await;
            assert_eq!(deleted.status(), StatusCode::ACCEPTED);
            assert_eq!(deleted.headers()["cache-control"], "no-store");
            let gone = fixture
                .send(send(
                    Some(&session),
                    json!({"jsonrpc":"2.0","id":101,"method":"ping"}),
                ))
                .await;
            assert_eq!(gone.status(), StatusCode::NOT_FOUND);
            let replacement = fixture.send(send(None, init())).await;
            assert_eq!(replacement.status(), StatusCode::OK);
            assert_ne!(replacement.headers()["mcp-session-id"], session);
            rpc_body(replacement).await;
        }
    }
}

#[tokio::test]
async fn trusted_user_preprotocol_timeouts_preserve_identity_view_and_discovery_errors() {
    use crate::mcp::PreProtocolPhase;
    // Distinguish the configured budget from the default without making
    // session setup depend on a short real-time deadline.
    const PROTOCOL_TIMEOUT_MS: u64 = 20_123;
    for (phase, method) in [
        (PreProtocolPhase::Identity, "tools/list"),
        (PreProtocolPhase::View, "initialize"),
        (PreProtocolPhase::Discovery, "tools/list"),
        (PreProtocolPhase::Discovery, "tools/call"),
    ] {
        let (fixture, _, _) = fixture(2).await;
        reload(&fixture, |config| {
            config.mcp.protocol_timeout_ms = PROTOCOL_TIMEOUT_MS;
        })
        .await;
        let session = if phase == PreProtocolPhase::View {
            None
        } else {
            Some(initialize(&fixture, false).await)
        };
        let barrier = Arc::new(crate::state::McpBlockingBarrier::default());
        let _release = ReleaseBlockingOnDrop(barrier.clone());
        *fixture.state.mcp_preprotocol_barrier.lock().unwrap() = Some((phase, barrier.clone()));
        let (expire, expiry) = tokio::sync::oneshot::channel();
        *fixture.state.mcp_preprotocol_expiry.lock().unwrap() = Some(expiry);
        let message = if method == "initialize" {
            init()
        } else {
            json!({
                "jsonrpc":"2.0","id":102,"method":method,
                "params":if method == "tools/call" { json!({"name":"services_list","arguments":{}}) } else {json!({})}
            })
        };
        let mut request = user_request(false, session.as_deref(), message);
        if phase == PreProtocolPhase::View {
            *request.uri_mut() = "/mcp/fake".parse().unwrap();
        }
        let app = fixture.app.clone();
        let pending = tokio::spawn(async move { app.oneshot(request).await.unwrap() });
        tokio::time::timeout(Duration::from_secs(5), barrier.reached.notified())
            .await
            .unwrap();
        // Select the phase before checking and expiring its timeout: budgets
        // can otherwise expire during setup or while the worker is queued.
        assert!(!pending.is_finished());
        expire
            .send(Duration::from_millis(PROTOCOL_TIMEOUT_MS))
            .unwrap();
        let response = tokio::time::timeout(Duration::from_secs(2), pending)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response.headers()["cache-control"], "no-store");
        assert!(!response.headers().contains_key("www-authenticate"));
        let expected = match phase {
            PreProtocolPhase::Identity => StatusCode::SERVICE_UNAVAILABLE,
            PreProtocolPhase::View => StatusCode::REQUEST_TIMEOUT,
            PreProtocolPhase::Discovery => StatusCode::OK,
        };
        assert_eq!(response.status(), expected);
        let body = rpc_body(response).await;
        match phase {
            PreProtocolPhase::Identity => {
                assert_eq!(body["action"], "request.admit", "{body}");
                assert_eq!(body["reasonCode"], "identity_unavailable");
            }
            PreProtocolPhase::View => assert_eq!(
                body,
                json!({"error":"MCP view admission deadline exceeded"})
            ),
            PreProtocolPhase::Discovery => {
                assert_eq!(body["id"], 102);
                assert_eq!(body["error"]["code"], -32603);
                assert_eq!(body["error"]["message"], "MCP discovery deadline exceeded");
            }
        }
    }
}

#[tokio::test]
async fn trusted_user_prune_timeout_retains_worker_capacity_and_background_expiry_progresses() {
    // Background cleanup starts paused. A background sweep would otherwise
    // take the first barrier if it reached it before the request below, and
    // a reap from before the session existed would report an empty store.
    let (fixture, _, _) = fixture_with(2, IsolatedBroker::pause_mcp_cleanup).await;
    reload(&fixture, |config| {
        config.mcp.protocol_timeout_ms = 250;
        config.mcp.max_control_requests = 3;
        config.mcp.max_control_requests_per_principal = 1;
        config.mcp.session_idle_timeout_ms = 2_000;
    })
    .await;
    let session = initialize(&fixture, false).await;
    let first = Arc::new(crate::state::McpBlockingBarrier::default());
    let release_first = ReleaseBlockingOnDrop(first.clone());
    *fixture.state.mcp_prune_barrier.lock().unwrap() = Some(first.clone());
    let app = fixture.app.clone();
    let pending = tokio::spawn(async move {
        app.oneshot(user_request(false, None, init()))
            .await
            .unwrap()
    });
    tokio::time::timeout(Duration::from_secs(5), first.reached.notified())
        .await
        .unwrap();
    // Only the request's store worker can hold the first barrier. Resume
    // background cleanup: every session count it reports from now on is taken
    // after the session was created.
    fixture
        .state
        .mcp_cleanup_paused
        .store(false, Ordering::SeqCst);
    let response = tokio::time::timeout(Duration::from_secs(2), pending)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.headers()["cache-control"], "no-store");
    let body = rpc_body(response).await;
    assert_eq!(body["action"], "request.admit", "{body}");
    assert_eq!(body["reasonCode"], "identity_unavailable");
    // The timed-out Alice request retains both leases until its store worker ends.
    let denied = fixture
        .send(user_request(
            false,
            Some(&session),
            json!({"jsonrpc":"2.0","id":103,"method":"ping"}),
        ))
        .await;
    assert_eq!(denied.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        rpc_body(denied).await,
        json!({"error":"MCP caller capacity exhausted"})
    );

    let second = Arc::new(crate::state::McpBlockingBarrier::default());
    let release_second = ReleaseBlockingOnDrop(second.clone());
    *fixture.state.mcp_prune_barrier.lock().unwrap() = Some(second);
    for _ in 0..2 {
        let mut other = user_request(false, None, init());
        other
            .headers_mut()
            .insert(USER, HeaderValue::from_static("bob"));
        let response = tokio::time::timeout(Duration::from_secs(2), fixture.send(other))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            rpc_body(response).await["reasonCode"],
            "identity_unavailable"
        );
        // Neither another request nor the background sweep starts another blocked worker.
        assert!(fixture.state.mcp_prune_barrier.lock().unwrap().is_some());
    }
    // Observe expiry through the background loop's own reports while the
    // first store worker remains blocked; no request is made meanwhile. Each
    // report postdates the session, so an empty store means it has gone.
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            fixture.state.mcp_reap_completed.notified().await;
            if fixture.state.mcp_session_count.load(Ordering::SeqCst) == 0 {
                break;
            }
        }
    })
    .await
    .unwrap();
    assert!(fixture.state.mcp_prune_barrier.lock().unwrap().is_some());
    drop(release_second);
    drop(release_first);
    tokio::time::timeout(Duration::from_secs(5), first.completed.notified())
        .await
        .unwrap();
    fixture.state.mcp_prune_barrier.lock().unwrap().take();
    let old = fixture
        .send(user_request(
            false,
            Some(&session),
            json!({"jsonrpc":"2.0","id":104,"method":"ping"}),
        ))
        .await;
    let status = old.status();
    let body = rpc_body(old).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    initialize(&fixture, false).await;
}

#[tokio::test]
async fn trusted_user_initialize_runs_between_background_prune_batches() {
    use futures_util::FutureExt;

    let (fixture, _, _) = fixture(66).await;
    // A full background sweep now needs two authoritative store batches.
    for _ in 0..65 {
        initialize(&fixture, false).await;
    }
    let first = Arc::new(crate::state::McpBlockingBarrier::default());
    let release_first = ReleaseBlockingOnDrop(first.clone());
    *fixture.state.mcp_background_prune_barrier.lock().unwrap() = Some((64, first.clone()));
    tokio::time::timeout(Duration::from_secs(5), first.reached.notified())
        .await
        .unwrap();

    // Discard any notification from fixture setup, then observe the new request
    // actually queued on the semaphore held by this first background batch.
    let _ = fixture.state.mcp_prune_waiting.notified().now_or_never();
    let app = fixture.app.clone();
    let pending = tokio::spawn(async move {
        app.oneshot(user_request(false, None, init()))
            .await
            .unwrap()
    });
    tokio::time::timeout(
        Duration::from_secs(5),
        fixture.state.mcp_prune_waiting.notified(),
    )
    .await
    .unwrap();
    let second = Arc::new(crate::state::McpBlockingBarrier::default());
    let _release_second = ReleaseBlockingOnDrop(second.clone());
    *fixture.state.mcp_background_prune_barrier.lock().unwrap() = Some((1, second.clone()));
    drop(release_first);
    tokio::time::timeout(Duration::from_secs(5), second.reached.notified())
        .await
        .unwrap();

    // The second background batch stays blocked here. FIFO admission must have
    // allowed the already-queued initialize's single batch to finish first.
    let response = tokio::time::timeout(Duration::from_secs(2), pending)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().contains_key("mcp-session-id"));
    rpc_body(response).await;
}

#[tokio::test]
async fn output_schema_selection_applies_alike_under_username_and_fingerprint_admission() {
    let (fixture, store, _) = fixture(16).await;
    let ring = CredentialKeyRing::load(
        fixture
            .state
            .current()
            .runtime
            .config()
            .credential_encryption
            .as_ref()
            .unwrap(),
    )
    .unwrap();
    let token = store.reveal_identity_token("alice", &ring).await.unwrap();
    let fingerprint = format!("sha256:{:x}", Sha256::digest(token.as_bytes()));
    // Direct username, relayed username and relayed fingerprint admission.
    let admitted = |admission: usize, uri: &str, session: Option<&str>, message: Value| {
        let request = if admission < 2 {
            user_request(admission == 1, session, message)
        } else {
            let mut request = request(Method::POST, None, session, Some(message));
            request.headers_mut().insert(
                CALLER,
                HeaderValue::from_str(&format!("Bearer {RELAY}")).unwrap(),
            );
            request.headers_mut().insert(
                "x-aw-identity-token-sha256",
                HeaderValue::from_str(&fingerprint).unwrap(),
            );
            request
        };
        at_uri(uri, request)
    };
    let echo = agent_access_core::mcp::tool_name("fake", "echo");
    for admission in 0..3 {
        let mut results = Vec::new();
        for selection in [Some(OutputSchemas::On), Some(OutputSchemas::Off), None] {
            let uri = endpoint("/mcp", selection);
            let response = fixture.send(admitted(admission, &uri, None, init())).await;
            assert_eq!(response.status(), StatusCode::OK, "{admission} {uri}");
            let session = response.headers()["mcp-session-id"]
                .to_str()
                .unwrap()
                .to_owned();
            let listed = rpc_body(
                fixture
                    .send(admitted(
                        admission,
                        &uri,
                        Some(&session),
                        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
                    ))
                    .await,
            )
            .await;
            let tools = listed["result"]["tools"].as_array().unwrap();
            assert!(tools.iter().any(|tool| tool["name"] == echo));
            for tool in tools {
                assert_eq!(
                    tool.get("outputSchema").is_some(),
                    selection == Some(OutputSchemas::On),
                    "{admission} {uri}"
                );
            }
            let called = rpc_body(
                fixture
                    .send(admitted(admission, &uri, Some(&session), call(3)))
                    .await,
            )
            .await;
            let mut result = structured(&called).clone();
            assert_eq!(result["decision"], "allow", "{called}");
            // The selection never changes the admitted human.
            assert_eq!(result["result"]["principal"], "alice");
            for id in ["agentRequestId", "brokerRequestId"] {
                result.as_object_mut().unwrap().remove(id);
            }
            results.push(result);
        }
        assert_eq!(results[0], results[1]);
        assert_eq!(results[1], results[2]);
        for query in [
            "/mcp?outputSchemas=yes",
            "/mcp?outputSchemas=on&outputSchemas=off",
        ] {
            let response = fixture.send(admitted(admission, query, None, init())).await;
            assert_eq!(
                response.status(),
                StatusCode::BAD_REQUEST,
                "{admission} {query}"
            );
            assert_eq!(response.headers()["cache-control"], "no-store");
            assert!(response.headers().get("mcp-session-id").is_none());
            let body = rpc_body(response).await;
            // Query validation preserves current trusted-username admission
            // failures and their mandatory audit records.
            if admission < 2 {
                assert_eq!(
                    body["reasonCode"], "identity_assertion_invalid",
                    "{admission} {query}"
                );
                assert_eq!(body["action"], "identity.authenticate");
                assert_eq!(body["decision"], "deny");
            } else {
                assert_eq!(body, json!({"error":"Invalid MCP query options"}));
            }
        }
    }
}

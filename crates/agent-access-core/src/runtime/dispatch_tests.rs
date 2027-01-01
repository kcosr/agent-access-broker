//! A real managed owner with the linked GitLab and Git modules. The tests
//! keep PostgreSQL private and never contact an external origin.
use super::*;
use crate::sqlite_support::sha256_hex;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

#[path = "dispatch_import_tests.rs"]
mod imports;

const PROFILE: &str = "gitlab-access-token";

async fn snapshot_runtime(server: &MockServer, mode: &str) -> (BrokerRuntime, String) {
    let pair = managed_runtime(server, mode).await;
    pair.0
        .managed_store()
        .unwrap()
        .activate_request_snapshot()
        .await;
    pair
}

async fn managed_runtime(server: &MockServer, mode: &str) -> (BrokerRuntime, String) {
    let mut config = git_connection_config(&[PROFILE], &[]).await;
    config
        .managed_store
        .as_mut()
        .unwrap()
        .require_registered_principal_for_invocation = true;
    config.identity = IdentityConfig {
        trusted_callers: BTreeMap::from([(
            "edge".into(),
            crate::TrustedCallerConfig {
                credential_ref: format!("file:{}", write_temp_secret(RELAY_SECRET).display()),
                credential_transport: crate::TrustedCallerCredentialTransport::CallerAuthorization,
                username_namespace: None,
                context_mode: crate::TrustedCallerContextMode::Fixed,
                execution_context: Some("default".into()),
                allowed_execution_contexts: None,
                allow_forwarded_identity: true,
                allow_access_key_resolution: false,
                access_key_snapshot_types: Vec::new(),
                allow_identity_token_resolution: false,
            },
        )]),
        mode: "required".into(),
        authority: "managed".into(),
        sources: vec![IdentitySourceConfig {
            name: "broker".into(),
            kind: "broker_tokens".into(),
            header: "Authorization".into(),
            scheme: "Bearer".into(),
            principals: vec![],
        }],
        groups: vec![],
    };
    let key =
        write_temp_secret(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([9_u8; 32]));
    config.broker_tokens = Some(BrokerTokensConfig {
        hash_key_ref: format!("file:{}", key.display()),
        ..Default::default()
    });
    config
        .providers
        .insert(agent_access_gitlab::GitlabProviderConfig {
            provisioning: Default::default(),
            attachments: Default::default(),
            api_base_url: format!("{}/api/v4", server.uri()),
            web_base_url: server.uri(),
            egress_proxy: None,
            allowed_upstream_hosts: vec![format!("{}/api/v4/**", server.uri())],
            content: Default::default(),
            search: Default::default(),
            webhooks: Default::default(),
        });
    let credential = config.credentials.per_user["gitlab_git"].clone();
    config
        .credentials
        .per_user
        .insert("gitlab".into(), credential);
    // The gateway and mock API have different authorities. Each selects
    // its own profile and connection.
    let mut git = config.credentials.connections["gitlab"].clone();
    git.token_profiles = Some(vec!["git-bearer-token".into()]);
    config
        .credentials
        .connections
        .insert("git_transport".into(), git);
    config
        .credentials
        .per_user
        .get_mut("gitlab_git")
        .unwrap()
        .connection = Some("git_transport".into());
    if mode == "service" {
        let key = write_temp_secret("service-token");
        let service = fake_service_credential(format!("file:{}", key.display()));
        let mut lookup = service.clone();
        lookup.read_only = Some(true);
        config.credentials.service.insert("gitlab".into(), service);
        config.credentials.lookup.insert("gitlab".into(), lookup);
    }
    config.policy.grants.push(PolicyGrantConfig {
        subjects: vec!["user:agent-one".into()],
        service: "gitlab".into(),
        actions: vec!["project.view".into()],
        resources: resource_selection(&["repository-sip-service"]),
        execution_contexts: None,
        credential_mode: mode.into(),
        priority: None,
    });
    let store = config
        .postgresql
        .as_ref()
        .unwrap()
        .fixture
        .as_ref()
        .unwrap()
        .store();
    ensure_agent_principal(&store).await;
    let runtime = BrokerRuntime::new(config).await.unwrap();
    store_git_material(&runtime, "gitlab", PROFILE).await;
    store_git_material(&runtime, "git_transport", "git-bearer-token").await;
    let token = agent_token(&runtime, "agent-one").await;
    Mock::given(method("GET"))
        .and(path("/api/v4/projects/sip%2Fservice"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id":42, "path_with_namespace":"sip/service"
        })))
        .mount(server)
        .await;
    (runtime, token)
}

async fn admitted(runtime: &BrokerRuntime, token: &str) -> IdentityContext {
    let mut headers = HeaderMap::new();
    headers.insert("Authorization", format!("Bearer {token}").parse().unwrap());
    let identity = runtime.resolve_identity(&headers).await.unwrap();
    assert!(
        runtime
            .managed_store()
            .unwrap()
            .snapshot_principal(&identity.principal)
    );
    identity
}

fn context(identity: IdentityContext, service: &str, action: &str) -> GovernedOperationContext {
    governed(OperationContext {
        agent_request_id: "agent-request".into(),
        broker_request_id: "broker-request".into(),
        identity,
        service: service.into(),
        action: action.into(),
        source: SourceContext::unknown(),
    })
}

async fn prepare(runtime: &BrokerRuntime, identity: IdentityContext) -> PreparedInvocation {
    let prepared = Box::pin(runtime.begin_invoke(
        context(identity, "gitlab", "project.view"),
        InvokeRequest::new(json!({"project":"sip/service"})),
    ))
    .await
    .unwrap();
    assert!(prepared.dispatch.is_some());
    prepared
}

fn edge_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        CALLER_AUTHORIZATION_HEADER,
        format!("Bearer {RELAY_SECRET}").parse().unwrap(),
    );
    headers
}

async fn prepare_git(runtime: &BrokerRuntime, token: &str) -> PreparedGatewayOperation {
    let admission = runtime.admit_ingress(&edge_headers()).unwrap();
    let identity = runtime
        .resolve_gateway_basic_broker_token(token, &admission)
        .await
        .unwrap()
        .identity;
    let prepared = runtime
        .prepare_gateway_operation(
            context(identity, "gitlab_git", "repo.fetch"),
            ResourceScopes::from([("repository".to_string(), vec!["sip/service".to_string()])]),
            &[],
        )
        .await
        .unwrap();
    assert!(prepared.access.dispatch().is_some());
    prepared
}

#[tokio::test]
async fn snapshot_first_invocation_and_git_require_no_live_identity_material_or_owner_query() {
    let server = MockServer::start().await;
    let (runtime, token) = snapshot_runtime(&server, "per_user").await;
    let store = runtime.managed_store().unwrap();
    let permit = store.term().admit().unwrap();
    let db = store.pg_client().await;
    db.batch_execute("BEGIN; LOCK TABLE main.broker_ownership, main.broker_tokens,
        main.principals, main.credentials, main.credential_secret_material IN ACCESS EXCLUSIVE MODE")
        .await.unwrap();
    let run = permit.scope(async {
        let identity = admitted(&runtime, &token).await;
        assert!(!store.snapshot_credential_selection("agent-one"));
        assert!(!store.snapshot_principal("somebody-else"));
        let discovery = runtime
            .service_capabilities(&identity, &default_execution_context(), "gitlab")
            .await
            .unwrap();
        assert_eq!(discovery.availability.state, AvailabilityState::Available);
        let prepared = prepare(&runtime, identity).await;
        let response = Box::pin(runtime.finish_prepared_invoke(prepared, vec![])).await;
        assert_eq!(response.status, 200, "{:?}", response.envelope.reason_code);
        let git = prepare_git(&runtime, &token).await;
        let transfer = runtime
            .start_gateway_transfer(&git, None)
            .await
            .unwrap()
            .unwrap();
        let transfer = transfer.into_transfer().unwrap();
        assert!(transfer.belongs_to(&permit));
        assert!(transfer.can_dispatch());
    });
    let result = timeout(Duration::from_secs(2), run).await;
    db.batch_execute("ROLLBACK").await.unwrap();
    result.expect("eligible calls must not wait for the live database");
    assert!(server.received_requests().await.unwrap().len() >= 2);
}

#[tokio::test]
async fn snapshot_git_cutoff_between_start_and_handoff_refuses_the_transfer() {
    let server = MockServer::start().await;
    let (runtime, token) = managed_runtime(&server, "per_user").await;
    let store = runtime.managed_store().unwrap();
    let cutoff = chrono::Utc::now() + chrono::Duration::seconds(10);
    store_git_material_with_metadata(
        &runtime,
        "git_transport",
        "git-bearer-token",
        json!({"expiresAt": cutoff.to_rfc3339()}),
    )
    .await;
    store.activate_request_snapshot().await;
    store
        .term()
        .admit()
        .unwrap()
        .scope(async {
            let git = prepare_git(&runtime, &token).await;
            assert!(store.snapshot_principal("agent-one"));
            let attempt = runtime
                .start_gateway_transfer(&git, None)
                .await
                .unwrap()
                .unwrap();

            // Advance the admission clock only after the guarded start.
            // The owner remains valid and nobody has replaced the credential.
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(11)).await;
            assert!(attempt.transfer.can_dispatch());
            assert_eq!(
                attempt.into_transfer().err().unwrap().reason_code(),
                ReasonCode::CredentialExpired
            );
            tokio::time::resume();
        })
        .await;
}

#[tokio::test]
async fn live_native_and_git_sends_keep_their_selection_through_handoff() {
    let server = MockServer::start().await;
    let (runtime, token) = managed_runtime(&server, "per_user").await;
    let store = runtime.managed_store().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert("Authorization", format!("Bearer {token}").parse().unwrap());
    let identity = runtime.resolve_identity(&headers).await.unwrap();
    assert!(!store.snapshot_principal(&identity.principal));

    let prepared = prepare(&runtime, identity).await;
    let seen = server.received_requests().await.unwrap().len();
    assert!(seen > 0, "the pre-policy lookup must have happened");
    let attempt = prepared
        .dispatch
        .as_ref()
        .unwrap()
        .start(None)
        .await
        .unwrap();
    // The same token bytes saved again are still a different version.
    store_git_material(&runtime, "gitlab", PROFILE).await;
    assert_eq!(
        attempt.into_transfer().err().unwrap().reason_code(),
        ReasonCode::CredentialInvalid
    );
    let response = Box::pin(runtime.finish_prepared_invoke(prepared, vec![])).await;
    assert_eq!(
        response.envelope.reason_code,
        Some(ReasonCode::CredentialInvalid.into())
    );
    assert_eq!(server.received_requests().await.unwrap().len(), seen);

    let git = prepare_git(&runtime, &token).await;
    let attempt = runtime
        .start_gateway_transfer(&git, None)
        .await
        .unwrap()
        .unwrap();
    store_git_material(&runtime, "git_transport", "git-bearer-token").await;
    assert_eq!(
        attempt.into_transfer().err().unwrap().reason_code(),
        ReasonCode::CredentialInvalid
    );
    let refusal = runtime
        .start_gateway_transfer(&git, None)
        .await
        .err()
        .unwrap();
    assert_eq!(refusal.reason_code(), ReasonCode::CredentialInvalid);
    let fresh = prepare_git(&runtime, &token).await;
    let next = runtime
        .start_gateway_transfer(&fresh, None)
        .await
        .unwrap()
        .unwrap();
    assert!(next.into_transfer().unwrap().can_dispatch());
}

#[tokio::test]
async fn command_registration_rechecks_selected_material_immediately_before_spawn() {
    struct Control;
    impl crate::imports::CommandProcessControl for Control {
        fn request_kill(&self) {}
    }

    let server = MockServer::start().await;
    let (runtime, _) = managed_runtime(&server, "per_user").await;
    let store = runtime.managed_store().unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let permit = runtime
        .command_registry()
        .acquire("selected", 1, deadline)
        .await
        .unwrap();
    let (_, selected) = store
        .resolve_user_credential_with_material_fence(
            runtime.credential_key_ring().unwrap(),
            "agent-one",
            "gitlab",
            "default",
            &[PROFILE.into()],
            None,
        )
        .await
        .unwrap();
    let live = permit
        .authorize_launch(deadline)
        .await
        .unwrap()
        .bind_personal_material(Some(selected))
        .unwrap()
        .register(Arc::new(Control))
        .unwrap();
    assert!(live.can_spawn());
    store_git_material(&runtime, "gitlab", PROFILE).await;
    assert!(!live.can_spawn());
}

#[tokio::test]
async fn snapshot_rotation_between_lookup_and_execution_cannot_lend_a_replacement() {
    let server = MockServer::start().await;
    let (runtime, token) = snapshot_runtime(&server, "per_user").await;
    let store = runtime.managed_store().unwrap();
    store
        .term()
        .admit()
        .unwrap()
        .scope(async {
            let prepared = prepare(&runtime, admitted(&runtime, &token).await).await;
            let seen = server.received_requests().await.unwrap().len();
            assert!(seen > 0, "the pre-policy lookup must have happened");
            store_git_material(&runtime, "gitlab", PROFILE).await;
            store.activate_request_snapshot().await;
            let response = Box::pin(runtime.finish_prepared_invoke(prepared, vec![])).await;
            assert_eq!(
                response.envelope.reason_code,
                Some(ReasonCode::CredentialInvalid.into())
            );
            assert_eq!(server.received_requests().await.unwrap().len(), seen);

            let git = prepare_git(&runtime, &token).await;
            assert!(
                runtime
                    .start_gateway_transfer(&git, None)
                    .await
                    .unwrap()
                    .is_some()
            );
            store_git_material(&runtime, "git_transport", "git-bearer-token").await;
            let refusal = runtime
                .start_gateway_transfer(&git, None)
                .await
                .err()
                .unwrap();
            assert_eq!(refusal.reason_code(), ReasonCode::CredentialInvalid);
        })
        .await;
}

struct PauseOnRedirect<'a> {
    store: &'a ManagedStore,
    id: &'a str,
}

#[async_trait]
impl RedirectAuthorizer for PauseOnRedirect<'_> {
    async fn authorize(&self, url: &Url) -> Result<UpstreamAuthorization, ProviderError> {
        if url.path() == "/second" {
            self.store
                .pause_broker_token(self.id, "admin")
                .await
                .unwrap();
        }
        Ok(bearer_credential("fixture").authorization())
    }
}

#[tokio::test]
async fn snapshot_service_redirect_and_retry_recheck_the_exact_caller_before_sending() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/first"))
        .respond_with(ResponseTemplate::new(302).insert_header("Location", "/second"))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/second"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;
    let (runtime, token) = snapshot_runtime(&server, "service").await;
    let store = runtime.managed_store().unwrap();
    store
        .term()
        .admit()
        .unwrap()
        .scope(async {
            let identity = admitted(&runtime, &token).await;
            let id = identity
                .source
                .as_ref()
                .unwrap()
                .token_id
                .as_deref()
                .unwrap();
            let prepared = prepare(&runtime, identity.clone()).await;
            let proof = prepared.dispatch.as_ref().unwrap();
            let network = runtime.network.generation();
            assert!(
                dispatch::RequestDispatch::for_client(
                    &ClientCaller::Native {
                        kind: "gitlab",
                        development: false
                    },
                    &network
                )
                .is_none()
            );
            let base = Url::parse(&server.uri()).unwrap();
            let clients = runtime.network.client_factory(ClientCaller::native(
                &agent_access_gitlab::GITLAB_BACKEND,
                &runtime.config.deployment,
            ));
            let client = UpstreamClient::build(
                UpstreamClientSpec::new(
                    "fixture",
                    "gitlab",
                    &base,
                    EgressDeclaration::Ordinary(None),
                    &[format!("{}/**", server.uri())],
                    ClientProfile::Request,
                ),
                &clients,
            )
            .unwrap();
            let refusal = dispatch::with_dispatch(Some(proof.clone()), async {
                assert!(
                    dispatch::RequestDispatch::for_client(
                        &ClientCaller::Native {
                            kind: "gitlab",
                            development: false
                        },
                        &network
                    )
                    .is_some()
                );
                assert!(
                    dispatch::RequestDispatch::for_client(
                        &ClientCaller::Native {
                            kind: "gitlab",
                            development: false
                        },
                        &Arc::new(())
                    )
                    .is_none()
                );
                dispatch::with_dispatch(None, async {
                    assert!(
                        dispatch::RequestDispatch::for_client(
                            &ClientCaller::Native {
                                kind: "gitlab",
                                development: false
                            },
                            &network
                        )
                        .is_none()
                    );
                })
                .await;
                let pause = PauseOnRedirect { store, id };
                client
                    .get_following_redirects(
                        base.join("first").unwrap(),
                        RedirectRules::new(1, Duration::from_secs(3)).with_authorizer(&pause),
                        "project.view",
                    )
                    .await
                    .unwrap_err()
            })
            .await;
            let UpstreamError::Authorization(refused) = refusal else {
                panic!("wrong refusal")
            };
            assert_eq!(refused.reason_code(), ReasonCode::BrokerTokenPaused);
            assert!(
                dispatch::RequestDispatch::for_client(
                    &ClientCaller::Native {
                        kind: "gitlab",
                        development: false
                    },
                    &network
                )
                .is_none()
            );
            let seen = server.received_requests().await.unwrap().len();
            let response = Box::pin(runtime.finish_prepared_invoke(prepared, vec![])).await;
            assert_eq!(
                response.envelope.reason_code,
                Some(ReasonCode::BrokerTokenPaused.into())
            );
            assert_eq!(server.received_requests().await.unwrap().len(), seen);
        })
        .await;
}

#[tokio::test]
async fn policy_confirmation_uses_current_grants_after_live_registration() {
    let mut config = managed_policy_fake_config().await;
    config
        .managed_store
        .as_mut()
        .unwrap()
        .require_registered_principal_for_invocation = true;
    let fixture = configured_store(&config);
    ensure_agent_principal(&fixture).await;
    for enforce in [false, true] {
        // The ordinary fixture driver keeps its original defaults. Bind a
        // driver with this case's effective settings to the same owner.
        let settings = config.postgresql.as_mut().unwrap();
        settings.policy_max_age = enforce.then(|| Duration::from_secs(30));
        let driver = crate::postgresql::driver::Driver::new(settings);
        let store = Arc::new(crate::StorageScope::new(driver)).bind(fixture.term().clone());
        let inputs = RuntimeInputs::from_process(&config, false, None, false, None).unwrap();
        let runtime = BrokerRuntime::new_with_audit_registry(
            config.clone(),
            Arc::new(AuditRuntimeRegistry::new()),
            Some(store),
            &inputs,
        )
        .await
        .unwrap();
        let grant = runtime
            .create_managed_policy_grant(ManagedPolicyGrantCreateRequest {
                grant_id: None,
                subjects: vec!["user:agent-one".into()],
                execution_contexts: vec![DEFAULT_EXECUTION_CONTEXT.into()],
                service: "fake".into(),
                actions: vec!["echo".into()],
                resources: resource_selection(&["fake-project-TEST"]),
                credential_mode: "service".into(),
                priority: None,
                status: None,
                description: None,
                created_by: "admin".into(),
            })
            .await
            .unwrap()
            .grant;
        let store = runtime.managed_store().unwrap();
        runtime.publish_policy_versions();
        assert_eq!(runtime.policy_available(), !enforce);
        store.activate_request_snapshot().await;
        assert!(runtime.policy_available());
        assert_eq!(runtime.policy_confirmation_status()["state"], "confirmed");

        let invoke = || {
            Box::pin(runtime.invoke(
                context(agent_one_identity(), "fake", "echo"),
                InvokeRequest::new(json!({"project":"TEST","message":"hello"})),
            ))
        };
        // No request proof is installed. This request waits on registration
        // while a real portal edit retains access under a new policy.
        let mut retained = invoke();
        assert!(futures_util::poll!(&mut retained).is_pending());
        let previous_generation = runtime.policy_generation();
        let grant = runtime
            .patch_managed_policy_grant(ManagedPolicyGrantPatchRequest {
                grant_id: grant.grant_id,
                expected_version: grant.version,
                subjects: None,
                execution_contexts: None,
                service: None,
                actions: None,
                resources: None,
                credential_mode: None,
                priority: Some(Some(10)),
                status: None,
                description: None,
                updated_by: "admin".into(),
            })
            .await
            .unwrap()
            .grant;
        assert!(runtime.policy_generation() > previous_generation);
        assert_eq!(retained.await.status, 200);

        // Production edits swap policy and versions under one lock. Give
        // the synthetic writer its own binding to exercise each boundary
        // independently, including a stale waiter during an ArcSwap.
        let mut writer = runtime.clone();
        writer.managed_store = Some(fixture.clone());
        writer.policy_snapshot = Arc::new(ArcSwap::from(runtime.policy_snapshot()));
        writer
            .disable_managed_policy_grant(ManagedPolicyGrantStatusRequest {
                grant_id: grant.grant_id,
                expected_version: grant.version,
                updated_by: "admin".into(),
            })
            .await
            .unwrap();
        // Split a publication artificially: an unconfirmed mixed pair
        // must never authorize. Normal publishers hold one mutex across
        // these steps, so a waiting reader sees the completed install.
        let (mut gap, mut after) = (invoke(), invoke());
        assert!(futures_util::poll!(&mut gap).is_pending());
        assert!(futures_util::poll!(&mut after).is_pending());
        runtime.policy_snapshot.store(writer.policy_snapshot());
        assert!(!runtime.policy_available());
        let in_gap = gap.await;
        assert_eq!(in_gap.status, 503);
        assert_eq!(
            in_gap.envelope.reason_code,
            Some(ReasonCode::ManagedStoreUnavailable.into())
        );
        runtime.publish_policy_versions();
        assert!(runtime.policy_available());
        assert_eq!(after.await.status, 403);
        store.activate_request_snapshot().await;
        assert!(runtime.policy_available());
        assert_eq!(invoke().await.status, 403);
    }
}

#[tokio::test]
async fn snapshot_registration_cannot_be_reused_for_another_identity_route_or_request() {
    let server = MockServer::start().await;
    let (runtime, token) = snapshot_runtime(&server, "service").await;
    let store = runtime.managed_store().unwrap();
    let permit = store.term().admit().unwrap();
    let prepared = permit
        .scope(async {
            let identity = admitted(&runtime, &token).await;
            let mut changed = identity.clone();
            changed.policy_groups.push("other".into());
            assert!(!runtime.snapshot_registration("gitlab", &changed));
            assert!(!runtime.snapshot_registration("fake", &identity));
            // A classless static identity naming the same active account
            // does not inherit the authenticated token's registration.
            let mut classless = identity.clone();
            classless.source = None;
            assert!(!runtime.snapshot_registration("gitlab", &classless));
            assert!(
                runtime
                    .selected_dispatch("gitlab", "read", &classless, "service", None)
                    .is_none()
            );
            assert!(
                runtime
                    .selected_dispatch("gitlab", "read", &identity, "per_user", None)
                    .is_none()
            );
            prepare_git(&runtime, &token).await
        })
        .await;
    let another = store.term().admit().unwrap();
    another
        .scope(async {
            admitted(&runtime, &token).await;
            assert!(
                runtime
                    .start_gateway_transfer(&prepared, None)
                    .await
                    .is_err()
            );
            let mut headers = edge_headers();
            headers.insert("Authorization", format!("Bearer {token}").parse().unwrap());
            let mut caller = runtime.resolve_identity(&headers).await.unwrap();
            assert_eq!(caller.caller_id.as_deref(), Some("edge"));
            assert!(runtime.snapshot_registration("gitlab", &caller));
            caller.caller_id = None;
            assert!(!runtime.snapshot_registration("gitlab", &caller));

            // A forwarded identity on the same edge cannot reuse the
            // direct-token lookup, even when a bearer is also supplied.
            headers.insert(
                "x-aw-identity-token-sha256",
                format!("sha256:{}", "a".repeat(64)).parse().unwrap(),
            );
            let admission = runtime.admit_ingress(&headers).unwrap();
            assert!(
                runtime
                    .resolve_forwarded_identity_with_proof(&admission)
                    .await
                    .is_err()
            );
            assert!(!store.snapshot_principal(&caller.principal));
            admitted(&runtime, &token).await;
            let caller = runtime.resolve_identity(&headers).await.unwrap();
            assert!(!store.snapshot_principal(&caller.principal));
        })
        .await;
}

#[tokio::test]
async fn snapshot_membership_change_does_not_rebind_a_prepared_git_request() {
    let server = MockServer::start().await;
    let (runtime, token) = snapshot_runtime(&server, "per_user").await;
    let store = runtime.managed_store().unwrap();
    store
        .create_group(
            crate::GroupWriteRequest {
                agent_token_issuance: Default::default(),
                auto_enroll_new_microsoft_users: false,
                group_id: "staff".into(),
                display_name: None,
                description: None,
                created_by: "admin".into(),
            },
            &crate::ConfiguredExecutionContexts::from_config(None).unwrap(),
        )
        .await
        .unwrap();
    store
        .add_group("agent-one", "staff", "admin")
        .await
        .unwrap();
    store.activate_request_snapshot().await;
    let permit = store.term().admit().unwrap();
    permit
        .scope(async {
            let prepared = prepare_git(&runtime, &token).await;
            assert!(
                prepared
                    .identity
                    .policy_groups
                    .iter()
                    .any(|group| group == "staff")
            );
            store.remove_group("agent-one", "staff").await.unwrap();
            let Err(refusal) = runtime.start_gateway_transfer(&prepared, None).await else {
                panic!("the admitted group set changed before dispatch");
            };
            assert_eq!(refusal.reason_code(), ReasonCode::IdentityInvalid);
            store.activate_request_snapshot().await;
            let fresh = prepare_git(&runtime, &token).await;
            assert!(
                !fresh
                    .identity
                    .policy_groups
                    .iter()
                    .any(|group| group == "staff")
            );
            assert!(
                runtime
                    .start_gateway_transfer(&fresh, None)
                    .await
                    .unwrap()
                    .unwrap()
                    .into_transfer()
                    .unwrap()
                    .can_dispatch()
            );
        })
        .await;
}

/// A client label and an ambient native hook cannot override the category
/// the host selected when building this particular transport.
#[tokio::test]
async fn snapshot_other_registrations_keep_their_live_owner_check_inside_a_native_hook() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/probe"))
        .respond_with(ResponseTemplate::new(200))
        .expect(2)
        .mount(&server)
        .await;
    let (runtime, token) = snapshot_runtime(&server, "service").await;
    let store = runtime.managed_store().unwrap();
    let db = store.pg_client().await;
    let base = Url::parse(&server.uri()).unwrap();
    store
        .term()
        .admit()
        .unwrap()
        .scope(async {
            let prepared = prepare(&runtime, admitted(&runtime, &token).await).await;
            let proof = prepared.dispatch.unwrap();
            for caller in [
                ClientCaller::native(&agent_access_jira::JIRA_BACKEND, &runtime.config.deployment),
                ClientCaller::ImportAdapter {
                    kind: "gitlab",
                    service: "gitlab".into(),
                },
            ] {
                let client = UpstreamClient::build(
                    UpstreamClientSpec::new(
                        "gitlab",
                        "gitlab",
                        &base,
                        EgressDeclaration::Ordinary(None),
                        &[format!("{}/**", server.uri())],
                        ClientProfile::Request,
                    ),
                    &runtime.network.client_factory(caller),
                )
                .unwrap();
                let before = server.received_requests().await.unwrap().len();
                db.batch_execute(
                    "BEGIN; LOCK TABLE main.broker_ownership IN ACCESS EXCLUSIVE MODE",
                )
                .await
                .unwrap();
                let unblock = async {
                    timeout(Duration::from_secs(3), async {
                        while !db
                            .query_one(
                                "SELECT EXISTS(SELECT FROM pg_locks
                         WHERE relation='main.broker_ownership'::regclass
                         AND mode='AccessShareLock' AND NOT granted)",
                                &[],
                            )
                            .await
                            .unwrap()
                            .get::<_, bool>(0)
                        {
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                    })
                    .await
                    .expect("the transport must check PostgreSQL before sending");
                    assert_eq!(server.received_requests().await.unwrap().len(), before);
                    db.batch_execute("ROLLBACK").await.unwrap();
                };
                let send = dispatch::with_dispatch(
                    Some(proof.clone()),
                    client.get_following_redirects(
                        base.join("probe").unwrap(),
                        RedirectRules::new(1, Duration::from_secs(3)),
                        "probe",
                    ),
                );
                let (response, ()) = tokio::join!(send, unblock);
                assert_eq!(response.unwrap().status().as_u16(), 200);
            }
        })
        .await;
}

#[tokio::test]
async fn captured_import_dispatch_ends_with_the_original_hook() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/probe"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;
    let (runtime, token) = snapshot_runtime(&server, "service").await;
    let store = runtime.managed_store().unwrap();
    let caller = ClientCaller::ImportAdapter {
        kind: "mcp_http",
        service: "gitlab".into(),
    };
    let base = Url::parse(&server.uri()).unwrap();
    let client = UpstreamClient::build(
        UpstreamClientSpec::new(
            "fixture",
            "gitlab",
            &base,
            EgressDeclaration::Ordinary(None),
            &[format!("{}/**", server.uri())],
            ClientProfile::Request,
        ),
        &runtime.network.client_factory(caller.clone()),
    )
    .unwrap();
    let send = || {
        client.get_following_redirects(
            base.join("probe").unwrap(),
            RedirectRules::new(1, Duration::from_secs(3)),
            "probe",
        )
    };
    let permit = store.term().admit().unwrap();
    let mut proof = permit
        .scope(async {
            prepare(&runtime, admitted(&runtime, &token).await)
                .await
                .dispatch
                .unwrap()
        })
        .await;
    Arc::get_mut(&mut proof)
        .unwrap()
        .bind_test_adapter("mcp_http");

    let (captured, pending) = permit
        .scope(dispatch::with_dispatch(Some(proof.clone()), async {
            let scope = ImportedOperationScope::current();
            let pending = scope
                .run(async {
                    let selected = dispatch::RequestDispatch::for_client(
                        &caller,
                        &runtime.network.generation(),
                    )
                    .unwrap();
                    let attempt = selected.start(None).await.unwrap();
                    assert_eq!(send().await.unwrap().status().as_u16(), 200);
                    attempt
                })
                .await;
            (scope, pending)
        }))
        .await;
    // The request and permit are still current, but even a transfer acquired
    // before the hook finished cannot be used to begin another physical send.
    // Preparing the invocation also performed the native project lookup.
    let sent = server.received_requests().await.unwrap().len();
    assert!(pending.check_dispatch().is_err());
    assert!(matches!(
        captured.run(send()).await,
        Err(UpstreamError::Authorization(_))
    ));

    let (tx, rx) = tokio::sync::oneshot::channel();
    let mut hook = Box::pin(permit.scope(dispatch::with_dispatch(Some(proof), async {
        let _ = tx.send(ImportedOperationScope::current());
        std::future::pending::<()>().await
    })));
    let cancelled = tokio::select! {
        scope = rx => scope.unwrap(),
        () = &mut hook => unreachable!(),
    };
    drop(hook);
    assert!(matches!(
        cancelled.run(send()).await,
        Err(UpstreamError::Authorization(_))
    ));
    assert_eq!(server.received_requests().await.unwrap().len(), sent);
}

#[tokio::test]
async fn forwarded_identity_and_trusted_username_dispatch_use_request_snapshot() {
    let server = MockServer::start().await;
    let mut config = git_connection_config(&[PROFILE], &[]).await;
    config
        .managed_store
        .as_mut()
        .unwrap()
        .require_registered_principal_for_invocation = true;
    config.identity = IdentityConfig {
        trusted_callers: BTreeMap::from([
            (
                "edge".into(),
                crate::TrustedCallerConfig {
                    credential_ref: format!("file:{}", write_temp_secret(RELAY_SECRET).display()),
                    credential_transport:
                        crate::TrustedCallerCredentialTransport::CallerAuthorization,
                    username_namespace: None,
                    context_mode: crate::TrustedCallerContextMode::Fixed,
                    execution_context: Some("default".into()),
                    allowed_execution_contexts: None,
                    allow_forwarded_identity: true,
                    allow_access_key_resolution: false,
                    access_key_snapshot_types: Vec::new(),
                    allow_identity_token_resolution: false,
                },
            ),
            (
                "launcher".into(),
                crate::TrustedCallerConfig {
                    credential_ref: format!(
                        "file:{}",
                        write_temp_secret("launcher-secret-01234567890123456789").display()
                    ),
                    credential_transport:
                        crate::TrustedCallerCredentialTransport::CallerAuthorization,
                    username_namespace: Some("linux".into()),
                    context_mode: crate::TrustedCallerContextMode::Fixed,
                    execution_context: Some("default".into()),
                    allowed_execution_contexts: None,
                    allow_forwarded_identity: false,
                    allow_access_key_resolution: false,
                    access_key_snapshot_types: Vec::new(),
                    allow_identity_token_resolution: false,
                },
            ),
        ]),
        mode: "required".into(),
        authority: "managed".into(),
        sources: vec![],
        groups: vec![],
    };
    let key =
        write_temp_secret(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([9_u8; 32]));
    config.broker_tokens = Some(BrokerTokensConfig {
        hash_key_ref: format!("file:{}", key.display()),
        ..Default::default()
    });
    config
        .providers
        .insert(agent_access_gitlab::GitlabProviderConfig {
            provisioning: Default::default(),
            attachments: Default::default(),
            api_base_url: format!("{}/api/v4", server.uri()),
            web_base_url: server.uri(),
            egress_proxy: None,
            allowed_upstream_hosts: vec![format!("{}/api/v4/**", server.uri())],
            content: Default::default(),
            search: Default::default(),
            webhooks: Default::default(),
        });
    let credential = config.credentials.per_user["gitlab_git"].clone();
    config
        .credentials
        .per_user
        .insert("gitlab".into(), credential);
    let mut git = config.credentials.connections["gitlab"].clone();
    git.token_profiles = Some(vec!["git-bearer-token".into()]);
    config
        .credentials
        .connections
        .insert("git_transport".into(), git);
    config
        .credentials
        .per_user
        .get_mut("gitlab_git")
        .unwrap()
        .connection = Some("git_transport".into());
    config.policy.grants.push(PolicyGrantConfig {
        subjects: vec!["user:agent-one".into()],
        service: "gitlab".into(),
        actions: vec!["project.view".into()],
        resources: resource_selection(&["repository-sip-service"]),
        execution_contexts: None,
        credential_mode: "per_user".into(),
        priority: None,
    });
    let store = config
        .postgresql
        .as_ref()
        .unwrap()
        .fixture
        .as_ref()
        .unwrap()
        .store();
    ensure_agent_principal(&store).await;
    let enc_key =
        write_temp_secret(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([4_u8; 32]));
    let ring = crate::CredentialKeyRing::load(&crate::CredentialEncryptionConfig {
        active_key: "k1".into(),
        keys: vec![crate::CredentialEncryptionKeyConfig {
            id: "k1".into(),
            provider: "file".into(),
            env: None,
            path: Some(enc_key.display().to_string()),
        }],
    })
    .unwrap();
    let identity_secret = "agent-one-forwarded-identity-token-0123456789";
    let identity_fp = format!("sha256:{}", sha256_hex(identity_secret.as_bytes()));
    store
        .set_identity_token("agent-one", identity_secret, &ring)
        .await
        .unwrap();
    let binding = store
        .create_username_binding("agent-one", "linux", "agent-one", false, "admin")
        .await
        .unwrap();
    let runtime = BrokerRuntime::new(config).await.unwrap();
    store_git_material(&runtime, "gitlab", PROFILE).await;
    store.activate_request_snapshot().await;
    Mock::given(method("GET"))
        .and(path("/api/v4/projects/sip%2Fservice"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": 42, "path_with_namespace": "sip/service"
        })))
        .mount(&server)
        .await;

    // Mode 2: forwarded identity fingerprint resolves, prepares, and dispatches with 0 live reads.
    let permit = store.term().admit().unwrap();
    permit
        .scope(async {
            let mut headers = edge_headers();
            headers.insert("x-aw-identity-token-sha256", identity_fp.parse().unwrap());
            let admission = runtime.admit_ingress(&headers).unwrap();
            let before = store.request_snapshot_metrics();
            let admitted = runtime
                .resolve_forwarded_identity_with_proof(&admission)
                .await
                .unwrap();
            assert!(store.snapshot_principal("agent-one"));
            assert!(runtime.snapshot_registration("gitlab", &admitted.identity));

            // Revalidation stays on snapshot too and refreshes the request agent.
            let proof = admitted.proof.as_ref().unwrap();
            let revalidated = runtime
                .revalidate_admitted_identity(proof, &admission)
                .await
                .unwrap();
            assert_eq!(revalidated.principal, "agent-one");
            assert!(store.snapshot_principal("agent-one"));
            assert_eq!(
                store.request_snapshot_metrics().live_identity_revalidations,
                before.live_identity_revalidations
            );

            let prepared = prepare(&runtime, revalidated).await;
            let transfer = prepared
                .dispatch
                .as_ref()
                .unwrap()
                .start(None)
                .await
                .unwrap();
            assert!(transfer.check_dispatch().is_ok());

            let after = store.request_snapshot_metrics();
            assert_eq!(
                after.live_forwarded_identity_lookups,
                before.live_forwarded_identity_lookups
            );
            assert_eq!(
                after.live_identity_revalidations,
                before.live_identity_revalidations
            );
            assert!(after.identity_hits > before.identity_hits);
            assert!(after.identity_recheck_hits > before.identity_recheck_hits);

            // Pausing the identity gate immediately fails dispatch closed.
            let gate = store.identity_access("agent-one").await.unwrap();
            let paused = store
                .set_identity_access_paused("agent-one", true, gate.version, "admin")
                .await
                .unwrap();
            let err = prepared
                .dispatch
                .as_ref()
                .unwrap()
                .start(None)
                .await
                .err()
                .expect("paused gate must block dispatch");
            assert_eq!(err.reason_code(), ReasonCode::IdentityInvalid);
            store
                .set_identity_access_paused("agent-one", false, paused.version, "admin")
                .await
                .unwrap();
        })
        .await;

    // Mode 3: trusted username resolves, revalidates, prepares, and dispatches with 0 live reads.
    store.activate_request_snapshot().await;
    let permit = store.term().admit().unwrap();
    permit
        .scope(async {
            let mut headers = HeaderMap::new();
            headers.insert(
                CALLER_AUTHORIZATION_HEADER,
                "Bearer launcher-secret-01234567890123456789"
                    .parse()
                    .unwrap(),
            );
            headers.insert(USER_HEADER, "agent-one".parse().unwrap());
            let admission = runtime.admit_mcp_ingress(&headers).unwrap();
            let before = store.request_snapshot_metrics();
            let admitted = runtime
                .resolve_admitted_identity_with_proof(&headers, &admission)
                .await
                .unwrap();
            assert!(store.snapshot_principal("agent-one"));
            assert!(runtime.snapshot_registration("gitlab", &admitted.identity));
            let proof = admitted.proof.as_ref().unwrap();
            let revalidated = runtime
                .revalidate_admitted_identity(proof, &admission)
                .await
                .unwrap();
            assert!(store.snapshot_principal("agent-one"));
            let prepared = prepare(&runtime, revalidated).await;
            let transfer = prepared
                .dispatch
                .as_ref()
                .unwrap()
                .start(None)
                .await
                .unwrap();
            assert!(transfer.check_dispatch().is_ok());

            let after = store.request_snapshot_metrics();
            assert_eq!(after.live_username_lookups, before.live_username_lookups);
            assert_eq!(
                after.live_identity_revalidations,
                before.live_identity_revalidations
            );
            assert!(after.identity_hits > before.identity_hits);
            assert!(after.identity_recheck_hits > before.identity_recheck_hits);

            // Disabling the username binding immediately fails dispatch closed with AssertionDenied.
            store
                .update_username_binding(
                    "agent-one",
                    &binding.binding_id,
                    crate::UsernameBindingUpdate {
                        enabled: Some(false),
                        read_only: None,
                    },
                    binding.version,
                    "admin",
                )
                .await
                .unwrap();
            let err = prepared
                .dispatch
                .as_ref()
                .unwrap()
                .start(None)
                .await
                .err()
                .expect("disabled binding must block dispatch");
            assert_eq!(err.reason_code(), ReasonCode::IdentityAssertionDenied);
        })
        .await;
}

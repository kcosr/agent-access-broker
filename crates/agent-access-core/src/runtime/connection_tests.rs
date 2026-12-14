//! Personal credentials through credential connections: the principal kind
//! selects the method, and token rows are read as `(connection, default)`.
use super::*;

#[path = "dispatch_tests.rs"]
mod dispatch_tests;

const PROFILE: &str = "atlassian-api-token";

/// A connection's basic token as the runtime lends it: as its stored
/// profile.
fn stored_credential(username: &str, token: &str) -> ExecutionCredential {
    agent_access_provider::test_support::credential_with_profile(
        basic_credential(username, token),
        PROFILE,
    )
}

/// Jira on the lookup-trace provider with a per-user connection `connection`
/// and a per-user grant for `agents`.
async fn connection_config(connection: &str) -> BrokerConfig {
    let mut config = base_fake_config();
    configure_lookup_trace_jira(&mut config);
    crate::postgresql::test_support::ManagedFixture::new()
        .await
        .configure(&mut config, false);
    config.credentials.connections.insert(
        connection.into(),
        crate::ConnectionConfig {
            display_name: None,
            token_profiles: Some(vec![PROFILE.into()]),
            service_account_token_profiles: None,
            oauth: None,
        },
    );
    config.credentials.per_user.insert(
        "jira".into(),
        CredentialConfig {
            kind: "connection".into(),
            username_ref: None,
            token_ref: None,
            provider: None,
            path: None,
            read_only: None,
            connection: Some(connection.into()),
            profile: None,
        },
    );
    config.policy.grants = vec![lookup_trace_grant("per_user", None, &["project-PROJ"])];
    config
}

async fn store_token(runtime: &BrokerRuntime, service: &str, token: &str) {
    let store = runtime.managed_store().unwrap();
    store
        .create_or_update_principal(
            crate::PrincipalWriteRequest {
                agent_token_issuance: crate::PrincipalAgentTokenIssuanceSetting::default(),
                role: crate::PrincipalRole::User,
                self_service_enabled: None,
                principal_id: "agent-one".into(),
                kind: "user".into(),
                display_name: None,
                email: None,
                external_subject: None,
                created_by: "admin".into(),
            },
            &crate::ConfiguredExecutionContexts::from_config(None).unwrap(),
        )
        .await
        .unwrap();
    store
        .upsert_user_credential(
            runtime.credential_key_ring().unwrap(),
            crate::CredentialWriteRequest {
                owner_principal_id: "agent-one".into(),
                service: service.into(),
                name: "default".into(),
                profile: PROFILE.into(),
                credential_kind: "basic_api_token".into(),
                secret: json!({"username": "synthetic-user", "token": token}),
                metadata: json!({}),
                actor: "admin".into(),
            },
            crate::CredentialManagementPurpose::Administrative,
        )
        .await
        .unwrap();
}

fn identity(kind: Option<crate::PrincipalKind>) -> IdentityContext {
    IdentityContext {
        principal_kind: kind,
        ..agent_one_identity()
    }
}

async fn invoke_as(runtime: &BrokerRuntime, identity: IdentityContext) -> BrokerResponse<Value> {
    runtime
        .invoke(
            governed(OperationContext {
                agent_request_id: "agent-request".into(),
                broker_request_id: "broker-request".into(),
                identity,
                service: "jira".into(),
                action: "issue.view".into(),
                source: SourceContext::unknown(),
            }),
            InvokeRequest {
                inputs: json!({"project": "PROJ", "message": "hello"}),
                body_parts: vec![],
                ..InvokeRequest::new(json!({}))
            },
        )
        .await
}

#[tokio::test]
async fn a_connection_token_serves_lookups_and_execution_for_every_managed_kind() {
    let provider = Arc::new(LookupTraceProvider::default());
    let observations = provider.observations();
    // The connection's ID, not the consuming service, keys its token rows.
    let config = connection_config("tracker").await;
    let runtime = BrokerRuntime::with_providers(config, vec![provider])
        .await
        .unwrap();
    store_token(&runtime, "tracker", "connection-token").await;
    store_token(&runtime, "jira", "per-service-token").await;
    let connection = stored_credential("synthetic-user", "connection-token");

    for kind in [
        crate::PrincipalKind::User,
        crate::PrincipalKind::ServiceAccount,
        crate::PrincipalKind::System,
    ] {
        observations.lock().unwrap().clear();
        let response = invoke_as(&runtime, identity(Some(kind))).await;
        assert_eq!(response.status, 200, "{kind:?}: {:?}", response.envelope);
        assert_eq!(
            observations
                .lock()
                .unwrap()
                .iter()
                .map(|observation| (
                    observation.operation.as_str(),
                    observation.credential.clone()
                ))
                .collect::<Vec<_>>(),
            [
                ("pre_scope", Some(connection.clone())),
                ("execution_lookup", Some(connection.clone())),
                ("execution", Some(connection.clone())),
            ],
            "{kind:?}"
        );
    }

    // A principal without a managed kind selects no method, never the row.
    observations.lock().unwrap().clear();
    let response = invoke_as(&runtime, identity(None)).await;
    assert_eq!(response.status, 403);
    assert_eq!(
        response.envelope.reason_code,
        Some(ReasonCode::CredentialNotProvisioned.into())
    );
    assert_eq!(
        response.envelope.reason.as_deref(),
        Some("the credential connection offers no personal credential method for this principal")
    );
    assert!(observations.lock().unwrap().is_empty());
}

#[tokio::test]
async fn discovery_distinguishes_an_unselected_method_from_a_missing_token() {
    // A connection with the consumer's ID reads that service's rows unchanged.
    let config = connection_config("jira").await;
    let runtime = BrokerRuntime::new(config).await.unwrap();
    let discover = async |kind| {
        runtime
            .service_capabilities(&identity(kind), &default_execution_context(), "jira")
            .await
            .unwrap()
    };

    let missing = discover(Some(crate::PrincipalKind::User)).await;
    assert_eq!(missing.availability.state, AvailabilityState::Unavailable);
    assert_eq!(
        missing.availability.requirements,
        [CredentialRequirement {
            reason: "credential_not_found".into(),
            credential_mode: "per_user".into(),
            resolution: "user".into(),
        }]
    );
    let unselected = discover(None).await;
    assert_eq!(
        unselected.availability.state,
        AvailabilityState::Unavailable
    );
    assert_eq!(
        unselected.availability.requirements,
        [CredentialRequirement {
            reason: "credential_not_provisioned".into(),
            credential_mode: "per_user".into(),
            resolution: "administrator".into(),
        }]
    );

    store_token(&runtime, "jira", "existing-token").await;
    for kind in [
        crate::PrincipalKind::User,
        crate::PrincipalKind::ServiceAccount,
        crate::PrincipalKind::System,
    ] {
        let service = discover(Some(kind)).await;
        assert_eq!(
            service.availability.state,
            AvailabilityState::Available,
            "{kind:?}"
        );
        assert_eq!(service.actions.len(), 1);
    }
    assert!(discover(None).await.actions.is_empty());
}

/// A connection with neither OAuth nor a list: each publication gives the
/// effective connection the one type its consumers could accept, while the
/// configuration keeps no list. Everyone then uses that type, so one stored
/// token serves every managed kind, and a kind change between service
/// account and system keeps it usable. A reload recomputes the type: one
/// under which Jira offers several types (with a cloud ID) fails until the
/// connection lists them, and a reload back resolves the type again.
#[tokio::test]
async fn publication_resolves_the_implicit_type_and_reload_recomputes_it() {
    use crate::PrincipalKind::{ServiceAccount, System, User};
    const CLOUD_ID: &str = "00000000-0000-0000-0000-000000000000";
    let mut config = connection_config("tracker").await;
    config.credentials.connections.insert(
        "tracker".into(),
        crate::ConnectionConfig {
            display_name: None,
            token_profiles: None,
            service_account_token_profiles: None,
            oauth: None,
        },
    );
    let runtime = BrokerRuntime::new(config.clone()).await.unwrap();
    let token_profiles = |runtime: &BrokerRuntime| {
        runtime.effective_credentials().connections["tracker"]
            .token_profiles
            .clone()
    };
    assert_eq!(token_profiles(&runtime), Some(vec![PROFILE.to_string()]));
    assert_eq!(
        runtime.config.credentials.connections["tracker"].token_profiles,
        None
    );
    let available = async |runtime: &BrokerRuntime, kind| {
        runtime
            .service_capabilities(&identity(Some(kind)), &default_execution_context(), "jira")
            .await
            .unwrap()
            .availability
            .state
    };
    store_token(&runtime, "tracker", "implied-token").await;
    for kind in [User, ServiceAccount, System] {
        assert_eq!(
            available(&runtime, kind).await,
            AvailabilityState::Available,
            "{kind:?}"
        );
    }

    let mut gateway = config.clone();
    let jira = gateway
        .providers
        .get_mut::<agent_access_jira::JiraProviderConfig>()
        .unwrap();
    jira.cloud_id = Some(CLOUD_ID.into());
    jira.allowed_upstream_hosts.push(format!(
        "https://api.atlassian.com/ex/jira/{CLOUD_ID}/rest/api/3/**"
    ));
    match BrokerRuntime::reload_for_test(gateway.clone(), &runtime).await {
        Err(RuntimeError::Config(ConfigError::Invalid { errors })) => assert_eq!(
            errors,
            [
                "credentials.connections.tracker must set token_profiles: its consumers accept several token profiles (atlassian-api-token, atlassian-scoped-api-token, atlassian-bearer-token)"
            ]
        ),
        other => panic!("several types need a list: {:?}", other.err()),
    }
    gateway
        .credentials
        .connections
        .get_mut("tracker")
        .unwrap()
        .token_profiles = Some(vec!["atlassian-bearer-token".into()]);
    let listed = BrokerRuntime::reload_for_test(gateway, &runtime)
        .await
        .unwrap();
    assert_eq!(
        token_profiles(&listed),
        Some(vec!["atlassian-bearer-token".to_string()])
    );
    // The stored classic token is not accepted under that list.
    assert_eq!(
        available(&listed, ServiceAccount).await,
        AvailabilityState::Unavailable
    );

    let back = BrokerRuntime::reload_for_test(config, &listed)
        .await
        .unwrap();
    assert_eq!(token_profiles(&back), Some(vec![PROFILE.to_string()]));
    for kind in [User, ServiceAccount, System] {
        assert_eq!(
            available(&back, kind).await,
            AvailabilityState::Available,
            "{kind:?}"
        );
    }
}

#[tokio::test]
async fn readiness_checks_connection_configuration_without_principals() {
    let config = connection_config("tracker").await;
    let runtime = BrokerRuntime::new(config).await.unwrap();
    runtime.readiness().await.unwrap();
    // Management resolves a connection's token form by its ID, with the
    // label Jira declares for the profile.
    for kind in [
        crate::PrincipalKind::User,
        crate::PrincipalKind::ServiceAccount,
        crate::PrincipalKind::System,
    ] {
        assert_eq!(
            runtime.connection_token_profiles("tracker", Some(kind)),
            Some(vec![crate::ConnectionTokenProfile {
                profile: PROFILE.into(),
                label: Some("Classic API token (site)".into()),
                credential_kind: "basic_api_token",
            }])
        );
    }
    assert_eq!(runtime.connection_token_profiles("tracker", None), None);
    assert_eq!(
        runtime.connection_token_profiles("jira", Some(crate::PrincipalKind::User)),
        None
    );
}

#[tokio::test]
async fn audit_names_the_connection_only_when_a_personal_credential_is_used() {
    let audit_path = temp_path("connection-audit.jsonl");
    let mut config = connection_config("tracker").await;
    config.audit = Some(jsonl_audit_config(audit_path.display().to_string()));
    configure_lookup_trace_service(&mut config, "synthetic-service-token");
    configure_lookup_trace_lookup(&mut config, "synthetic-lookup-token");
    let runtime = BrokerRuntime::with_providers(
        config.clone(),
        vec![Arc::new(LookupTraceProvider::default())],
    )
    .await
    .unwrap();
    store_token(&runtime, "tracker", "connection-token").await;
    let response = invoke_as(&runtime, identity(Some(crate::PrincipalKind::User))).await;
    assert_eq!(response.status, 200, "{:?}", response.envelope);
    // A principal without a kind fails resolving the personal lookup
    // before policy selects a mode, so nothing names a connection.
    let denied = invoke_as(&runtime, identity(None)).await;
    assert_eq!(denied.status, 403);

    let service_audit_path = temp_path("connection-service-audit.jsonl");
    config.audit = Some(jsonl_audit_config(service_audit_path.display().to_string()));
    config.policy.grants = vec![lookup_trace_grant("service", None, &["project-PROJ"])];
    let service =
        BrokerRuntime::with_providers(config, vec![Arc::new(LookupTraceProvider::default())])
            .await
            .unwrap();
    let response = invoke_as(&service, identity(Some(crate::PrincipalKind::User))).await;
    assert_eq!(response.status, 200, "{:?}", response.envelope);

    let personal = audit_records(&audit_path)
        .into_iter()
        .filter(|record| record["service"] == "jira")
        .collect::<Vec<_>>();
    assert_eq!(personal.len(), 2, "{personal:?}");
    assert_eq!(personal[0]["decision"], "allow");
    assert_eq!(personal[0]["credentialMode"], "per_user");
    assert_eq!(personal[0]["credentialConnection"], "tracker");
    assert_eq!(personal[1]["decision"], "deny");
    assert!(personal[1].get("credentialMode").is_none());
    assert!(personal[1].get("credentialConnection").is_none());
    let shared = audit_records(&service_audit_path)
        .into_iter()
        .filter(|record| record["service"] == "jira")
        .collect::<Vec<_>>();
    assert_eq!(shared.len(), 1, "{shared:?}");
    assert_eq!(shared[0]["credentialMode"], "service");
    assert!(
        shared[0].get("credentialConnection").is_none(),
        "{}",
        shared[0]
    );
}

/// `issue.view` for project `project` as a user principal.
async fn invoke_project(runtime: &BrokerRuntime, project: &str) -> BrokerResponse<Value> {
    runtime
        .invoke(
            governed(OperationContext {
                agent_request_id: format!("agent-request-{project}"),
                broker_request_id: format!("broker-request-{project}"),
                identity: identity(Some(crate::PrincipalKind::User)),
                service: "jira".into(),
                action: "issue.view".into(),
                source: SourceContext::unknown(),
            }),
            InvokeRequest {
                inputs: json!({"project": project, "message": "hello"}),
                body_parts: vec![],
                ..InvokeRequest::new(json!({}))
            },
        )
        .await
}

/// A personal lookup before policy reads the caller's connection token, so
/// the denial that follows when no grant covers the resolved project still
/// names that connection, with no credential mode. A shared lookup under a
/// service grant names none.
#[tokio::test]
async fn a_denial_after_a_personal_lookup_names_the_connection_it_used() {
    let audit_path = temp_path("connection-lookup-denial-audit.jsonl");
    let mut config = connection_config("tracker").await;
    config.audit = Some(jsonl_audit_config(audit_path.display().to_string()));
    configure_lookup_trace_service(&mut config, "synthetic-service-token");
    configure_lookup_trace_lookup(&mut config, "synthetic-lookup-token");
    let provider = Arc::new(LookupTraceProvider::default());
    let observations = provider.observations();
    let runtime = BrokerRuntime::with_providers(config.clone(), vec![provider])
        .await
        .unwrap();
    store_token(&runtime, "tracker", "connection-token").await;
    let denied = invoke_project(&runtime, "OPS").await;
    assert_eq!(denied.status, 403, "{:?}", denied.envelope);
    assert_eq!(
        denied.envelope.reason_code,
        Some(ReasonCode::ScopeUnresolved.into())
    );
    assert_eq!(
        observations
            .lock()
            .unwrap()
            .iter()
            .map(|observation| (
                observation.operation.as_str(),
                observation.credential.clone()
            ))
            .collect::<Vec<_>>(),
        [(
            "pre_scope",
            Some(stored_credential("synthetic-user", "connection-token"))
        )]
    );

    let service_audit_path = temp_path("connection-shared-lookup-denial-audit.jsonl");
    config.audit = Some(jsonl_audit_config(service_audit_path.display().to_string()));
    config.policy.grants = vec![lookup_trace_grant("service", None, &["project-PROJ"])];
    let provider = Arc::new(LookupTraceProvider::default());
    let shared_observations = provider.observations();
    let service = BrokerRuntime::with_providers(config, vec![provider])
        .await
        .unwrap();
    let denied = invoke_project(&service, "OPS").await;
    assert_eq!(denied.status, 403, "{:?}", denied.envelope);
    assert_eq!(shared_observations.lock().unwrap().len(), 1);

    let personal = audit_records(&audit_path)
        .into_iter()
        .filter(|record| record["service"] == "jira")
        .collect::<Vec<_>>();
    assert_eq!(personal.len(), 1, "{personal:?}");
    assert_eq!(personal[0]["decision"], "deny");
    assert_eq!(personal[0]["reasonCode"], "scope_unresolved");
    assert_eq!(personal[0]["resourceScopes"], json!({"project": ["OPS"]}));
    assert!(
        personal[0].get("credentialMode").is_none(),
        "{}",
        personal[0]
    );
    assert_eq!(personal[0]["credentialConnection"], "tracker");
    let shared = audit_records(&service_audit_path)
        .into_iter()
        .filter(|record| record["service"] == "jira")
        .collect::<Vec<_>>();
    assert_eq!(shared.len(), 1, "{shared:?}");
    assert_eq!(shared[0]["decision"], "deny");
    assert!(
        shared[0].get("credentialConnection").is_none(),
        "{}",
        shared[0]
    );
}

const RELAY_SECRET: &str = "fixture-connection-relay-credential";

/// A managed-identity broker where `alice` (user), `svc` (service account)
/// and `sys` (system) belong to `agents` and each holds a token for the
/// `tracker` connection Jira consumes. Callers reach it with Broker bearer
/// tokens, Git Basic broker tokens, or a relayed username assertion.
async fn managed_matrix() -> (
    BrokerRuntime,
    Arc<Mutex<Vec<CredentialObservation>>>,
    TempDir,
) {
    let directory = TempDir::new().unwrap();
    #[cfg(unix)]
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
    // Use the same private deployment when seeding the managed policy
    // subjects and when the runtime validates their grants.
    let mut config = connection_config("tracker").await;
    let store = config
        .postgresql
        .as_ref()
        .unwrap()
        .fixture
        .as_ref()
        .unwrap()
        .store();
    store
        .create_group(
            crate::GroupWriteRequest {
                agent_token_issuance: crate::GroupAgentTokenIssuanceSetting::default(),
                auto_enroll_new_microsoft_users: false,
                group_id: "agents".into(),
                display_name: None,
                description: None,
                created_by: "admin".into(),
            },
            &crate::ConfiguredExecutionContexts::from_config(None).unwrap(),
        )
        .await
        .unwrap();
    for (principal, kind) in [
        ("alice", "user"),
        ("svc", "service_account"),
        ("sys", "system"),
    ] {
        store
            .create_principal(
                crate::PrincipalWriteRequest {
                    agent_token_issuance: crate::PrincipalAgentTokenIssuanceSetting::default(),
                    role: crate::PrincipalRole::User,
                    self_service_enabled: None,
                    principal_id: principal.into(),
                    kind: kind.into(),
                    display_name: None,
                    email: None,
                    external_subject: None,
                    created_by: "admin".into(),
                },
                &crate::ConfiguredExecutionContexts::from_config(None).unwrap(),
            )
            .await
            .unwrap();
        store.add_group(principal, "agents", "admin").await.unwrap();
    }
    store
        .create_username_binding("alice", "linux", "Alice", false, "admin")
        .await
        .unwrap();
    drop(store);

    let hash_key = directory.path().join("hash.key");
    fs::write(
        &hash_key,
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([23_u8; 32]),
    )
    .unwrap();
    let relay = directory.path().join("relay.token");
    fs::write(&relay, RELAY_SECRET).unwrap();
    config.identity = IdentityConfig {
        trusted_callers: BTreeMap::from([(
            "relay".to_string(),
            crate::TrustedCallerConfig {
                credential_ref: format!("file:{}", relay.display()),
                credential_transport: crate::TrustedCallerCredentialTransport::CallerAuthorization,
                username_namespace: Some("linux".into()),
                context_mode: crate::TrustedCallerContextMode::Fixed,
                execution_context: Some("default".into()),
                allowed_execution_contexts: None,
                allow_forwarded_identity: false,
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
    config.broker_tokens = Some(BrokerTokensConfig {
        hash_key_ref: format!("file:{}", hash_key.display()),
        ..Default::default()
    });
    let provider = Arc::new(LookupTraceProvider::default());
    let observations = provider.observations();
    let runtime = BrokerRuntime::with_providers(config, vec![provider])
        .await
        .unwrap();
    let store = runtime.managed_store().unwrap();
    for principal in ["alice", "svc", "sys"] {
        store
            .upsert_user_credential(
                runtime.credential_key_ring().unwrap(),
                crate::CredentialWriteRequest {
                    owner_principal_id: principal.into(),
                    service: "tracker".into(),
                    name: "default".into(),
                    profile: PROFILE.into(),
                    credential_kind: "basic_api_token".into(),
                    secret: json!({"username": principal, "token": format!("{principal}-token")}),
                    metadata: json!({}),
                    actor: "admin".into(),
                },
                crate::CredentialManagementPurpose::Administrative,
            )
            .await
            .unwrap();
    }
    (runtime, observations, directory)
}

async fn agent_token(runtime: &BrokerRuntime, principal: &str) -> String {
    runtime
        .managed_store()
        .unwrap()
        .issue_broker_token(
            runtime.broker_token_hasher().unwrap(),
            crate::BrokerTokenIssueRequest {
                principal_id: principal.into(),
                name: format!("{principal} agent"),
                token_class: BrokerTokenClass::AgentInvoke,
                scopes: json!({"readOnly": false, "allowedExecutionContexts": ["default"]}),
                expires_at: None,
                created_by: "admin".into(),
            },
        )
        .await
        .unwrap()
        .token
}

/// Discovery and execution through `identity`'s connection selection: the
/// principal's own token for a managed kind, nothing without one.
async fn assert_selected(
    runtime: &BrokerRuntime,
    observations: &Arc<Mutex<Vec<CredentialObservation>>>,
    identity: IdentityContext,
    expected: Option<&str>,
    ingress: &str,
) {
    let service = runtime
        .service_capabilities(&identity, &default_execution_context(), "jira")
        .await
        .unwrap();
    observations.lock().unwrap().clear();
    let response = invoke_as(runtime, identity).await;
    match expected {
        Some(principal) => {
            assert_eq!(
                service.availability.state,
                AvailabilityState::Available,
                "{ingress} {principal}"
            );
            assert_eq!(response.status, 200, "{ingress} {principal}");
            let token = stored_credential(principal, &format!("{principal}-token"));
            assert!(
                observations
                    .lock()
                    .unwrap()
                    .iter()
                    .all(|observation| observation.credential.as_ref() == Some(&token)),
                "{ingress} {principal}"
            );
        }
        None => {
            assert_eq!(
                service.availability.requirements[0].resolution, "administrator",
                "{ingress}"
            );
            assert_eq!(response.status, 403, "{ingress}");
            assert!(observations.lock().unwrap().is_empty(), "{ingress}");
        }
    }
}

#[tokio::test]
async fn every_ingress_carries_the_principal_kind_that_selects_the_connection() {
    let (runtime, observations, _directory) = managed_matrix().await;
    runtime.readiness().await.unwrap();
    for (principal, kind) in [
        ("alice", crate::PrincipalKind::User),
        ("svc", crate::PrincipalKind::ServiceAccount),
        ("sys", crate::PrincipalKind::System),
    ] {
        let token = agent_token(&runtime, principal).await;
        // Broker bearer.
        let mut headers = HeaderMap::new();
        headers.insert("Authorization", format!("Bearer {token}").parse().unwrap());
        let identity = runtime.resolve_identity(&headers).await.unwrap();
        assert_eq!(identity.principal_kind, Some(kind), "bearer {principal}");
        assert_selected(&runtime, &observations, identity, Some(principal), "bearer").await;
        // Git Basic with the Broker token as the password.
        let identity = runtime
            .resolve_gateway_basic_broker_token(
                &token,
                &runtime.admit_ingress(&HeaderMap::new()).unwrap(),
            )
            .await
            .unwrap()
            .identity;
        assert_eq!(identity.principal_kind, Some(kind), "git basic {principal}");
        assert_selected(
            &runtime,
            &observations,
            identity,
            Some(principal),
            "git basic",
        )
        .await;
    }

    // A trusted caller's username assertion resolves the managed human.
    let mut headers = HeaderMap::new();
    headers.insert(USER_HEADER, "Alice".parse().unwrap());
    headers.insert(
        CALLER_AUTHORIZATION_HEADER,
        format!("Bearer {RELAY_SECRET}").parse().unwrap(),
    );
    let admission = runtime.admit_mcp_ingress(&headers).unwrap();
    let identity = runtime
        .resolve_admitted_identity_with_proof(&headers, &admission)
        .await
        .unwrap()
        .identity;
    assert_eq!(identity.principal, "alice");
    assert_eq!(identity.principal_kind, Some(crate::PrincipalKind::User));
    assert_selected(
        &runtime,
        &observations,
        identity,
        Some("alice"),
        "trusted ingress",
    )
    .await;

    // An identity without a managed kind, as a configured static principal
    // has, selects nothing, though alice's row exists.
    let identity = IdentityContext {
        principal: "alice".into(),
        principal_kind: None,
        principal_subject: Some("alice".into()),
        groups: vec!["agents".into()],
        policy_groups: vec!["agents".into()],
        authenticated: true,
        source: None,
        caller_id: None,
    };
    assert_selected(&runtime, &observations, identity, None, "static").await;
}

/// A configured static principal carries the kind of the active managed
/// principal with its ID, read at each resolution, so discovery and
/// execution select its stored token; without an active row it has none.
#[tokio::test]
async fn static_principals_carry_their_managed_rows_kind() {
    let provider = Arc::new(LookupTraceProvider::default());
    let observations = provider.observations();
    let mut config = connection_config("tracker").await;
    let token_path = write_temp_secret("static-agent-token");
    config.identity = static_identity_config(
        "required",
        &token_path,
        "agent-one",
        vec!["agents".to_string()],
    );
    let runtime = BrokerRuntime::with_providers(config, vec![provider])
        .await
        .unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        "X-Agent-Access-Identity-Token",
        "static-agent-token".parse().unwrap(),
    );

    // No managed row: no kind, so no personal method.
    let identity = runtime.resolve_identity(&headers).await.unwrap();
    assert_eq!(identity.principal_kind, None);
    assert_selected(
        &runtime,
        &observations,
        identity,
        None,
        "static without row",
    )
    .await;

    // A managed user row with a token for the connection.
    store_token(&runtime, "tracker", "static-token").await;
    let identity = runtime.resolve_identity(&headers).await.unwrap();
    assert_eq!(identity.principal_kind, Some(crate::PrincipalKind::User));
    let service = runtime
        .service_capabilities(&identity, &default_execution_context(), "jira")
        .await
        .unwrap();
    assert_eq!(service.availability.state, AvailabilityState::Available);
    observations.lock().unwrap().clear();
    let response = invoke_as(&runtime, identity).await;
    assert_eq!(response.status, 200, "{:?}", response.envelope);
    let token = stored_credential("synthetic-user", "static-token");
    assert!(
        observations
            .lock()
            .unwrap()
            .iter()
            .all(|observation| observation.credential.as_ref() == Some(&token))
    );

    // A disabled row selects nothing; the static principal still
    // authenticates.
    runtime
        .managed_store()
        .unwrap()
        .patch_principal(crate::PrincipalPatchRequest {
            principal_id: "agent-one".into(),
            display_name: None,
            email: None,
            status: Some("disabled".into()),
        })
        .await
        .unwrap();
    let identity = runtime.resolve_identity(&headers).await.unwrap();
    assert_eq!(identity.principal_kind, None);
    assert_selected(
        &runtime,
        &observations,
        identity,
        None,
        "static disabled row",
    )
    .await;

    // A store that cannot answer fails the resolution closed.
    let conn =
        crate::postgresql::test_support::test_client(runtime.config.postgresql.as_ref().unwrap())
            .await;
    conn.batch_execute("ALTER TABLE main.principals RENAME TO principals_moved")
        .await
        .unwrap();
    assert_eq!(
        runtime.resolve_identity(&headers).await.unwrap_err(),
        IdentityFailure::Unavailable
    );
}

/// The kind that selected a static principal's credentials is the kind its
/// command is told: dispatch refuses an identity resolved before its
/// managed row's kind changed.
#[tokio::test]
async fn command_dispatch_refuses_a_static_principal_whose_kind_changed() {
    let mut config = connection_config("tracker").await;
    let token_path = write_temp_secret("static-command-token");
    config.identity = static_identity_config(
        "required",
        &token_path,
        "agent-one",
        vec!["agents".to_string()],
    );
    let runtime =
        BrokerRuntime::with_providers(config, vec![Arc::new(LookupTraceProvider::default())])
            .await
            .unwrap();
    let store = runtime.managed_store().unwrap();
    let principal = |kind: &str| crate::PrincipalWriteRequest {
        agent_token_issuance: crate::PrincipalAgentTokenIssuanceSetting::default(),
        role: crate::PrincipalRole::User,
        self_service_enabled: None,
        principal_id: "agent-one".into(),
        kind: kind.into(),
        display_name: None,
        email: None,
        external_subject: None,
        created_by: "admin".into(),
    };
    store
        .create_or_update_principal(
            principal("service_account"),
            &crate::ConfiguredExecutionContexts::from_config(None).unwrap(),
        )
        .await
        .unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        "X-Agent-Access-Identity-Token",
        "static-command-token".parse().unwrap(),
    );
    let identity = runtime.resolve_identity(&headers).await.unwrap();
    assert_eq!(
        identity.principal_kind,
        Some(crate::PrincipalKind::ServiceAccount)
    );
    assert_eq!(
        runtime.command_caller(&identity).await.unwrap().kind,
        "service_account"
    );

    store
        .create_or_update_principal(
            principal("system"),
            &crate::ConfiguredExecutionContexts::from_config(None).unwrap(),
        )
        .await
        .unwrap();
    let stale = runtime.command_caller(&identity).await.unwrap_err();
    assert_eq!(stale.reason_code(), ReasonCode::ServiceActionDenied);
    assert_eq!(
        stale.message,
        "the caller's principal kind changed after admission"
    );
    let current = runtime.resolve_identity(&headers).await.unwrap();
    assert_eq!(current.principal_kind, Some(crate::PrincipalKind::System));
    assert_eq!(
        runtime.command_caller(&current).await.unwrap().kind,
        "system"
    );
}

/// A personal Git token for `agent-one` through the connection `gitlab`,
/// stored as `profile`: basic for `git-basic-api-token`, bearer otherwise.
async fn store_git_token(runtime: &BrokerRuntime, profile: &str) {
    ensure_git_principal(runtime.managed_store().unwrap()).await;
    store_git_material(runtime, "gitlab", profile).await;
}

async fn ensure_git_principal(store: &ManagedStore) {
    store
        .create_or_update_principal(
            crate::PrincipalWriteRequest {
                agent_token_issuance: crate::PrincipalAgentTokenIssuanceSetting::default(),
                role: crate::PrincipalRole::User,
                self_service_enabled: None,
                principal_id: "agent-one".into(),
                kind: "user".into(),
                display_name: None,
                email: None,
                external_subject: None,
                created_by: "admin".into(),
            },
            &crate::ConfiguredExecutionContexts::from_config(None).unwrap(),
        )
        .await
        .unwrap();
}

async fn store_git_material(runtime: &BrokerRuntime, connection: &str, profile: &str) {
    let store = runtime.managed_store().unwrap();
    let basic = matches!(
        profile,
        "git-basic-api-token" | "atlassian-api-token" | "atlassian-scoped-api-token"
    );
    let (credential_kind, secret) = if basic {
        (
            "basic_api_token",
            json!({"username": "deploy-user", "token": "personal-git-token"}),
        )
    } else {
        ("bearer_token", json!({"token": "personal-git-token"}))
    };
    store
        .upsert_user_credential(
            runtime.credential_key_ring().unwrap(),
            crate::CredentialWriteRequest {
                owner_principal_id: "agent-one".into(),
                service: connection.into(),
                name: "default".into(),
                profile: profile.into(),
                credential_kind: credential_kind.into(),
                secret,
                metadata: json!({}),
                actor: "admin".into(),
            },
            crate::CredentialManagementPurpose::Administrative,
        )
        .await
        .unwrap();
}

/// A per_user Git gateway on the connection `gitlab`, whose
/// `token_profiles` are `people` and whose service-account override is
/// `machines` unless empty, with a fetch grant for `agent-one`. Nothing
/// listens at the upstream it is then pointed at: a request that got
/// through would fail to connect instead of being refused.
async fn git_connection_config(people: &[&str], machines: &[&str]) -> BrokerConfig {
    let identity_token_path = write_temp_secret("agent-one-token");
    let mut config = base_fake_config();
    config.identity =
        static_identity_config("required", &identity_token_path, "agent-one", Vec::new());
    crate::postgresql::test_support::ManagedFixture::new()
        .await
        .configure(&mut config, false);
    let list = |profiles: &[&str]| {
        (!profiles.is_empty()).then(|| profiles.iter().map(|profile| (*profile).into()).collect())
    };
    config.credentials.connections.insert(
        "gitlab".into(),
        crate::ConnectionConfig {
            display_name: None,
            token_profiles: list(people),
            service_account_token_profiles: list(machines),
            oauth: None,
        },
    );
    config.credentials.per_user.insert(
        "gitlab_git".into(),
        CredentialConfig {
            kind: "connection".into(),
            username_ref: None,
            token_ref: None,
            provider: None,
            path: None,
            read_only: None,
            connection: Some("gitlab".into()),
            profile: None,
        },
    );
    let mut gateway = git_gateway_config();
    gateway.credential_modes = vec!["per_user".into()];
    config.gateways.insert("gitlab_git".into(), gateway);
    config.policy.grants.push(PolicyGrantConfig {
        subjects: vec!["user:agent-one".into()],
        service: "gitlab_git".into(),
        actions: vec!["repo.fetch".into()],
        resources: resource_selection(&["repository-sip-service"]),
        execution_contexts: None,
        credential_mode: "per_user".into(),
        priority: None,
    });
    config
}

async fn git_connection_runtime(people: &[&str], machines: &[&str]) -> BrokerRuntime {
    let config = git_connection_config(people, machines).await;
    let runtime = BrokerRuntime::new(config).await.unwrap();
    let mut unreachable = (*runtime.config).clone();
    let gateway = unreachable.gateways.get_mut("gitlab_git").unwrap();
    gateway.upstream_base_url = "http://127.0.0.1:9".into();
    gateway.allowed_upstream_hosts = vec!["http://127.0.0.1:9/**".into()];
    runtime_with_replaced_config(&runtime, unreachable)
}

fn agent_one(runtime: &BrokerRuntime, kind: Option<crate::PrincipalKind>) -> IdentityContext {
    runtime.identity_from_principal_groups(
        "agent-one".into(),
        kind,
        Some("agent-one".into()),
        Vec::new(),
        None,
        None,
    )
}

/// Prepares a Git fetch through the gateway as `identity`, returning the
/// static credential it would present or the refusal.
async fn git_fetch_credential(
    runtime: &BrokerRuntime,
    identity: IdentityContext,
) -> Result<ExecutionCredential, Box<BrokerResponse<Value>>> {
    let prepared = runtime
        .prepare_gateway_operation(
            governed(OperationContext {
                agent_request_id: "gateway-agent-request".into(),
                broker_request_id: "gateway-broker-request".into(),
                identity,
                service: "gitlab_git".into(),
                action: "repo.fetch".into(),
                source: SourceContext::unknown(),
            }),
            ResourceScopes::from([
                ("repository".to_string(), vec!["sip/service".to_string()]),
                ("namespace".to_string(), vec!["sip".to_string()]),
            ]),
            &[],
        )
        .await?;
    match &prepared.access {
        super::super::gateway_access::GatewayAccess::Static(credential, _) => {
            Ok(credential.clone())
        }
        _ => panic!("a stored token is presented as stored"),
    }
}

/// People and machines each read the stored row only when their own list
/// accepts its profile, and it is lent as that profile. Service accounts
/// and system principals share a list, so a kind change between them keeps
/// the token usable. A row of a profile removed from the list is kept and
/// used again, without re-entry, once the list accepts it again.
#[tokio::test]
async fn each_kind_reads_the_stored_row_only_under_a_profile_its_list_accepts() {
    use crate::PrincipalKind::{ServiceAccount, System, User};
    let runtime = git_connection_runtime(
        &["git-bearer-token"],
        &["git-bearer-token", "git-basic-api-token"],
    )
    .await;
    let basic = agent_access_provider::test_support::credential_with_profile(
        basic_credential("deploy-user", "personal-git-token"),
        "git-basic-api-token",
    );
    let bearer = agent_access_provider::test_support::credential_with_profile(
        bearer_credential("personal-git-token"),
        "git-bearer-token",
    );
    let refused = |result: Result<ExecutionCredential, Box<BrokerResponse<Value>>>| {
        let response = result.expect_err("the row must not be read");
        assert_eq!(response.status, 403, "{:?}", response.envelope);
        response.envelope.reason_code
    };

    store_git_token(&runtime, "git-basic-api-token").await;
    for kind in [ServiceAccount, System] {
        assert_eq!(
            git_fetch_credential(&runtime, agent_one(&runtime, Some(kind)))
                .await
                .unwrap(),
            basic,
            "{kind:?}"
        );
    }
    // `token_profiles` does not accept the basic profile for people: the row
    // is retained.
    assert_eq!(
        refused(git_fetch_credential(&runtime, agent_one(&runtime, Some(User))).await),
        Some(ReasonCode::CredentialInvalid.into())
    );
    assert_eq!(
        refused(git_fetch_credential(&runtime, agent_one(&runtime, None)).await),
        Some(ReasonCode::CredentialNotProvisioned.into())
    );

    // Replacing it with the bearer type serves every managed kind.
    store_git_token(&runtime, "git-bearer-token").await;
    for kind in [User, ServiceAccount, System] {
        assert_eq!(
            git_fetch_credential(&runtime, agent_one(&runtime, Some(kind)))
                .await
                .unwrap(),
            bearer,
            "{kind:?}"
        );
    }

    // Removing the profile from the service-account override keeps the row
    // stored but unused; adding it back uses it again as stored.
    let with_machines = |machines: &[&str]| {
        let mut reconfigured = runtime.clone();
        let mut credentials = (*reconfigured.effective_credentials).clone();
        credentials
            .connections
            .get_mut("gitlab")
            .unwrap()
            .service_account_token_profiles =
            Some(machines.iter().map(|profile| (*profile).into()).collect());
        reconfigured.effective_credentials = Arc::new(credentials);
        reconfigured
    };
    let removed = with_machines(&["git-basic-api-token"]);
    assert_eq!(
        refused(git_fetch_credential(&removed, agent_one(&removed, Some(System))).await),
        Some(ReasonCode::CredentialInvalid.into())
    );
    let restored = with_machines(&["git-basic-api-token", "git-bearer-token"]);
    assert_eq!(
        git_fetch_credential(&restored, agent_one(&restored, Some(System)))
            .await
            .unwrap(),
        bearer
    );
}

/// The Git gateway presents a personal token only under a token profile
/// some published service declares and none marks route-bound. Forwarding
/// and Git verification both refuse any other before anything is sent.
#[tokio::test]
async fn the_git_gateway_refuses_route_bound_and_undeclared_token_profiles() {
    let runtime = git_connection_runtime(&["git-bearer-token"], &["git-bearer-token"]).await;
    store_git_token(&runtime, "git-bearer-token").await;
    let identity = agent_one(&runtime, Some(crate::PrincipalKind::User));
    let prepare = |runtime: BrokerRuntime| {
        let identity = identity.clone();
        async move { git_fetch_credential(&runtime, identity).await }
    };
    let verify = |runtime: BrokerRuntime, credential: ExecutionCredential| {
        let identity = identity.clone();
        async move {
            runtime
                .verify_execution_credential(
                    "gitlab_git",
                    &credential,
                    &identity,
                    CredentialVerificationInput {
                        repository: Some("sip/service".into()),
                    },
                    CorrelationContext::for_tests(),
                )
                .await
        }
    };
    let token = |profile: &str| {
        agent_access_provider::test_support::credential_with_profile(
            bearer_credential("personal-git-token"),
            profile,
        )
    };

    // The gateway's own declaration makes the stored profile presentable.
    assert_eq!(
        prepare(runtime.clone()).await.unwrap(),
        token("git-bearer-token")
    );

    // A published fixture service marks the same profile route-bound, alone
    // or in a repeated declaration after an unrestricted one (which
    // descriptor validation rejects; the guard stays fail-closed).
    const ROUTE_BOUND: &str = "the credential's token profile is route-bound: only the service declaring it may present it, so the Git gateway refuses it";
    let route_bound = || {
        agent_access_provider::CredentialProfile::new("git-bearer-token", "bearer_token")
            .route_bound()
    };
    for credentials in [
        CredentialDescriptor::default().with_profile(route_bound()),
        CredentialDescriptor::default()
            .profile("git-bearer-token", "bearer_token")
            .with_profile(route_bound()),
    ] {
        let mut routed = runtime.clone();
        let mut services = (*routed.services).clone();
        services.insert(
            "routed_fixture".into(),
            Arc::new(
                ServiceDescriptor::new("routed_fixture", "Routed fixture")
                    .with_credentials(credentials),
            ),
        );
        routed.services = Arc::new(services);
        let refused = *prepare(routed.clone()).await.err().unwrap();
        assert_eq!(refused.status, 403, "{:?}", refused.envelope);
        assert_eq!(
            refused.envelope.reason_code,
            Some(ReasonCode::CredentialInvalid.into())
        );
        assert_eq!(refused.envelope.reason.as_deref(), Some(ROUTE_BOUND));
        let refused = verify(routed, token("git-bearer-token")).await.unwrap_err();
        assert_eq!(refused.reason_code(), ReasonCode::CredentialInvalid);
        assert_eq!(refused.message, ROUTE_BOUND);
    }

    // A profile no published service declares is refused the same way.
    const UNDECLARED: &str = "no configured service declares the credential's token profile, so the Git gateway refuses it";
    let mut retired = runtime.clone();
    let mut credentials = (*retired.effective_credentials).clone();
    credentials
        .connections
        .get_mut("gitlab")
        .unwrap()
        .token_profiles = Some(vec!["git-retired-token".into()]);
    retired.effective_credentials = Arc::new(credentials);
    store_git_token(&retired, "git-retired-token").await;
    let refused = *prepare(retired.clone()).await.err().unwrap();
    assert_eq!(
        refused.envelope.reason_code,
        Some(ReasonCode::CredentialInvalid.into())
    );
    assert_eq!(refused.envelope.reason.as_deref(), Some(UNDECLARED));
    let refused = verify(retired.clone(), token("git-retired-token"))
        .await
        .unwrap_err();
    assert_eq!(refused.reason_code(), ReasonCode::CredentialInvalid);
    assert_eq!(refused.message, UNDECLARED);

    // A credential without a profile is presented by its kind, so its
    // verification reaches the (absent) upstream.
    let unprofiled = verify(retired, bearer_credential("personal-git-token"))
        .await
        .unwrap_err();
    assert_ne!(unprofiled.reason_code(), ReasonCode::CredentialInvalid);
}

/// Jira's real descriptor marks every Atlassian profile route-bound, so with
/// Jira published the Git gateway refuses a stored classic, scoped or
/// service-account Atlassian token in forwarding and in verification,
/// before anything is sent, even when the connection's list accepts it
/// (which configuration validation rejects; the guard stays fail-closed).
#[tokio::test]
async fn the_git_gateway_refuses_atlassian_token_profiles() {
    use crate::PrincipalKind::User;
    let runtime = git_connection_runtime(&["git-bearer-token"], &[]).await;
    let jira: agent_access_jira::JiraProviderConfig = serde_json::from_value(json!({
        "tenant_host": "example.atlassian.net",
        "cloud_id": "00000000-0000-0000-0000-000000000000",
        "allowed_upstream_hosts": ["https://example.atlassian.net/rest/api/3/**"],
    }))
    .unwrap();
    let mut services = (*runtime.services).clone();
    services.insert(
        "jira".into(),
        Arc::new(agent_access_jira::jira_descriptor(&jira)),
    );
    const ROUTE_BOUND: &str = "the credential's token profile is route-bound: only the service declaring it may present it, so the Git gateway refuses it";
    for (profile, credential) in [
        (
            "atlassian-api-token",
            basic_credential("agent@example.com", "personal-git-token"),
        ),
        (
            "atlassian-scoped-api-token",
            basic_credential("agent@example.com", "personal-git-token"),
        ),
        (
            "atlassian-bearer-token",
            bearer_credential("personal-git-token"),
        ),
    ] {
        let mut routed = runtime.clone();
        routed.services = Arc::new(services.clone());
        let mut credentials = (*routed.effective_credentials).clone();
        credentials
            .connections
            .get_mut("gitlab")
            .unwrap()
            .token_profiles = Some(vec![profile.into()]);
        routed.effective_credentials = Arc::new(credentials);
        store_git_token(&routed, profile).await;
        let identity = agent_one(&routed, Some(User));

        let refused = *git_fetch_credential(&routed, identity.clone())
            .await
            .err()
            .unwrap();
        assert_eq!(refused.status, 403, "{profile}: {:?}", refused.envelope);
        assert_eq!(
            refused.envelope.reason_code,
            Some(ReasonCode::CredentialInvalid.into()),
            "{profile}"
        );
        assert_eq!(refused.envelope.reason.as_deref(), Some(ROUTE_BOUND));
        let refused = routed
            .verify_execution_credential(
                "gitlab_git",
                &agent_access_provider::test_support::credential_with_profile(credential, profile),
                &identity,
                CredentialVerificationInput {
                    repository: Some("sip/service".into()),
                },
                CorrelationContext::for_tests(),
            )
            .await
            .unwrap_err();
        assert_eq!(
            refused.reason_code(),
            ReasonCode::CredentialInvalid,
            "{profile}"
        );
        assert_eq!(refused.message, ROUTE_BOUND);
    }
}

/// Runtime admission validates every published descriptor, so one that
/// repeats a token profile, such as an unrestricted declaration followed by
/// a route-bound one, fails before any credential is presented.
#[tokio::test]
async fn admission_rejects_a_descriptor_repeating_a_token_profile() {
    let config = connection_config("tracker").await;
    let provider = LookupTraceProvider::default();
    let descriptor = agent_access_provider::test_support::DescribedProvider::descriptor(&provider)
        .with_credentials(
            CredentialDescriptor::default()
                .profile(PROFILE, "basic_api_token")
                .with_profile(
                    agent_access_provider::CredentialProfile::new(PROFILE, "basic_api_token")
                        .route_bound(),
                ),
        );
    assert_runtime_config_error_contains(
        BrokerRuntime::with_providers(
            config,
            vec![ServiceProvider::new(descriptor, Arc::new(provider))],
        )
        .await,
        "service jira declares token profile atlassian-api-token more than once",
    );
}

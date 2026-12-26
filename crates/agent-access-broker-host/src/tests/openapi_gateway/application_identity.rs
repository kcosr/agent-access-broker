use super::super::application_identity as application;
use super::*;
use agent_access_core::{TrustedCallerConfig, TrustedCallerContextMode};

const CALLER: &str = "synthetic-application-caller-secret-0123456789";

fn configure(config: &mut BrokerConfig) {
    config.execution_context = Some(ExecutionContextConfig {
        allowed_values: vec!["default".into(), "internal".into()],
        default_context: Some("default".into()),
    });
    application::configure(config, &[SERVICE]);
    config
        .applications
        .get_mut(application::APP)
        .unwrap()
        .allowed_execution_contexts = vec!["default".into()];
    let path =
        PathBuf::from(&config.limits.upload_spool_dir).with_file_name("application-caller.token");
    std::fs::write(&path, CALLER).unwrap();
    config.identity.trusted_callers.insert(
        "synthetic_ingress".into(),
        TrustedCallerConfig {
            credential_transport: Default::default(),
            username_namespace: None,
            credential_ref: format!("file:{}", path.display()),
            context_mode: TrustedCallerContextMode::Asserted,
            execution_context: None,
            allowed_execution_contexts: Some(vec!["default".into(), "internal".into()]),
            allow_forwarded_identity: true,
            allow_access_key_resolution: false,
            access_key_snapshot_types: Vec::new(),
            allow_identity_token_resolution: false,
        },
    );
    config
        .imports
        .gateway_bindings
        .get_mut(SERVICE)
        .unwrap()
        .allow_forwarded_identity = true;
}

fn request(
    fixture: &Fixture,
    hash: &str,
    method: Method,
    context: &str,
    id: &str,
) -> reqwest::RequestBuilder {
    let mut request = fixture
        .gateway_request(method.clone(), "/items/alpha", id)
        .header(
            "x-agent-access-caller-authorization",
            format!("Bearer {CALLER}"),
        )
        .header("x-aw-identity-token-sha256", hash)
        .header(EXECUTION_CONTEXT_HEADER, context);
    if method == Method::POST {
        request = request.header(CONTENT_TYPE, "application/json").body("{}");
    }
    request
}

#[tokio::test]
async fn openapi_gateway_application_key_limits_precedence_and_opt_in() {
    let upstream = Upstream::start().await;
    let fixture = Fixture::ready_with(
        &upstream,
        UpstreamAuth::Anonymous,
        &["read_item", "update_item"],
        configure,
    )
    .await;
    let runtime = fixture.broker.runtime();
    let connection = application::connect(&runtime, "alice").await;
    let key = application::mint(&runtime, &connection, true).await;
    let hash = application::fingerprint(&key.issued.key);
    for (method, id) in [
        (Method::GET, "application-read-allowed"),
        (Method::POST, "application-write-allowed"),
    ] {
        let response = request(&fixture, &hash, method, "default", id)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        response.bytes().await.unwrap();
    }
    assert_eq!(upstream.api_requests().len(), 2);
    let audit = fixture.terminal("application-read-allowed").await;
    assert_eq!(audit["identitySource"]["type"], "forwarded_application_key");
    assert_eq!(audit["identitySource"]["applicationId"], application::APP);
    assert_eq!(audit["identitySource"]["keyId"], key.issued.record.key_id);
    assert!(audit["identitySource"].get("tokenId").is_none());
    assert!(!audit.to_string().contains(&hash));
    for headers in upstream.api_requests().iter().map(|entry| &entry.headers) {
        for absent in [
            "authorization",
            "x-agent-access-caller-authorization",
            "x-aw-identity-token-sha256",
            EXECUTION_CONTEXT_HEADER,
        ] {
            assert!(!headers.contains_key(absent), "{absent}");
        }
    }
    application::set_read_only(&runtime, &connection, true).await;
    let response = request(
        &fixture,
        &hash,
        Method::POST,
        "default",
        "application-read-only",
    )
    .send()
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let response = request(
        &fixture,
        &hash,
        Method::GET,
        "internal",
        "application-context",
    )
    .send()
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        response.headers()[REASON_CODE_HEADER],
        "execution_context_denied"
    );
    let audit = fixture.terminal("application-context").await;
    assert!(audit["providerAudit"].get("brokerToken").is_none());
    let response = request(&fixture, &hash, Method::GET, "default", "application-raw")
        .bearer_auth(&key.issued.key)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let proxy_only = application::mint(&runtime, &connection, false).await;
    let response = request(
        &fixture,
        &application::fingerprint(&proxy_only.issued.key),
        Method::GET,
        "default",
        "application-proxy-only",
    )
    .send()
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(upstream.api_requests().len(), 2);
    // The principal token wins even though the forwarded key cannot write.
    let response = request(
        &fixture,
        &hash,
        Method::POST,
        "default",
        "application-explicit",
    )
    .bearer_auth(&fixture.agent)
    .send()
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.bytes().await.unwrap();
    assert_eq!(upstream.api_requests().len(), 3);
    let mut config = runtime.config().clone();
    config
        .imports
        .gateway_bindings
        .get_mut(SERVICE)
        .unwrap()
        .allow_forwarded_identity = false;
    fixture.broker.reload_config(&config).await;
    let response = request(
        &fixture,
        &hash,
        Method::GET,
        "default",
        "application-opt-out",
    )
    .send()
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(upstream.api_requests().len(), 3);
    fixture.stop().await;
}

#[tokio::test]
async fn openapi_gateway_application_keys_revalidate_full_state_and_limits_before_dispatch() {
    for change in [
        "unchanged",
        "unchanged_reload",
        "read_only",
        "registration_read_only",
        "contexts",
        "services",
        "paused",
        "username",
        "revoked",
        "no_types",
    ] {
        let upstream = Upstream::start().await;
        let fixture = Fixture::ready_with(
            &upstream,
            UpstreamAuth::Anonymous,
            &["read_item", "update_item"],
            configure,
        )
        .await;
        let runtime = fixture.broker.runtime();
        let connection = application::connect(&runtime, "alice").await;
        let key = application::mint(&runtime, &connection, true).await;
        let hash = application::fingerprint(&key.issued.key);
        let waiting = super::races::PausedRequest::start_with_request(
            &fixture,
            crate::state::GatewayDispatchPhase::BeforeSend,
            request(&fixture, &hash, Method::POST, "default", "application-wait"),
        )
        .await;
        let store = runtime.managed_store().unwrap();
        let mut config = runtime.config().clone();
        match change {
            "unchanged" => {}
            "unchanged_reload" => {
                fixture.broker.reload_config(&config).await;
            }
            "read_only" => application::set_read_only(&runtime, &connection, true).await,
            "paused" => {
                let gate = store.identity_access("alice").await.unwrap();
                store
                    .set_identity_access_paused("alice", true, gate.version, "admin")
                    .await
                    .unwrap();
            }
            "username" => {
                store
                    .set_account_username("alice", "alice.changed", "admin")
                    .await
                    .unwrap()
                    .unwrap();
            }
            "revoked" => {
                store
                    .revoke_application_token(
                        runtime.broker_token_hasher().unwrap(),
                        application::APP,
                        &key.issued.key,
                    )
                    .await
                    .unwrap();
            }
            _ => {
                let app = config.applications.get_mut(application::APP).unwrap();
                match change {
                    "registration_read_only" => {
                        app.connect = agent_access_core::ApplicationConnectLevel::ReadOnly
                    }
                    "contexts" => app.allowed_execution_contexts = vec!["internal".into()],
                    "services" => app.allowed_services = Some(vec!["fake".into()]),
                    "no_types" => app.access_key_types = None,
                    _ => unreachable!(),
                }
                fixture.broker.reload_config(&config).await;
            }
        }
        let response = waiting.release().await;
        if change == "unchanged" || change == "unchanged_reload" {
            assert_eq!(response.status(), StatusCode::OK, "{change}");
            response.bytes().await.unwrap();
            assert_eq!(upstream.writes(), 1, "{change}");
        } else {
            assert!(!response.status().is_success(), "{change}");
            response.bytes().await.unwrap();
            assert!(upstream.api_requests().is_empty(), "{change}");
        }
        fixture.terminal("application-wait").await;
        fixture.stop().await;
    }
}

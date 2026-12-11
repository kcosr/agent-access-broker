//! OAuth discovery over the Broker's public MCP and metadata routes.
use super::*;
use crate::tests::mcp;
use agent_access_core::{TrustedCallerConfig, TrustedCallerContextMode};
use axum::http::{HeaderMap, HeaderValue};
use rusqlite::params;

const MCP_ORIGIN: &str = "https://broker.example.test";
const ISSUER: &str = "http://localhost";
const AUTH_SERVER_METADATA: &str = "/.well-known/oauth-authorization-server";
const RESOURCE_METADATA: &str = "/.well-known/oauth-protected-resource";
const LEGACY_CHALLENGE: &str = "Bearer realm=\"agent-access-broker\"";
const INSTALLED: &str = "example-editor";
const CLIENT_ADDRESS: &str = "https://editor.example/oauth/client.json";
const UNKNOWN_TOKEN: &str = "aab_ai_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const MCP_PATHS: [&str; 2] = ["/mcp", "/mcp/fake"];

async fn discovery_fixture() -> Apps {
    apps_fixture_with(
        ApplicationConnectLevel::ReadWrite,
        test_limits(),
        |config| {
            config.identity.sources[0].header = "authorization".into();
            config.mcp.enabled = true;
            config.mcp.public_url = Some(format!("{MCP_ORIGIN}/mcp"));
        },
    )
    .await
}

fn add_installed(config: &mut BrokerConfig) {
    let mut installed = config.applications[APP].clone();
    installed.display_name = "Example Editor".into();
    installed.client_type = ApplicationClientType::Public;
    installed.client_secret_ref = None;
    installed.redirect_uris = Some(vec!["http://127.0.0.1/return".into()]);
    config.applications.insert(INSTALLED.into(), installed);
}

fn discovery_challenge(path_and_query: &str) -> String {
    format!(
        "{LEGACY_CHALLENGE}, resource_metadata=\"{MCP_ORIGIN}{RESOURCE_METADATA}{path_and_query}\""
    )
}

async fn send_mcp(
    apps: &Apps,
    method: Method,
    path_and_query: &str,
    token: Option<&str>,
) -> axum::response::Response {
    let mut request = mcp::at_uri(path_and_query, mcp::request(method, token, None, None));
    request.headers_mut().insert(
        "mcp-protocol-version",
        HeaderValue::from_static("synthetic-unsupported-version"),
    );
    apps.app().oneshot(request).await.unwrap()
}

async fn rejection(
    apps: &Apps,
    method: Method,
    uri: &str,
    token: Option<&str>,
    expected_challenge: &str,
) -> (HeaderMap, Bytes) {
    let response = send_mcp(apps, method, uri, token).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let (mut parts, body) = response.into_parts();
    assert_eq!(parts.headers.get_all(WWW_AUTHENTICATE).iter().count(), 1);
    assert_eq!(
        parts.headers.remove(WWW_AUTHENTICATE).unwrap(),
        expected_challenge
    );
    assert_eq!(parts.headers[CACHE_CONTROL], "no-store");
    assert_eq!(parts.headers[CONTENT_TYPE], "application/json");
    (
        parts.headers,
        axum::body::to_bytes(body, 64 * 1024).await.unwrap(),
    )
}

fn expire_and_revoke_fixture_tokens(apps: &Apps) {
    let snapshot = apps.fixture.state.current();
    let hasher = snapshot.runtime.broker_token_hasher().unwrap();
    let expired = hasher.hash(&apps.fixture.agent_tokens[0]).unwrap();
    let revoked = hasher.hash(&apps.fixture.agent_tokens[1]).unwrap();
    let conn = rusqlite::Connection::open(&apps.fixture.store_path).unwrap();
    let earlier = "2000-01-01T00:00:00Z";
    assert_eq!(
        conn.execute(
            "UPDATE broker_tokens SET expires_at = ?2 WHERE token_hash = ?1",
            params![expired, earlier]
        )
        .unwrap(),
        1
    );
    assert_eq!(
        conn.execute(
            "UPDATE broker_tokens SET revoked_at = ?2, revoked_by = 'test' WHERE token_hash = ?1",
            params![revoked, earlier],
        )
        .unwrap(),
        1
    );
}

#[tokio::test]
async fn mcp_401_discovery_changes_only_the_challenge_for_every_method_and_token_state() {
    let apps = discovery_fixture().await;
    expire_and_revoke_fixture_tokens(&apps);
    let expired = apps.fixture.agent_tokens[0].as_str();
    let revoked = apps.fixture.agent_tokens[1].as_str();
    let credentials = [None, Some(UNKNOWN_TOKEN), Some(expired), Some(revoked)];
    let methods = [Method::POST, Method::GET, Method::HEAD, Method::PUT];

    let mut legacy = Vec::new();
    for path in MCP_PATHS {
        for method in &methods {
            for credential in credentials {
                let before =
                    rejection(&apps, method.clone(), path, credential, LEGACY_CHALLENGE).await;
                if *method != Method::HEAD {
                    let error = if credential.is_some() {
                        "Broker bearer identity is invalid or expired"
                    } else {
                        "Broker bearer identity required"
                    };
                    assert_eq!(before.1, json!({"error": error}).to_string());
                }
                legacy.push((path, method, credential, before));
            }
        }
    }
    let mut enabled = apps.config.clone();
    add_installed(&mut enabled);
    apps.fixture._broker.reload_config(&enabled).await;
    for (path, method, credential, before) in legacy {
        let after = rejection(
            &apps,
            method.clone(),
            path,
            credential,
            &discovery_challenge(path),
        )
        .await;
        assert_eq!(after, before, "{method} {path}");
    }
}

async fn protected_resource(apps: &Apps, endpoint: &str) -> axum::response::Response {
    let path = format!("{RESOURCE_METADATA}{endpoint}");
    let mut request = mcp::at_uri(&path, mcp::request(Method::GET, None, None, None));
    request.headers_mut().insert(
        "origin",
        HeaderValue::from_static("https://client.example.test"),
    );
    apps.app().oneshot(request).await.unwrap()
}

#[tokio::test]
async fn resource_documents_are_public_cacheable_and_preserve_the_literal_mcp_query() {
    let apps = discovery_fixture().await;
    let mut enabled = apps.config.clone();
    // Advertise the same parsed MCP URL as token options and OAuth resource validation.
    enabled.mcp.public_url = Some("https://BROKER.example.test:443/mcp".into());
    enabled.browser_auth.public_origin = Some("https://login.example.test/".into());
    add_installed(&mut enabled);
    apps.fixture._broker.reload_config(&enabled).await;
    let authorization_server = response_json(apps.get(AUTH_SERVER_METADATA).await).await;
    assert_eq!(authorization_server["issuer"], "https://login.example.test");

    for endpoint in [
        "/mcp",
        "/mcp/fake",
        "/mcp/example-absent-service",
        "/mcp?preferredOutputContentFormat=text&includeTextCopy=false&outputSchemas=on",
        "/mcp/fake?includeTextCopy=true&outputSchemas=off&preferredOutputContentFormat=markdown",
    ] {
        let response = protected_resource(&apps, endpoint).await;
        assert_eq!(response.status(), StatusCode::OK, "{endpoint}");
        assert_eq!(response.headers()[CACHE_CONTROL], "max-age=300");
        assert_eq!(response.headers()[CONTENT_TYPE], "application/json");
        assert!(
            !response
                .headers()
                .contains_key("access-control-allow-origin")
        );
        assert_eq!(
            response_json(response).await,
            json!({
                "resource": format!("{MCP_ORIGIN}{endpoint}"),
                "authorization_servers": [authorization_server["issuer"]],
                "bearer_methods_supported": ["header"],
                "scopes_supported": ["broker"],
            })
        );
        rejection(
            &apps,
            Method::POST,
            endpoint,
            None,
            &discovery_challenge(endpoint),
        )
        .await;
    }
    for invalid in ["/mcp/Fake", "/mcp/%66ake", "/mcp/fake/tools"] {
        assert!(
            protected_resource(&apps, invalid)
                .await
                .status()
                .is_client_error()
        );
    }
}

#[tokio::test]
async fn invalid_mcp_queries_are_refused_and_early_401_pointers_omit_them() {
    let apps = discovery_fixture().await;
    let mut enabled = apps.config.clone();
    add_installed(&mut enabled);
    apps.fixture._broker.reload_config(&enabled).await;
    for path in MCP_PATHS {
        for query in [
            "",
            "outputSchemas=ON",
            "outputSchemas=o%6E",
            "outputSchemas=on&outputSchemas=off",
            "includeTextCopy=1",
            "preferredOutputContentFormat=example",
            "other=1",
        ] {
            let invalid = format!("{path}?{query}");
            let metadata = protected_resource(&apps, &invalid).await;
            assert_eq!(metadata.status(), StatusCode::BAD_REQUEST, "{invalid}");
            for token in [None, Some(apps.fixture.agent_tokens[0].as_str())] {
                let response = send_mcp(&apps, Method::POST, &invalid, token).await;
                assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{invalid}");
                assert!(!response.headers().contains_key(WWW_AUTHENTICATE));
            }
        }

        // Caller admission can return a 401 before the MCP query validator.
        let valid = format!("{path}?outputSchemas=on");
        let invalid = format!("{valid}&other=1");
        for (request_path, metadata_path) in [(&valid[..], &valid[..]), (&invalid[..], path)] {
            let mut early = mcp::at_uri(request_path, mcp::request(Method::POST, None, None, None));
            early.headers_mut().insert(
                agent_access_core::CALLER_AUTHORIZATION_HEADER,
                HeaderValue::from_static("Bearer synthetic-invalid-caller"),
            );
            let response = apps.app().oneshot(early).await.unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(
                response.headers()[WWW_AUTHENTICATE],
                discovery_challenge(metadata_path)
            );
            assert_eq!(
                response_json(response).await["reasonCode"],
                "caller_authentication_invalid"
            );
        }
    }
}

async fn assert_discovery_unavailable(apps: &Apps) {
    for path in MCP_PATHS {
        assert_eq!(
            protected_resource(apps, path).await.status(),
            StatusCode::NOT_FOUND
        );
        let (_, body) = rejection(
            apps,
            Method::POST,
            path,
            Some(UNKNOWN_TOKEN),
            LEGACY_CHALLENGE,
        )
        .await;
        assert_eq!(
            body,
            r#"{"error":"Broker bearer identity is invalid or expired"}"#
        );
    }
}

#[tokio::test]
async fn discovery_is_unavailable_without_each_required_sign_in_capability() {
    let apps = discovery_fixture().await;
    assert_discovery_unavailable(&apps).await;

    let mut no_origin = apps.config.clone();
    add_installed(&mut no_origin);
    assert!(
        crate::handlers::applications::sign_in_metadata(&no_origin)
            .is_some_and(|metadata| metadata.installed)
    );
    no_origin.browser_auth.public_origin = None;
    assert!(crate::handlers::applications::sign_in_metadata(&no_origin).is_none());

    // Registered applications require a browser origin. Removing the origin
    // therefore also requires removing the registrations in a served config.
    no_origin.applications.clear();
    apps.fixture._broker.reload_config(&no_origin).await;
    assert_discovery_unavailable(&apps).await;

    // Applications can still issue tokens through the other Broker identity
    // header, and HTTP MCP can still serve a trusted caller.
    let mut no_bearer = apps.config.clone();
    add_installed(&mut no_bearer);
    no_bearer.identity.sources[0].header = "X-Agent-Token".into();
    let caller_path = temp_path("discovery-forwarding-caller");
    std::fs::write(&caller_path, "synthetic-forwarding-caller-secret-0123").unwrap();
    no_bearer.identity.trusted_callers.insert(
        "example-forwarder".into(),
        TrustedCallerConfig {
            credential_ref: format!("file:{}", caller_path.display()),
            credential_transport: Default::default(),
            username_namespace: None,
            context_mode: TrustedCallerContextMode::Fixed,
            execution_context: Some("default".into()),
            allowed_execution_contexts: None,
            allow_forwarded_identity: true,
            allow_access_key_resolution: false,
            access_key_snapshot_types: Vec::new(),
            allow_identity_token_resolution: false,
        },
    );
    apps.fixture._broker.reload_config(&no_bearer).await;
    assert_discovery_unavailable(&apps).await;
    assert_authorization_metadata(&apps, true, false).await;

    let mut no_mcp = apps.config.clone();
    add_installed(&mut no_mcp);
    no_mcp.mcp.enabled = false;
    apps.fixture._broker.reload_config(&no_mcp).await;
    for path in MCP_PATHS {
        assert_eq!(
            protected_resource(&apps, path).await.status(),
            StatusCode::NOT_FOUND
        );
        let response = send_mcp(&apps, Method::POST, path, None).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert!(!response.headers().contains_key(WWW_AUTHENTICATE));
    }
}

async fn assert_authorization_metadata(apps: &Apps, installed: bool, client_address: bool) {
    let response = apps.get(AUTH_SERVER_METADATA).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
    let body = response_json(response).await;
    assert_eq!(body["issuer"], ISSUER);
    assert_eq!(body["authorization_response_iss_parameter_supported"], true);
    let methods = if installed {
        json!(["client_secret_basic", "none"])
    } else {
        json!(["client_secret_basic"])
    };
    assert_eq!(body["token_endpoint_auth_methods_supported"], methods);
    assert_eq!(body["revocation_endpoint_auth_methods_supported"], methods);
    assert_eq!(
        body["introspection_endpoint_auth_methods_supported"],
        json!(["client_secret_basic"])
    );
    assert_eq!(
        body.get("client_id_metadata_document_supported")
            .and_then(Value::as_bool),
        client_address.then_some(true)
    );
    if !client_address {
        assert!(body.get("client_id_metadata_document_supported").is_none());
    }
    for absent in ["scopes_supported", "registration_endpoint"] {
        assert!(body.get(absent).is_none());
    }
}

#[tokio::test]
async fn authorization_metadata_tracks_the_last_installed_client_and_client_address_on_reload() {
    let apps = discovery_fixture().await;
    assert_authorization_metadata(&apps, false, false).await;
    let mut typed = apps.config.clone();
    add_installed(&mut typed);
    apps.fixture._broker.reload_config(&typed).await;
    assert_authorization_metadata(&apps, true, false).await;

    let mut addressed = typed.clone();
    addressed
        .applications
        .get_mut(INSTALLED)
        .unwrap()
        .client_id_url = Some(CLIENT_ADDRESS.into());
    apps.fixture._broker.reload_config(&addressed).await;
    assert_authorization_metadata(&apps, true, true).await;

    apps.fixture._broker.reload_config(&typed).await;
    assert_authorization_metadata(&apps, true, false).await;
    apps.fixture._broker.reload_config(&apps.config).await;
    assert_authorization_metadata(&apps, false, false).await;
    assert_discovery_unavailable(&apps).await;
}

//! Listed installed applications over the production routers and managed store.
use super::*;
use crate::tests::mcp;
use agent_access_conformance::{CONFORMANCE_BACKEND, CONFORMANCE_ITEM_RESOURCE, ConformanceConfig};
use agent_access_core::{ApplicationClientType, BackendRegistry, ConfigError, ProvidersConfig};
use chrono::SecondsFormat;
use rusqlite::Connection;

#[path = "applications_grant_management.rs"]
mod grant_management;
#[path = "applications_installed_lifecycle.rs"]
mod installed_lifecycle;
#[path = "application_lapse_tests.rs"]
mod lapse;
#[path = "applications_mcp_defaults.rs"]
mod mcp_defaults;
#[path = "applications_optional_returns.rs"]
mod optional_returns;
#[path = "applications_unlisted.rs"]
mod unlisted;

const EDITOR: &str = "example-editor";
const ASSISTANT: &str = "example-assistant";
const CLIENT_ADDRESS: &str = "https://assistant.example/oauth/client.json";
const LOCAL_RETURN: &str = "http://127.0.0.1/callback?layout=compact";
const PORT_RETURN: &str = "http://127.0.0.1:43182/callback?layout=compact";
const V6_RETURN: &str = "http://[::1]:62/ipv6-callback";
const LOCALHOST_RETURN: &str = "http://localhost:8/local-callback";
const HTTPS_RETURN: &str = "https://maker.example/oauth/callback?keep=1";
const ISSUER: &str = "http://localhost";
const PORTAL_ORIGIN: &str = "https://portal.example.test";
const MCP_RESOURCE: &str = "https://broker.example.test/mcp";
const DOTTED_PORTAL_CLIENT: &str = "https://portal.example.test./oauth/client.json";
const DOTTED_MCP_CLIENT: &str = "https://broker.example.test./oauth/client.json";
const TOKEN_PATH: &str = "/v1/applications/token";
const WRONG_VERIFIER: &str = "alternate-test-verifier-alternate-test-verifier-0123";

fn installed_application(client_id_url: Option<&str>) -> ApplicationConfig {
    ApplicationConfig {
        display_name: "Example Program".into(),
        client_type: ApplicationClientType::Public,
        client_id_url: client_id_url.map(str::to_string),
        client_secret_ref: None,
        redirect_uris: Some(
            [LOCAL_RETURN, V6_RETURN, LOCALHOST_RETURN, HTTPS_RETURN]
                .into_iter()
                .map(str::to_string)
                .collect(),
        ),
        connect: ApplicationConnectLevel::ReadWrite,
        allowed_execution_contexts: vec!["default".into()],
        allowed_services: None,
        access_token_ttl: "8h".into(),
        refresh_idle_ttl: "90d".into(),
        access_key_types: None,
        mcp: None,
    }
}

async fn installed_apps() -> Apps {
    installed_apps_with(|_| {}).await
}

async fn installed_apps_with(configure: impl FnOnce(&mut BrokerConfig)) -> Apps {
    apps_fixture_with(
        ApplicationConnectLevel::ReadWrite,
        test_limits(),
        |config| {
            config.identity.sources[0].header = "Authorization".into();
            config.mcp.enabled = true;
            config.mcp.public_url = Some(MCP_RESOURCE.into());
            config
                .applications
                .insert(EDITOR.into(), installed_application(None));
            config.applications.insert(
                ASSISTANT.into(),
                installed_application(Some(CLIENT_ADDRESS)),
            );
            configure(config);
        },
    )
    .await
}

fn encoded(parameters: &[(&str, &str)]) -> String {
    let mut form = url::form_urlencoded::Serializer::new(String::new());
    form.extend_pairs(parameters.iter().copied());
    form.finish()
}

fn authorize_uri(client_id: &str, redirect_uri: &str, additions: &[(&str, &str)]) -> String {
    let challenge = challenge();
    let mut parameters = vec![
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", redirect_uri),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
    ];
    parameters.extend_from_slice(additions);
    format!("/v1/applications/authorize?{}", encoded(&parameters))
}

fn pending_location(response: axum::response::Response) -> String {
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()["cache-control"], "no-store");
    response.headers()["location"]
        .to_str()
        .unwrap()
        .strip_prefix("/ui/authorize/")
        .expect("the browser is sent to the consent page")
        .to_string()
}

async fn start(
    apps: &Apps,
    client_id: &str,
    redirect_uri: &str,
    additions: &[(&str, &str)],
) -> String {
    pending_location(
        apps.get(&authorize_uri(client_id, redirect_uri, additions))
            .await,
    )
}

fn decision_redirect(body: &Value) -> url::Url {
    url::Url::parse(body["result"]["redirectTo"].as_str().unwrap()).unwrap()
}

fn query_parameters(url: &url::Url) -> BTreeMap<String, String> {
    url.query_pairs().into_owned().collect()
}

async fn approve(
    apps: &Apps,
    client_id: &str,
    redirect_uri: &str,
    additions: &[(&str, &str)],
) -> String {
    let pending = start(apps, client_id, redirect_uri, additions).await;
    let (status, body) = apps.decide(&pending, "approve").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let parameters = query_parameters(&decision_redirect(&body));
    assert_eq!(parameters["iss"], ISSUER);
    parameters["code"].clone()
}

async fn exchange(
    apps: &Apps,
    client_id: &str,
    code: &str,
    verifier: &str,
    additions: &[(&str, &str)],
) -> (StatusCode, Value) {
    let mut parameters = vec![
        ("client_id", client_id),
        ("grant_type", "authorization_code"),
        ("code", code),
        ("code_verifier", verifier),
    ];
    parameters.extend_from_slice(additions);
    let (status, headers, body) = apps.form(TOKEN_PATH, None, &encoded(&parameters)).await;
    assert_eq!(headers["cache-control"], "no-store");
    assert_eq!(headers[CONTENT_TYPE], "application/json");
    assert!(headers.get("www-authenticate").is_none());
    (status, body)
}

async fn sign_in(apps: &Apps, client_id: &str, resource: Option<&str>) -> Value {
    let authorize_parameters = resource
        .map(|resource| vec![("resource", resource)])
        .unwrap_or_default();
    let code = approve(apps, client_id, PORT_RETURN, &authorize_parameters).await;
    let (status, body) = exchange(apps, client_id, &code, VERIFIER, &[]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body
}

fn credential(minted: &Value) -> &str {
    minted["access_token"].as_str().unwrap()
}

fn token_hash(apps: &Apps, token: &str) -> String {
    apps.fixture
        .state
        .current()
        .runtime
        .broker_token_hasher()
        .unwrap()
        .hash(token)
        .unwrap()
}

async fn store_connection(apps: &Apps) -> tokio_postgres::Client {
    apps.fixture.database.store().pg_client().await
}

#[derive(Debug, PartialEq, Eq)]
struct StoredGrant {
    id: String,
    access_id: String,
    rotates: bool,
    client_id: Option<String>,
    resource: Option<String>,
    created_at: String,
    last_used_at: String,
    refresh_token_hash: String,
    refresh_handle_hash: Option<String>,
}

async fn issued_grant(apps: &Apps, minted: &Value) -> StoredGrant {
    {
        let row = store_connection(apps)
            .await
            .query_one(
                "SELECT g.grant_id, g.access_id, g.rotates = 1, g.client_id, g.resource,
                    g.created_at, g.last_used_at, g.refresh_token_hash, g.refresh_handle_hash
             FROM application_grants g
             JOIN broker_tokens t ON t.application_grant_id = g.grant_id
             WHERE t.token_hash = $1",
                &[&token_hash(apps, credential(minted))],
            )
            .await
            .unwrap();
        StoredGrant {
            id: row.get(0),
            access_id: row.get(1),
            rotates: row.get(2),
            client_id: row.get(3),
            resource: row.get(4),
            created_at: row.get(5),
            last_used_at: row.get(6),
            refresh_token_hash: row.get(7),
            refresh_handle_hash: row.get(8),
        }
    }
}

fn assert_no_redirect(response: &axum::response::Response) {
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(response.headers().get("location").is_none());
    assert!(
        response.headers()[CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("text/html")
    );
}

fn assert_returned_error(response: &axum::response::Response, expected: &str, state: Option<&str>) {
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let url = url::Url::parse(response.headers()["location"].to_str().unwrap()).unwrap();
    let parameters = query_parameters(&url);
    assert_eq!(parameters["error"], expected);
    assert_eq!(parameters["iss"], ISSUER);
    assert_eq!(parameters.get("state").map(String::as_str), state);
    assert!(!parameters.contains_key("code"));
}

fn invalid_grant() -> (StatusCode, Value) {
    (StatusCode::BAD_REQUEST, json!({"error": "invalid_grant"}))
}

#[tokio::test]
async fn listed_address_can_authorize_and_mint_without_a_secret_or_state() {
    let apps = installed_apps().await;
    let pending = start(
        &apps,
        CLIENT_ADDRESS,
        PORT_RETURN,
        &[("scope", "example.read another-value"), ("extra", "value")],
    )
    .await;
    let (status, pending_info) = apps.inspect(&pending).await;
    assert_eq!(status, StatusCode::OK, "{pending_info}");
    let result = &pending_info["result"];
    assert_eq!(result["applicationId"], ASSISTANT);
    assert_eq!(result["clientType"], "public");
    assert_eq!(result["clientId"], CLIENT_ADDRESS);
    assert_eq!(
        result["returnTo"],
        json!({"kind": "local", "host": "127.0.0.1"})
    );
    assert_eq!(result["accessKeyTypes"], json!([]));
    assert_eq!(result["canConnect"], true);
    assert!(!result.to_string().contains("43182"));

    let (status, body) = apps.decide(&pending, "approve").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let redirect = decision_redirect(&body);
    assert_eq!(redirect.port(), Some(43182));
    assert_eq!(redirect.path(), "/callback");
    let parameters = query_parameters(&redirect);
    assert_eq!(parameters["layout"], "compact");
    assert_eq!(parameters["iss"], ISSUER);
    assert!(!parameters.contains_key("state"));
    let code = &parameters["code"];
    assert!(code.starts_with("aac_"));

    let (status, minted) = exchange(
        &apps,
        CLIENT_ADDRESS,
        code,
        VERIFIER,
        &[("scope", "anything"), ("unexpected", "still accepted")],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{minted}");
    let token = credential(&minted);
    let refresh = minted["refresh_token"].as_str().unwrap();
    assert!(token.starts_with("aab_ai_"));
    assert_eq!(
        minted,
        json!({
            "access_token": token,
            "token_type": "Bearer",
            "expires_in": 28800,
            "refresh_token": refresh,
            "scope": "broker",
            "principal_id": "alice",
            "principal_name": "alice",
            "read_only": false
        })
    );
    let refresh_suffix = refresh.strip_prefix("aar_").unwrap();
    assert_eq!(refresh_suffix.len(), 64);
    let refresh_bytes = URL_SAFE_NO_PAD.decode(refresh_suffix).unwrap();
    assert_eq!(refresh_bytes.len(), 48);
    let grant = issued_grant(&apps, &minted).await;
    assert!(grant.rotates);
    assert_eq!(grant.client_id.as_deref(), Some(CLIENT_ADDRESS));
    assert_eq!(grant.resource, None);
    assert_eq!(grant.last_used_at, grant.created_at);
    assert_eq!(grant.refresh_token_hash, token_hash(&apps, refresh));
    let handle_hash = grant.refresh_handle_hash.unwrap();
    assert_eq!(URL_SAFE_NO_PAD.decode(&handle_hash).unwrap().len(), 32);
    assert_ne!(
        handle_hash,
        token_hash(&apps, &URL_SAFE_NO_PAD.encode(&refresh_bytes[..16]))
    );
    assert_ne!(handle_hash, grant.refresh_token_hash);
    assert!(!grant.id.is_empty());
    assert_eq!(apps.invoke(token).await, StatusCode::OK);
    assert_eq!(
        exchange(&apps, CLIENT_ADDRESS, code, VERIFIER, &[]).await,
        invalid_grant(),
        "the code can only be exchanged once"
    );

    let audit = application_audit(&apps, "applications.token.issued");
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0]["clientId"], CLIENT_ADDRESS);
    assert_eq!(audit[0]["grantId"], grant.id);
    assert_eq!(audit[0]["applicationId"], ASSISTANT);
    let request_to_cancel = start(&apps, CLIENT_ADDRESS, PORT_RETURN, &[]).await;
    let (status, cancelled) = apps.decide(&request_to_cancel, "cancel").await;
    assert_eq!(status, StatusCode::OK, "{cancelled}");
    let parameters = query_parameters(&decision_redirect(&cancelled));
    assert_eq!(parameters["error"], "access_denied");
    assert_eq!(parameters["iss"], ISSUER);
    assert!(!parameters.contains_key("state"));

    let route = format!(
        "/v1/admin/principals/alice/application-access/{}",
        grant.access_id
    );
    let (status, body) = apps
        .bearer(
            Method::PATCH,
            &apps.fixture.admin_token,
            &route,
            Some(r#"{"enabled":false,"expectedVersion":1}"#),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let request_to_deny = start(&apps, CLIENT_ADDRESS, PORT_RETURN, &[]).await;
    let (status, denied) = apps.decide(&request_to_deny, "approve").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{denied}");
    assert_eq!(denied["reasonCode"], "application_access_denied");
    assert_eq!(denied["details"]["denialReason"], "access_disabled");
    assert_eq!(denied["target"], json!({"decision": "approve"}));

    let decisions = read_audit_records(&apps.fixture.audit_path);
    for decision in ["approve", "cancel"] {
        assert!(decisions.iter().any(|record| {
            let target = &record["providerAudit"]["management"]["target"];
            record["action"] == "applications.authorizations.decide"
                && target["clientId"] == CLIENT_ADDRESS
                && target["decision"] == decision
        }));
    }
    assert!(decisions.iter().any(|record| {
        let audit = &record["providerAudit"]["management"];
        record["action"] == "applications.authorizations.decide"
            && record["decision"] == "deny"
            && audit["target"]["applicationId"] == ASSISTANT
            && audit["target"]["clientId"] == CLIENT_ADDRESS
            && audit["target"]["decision"] == "approve"
    }));
    let audit = decisions
        .into_iter()
        .map(|record| record.to_string())
        .collect::<String>();
    for secret in [
        refresh,
        token,
        code,
        VERIFIER,
        &URL_SAFE_NO_PAD.encode(&refresh_bytes[..16]),
    ] {
        assert!(
            !audit.contains(secret),
            "a protocol secret was written to audit"
        );
    }
}

#[tokio::test]
async fn installed_return_addresses_ignore_only_the_local_port() {
    let apps = installed_apps().await;
    for (return_to, kind, host) in [
        (LOCAL_RETURN, "local", "127.0.0.1"),
        (PORT_RETURN, "local", "127.0.0.1"),
        ("http://[::1]:51003/ipv6-callback", "local", "[::1]"),
        ("http://[::1]/ipv6-callback", "local", "[::1]"),
        (
            "http://localhost:58818/local-callback",
            "local",
            "localhost",
        ),
        ("http://localhost/local-callback", "local", "localhost"),
        (HTTPS_RETURN, "address", "maker.example"),
    ] {
        let pending = start(&apps, EDITOR, return_to, &[]).await;
        let (status, body) = apps.inspect(&pending).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body["result"]["returnTo"],
            json!({"kind": kind, "host": host})
        );
        assert!(body["result"].get("clientId").is_none());
        let (status, body) = apps.decide(&pending, "cancel").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let returned = decision_redirect(&body);
        let expected = url::Url::parse(return_to).unwrap();
        assert_eq!(returned.origin(), expected.origin());
        assert_eq!(returned.path(), expected.path());
        assert_eq!(query_parameters(&returned)["error"], "access_denied");
        assert_eq!(query_parameters(&returned)["iss"], ISSUER);
    }
    for return_to in [
        "http://127.0.0.1:43182/other?layout=compact",
        "http://127.0.0.1:43182/callback",
        "http://localhost:43182/callback?layout=compact",
        "http://[::1]:43182/callback?layout=compact",
        "http://127.0.0.2:43182/callback?layout=compact",
        "http://maker.example/callback",
        "example-editor://callback",
        "https://maker.example:43182/oauth/callback?keep=1",
        "https://maker.example/oauth/callback?keep=2",
        "https://MAKER.example/oauth/callback?keep=1",
    ] {
        let response = apps.get(&authorize_uri(EDITOR, return_to, &[])).await;
        assert_no_redirect(&response);
    }

    // Approval uses the current registration's local port rule as well.
    let pending = start(&apps, EDITOR, PORT_RETURN, &[]).await;
    let mut moved = apps.config.clone();
    moved.applications.get_mut(EDITOR).unwrap().redirect_uris = Some(vec![
        "http://127.0.0.1:43183/callback?layout=compact".into(),
    ]);
    apps.fixture._broker.reload_config(&moved).await;
    assert_eq!(apps.inspect(&pending).await.0, StatusCode::OK);
    let (status, decision) = apps.decide(&pending, "approve").await;
    assert_eq!(status, StatusCode::OK, "{decision}");
    let code = query_parameters(&decision_redirect(&decision))["code"].clone();
    let (status, minted) = exchange(
        &apps,
        EDITOR,
        &code,
        VERIFIER,
        &[("redirect_uri", PORT_RETURN)],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{minted}");
}

#[tokio::test]
async fn authorization_names_only_a_well_formed_unrecognized_client_address() {
    let apps = installed_apps().await;
    let mut config = apps.config.clone();
    config.browser_auth.public_origin = Some(PORTAL_ORIGIN.into());
    apps.fixture._broker.reload_config(&config).await;
    let unknown = "https://other.example/oauth/client.json";
    for (client_id, named) in [
        (unknown, Some(unknown)),
        (ASSISTANT, None),
        ("https://MALFORMED.example/client.json", None),
        ("https://malformed.example/", None),
        ("https://malformed.example/<tag>", None),
        (DOTTED_PORTAL_CLIENT, None),
        (DOTTED_MCP_CLIENT, None),
    ] {
        let response = apps.get(&authorize_uri(client_id, PORT_RETURN, &[])).await;
        assert_no_redirect(&response);
        let bytes = axum::body::to_bytes(response.into_body(), 16 * 1024)
            .await
            .unwrap();
        let body = std::str::from_utf8(&bytes).unwrap();
        assert!(body.contains("Authorization request refused"));
        if let Some(address) = named {
            assert!(
                body.contains(address),
                "the valid address can be given to the administrator"
            );
            assert!(!body.contains(&format!("href=\"{address}\"")));
        } else {
            assert!(
                !body.contains(client_id),
                "unknown or malformed ID was reflected"
            );
        }
    }
}

#[tokio::test]
async fn token_identification_refuses_before_touching_the_code() {
    let apps = installed_apps().await;
    let code = approve(&apps, CLIENT_ADDRESS, PORT_RETURN, &[]).await;
    let base = encoded(&[
        ("grant_type", "authorization_code"),
        ("code", &code),
        ("code_verifier", VERIFIER),
    ]);
    let with_id = |id: &str| format!("{base}&{}", encoded(&[("client_id", id)]));
    let installed_form = with_id(CLIENT_ADDRESS);
    let confidential_header = basic(APP, SECRET);
    let installed_header = basic(EDITOR, "example-public-client-has-no-secret");
    let over_limit = format!("{installed_form}&padding={}", "x".repeat(16 * 1024));
    for (authorization, body, expected, error, challenge) in [
        (
            Some(installed_header.as_str()),
            with_id(EDITOR),
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            true,
        ),
        (
            Some("Bearer synthetic-invalid-authorization"),
            installed_form.clone(),
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            true,
        ),
        (
            Some(confidential_header.as_str()),
            installed_form.clone(),
            StatusCode::BAD_REQUEST,
            "invalid_request",
            false,
        ),
        (
            Some(confidential_header.as_str()),
            format!("{base}&client_secret="),
            StatusCode::BAD_REQUEST,
            "invalid_request",
            false,
        ),
        (
            None,
            with_id(APP),
            StatusCode::BAD_REQUEST,
            "invalid_client",
            false,
        ),
        (
            None,
            with_id(ASSISTANT),
            StatusCode::BAD_REQUEST,
            "invalid_client",
            false,
        ),
        (
            None,
            with_id("https://other.example/client.json"),
            StatusCode::BAD_REQUEST,
            "invalid_client",
            false,
        ),
        (
            None,
            with_id("https://ASSISTANT.example/oauth/client.json"),
            StatusCode::BAD_REQUEST,
            "invalid_client",
            false,
        ),
        (
            None,
            with_id("unknown-client"),
            StatusCode::BAD_REQUEST,
            "invalid_client",
            false,
        ),
        (
            None,
            with_id(""),
            StatusCode::BAD_REQUEST,
            "invalid_client",
            false,
        ),
        (
            None,
            format!("{installed_form}&client_secret="),
            StatusCode::BAD_REQUEST,
            "invalid_request",
            false,
        ),
        (
            None,
            format!("{installed_form}&unknown=%GG"),
            StatusCode::BAD_REQUEST,
            "invalid_request",
            false,
        ),
        (
            None,
            format!("{installed_form}&unknown=%FF"),
            StatusCode::BAD_REQUEST,
            "invalid_request",
            false,
        ),
        (
            None,
            format!("{installed_form}&client_id={EDITOR}"),
            StatusCode::BAD_REQUEST,
            "invalid_request",
            false,
        ),
        (
            None,
            over_limit,
            StatusCode::BAD_REQUEST,
            "invalid_request",
            false,
        ),
        (None, base, StatusCode::UNAUTHORIZED, "invalid_client", true),
    ] {
        let (status, headers, answer) = apps.form(TOKEN_PATH, authorization, &body).await;
        assert_eq!((status, answer), (expected, json!({"error": error})));
        assert_eq!(
            headers
                .get("www-authenticate")
                .is_some_and(|value| { value.to_str().unwrap().starts_with("Basic ") }),
            challenge
        );
        assert_eq!(headers["cache-control"], "no-store");
    }

    let wrong_type = apps
        .app()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(TOKEN_PATH)
                .extension(ConnectInfo(
                    "127.0.0.1:43201".parse::<SocketAddr>().unwrap(),
                ))
                .header(CONTENT_TYPE, "text/plain")
                .body(Body::from(installed_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong_type.status(), StatusCode::BAD_REQUEST);
    assert!(wrong_type.headers().get("www-authenticate").is_none());
    assert_eq!(
        response_json(wrong_type).await,
        json!({"error": "invalid_request"})
    );

    let refusals = application_audit(&apps, "applications.token.refused");
    let reasons: BTreeSet<_> = refusals
        .iter()
        .filter_map(|event| event["reason"].as_str())
        .collect();
    for reason in [
        "client_authentication_failed",
        "installed_client_form_invalid",
        "installed_client_secret_present",
        "installed_client_id_missing",
        "installed_client_unknown",
    ] {
        assert!(
            reasons.contains(reason),
            "missing fixed refusal reason: {reason}"
        );
    }
    let audit = serde_json::to_string(&refusals).unwrap();
    for supplied in [
        "https://other.example/client.json",
        "unknown-client",
        code.as_str(),
        VERIFIER,
    ] {
        assert!(
            !audit.contains(supplied),
            "a supplied parameter reached identification audit"
        );
    }

    // No rejected identification attempt consumed this valid code.
    let (status, minted) = exchange(&apps, CLIENT_ADDRESS, &code, VERIFIER, &[]).await;
    assert_eq!(status, StatusCode::OK, "{minted}");
    let renewed = installed_lifecycle::renew(
        &apps,
        CLIENT_ADDRESS,
        minted["refresh_token"].as_str().unwrap(),
    )
    .await;
    assert_eq!(apps.invoke(credential(&minted)).await, StatusCode::OK);
    assert_eq!(apps.invoke(credential(&renewed)).await, StatusCode::OK);
}

async fn reposition_code_clock(apps: &Apps, code: &str, age_seconds: i64, expected_ttl: i64) {
    let conn = store_connection(apps).await;
    let hash = token_hash(apps, code);
    let (created, expires): (String, String) = {
        let row = conn.query_one("SELECT created_at, expires_at FROM application_authorization_codes WHERE code_hash = $1", &[&&hash]).await.unwrap();
        (row.get(0), row.get(1))
    };
    let parse = |value| chrono::DateTime::parse_from_rfc3339(value).unwrap();
    let ttl = parse(&expires).signed_duration_since(parse(&created));
    assert_eq!(ttl.num_seconds(), expected_ttl);
    let now = chrono::Utc::now();
    let created = now - chrono::Duration::seconds(age_seconds);
    let expires = created + ttl;
    assert_eq!(
        conn.execute(
            "UPDATE application_authorization_codes SET created_at = $2, expires_at = $3
             WHERE code_hash = $1",
            &[
                &hash,
                &created.to_rfc3339_opts(SecondsFormat::Secs, true),
                &expires.to_rfc3339_opts(SecondsFormat::Secs, true)
            ]
        )
        .await
        .unwrap(),
        1
    );
}

#[tokio::test]
async fn installed_codes_bind_the_client_verifier_and_exact_return_address_for_five_minutes() {
    let apps = installed_apps().await;
    let four_minutes = approve(&apps, EDITOR, PORT_RETURN, &[]).await;
    reposition_code_clock(&apps, &four_minutes, 240, 300).await;
    let (status, body) = exchange(
        &apps,
        EDITOR,
        &four_minutes,
        VERIFIER,
        &[("redirect_uri", PORT_RETURN)],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["scope"], "broker");
    assert_eq!(
        exchange(&apps, EDITOR, &four_minutes, VERIFIER, &[]).await,
        invalid_grant()
    );

    let expired = approve(&apps, EDITOR, PORT_RETURN, &[]).await;
    reposition_code_clock(&apps, &expired, 301, 300).await;
    assert_eq!(
        exchange(&apps, EDITOR, &expired, VERIFIER, &[]).await,
        invalid_grant()
    );
    let confidential = apps.approve().await;
    reposition_code_clock(&apps, &confidential, 61, 60).await;
    assert_eq!(apps.exchange(&confidential).await, invalid_grant());

    let wrong_port = approve(&apps, EDITOR, PORT_RETURN, &[]).await;
    assert_eq!(
        exchange(
            &apps,
            EDITOR,
            &wrong_port,
            VERIFIER,
            &[("redirect_uri", LOCAL_RETURN)],
        )
        .await,
        invalid_grant()
    );
    let wrong_verifier = approve(&apps, EDITOR, PORT_RETURN, &[]).await;
    assert_eq!(
        exchange(&apps, EDITOR, &wrong_verifier, WRONG_VERIFIER, &[]).await,
        invalid_grant()
    );
    for spent in [&wrong_port, &wrong_verifier] {
        assert_eq!(
            exchange(&apps, EDITOR, spent, VERIFIER, &[]).await,
            invalid_grant()
        );
    }
    let no_return = approve(&apps, EDITOR, PORT_RETURN, &[]).await;
    assert_eq!(
        exchange(&apps, EDITOR, &no_return, VERIFIER, &[]).await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn another_client_cannot_spend_a_confidential_or_installed_authorization_code() {
    let apps = installed_apps().await;
    let confidential = apps.approve().await;
    let installed = approve(&apps, EDITOR, PORT_RETURN, &[]).await;

    assert_eq!(
        exchange(&apps, EDITOR, &confidential, WRONG_VERIFIER, &[]).await,
        invalid_grant()
    );
    assert_eq!(
        exchange(&apps, CLIENT_ADDRESS, &installed, VERIFIER, &[]).await,
        invalid_grant()
    );

    let refusals: Vec<_> = read_audit_records(&apps.fixture.audit_path)
        .into_iter()
        .filter(|record| record["action"] == "applications.token.refused")
        .collect();
    assert_eq!(refusals.len(), 2);
    for (record, requesting_application) in refusals.iter().zip([EDITOR, ASSISTANT]) {
        let details = &record["providerAudit"]["application"];
        assert_eq!(details["applicationId"], requesting_application);
        assert_eq!(details["reason"], "grant_invalid");
        assert!(details["accessId"].is_null());
        assert_eq!(record["principal"], "anonymous");
    }

    let (status, minted) = apps.exchange(&confidential).await;
    assert_eq!(status, StatusCode::OK, "{minted}");
    assert!(minted.get("scope").is_none());
    let (status, minted) = exchange(&apps, EDITOR, &installed, VERIFIER, &[]).await;
    assert_eq!(status, StatusCode::OK, "{minted}");
    assert_eq!(minted["scope"], "broker");
}

fn padded_query(mut uri: String, length: usize) -> String {
    let padding = length - uri.split_once('?').unwrap().1.len();
    let fields = padding.div_ceil(3000);
    for counter in 0..fields {
        let name = format!("&ignored{counter}=");
        let bytes = padding / fields + usize::from(counter < padding % fields);
        uri.push_str(&name);
        uri.push_str(&"x".repeat(bytes - name.len()));
    }
    assert_eq!(uri.split_once('?').unwrap().1.len(), length);
    uri
}

#[tokio::test]
async fn issuer_and_state_are_echoed_within_the_two_clients_limits() {
    let apps = installed_apps().await;
    let full_state = format!("{}tail", "s&+= ?".repeat(170));
    assert_eq!(full_state.len(), 1024);
    let long_query = padded_query(
        authorize_uri(EDITOR, PORT_RETURN, &[("state", &full_state)]),
        12 * 1024,
    );
    let pending = pending_location(apps.get(&long_query).await);
    let (status, body) = apps.decide(&pending, "approve").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let approved = query_parameters(&decision_redirect(&body));
    assert_eq!(approved["state"], full_state);
    assert_eq!(approved["iss"], ISSUER);

    let confidential_query = padded_query(authorize_query(""), 12 * 1024);
    let pending = pending_location(apps.get(&confidential_query).await);
    let (status, body) = apps.decide(&pending, "cancel").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let denied = query_parameters(&decision_redirect(&body));
    assert_eq!(denied["error"], "access_denied");
    assert_eq!(denied["state"], "client-state-1");
    assert_eq!(denied["iss"], ISSUER);

    for uri in [long_query, confidential_query] {
        let oversized = padded_query(uri, 17 * 1024);
        assert_no_redirect(&apps.get(&oversized).await);
    }
    let too_long_public_state = "x".repeat(1025);
    for value in ["", "from-browser\n", too_long_public_state.as_str()] {
        let response = apps
            .get(&authorize_uri(EDITOR, PORT_RETURN, &[("state", value)]))
            .await;
        assert_returned_error(&response, "invalid_request", None);
    }
    let too_long_confidential_state = "x".repeat(513);
    let response = apps
        .get(&authorize_uri(
            APP,
            REDIRECT,
            &[("state", &too_long_confidential_state)],
        ))
        .await;
    assert_returned_error(&response, "invalid_request", None);
    assert_returned_error(
        &apps.get(&authorize_query("&scope=keep-refusing")).await,
        "invalid_scope",
        Some("client-state-1"),
    );
    for (client_id, callback) in [(EDITOR, PORT_RETURN), (APP, REDIRECT)] {
        let uri = authorize_uri(client_id, callback, &[("state", "keep-this-state")]);
        assert_returned_error(
            &apps
                .get(&uri.replace("response_type=code", "response_type=token"))
                .await,
            "invalid_request",
            Some("keep-this-state"),
        );
    }
    let (status, minted) = apps.exchange(&apps.approve().await).await;
    assert_eq!(status, StatusCode::OK, "{minted}");
    assert!(minted.get("scope").is_none());
}

#[tokio::test]
async fn server_errors_redirect_with_issuer_for_registered_return_addresses() {
    let apps = installed_apps().await;
    apps.sql(
        "CREATE FUNCTION main.refuse_new_authorization() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
            RAISE EXCEPTION 'synthetic-request-store-failure' USING ERRCODE = '58000';
         END $$;
         CREATE TRIGGER refuse_new_authorization BEFORE INSERT ON main.application_authorization_requests
         FOR EACH ROW EXECUTE FUNCTION main.refuse_new_authorization();",
    ).await;
    for (client_id, callback) in [(EDITOR, PORT_RETURN), (APP, REDIRECT)] {
        let response = apps
            .get(&authorize_uri(
                client_id,
                callback,
                &[("state", "accepted-state")],
            ))
            .await;
        assert_returned_error(&response, "server_error", Some("accepted-state"));
    }
    apps.sql("DROP TRIGGER refuse_new_authorization ON main.application_authorization_requests; DROP FUNCTION main.refuse_new_authorization();").await;
}

#[tokio::test]
async fn resources_are_validated_at_both_endpoints_and_the_authorized_address_is_recorded() {
    let apps = installed_apps().await;
    for value in [
        "",
        "https://broker.example.test/other-path",
        "https://other.example/mcp",
        "https://broker.example.test:43240/mcp",
        "https://broker.example.test/mcp/fake/details",
        "https://broker.example.test/mcp/Invalid",
        "https://broker.example.test/mcp//",
        "https://broker.example.test/mcp/fake#",
        "https://broker.example.test/mcp?option=value#fragment",
        "http://broker.example.test/mcp",
        agent_access_core::APPLICATION_ACCESS_KEY_RESOURCE,
        agent_access_core::APPLICATION_ACCESS_KEY_BROKER_TOOLS_RESOURCE,
    ] {
        let response = apps
            .get(&authorize_uri(EDITOR, PORT_RETURN, &[("resource", value)]))
            .await;
        assert_returned_error(&response, "invalid_target", None);
    }

    let code = approve(
        &apps,
        EDITOR,
        PORT_RETURN,
        &[(
            "resource",
            "https://broker.example.test/mcp/fake?ignored=raw%20value",
        )],
    )
    .await;
    for value in [
        "https://other.example/mcp",
        "https://broker.example.test/mcp#no-fragment",
        "https://broker.example.test/mcp/fake/details",
        agent_access_core::APPLICATION_ACCESS_KEY_RESOURCE,
        agent_access_core::APPLICATION_ACCESS_KEY_BROKER_TOOLS_RESOURCE,
    ] {
        assert_eq!(
            exchange(&apps, EDITOR, &code, VERIFIER, &[("resource", value)]).await,
            (StatusCode::BAD_REQUEST, json!({"error": "invalid_target"}))
        );
    }
    // Either endpoint accepts different spelling of the scheme and host, a
    // trailing slash and a query. The exchange does not overwrite the resource
    // named in the authorization request.
    let (status, minted) = exchange(
        &apps,
        EDITOR,
        &code,
        VERIFIER,
        &[("resource", "HTTPS://BROKER.EXAMPLE.TEST/mcp/?query=ignored")],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{minted}");
    assert_eq!(
        issued_grant(&apps, &minted).await.resource.as_deref(),
        Some("https://broker.example.test/mcp/fake")
    );
    for valid_resource in [
        "HTTPS://BROKER.EXAMPLE.TEST/mcp/fake/?query=ignored",
        "https://broker.example.test/mcp/future-service",
    ] {
        let pending = start(&apps, EDITOR, PORT_RETURN, &[("resource", valid_resource)]).await;
        assert_eq!(apps.inspect(&pending).await.0, StatusCode::OK);
    }
}

async fn assert_mcp_tools(apps: &Apps, token: &str, path: &str, actions: &[(&str, &str)]) {
    let send = |session: Option<&str>, message| {
        apps.app().oneshot(mcp::at_uri(
            path,
            mcp::request(Method::POST, Some(token), session, Some(message)),
        ))
    };
    let response = send(
        None,
        json!({
            "jsonrpc":"2.0","id":1,"method":"initialize","params":{
                "protocolVersion":"2025-11-25",
                "capabilities":{},
                "clientInfo":{"name":"example-editor","version":"1"}
            }
        }),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK, "{path}");
    let session = response.headers()["mcp-session-id"]
        .to_str()
        .unwrap()
        .to_string();
    assert!(!session.is_empty(), "{path}");
    assert_eq!(
        mcp::rpc_body(response).await["result"]["protocolVersion"],
        "2025-11-25"
    );
    let notification = send(
        Some(&session),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
    )
    .await
    .unwrap();
    assert_eq!(notification.status(), StatusCode::ACCEPTED, "{path}");
    let listing = send(
        Some(&session),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
    )
    .await
    .unwrap();
    assert_eq!(listing.status(), StatusCode::OK, "{path}");
    let listing = mcp::rpc_body(listing).await;
    let tools = listing["result"]["tools"]
        .as_array()
        .unwrap_or_else(|| panic!("{path}: {listing}"));
    for &(service, action) in actions {
        assert!(
            tools.iter().any(|tool| {
                let metadata = &tool["_meta"];
                metadata["agent-access/service"] == service
                    && metadata["agent-access/action"] == action
            }),
            "{path} did not offer {service}.{action}: {listing}"
        );
    }
    let closed = apps
        .app()
        .oneshot(mcp::at_uri(
            path,
            mcp::request(Method::DELETE, Some(token), Some(&session), None),
        ))
        .await
        .unwrap();
    assert_eq!(closed.status(), StatusCode::ACCEPTED, "{path}");
}

#[tokio::test]
async fn installed_grants_for_the_aggregate_and_two_service_addresses_coexist() {
    let upstream = wiremock::MockServer::start().await;
    let base = upstream.uri();
    let apps = installed_apps_with(|config| {
        let linked = crate::backend_registry();
        let registrations = linked
            .registrations()
            .chain([&CONFORMANCE_BACKEND])
            .collect::<Vec<_>>();
        let registry = BackendRegistry::new(registrations)
            .and_then(|registry| registry.with_gateways(linked.gateway_registrations()))
            .unwrap();
        config.providers = ProvidersConfig::new(Arc::new(registry))
            .with(agent_access_fake::FakeProviderConfig::default())
            .with(ConformanceConfig {
                allowed_upstream_hosts: vec![format!("{base}/**")],
                base_url: base,
                egress_proxy: None,
                max_upload_bytes: 4096,
                endpoints: false,
                shelves: vec!["shelf-one".into()],
            });
        let credential = config.credentials.service["fake"].clone();
        config
            .credentials
            .service
            .insert("conformance".into(), credential);
        config.policy.resources.push(ResourceDefinition {
            id: "shelf-one".into(),
            browser_url: None,
            display_name: None,
            resource_type: CONFORMANCE_ITEM_RESOURCE.id().clone(),
            selector: ResourceSelector::Namespace {
                value: "shelf-one".into(),
            },
            allowed_execution_contexts: vec!["default".into()],
            enabled: true,
        });
        config.policy.grants.push(PolicyGrantConfig {
            subjects: vec!["user:alice".into()],
            service: "conformance".into(),
            actions: vec!["item.view".into()],
            resources: ResourceSelection {
                resource_ids: vec!["shelf-one".into()],
                ..ResourceSelection::default()
            },
            execution_contexts: None,
            credential_mode: "service".into(),
            priority: None,
        });
    })
    .await;
    let addresses = [
        (MCP_RESOURCE, MCP_RESOURCE),
        (
            "https://broker.example.test/mcp/fake",
            "https://broker.example.test/mcp/fake",
        ),
        (
            "https://broker.example.test/mcp/conformance?outputSchemas=on",
            "https://broker.example.test/mcp/conformance",
        ),
    ];
    // Approve all three before the first exchange. Each exchange must leave the
    // other approved codes available and each resulting session independent.
    let mut approved = Vec::new();
    for (request_resource, stored_resource) in addresses {
        let code = approve(
            &apps,
            EDITOR,
            PORT_RETURN,
            &[("resource", request_resource)],
        )
        .await;
        approved.push((code, stored_resource));
    }
    let mut minted = Vec::new();
    let mut grant_ids = BTreeSet::new();
    let mut grants = Vec::new();
    for (code, stored_resource) in approved {
        let (status, token) = exchange(&apps, EDITOR, &code, VERIFIER, &[]).await;
        assert_eq!(status, StatusCode::OK, "{token}");
        let grant = issued_grant(&apps, &token).await;
        assert!(grant_ids.insert(grant.id.clone()));
        assert_eq!(grant.resource.as_deref(), Some(stored_resource));
        grants.push(grant);
        minted.push(token);
    }
    let access = apps.admin_access().await;
    assert_eq!(access.as_array().unwrap().len(), 1);
    assert_eq!(access[0]["liveTokenCount"], 3);
    assert_eq!(access[0]["version"], 1);
    assert_eq!(access[0]["connected"], true);
    let personal = grant_management::personal_access(&apps).await;
    for entry in [&access[0], &personal[0]] {
        assert_eq!(entry["clientType"], "public");
        assert_eq!(entry["grants"].as_array().unwrap().len(), 3);
        for grant in &grants {
            grant_management::assert_listed_grant(entry, grant, false, 1);
        }
    }
    for token in &minted {
        assert_eq!(apps.invoke(credential(token)).await, StatusCode::OK);
        for (path, actions) in [
            (
                "/mcp",
                &[("fake", "echo"), ("conformance", "item.view")][..],
            ),
            ("/mcp/fake", &[("fake", "echo")][..]),
            ("/mcp/conformance", &[("conformance", "item.view")][..]),
        ] {
            assert_mcp_tools(&apps, credential(token), path, actions).await;
        }
    }
}

async fn application_grant_ids(apps: &Apps, application_id: &str) -> BTreeSet<String> {
    let conn = store_connection(apps).await;
    conn.query(
        "SELECT g.grant_id FROM application_grants g
        JOIN application_access a ON a.access_id = g.access_id
        WHERE a.principal_id = 'alice' AND a.application_id = $1",
        &[&application_id],
    )
    .await
    .unwrap()
    .iter()
    .map(|row| row.get(0))
    .collect()
}

fn utc_seconds(days_ago: i64) -> String {
    (chrono::Utc::now() - chrono::Duration::days(days_ago))
        .to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// Populate the rest of an access's grant limit without repeatedly exercising
/// the normal exchange. The evictable grants in the test are actual exchanges
/// with live Broker tokens.
async fn seed_recent_grants(apps: &Apps, access_id: &str, number: usize) {
    let recent = utc_seconds(0);
    let mut conn = store_connection(apps).await;
    let tx = conn.transaction().await.unwrap();
    for ordinal in 1..=number {
        tx.execute("INSERT INTO application_grants
             (grant_id, access_id, rotates, created_at, last_used_at, refresh_token_hash, refresh_handle_hash)
             VALUES ($1, $2, 1, $3, $3, $4, $5)", &[&format!("10000000-0000-4000-8000-{ordinal:012x}"), &access_id, &recent, &token_hash(apps, &format!("synthetic-refresh-{ordinal}")), &token_hash(apps, &format!("synthetic-handle-{ordinal}"))]).await
        .unwrap();
    }
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn installed_exchange_audit_preflight_protects_the_lru_grant_and_unspent_code() {
    let apps = installed_apps().await;
    let higher_tied_id = sign_in(&apps, EDITOR, None).await;
    let old_token = sign_in(&apps, EDITOR, None).await;
    let created_later = sign_in(&apps, EDITOR, None).await;
    let used_later = sign_in(&apps, EDITOR, None).await;
    let recently_created = sign_in(&apps, EDITOR, None).await;
    let recent_grant = issued_grant(&apps, &recently_created).await;
    assert_eq!(recent_grant.created_at, recent_grant.last_used_at);
    seed_recent_grants(&apps, &recent_grant.access_id, 59).await;

    let oldest_id = "00000000-0000-4000-8000-000000000003";
    let least_recent_use = utc_seconds(2);
    let tied_creation = utc_seconds(4);
    let ordering = [
        (
            issued_grant(&apps, &higher_tied_id).await,
            "00000000-0000-4000-8000-000000000004",
            tied_creation.clone(),
            least_recent_use.clone(),
        ),
        (
            issued_grant(&apps, &old_token).await,
            oldest_id,
            tied_creation,
            least_recent_use.clone(),
        ),
        (
            issued_grant(&apps, &created_later).await,
            "00000000-0000-4000-8000-000000000002",
            utc_seconds(3),
            least_recent_use,
        ),
        (
            issued_grant(&apps, &used_later).await,
            "00000000-0000-4000-8000-000000000001",
            utc_seconds(5),
            utc_seconds(1),
        ),
    ];

    let mut conn = store_connection(&apps).await;
    let fixture = conn.transaction().await.unwrap();
    // Without the access index, the scan encounters the higher tied ID first.
    // The eviction query must choose the lower ID independently of scan order.
    fixture
        .execute("DROP INDEX idx_application_grants_access", &[])
        .await
        .unwrap();
    for (grant, id, created_at, last_used_at) in ordering {
        assert_eq!(
            fixture
                .execute(
                    "UPDATE application_grants
                     SET grant_id = $2, created_at = $3, last_used_at = $4 WHERE grant_id = $1",
                    &[&grant.id, &id, &created_at, &last_used_at]
                )
                .await
                .unwrap(),
            1
        );
        // Recreate the issued token row with the fixture's grant ID. Token
        // linkage stays immutable for updates.
        assert_eq!(
            fixture.execute("WITH old_token AS (DELETE FROM broker_tokens WHERE application_grant_id = $1 RETURNING *)
                     INSERT INTO broker_tokens
                       (token_id, token_hash, principal_id, name, token_class, scopes_json, created_at,
                        expires_at, revoked_at, revoked_by, last_used_at, created_by, paused_at,
                        paused_by, application_access_id, application_grant_id)
                     SELECT token_id, token_hash, principal_id, name, token_class, scopes_json, created_at,
                            expires_at, revoked_at, revoked_by, last_used_at, created_by, paused_at,
                            paused_by, application_access_id, $2
                     FROM old_token", &[&grant.id, &id]).await
                .unwrap(),
            1
        );
    }
    fixture.commit().await.unwrap();

    let before = application_grant_ids(&apps, EDITOR).await;
    assert_eq!(before.len(), 64);
    assert_eq!(apps.admin_access().await[0]["liveTokenCount"], 5);
    let saved_code = approve(&apps, EDITOR, PORT_RETURN, &[]).await;
    let candidate_code = approve(&apps, EDITOR, PORT_RETURN, &[]).await;
    let audit = Connection::open(&apps.fixture.audit_path).unwrap();
    audit
        .execute_batch(
            "CREATE TRIGGER fail_new_grant_audit BEFORE INSERT ON audit_events
         WHEN NEW.action = 'applications.token.attempted'
         BEGIN SELECT RAISE(ABORT, 'synthetic-preflight-failure'); END;",
        )
        .unwrap();
    assert_eq!(
        exchange(&apps, EDITOR, &candidate_code, VERIFIER, &[]).await,
        (
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error": "server_error"})
        )
    );
    assert_eq!(application_grant_ids(&apps, EDITOR).await, before);
    assert!(application_audit(&apps, "applications.token.revoked").is_empty());
    let old_token_unrevoked = conn
        .query_one(
            "SELECT revoked_at IS NULL FROM broker_tokens
             WHERE token_hash = $1 AND application_grant_id = $2",
            &[&token_hash(&apps, credential(&old_token)), &oldest_id],
        )
        .await
        .unwrap()
        .get::<_, bool>(0);
    assert!(old_token_unrevoked);
    audit
        .execute_batch("DROP TRIGGER fail_new_grant_audit")
        .unwrap();
    assert_eq!(apps.invoke(credential(&old_token)).await, StatusCode::OK);

    let (status, minted) = exchange(&apps, EDITOR, &candidate_code, VERIFIER, &[]).await;
    assert_eq!(status, StatusCode::OK, "{minted}");
    let new_grant = issued_grant(&apps, &minted).await;
    let mut after = before;
    assert!(after.remove(oldest_id));
    assert!(after.insert(new_grant.id.clone()));
    assert_eq!(application_grant_ids(&apps, EDITOR).await, after);
    assert_eq!(apps.admin_access().await[0]["liveTokenCount"], 5);
    assert_eq!(
        apps.invoke(credential(&old_token)).await,
        StatusCode::UNAUTHORIZED
    );
    for survivor in [
        &minted,
        &higher_tied_id,
        &created_later,
        &used_later,
        &recently_created,
    ] {
        assert_eq!(apps.invoke(credential(survivor)).await, StatusCode::OK);
    }
    let revocations = application_audit(&apps, "applications.token.revoked");
    assert_eq!(revocations.len(), 1);
    assert_eq!(revocations[0]["applicationId"], EDITOR);
    assert_eq!(revocations[0]["reason"], "grant_limit_eviction");
    assert_eq!(revocations[0]["grantId"], oldest_id);
    assert_eq!(revocations[0]["revokedTokens"], 1);
    let events = read_audit_records(&apps.fixture.audit_path);
    let issue_index = events
        .iter()
        .position(|event| {
            event["action"] == "applications.token.issued"
                && event["providerAudit"]["application"]["grantId"] == new_grant.id
        })
        .unwrap();
    let issue = &events[issue_index];
    assert!(events[..issue_index].iter().any(|event| {
        event["action"] == "applications.token.attempted"
            && event["brokerRequestId"] == issue["brokerRequestId"]
    }));

    assert_eq!(
        exchange(&apps, EDITOR, &saved_code, VERIFIER, &[]).await.0,
        StatusCode::OK,
        "eviction never spends another approved code"
    );
}

async fn assert_stale_pending(apps: &Apps, pending: &str) {
    for (status, body) in [
        apps.inspect(pending).await,
        apps.decide(pending, "cancel").await,
        apps.decide(pending, "approve").await,
    ] {
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body["reasonCode"], "application_authorization_invalid");
        assert!(body["result"].get("redirectTo").is_none());
    }
}

#[tokio::test]
async fn changing_a_registered_address_strands_its_old_grants_requests_and_codes() {
    let apps = installed_apps().await;
    let first = sign_in(&apps, CLIENT_ADDRESS, None).await;
    let second = sign_in(&apps, CLIENT_ADDRESS, Some(MCP_RESOURCE)).await;
    let pending = start(&apps, CLIENT_ADDRESS, PORT_RETURN, &[]).await;
    let code = approve(&apps, CLIENT_ADDRESS, PORT_RETURN, &[]).await;
    let old_grants = application_grant_ids(&apps, ASSISTANT).await;
    assert_eq!(old_grants.len(), 2);

    const NEW_ADDRESS: &str = "https://assistant.example/oauth/new-client.json";
    let mut changed = apps.config.clone();
    changed
        .applications
        .get_mut(ASSISTANT)
        .unwrap()
        .client_id_url = Some(NEW_ADDRESS.into());
    apps.fixture._broker.reload_config(&changed).await;
    assert_stale_pending(&apps, &pending).await;
    assert_eq!(
        exchange(&apps, NEW_ADDRESS, &code, VERIFIER, &[]).await,
        invalid_grant()
    );
    let (status, _, body) = apps
        .form(
            TOKEN_PATH,
            None,
            &encoded(&[
                ("client_id", CLIENT_ADDRESS),
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("code_verifier", VERIFIER),
            ]),
        )
        .await;
    assert_eq!(
        (status, body),
        (StatusCode::BAD_REQUEST, json!({"error": "invalid_client"}))
    );
    assert_eq!(
        apps.invoke(credential(&first)).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        apps.invoke(credential(&second)).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(application_grant_ids(&apps, ASSISTANT).await, old_grants);
    assert_eq!(apps.admin_access().await[0]["liveTokenCount"], 0);
    assert_eq!(
        application_audit(&apps, "applications.tokens.reconciled"),
        vec![json!({
            "applicationId": ASSISTANT, "trigger": "reload",
            "reason": "client_changed", "revokedTokens": 2
        })]
    );
    assert_eq!(
        apps.invoke(credential(&sign_in(&apps, NEW_ADDRESS, None).await))
            .await,
        StatusCode::OK
    );
}

#[tokio::test]
async fn changing_client_type_invalidates_in_flight_approvals_and_reconciles_the_old_grant() {
    let apps = installed_apps().await;
    let original = apps.connect().await;
    let original_grant = issued_grant(&apps, &original).await;
    assert!(!original_grant.rotates);
    let pending = apps.start().await;
    let code = apps.approve().await;

    // Preserve the application and the registered return address. Only the
    // client identification changed, so an exact redirect cannot save the code.
    let mut changed = apps.config.clone();
    let app = changed.applications.get_mut(APP).unwrap();
    app.client_type = ApplicationClientType::Public;
    app.client_secret_ref = None;
    app.access_key_types = None;
    apps.fixture._broker.reload_config(&changed).await;
    assert_stale_pending(&apps, &pending).await;
    assert_eq!(
        exchange(&apps, APP, &code, VERIFIER, &[("redirect_uri", REDIRECT)]).await,
        invalid_grant()
    );
    assert_eq!(
        apps.invoke(credential(&original)).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        application_grant_ids(&apps, APP).await,
        BTreeSet::from([original_grant.id])
    );
    assert_eq!(
        application_audit(&apps, "applications.tokens.reconciled"),
        vec![json!({
            "applicationId": APP, "trigger": "reload",
            "reason": "client_changed", "revokedTokens": 1
        })]
    );
    let code = approve(&apps, APP, REDIRECT, &[]).await;
    let (status, body) = exchange(&apps, APP, &code, VERIFIER, &[]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["scope"], "broker");
    assert_eq!(apps.invoke(credential(&body)).await, StatusCode::OK);
    assert_eq!(apps.admin_access().await[0]["liveTokenCount"], 1);
}

#[tokio::test]
async fn management_and_principal_changes_apply_to_every_installed_grant() {
    let apps = installed_apps().await;
    let first = sign_in(&apps, EDITOR, None).await;
    let second = sign_in(&apps, EDITOR, Some(MCP_RESOURCE)).await;
    let access = apps.admin_access().await[0].clone();
    let id = access["accessId"].as_str().unwrap();
    let admin = &apps.fixture.admin_token;
    let route = format!("/v1/admin/principals/alice/application-access/{id}");
    assert_eq!(access["version"], 1);
    assert_eq!(access["liveTokenCount"], 2);
    let (status, body) = apps
        .bearer(
            Method::PATCH,
            admin,
            &route,
            Some(r#"{"readOnly":true,"expectedVersion":1}"#),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    for ended in [&first, &second] {
        assert_eq!(
            apps.invoke(credential(ended)).await,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(application_grant_ids(&apps, EDITOR).await.len(), 2);

    let (third, fourth) = (
        sign_in(&apps, EDITOR, None).await,
        sign_in(&apps, EDITOR, None).await,
    );
    assert_eq!(third["read_only"], true);
    assert_eq!(fourth["read_only"], true);
    let access = apps.admin_access().await[0].clone();
    assert_eq!(access["accessId"], id);
    assert_eq!(access["version"], 2);
    assert_eq!(access["liveTokenCount"], 2);
    let (status, body) = apps
        .bearer(
            Method::PATCH,
            admin,
            &route,
            Some(r#"{"enabled":false,"expectedVersion":2}"#),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(apps.admin_access().await[0]["liveTokenCount"], 0);
    assert_eq!(application_grant_ids(&apps, EDITOR).await.len(), 4);
    for ended in [&third, &fourth] {
        assert_eq!(
            apps.invoke(credential(ended)).await,
            StatusCode::UNAUTHORIZED
        );
    }
    let (status, body) = apps
        .bearer(
            Method::DELETE,
            admin,
            &format!("{route}?expectedVersion=3"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(apps.admin_access().await, json!([]));
    assert!(application_grant_ids(&apps, EDITOR).await.is_empty());

    let disconnected_first = sign_in(&apps, EDITOR, None).await;
    let disconnected_second = sign_in(&apps, EDITOR, None).await;
    let outstanding = approve(&apps, EDITOR, PORT_RETURN, &[]).await;
    let access = apps.admin_access().await[0].clone();
    let path = format!(
        "/v1/applications/access/{}",
        access["accessId"].as_str().unwrap()
    );
    let (status, body) = apps
        .bearer(Method::DELETE, &apps.fixture.management_token, &path, None)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    for ended in [&disconnected_first, &disconnected_second] {
        assert_eq!(
            apps.invoke(credential(ended)).await,
            StatusCode::UNAUTHORIZED
        );
    }
    assert!(application_grant_ids(&apps, EDITOR).await.is_empty());
    assert_eq!(
        exchange(&apps, EDITOR, &outstanding, VERIFIER, &[]).await,
        invalid_grant()
    );

    let disabled_first = sign_in(&apps, EDITOR, None).await;
    let disabled_second = sign_in(&apps, EDITOR, None).await;
    for status in ["disabled", "active"] {
        apps.store()
            .patch_principal(PrincipalPatchRequest {
                principal_id: "alice".into(),
                display_name: None,
                email: None,
                status: Some(status.into()),
            })
            .await
            .unwrap();
    }
    for ended in [&disabled_first, &disabled_second] {
        assert_eq!(
            apps.invoke(credential(ended)).await,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(application_grant_ids(&apps, EDITOR).await.len(), 2);
    assert_eq!(apps.admin_access().await[0]["liveTokenCount"], 0);
}

fn invalid_registrations(base: &BrokerConfig) -> Vec<(&'static str, BrokerConfig, &'static str)> {
    let mut cases = Vec::new();

    let mut confidential_address = base.clone();
    confidential_address
        .applications
        .get_mut(APP)
        .unwrap()
        .client_id_url = Some("https://runner.example/client.json".into());
    cases.push((
        "confidential address",
        confidential_address,
        "client_id_url",
    ));

    let mut public_secret = base.clone();
    // Empty still means the operator supplied a forbidden field.
    public_secret
        .applications
        .get_mut(EDITOR)
        .unwrap()
        .client_secret_ref = Some(String::new());
    cases.push(("public secret", public_secret, "client_secret_ref"));

    let mut public_keys = base.clone();
    public_keys
        .applications
        .get_mut(EDITOR)
        .unwrap()
        .access_key_types = Some(Vec::new());
    cases.push(("public key types", public_keys, "access_key_types"));

    let mut duplicate = base.clone();
    duplicate
        .applications
        .get_mut(EDITOR)
        .unwrap()
        .client_id_url = Some(CLIENT_ADDRESS.into());
    cases.push(("duplicate client address", duplicate, "client_id_url"));

    for (case, address) in [
        ("portal origin", "https://portal.example.test/client.json"),
        ("portal origin with trailing dot", DOTTED_PORTAL_CLIENT),
    ] {
        let mut portal_origin = base.clone();
        portal_origin.browser_auth.public_origin = Some(PORTAL_ORIGIN.into());
        portal_origin
            .applications
            .get_mut(EDITOR)
            .unwrap()
            .client_id_url = Some(address.into());
        cases.push((case, portal_origin, "client_id_url"));
    }

    let too_long = format!("https://maker.example/{}", "x".repeat(512));
    for (case, address) in [
        (
            "non-HTTPS client address",
            "http://maker.example/client.json",
        ),
        ("client address too long", too_long.as_str()),
        ("client address root", "https://maker.example/"),
        (
            "client address with an IPv4 host",
            "https://192.0.2.1/client.json",
        ),
        (
            "client address with an IPv6 host",
            "https://[2001:db8::1]/client.json",
        ),
        (
            "client address credentials",
            "https://name@maker.example/client.json",
        ),
        (
            "client address fragment",
            "https://maker.example/client.json#",
        ),
        (
            "client address uppercase host",
            "https://MAKER.example/client.json",
        ),
        (
            "client address default port",
            "https://maker.example:443/client.json",
        ),
        (
            "client address dot path",
            "https://maker.example/./client.json",
        ),
        (
            "client address dot-dot path",
            "https://maker.example/one/../client.json",
        ),
        (
            "client address encoded dot path",
            "https://maker.example/one/%2e%2e/client.json",
        ),
        (
            "client address backslash",
            "https://maker.example\\client.json",
        ),
        ("MCP origin", "https://broker.example.test/client.json"),
        ("MCP origin with trailing dot", DOTTED_MCP_CLIENT),
    ] {
        let mut config = base.clone();
        config.applications.get_mut(EDITOR).unwrap().client_id_url = Some(address.into());
        cases.push((case, config, "client_id_url"));
    }

    for (case, redirects) in [
        ("no return addresses", Vec::new()),
        (
            "too many return addresses",
            (0..17)
                .map(|ordinal| format!("http://localhost/callback{ordinal}"))
                .collect(),
        ),
        (
            "repeated return address",
            vec![LOCAL_RETURN.into(), LOCAL_RETURN.into()],
        ),
        ("relative return address", vec!["/callback".into()]),
        (
            "unsupported return scheme",
            vec!["example-editor://callback".into()],
        ),
        (
            "non-local HTTP return address",
            vec!["http://maker.example/callback".into()],
        ),
        (
            "different loopback HTTP host",
            vec!["http://127.0.0.2/callback".into()],
        ),
        (
            "return address credentials",
            vec!["https://name@maker.example/callback".into()],
        ),
        (
            "return address fragment",
            vec!["http://127.0.0.1/callback#".into()],
        ),
    ] {
        let mut config = base.clone();
        config.applications.get_mut(EDITOR).unwrap().redirect_uris = Some(redirects);
        cases.push((case, config, "redirect_uris"));
    }
    cases
}

#[tokio::test]
async fn invalid_installed_registrations_are_refused_at_startup_and_reload() {
    let apps = installed_apps().await;
    let live = sign_in(&apps, EDITOR, None).await;
    let generation = apps.fixture.state.current().generation;
    for (case, mut candidate, field) in invalid_registrations(&apps.config) {
        stage_config(&apps, &candidate);
        let outcome = apps.fixture._broker.running().reload().await.unwrap();
        assert!(!outcome.is_success(), "{case}: {outcome:?}");
        assert!(
            outcome.message().unwrap().contains(field),
            "{case}: {outcome:?}"
        );
        assert_eq!(
            apps.fixture.state.current().generation,
            generation,
            "{case}"
        );

        // Attempt a real startup without competing for the running fixture's
        // state locks. A refusal must name the application setting in question.
        candidate.limits = test_limits();
        candidate.audit = None;
        let startup = TestBroker::try_start_with(TestBroker::config_builder(&candidate)).await;
        let error = match startup {
            Ok(broker) => {
                broker.stop().await;
                panic!("{case}: the Broker served an invalid application registration")
            }
            Err(error) => error,
        };
        let errors = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<ConfigError>())
            .unwrap_or_else(|| panic!("{case}: {error:#}"))
            .errors();
        assert!(
            errors.iter().any(|error| error.contains(field)),
            "{case}: {errors:?}"
        );
    }
    assert_eq!(apps.invoke(credential(&live)).await, StatusCode::OK);
    assert_eq!(apps.admin_access().await[0]["liveTokenCount"], 1);
    let pending = start(&apps, EDITOR, PORT_RETURN, &[]).await;
    assert_eq!(apps.inspect(&pending).await.0, StatusCode::OK);
}

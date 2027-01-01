//! Trusted-identity administration exercises real routing, authority and storage.
use super::audit_query::{AuditFixture, Backend, audit_fixture_with};
use super::*;
use agent_access_core::{
    BrokerTokenClass, PrincipalAccessPatchRequest, PrincipalRole, TrustedCallerConfig,
    TrustedCallerContextMode, TrustedCallerCredentialTransport,
};

const GATE: &str = "/v1/admin/principals/alice/identity-access";
const BINDINGS: &str = "/v1/admin/principals/alice/identity-bindings";
const TOKEN: &str = "/v1/admin/principals/alice/identity-token";
const CREATE: &str = r#"{"namespace":"Managed.Linux","username":"Alice+team@example.test"}"#;
const TOKEN_PATCH: &str = "admin.principals.identity_token.patch";
const BINDING_PATCH: &str = "admin.principals.identity_bindings.patch";

/// A path's `(enabled, readOnly, fence)` as a response or audit reports it.
fn path_settings(value: &Value, fence: &str) -> (bool, bool, i64) {
    (
        value["enabled"].as_bool().unwrap(),
        value["readOnly"].as_bool().unwrap(),
        value[fence].as_i64().unwrap(),
    )
}

/// The management records of `operation` in `phase`, in append order.
fn phase_records(fixture: &AuditFixture, operation: &str, phase: &str) -> Vec<Value> {
    fixture
        .records()
        .into_iter()
        .filter(|record| {
            record["action"] == operation && record["providerAudit"]["management"]["phase"] == phase
        })
        .collect()
}

fn targets(records: &[Value]) -> Vec<Value> {
    records
        .iter()
        .map(|record| record["providerAudit"]["management"]["target"].clone())
        .collect()
}

async fn fixture() -> AuditFixture {
    audit_fixture_with(Backend::Sqlite, |config, _| {
        // Reloading the caller configuration checks credential readiness.
        let token = temp_path("identity-management-fake-token");
        std::fs::write(&token, "synthetic-fake-service-token").unwrap();
        config
            .credentials
            .service
            .get_mut("fake")
            .unwrap()
            .token_ref = Some(format!("file:{}", token.display()));
        for (id, transport) in [
            (
                "direct",
                TrustedCallerCredentialTransport::AuthorizationUser,
            ),
            (
                "relay",
                TrustedCallerCredentialTransport::CallerAuthorization,
            ),
        ] {
            let path = temp_path(&format!("identity-management-{id}.secret"));
            std::fs::write(&path, format!("synthetic-caller-secret-{id}-0123456789")).unwrap();
            config.identity.trusted_callers.insert(
                id.into(),
                TrustedCallerConfig {
                    credential_ref: format!("file:{}", path.display()),
                    credential_transport: transport,
                    username_namespace: Some("Managed.Linux".into()),
                    context_mode: TrustedCallerContextMode::Fixed,
                    execution_context: Some("default".into()),
                    allowed_execution_contexts: None,
                    allow_forwarded_identity: false,
                    allow_access_key_resolution: false,
                    access_key_snapshot_types: Vec::new(),
                    allow_identity_token_resolution: false,
                },
            );
        }
    })
    .await
}

async fn admin(
    fixture: &AuditFixture,
    method: Method,
    path: &str,
    body: Option<&str>,
) -> (StatusCode, Value) {
    fixture
        .request(
            method,
            &fixture.admin,
            path,
            body,
            "identity-management-test",
        )
        .await
}

async fn auditor(fixture: &AuditFixture) -> String {
    let snapshot = fixture.state.current();
    let store = snapshot.runtime.managed_store().unwrap();
    store
        .patch_principal_access(
            PrincipalAccessPatchRequest {
                agent_token_issuance: None,
                principal_id: "carol".into(),
                role: Some(PrincipalRole::Auditor),
                self_service_enabled: None,
                actor: "admin".into(),
            },
            &agent_access_core::ConfiguredExecutionContexts::from_config(None).unwrap(),
        )
        .await
        .unwrap();
    store
        .issue_broker_token(
            snapshot.runtime.broker_token_hasher().unwrap(),
            agent_access_core::BrokerTokenIssueRequest {
                principal_id: "carol".into(),
                name: "identity audit".into(),
                token_class: BrokerTokenClass::Admin,
                scopes: json!({}),
                expires_at: None,
                created_by: "admin".into(),
            },
        )
        .await
        .unwrap()
        .token
}

#[tokio::test]
async fn identity_management_gate_is_independent_and_version_checked() {
    let fixture = fixture().await;
    let (status, gate) = admin(&fixture, Method::GET, GATE, None).await;
    assert_eq!(status, StatusCode::OK, "{gate}");
    assert_eq!(gate["result"]["paused"], false);
    assert_eq!(gate["result"]["version"], 1);
    assert!(gate["result"]["incarnation"].as_str().is_some());
    assert!(
        !fixture
            .state
            .current()
            .runtime
            .managed_store()
            .unwrap()
            .identity_token_metadata("alice")
            .await
            .unwrap()
            .configured
    );

    let (status, paused) = admin(
        &fixture,
        Method::PATCH,
        GATE,
        Some(r#"{"paused":true,"expectedVersion":1}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{paused}");
    assert_eq!(paused["result"]["paused"], true);
    assert_eq!(paused["result"]["version"], 2);
    assert_eq!(
        paused["result"]["incarnation"],
        gate["result"]["incarnation"]
    );
    let (status, stale) = admin(
        &fixture,
        Method::PATCH,
        GATE,
        Some(r#"{"paused":false,"expectedVersion":1}"#),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{stale}");
    assert_eq!(stale["reasonCode"], "identity_version_conflict");
    let (status, same) = admin(
        &fixture,
        Method::PATCH,
        GATE,
        Some(r#"{"paused":true,"expectedVersion":2}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{same}");
    assert_eq!(same["result"]["version"], 2);

    // Independent issued credentials and inventory deletion do not resume the gate.
    let (status, result) = fixture
        .request(
            Method::GET,
            &fixture.alice,
            "/v1/tokens",
            None,
            "paused-user-token",
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{result}");
    let (status, metadata) = admin(
        &fixture,
        Method::DELETE,
        "/v1/admin/principals/alice/identity-token",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{metadata}");
    assert!(metadata["result"].get("paused").is_none());
    let (_, gate) = admin(&fixture, Method::GET, GATE, None).await;
    assert_eq!(gate["result"]["paused"], true);
    assert_eq!(gate["result"]["version"], 2);
    for old_route in ["pause", "resume"] {
        let response = authed_json_request(
            fixture.app.clone(),
            Method::POST,
            &format!("/v1/admin/principals/alice/identity-token/{old_route}"),
            "removed-identity-route",
            "Authorization",
            format!("Bearer {}", fixture.admin),
            None,
        )
        .await;
        // Unregistered routes use the router's empty 404 response.
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }
    let records = fixture.records();
    let completed = records
        .iter()
        .filter(|record| {
            record["action"] == "admin.principals.identity_access.patch"
                && record["providerAudit"]["management"]["phase"] == "success"
        })
        .collect::<Vec<_>>();
    assert_eq!(completed.len(), 2);
    assert!(
        records
            .iter()
            .all(|record| record["action"] != "admin.principals.identity_access.inspect")
    );
}

#[tokio::test]
async fn identity_management_binding_cas_ownership_and_namespace_availability() {
    let fixture = fixture().await;
    let (status, created) = admin(&fixture, Method::POST, BINDINGS, Some(CREATE)).await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let binding = created["result"]["bindingId"].as_str().unwrap();
    assert!(uuid::Uuid::parse_str(binding).is_ok());
    assert_eq!(created["result"]["version"], 1);
    assert_eq!(created["result"]["namespaceAvailable"], true);
    assert_eq!(created["result"]["username"], "Alice+team@example.test");
    let path = format!("{BINDINGS}/{binding}");
    let (status, _) = admin(
        &fixture,
        Method::PATCH,
        &path,
        Some(r#"{"enabled":false,"expectedVersion":1}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, duplicate) = admin(
        &fixture,
        Method::POST,
        "/v1/admin/principals/bob/identity-bindings",
        Some(CREATE),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{duplicate}");
    assert_eq!(duplicate["reasonCode"], "identity_binding_conflict");
    assert!(!duplicate.to_string().contains("Alice+team"));
    for method in [Method::PATCH, Method::DELETE] {
        let wrong_owner = format!(
            "/v1/admin/principals/bob/identity-bindings/{binding}{}",
            if method == Method::DELETE {
                "?expectedVersion=2"
            } else {
                ""
            }
        );
        let body = (method == Method::PATCH).then_some(r#"{"enabled":true,"expectedVersion":2}"#);
        let (status, denied) = admin(&fixture, method, &wrong_owner, body).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{denied}");
        assert_eq!(denied["reasonCode"], "identity_binding_not_found");
    }
    let (status, stale) = admin(
        &fixture,
        Method::DELETE,
        &format!("{path}?expectedVersion=1"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{stale}");
    assert_eq!(stale["reasonCode"], "identity_version_conflict");
    let (_, listed) = admin(&fixture, Method::GET, BINDINGS, None).await;
    assert_eq!(
        listed["result"]["configuredNamespaces"],
        json!([{"namespace":"Managed.Linux","credentialTransports":["authorization_user","caller_authorization"]}])
    );
    assert_eq!(listed["result"]["bindings"][0]["enabled"], false);

    // Removing caller configuration retains the binding but makes it unavailable.
    let configured = fixture.state.current().runtime.config().clone();
    let mut config = configured.clone();
    config.identity.trusted_callers.clear();
    fixture.broker.reload_config(&config).await;
    let response = authed_json_request(
        fixture.app.clone(),
        Method::GET,
        BINDINGS,
        "namespace-unavailable",
        "Authorization",
        format!("Bearer {}", fixture.admin),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let unavailable = response_json(response).await;
    assert_eq!(unavailable["result"]["configuredNamespaces"], json!([]));
    assert_eq!(
        unavailable["result"]["bindings"][0]["namespaceAvailable"],
        false
    );
    fixture.broker.reload_config(&configured).await;

    let (status, deleted) = admin(
        &fixture,
        Method::DELETE,
        &format!("{path}?expectedVersion=2"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{deleted}");
    assert_eq!(deleted["result"]["deleted"], true);
    let (_, replacement) = admin(&fixture, Method::POST, BINDINGS, Some(CREATE)).await;
    assert_ne!(replacement["result"]["bindingId"], binding);
    assert_eq!(replacement["result"]["version"], 1);
    // The binding creations carried the username.
    require_audit_action(
        fixture.audit_path.as_deref().unwrap(),
        "broker",
        "admin.principals.identity_bindings.create",
    );
    let audits = serde_json::to_string(&fixture.records()).unwrap();
    assert!(!audits.contains("Alice+team@example.test"));
    assert!(!audits.contains("synthetic-caller-secret"));
}

#[tokio::test]
async fn identity_management_admin_read_allows_auditors_and_rejects_invalid_writes() {
    let fixture = fixture().await;
    let token = auditor(&fixture).await;
    for path in [GATE, BINDINGS] {
        let (status, body) = fixture
            .request(Method::GET, &token, path, None, "auditor-identity-read")
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(!body.to_string().contains("synthetic-caller-secret"));
        assert!(!body.to_string().contains("credentialRef"));
    }
    let (_, binding) = admin(&fixture, Method::POST, BINDINGS, Some(CREATE)).await;
    let binding = format!(
        "{BINDINGS}/{}",
        binding["result"]["bindingId"].as_str().unwrap()
    );
    let (status, inventory) = fixture
        .request(Method::GET, &token, TOKEN, None, "auditor-token-read")
        .await;
    assert_eq!(status, StatusCode::OK, "{inventory}");
    for (method, path, body) in [
        (
            Method::PATCH,
            GATE,
            r#"{"paused":true,"expectedVersion":1}"#,
        ),
        (Method::POST, BINDINGS, CREATE),
        (
            Method::PATCH,
            binding.as_str(),
            r#"{"readOnly":true,"expectedVersion":1}"#,
        ),
        (
            Method::PATCH,
            TOKEN,
            r#"{"readOnly":true,"expectedRevision":1}"#,
        ),
    ] {
        for (token, reason) in [
            (&token, "management_denied"),
            (&fixture.alice, "broker_token_class_denied"),
        ] {
            let (status, denied) = fixture
                .request(
                    method.clone(),
                    token,
                    path,
                    Some(body),
                    "identity-write-denied",
                )
                .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{denied}");
            assert_eq!(denied["reasonCode"], reason);
        }
    }
    for body in [
        r#"{"paused":true}"#,
        r#"{"paused":true,"expectedVersion":0}"#,
        r#"{"paused":true,"expectedVersion":1,"principalId":"admin"}"#,
        r#"{"paused":true,"expectedVersion":1,"expectedVersion":2}"#,
        r#"[true,1]"#,
    ] {
        let (status, error) = admin(&fixture, Method::PATCH, GATE, Some(body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    }
    for body in [
        r#"{"namespace":"absent","username":"valid"}"#,
        r#"{"namespace":"Managed.Linux","username":"bad,subject"}"#,
        r#"{"namespace":"Managed.Linux","username":" valid"}"#,
        r#"{"namespace":"Managed.Linux","username":"valid","bindingId":"chosen"}"#,
        r#"["Managed.Linux","valid"]"#,
    ] {
        let (status, error) = admin(&fixture, Method::POST, BINDINGS, Some(body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
        assert!(!error.to_string().contains("bad,subject"));
    }
    for path in ["identity-access", "identity-bindings"] {
        let (status, _) = admin(
            &fixture,
            Method::GET,
            &format!("/v1/admin/principals/unknown/{path}"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
    let path = binding;
    for query in [
        "",
        "?expectedVersion=0",
        "?expectedVersion=1&expectedVersion=1",
        "?expectedVersion=1&extra=x",
    ] {
        let (status, error) =
            admin(&fixture, Method::DELETE, &format!("{path}{query}"), None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    }
    let (_, listed) = admin(&fixture, Method::GET, BINDINGS, None).await;
    assert_eq!(listed["result"]["bindings"].as_array().unwrap().len(), 1);
    // Neither refused PATCH changed a setting.
    assert_eq!(
        path_settings(&listed["result"]["bindings"][0], "version"),
        (true, false, 1)
    );
    let (_, inventory) = admin(&fixture, Method::GET, TOKEN, None).await;
    assert_eq!(
        path_settings(&inventory["result"], "revision"),
        (true, false, 1)
    );
}

#[tokio::test]
async fn identity_management_audit_outage_allows_regular_mutations() {
    let fixture = fixture().await;
    let blocker = rusqlite::Connection::open(fixture.audit_path.as_ref().unwrap()).unwrap();
    blocker.execute_batch("BEGIN IMMEDIATE").unwrap();
    let (status, read) = admin(&fixture, Method::GET, GATE, None).await;
    assert_eq!(status, StatusCode::OK, "{read}");
    let (status, response) = admin(
        &fixture,
        Method::PATCH,
        GATE,
        Some(r#"{"paused":true,"expectedVersion":1}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(response["result"]["paused"], true);
    let gate = fixture
        .state
        .current()
        .runtime
        .managed_store()
        .unwrap()
        .identity_access("alice")
        .await
        .unwrap();
    assert!(gate.paused);
    assert_eq!(gate.version, 2);
    let (status, response) = admin(
        &fixture,
        Method::PATCH,
        TOKEN,
        Some(r#"{"readOnly":true,"expectedRevision":1}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(response["result"]["readOnly"], true);
    let inventory = fixture
        .state
        .current()
        .runtime
        .managed_store()
        .unwrap()
        .identity_token_metadata("alice")
        .await
        .unwrap();
    assert!(inventory.read_only);
    assert_eq!(inventory.revision, 2);
    blocker.execute_batch("ROLLBACK").unwrap();
}

#[tokio::test]
async fn a_stalled_reveal_withholds_the_token_while_an_ordinary_write_can_commit() {
    let fixture = fixture().await;
    let runtime = fixture.broker.runtime();
    let secret = "00000000-0000-4000-8000-00000000c0de";
    runtime
        .managed_store()
        .unwrap()
        .set_identity_token("alice", secret, runtime.credential_key_ring().unwrap())
        .await
        .unwrap();
    runtime.flush_audit_for_tests().await;
    let blocker = rusqlite::Connection::open(fixture.audit_path.as_ref().unwrap()).unwrap();
    blocker.execute_batch("BEGIN IMMEDIATE").unwrap();
    let reveal = tokio::spawn(authed_json_request(
        fixture.app.clone(),
        Method::POST,
        format!("{TOKEN}/reveal"),
        "blocked-reveal",
        "Authorization",
        format!("Bearer {}", fixture.admin),
        None,
    ));
    tokio::time::timeout(Duration::from_secs(3), async {
        let mut poll = tokio::time::interval(Duration::from_millis(5));
        while runtime.audit_delivery_status()["pending"] == 0 {
            assert!(
                !reveal.is_finished(),
                "the reveal should wait for confirmation"
            );
            poll.tick().await;
        }
        let (status, updated) = admin(
            &fixture,
            Method::PATCH,
            GATE,
            Some(r#"{"paused":true,"expectedVersion":1}"#),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(updated["result"]["version"], 2);
        assert_eq!(updated["result"]["paused"], true);
        let response = reveal.await.unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers()["cache-control"], "no-store");
        let body = response_json(response).await;
        assert_eq!(body["reasonCode"], "audit_unavailable");
        assert!(body.get("result").is_none());
        assert!(!body.to_string().contains(secret));
    })
    .await
    .expect("the ordinary mutation and bounded reveal must finish while SQLite remains locked");
    blocker.execute_batch("ROLLBACK").unwrap();
    let records = fixture.records();
    assert!(!serde_json::to_string(&records).unwrap().contains(secret));
    let reveal_events = records
        .iter()
        .filter(|record| record["agentRequestId"] == "blocked-reveal")
        .collect::<Vec<_>>();
    assert_eq!(
        reveal_events
            .iter()
            .filter(|record| record["reasonCode"] == "audit_unavailable")
            .count(),
        1
    );
    assert!(
        reveal_events
            .iter()
            .all(|record| record["decision"] == "deny"
                || record["providerAudit"]["management"]["phase"] == "preflight")
    );
    assert_eq!(
        phase_records(
            &fixture,
            "admin.principals.identity_access.patch",
            "success"
        )
        .len(),
        1
    );
}

#[tokio::test]
async fn identity_token_reveal_requires_a_recorded_attempt_before_disclosure() {
    const ACTION: &str = "admin.principals.identity_token.reveal";
    let fixture = fixture().await;
    let secret = "00000000-0000-4000-8000-00000000c0de";
    let (status, _) = admin(
        &fixture,
        Method::PUT,
        TOKEN,
        Some(&json!({"token": secret}).to_string()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let audit = rusqlite::Connection::open(fixture.audit_path.as_ref().unwrap()).unwrap();
    audit.execute_batch(&format!("CREATE TRIGGER refuse_reveal BEFORE INSERT ON audit_events WHEN NEW.action = '{ACTION}' AND NEW.phase = 'preflight' BEGIN SELECT RAISE(ABORT, 'private-reveal-failure'); END;")).unwrap();
    let reveal = format!("{TOKEN}/reveal");
    let (status, response) = admin(&fixture, Method::POST, &reveal, None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response["reasonCode"], "audit_unavailable");
    assert!(response.get("result").is_none());
    assert!(!response.to_string().contains(secret));
    assert!(!response.to_string().contains("private-reveal-failure"));
    let failures = fixture
        .records()
        .into_iter()
        .filter(|record| record["action"] == ACTION)
        .collect::<Vec<_>>();
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0]["reasonCode"], "audit_unavailable");
    assert_eq!(failures[0]["decision"], "deny");
    assert_eq!(failures[0]["brokerRequestId"], response["brokerRequestId"]);

    audit.execute_batch("DROP TRIGGER refuse_reveal").unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut poll = tokio::time::interval(Duration::from_millis(10));
        while fixture.broker.runtime().audit_delivery_status()["healthy"].as_bool() != Some(true) {
            poll.tick().await;
        }
    })
    .await
    .expect("audit delivery should recover without a request");
    let (status, response) = admin(&fixture, Method::POST, &reveal, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(response["result"]["token"] == secret);
    let attempts = phase_records(&fixture, ACTION, "preflight");
    assert_eq!(attempts.len(), 1);
    assert_eq!(attempts[0]["brokerRequestId"], response["brokerRequestId"]);
    assert_eq!(
        fixture
            .records()
            .iter()
            .filter(|record| record["action"] == ACTION)
            .count(),
        2
    );
    let records = serde_json::to_string(&fixture.records()).unwrap();
    assert!(!records.contains(secret));
    assert!(!records.contains("private-reveal-failure"));
}

#[tokio::test]
async fn identity_token_reveal_allows_an_authorized_admin_without_an_audit_destination() {
    let fixture = super::audit_query::audit_fixture(Backend::Disabled).await;
    let secret = "00000000-0000-4000-8000-00000000c0de";
    let (status, _) = admin(
        &fixture,
        Method::PUT,
        TOKEN,
        Some(&json!({"token": secret}).to_string()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, response) = admin(&fixture, Method::POST, &format!("{TOKEN}/reveal"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(response["result"]["token"] == secret);
    assert!(fixture.broker.runtime().audit_delivery_status().is_null());

    // Signal writer retirement independently of managed admission. A reveal
    // already authorized without an audit destination has nothing to await.
    fixture.broker.runtime().park_audit();
    let (status, response) = admin(&fixture, Method::POST, &format!("{TOKEN}/reveal"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(response["result"]["token"] == secret);
}

#[tokio::test]
async fn identity_management_browser_mutations_require_csrf_and_preserve_sign_in() {
    let fixture = browser_rate_fixture(test_limits()).await;
    fixture
        .state
        .current()
        .runtime
        .managed_store()
        .unwrap()
        .patch_principal_access(
            PrincipalAccessPatchRequest {
                agent_token_issuance: None,
                principal_id: "alice".into(),
                role: Some(PrincipalRole::Admin),
                self_service_enabled: None,
                actor: "admin".into(),
            },
            &agent_access_core::ConfiguredExecutionContexts::from_config(None).unwrap(),
        )
        .await
        .unwrap();
    let inventory = async || {
        fixture
            .state
            .current()
            .runtime
            .managed_store()
            .unwrap()
            .identity_token_metadata("alice")
            .await
            .unwrap()
    };
    let revision = inventory().await.revision;
    let token_body = json!({"readOnly":true,"expectedRevision":revision}).to_string();
    for ((uri, body), (csrf, expected)) in [
        (GATE, r#"{"paused":true,"expectedVersion":1}"#.to_owned()),
        (TOKEN, token_body),
    ]
    .into_iter()
    .flat_map(|route| {
        [
            (route.clone(), (None, StatusCode::FORBIDDEN)),
            (route, (Some(fixture.csrf.as_str()), StatusCode::OK)),
        ]
    }) {
        let mut request = Request::builder()
            .method(Method::PATCH)
            .uri(uri)
            .extension(ConnectInfo(
                "127.0.0.1:43100".parse::<SocketAddr>().unwrap(),
            ))
            .header(REQUEST_ID_HEADER, "identity-browser-csrf")
            .header("Cookie", &fixture.cookie)
            .header("Host", "localhost")
            .header("Origin", "http://localhost")
            .header("Content-Type", "application/json");
        if let Some(csrf) = csrf {
            request = request.header("X-Agent-Access-CSRF", csrf);
        }
        let response = fixture
            .app
            .clone()
            .oneshot(request.body(Body::from(body)).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let body = response_json(response).await;
        assert_eq!(status, expected, "{uri}: {body}");
        if csrf.is_none() {
            assert_eq!(body["reasonCode"], "csrf_invalid");
        }
    }
    let inventory = inventory().await;
    assert!(inventory.read_only);
    assert_eq!(inventory.revision, revision + 1);
    let (status, session) = super::management_read_audit::cookie_get(
        fixture.app.clone(),
        fixture.cookie,
        fixture.csrf,
        "/v1/auth/session",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{session}");
    assert_eq!(session["result"]["authenticated"], true);
}

#[tokio::test]
async fn identity_management_browser_reads_need_no_csrf() {
    let fixture = browser_rate_fixture(test_limits()).await;
    fixture
        .state
        .current()
        .runtime
        .managed_store()
        .unwrap()
        .patch_principal_access(
            PrincipalAccessPatchRequest {
                agent_token_issuance: None,
                principal_id: "alice".into(),
                role: Some(PrincipalRole::Admin),
                self_service_enabled: None,
                actor: "admin".into(),
            },
            &agent_access_core::ConfiguredExecutionContexts::from_config(None).unwrap(),
        )
        .await
        .unwrap();
    let request = |method: Method, uri: &str, body: Option<&str>, csrf: Option<&str>| {
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .extension(ConnectInfo(
                "127.0.0.1:43100".parse::<SocketAddr>().unwrap(),
            ))
            .header(REQUEST_ID_HEADER, "identity-browser-read")
            .header("Cookie", &fixture.cookie)
            .header("Host", "localhost")
            .header("Origin", "http://localhost")
            .header("Content-Type", "application/json");
        if let Some(csrf) = csrf {
            request = request.header("X-Agent-Access-CSRF", csrf);
        }
        let request = request
            .body(body.map_or_else(Body::empty, |body| Body::from(body.to_owned())))
            .unwrap();
        let app = fixture.app.clone();
        async move {
            let response = app.oneshot(request).await.unwrap();
            (response.status(), response_json(response).await)
        }
    };
    for (uri, operation) in [
        (GATE, "admin.principals.identity_access.inspect"),
        (BINDINGS, "admin.principals.identity_bindings.list"),
        (TOKEN, "admin.principals.identity_token.inspect"),
    ] {
        let (status, body) = request(Method::GET, uri, None, None).await;
        assert_eq!(status, StatusCode::OK, "{uri}: {body}");
        assert_eq!(body["operation"], operation, "{uri}: {body}");
    }

    // Writes and reveal on the same routes still need the header.
    for (method, uri, body) in [
        (
            Method::PATCH,
            GATE,
            r#"{"paused":true,"expectedVersion":1}"#,
        ),
        (Method::POST, BINDINGS, CREATE),
        (
            Method::POST,
            "/v1/admin/principals/alice/identity-token/generate",
            "{}",
        ),
        (
            Method::POST,
            "/v1/admin/principals/alice/identity-token/reveal",
            "{}",
        ),
    ] {
        let (status, response) = request(method.clone(), uri, Some(body), None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri}: {response}");
        assert_eq!(response["reasonCode"], "csrf_invalid", "{method} {uri}");
    }
    let (status, body) = request(
        Method::PATCH,
        GATE,
        Some(r#"{"paused":true,"expectedVersion":1}"#),
        Some(&fixture.csrf),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn identity_management_committed_write_keeps_success_when_completion_audit_fails() {
    let fixture = fixture().await;
    let mutation_guard = fixture.state.policy_mutation_lock.lock().await;
    let app = fixture.app.clone();
    let token = fixture.admin.clone();
    let writer = tokio::spawn(async move {
        authed_json_request(
            app,
            Method::PATCH,
            GATE,
            "completion-failure",
            "Authorization",
            format!("Bearer {token}"),
            Some(r#"{"paused":true,"expectedVersion":1}"#),
        )
        .await
    });
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if fixture.records().iter().any(|record| {
                record["agentRequestId"] == "completion-failure"
                    && record["providerAudit"]["management"]["phase"] == "preflight"
            }) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("audit preflight should be queued before the blocked write");
    let audit_blocker = rusqlite::Connection::open(fixture.audit_path.as_ref().unwrap()).unwrap();
    audit_blocker.execute_batch("CREATE TRIGGER refuse_completion BEFORE INSERT ON audit_events WHEN NEW.phase = 'success' BEGIN SELECT RAISE(ABORT, 'private-completion-failure'); END;").unwrap();
    drop(mutation_guard);
    let response = writer.await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response_json(response).await["result"]["paused"], true);
    assert_eq!(
        fixture
            .records()
            .iter()
            .filter(|record| record["agentRequestId"] == "completion-failure")
            .count(),
        1
    );
    assert!(
        fixture
            .state
            .current()
            .runtime
            .managed_store()
            .unwrap()
            .identity_access("alice")
            .await
            .unwrap()
            .paused
    );
}

#[tokio::test]
async fn identity_management_binding_settings_patch_is_partial_and_audits_transaction_state() {
    let fixture = fixture().await;
    let (status, created) = admin(
        &fixture,
        Method::POST,
        BINDINGS,
        Some(
            r#"{"namespace":"Managed.Linux","username":"Alice+team@example.test","readOnly":true}"#,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    assert_eq!(
        path_settings(&created["result"], "version"),
        (true, true, 1)
    );
    let binding = created["result"]["bindingId"].as_str().unwrap().to_owned();
    let path = format!("{BINDINGS}/{binding}");
    for (body, expected) in [
        (
            r#"{"readOnly":false,"expectedVersion":1}"#,
            (true, false, 2),
        ),
        (
            r#"{"enabled":false,"expectedVersion":2}"#,
            (false, false, 3),
        ),
        (
            r#"{"enabled":true,"readOnly":true,"expectedVersion":3}"#,
            (true, true, 4),
        ),
        // Repeating current values writes nothing and keeps the version.
        (
            r#"{"enabled":true,"readOnly":true,"expectedVersion":4}"#,
            (true, true, 4),
        ),
        (r#"{"readOnly":true,"expectedVersion":4}"#, (true, true, 4)),
    ] {
        let (status, patched) = admin(&fixture, Method::PATCH, &path, Some(body)).await;
        assert_eq!(status, StatusCode::OK, "{body}: {patched}");
        let result = &patched["result"];
        assert_eq!(path_settings(result, "version"), expected, "{body}");
        assert_eq!(result["bindingId"], binding.as_str());
        assert_eq!(result["username"], "Alice+team@example.test");
        assert_eq!(result["namespaceAvailable"], true);
        assert_eq!(result["updatedBy"], "admin");
    }
    let (_, listed) = admin(&fixture, Method::GET, BINDINGS, None).await;
    assert_eq!(
        path_settings(&listed["result"]["bindings"][0], "version"),
        (true, true, 4)
    );
    // An omitted readOnly creates a full-access binding.
    let (status, second) = admin(
        &fixture,
        Method::POST,
        BINDINGS,
        Some(r#"{"namespace":"Managed.Linux","username":"second"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{second}");
    assert_eq!(
        path_settings(&second["result"], "version"),
        (true, false, 1)
    );
    let (status, _) = admin(
        &fixture,
        Method::DELETE,
        &format!("{path}?expectedVersion=4"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let settings = |enabled, read_only, version| json!({"enabled": enabled, "readOnly": read_only, "version": version});
    let preflights = targets(&phase_records(&fixture, BINDING_PATCH, "preflight"));
    assert_eq!(preflights.len(), 5);
    assert!(
        preflights
            .iter()
            .all(|target| *target == json!({"principal":"alice","bindingId":binding}))
    );
    let completed = targets(&phase_records(&fixture, BINDING_PATCH, "success"));
    let transitions = [
        ((true, true, 1), (true, false, 2)),
        ((true, false, 2), (false, false, 3)),
        ((false, false, 3), (true, true, 4)),
        ((true, true, 4), (true, true, 4)),
        ((true, true, 4), (true, true, 4)),
    ];
    assert_eq!(completed.len(), transitions.len());
    for (target, (before, after)) in completed.iter().zip(transitions) {
        assert_eq!(
            *target,
            json!({"principal":"alice","bindingId":binding,"namespace":"Managed.Linux",
                "before":settings(before.0, before.1, before.2),
                "after":settings(after.0, after.1, after.2)})
        );
    }
    let created = targets(&phase_records(
        &fixture,
        "admin.principals.identity_bindings.create",
        "success",
    ));
    assert_eq!(created[0]["before"], Value::Null);
    assert_eq!(created[0]["after"], settings(true, true, 1));
    assert_eq!(created[1]["after"], settings(true, false, 1));
    let deleted = targets(&phase_records(
        &fixture,
        "admin.principals.identity_bindings.delete",
        "success",
    ));
    assert_eq!(deleted[0]["before"], settings(true, true, 4));
    assert_eq!(deleted[0]["after"], Value::Null);
    let audits = serde_json::to_string(&fixture.records()).unwrap();
    assert!(!audits.contains("Alice+team@example.test"));
}

#[tokio::test]
async fn identity_management_settings_patches_reject_invalid_and_stale_requests() {
    let fixture = fixture().await;
    let (_, created) = admin(&fixture, Method::POST, BINDINGS, Some(CREATE)).await;
    let binding = format!(
        "{BINDINGS}/{}",
        created["result"]["bindingId"].as_str().unwrap()
    );
    for (path, fence, other) in [
        (binding.as_str(), "expectedVersion", "expectedRevision"),
        (TOKEN, "expectedRevision", "expectedVersion"),
    ] {
        for body in [
            String::new(),
            "{}".to_owned(),
            "[true,1]".to_owned(),
            format!(r#"{{"{fence}":1}}"#),
            format!(r#"{{"enabled":null,"{fence}":1}}"#),
            format!(r#"{{"readOnly":null,"{fence}":1}}"#),
            format!(r#"{{"readOnly":"true","{fence}":1}}"#),
            r#"{"enabled":true}"#.to_owned(),
            format!(r#"{{"enabled":true,"{fence}":0}}"#),
            format!(r#"{{"readOnly":true,"{fence}":-1}}"#),
            format!(r#"{{"enabled":true,"{other}":1}}"#),
            format!(r#"{{"enabled":true,"{fence}":1,"username":"replacement"}}"#),
            format!(r#"{{"readOnly":true,"readOnly":false,"{fence}":1}}"#),
        ] {
            let (status, error) = admin(&fixture, Method::PATCH, path, Some(&body)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{path} {body}: {error}");
            assert_eq!(error["reasonCode"], "input_invalid", "{path} {body}");
        }
        let (status, stale) = admin(
            &fixture,
            Method::PATCH,
            path,
            Some(&format!(r#"{{"readOnly":true,"{fence}":2}}"#)),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{path}: {stale}");
        assert_eq!(stale["reasonCode"], "identity_version_conflict");
    }
    // Unknown principals and non-human principals are refused.
    let (status, missing) = admin(
        &fixture,
        Method::PATCH,
        "/v1/admin/principals/unknown/identity-token",
        Some(r#"{"readOnly":true,"expectedRevision":1}"#),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{missing}");
    assert_eq!(missing["reasonCode"], "principal_not_found");
    let (status, created) = admin(
        &fixture,
        Method::POST,
        "/v1/admin/principals",
        Some(r#"{"principalId":"robot","kind":"service_account"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let (status, refused) = admin(
        &fixture,
        Method::PATCH,
        "/v1/admin/principals/robot/identity-token",
        Some(r#"{"enabled":false,"expectedRevision":1}"#),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
    assert_eq!(refused["reasonCode"], "input_invalid");
    // Nothing changed: no completion was audited and both fences stand.
    for operation in [BINDING_PATCH, TOKEN_PATCH] {
        assert!(phase_records(&fixture, operation, "success").is_empty());
    }
    let (_, listed) = admin(&fixture, Method::GET, BINDINGS, None).await;
    assert_eq!(
        path_settings(&listed["result"]["bindings"][0], "version"),
        (true, false, 1)
    );
    let (_, inventory) = admin(&fixture, Method::GET, TOKEN, None).await;
    assert_eq!(
        path_settings(&inventory["result"], "revision"),
        (true, false, 1)
    );
}

#[tokio::test]
async fn identity_management_token_settings_patch_keeps_the_secret_lifecycle_independent() {
    let fixture = fixture().await;
    let (status, inventory) = admin(&fixture, Method::GET, TOKEN, None).await;
    assert_eq!(status, StatusCode::OK, "{inventory}");
    assert_eq!(inventory["result"]["configured"], false);
    assert_eq!(
        path_settings(&inventory["result"], "revision"),
        (true, false, 1)
    );
    // Settings apply to the not-configured row before any secret exists.
    for (body, expected) in [
        (r#"{"readOnly":true,"expectedRevision":1}"#, (true, true, 2)),
        (r#"{"readOnly":true,"expectedRevision":2}"#, (true, true, 2)),
        (
            r#"{"enabled":false,"expectedRevision":2}"#,
            (false, true, 3),
        ),
    ] {
        let (status, patched) = admin(&fixture, Method::PATCH, TOKEN, Some(body)).await;
        assert_eq!(status, StatusCode::OK, "{body}: {patched}");
        assert_eq!(path_settings(&patched["result"], "revision"), expected);
        assert_eq!(patched["result"]["configured"], false);
        assert_eq!(patched["result"]["principalId"], "alice");
        assert!(patched["result"].get("token").is_none());
        assert!(patched["result"].get("fingerprint").is_none());
    }
    // Generating, replacing and removing the secret keep both settings.
    let (status, generated) =
        admin(&fixture, Method::POST, &format!("{TOKEN}/generate"), None).await;
    assert_eq!(status, StatusCode::OK, "{generated}");
    assert_eq!(generated["result"]["configured"], true);
    assert_eq!(
        path_settings(&generated["result"], "revision"),
        (false, true, 4)
    );
    let (status, patched) = admin(
        &fixture,
        Method::PATCH,
        TOKEN,
        Some(r#"{"enabled":true,"readOnly":false,"expectedRevision":4}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{patched}");
    assert_eq!(patched["result"]["configured"], true);
    assert_eq!(
        path_settings(&patched["result"], "revision"),
        (true, false, 5)
    );
    let secret = "00000000-0000-4000-8000-00000000c0de";
    let (status, set) = admin(
        &fixture,
        Method::PUT,
        TOKEN,
        Some(&json!({"token": secret}).to_string()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{set}");
    assert_eq!(path_settings(&set["result"], "revision"), (true, false, 6));
    let (status, revealed) = admin(&fixture, Method::POST, &format!("{TOKEN}/reveal"), None).await;
    assert_eq!(status, StatusCode::OK, "{revealed}");
    assert_eq!(revealed["result"]["token"], secret);
    let (status, _) = admin(
        &fixture,
        Method::PATCH,
        TOKEN,
        Some(r#"{"readOnly":true,"expectedRevision":6}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    // A settings change never touches the secret.
    let (_, revealed) = admin(&fixture, Method::POST, &format!("{TOKEN}/reveal"), None).await;
    assert_eq!(revealed["result"]["token"], secret);
    let (status, removed) = admin(&fixture, Method::DELETE, TOKEN, None).await;
    assert_eq!(status, StatusCode::OK, "{removed}");
    assert_eq!(removed["result"]["configured"], false);
    assert_eq!(
        path_settings(&removed["result"], "revision"),
        (true, true, 8)
    );

    let settings = |enabled, read_only, revision| json!({"enabled": enabled, "readOnly": read_only, "revision": revision});
    let preflights = targets(&phase_records(&fixture, TOKEN_PATCH, "preflight"));
    assert_eq!(preflights.len(), 5);
    assert!(
        preflights
            .iter()
            .all(|target| *target == json!({"principal":"alice"}))
    );
    let completed = targets(&phase_records(&fixture, TOKEN_PATCH, "success"));
    let transitions = [
        ((true, false, 1), (true, true, 2)),
        ((true, true, 2), (true, true, 2)),
        ((true, true, 2), (false, true, 3)),
        ((false, true, 4), (true, false, 5)),
        ((true, false, 6), (true, true, 7)),
    ];
    assert_eq!(completed.len(), transitions.len());
    for (target, (before, after)) in completed.iter().zip(transitions) {
        assert_eq!(
            *target,
            json!({"principal":"alice",
                "before":settings(before.0, before.1, before.2),
                "after":settings(after.0, after.1, after.2)})
        );
    }
    for (operation, configured, after) in [
        ("generate", true, (false, true, 4)),
        ("set", true, (true, false, 6)),
        ("remove", false, (true, true, 8)),
    ] {
        let completed = targets(&phase_records(
            &fixture,
            &format!("admin.principals.identity_token.{operation}"),
            "success",
        ));
        assert_eq!(completed.len(), 1, "{operation}");
        assert_eq!(
            completed[0]["after"],
            json!({"configured": configured, "enabled": after.0, "readOnly": after.1, "revision": after.2}),
            "{operation}"
        );
    }
    let audits = serde_json::to_string(&fixture.records()).unwrap();
    assert!(!audits.contains(secret));
}

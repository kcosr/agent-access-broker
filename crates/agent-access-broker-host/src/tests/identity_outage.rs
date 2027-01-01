//! The same credential must work again when identity verification recovers.
use super::*;
use tokio_postgres::Client;

// Fail the required use stamp on guarded live lookups. A cached agent's
// best-effort stamp is separate from identity admission.
pub(crate) async fn fail_token_lookup(conn: &Client) {
    conn.batch_execute(
        "CREATE FUNCTION main.fail_token_lookup() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
            RAISE EXCEPTION 'private-token-lookup-failure' USING ERRCODE = '58000';
         END $$;
         CREATE TRIGGER fail_token_lookup BEFORE UPDATE OF last_used_at ON main.broker_tokens
         FOR EACH ROW EXECUTE FUNCTION main.fail_token_lookup();",
    )
    .await
    .unwrap();
}

pub(crate) async fn restore_token_lookup(conn: &Client) {
    conn.batch_execute("DROP TRIGGER fail_token_lookup ON main.broker_tokens; DROP FUNCTION main.fail_token_lookup();").await
        .unwrap();
}

// The domain fixture owns its lease and runs no automatic refresh worker.
// Publish a real snapshot, identify the first agent, and let a test make
// just that token require a fresh managed lookup at the intended boundary.
pub(super) async fn activate_agent_snapshot(fixture: &BrowserRateFixture) -> String {
    let runtime = fixture._broker.runtime();
    let store = runtime.managed_store().unwrap();
    let agent = store
        .resolve_broker_token(
            runtime.broker_token_hasher().unwrap(),
            &fixture.agent_tokens[0],
        )
        .await
        .unwrap();
    store.activate_request_snapshot().await;
    agent.token_id
}

pub(super) async fn require_live_recheck(fixture: &BrowserRateFixture, id: &str) {
    let store = fixture.database.store();
    store.pause_broker_token(id, "test").await.unwrap();
    store.resume_broker_token(id, "test").await.unwrap();
}

async fn unavailable(response: axum::response::Response) -> Value {
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(!response.headers().contains_key("set-cookie"));
    assert!(!response.headers().contains_key(WWW_AUTHENTICATE));
    let body = response_json(response).await;
    assert_eq!(body["reasonCode"], "identity_unavailable");
    assert!(body.get("result").is_none());
    assert!(!body.to_string().contains("private-token-lookup-failure"));
    body
}

#[tokio::test]
async fn bearer_outage_blocks_invocation_and_recovers_with_the_same_token() {
    let fixture = browser_rate_fixture(LimitsConfig {
        invocations: one_invocation_per_minute(),
        ..test_limits()
    })
    .await;
    let conn = fixture.database.store().pg_client().await;
    let token = &fixture.agent_tokens[0];
    let id = activate_agent_snapshot(&fixture).await;
    require_live_recheck(&fixture, &id).await;
    fail_token_lookup(&conn).await;
    let body = unavailable(fixture.token_invoke("outage", token).await).await;
    assert_eq!(body["service"], "broker");
    assert_eq!(body["action"], "request.admit");
    assert_eq!(body["decision"], "error");
    let records = require_audit_request(&fixture.audit_path, "outage", "fake", "echo");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["decision"], "error");
    assert_eq!(records[0]["reasonCode"], "identity_unavailable");
    assert_eq!(records[0]["brokerRequestId"], body["brokerRequestId"]);
    assert!(
        !records[0]
            .to_string()
            .contains("private-token-lookup-failure")
    );

    // Genuine denials still take precedence when the lookup can prove them.
    let unknown = fixture.token_invoke("absent", "aab_unknown").await;
    assert_eq!(unknown.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        response_json(unknown).await["reasonCode"],
        "broker_token_not_found"
    );

    restore_token_lookup(&conn).await;
    // The lookup failure did not spend the service's sole invocation.
    let response = fixture.token_invoke("recovered", token).await;
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn identity_outage_is_not_a_signed_out_session_or_a_credential_denial() {
    let fixture = browser_rate_fixture(test_limits()).await;
    let conn = fixture.database.store().pg_client().await;
    let id = activate_agent_snapshot(&fixture).await;
    require_live_recheck(&fixture, &id).await;
    fail_token_lookup(&conn).await;
    // Its sibling still has a valid snapshot. A broken display write
    // cannot turn this invocation into an authentication outage.
    let warm = fixture
        .token_invoke("warm-agent", &fixture.agent_tokens[1])
        .await;
    assert_eq!(warm.status(), StatusCode::OK);
    assert_eq!(response_json(warm).await["result"]["principal"], "alice");
    let probe = || fixture.browser_request(Method::GET, "/v1/auth/session", None);
    let response = probe().await;
    assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
    let session = unavailable(response).await;
    assert_eq!(session["ok"], false);
    assert_eq!(session["operation"], "auth.session");

    let change = unavailable(
        fixture
            .browser_request(
                Method::POST,
                "/v1/auth/local/password/change",
                Some(json!({"currentPassword":"alice-password", "newPassword":"must-not-change"})),
            )
            .await,
    )
    .await;
    let management = unavailable(
        fixture
            .browser_request(Method::GET, "/v1/tokens", None)
            .await,
    )
    .await;
    let bearer = unavailable(
        fixture
            .token_request(&fixture.management_token, "/v1/tokens")
            .await,
    )
    .await;
    let list = "/v1/spec/catalog?format=stdio-v1&op=list&outputSchemas=off";
    for uri in [
        "/v1/services",
        "/v1/spec/catalog",
        "/v1/services?summary=true",
        list,
        "/v1/spec/catalog?format=stdio-v1&op=resolve&outputSchemas=on&name=fake_echo",
        "/v1/spec/catalog?format=stdio-v1&op=describe&outputSchemas=off&targetService=fake&action=echo",
    ] {
        for response in [
            fixture.browser_request(Method::GET, uri, None).await,
            fixture.token_request(&fixture.agent_tokens[0], uri).await,
        ] {
            let body = unavailable(response).await;
            assert_eq!(body["action"], "request.admit");
            assert_eq!(body["decision"], "error");
        }
    }
    let records = read_audit_records(&fixture.audit_path);
    for body in [&session, &change, &management, &bearer] {
        let matches: Vec<_> = records
            .iter()
            .filter(|record| record["brokerRequestId"] == body["brokerRequestId"])
            .collect();
        assert_eq!(matches.len(), 1);
        let record = matches[0];
        assert_eq!(record["action"], body["operation"]);
        assert_eq!(record["principal"], "anonymous");
        assert_eq!(record["decision"], "deny");
        assert_eq!(record["reasonCode"], "identity_unavailable");
        assert!(!record.to_string().contains("private-token-lookup-failure"));
    }

    restore_token_lookup(&conn).await;
    let recovered = probe().await;
    assert_eq!(recovered.status(), StatusCode::OK);
    assert!(!recovered.headers().contains_key("set-cookie"));
    let result = response_json(recovered).await;
    assert_eq!(result["result"]["authenticated"], true);
    assert_eq!(result["result"]["csrfToken"], fixture.csrf);
    assert_eq!(
        fixture
            .token_request(&fixture.management_token, "/v1/tokens")
            .await
            .status(),
        StatusCode::OK
    );
    let recovered = fixture.token_request(&fixture.agent_tokens[0], list).await;
    assert_eq!(recovered.status(), StatusCode::OK);
    assert!(response_json(recovered).await["result"]["tools"].is_array());
}

#[tokio::test]
async fn session_lookup_outage_preserves_identity_errors_and_source_limits_despite_audit_failure() {
    // Login consumes one request, the two failed probes consume the rest.
    let fixture = browser_rate_fixture(LimitsConfig {
        auth_requests_per_source_per_minute: 3,
        ..test_limits()
    })
    .await;
    let conn = fixture.database.store().pg_client().await;
    conn.batch_execute("ALTER TABLE browser_sessions RENAME TO unavailable_sessions")
        .await
        .unwrap();
    let probe = || fixture.browser_request(Method::GET, "/v1/auth/session", None);
    unavailable(probe().await).await;
    fixture
        .state
        .current()
        .runtime
        .flush_audit_for_tests()
        .await;
    let audit = rusqlite::Connection::open(&fixture.audit_path).unwrap();
    audit
        .execute_batch(
            "CREATE TRIGGER fail_session_audit BEFORE INSERT ON audit_events
         WHEN NEW.action = 'auth.session' BEGIN SELECT RAISE(ABORT, 'audit failure'); END;",
        )
        .unwrap();
    let response = unavailable(probe().await).await;
    assert!(!response.to_string().contains("audit failure"));
    let failures = read_audit_records(&fixture.audit_path)
        .into_iter()
        .filter(|record| {
            record["action"] == "auth.session" && record["reasonCode"] == "identity_unavailable"
        })
        .count();
    assert_eq!(failures, 1);
    audit
        .execute_batch("DROP TRIGGER fail_session_audit")
        .unwrap();
    let response = probe().await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(!response.headers().contains_key("set-cookie"));
    assert_eq!(response_json(response).await["reasonCode"], "rate_limited");
    conn.batch_execute("ALTER TABLE unavailable_sessions RENAME TO browser_sessions")
        .await
        .unwrap();
    let recovered = probe().await;
    assert_eq!(recovered.status(), StatusCode::OK);
    assert_eq!(
        response_json(recovered).await["result"]["authenticated"],
        true
    );
}

#[tokio::test]
async fn warm_git_requests_coalesce_agent_and_personal_credential_use() {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let certs = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../agent-access-core/tests/fixtures/outbound-tls");
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![CertificateDer::from_pem_file(certs.join("leaf-a.pem")).unwrap()],
        PrivateKeyDer::from_pem_file(certs.join("leaf-a.key")).unwrap(),
    )
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("https://{}", listener.local_addr().unwrap());
    let fixture = test_gateway_router_with_config(false, &["repo.fetch"], |config| {
        config.network.outbound_tls = agent_access_core::OutboundTlsConfig {
            trust: agent_access_core::OutboundTlsTrustMode::Custom,
            ca_certificate: Some(certs.join("ca-a.pem")),
        };
        config.credentials.service.remove("gitlab_git");
        let gateway = config.gateways.get_mut("gitlab_git").unwrap();
        gateway.credential_modes = vec!["per_user".into()];
        gateway.upstream_base_url = origin.clone();
        gateway.allowed_upstream_hosts = vec![format!("{origin}/**")];
        use_token_connection(config, "git", "git-bearer-token", &["gitlab_git"]);
        config
            .policy
            .grants
            .iter_mut()
            .find(|g| g.service == "gitlab_git")
            .unwrap()
            .credential_mode = "per_user".into();
    })
    .await;
    let runtime = fixture._broker.runtime();
    let store = runtime.managed_store().unwrap();
    store
        .upsert_user_credential(
            runtime.credential_key_ring().unwrap(),
            CredentialWriteRequest {
                owner_principal_id: "gateway-user".into(),
                service: "git".into(),
                name: "default".into(),
                profile: "git-bearer-token".into(),
                credential_kind: "bearer_token".into(),
                secret: json!({"token":"synthetic-git-credential"}),
                metadata: json!({}),
                actor: "test".into(),
            },
            agent_access_core::CredentialManagementPurpose::Administrative,
        )
        .await
        .unwrap();
    store.activate_request_snapshot().await;
    let db = store.pg_client().await;
    let basic = format!(
        "Basic {}",
        BASE64.encode(format!("agent-access:{}", fixture.agent_token))
    );
    for id in ["warm-git-first", "warm-git-again"] {
        let upstream = async {
            let (socket, _) = listener.accept().await.unwrap();
            let mut stream = acceptor.accept(socket).await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                assert!(head.len() < 16_384);
                head.push(stream.read_u8().await.unwrap());
            }
            assert!(
                String::from_utf8_lossy(&head)
                    .contains("authorization: Bearer synthetic-git-credential")
            );
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/x-git-upload-pack-advertisement\r\nContent-Length: 4\r\nConnection: close\r\n\r\n0000").await.unwrap();
            stream.shutdown().await.unwrap();
        };
        let request = async {
            // Preclaimed tests bypass the managed listener. Establish
            // the per-request permit its router would have supplied.
            let permit = store.term().admit().unwrap();
            let response = permit
                .scope(gateway_get(
                    fixture.app.clone(),
                    "/sip/service.git/info/refs?service=git-upload-pack",
                    "git.example.test",
                    id,
                    Some(&basic),
                ))
                .await;
            assert_eq!(
                response.status(),
                StatusCode::OK,
                "{:?}",
                response.headers().get(REASON_CODE_HEADER)
            );
            let bytes = axum::body::to_bytes(response.into_body(), 4).await.unwrap();
            assert_eq!(&bytes[..], b"0000");
        };
        tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(request, upstream);
        })
        .await
        .unwrap();
    }
    // Neither invocation required a synchronous stamp. Start the same
    // maintenance task as a serving host and observe one shared commit.
    const USAGE: &str =
        "SELECT t.last_used_at IS NOT NULL, c.last_used_at IS NOT NULL, t.xmin=c.xmin
           FROM main.broker_tokens t CROSS JOIN main.credentials c";
    let read = async || {
        let row = db.query_one(USAGE, &[]).await.unwrap();
        (
            row.get::<_, bool>(0),
            row.get::<_, bool>(1),
            row.get::<_, bool>(2),
        )
    };
    let (token, credential, _) = read().await;
    assert_eq!((token, credential), (false, false));
    let stamps = async {
        loop {
            match read().await {
                (false, false, _) => tokio::time::sleep(Duration::from_millis(20)).await,
                (true, true, true) => break,
                other => panic!("unexpected usage commit {other:?}"),
            }
        }
    };
    tokio::select! {
        _ = store.maintain_request_snapshots() => panic!("maintenance stopped early"),
        done = tokio::time::timeout(Duration::from_secs(5), stamps) => done.unwrap(),
    }
}

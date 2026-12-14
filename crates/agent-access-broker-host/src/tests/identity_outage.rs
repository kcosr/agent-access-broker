//! The same credential must work again when identity verification recovers.
use super::*;
use tokio_postgres::Client;

// Fail a required step of token verification after the token and principal
// have been found. This leaves the audit store and unrelated writes usable.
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
    fail_token_lookup(&conn).await;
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
    for uri in ["/v1/services", "/v1/spec/catalog"] {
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
}

#[tokio::test]
async fn session_lookup_outage_respects_source_limits_and_mandatory_audit() {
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
    let audit = rusqlite::Connection::open(&fixture.audit_path).unwrap();
    audit
        .execute_batch(
            "CREATE TRIGGER fail_session_audit BEFORE INSERT ON audit_events
         WHEN NEW.action = 'auth.session' BEGIN SELECT RAISE(ABORT, 'audit failure'); END;",
        )
        .unwrap();
    let response = probe().await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(!response.headers().contains_key("set-cookie"));
    assert_eq!(
        response_json(response).await["reasonCode"],
        "audit_unavailable"
    );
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

//! Request bodies, and the documents a client hands back, are JSON objects:
//! the array of the same values in member order that serde's derived struct
//! reader also takes is refused, with each route's usual invalid-body answer.

use super::*;

/// Who sends a request.
#[derive(Clone, Copy)]
enum By {
    Admin,
    /// Alice's `user_manage` token.
    Alice,
    /// Alice's browser session, with the CSRF header.
    Browser,
    Nobody,
}

/// How a route refuses a body it cannot read: axum's `Json` rejection, or a
/// management `input_invalid` envelope with the route's body message.
#[derive(Clone, Copy, Debug)]
enum Refusal {
    Json,
    InputInvalid(&'static str),
}

async fn send(
    fixture: &BrowserRateFixture,
    by: By,
    method: Method,
    uri: &str,
    body: &Value,
) -> axum::response::Response {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .extension(ConnectInfo(
            "127.0.0.1:43140".parse::<SocketAddr>().unwrap(),
        ))
        .header(REQUEST_ID_HEADER, "positional-body")
        .header(CONTENT_TYPE, "application/json")
        .header("Host", "localhost")
        .header("Origin", "http://localhost");
    request = match by {
        By::Admin => request.header("X-Agent-Token", format!("Bearer {}", fixture.admin_token)),
        By::Alice => request.header(
            "X-Agent-Token",
            format!("Bearer {}", fixture.management_token),
        ),
        By::Browser => request
            .header("Cookie", &fixture.cookie)
            .header("X-Agent-Access-CSRF", &fixture.csrf),
        By::Nobody => request,
    };
    fixture
        .app
        .clone()
        .oneshot(request.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap()
}

#[tokio::test]
async fn every_converted_route_refuses_the_positional_array_form_of_its_body() {
    let fixture = browser_rate_fixture_with(test_limits(), |config| {
        config.policy = PolicyConfig {
            resources: vec![],
            resource_groups: vec![],
            authority: "managed".to_string(),
            default_decision: "deny".to_string(),
            grants: vec![],
        };
    })
    .await;
    let store = fixture
        .state
        .current()
        .runtime
        .managed_store()
        .unwrap()
        .clone();
    let state = async |store: &agent_access_core::ManagedStore| {
        json!({
            "tokens": store.list_broker_tokens_for_principal("alice").await.unwrap().len(),
            "rights": store.list_rights(None).await.unwrap().len(),
            "bindings": store.list_external_group_bindings(None).await.unwrap().len(),
            "credentials": store.list_credentials(None).await.unwrap().len(),
            "grants": store.policy_grants().await.unwrap().len(),
            "logins": store.list_login_methods("alice").await.unwrap(),
        })
    };
    let before = state(&store).await;
    let uuid = "11111111-1111-4111-8111-111111111111";
    let alice = "/v1/admin/principals/alice";
    let token = json!([
        "positional",
        null,
        null,
        true,
        true,
        null,
        ["default"],
        null
    ]);
    let restricted = json!({"name": "nested", "never": true, "readOnly": true,
        "allowedServices": ["fake"], "allowedExecutionContexts": ["default"],
        "serviceRestrictions": {"fake": [["read"]]}});
    let grant = json!({"subjects": ["user:alice"], "executionContexts": ["default"],
        "service": "fake", "actions": ["read"], "resources": [[], []],
        "credentialMode": "service"});
    let access = json!({"service": "fake", "credentialMode": "service", "actions": ["read"],
        "executionContexts": ["default"], "resources": [[], []]});
    let cases: Vec<(By, Method, String, Value, Refusal)> = vec![
        (
            By::Nobody,
            Method::POST,
            "/v1/auth/local/login".into(),
            json!(["alice", "alice-password", null]),
            Refusal::Json,
        ),
        (
            By::Browser,
            Method::POST,
            "/v1/auth/local/password/change".into(),
            json!(["alice-password", "positional-password"]),
            Refusal::Json,
        ),
        (
            By::Admin,
            Method::POST,
            "/v1/admin/groups/team/external-group-bindings".into(),
            json!([uuid]),
            Refusal::Json,
        ),
        (
            By::Admin,
            Method::PATCH,
            format!("/v1/admin/groups/team/external-group-bindings/{uuid}"),
            json!(["disabled"]),
            Refusal::Json,
        ),
        (
            By::Admin,
            Method::PUT,
            format!("{alice}/login-methods/oidc/microsoft"),
            json!([uuid]),
            Refusal::Json,
        ),
        (
            By::Admin,
            Method::PUT,
            format!("{alice}/login-methods/local-password"),
            json!(["positional-password", false]),
            Refusal::Json,
        ),
        (
            By::Admin,
            Method::POST,
            format!("{alice}/login-methods/local-password/enable"),
            json!(["positional-password", false, true]),
            Refusal::Json,
        ),
        (
            By::Admin,
            Method::PATCH,
            format!("{alice}/login-methods/oidc/microsoft/enrollment"),
            json!([uuid, 1, "alice@example.com"]),
            Refusal::Json,
        ),
        (
            By::Admin,
            Method::PUT,
            format!("{alice}/identity-token"),
            json!(["positional-identity-token"]),
            Refusal::Json,
        ),
        (
            By::Admin,
            Method::POST,
            "/v1/admin/rights".into(),
            json!(["alice", "credential.manage", null, null, null, null, null]),
            Refusal::Json,
        ),
        (
            By::Admin,
            Method::POST,
            format!("{alice}/tokens"),
            json!(["positional", "user_manage", {}, null, null, null, true]),
            Refusal::Json,
        ),
        (
            By::Admin,
            Method::POST,
            "/v1/admin/credentials/rewrap".into(),
            json!(["old-key", "new-key"]),
            Refusal::Json,
        ),
        (
            By::Admin,
            Method::PUT,
            format!("{alice}/credentials/connections/fake"),
            json!([null, "positional-secret", {}]),
            Refusal::Json,
        ),
        (
            By::Alice,
            Method::PUT,
            "/v1/credentials/connections/fake".into(),
            json!([null, "positional-secret", {}]),
            Refusal::Json,
        ),
        (
            By::Alice,
            Method::POST,
            "/v1/oauth/connect".into(),
            json!(["registration", null, "connect", null]),
            Refusal::Json,
        ),
        (
            By::Admin,
            Method::POST,
            format!("{alice}/agent-tokens"),
            token.clone(),
            Refusal::InputInvalid("token issue body is invalid"),
        ),
        (
            By::Alice,
            Method::POST,
            "/v1/tokens".into(),
            token,
            Refusal::InputInvalid("token issue body is invalid"),
        ),
        (
            By::Admin,
            Method::POST,
            format!("{alice}/agent-tokens"),
            restricted.clone(),
            Refusal::InputInvalid("token issue body is invalid"),
        ),
        (
            By::Alice,
            Method::POST,
            "/v1/tokens".into(),
            restricted,
            Refusal::InputInvalid("token issue body is invalid"),
        ),
        (
            By::Alice,
            Method::POST,
            "/v1/tokens/effective-access".into(),
            json!([true, ["fake"], ["default"]]),
            Refusal::InputInvalid("request body is not valid JSON"),
        ),
        (
            By::Admin,
            Method::POST,
            format!("{alice}/credentials/connections/fake/verify"),
            json!(["fake", null]),
            Refusal::InputInvalid("credential verification body is invalid"),
        ),
        (
            By::Admin,
            Method::POST,
            "/v1/admin/policy/grants".into(),
            json!([
                null,
                ["user:alice"],
                ["default"],
                "fake",
                ["read"],
                {},
                "service",
                null,
                null,
                null
            ]),
            Refusal::InputInvalid("request body is not valid JSON"),
        ),
        (
            By::Admin,
            Method::POST,
            "/v1/admin/policy/grants".into(),
            grant,
            Refusal::InputInvalid("request body is not valid JSON"),
        ),
        (
            By::Admin,
            Method::PATCH,
            "/v1/admin/policy/grants/grant-1".into(),
            json!({"expectedVersion": 1, "resources": [[], []]}),
            Refusal::InputInvalid("request body is not valid JSON"),
        ),
        (
            By::Admin,
            Method::POST,
            "/v1/admin/policy/grants/grant-1/subjects".into(),
            json!([1, "user:alice"]),
            Refusal::InputInvalid("request body is not valid JSON"),
        ),
        (
            By::Admin,
            Method::POST,
            "/v1/admin/policy/grants/grant-1/subjects/remove".into(),
            json!([1, "user:alice", "reject"]),
            Refusal::InputInvalid("request body is not valid JSON"),
        ),
        (
            By::Admin,
            Method::POST,
            "/v1/admin/policy/effective-access".into(),
            json!(["fake", "service", ["read"], ["default"], {}]),
            Refusal::InputInvalid("request body is not valid JSON"),
        ),
        (
            By::Admin,
            Method::POST,
            "/v1/admin/policy/effective-access".into(),
            access,
            Refusal::InputInvalid("request body is not valid JSON"),
        ),
        (
            By::Admin,
            Method::POST,
            "/v1/admin/policy/resource-groups".into(),
            json!([null, "positional", [], []]),
            Refusal::InputInvalid("request body is not valid JSON"),
        ),
        (
            By::Admin,
            Method::PATCH,
            "/v1/admin/policy/resource-groups/group-1".into(),
            json!([1, "positional"]),
            Refusal::InputInvalid("request body is not valid JSON"),
        ),
        (
            By::Admin,
            Method::POST,
            "/v1/admin/policy/resources".into(),
            json!([null, "positional", null, "fake_item", {"value": "item-1"}, ["default"]]),
            Refusal::InputInvalid("request body does not match the resource schema"),
        ),
        (
            By::Admin,
            Method::PATCH,
            "/v1/admin/policy/resources/resource-1".into(),
            json!([1]),
            Refusal::InputInvalid("request body does not match the resource schema"),
        ),
        (
            By::Admin,
            Method::POST,
            "/v1/admin/policy/resource-locations/normalize".into(),
            json!(["fake", "https://fake.example.com/item-1", "exact"]),
            Refusal::InputInvalid("request body does not match the resource schema"),
        ),
    ];
    for (i, (by, method, uri, body, refusal)) in cases.into_iter().enumerate() {
        let case = format!("case {i}: {method} {uri}");
        let response = send(&fixture, by, method, &uri, &body).await;
        let status = response.status();
        assert!(response.headers().get("set-cookie").is_none(), "{case}");
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        match refusal {
            Refusal::Json => assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{case}"),
            Refusal::InputInvalid(message) => {
                let envelope: Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(status, StatusCode::BAD_REQUEST, "{case}: {envelope}");
                let error = envelope["error"]["message"].as_str().unwrap();
                assert!(error.starts_with(message), "{case}: {envelope}");
                assert_eq!(
                    envelope["reasonCode"], "input_invalid",
                    "{case}: {envelope}"
                );
            }
        }
    }
    assert_eq!(state(&store).await, before);
}

/// An audit list cursor goes to the client and comes back: it is read from
/// an object only, and so are the filters inside it.
#[tokio::test]
async fn an_audit_cursor_is_read_from_an_object_only() {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let fixture = browser_rate_fixture(test_limits()).await;
    for _ in 0..3 {
        let response = send(
            &fixture,
            By::Admin,
            Method::GET,
            "/v1/admin/principals/missing",
            &Value::Null,
        )
        .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }
    fixture
        .state
        .current()
        .runtime
        .flush_audit_for_tests()
        .await;
    let list = |cursor: Option<String>| {
        let uri = match cursor {
            Some(cursor) => format!("/v1/admin/audit/events?limit=1&cursor={cursor}"),
            None => "/v1/admin/audit/events?limit=1".to_string(),
        };
        let fixture = &fixture;
        async move {
            let response = send(fixture, By::Admin, Method::GET, &uri, &Value::Null).await;
            (response.status(), response_json(response).await)
        }
    };
    let (status, page) = list(None).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let cursor = page["result"]["nextCursor"].as_str().unwrap().to_string();
    let object: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(&cursor).unwrap()).unwrap();
    let members = [
        "v",
        "route",
        "principal",
        "databaseId",
        "filters",
        "tsUs",
        "id",
    ];
    assert_eq!(object.as_object().unwrap().len(), members.len(), "{object}");
    let encode = |value: Value| URL_SAFE_NO_PAD.encode(value.to_string());
    let positional = Value::Array(members.iter().map(|name| object[name].clone()).collect());
    let mut positional_filters = object.clone();
    positional_filters["filters"] = json!([]);
    for cursor in [encode(positional), encode(positional_filters)] {
        let (status, page) = list(Some(cursor)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{page}");
        assert_eq!(page["reasonCode"], "input_invalid");
    }
    let (status, page) = list(Some(encode(object))).await;
    assert_eq!(status, StatusCode::OK, "{page}");
}

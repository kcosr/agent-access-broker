use super::*;
use crate::directory_refresh::RefreshOutcome;
use agent_access_core::microsoft_oidc::directory::{
    Collection, DirectoryError, group_members, next_page,
};
use agent_access_core::{
    BrokerTokenClass, BrokerTokenIssueRequest, PrincipalRole, PrincipalWriteRequest,
};
use std::collections::BTreeSet;

fn user() -> Value {
    json!({"id":USER_OBJECT_ID,"displayName":"Directory Person","mail":"Person@example.test","userPrincipalName":"person@example.test","accountEnabled":true})
}
fn resource_not_found() -> Value {
    json!({"error": {"code": "Request_ResourceNotFound"}})
}
fn group() -> Value {
    json!({"id":GROUP_ID,"displayName":"Directory Group","securityEnabled":true})
}
fn queue(f: &OidcBrowserFixture, status: u16, retry: Option<&str>, value: Value) {
    f.provider
        .state
        .lock()
        .unwrap()
        .graph_responses
        .push_back(fake_response(status, retry, FakeBody::Json(value)));
}

// Account reads check database authority independently before sending.
// Concurrent requests can reach Graph in either order.
fn queue_user(f: &OidcBrowserFixture, object: &str, status: u16, body: Value) {
    let previous = f.provider.state.lock().unwrap().graph_by_path.insert(
        format!("/v1.0/users/{object}"),
        fake_response(status, None, FakeBody::Json(body)),
    );
    assert!(previous.is_none(), "unconsumed Graph response for {object}");
}

fn directory(f: &OidcBrowserFixture) -> Arc<crate::state::MicrosoftOidcProviderRuntime> {
    f.broker.state().current().microsoft_oidc.clone().unwrap()
}

// Exercise the synthetic adapter's retry and app token clocks in isolation.
// Service tests use the guarded runtime above under real PostgreSQL deadlines.
fn timed_adapter(f: &OidcBrowserFixture) -> Arc<crate::state::MicrosoftOidcProviderRuntime> {
    crate::state::MicrosoftOidcProviderRuntime::test_transport(
        directory(f).config().clone(),
        Arc::new(f.provider.clone()),
        Arc::new(f.clock.clone()),
    )
}

#[test]
fn microsoft_directory_pins_next_links_and_quotes_filters() {
    let first = group_members(GROUP_ID).unwrap();
    let url = first.as_str().split('?').next().unwrap();
    assert!(next_page(&first, &format!("{url}?%24skiptoken=abc")).is_ok());
    for bad in [
        url.replace("graph.", "login."),
        url.replace("https:", "http:"),
        url.replace(".com/", ".com:443/"),
        url.replace("graph.", "someone@graph."),
        url.replace("/groups/", "/users/"),
        format!("{url}#fragment"),
    ] {
        assert!(next_page(&first, &bad).is_err());
    }
    let url = Collection::Users.search("D'O & né");
    let filter = url.query_pairs().find(|(k, _)| k == "$filter").unwrap().1;
    assert_eq!(filter.matches("'D''O & né'").count(), 3);
}

#[tokio::test]
async fn microsoft_directory_person_uses_transitive_groups_and_complete_pages() {
    let f = oidc_browser_fixture(false).await;
    let p = directory(&f);
    let groups = BTreeSet::from([GROUP_ID.to_string()]);
    let next = format!(
        "https://graph.microsoft.com/v1.0/users/{USER_OBJECT_ID}/transitiveMemberOf/microsoft.graph.group?$skiptoken=2"
    );
    queue(&f, 200, None, user());
    queue(
        &f,
        200,
        None,
        json!({"value":[{"id":CLIENT_ID}],"@odata.nextLink":next}),
    );
    queue(
        &f,
        200,
        None,
        json!({"value":[{"id":GROUP_ID.to_uppercase()}]}),
    );
    let (found, matches) = p.person(USER_OBJECT_ID, &groups).await.unwrap();
    assert_eq!(matches, groups);
    assert_eq!(found.name(), "Directory Person");
    assert_eq!(found.email().as_deref(), Some("person@example.test"));
    assert_eq!(f.provider.state.lock().unwrap().app_tokens, 1);

    for bad in [
        json!({}),
        json!({"value":null}),
        json!([[]]),
        json!({"value":[{"id":GROUP_ID}],"@odata.nextLink":null}),
    ] {
        queue(&f, 200, None, user());
        queue(
            &f,
            200,
            None,
            json!({"value":[{"id":GROUP_ID}],"@odata.nextLink":next}),
        );
        queue(&f, 200, None, bad);
        assert_eq!(
            p.person(USER_OBJECT_ID, &groups)
                .await
                .err()
                .map(|error| error.kind),
            Some(DirectoryError::Unavailable)
        );
    }
    for enabled in [None, Some(Value::Null), Some(json!("false"))] {
        let mut bad = user();
        bad.as_object_mut().unwrap().remove("accountEnabled");
        if let Some(v) = enabled {
            bad["accountEnabled"] = v;
        }
        queue(&f, 200, None, group());
        queue(&f, 200, None, json!({"value":[bad]}));
        assert_eq!(
            p.group_members(GROUP_ID)
                .await
                .err()
                .map(|error| error.kind),
            Some(DirectoryError::Unavailable)
        );
    }
    queue(
        &f,
        200,
        None,
        json!({"id":CLIENT_ID,"displayName":"other","accountEnabled":true}),
    );
    assert_eq!(
        p.search_users(USER_OBJECT_ID)
            .await
            .err()
            .map(|error| error.kind),
        Some(DirectoryError::Unavailable)
    );
    queue(
        &f,
        200,
        None,
        json!({"value":[user()],"@odata.nextLink": "https://graph.microsoft.com/v1.0/groups"}),
    );
    assert_eq!(
        p.search_users("Di").await.err().map(|error| error.kind),
        Some(DirectoryError::Unavailable)
    );
    queue(&f, 404, None, resource_not_found());
    assert!(p.search_users(USER_OBJECT_ID).await.unwrap().is_empty());
}

#[tokio::test]
async fn microsoft_directory_deadline_retries_and_app_token_cache() {
    let f = oidc_browser_fixture(false).await;
    let p = timed_adapter(&f);
    tokio::time::pause();
    for _ in 0..3 {
        queue(&f, 429, Some("10"), json!({}));
    }
    queue(&f, 200, None, json!({"value":[group()]}));
    assert_eq!(p.search_groups("Di").await.unwrap().len(), 1);
    assert_eq!(f.provider.state.lock().unwrap().app_tokens, 1);
    tokio::time::advance(std::time::Duration::from_secs(3301)).await;
    for _ in 0..4 {
        queue(&f, 429, Some("1"), json!({}));
    }
    assert_eq!(
        p.search_groups("Di").await.err().map(|error| error.kind),
        Some(DirectoryError::Unavailable)
    );
    assert_eq!(f.provider.state.lock().unwrap().app_tokens, 2);
    queue(&f, 429, Some("11"), json!({}));
    assert_eq!(
        p.search_groups("Di").await.err().map(|error| error.kind),
        Some(DirectoryError::Unavailable)
    );
    queue(&f, 200, None, user());
    queue(&f, 429, Some("6"), json!({}));
    queue(&f, 429, Some("6"), json!({}));
    let before = tokio::time::Instant::now();
    assert_eq!(
        p.person(USER_OBJECT_ID, &BTreeSet::from([GROUP_ID.into()]))
            .await
            .err()
            .map(|error| error.kind),
        Some(DirectoryError::Unavailable)
    );
    // Tokio rounds wakeups to its millisecond timer tick.
    assert!((10_000..=10_001).contains(&before.elapsed().as_millis()));
}

#[tokio::test]
async fn microsoft_directory_fifth_sign_in_does_not_contact_graph() {
    let f = oidc_browser_fixture(false).await;
    let provider = timed_adapter(&f);
    tokio::time::pause();
    let mut waiting = Vec::new();
    for _ in 0..4 {
        queue(&f, 429, Some("9"), json!({}));
        let provider = provider.clone();
        waiting.push(tokio::spawn(async move {
            provider
                .person(USER_OBJECT_ID, &BTreeSet::new())
                .await
                .err()
                .map(|error| error.kind)
        }));
    }
    while f.provider.state.lock().unwrap().graph_requests.len() < 4 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        provider
            .person(USER_OBJECT_ID, &BTreeSet::new())
            .await
            .err()
            .map(|error| error.kind),
        Some(DirectoryError::Unavailable)
    );
    assert_eq!(f.provider.state.lock().unwrap().graph_requests.len(), 4);
    for _ in 0..4 {
        queue(&f, 200, None, user());
    }
    for task in waiting {
        assert_eq!(task.await.unwrap(), None);
    }
}

#[tokio::test]
async fn microsoft_directory_member_limits_reject_partial_reads() {
    let f = oidc_browser_fixture(false).await;
    let p = directory(&f);
    let next = format!(
        "https://graph.microsoft.com/v1.0/groups/{GROUP_ID}/transitiveMembers/microsoft.graph.user?$skiptoken=2"
    );
    queue(&f, 200, None, group());
    for _ in 0..100 {
        queue(&f, 200, None, json!({"value":[],"@odata.nextLink":next}));
    }
    assert_eq!(
        p.group_members(GROUP_ID)
            .await
            .err()
            .map(|error| error.kind),
        Some(DirectoryError::TooLarge)
    );
    queue(&f, 200, None, group());
    for _ in 0..50 {
        queue(
            &f,
            200,
            None,
            json!({"value":vec![user();200],"@odata.nextLink":next}),
        );
    }
    queue(&f, 200, None, json!({"value":[user()]}));
    assert_eq!(
        p.group_members(GROUP_ID)
            .await
            .err()
            .map(|error| error.kind),
        Some(DirectoryError::TooLarge)
    );
}

async fn token(f: &OidcBrowserFixture, id: &str, role: PrincipalRole) -> String {
    let runtime = f.broker.runtime();
    f.store
        .create_principal(
            PrincipalWriteRequest {
                principal_id: id.into(),
                role,
                kind: "user".into(),
                display_name: None,
                email: None,
                external_subject: None,
                self_service_enabled: None,
                agent_token_issuance: Default::default(),
                created_by: "test".into(),
            },
            runtime.execution_context_registry(),
        )
        .await
        .unwrap();
    f.store
        .issue_broker_token(
            runtime.broker_token_hasher().unwrap(),
            BrokerTokenIssueRequest {
                principal_id: id.into(),
                name: "test".into(),
                token_class: if role == PrincipalRole::User {
                    BrokerTokenClass::UserManage
                } else {
                    BrokerTokenClass::Admin
                },
                scopes: json!({}),
                expires_at: None,
                created_by: "test".into(),
            },
        )
        .await
        .unwrap()
        .token
}

async fn get(f: &OidcBrowserFixture, token: &str, uri: &str) -> (StatusCode, Value) {
    let response = f
        .app
        .clone()
        .oneshot(
            Request::get(uri)
                .extension(ConnectInfo(
                    "127.0.0.1:19001".parse::<SocketAddr>().unwrap(),
                ))
                .header(agent_access_provider::REQUEST_ID_HEADER, "directory-test")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    (
        response.status(),
        super::super::response_json(response).await,
    )
}

#[tokio::test]
async fn microsoft_directory_routes_are_admin_only_live_audited_and_feature_scoped() {
    let f = oidc_browser_fixture(false).await;
    let admin = token(&f, "admin", PrincipalRole::Admin).await;
    let auditor = token(&f, "auditor", PrincipalRole::Auditor).await;
    let ordinary = token(&f, "ordinary", PrincipalRole::User).await;
    let users = "/v1/admin/directory/microsoft/users?q=needle";
    let groups = "/v1/admin/directory/microsoft/groups?q=Di";
    let members = format!("/v1/admin/directory/microsoft/groups/{GROUP_ID}/members");
    for path in [users, groups, &members] {
        assert_eq!(get(&f, &admin, path).await.0, StatusCode::NOT_FOUND);
    }
    for path in [
        "/v1/spec/catalog",
        "/v1/spec/openapi.json",
        "/v1/spec/send-schema.json",
    ] {
        let (status, body) = get(&f, &admin, path).await;
        assert_eq!(status, StatusCode::OK);
        let spec = body.to_string();
        assert!(!spec.contains("admin.directory.microsoft"));
        assert!(
            !spec.contains("admin.groups.directory_refresh") && !spec.contains("directory-refresh"),
            "{path}"
        );
    }
    let state = f.broker.state();
    state.directory_refresh.stop();
    let snapshot = state.current();
    state
        .publish_snapshot(Arc::new(RuntimeSnapshot {
            runtime: snapshot.runtime.clone().with_microsoft_directory_fixture(),
            ..(*snapshot).clone()
        }))
        .await;
    for path in [users, groups, &members] {
        assert_eq!(get(&f, &auditor, path).await.0, StatusCode::FORBIDDEN);
        assert_eq!(get(&f, &ordinary, path).await.0, StatusCode::FORBIDDEN);
    }
    assert_eq!(
        get(&f, &admin, "/v1/admin/directory/microsoft/users?q=a")
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    for q in ["abc%0A", "ab%00c"] {
        assert_eq!(
            get(
                &f,
                &admin,
                &format!("/v1/admin/directory/microsoft/users?q={q}")
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(
        get(
            &f,
            &admin,
            "/v1/admin/directory/microsoft/groups/no-guid/members"
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(f.provider.state.lock().unwrap().app_tokens, 0);

    f.store
        .create_microsoft_enrollment(agent_access_core::MicrosoftEnrollmentCreateRequest {
            principal_id: "auditor".into(),
            email: "person@example.test".into(),
            provider_generation: directory(&f).provider_generation(),
            actor: "test".into(),
        })
        .await
        .unwrap();
    let mut disabled = user();
    disabled["id"] = json!(CLIENT_ID);
    disabled["accountEnabled"] = json!(false);
    disabled["mail"] = Value::Null;
    queue(&f, 200, None, json!({"value":[user(), disabled]}));
    let (status, answer) = get(&f, &admin, users).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let (status, spec) = get(&f, &admin, "/v1/spec/openapi.json").await;
    assert_eq!(status, StatusCode::OK);
    let schema = &spec["paths"]["/v1/admin/directory/microsoft/users"]["get"]["responses"]["200"]["content"]
        ["application/json"]["schema"];
    jsonschema::validator_for(schema)
        .unwrap()
        .validate(&answer)
        .unwrap();
    assert_eq!(answer["result"]["results"][0]["objectId"], USER_OBJECT_ID);
    assert_eq!(answer["result"]["results"][0]["accountEnabled"], true);
    assert_eq!(answer["result"]["results"][1]["accountEnabled"], false);
    assert_eq!(
        answer["result"]["results"][0]["linkedPrincipalId"],
        "auditor"
    );
    queue(&f, 200, None, json!({"value":[group()]}));
    assert_eq!(
        get(&f, &admin, groups).await.1["result"]["results"][0]["mappedGroupId"],
        "microsoft-users"
    );
    for (status, body, expected) in [
        (404, resource_not_found(), StatusCode::NOT_FOUND),
        (404, json!({}), StatusCode::SERVICE_UNAVAILABLE),
        (
            200,
            json!({"id":GROUP_ID,"securityEnabled":false}),
            StatusCode::BAD_REQUEST,
        ),
        (
            200,
            json!({"id":CLIENT_ID,"securityEnabled":true}),
            StatusCode::SERVICE_UNAVAILABLE,
        ),
    ] {
        queue(&f, status, None, body);
        assert_eq!(get(&f, &admin, &members).await.0, expected);
    }
    let db = f.store.pg_client().await;
    f.store
        .link_oidc_login_method(agent_access_core::OidcLoginMethodLinkRequest {
            principal_id: "admin".into(),
            user_object_id: CLIENT_ID.into(),
            actor: "test".into(),
        })
        .await
        .unwrap();
    // Authentication records token use; the live read must leave every directory
    // and managed membership record intact, including identities without an account.
    let directory_tables = [
        "principals",
        "principal_login_methods",
        "groups",
        "principal_groups",
        "external_group_bindings",
        "external_principal_groups",
        "oidc_membership_refresh_state",
        "oidc_membership_renewals",
        "pending_microsoft_enrollments",
    ];
    let snapshot = async || {
        let mut rows = Vec::new();
        for table in directory_tables {
            let sql = format!("SELECT row_to_json(t)::text FROM main.{table} t ORDER BY 1");
            rows.push(
                db.query(&sql, &[])
                    .await
                    .unwrap()
                    .iter()
                    .map(|row| row.get::<_, String>(0))
                    .collect::<Vec<_>>(),
            );
        }
        rows
    };
    let before = snapshot().await;
    queue(&f, 200, None, group());
    let mut linked = user();
    linked["id"] = json!(CLIENT_ID);
    let mut unowned = user();
    unowned["id"] = json!(OTHER_TENANT_ID);
    unowned["mail"] = Value::Null;
    queue(&f, 200, None, json!({"value":[user(),linked,unowned]}));
    let (status, answer) = get(&f, &admin, &members).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(snapshot().await, before);
    assert_eq!(answer["result"]["count"], 3);
    assert_eq!(answer["result"]["members"][0]["accountEnabled"], true);
    assert_eq!(answer["result"]["members"][0]["principalId"], "auditor"); // pending email
    assert_eq!(answer["result"]["members"][1]["principalId"], "admin"); // object ID wins
    assert!(answer["result"]["members"][2]["principalId"].is_null()); // UPN alone is insufficient
    let ids = [(CLIENT_ID.to_string(), Some("person@example.test".into()))];
    assert!(
        f.store
            .directory_owners(OTHER_TENANT_ID, &ids)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        f.store.directory_owners(TENANT_ID, &ids).await.unwrap()[CLIENT_ID],
        "admin"
    );
    let audit = crate::tests::read_existing_audit_text(&f.audit_path);
    for op in ["users.search", "groups.search", "groups.members"] {
        let entries = audit
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .filter(|r| {
                r["action"] == format!("admin.directory.microsoft.{op}") && r["decision"] == "allow"
            })
            .count();
        assert_eq!(entries, 1, "{op}");
    }
    assert!(
        audit
            .lines()
            .any(|line| line.contains("groups.members") && line.contains(GROUP_ID))
    );
    for private in [
        "needle",
        "Directory Person",
        USER_OBJECT_ID,
        "fixture-graph-token",
        CLIENT_SECRET,
    ] {
        assert!(!audit.contains(private));
    }
}

#[tokio::test]
async fn microsoft_directory_failed_reads_keep_the_endpoint_status_and_one_retry_budget() {
    use crate::microsoft_directory::Endpoint;
    let f = oidc_browser_fixture(false).await;
    let p = timed_adapter(&f);
    tokio::time::pause();
    let groups = BTreeSet::from([GROUP_ID.into()]);
    f.provider
        .state
        .lock()
        .unwrap()
        .app_token_responses
        .push_back(fake_response(429, None, FakeBody::Json(json!({}))));
    let error = p.person(USER_OBJECT_ID, &groups).await.err().unwrap();
    assert_eq!(
        (error.endpoint, error.status, error.retries),
        (Endpoint::Token, Some(429), 0)
    );
    assert_eq!(error.kind, DirectoryError::Unavailable);
    for status in [401, 403] {
        let before = f.provider.state.lock().unwrap().app_tokens;
        queue(&f, status, None, json!({}));
        let captured = super::super::install_trace_capture().start();
        let error = captured
            .run(p.search_users("private needle"))
            .await
            .err()
            .unwrap();
        assert_eq!(
            (error.endpoint, error.status),
            (Endpoint::Graph, Some(status))
        );
        let events: Vec<_> = captured
            .take_events()
            .into_iter()
            .filter(|e| e["event"] == "microsoft_directory_read_failed")
            .collect();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["httpStatus"], status);
        assert_eq!(events[0]["retries"], 0);
        assert_eq!(events[0]["read"], "search_users");
        for secret in ["private needle", "fixture-graph-token", CLIENT_SECRET] {
            assert!(!events[0].to_string().contains(secret));
        }
        queue(&f, 200, None, json!({"value":[]}));
        p.search_users("again").await.unwrap();
        assert!(f.provider.state.lock().unwrap().app_tokens > before);
    }
    for body in [json!({}), json!({"error":{"code":"other"}}), Value::Null] {
        queue(&f, 404, None, body);
        assert_eq!(
            p.person(USER_OBJECT_ID, &groups).await.err().unwrap().kind,
            DirectoryError::Unavailable
        );
    }
    queue(&f, 404, None, resource_not_found());
    assert_eq!(
        p.person(USER_OBJECT_ID, &groups).await.err().unwrap().kind,
        DirectoryError::NotFound
    );
    queue(&f, 200, None, user());
    queue(&f, 404, None, resource_not_found());
    assert_eq!(
        p.person(USER_OBJECT_ID, &groups).await.err().unwrap().kind,
        DirectoryError::Unavailable
    );
    queue(&f, 404, None, resource_not_found());
    assert_eq!(
        p.search_groups("di").await.err().unwrap().kind,
        DirectoryError::Unavailable
    );
    queue(
        &f,
        200,
        None,
        json!({"id":GROUP_ID, "securityEnabled":false}),
    );
    assert!(p.search_groups(GROUP_ID).await.unwrap().is_empty());
    for _ in 0..2 {
        queue(&f, 429, Some("1"), json!({}));
    }
    queue(&f, 200, None, group());
    for _ in 0..2 {
        queue(&f, 429, Some("1"), json!({}));
    }
    let error = p.group_members(GROUP_ID).await.err().unwrap();
    assert_eq!(
        (error.endpoint, error.status, error.retries),
        (Endpoint::Graph, Some(429), 3)
    );
    queue(&f, 200, None, group());
    queue(
        &f,
        200,
        None,
        json!({"value":[user()],"@odata.nextLink":"https://graph.microsoft.com/v1.0/users"}),
    );
    assert_eq!(
        p.group_members(GROUP_ID).await.err().unwrap().kind,
        DirectoryError::Unavailable
    );
}

#[tokio::test]
async fn microsoft_directory_person_validates_inputs_and_bounds_the_group_read() {
    use crate::microsoft_directory::Endpoint;
    let f = oidc_browser_fixture(false).await;
    let p = directory(&f);
    for (id, groups) in [
        ("broken", BTreeSet::new()),
        (USER_OBJECT_ID, BTreeSet::from(["broken".into()])),
    ] {
        let captured = super::super::install_trace_capture().start();
        let error = captured.run(p.person(id, &groups)).await.err().unwrap();
        assert_eq!(
            (error.kind, error.endpoint),
            (DirectoryError::InvalidInput, Endpoint::Caller)
        );
        assert!(
            !captured
                .take_events()
                .iter()
                .any(|event| event["event"] == "microsoft_directory_read_failed")
        );
    }
    assert_eq!(f.provider.state.lock().unwrap().app_tokens, 0);
    assert!(f.provider.state.lock().unwrap().graph_requests.is_empty());
    let groups = BTreeSet::from([GROUP_ID.to_uppercase()]);
    queue(&f, 200, None, user());
    queue(&f, 200, None, json!({"value":[{"id":GROUP_ID}]}));
    let (_, matched) = p
        .person(&USER_OBJECT_ID.to_uppercase(), &groups)
        .await
        .unwrap();
    assert_eq!(matched, BTreeSet::from([GROUP_ID.into()]));
    let next = format!(
        "https://graph.microsoft.com/v1.0/users/{USER_OBJECT_ID}/transitiveMemberOf/microsoft.graph.group?$skiptoken=2"
    );
    queue(&f, 200, None, user());
    for _ in 0..100 {
        queue(&f, 200, None, json!({"value":[],"@odata.nextLink":next}));
    }
    assert_eq!(
        p.person(USER_OBJECT_ID, &groups).await.err().unwrap().kind,
        DirectoryError::Unavailable
    );

    let next = format!(
        "https://graph.microsoft.com/v1.0/groups/{GROUP_ID}/transitiveMembers/microsoft.graph.user?$skiptoken=2"
    );
    queue(&f, 200, None, group());
    queue(
        &f,
        200,
        None,
        json!({"value":[user()],"@odata.nextLink":next}),
    );
    queue(&f, 404, None, resource_not_found());
    assert_eq!(
        p.group_members(GROUP_ID).await.err().unwrap().kind,
        DirectoryError::Unavailable
    );
}

#[tokio::test]
async fn microsoft_directory_late_rejection_preserves_the_replacement_token() {
    let f = oidc_browser_fixture(false).await;
    let p = directory(&f);
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    f.provider.state.lock().unwrap().next_graph_gate = Some(gate.clone());
    queue(&f, 401, None, json!({}));
    let old = p.clone();
    let late = tokio::spawn(async move { old.search_users("late").await.err().unwrap() });
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while f.provider.state.lock().unwrap().next_graph_gate.is_some() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    queue(&f, 401, None, json!({}));
    assert!(p.search_users("other").await.is_err());
    f.provider.state.lock().unwrap().app_token_responses.push_back(fake_response(200,None,
        FakeBody::Json(json!({"access_token":"rotated-graph-token","token_type":"Bearer","expires_in":3600}))));
    queue(&f, 200, None, json!({"value":[]}));
    p.search_users("rotate").await.unwrap();
    gate.add_permits(1);
    assert_eq!(late.await.unwrap().status, Some(401));
    queue(&f, 200, None, json!({"value":[]}));
    p.search_users("after").await.unwrap();
    assert_eq!(f.provider.state.lock().unwrap().app_tokens, 2);
}

#[test]
fn microsoft_directory_trims_names_before_bounding_and_skips_control_characters() {
    use agent_access_core::microsoft_oidc::directory::User;
    let mut raw = user();
    raw["displayName"] = json!(format!("{}Ada{}", " ".repeat(300), "é".repeat(200)));
    let name = serde_json::from_value::<User>(raw.clone()).unwrap().name();
    assert!(name.starts_with("Ada") && name.len() == 255);
    raw["displayName"] = json!("Ada\n");
    assert_eq!(
        serde_json::from_value::<User>(raw.clone()).unwrap().name(),
        "Ada"
    );
    for value in [" ", "bad\u{7}name"] {
        raw["displayName"] = json!(value);
        assert_eq!(
            serde_json::from_value::<User>(raw.clone()).unwrap().name(),
            "person@example.test"
        );
    }
    raw["userPrincipalName"] = json!("bro\tken");
    assert_eq!(
        serde_json::from_value::<User>(raw).unwrap().name(),
        USER_OBJECT_ID
    );
}

/// Exercise directory disablement on an owner with credentials issued by another real host fixture.
pub(in crate::tests) async fn block_and_lift_directory_owner(broker: &TestBroker, principal: &str) {
    let fake = oidc_browser_fixture(false).await;
    let state = broker.state();
    state.directory_refresh.stop();
    let original = state.current();
    let snapshot = Arc::new(RuntimeSnapshot {
        runtime: original.runtime.clone().with_microsoft_directory_fixture(),
        microsoft_oidc: Some(directory(&fake)),
        ..(*original).clone()
    });
    snapshot.reconcile_microsoft_oidc_provider().await.unwrap();
    let snapshot = state.publish_snapshot(snapshot).await;
    let store = snapshot.runtime.managed_store().unwrap();
    original
        .runtime
        .managed_store()
        .unwrap()
        .link_oidc_login_method(agent_access_core::OidcLoginMethodLinkRequest {
            principal_id: principal.into(),
            user_object_id: USER_OBJECT_ID.into(),
            actor: "test".into(),
        })
        .await
        .unwrap();
    for enabled in [false, true] {
        let mut person = user();
        person["mail"] = Value::Null;
        person["accountEnabled"] = json!(enabled);
        queue(&fake, 200, None, person);
        assert_eq!(
            crate::directory_refresh::refresh_accounts(&state, snapshot.clone()).await,
            RefreshOutcome::Normal
        );
        assert_eq!(
            store.principal(principal).await.unwrap().status,
            if enabled { "active" } else { "disabled" }
        );
    }
}

async fn enable_directory(f: &OidcBrowserFixture) -> Arc<RuntimeSnapshot> {
    for binding in f.store.list_external_group_bindings(None).await.unwrap() {
        f.store
            .set_external_group_binding_enabled(&binding.binding_id, false, "test")
            .await
            .unwrap();
    }
    enable_directory_with_mappings(f).await
}
async fn enable_directory_with_mappings(f: &OidcBrowserFixture) -> Arc<RuntimeSnapshot> {
    let state = f.broker.state();
    state.directory_refresh.stop();
    let snapshot = state.current();
    let publication = state
        .caller_security_publication
        .try_write()
        .expect("idle directory fixture");
    let runtime = snapshot.runtime.clone().with_microsoft_directory_fixture();
    runtime
        .managed_store()
        .unwrap()
        .apply_directory_switch()
        .await
        .unwrap();
    state.publish_snapshot_locked(
        Arc::new(RuntimeSnapshot {
            runtime,
            ..(*snapshot).clone()
        }),
        publication,
    )
}

async fn pass(f: &OidcBrowserFixture) {
    let state = f.broker.state();
    assert_ne!(
        crate::directory_refresh::refresh_accounts(&state, state.current()).await,
        RefreshOutcome::SnapshotChanged
    );
}

#[tokio::test]
async fn microsoft_directory_worker_blocks_and_lifts_only_from_a_complete_user_read() {
    use agent_access_core::{
        AccessKeyTypeConfig, AccessKeyTypesWrite, AdministratorAccessKeyRequest, ManagedStoreError,
        PrincipalAccessKeyTypes, PrincipalAccessPatchRequest,
    };
    let f = oidc_browser_fixture_custom(
        false,
        true,
        temp_path("directory-block.audit.jsonl"),
        |config| {
            let key_path = temp_path("directory-test-identity-key");
            std::fs::write(&key_path, URL_SAFE_NO_PAD.encode([5u8; 32])).unwrap();
            config.credential_encryption = Some(agent_access_core::CredentialEncryptionConfig {
                active_key: "fixture".into(),
                keys: vec![agent_access_core::CredentialEncryptionKeyConfig {
                    id: "fixture".into(),
                    provider: "file".into(),
                    path: Some(key_path.display().to_string()),
                    env: None,
                }],
            });
            config.usernames.email_domains = vec!["example.test".into()];
            config.access_key_types.insert(
                "own".into(),
                AccessKeyTypeConfig {
                    display_name: "Own".into(),
                    description: None,
                    lifetime_options: vec!["1h".into()],
                    default_lifetime: "1h".into(),
                    self_service: true,
                },
            );
        },
    )
    .await;
    let mut claims = FakeTokenClaims::valid(FIXED_NOW);
    claims.email = Some("Ada@Example.Test".into());
    let (_, response) = sign_in(&f, None, claims, "before-directory").await;
    assert_signed_in(&response);
    let cookie = session_cookie(&response).unwrap();
    let raw_session = cookie.strip_prefix("aab_session=").unwrap();
    let id = f
        .store
        .list_principals()
        .await
        .unwrap()
        .remove(0)
        .principal_id;
    let method = microsoft_method_id(&f).await;
    let runtime = f.broker.runtime();
    let store = runtime.managed_store().unwrap();
    let hasher = runtime.broker_token_hasher().unwrap();
    let personal = store
        .issue_broker_token(
            hasher,
            BrokerTokenIssueRequest {
                principal_id: id.clone(),
                name: "personal".into(),
                token_class: BrokerTokenClass::UserManage,
                scopes: json!({}),
                expires_at: None,
                created_by: "test".into(),
            },
        )
        .await
        .unwrap();
    store
        .patch_principal_access_with_access_key_types(
            PrincipalAccessPatchRequest {
                principal_id: id.clone(),
                role: Some(PrincipalRole::Admin),
                self_service_enabled: None,
                agent_token_issuance: None,
                actor: "test".into(),
            },
            Some(AccessKeyTypesWrite {
                setting: &PrincipalAccessKeyTypes::new(vec!["own".into()], vec![]).unwrap(),
                configured: runtime.access_key_types(),
            }),
            runtime.execution_context_registry(),
        )
        .await
        .unwrap();
    let key = store
        .mint_administrator_access_key(
            hasher,
            runtime.access_key_types(),
            &AdministratorAccessKeyRequest {
                principal_id: id.clone(),
                name: "personal key".into(),
                access_key_types: vec!["own".into()],
                lifetime: "1h".into(),
                created_by: "test".into(),
            },
        )
        .await
        .unwrap()
        .unwrap();
    use sha2::{Digest, Sha256};
    let identity_token = "test-directory-identity-token-with-sufficient-length";
    store
        .set_identity_token(&id, identity_token, runtime.credential_key_ring().unwrap())
        .await
        .unwrap();
    let fingerprint = format!("sha256:{:x}", Sha256::digest(identity_token.as_bytes()));
    let identity = async || {
        json!(
            store
                .resolve_identity_token_fingerprint(&fingerprint)
                .await
                .unwrap()
        )
    };
    assert_eq!(identity().await["active"], true);
    let gate_version = store.identity_access(&id).await.unwrap().version;
    let key_active = async || {
        store
            .resolve_access_key(hasher, runtime.access_key_types(), &|_| None, &key.key)
            .await
            .unwrap()
            .is_active()
    };
    // An unlinked local account must never cause another Graph read.
    let _local = token(&f, "local", PrincipalRole::User).await;
    let snapshot = enable_directory(&f).await;
    let on = snapshot.runtime.managed_store().unwrap();
    let mut found = user();
    found["mail"] = json!("ada@example.test");
    found["accountEnabled"] = json!(false);
    assert!(key_active().await);
    assert!(
        store
            .oidc_membership_renewal(&method)
            .await
            .unwrap()
            .is_some()
    );
    // The sign-in and pass start are in the same stored second. Leave the
    // method to the next pass, even if the next directory answer is disabled.
    pass(&f).await;
    assert!(f.provider.state.lock().unwrap().graph_requests.is_empty());
    f.clock.advance_seconds(1);
    let mut removed_domain = f.config.clone();
    removed_domain.usernames.email_domains.clear();
    on.configure_account_usernames(
        agent_access_core::AccountUsernamePolicy::from_config(&removed_domain).unwrap(),
    );
    let mut same = user();
    same["displayName"] = json!("Ada Lovelace");
    same["mail"] = json!("ada@example.test");
    let before = crate::tests::read_existing_audit_text(&f.audit_path);
    queue(&f, 200, None, same);
    pass(&f).await;
    assert_eq!(
        store
            .principal_account_username(&id)
            .await
            .unwrap()
            .name
            .unwrap()
            .account_username,
        "ada"
    );
    assert!(key_active().await);
    assert_eq!(
        crate::tests::read_existing_audit_text(&f.audit_path),
        before
    );
    on.configure_account_usernames(
        agent_access_core::AccountUsernamePolicy::from_config(&f.config).unwrap(),
    );

    queue(&f, 200, None, found.clone());
    pass(&f).await;
    assert_eq!(store.principal(&id).await.unwrap().status, "disabled");
    assert_eq!(
        store.identity_access(&id).await.unwrap().version,
        gate_version + 1
    );
    assert!(store.microsoft_blocked_at(&id).await.unwrap().is_some());
    assert!(matches!(
        store.resolve_broker_token(hasher, &personal.token).await,
        Err(ManagedStoreError::PrincipalDisabled)
    ));
    assert!(matches!(
        store.resolve_browser_session(hasher, raw_session).await,
        Err(ManagedStoreError::BrokerTokenRevoked)
    ));
    assert!(!key_active().await);
    assert_eq!(identity().await["reason"], "principal_disabled");
    assert!(
        store
            .oidc_membership_renewal(&method)
            .await
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        on.set_principal_enabled(&id, true).await,
        Err(ManagedStoreError::PrincipalBlockedByMicrosoft)
    ));
    for bad in [
        json!({"id":USER_OBJECT_ID}),
        json!({"id":USER_OBJECT_ID,"accountEnabled":"false"}),
    ] {
        queue(&f, 200, None, bad);
        pass(&f).await;
    }
    queue(&f, 503, None, json!({}));
    pass(&f).await;
    let (_, refused) = sign_in(
        &f,
        None,
        FakeTokenClaims::valid(FIXED_NOW + 1),
        "blocked-sign-in",
    )
    .await;
    assert!(session_cookie(&refused).is_none());
    assert!(store.microsoft_blocked_at(&id).await.unwrap().is_some());
    assert!(!key_active().await);
    found["accountEnabled"] = json!(true);
    queue(&f, 200, None, found.clone());
    pass(&f).await;
    assert_eq!(store.microsoft_blocked_at(&id).await.unwrap(), None);
    assert_eq!(
        store.identity_access(&id).await.unwrap().version,
        gate_version + 2
    );
    assert_eq!(identity().await["active"], true);
    assert!(
        store
            .resolve_broker_token(hasher, &personal.token)
            .await
            .is_ok()
    );
    assert!(matches!(
        store.resolve_browser_session(hasher, raw_session).await,
        Err(ManagedStoreError::BrokerTokenRevoked)
    ));
    assert!(key_active().await);
    assert!(
        store
            .oidc_membership_renewal(&method)
            .await
            .unwrap()
            .is_none()
    );
    let audit = || {
        crate::tests::read_existing_audit_text(&f.audit_path)
            .lines()
            .map(|l| serde_json::from_str::<Value>(l).unwrap())
            .filter(|r| r["action"] == "microsoft_directory.account_updated")
            .collect::<Vec<_>>()
    };
    assert_eq!(audit().len(), 2);
    assert!(audit()[0].to_string().contains("Management bootstrap"));
    assert_eq!(
        audit()[0]["providerAudit"]["microsoftDirectory"]["blockReason"],
        "disabled"
    );
    queue(&f, 200, None, found.clone());
    pass(&f).await;
    assert_eq!(audit().len(), 2);
    // A profile update keeps the original allocation and its access key.
    let allocation = store.principal_account_username(&id).await.unwrap().name;
    found["mail"] = json!("new@example.test");
    queue(&f, 200, None, found);
    pass(&f).await;
    assert!(key_active().await);
    assert_eq!(
        store.principal_account_username(&id).await.unwrap().name,
        allocation
    );
    assert_eq!(audit().len(), 3);
    let requests = f.provider.state.lock().unwrap().graph_requests.len();
    let (_, login) = sign_in(
        &f,
        None,
        FakeTokenClaims::valid(FIXED_NOW + 2),
        "directory-profile",
    )
    .await;
    assert_signed_in(&login);
    assert_eq!(
        f.provider.state.lock().unwrap().graph_requests.len(),
        requests
    );
    let profile = store.principal(&id).await.unwrap();
    assert_eq!(profile.email.as_deref(), Some("new@example.test"));
    assert_eq!(profile.display_name.as_deref(), Some("Directory Person"));
    queue(&f, 404, None, json!({}));
    pass(&f).await;
    assert!(store.microsoft_blocked_at(&id).await.unwrap().is_none());
    // Only Graph's own user-not-found error blocks the last administrator.
    queue(&f, 404, None, resource_not_found());
    pass(&f).await;
    assert!(store.microsoft_blocked_at(&id).await.unwrap().is_some());
    assert_eq!(store.active_admin_principal_count().await.unwrap(), 0);
    f.broker.reload_config(&f.config).await;
    assert!(
        f.broker
            .runtime()
            .managed_store()
            .unwrap()
            .microsoft_blocked_at(&id)
            .await
            .unwrap()
            .is_some()
    );
    let config = f.config.clone();
    drop(snapshot);
    drop(runtime);
    drop(f.app);
    drop(f.store);
    f.broker.stop().await;
    let restarted = TestBroker::start_with(
        TestBroker::config_builder(&config)
            .microsoft_oidc_components(Arc::new(f.provider.clone()), Arc::new(f.clock.clone())),
    )
    .await;
    restarted
        .runtime()
        .managed_store()
        .unwrap()
        .set_principal_enabled(&id, true)
        .await
        .unwrap();
    assert_eq!(
        restarted
            .runtime()
            .managed_store()
            .unwrap()
            .microsoft_blocked_at(&id)
            .await
            .unwrap(),
        None
    );
    restarted.stop().await;
}

#[tokio::test]
async fn microsoft_directory_worker_preserves_local_disables_and_profile_controls() {
    use agent_access_core::{ManagedStoreError, PrincipalPatchRequest};
    let f = oidc_browser_fixture(false).await;
    let (_, response) = sign_in(
        &f,
        None,
        FakeTokenClaims::valid(FIXED_NOW),
        "directory-linked",
    )
    .await;
    assert_signed_in(&response);
    let id = f
        .store
        .list_principals()
        .await
        .unwrap()
        .remove(0)
        .principal_id;
    let mut disabled = user();
    disabled["accountEnabled"] = json!(false);
    let admin = token(&f, "pending", PrincipalRole::Admin).await;
    f.store
        .create_microsoft_enrollment(agent_access_core::MicrosoftEnrollmentCreateRequest {
            principal_id: "pending".into(),
            email: "pending@example.test".into(),
            provider_generation: directory(&f).provider_generation(),
            actor: "test".into(),
        })
        .await
        .unwrap();
    let snap = enable_directory(&f).await;
    let on = snap.runtime.managed_store().unwrap();
    let patch = async |id: &str, name: bool| {
        on.patch_principal(PrincipalPatchRequest {
            principal_id: id.into(),
            display_name: name.then_some(Some("Manual".into())),
            email: (!name).then_some(Some("manual@example.test".into())),
            status: None,
        })
        .await
    };
    assert!(patch(&id, true).await.is_err());
    assert!(patch(&id, false).await.is_err());
    assert!(patch("pending", true).await.is_ok());
    assert!(patch("pending", false).await.is_err());
    f.clock.advance_seconds(1);
    let url = format!("/v1/admin/principals/{id}");
    let set_status = |status: &str| {
        f.app.clone().oneshot(
            Request::patch(url.as_str())
                .header(agent_access_provider::REQUEST_ID_HEADER, "set-status")
                .extension(ConnectInfo(
                    "127.0.0.1:19001".parse::<SocketAddr>().unwrap(),
                ))
                .header("authorization", format!("Bearer {admin}"))
                .header("content-type", "application/json")
                .body(Body::from(json!({"status":status}).to_string()))
                .unwrap(),
        )
    };
    let cookie = session_cookie(&response).unwrap();
    let raw_session = cookie.strip_prefix("aab_session=").unwrap();
    let hasher = snap.runtime.broker_token_hasher().unwrap();
    assert!(
        on.resolve_browser_session(hasher, raw_session)
            .await
            .is_ok()
    );
    // Admin disables both before the block and while already blocked.
    for before in [true, false] {
        if before {
            on.set_principal_enabled(&id, false).await.unwrap();
        }
        queue(&f, 200, None, disabled.clone());
        pass(&f).await;
        assert!(on.microsoft_blocked_at(&id).await.unwrap().is_some());
        assert!(matches!(
            on.set_principal_enabled(&id, true).await,
            Err(ManagedStoreError::PrincipalBlockedByMicrosoft)
        ));
        let (_, detail) = get(&f, &admin, &url).await;
        assert_eq!(detail["result"]["microsoftLiftsDisable"], !before);
        if !before {
            let response = set_status("disabled").await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let (_, kept) = get(&f, &admin, &url).await;
            assert!(kept["result"]["microsoftBlockedAt"].is_string());
            assert_eq!(kept["result"]["microsoftLiftsDisable"], false);
        }
        queue(&f, 200, None, user());
        pass(&f).await;
        assert_eq!(on.microsoft_blocked_at(&id).await.unwrap(), None);
        assert_eq!(on.principal(&id).await.unwrap().status, "disabled");
        on.set_principal_enabled(&id, true).await.unwrap();
        assert!(matches!(
            on.resolve_browser_session(hasher, raw_session).await,
            Err(ManagedStoreError::BrokerTokenRevoked)
        ));
    }
    queue(&f, 200, None, disabled);
    pass(&f).await;
    let (code, detail) = get(&f, &admin, &format!("/v1/admin/principals/{id}")).await;
    assert_eq!(code, StatusCode::OK);
    assert!(
        detail["result"]["microsoftBlockedAt"].is_string(),
        "{detail}"
    );
    let response = set_status("active").await.unwrap();
    let status = response.status();
    let body = super::super::response_json(response).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["reasonCode"], "principal_blocked_by_microsoft");
    let (code, list) = get(&f, &admin, "/v1/admin/principals").await;
    assert_eq!(code, StatusCode::OK);
    assert!(
        list["result"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["principalId"] == id && row["microsoftBlockedAt"].is_string())
    );
    on.unlink_oidc_login_method(&id, "test").await.unwrap();
    pass(&f).await;
    assert_eq!(on.microsoft_blocked_at(&id).await.unwrap(), None);
    assert_eq!(on.principal(&id).await.unwrap().status, "disabled");
}

#[tokio::test]
async fn microsoft_directory_refresh_discards_a_result_after_relink_or_reload() {
    let f = oidc_browser_fixture(false).await;
    let (_, login) = sign_in(
        &f,
        None,
        FakeTokenClaims::valid(FIXED_NOW),
        "relink-directory",
    )
    .await;
    assert_signed_in(&login);
    let id = f
        .store
        .list_principals()
        .await
        .unwrap()
        .remove(0)
        .principal_id;
    // This reload exercises generation fencing on a healthy managed store.
    token(&f, "local-admin", PrincipalRole::Admin).await;
    let state = f.broker.state();
    enable_directory(&f).await;
    f.clock.advance_seconds(1);
    for reload in [false, true] {
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        f.provider.state.lock().unwrap().next_graph_gate = Some(gate.clone());
        queue(&f, 404, None, resource_not_found());
        let serving = state.clone();
        let snap = state.current();
        let running = tokio::spawn(async move {
            crate::directory_refresh::refresh_accounts(&serving, snap).await
        });
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while f.provider.state.lock().unwrap().next_graph_gate.is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        if reload {
            f.broker.reload_config(&f.config).await;
        } else {
            f.store.unlink_oidc_login_method(&id, "test").await.unwrap();
            f.store
                .link_oidc_login_method(agent_access_core::OidcLoginMethodLinkRequest {
                    principal_id: id.clone(),
                    user_object_id: USER_OBJECT_ID.into(),
                    actor: "test".into(),
                })
                .await
                .unwrap();
        }
        gate.add_permits(1);
        assert_eq!(
            running.await.unwrap(),
            if reload {
                RefreshOutcome::SnapshotChanged
            } else {
                RefreshOutcome::Normal
            }
        );
        assert_eq!(f.store.microsoft_blocked_at(&id).await.unwrap(), None);
        assert_eq!(f.store.principal(&id).await.unwrap().status, "active");
    }
}

async fn link_test_account(f: &OidcBrowserFixture, principal: &str, object: &str) {
    token(f, principal, PrincipalRole::User).await;
    f.store
        .link_oidc_login_method(agent_access_core::OidcLoginMethodLinkRequest {
            principal_id: principal.into(),
            user_object_id: object.into(),
            actor: "test".into(),
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn microsoft_directory_background_worker_wakes_and_repeats_on_a_new_snapshot() {
    let f = oidc_browser_fixture(false).await;
    let state = f.broker.state();
    link_test_account(&f, "person", USER_OBJECT_ID).await;
    for binding in f.store.list_external_group_bindings(None).await.unwrap() {
        f.store
            .set_external_group_binding_enabled(&binding.binding_id, false, "test")
            .await
            .unwrap();
    }

    let off = state.current();
    state.directory_refresh.reloaded(&off, &off);
    tokio::task::yield_now().await;
    assert_eq!(f.provider.state.lock().unwrap().app_tokens, 0);

    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    f.provider.state.lock().unwrap().next_graph_gate = Some(gate.clone());
    queue(&f, 200, None, user());
    queue(&f, 404, None, resource_not_found());
    let on = state
        .publish_snapshot(Arc::new(RuntimeSnapshot {
            runtime: off.runtime.clone().with_microsoft_directory_fixture(),
            ..(*off).clone()
        }))
        .await;
    state.directory_refresh.reloaded(&off, &on);
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while f.provider.state.lock().unwrap().next_graph_gate.is_some() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    // A same-provider publication does not reset the worker's interval. Only
    // repeating the interrupted pass on this snapshot can consume the second answer.
    let next = state.publish_snapshot(Arc::new((*on).clone())).await;
    state.directory_refresh.reloaded(&on, &next);
    // A listing fenced out by publication asks for an immediate repeat, without I/O.
    assert_eq!(
        crate::directory_refresh::refresh_accounts(&state, on).await,
        RefreshOutcome::SnapshotChanged
    );
    assert_eq!(f.provider.state.lock().unwrap().graph_requests.len(), 1);
    gate.add_permits(1);
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while f
            .store
            .microsoft_blocked_at("person")
            .await
            .unwrap()
            .is_none()
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(f.provider.state.lock().unwrap().graph_requests.len(), 2);
    assert!(
        state
            .directory_refresh
            .shutdown(std::time::Duration::from_secs(10))
            .await
    );
}

#[tokio::test]
async fn microsoft_directory_active_account_survives_every_inconclusive_read() {
    let f = oidc_browser_fixture(false).await;
    link_test_account(&f, "person", USER_OBJECT_ID).await;
    // An off pass neither contacts Graph nor writes anything.
    pass(&f).await;
    assert_eq!(f.provider.state.lock().unwrap().app_tokens, 0);
    link_test_account(&f, "second", CLIENT_ID).await;
    enable_directory(&f).await;
    let before = crate::tests::read_audit_text(&f.audit_path);
    let unchanged = async || {
        assert_eq!(f.store.principal("person").await.unwrap().status, "active");
        assert!(
            f.store
                .microsoft_blocked_at("person")
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(crate::tests::read_audit_text(&f.audit_path), before);
    };
    for (attempt, status) in [500, 404].into_iter().enumerate() {
        f.provider
            .state
            .lock()
            .unwrap()
            .app_token_responses
            .push_back(fake_response(
                status,
                None,
                FakeBody::Json(resource_not_found()),
            ));
        let state = f.broker.state();
        assert_eq!(
            crate::directory_refresh::refresh_accounts(&state, state.current()).await,
            RefreshOutcome::MicrosoftUnavailable
        );
        unchanged().await;
        {
            let fake = f.provider.state.lock().unwrap();
            assert_eq!(fake.app_tokens, attempt + 1);
            assert!(fake.graph_requests.is_empty());
        }
        assert!(
            f.store
                .microsoft_blocked_at("second")
                .await
                .unwrap()
                .is_none()
        );
    }
    f.store
        .unlink_oidc_login_method("second", "test")
        .await
        .unwrap();
    for _ in 0..4 {
        queue(&f, 429, Some("0"), json!({}));
    }
    pass(&f).await;
    unchanged().await;
    for (status, retry, body) in [
        (503, None, json!({})),
        (429, Some("11"), json!({})),
        (429, None, json!({})),
        (200, None, json!({"id":USER_OBJECT_ID})),
        (
            200,
            None,
            json!({"id":USER_OBJECT_ID,"accountEnabled":"false"}),
        ),
        (200, None, json!({"id":CLIENT_ID,"accountEnabled":false})),
        (404, None, json!({})),
        (404, None, json!({"error":{"code":"other"}})),
    ] {
        queue(&f, status, retry, body);
        pass(&f).await;
        unchanged().await;
    }
}

#[tokio::test]
async fn microsoft_directory_skips_failed_accounts_and_checks_active_methods_at_commit() {
    let f = oidc_browser_fixture(false).await;
    let state = f.broker.state();
    for (id, object) in [("a", USER_OBJECT_ID), ("b", CLIENT_ID), ("c", GROUP_ID)] {
        link_test_account(&f, id, object).await;
    }
    enable_directory(&f).await;
    for (object, status, body) in [
        (USER_OBJECT_ID, 503, json!({})),
        (
            CLIENT_ID,
            200,
            json!({"id":CLIENT_ID,"accountEnabled":false}),
        ),
        (GROUP_ID, 404, resource_not_found()),
    ] {
        queue_user(&f, object, status, body);
    }
    pass(&f).await;
    assert!(f.provider.state.lock().unwrap().graph_by_path.is_empty());
    assert!(f.store.microsoft_blocked_at("a").await.unwrap().is_none());
    for id in ["b", "c"] {
        assert!(f.store.microsoft_blocked_at(id).await.unwrap().is_some());
    }
    let audit = crate::tests::read_existing_audit_text(&f.audit_path);
    assert!(audit.contains("not_found") && audit.contains("disabled"));

    let db = f.store.pg_client().await;
    db.execute(
        "UPDATE principal_login_methods SET status='disabled' WHERE principal_id IN ('b','c')",
        &[],
    )
    .await
    .unwrap();
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    f.provider.state.lock().unwrap().next_graph_gate = Some(gate.clone());
    queue(&f, 404, None, resource_not_found());
    let snap = state.current();
    let running =
        tokio::spawn(async move { crate::directory_refresh::refresh_accounts(&state, snap).await });
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while f.provider.state.lock().unwrap().next_graph_gate.is_some() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    db.execute(
        "UPDATE principal_login_methods SET status='disabled' WHERE principal_id='a'",
        &[],
    )
    .await
    .unwrap();
    gate.add_permits(1);
    assert_eq!(running.await.unwrap(), RefreshOutcome::Normal);
    pass(&f).await;
    assert!(f.store.microsoft_blocked_at("a").await.unwrap().is_none());
    assert_eq!(f.provider.state.lock().unwrap().graph_requests.len(), 4);
}

#[path = "directory_membership.rs"]
mod membership;

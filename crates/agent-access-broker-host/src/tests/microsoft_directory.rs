use super::*;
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
fn directory(f: &OidcBrowserFixture) -> Arc<crate::state::MicrosoftOidcProviderRuntime> {
    f.broker.state().current().microsoft_oidc.clone().unwrap()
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
    let (found, matches) = p.person_at_sign_in(USER_OBJECT_ID, &groups).await.unwrap();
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
            p.person(USER_OBJECT_ID, &groups).await.err(),
            Some(DirectoryError::Unavailable)
        );
    }
    for enabled in [None, Some(Value::Null), Some(json!("false"))] {
        let mut bad = user();
        bad.as_object_mut().unwrap().remove("accountEnabled");
        if let Some(v) = enabled {
            bad["accountEnabled"] = v;
        }
        queue(&f, 200, None, json!({"value":[bad]}));
        assert_eq!(
            p.group_members(GROUP_ID).await.err(),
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
        p.search_users(USER_OBJECT_ID).await.err(),
        Some(DirectoryError::Unavailable)
    );
    queue(
        &f,
        200,
        None,
        json!({"value":[user()],"@odata.nextLink": "https://graph.microsoft.com/v1.0/groups"}),
    );
    assert_eq!(
        p.search_users("Di").await.err(),
        Some(DirectoryError::Unavailable)
    );
    queue(&f, 404, None, json!({}));
    assert!(p.search_users(USER_OBJECT_ID).await.unwrap().is_empty());
}

#[tokio::test]
async fn microsoft_directory_deadline_retries_and_app_token_cache() {
    let f = oidc_browser_fixture(false).await;
    let p = directory(&f);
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
        p.search_groups("Di").await.err(),
        Some(DirectoryError::Unavailable)
    );
    assert_eq!(f.provider.state.lock().unwrap().app_tokens, 2);
    queue(&f, 429, Some("11"), json!({}));
    assert_eq!(
        p.search_groups("Di").await.err(),
        Some(DirectoryError::Unavailable)
    );
    queue(&f, 200, None, user());
    queue(&f, 429, Some("6"), json!({}));
    queue(&f, 429, Some("6"), json!({}));
    let before = tokio::time::Instant::now();
    assert_eq!(
        p.person(USER_OBJECT_ID, &BTreeSet::from([GROUP_ID.into()]))
            .await
            .err(),
        Some(DirectoryError::Unavailable)
    );
    // Tokio rounds wakeups to its millisecond timer tick.
    assert!((10_000..=10_001).contains(&before.elapsed().as_millis()));
}

#[tokio::test]
async fn microsoft_directory_fifth_sign_in_does_not_contact_graph() {
    let f = oidc_browser_fixture(false).await;
    let provider = directory(&f);
    tokio::time::pause();
    let mut waiting = Vec::new();
    for _ in 0..4 {
        queue(&f, 429, Some("9"), json!({}));
        let provider = provider.clone();
        waiting.push(tokio::spawn(async move {
            provider
                .person_at_sign_in(USER_OBJECT_ID, &BTreeSet::new())
                .await
                .err()
        }));
    }
    while f.provider.state.lock().unwrap().graph_requests.len() < 4 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        provider
            .person_at_sign_in(USER_OBJECT_ID, &BTreeSet::new())
            .await
            .err(),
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
    for _ in 0..100 {
        queue(&f, 200, None, json!({"value":[],"@odata.nextLink":next}));
    }
    assert_eq!(
        p.group_members(GROUP_ID).await.err(),
        Some(DirectoryError::TooLarge)
    );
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
        p.group_members(GROUP_ID).await.err(),
        Some(DirectoryError::TooLarge)
    );
}

fn token(f: &OidcBrowserFixture, id: &str, role: PrincipalRole) -> String {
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
        .unwrap();
    f.store
        .issue_broker_token(
            runtime.broker_token_hasher().unwrap(),
            BrokerTokenIssueRequest {
                principal_id: id.into(),
                name: "test".into(),
                token_class: BrokerTokenClass::Admin,
                scopes: json!({}),
                expires_at: None,
                created_by: "test".into(),
            },
        )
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
    let admin = token(&f, "admin", PrincipalRole::Admin);
    let auditor = token(&f, "auditor", PrincipalRole::Auditor);
    let users = "/v1/admin/directory/microsoft/users?q=needle";
    let groups = "/v1/admin/directory/microsoft/groups?q=Di";
    let members = format!("/v1/admin/directory/microsoft/groups/{GROUP_ID}/members");
    for path in [users, groups, &members] {
        assert_eq!(
            get(&f, &admin, path).await.0,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }
    for path in [
        "/v1/spec/catalog",
        "/v1/spec/openapi.json",
        "/v1/spec/send-schema.json",
    ] {
        let (status, body) = get(&f, &admin, path).await;
        assert_eq!(status, StatusCode::OK);
        assert!(!body.to_string().contains("admin.directory.microsoft"));
    }
    let state = f.broker.state();
    let snapshot = state.current();
    state.publish_snapshot(Arc::new(RuntimeSnapshot {
        runtime: snapshot.runtime.clone().with_microsoft_directory_fixture(),
        ..(*snapshot).clone()
    }));
    for path in [users, groups, &members] {
        assert_eq!(get(&f, &auditor, path).await.0, StatusCode::FORBIDDEN);
    }
    assert_eq!(
        get(&f, &admin, "/v1/admin/directory/microsoft/users?q=a")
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
        .unwrap();
    queue(&f, 200, None, json!({"value":[user()]}));
    let (status, answer) = get(&f, &admin, users).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["result"]["results"][0]["objectId"], USER_OBJECT_ID);
    assert_eq!(
        answer["result"]["results"][0]["linkedPrincipalId"],
        "auditor"
    );
    queue(&f, 200, None, json!({"value":[group()]}));
    assert_eq!(
        get(&f, &admin, groups).await.1["result"]["results"][0]["mappedGroupId"],
        "microsoft-users"
    );
    queue(&f, 200, None, group());
    queue(&f, 200, None, json!({"value":[user()]}));
    let (_, answer) = get(&f, &admin, &members).await;
    assert_eq!(answer["result"]["count"], 1);
    assert_eq!(answer["result"]["members"][0]["accountEnabled"], true);
    assert!(answer["result"]["members"][0]["principalId"].is_null());
    f.store
        .link_oidc_login_method(agent_access_core::OidcLoginMethodLinkRequest {
            principal_id: "admin".into(),
            user_object_id: USER_OBJECT_ID.into(),
            actor: "test".into(),
        })
        .unwrap();
    let ids = [(USER_OBJECT_ID.to_string(), None)];
    assert!(
        f.store
            .directory_owners(OTHER_TENANT_ID, &ids)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        f.store.directory_owners(TENANT_ID, &ids).unwrap()[USER_OBJECT_ID],
        "admin"
    );
    let audit = std::fs::read_to_string(&f.audit_path).unwrap();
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

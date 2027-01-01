use super::*;
use agent_access_core::ExternalGroupBindingCreateRequest;

const TEAM: &str = "microsoft-users";
const REFRESH: &str = "/v1/admin/groups/microsoft-users/directory-refresh";

async fn db(f: &OidcBrowserFixture) -> tokio_postgres::Client {
    f.store.pg_client().await
}

async fn evidence(f: &OidcBrowserFixture, principal: &str) -> Vec<String> {
    let conn = db(f).await;
    conn.query(
        "SELECT b.external_group_id FROM external_principal_groups e
         JOIN principal_login_methods m USING(login_method_id)
         JOIN external_group_bindings b USING(binding_id)
         WHERE m.principal_id=$1 ORDER BY b.external_group_id",
        &[&principal],
    )
    .await
    .unwrap()
    .iter()
    .map(|row| row.get(0))
    .collect()
}

fn member(id: &str, enabled: bool) -> Value {
    json!({"id":id,"displayName":"Directory Person","mail":"Person@example.test","accountEnabled":enabled})
}
fn list(f: &OidcBrowserFixture, group_id: &str, people: Vec<Value>) {
    queue(
        f,
        200,
        None,
        json!({"id":group_id,"displayName":"Directory Group","securityEnabled":true}),
    );
    queue(f, 200, None, json!({"value":people}));
}

async fn refresh(f: &OidcBrowserFixture, token: &str) -> (StatusCode, Value) {
    let response = f
        .app
        .clone()
        .oneshot(
            Request::post(REFRESH)
                .extension(ConnectInfo(
                    "127.0.0.1:19001".parse::<SocketAddr>().unwrap(),
                ))
                .header(
                    agent_access_provider::REQUEST_ID_HEADER,
                    "directory-refresh-test",
                )
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    (
        response.status(),
        super::super::super::response_json(response).await,
    )
}

async fn add_mapping(f: &OidcBrowserFixture, external_id: &str) -> Vec<String> {
    f.store
        .create_external_group_binding(ExternalGroupBindingCreateRequest {
            group_id: TEAM.into(),
            external_group_id: external_id.into(),
            actor: "test".into(),
        })
        .await
        .unwrap();
    f.store
        .directory_mappings(Some(TEAM), true)
        .await
        .unwrap()
        .into_iter()
        .map(|m| m.external_group_id)
        .collect()
}

#[tokio::test]
async fn microsoft_directory_timer_resolves_enabled_disagreements_before_committing_evidence() {
    for decision in [None, Some(true), Some(false)] {
        let f = oidc_browser_fixture(false).await;
        let ids = add_mapping(&f, TENANT_ID).await;
        link_test_account(&f, "person", USER_OBJECT_ID).await;
        let admin = token(&f, "admin", PrincipalRole::Admin).await;
        enable_directory_with_mappings(&f).await;
        list(&f, &ids[0], vec![]);
        list(&f, &ids[1], vec![member(USER_OBJECT_ID, true)]);
        assert_eq!(refresh(&f, &admin).await.0, StatusCode::OK);
        assert_eq!(evidence(&f, "person").await, [ids[1].clone()]);
        let before = crate::tests::read_existing_audit_text(&f.audit_path);
        list(&f, &ids[0], vec![member(USER_OBJECT_ID, true)]);
        list(&f, &ids[1], vec![member(USER_OBJECT_ID, false)]);
        if let Some(enabled) = decision {
            queue(&f, 200, None, member(USER_OBJECT_ID, enabled));
        } else {
            queue(&f, 503, None, json!({}));
        }
        pass(&f).await;
        let expected = match decision {
            Some(true) => {
                let mut ids = ids.clone();
                ids.sort();
                ids
            }
            Some(false) => vec![],
            None => vec![ids[1].clone()],
        };
        assert_eq!(evidence(&f, "person").await, expected);
        assert_eq!(
            f.store
                .microsoft_blocked_at("person")
                .await
                .unwrap()
                .is_some(),
            decision == Some(false)
        );
        assert_eq!(f.provider.state.lock().unwrap().graph_requests.len(), 9);
        if decision.is_none() {
            assert_eq!(
                crate::tests::read_existing_audit_text(&f.audit_path),
                before
            );
        }
    }
}

#[tokio::test]
async fn microsoft_directory_timer_preserves_an_unresolved_member_only_where_listed() {
    let f = oidc_browser_fixture(false).await;
    add_mapping(&f, TENANT_ID).await;
    let mappings = add_mapping(&f, CLIENT_ID).await;
    link_test_account(&f, "person", USER_OBJECT_ID).await;
    enable_directory_with_mappings(&f).await;

    for id in &mappings {
        list(&f, id, vec![member(USER_OBJECT_ID, true)]);
    }
    pass(&f).await;
    let mut initial = mappings.clone();
    initial.sort();
    assert_eq!(evidence(&f, "person").await, initial);

    list(&f, &mappings[0], vec![member(USER_OBJECT_ID, true)]);
    list(&f, &mappings[1], vec![member(USER_OBJECT_ID, false)]);
    list(&f, &mappings[2], vec![]);
    queue(&f, 503, None, json!({}));
    pass(&f).await;

    let mut expected = mappings[..2].to_vec();
    expected.sort();
    assert_eq!(evidence(&f, "person").await, expected);
    assert_eq!(f.store.microsoft_blocked_at("person").await.unwrap(), None);
    let graph = f.provider.state.lock().unwrap();
    assert_eq!(graph.graph_requests.len(), 13);
    assert!(
        graph
            .graph_requests
            .last()
            .unwrap()
            .contains(&format!("/users/{USER_OBJECT_ID}?"))
    );
}

#[tokio::test]
async fn microsoft_directory_timer_applies_membership_when_only_profile_fields_disagree() {
    for (field, alternate) in [
        ("displayName", "Another Name"),
        ("mail", "other@example.test"),
    ] {
        let f = oidc_browser_fixture(false).await;
        let mappings = add_mapping(&f, TENANT_ID).await;
        link_test_account(&f, "person", USER_OBJECT_ID).await;
        enable_directory_with_mappings(&f).await;
        let first = member(USER_OBJECT_ID, true);
        list(&f, &mappings[0], vec![first.clone()]);
        list(&f, &mappings[1], vec![]);
        pass(&f).await;
        assert_eq!(evidence(&f, "person").await, [mappings[0].clone()]);
        let before = f.store.principal("person").await.unwrap();

        let mut second = first.clone();
        second[field] = json!(alternate);
        list(&f, &mappings[0], vec![first]);
        list(&f, &mappings[1], vec![second]);
        queue(&f, 503, None, json!({}));
        pass(&f).await;

        let mut expected = mappings;
        expected.sort();
        assert_eq!(evidence(&f, "person").await, expected, "{field}");
        let after = f.store.principal("person").await.unwrap();
        assert_eq!(
            (after.display_name, after.email),
            (before.display_name, before.email)
        );
        assert_eq!(after.status, "active");
        let graph = f.provider.state.lock().unwrap();
        assert_eq!(graph.graph_requests.len(), 9);
        assert!(
            graph
                .graph_requests
                .last()
                .unwrap()
                .contains(&format!("/users/{USER_OBJECT_ID}?"))
        );
    }
}

#[tokio::test]
async fn microsoft_directory_timer_honors_agreed_disable_without_using_a_disputed_profile() {
    for (field, alternate) in [
        ("displayName", "Another Name"),
        ("mail", "other@example.test"),
    ] {
        let f = oidc_browser_fixture(false).await;
        let mappings = add_mapping(&f, TENANT_ID).await;
        link_test_account(&f, "person", USER_OBJECT_ID).await;
        enable_directory_with_mappings(&f).await;
        for id in &mappings {
            list(&f, id, vec![member(USER_OBJECT_ID, true)]);
        }
        pass(&f).await;
        assert_eq!(evidence(&f, "person").await.len(), 2);
        let before = f.store.principal("person").await.unwrap();

        // Neither of the two new profiles should replace the last known one.
        let mut first = member(USER_OBJECT_ID, false);
        first["displayName"] = json!("New Name");
        first["mail"] = json!("new@example.test");
        let mut second = first.clone();
        second[field] = json!(alternate);
        list(&f, &mappings[0], vec![first]);
        list(&f, &mappings[1], vec![second]);
        queue(&f, 503, None, json!({}));
        pass(&f).await;

        let after = f.store.principal("person").await.unwrap();
        assert!(evidence(&f, "person").await.is_empty());
        assert_eq!(after.status, "disabled");
        assert!(
            f.store
                .microsoft_blocked_at("person")
                .await
                .unwrap()
                .is_some()
        );
        assert_eq!(
            (after.display_name, after.email),
            (before.display_name, before.email)
        );
        assert_eq!(f.provider.state.lock().unwrap().graph_requests.len(), 9);
        let audit = crate::tests::read_existing_audit_text(&f.audit_path);
        let block = audit
            .lines()
            .rev()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .find(|record| record["action"] == "microsoft_directory.account_updated")
            .unwrap();
        assert_eq!(
            block["providerAudit"]["microsoftDirectory"]["blockReason"],
            "disabled"
        );
    }
}

#[tokio::test]
async fn microsoft_directory_timer_ignores_superseded_list_disables() {
    let f = oidc_browser_fixture(false).await;
    let admin = token(&f, "admin", PrincipalRole::Admin).await;
    link_test_account(&f, "person", USER_OBJECT_ID).await;
    enable_directory_with_mappings(&f).await;
    let gate = hold_graph(&f);
    queue(&f, 200, None, group());
    let timer = pass(&f);
    tokio::pin!(timer);
    tokio::select! { _=wait_for_graph(&f)=>(), _=&mut timer=>panic!("timer finished unexpectedly") }
    queue(&f, 503, None, json!({}));
    let (_, newer) = refresh(&f, &admin).await;
    assert_eq!(
        newer["result"][0]["directoryError"],
        "directory_unavailable"
    );
    let first = member(USER_OBJECT_ID, false);
    let mut second = first.clone();
    second["displayName"] = json!("Another Name");
    queue(&f, 200, None, json!({"value":[first, second]}));
    queue(&f, 503, None, json!({}));
    gate.add_permits(1);
    timer.await;
    assert!(
        f.store
            .microsoft_blocked_at("person")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(f.store.principal("person").await.unwrap().status, "active");
    assert_eq!(f.provider.state.lock().unwrap().graph_requests.len(), 4);
}

#[tokio::test]
async fn microsoft_directory_refresh_now_preserves_disputed_people_and_applies_other_changes() {
    let f = oidc_browser_fixture(false).await;
    let ids = add_mapping(&f, TENANT_ID).await;
    link_test_account(&f, "person", USER_OBJECT_ID).await;
    link_test_account(&f, "other", CLIENT_ID).await;
    let admin = token(&f, "admin", PrincipalRole::Admin).await;
    let auditor = token(&f, "auditor", PrincipalRole::Auditor).await;
    assert_eq!(refresh(&f, &admin).await.0, StatusCode::NOT_FOUND);
    enable_directory_with_mappings(&f).await;
    assert_eq!(refresh(&f, &auditor).await.0, StatusCode::FORBIDDEN);
    list(&f, &ids[0], vec![member(USER_OBJECT_ID, true)]);
    list(&f, &ids[1], vec![]);
    assert_eq!(refresh(&f, &admin).await.0, StatusCode::OK);
    list(&f, &ids[0], vec![member(USER_OBJECT_ID, false)]);
    list(
        &f,
        &ids[1],
        vec![member(USER_OBJECT_ID, true), member(CLIENT_ID, true)],
    );
    assert_eq!(refresh(&f, &admin).await.0, StatusCode::OK);
    assert_eq!(evidence(&f, "person").await, [ids[0].clone()]);
    assert_eq!(evidence(&f, "other").await, [ids[1].clone()]);

    // "other" holds only the second mapping. The contradiction in the first
    // cannot grant it, and the second mapping's complete empty list removes it.
    list(
        &f,
        &ids[0],
        vec![
            member(USER_OBJECT_ID, true),
            member(CLIENT_ID, false),
            member(CLIENT_ID, true),
        ],
    );
    list(&f, &ids[1], vec![]);
    assert_eq!(refresh(&f, &admin).await.0, StatusCode::OK);
    assert_eq!(evidence(&f, "person").await, [ids[0].clone()]);
    assert!(evidence(&f, "other").await.is_empty());
    assert_eq!(f.provider.state.lock().unwrap().graph_requests.len(), 12);
}

#[tokio::test]
async fn microsoft_directory_disabled_failed_mapping_clears_warning_and_is_never_read() {
    let f = oidc_browser_fixture(false).await;
    let admin = token(&f, "admin", PrincipalRole::Admin).await;
    let snap = enable_directory_with_mappings(&f).await;
    let store = snap.runtime.managed_store().unwrap();
    queue(&f, 503, None, json!({}));
    let (status, body) = refresh(&f, &admin).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["result"][0]["directoryError"], "directory_unavailable");
    assert_eq!(
        store.microsoft_directory_failing_mappings().await.unwrap(),
        1
    );
    let id = body["result"][0]["bindingId"].as_str().unwrap();
    store
        .set_external_group_binding_enabled(id, false, "test")
        .await
        .unwrap();
    assert_eq!(
        store.microsoft_directory_failing_mappings().await.unwrap(),
        0
    );
    assert_eq!(
        store.group_directory_summaries(Some(TEAM)).await.unwrap()[TEAM].2,
        0
    );
    assert_eq!(refresh(&f, &admin).await.0, StatusCode::OK);
    pass(&f).await;
    assert_eq!(f.provider.state.lock().unwrap().graph_requests.len(), 1);
}

#[tokio::test]
async fn microsoft_directory_jit_uses_graph_and_existing_login_leaves_evidence_and_profile_alone() {
    let f = oidc_browser_fixture_with(false, true).await;
    db(&f)
        .await
        .execute(
            "UPDATE groups SET auto_enroll_new_microsoft_users=1 WHERE group_id=$1",
            &[&TEAM],
        )
        .await
        .unwrap();
    let admin = token(&f, "admin", PrincipalRole::Admin).await;
    enable_directory_with_mappings(&f).await;
    list(&f, GROUP_ID, vec![]);
    assert_eq!(refresh(&f, &admin).await.0, StatusCode::OK);
    let mut claims = FakeTokenClaims::valid(FIXED_NOW);
    claims.groups = FakeGroupClaims::Overage;
    queue(&f, 404, None, resource_not_found());
    let (_, refused) = sign_in(&f, None, claims.clone(), "jit-gone").await;
    assert_callback_error(&refused, "directory_unavailable", "jit-gone");
    queue(&f, 200, None, member(USER_OBJECT_ID, true));
    queue(&f, 200, None, json!({"value":[{"id":GROUP_ID}]}));
    let (_, response) = sign_in(&f, None, claims.clone(), "jit-directory").await;
    assert_signed_in(&response);
    let id = f
        .store
        .list_principals()
        .await
        .unwrap()
        .into_iter()
        .find(|p| p.principal_id != "admin")
        .unwrap()
        .principal_id;
    assert_eq!(evidence(&f, &id).await, [GROUP_ID]);
    let method = f.store.list_login_methods(&id).await.unwrap().remove(0);
    assert!(
        f.store
            .oidc_membership_renewal(&method.login_method_id)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        db(&f)
            .await
            .query_one(
                "SELECT count(*) FROM principal_groups WHERE principal_id=$1 AND group_id=$2",
                &[&&id, &&TEAM.to_string()]
            )
            .await
            .unwrap()
            .get::<_, i64>(0),
        0
    );
    let before = f.store.principal(&id).await.unwrap();
    assert_eq!(before.display_name.as_deref(), Some("Directory Person"));
    let n = f.provider.state.lock().unwrap().graph_requests.len();
    let (_, existing) = sign_in(&f, None, claims, "existing-directory").await;
    assert_signed_in(&existing);
    assert!(
        f.store
            .oidc_membership_renewal(&method.login_method_id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(f.provider.issued_refresh_tokens().is_empty());
    assert!(
        f.provider
            .requested_scopes()
            .iter()
            .all(|scopes| scopes == &["openid", "profile", "email"])
    );
    assert_eq!(evidence(&f, &id).await, [GROUP_ID]);
    let after = f.store.principal(&id).await.unwrap();
    assert_eq!(
        (after.display_name, after.email),
        (before.display_name, before.email)
    );
    assert_eq!(f.provider.state.lock().unwrap().graph_requests.len(), n);
}

async fn wait_for_graph(f: &OidcBrowserFixture) {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while f.provider.state.lock().unwrap().next_graph_gate.is_some() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}
fn hold_graph(f: &OidcBrowserFixture) -> Arc<tokio::sync::Semaphore> {
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    f.provider.state.lock().unwrap().next_graph_gate = Some(gate.clone());
    gate
}

async fn wait_for_directory_pass(f: &OidcBrowserFixture) {
    let state = f.broker.state();
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        state.directory_refresh.pass_finished.notified(),
    )
    .await
    .expect("directory pass did not finish");
}

#[tokio::test]
async fn microsoft_directory_worker_retries_only_a_pass_that_could_not_reach_microsoft() {
    use std::time::Duration;
    let f = oidc_browser_fixture(false).await;
    f.store
        .create_external_group_binding(ExternalGroupBindingCreateRequest {
            external_group_id: TENANT_ID.into(),
            group_id: TEAM.into(),
            actor: "test".into(),
        })
        .await
        .unwrap();
    let ids: Vec<_> = f
        .store
        .directory_mappings(None, true)
        .await
        .unwrap()
        .into_iter()
        .map(|mapping| mapping.external_group_id)
        .collect();
    f.provider
        .state
        .lock()
        .unwrap()
        .app_token_responses
        .push_back(fake_response(503, None, FakeBody::Json(json!({}))));
    let mut config = f.config.clone();
    config.browser_auth.oidc.microsoft.directory_enabled = true;
    f.broker.state().directory_refresh.pause_timer();
    f.broker.reload_config(&config).await;
    wait_for_directory_pass(&f).await;
    assert_eq!(f.provider.state.lock().unwrap().app_tokens, 1);
    assert!(f.provider.state.lock().unwrap().graph_requests.is_empty());

    // Each delay is determined by the previous pass. The first ended at the token endpoint.
    for (delay, responses) in [
        (300, [503, 503]),
        (300, [200, 200]),
        (3600, [200, 503]),
        (3600, [404, 404]),
        (3600, [404, 503]),
        (3600, [200, 200]),
    ] {
        for (id, status) in ids.iter().zip(responses) {
            if status == 200 {
                list(&f, id, vec![]);
            } else if status == 404 {
                queue(&f, status, None, resource_not_found());
            } else {
                queue(&f, status, None, json!({}));
            }
        }
        // Check the full scheduled interval and the final second independently.
        let state = f.broker.state();
        state
            .directory_refresh
            .advance_timer(Duration::from_secs(delay), Duration::from_secs(delay - 1))
            .await;
        state
            .directory_refresh
            .advance_timer(Duration::from_secs(1), Duration::from_secs(1))
            .await;
        wait_for_directory_pass(&f).await;
        assert!(f.provider.state.lock().unwrap().graph_responses.is_empty());
    }
    for mapping in f.store.directory_mappings(None, true).await.unwrap() {
        f.store
            .set_directory_binding_enabled(&mapping.binding_id, false, "test", None)
            .await
            .unwrap();
    }
    let before = f.provider.state.lock().unwrap().graph_requests.len();
    for _ in 0..2 {
        let state = f.broker.state();
        state
            .directory_refresh
            .advance_timer(Duration::from_secs(3600), Duration::from_secs(3599))
            .await;
        state
            .directory_refresh
            .advance_timer(Duration::from_secs(1), Duration::from_secs(1))
            .await;
        wait_for_directory_pass(&f).await;
    }
    assert_eq!(
        f.provider.state.lock().unwrap().graph_requests.len(),
        before
    );
}

#[tokio::test]
async fn microsoft_directory_timer_retries_total_account_outages_without_mappings() {
    let f = oidc_browser_fixture(false).await;
    let state = f.broker.state();
    enable_directory(&f).await;
    let run = || crate::directory_refresh::refresh_accounts(&state, state.current());
    assert_eq!(run().await, RefreshOutcome::Normal);
    link_test_account(&f, "a", USER_OBJECT_ID).await;
    queue(&f, 503, None, json!({}));
    assert_eq!(run().await, RefreshOutcome::MicrosoftUnavailable);
    assert!(f.store.microsoft_blocked_at("a").await.unwrap().is_none());

    // A definitive missing user and a successful read both end the outage.
    link_test_account(&f, "b", CLIENT_ID).await;
    queue_user(&f, USER_OBJECT_ID, 503, json!({}));
    queue_user(&f, CLIENT_ID, 404, resource_not_found());
    assert_eq!(run().await, RefreshOutcome::Normal);
    assert!(f.store.microsoft_blocked_at("b").await.unwrap().is_some());
    assert!(f.store.microsoft_blocked_at("a").await.unwrap().is_none());
    queue_user(&f, USER_OBJECT_ID, 200, user());
    queue_user(&f, CLIENT_ID, 503, json!({}));
    assert_eq!(run().await, RefreshOutcome::Normal);
    assert!(f.provider.state.lock().unwrap().graph_by_path.is_empty());
    assert_eq!(f.provider.state.lock().unwrap().graph_requests.len(), 5);
}

#[tokio::test]
async fn microsoft_directory_worker_checks_accounts_when_all_mappings_are_refused() {
    let f = oidc_browser_fixture(false).await;
    token(&f, "local-admin", PrincipalRole::Admin).await;
    link_test_account(&f, "disable", USER_OBJECT_ID).await;
    link_test_account(&f, "restore", CLIENT_ID).await;
    let mappings = add_mapping(&f, TENANT_ID).await;
    let mut disabled = member(USER_OBJECT_ID, true);
    disabled["mail"] = json!("disable@example.test");
    let mut restored = member(CLIENT_ID, false);
    restored["mail"] = json!("restore@example.test");
    for id in &mappings {
        list(&f, id, vec![disabled.clone(), restored.clone()]);
    }
    let mut config = f.config.clone();
    config.browser_auth.oidc.microsoft.directory_enabled = true;
    f.broker.state().directory_refresh.pause_timer();
    f.broker.reload_config(&config).await;
    wait_for_directory_pass(&f).await;
    assert_eq!(f.store.principal("disable").await.unwrap().status, "active");
    assert!(
        f.store
            .microsoft_blocked_at("restore")
            .await
            .unwrap()
            .is_some()
    );

    for _ in &mappings {
        queue(&f, 403, None, json!({}));
    }
    disabled["accountEnabled"] = json!(false);
    restored["accountEnabled"] = json!(true);
    restored["displayName"] = json!("Restored Person");
    restored["mail"] = json!("restored@example.test");
    queue_user(&f, CLIENT_ID, 200, restored);
    queue_user(&f, USER_OBJECT_ID, 200, disabled);
    f.broker
        .state()
        .directory_refresh
        .advance_timer(
            std::time::Duration::from_secs(3600),
            std::time::Duration::from_secs(3601),
        )
        .await;
    wait_for_directory_pass(&f).await;

    assert_eq!(
        f.store.principal("disable").await.unwrap().status,
        "disabled"
    );
    assert!(
        f.store
            .microsoft_blocked_at("disable")
            .await
            .unwrap()
            .is_some()
    );
    let principal = f.store.principal("restore").await.unwrap();
    assert_eq!(principal.status, "active");
    assert_eq!(f.store.microsoft_blocked_at("restore").await.unwrap(), None);
    assert_eq!(principal.display_name.as_deref(), Some("Restored Person"));
    assert_eq!(principal.email.as_deref(), Some("restored@example.test"));
    let outcomes = f.store.directory_mappings(Some(TEAM), true).await.unwrap();
    assert_eq!(outcomes.len(), 2);
    assert!(
        outcomes
            .iter()
            .all(|m| m.directory_error.as_deref() == Some("directory_unavailable"))
    );
    let provider = f.provider.state.lock().unwrap();
    assert!(provider.graph_responses.is_empty());
    assert!(provider.graph_by_path.is_empty());
}

#[tokio::test]
async fn microsoft_directory_worker_checks_accounts_when_one_mapping_is_refused() {
    let f = oidc_browser_fixture(false).await;
    token(&f, "local-admin", PrincipalRole::Admin).await;
    link_test_account(&f, "disputed", USER_OBJECT_ID).await;
    link_test_account(&f, "outside", CLIENT_ID).await;
    add_mapping(&f, TENANT_ID).await;
    let mappings = add_mapping(&f, CLIENT_ID).await;
    list(&f, &mappings[0], vec![member(USER_OBJECT_ID, true)]);
    list(&f, &mappings[1], vec![member(USER_OBJECT_ID, false)]);
    queue(&f, 403, None, json!({}));
    // The deciding by-ID read runs before the membership commit. The uncovered
    // account then gets its own by-ID read during the account pass.
    queue(&f, 200, None, member(USER_OBJECT_ID, true));
    let mut outside = member(CLIENT_ID, true);
    outside["mail"] = json!("outside@example.test");
    queue(&f, 200, None, outside);
    let mut config = f.config.clone();
    config.browser_auth.oidc.microsoft.directory_enabled = true;
    f.broker.reload_config(&config).await;
    wait_for_directory_pass(&f).await;

    let mut expected = mappings[..2].to_vec();
    expected.sort();
    assert_eq!(evidence(&f, "disputed").await, expected);
    assert_eq!(
        f.store.principal("outside").await.unwrap().email.as_deref(),
        Some("outside@example.test")
    );
    let outcomes = f.store.directory_mappings(Some(TEAM), true).await.unwrap();
    assert!(
        outcomes[..2]
            .iter()
            .all(|m| m.directory_error.is_none() && m.directory_refreshed_at.is_some())
    );
    assert_eq!(
        outcomes[2].directory_error.as_deref(),
        Some("directory_unavailable")
    );
    assert!(f.provider.state.lock().unwrap().graph_responses.is_empty());
}

#[tokio::test]
async fn microsoft_directory_worker_bounds_graph_refusals_and_retries_in_five_minutes() {
    use std::time::Duration;
    let f = oidc_browser_fixture(false).await;
    token(&f, "local-admin", PrincipalRole::Admin).await;
    let mappings = add_mapping(&f, TENANT_ID).await;
    let mut members = vec![];
    for n in 0..10 {
        let id = format!("11111111-1111-4111-8111-{n:012}");
        link_test_account(&f, &format!("person-{n}"), &id).await;
        let mut person = member(&id, true);
        person["mail"] = json!(format!("person-{n}@example.test"));
        members.push(person);
    }
    for id in &mappings {
        list(&f, id, members.clone());
    }
    let mut config = f.config.clone();
    config.browser_auth.oidc.microsoft.directory_enabled = true;
    f.broker.state().directory_refresh.pause_timer();
    f.broker.reload_config(&config).await;
    wait_for_directory_pass(&f).await;
    let principals = f.store.list_principals().await.unwrap();
    let mut expected = mappings;
    expected.sort();
    let requests = || {
        let fake = f.provider.state.lock().unwrap();
        (fake.app_tokens, fake.graph_requests.len())
    };
    for n in 0..10 {
        assert_eq!(evidence(&f, &format!("person-{n}")).await, expected);
    }
    // Script enough refusals to measure an unbounded pass as well.
    for _ in 0..24 {
        queue(&f, 403, None, json!({}));
    }
    for delay in [3600, 300] {
        let before = requests();
        let prior_mappings = f.store.directory_mappings(None, true).await.unwrap();
        let state = f.broker.state();
        state
            .directory_refresh
            .advance_timer(Duration::from_secs(delay), Duration::from_secs(delay - 1))
            .await;
        assert_eq!(requests(), before);
        state
            .directory_refresh
            .advance_timer(Duration::from_secs(1), Duration::from_secs(1))
            .await;
        wait_for_directory_pass(&f).await;
        {
            let fake = f.provider.state.lock().unwrap();
            let attempted = &fake.graph_requests[before.1..];
            let accounts = attempted
                .iter()
                .filter(|url| url.contains("/users/"))
                .count();
            assert!((1..=4).contains(&accounts), "{accounts} by-ID reads");
            assert_eq!(attempted.len(), prior_mappings.len() + accounts);
            let tokens = fake.app_tokens - before.0;
            assert!(
                (1..=attempted.len()).contains(&tokens),
                "{tokens} token requests"
            );
        }
        assert_eq!(f.store.list_principals().await.unwrap(), principals);
        for n in 0..10 {
            let id = format!("person-{n}");
            assert_eq!(f.store.microsoft_blocked_at(&id).await.unwrap(), None);
            assert_eq!(evidence(&f, &id).await, expected);
        }
        for (old, new) in prior_mappings
            .iter()
            .zip(f.store.directory_mappings(None, true).await.unwrap())
        {
            assert!(new.read_seq > old.read_seq);
            assert_eq!(
                new.directory_error.as_deref(),
                Some("directory_unavailable")
            );
            assert_eq!(new.directory_refreshed_at, old.directory_refreshed_at);
        }
    }
}

#[tokio::test]
async fn microsoft_directory_timer_bounds_refusals_during_by_id_reads() {
    for disputed in [true, false] {
        let f = oidc_browser_fixture(false).await;
        let mappings = add_mapping(&f, TENANT_ID).await;
        let mut people = vec![];
        for n in 0..10 {
            let id = format!("11111111-1111-4111-8111-{n:012}");
            link_test_account(&f, &format!("person-{n}"), &id).await;
            people.push(id);
        }
        enable_directory_with_mappings(&f).await;
        for (i, id) in mappings.iter().enumerate() {
            // Two disputed accounts require sequential deciding reads before
            // the commit. The remaining accounts use the concurrent by-ID pass.
            let mut members = vec![member(&people[9], true)];
            if disputed {
                members.extend(people[..2].iter().map(|id| member(id, i == 0)));
            }
            list(&f, id, members);
        }
        for _ in &people {
            queue(&f, 401, None, json!({}));
        }
        pass(&f).await;
        {
            let fake = f.provider.state.lock().unwrap();
            let attempted = fake
                .graph_requests
                .iter()
                .filter(|url| url.contains("/users/"))
                .count();
            let bound = if disputed { 1 } else { 4 };
            assert!(
                (1..=bound).contains(&attempted),
                "{attempted} by-ID reads, bound {bound}"
            );
            assert!(fake.app_tokens <= bound);
        }
        for n in 0..9 {
            let id = format!("person-{n}");
            assert_eq!(f.store.microsoft_blocked_at(&id).await.unwrap(), None);
            assert!(evidence(&f, &id).await.is_empty());
        }
        // A refusal must not discard the successful list result for this account.
        let mut expected = mappings;
        expected.sort();
        assert_eq!(evidence(&f, "person-9").await, expected);
        assert_eq!(
            f.store
                .principal("person-9")
                .await
                .unwrap()
                .display_name
                .as_deref(),
            Some("Directory Person")
        );
    }
}

#[tokio::test]
async fn last_administrator_signs_in_after_entra_restores_the_same_object() {
    use tracing::instrument::WithSubscriber;
    let _guard = crate::observability::tracing_capture_test_lock()
        .lock()
        .await;
    let _registration = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
    let log = tempfile::NamedTempFile::new().unwrap();
    let dispatch = tracing::Dispatch::new(
        tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::WARN)
            .with_writer(log.as_file().try_clone().unwrap())
            .finish(),
    );
    tracing_core::callsite::rebuild_interest_cache();
    let mut f = oidc_browser_fixture_custom(
        false,
        false,
        temp_path("administrator-notice.audit.jsonl"),
        |config| {
            config.identity.mode = "optional".into();
        },
    )
    .with_subscriber(dispatch.clone())
    .await;
    let admin = token(&f, "sole-admin", PrincipalRole::Admin).await;
    let ordinary = token(&f, "ordinary", PrincipalRole::User).await;
    let auditor = token(&f, "auditor", PrincipalRole::Auditor).await;
    assert_eq!(
        get(&f, &ordinary, "/v1/me").await.1["systemAttention"],
        false
    );
    enable_test_password(&f, &admin, "ordinary", true).await;
    f.store
        .link_oidc_login_method(agent_access_core::OidcLoginMethodLinkRequest {
            principal_id: "sole-admin".into(),
            user_object_id: USER_OBJECT_ID.into(),
            actor: "test".into(),
        })
        .await
        .unwrap();
    let mut config = f.config.clone();
    config.browser_auth.oidc.microsoft.directory_enabled = true;
    list(&f, GROUP_ID, vec![]);
    queue(&f, 404, None, resource_not_found());
    f.broker.reload_config(&config).await;
    wait_for_directory_pass(&f).await;
    assert_eq!(f.store.active_admin_principal_count().await.unwrap(), 0);
    assert!(
        f.store
            .microsoft_blocked_at("sole-admin")
            .await
            .unwrap()
            .is_some()
    );

    for bearer in [&ordinary, &auditor] {
        let (status, me) = get(&f, bearer, "/v1/me").await;
        assert_eq!(status, StatusCode::OK, "{me}");
        assert_eq!(me["systemAttention"], true);
    }
    let (status, anonymous) = cookie_read(&f, "/v1/me", None).await;
    assert_eq!(status, StatusCode::OK, "{anonymous}");
    assert_eq!(anonymous["authenticated"], false);
    assert!(anonymous.get("systemAttention").is_none());
    let cookie = local_login_cookie(&f, "ordinary").await;
    let (status, me) = cookie_read(&f, "/v1/me", Some(&cookie)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(me["reasonCode"], "password_change_required");
    assert!(me.get("systemAttention").is_none());
    for session_cookie in [None, Some(cookie.as_str())] {
        let (status, session) = cookie_read(&f, "/v1/auth/session", session_cookie).await;
        assert_eq!(status, StatusCode::OK, "{session}");
        assert_eq!(session["result"]["authenticated"], session_cookie.is_some());
        assert!(session["result"].get("systemAttention").is_none());
    }

    // Persist the block across both switch states and restart in it. The startup
    // warning and the warning after the first pass are separate from the block event.
    let offset = log.as_file().metadata().unwrap().len() as usize;
    f.broker.reload_config(&f.config).await;
    assert_eq!(
        get(&f, &ordinary, "/v1/me").await.1["systemAttention"],
        true
    );
    list(&f, GROUP_ID, vec![]);
    queue(&f, 404, None, resource_not_found());
    drop(f.app);
    f.broker.stop().await;
    f.broker = TestBroker::start_with(
        TestBroker::config_builder(&config)
            .microsoft_oidc_components(Arc::new(f.provider.clone()), Arc::new(f.clock.clone())),
    )
    .with_subscriber(dispatch)
    .await;
    f.app = f.broker.app();
    wait_for_directory_pass(&f).await;
    let text = std::fs::read_to_string(log.path()).unwrap();
    let warnings: Vec<_> = text[offset..]
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|event| {
            event["level"] == "WARN"
                && event["fields"]["event"] == "microsoft_directory_no_active_administrator"
        })
        .map(|event| event["fields"]["trigger"].clone())
        .collect();
    assert_eq!(warnings, ["reload", "startup", "refresh"]);

    // A blocked principal needs a by-ID read even when an enabled entry appears in a list.
    list(&f, GROUP_ID, vec![user()]);
    queue(&f, 200, None, user());
    pass(&f).await;
    assert!(
        f.provider
            .state
            .lock()
            .unwrap()
            .graph_requests
            .last()
            .unwrap()
            .contains(&format!("/users/{USER_OBJECT_ID}?"))
    );
    assert_eq!(f.store.active_admin_principal_count().await.unwrap(), 1);
    assert_eq!(
        f.store.microsoft_blocked_at("sole-admin").await.unwrap(),
        None
    );
    for bearer in [&ordinary, &auditor] {
        assert_eq!(get(&f, bearer, "/v1/me").await.1["systemAttention"], false);
    }
    let (_, login) = sign_in(
        &f,
        None,
        FakeTokenClaims::valid(FIXED_NOW),
        "restored-admin",
    )
    .await;
    assert_signed_in(&login);
}

async fn enable_test_password(f: &OidcBrowserFixture, admin: &str, id: &str, must_change: bool) {
    let (status, result) = admin_write(f, admin, Method::POST,
        &format!("/v1/admin/principals/{id}/login-methods/local-password/enable"),
        Some(json!({"password":"temporary-fixture-passphrase", "acknowledgeSeparateSignIn":true, "mustChangePassword":must_change}))).await;
    assert_eq!(status, StatusCode::OK, "{result}");
}

async fn local_login_cookie(f: &OidcBrowserFixture, id: &str) -> String {
    let response = f
        .app
        .clone()
        .oneshot(
            Request::post("/v1/auth/local/login")
                .extension(ConnectInfo(
                    "127.0.0.1:19001".parse::<SocketAddr>().unwrap(),
                ))
                .header(
                    agent_access_provider::REQUEST_ID_HEADER,
                    "local-recovery-login",
                )
                .header("Host", "broker.example.test")
                .header("Origin", "https://broker.example.test")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"principalId":id,"password":"temporary-fixture-passphrase"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    session_cookie(&response).unwrap()
}

async fn cookie_read(
    f: &OidcBrowserFixture,
    uri: &str,
    cookie: Option<&str>,
) -> (StatusCode, Value) {
    let mut request = Request::get(uri)
        .extension(ConnectInfo(
            "127.0.0.1:19001".parse::<SocketAddr>().unwrap(),
        ))
        .header(agent_access_provider::REQUEST_ID_HEADER, "recovery-read");
    if let Some(cookie) = cookie {
        request = request.header("cookie", cookie);
    }
    let response = f
        .app
        .clone()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    (
        response.status(),
        super::super::super::response_json(response).await,
    )
}

/// Execute the guide's batch in its own connection, then follow its final-row check.
async fn run_documented_promotion(
    store: &agent_access_core::ManagedStore,
    deployment: &str,
    id: &str,
) -> Result<bool, tokio_postgres::Error> {
    let recovery = include_str!("../../../../docs/operator-guide.md")
        .split_once("**Temporarily promote an existing user")
        .unwrap()
        .1;
    // Substitute the test values as quoted SQL literals, as psql does.
    let quote = |value: &str| format!("'{}'", value.replace('\'', "''"));
    let sql = recovery
        .split_once("```sql\n")
        .unwrap()
        .1
        .split_once("\n```")
        .unwrap()
        .0
        .replace(":'deployment_id'", &quote(deployment))
        .replace(":'principal_id'", &quote(id));
    let conn = store.pg_client().await;
    let mut promoted = Vec::new();
    for message in conn.simple_query(&sql).await? {
        if let tokio_postgres::SimpleQueryMessage::Row(row) = message
            && row
                .columns()
                .first()
                .is_some_and(|column| column.name() == "promoted_principal_id")
        {
            promoted.push(row.get(0).unwrap().to_owned());
        }
    }
    let success = promoted == [id];
    conn.batch_execute(if success { "COMMIT" } else { "ROLLBACK" })
        .await?;
    Ok(success)
}

#[tokio::test]
async fn documented_database_recovery_promotes_one_user_while_the_last_admin_stays_blocked() {
    use agent_access_core::{
        AccessKeyTypesWrite, PrincipalAccessKeyTypes, PrincipalAccessPatchRequest,
    };
    let mut f = oidc_browser_fixture_custom(
        false,
        true,
        temp_path("database-recovery.audit.jsonl"),
        |c| {
            c.access_key_types.insert(
                "personal".into(),
                agent_access_core::AccessKeyTypeConfig {
                    display_name: "Personal".into(),
                    description: None,
                    lifetime_options: vec!["1h".into()],
                    default_lifetime: "1h".into(),
                    self_service: true,
                },
            );
        },
    )
    .await;
    let admin = token(&f, "sole-admin", PrincipalRole::Admin).await;
    let auditor = token(&f, "temporary-admin", PrincipalRole::Auditor).await;
    let observer = token(&f, "observer", PrincipalRole::User).await;
    token(&f, "disabled-user", PrincipalRole::User).await;
    assert!(
        admin_write(
            &f,
            &admin,
            Method::PATCH,
            "/v1/admin/principals/disabled-user",
            Some(json!({"status":"disabled"}))
        )
        .await
        .0
        .is_success()
    );
    assert!(
        admin_write(
            &f,
            &admin,
            Method::POST,
            "/v1/admin/principals",
            Some(json!({"principalId":"robot","kind":"service_account"}))
        )
        .await
        .0
        .is_success()
    );
    enable_test_password(&f, &admin, "temporary-admin", false).await;
    f.store
        .link_oidc_login_method(agent_access_core::OidcLoginMethodLinkRequest {
            principal_id: "sole-admin".into(),
            user_object_id: USER_OBJECT_ID.into(),
            actor: "test".into(),
        })
        .await
        .unwrap();
    {
        let runtime = f.broker.runtime();
        f.store
            .patch_principal_access_with_access_key_types(
                PrincipalAccessPatchRequest {
                    principal_id: "temporary-admin".into(),
                    role: None,
                    self_service_enabled: None,
                    agent_token_issuance: None,
                    actor: "test".into(),
                },
                Some(AccessKeyTypesWrite {
                    setting: &PrincipalAccessKeyTypes::new(vec!["personal".into()], vec![])
                        .unwrap(),
                    configured: runtime.access_key_types(),
                }),
                runtime.execution_context_registry(),
            )
            .await
            .unwrap();
    }
    let mut config = f.config.clone();
    config.browser_auth.oidc.microsoft.directory_enabled = true;
    list(&f, GROUP_ID, vec![]);
    queue(&f, 404, None, resource_not_found());
    f.broker.reload_config(&config).await;
    wait_for_directory_pass(&f).await;
    let before = f
        .store
        .microsoft_blocked_at("sole-admin")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        get(&f, &observer, "/v1/me").await.1["systemAttention"],
        true
    );

    list(&f, GROUP_ID, vec![]);
    queue(&f, 404, None, resource_not_found());
    drop(f.app);
    f.broker.stop().await;
    {
        let deployment = config
            .managed_store
            .as_ref()
            .unwrap()
            .deployment_id
            .unwrap()
            .to_string();
        let conn = f.store.pg_client().await;
        assert!(
            !run_documented_promotion(
                &f.store,
                "00000000-0000-0000-0000-000000000000",
                "temporary-admin"
            )
            .await
            .unwrap()
        );
        assert_eq!(f.store.active_admin_principal_count().await.unwrap(), 0);
        for ineligible in ["does-not-exist", "sole-admin", "disabled-user", "robot"] {
            assert!(
                !run_documented_promotion(&f.store, &deployment, ineligible)
                    .await
                    .unwrap(),
                "{ineligible}"
            );
            assert_eq!(f.store.active_admin_principal_count().await.unwrap(), 0);
        }
        // A failure after promotion closes the batch connection and rolls back the role.
        conn.batch_execute(
            "CREATE FUNCTION main.fail_test_recovery() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
            RAISE EXCEPTION 'test recovery rollback' USING ERRCODE = '58000';
         END $$;
         CREATE TRIGGER fail_test_recovery BEFORE UPDATE OF revoked_at ON main.broker_tokens
         FOR EACH ROW EXECUTE FUNCTION main.fail_test_recovery();",
        )
        .await
        .unwrap();
        assert!(
            run_documented_promotion(&f.store, &deployment, "temporary-admin")
                .await
                .is_err()
        );
        assert_eq!(f.store.active_admin_principal_count().await.unwrap(), 0);
        conn.batch_execute("DROP TRIGGER fail_test_recovery ON main.broker_tokens; DROP FUNCTION main.fail_test_recovery();").await
            .unwrap();
        assert!(
            run_documented_promotion(&f.store, &deployment, "temporary-admin")
                .await
                .unwrap()
        );
        assert!(
            !run_documented_promotion(&f.store, &deployment, "observer")
                .await
                .unwrap()
        );
        assert_eq!(f.store.active_admin_principal_count().await.unwrap(), 1);
        let retained: String = conn.query_one("SELECT access_key_type FROM principal_access_key_types WHERE principal_id='temporary-admin'", &[]).await.unwrap().get(0);
        assert_eq!(retained, "personal");
        let revoked_by: String = conn.query_one("SELECT revoked_by FROM broker_tokens WHERE principal_id='temporary-admin' AND token_class='admin' AND revoked_at IS NOT NULL", &[]).await.unwrap().get(0);
        assert_eq!(revoked_by, "operator-database-recovery");
    }
    f.broker = TestBroker::start_with(
        TestBroker::config_builder(&config)
            .microsoft_oidc_components(Arc::new(f.provider.clone()), Arc::new(f.clock.clone())),
    )
    .await;
    f.app = f.broker.app();
    wait_for_directory_pass(&f).await;
    assert_eq!(
        f.store.microsoft_blocked_at("sole-admin").await.unwrap(),
        Some(before)
    );
    assert_ne!(
        get(&f, &auditor, "/v1/admin/principals").await.0,
        StatusCode::OK
    );
    let cookie = local_login_cookie(&f, "temporary-admin").await;
    let (status, session) = cookie_read(&f, "/v1/auth/session", Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK);
    let session = &session["result"];
    assert_eq!(session["role"], "admin");
    let write = f
        .app
        .clone()
        .oneshot(
            Request::post("/v1/admin/groups")
                .extension(ConnectInfo(
                    "127.0.0.1:19001".parse::<SocketAddr>().unwrap(),
                ))
                .header(
                    agent_access_provider::REQUEST_ID_HEADER,
                    "recovered-admin-write",
                )
                .header("cookie", &cookie)
                .header(
                    session["csrfHeader"].as_str().unwrap(),
                    session["csrfToken"].as_str().unwrap(),
                )
                .header("Host", "broker.example.test")
                .header("Origin", "https://broker.example.test")
                .header("content-type", "application/json")
                .body(Body::from(json!({"groupId":"recovered"}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(write.status(), StatusCode::OK);
    assert!(f.store.group("recovered").await.is_ok());
    assert_eq!(
        cookie_read(&f, "/v1/me", Some(&cookie)).await.1["systemAttention"],
        false
    );
    assert_eq!(
        get(&f, &observer, "/v1/me").await.1["systemAttention"],
        false
    );
}

#[tokio::test]
async fn management_bootstrap_creates_a_local_admin_and_managed_startup_repopulates_membership() {
    // Referenced access-key types are deliberately outside this recovery path. See
    // access_key_types_and_account_usernames_validate_their_settings_and_prerequisites,
    // a_start_is_refused_while_a_saved_setting_names_an_access_key_type_the_configuration_lacks
    // and a_reload_is_refused_while_a_saved_setting_names_an_access_key_type_it_removes.
    let mut f = oidc_browser_fixture_with(false, true).await;
    let (_, login) = sign_in(
        &f,
        None,
        FakeTokenClaims::valid(FIXED_NOW),
        "before-bootstrap",
    )
    .await;
    assert_signed_in(&login);
    let cookie = session_cookie(&login).unwrap();
    let method = microsoft_method_id(&f).await;
    let person = f
        .store
        .list_principals()
        .await
        .unwrap()
        .remove(0)
        .principal_id;
    token(&f, "sole-admin", PrincipalRole::Admin).await;
    f.store
        .link_oidc_login_method(agent_access_core::OidcLoginMethodLinkRequest {
            principal_id: "sole-admin".into(),
            user_object_id: TENANT_ID.into(),
            actor: "test".into(),
        })
        .await
        .unwrap();
    let mut managed = f.config.clone();
    managed.browser_auth.oidc.microsoft.directory_enabled = true;
    managed.usernames.email_domains = vec!["example.test".into()];
    managed.access_key_types.insert(
        "unused".into(),
        agent_access_core::AccessKeyTypeConfig {
            display_name: "Unused".into(),
            description: None,
            lifetime_options: vec!["1h".into()],
            default_lifetime: "1h".into(),
            self_service: false,
        },
    );
    f.clock.advance_seconds(1);
    list(&f, GROUP_ID, vec![user()]);
    queue(&f, 404, None, resource_not_found());
    f.broker.reload_config(&managed).await;
    wait_for_directory_pass(&f).await;
    assert_eq!(f.store.active_admin_principal_count().await.unwrap(), 0);
    assert_eq!(evidence(&f, &person).await, [GROUP_ID]);
    assert!(
        f.store
            .oidc_membership_renewal(&method)
            .await
            .unwrap()
            .is_some()
    );

    let secret = tempfile::NamedTempFile::new().unwrap();
    let bearer = "fixture-classless-recovery-credential";
    std::fs::write(secret.path(), bearer).unwrap();
    let mut recovery = managed.clone();
    recovery.browser_auth.oidc.microsoft.directory_enabled = false;
    recovery.browser_auth.oidc.microsoft.enabled = false;
    recovery.usernames = Default::default();
    recovery.access_key_types.clear();
    recovery.identity.authority = "toml".into();
    recovery.identity.sources = vec![IdentitySourceConfig {
        name: "bootstrap".into(),
        kind: "static_principals".into(),
        header: "Authorization".into(),
        scheme: "Bearer".into(),
        principals: vec![agent_access_core::StaticPrincipalConfig {
            principal: "bootstrap".into(),
            token_refs: vec![format!("file:{}", secret.path().display())],
        }],
    }];
    recovery.management.allow_classless_admin_identities = true;
    recovery.management.admin_principals = vec!["bootstrap".into()];
    agent_access_core::validate_broker_config(&recovery).unwrap();
    drop(f.app);
    f.broker.stop().await;
    f.broker = TestBroker::start_config(&recovery).await;
    f.app = f.broker.app();
    assert!(evidence(&f, &person).await.is_empty());
    assert!(
        f.store
            .oidc_membership_renewal(&method)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        f.store
            .resolve_browser_session(
                f.broker.runtime().broker_token_hasher().unwrap(),
                cookie.strip_prefix("aab_session=").unwrap()
            )
            .await
            .is_err()
    );
    let (status, result) = admin_write(
        &f,
        bearer,
        Method::POST,
        "/v1/admin/principals",
        Some(json!({"principalId":"local-admin","kind":"user","role":"admin"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{result}");
    assert_eq!(
        result["result"].get("microsoftBlockedAt"),
        Some(&Value::Null)
    );
    let (status, result) = admin_write(&f, bearer, Method::POST, "/v1/admin/principals/local-admin/login-methods/local-password/enable", Some(json!({"password":"temporary-fixture-passphrase","acknowledgeSeparateSignIn":true,"mustChangePassword":true}))).await;
    assert_eq!(status, StatusCode::OK, "{result}");

    list(&f, GROUP_ID, vec![user()]);
    queue(&f, 404, None, resource_not_found());
    drop(f.app);
    f.broker.stop().await;
    f.broker = TestBroker::start_with(
        TestBroker::config_builder(&managed)
            .microsoft_oidc_components(Arc::new(f.provider.clone()), Arc::new(f.clock.clone())),
    )
    .await;
    f.app = f.broker.app();
    wait_for_directory_pass(&f).await;
    assert_eq!(evidence(&f, &person).await, [GROUP_ID]);
    assert_eq!(f.store.active_admin_principal_count().await.unwrap(), 1);
    let response = f
        .app
        .clone()
        .oneshot(
            Request::post("/v1/auth/local/login")
                .extension(ConnectInfo(
                    "127.0.0.1:19001".parse::<SocketAddr>().unwrap(),
                ))
                .header(
                    agent_access_provider::REQUEST_ID_HEADER,
                    "recovered-local-admin",
                )
                .header("Host", "broker.example.test")
                .header("Origin", "https://broker.example.test")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"principalId":"local-admin","password":"temporary-fixture-passphrase"})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(session_cookie(&response).is_some());
    let body = super::super::super::response_json(response).await;
    let session = &body["result"];
    assert_eq!(session["role"], "admin");
    assert_eq!(
        session["signInMethods"],
        json!({"localPassword":"active","microsoft":"absent"})
    );
}

#[tokio::test]
async fn microsoft_directory_new_method_waiting_to_commit_survives_older_refresh() {
    let f = oidc_browser_fixture(false).await;
    let admin = token(&f, "admin", PrincipalRole::Admin).await;
    let snap = enable_directory_with_mappings(&f).await;
    list(&f, GROUP_ID, vec![]);
    assert_eq!(refresh(&f, &admin).await.0, StatusCode::OK);
    let state = f.broker.state();
    let barrier = Arc::new(crate::state::McpBlockingBarrier::default());
    *state.sign_in_completion_barrier.lock().unwrap() = Some(barrier.clone());
    queue(&f, 200, None, user());
    queue(&f, 200, None, json!({"value":[{"id":GROUP_ID}]}));
    let sign = sign_in(
        &f,
        None,
        FakeTokenClaims::valid(FIXED_NOW),
        "new-method-race",
    );
    tokio::pin!(sign);
    tokio::select! {
        _=barrier.reached.notified()=>(),
        _=&mut sign=>panic!("sign-in finished before acquiring the mutation fence"),
        _=tokio::time::sleep(std::time::Duration::from_secs(10))=>panic!("sign-in did not reach its mutation fence")
    }
    f.clock.advance_seconds(1);
    let gate = hold_graph(&f);
    list(&f, GROUP_ID, vec![]);
    let refresh =
        tokio::spawn(async move { crate::directory_refresh::refresh_accounts(&state, snap).await });
    wait_for_graph(&f).await;
    f.clock.advance_seconds(1);
    barrier.release();
    let (_, response) = sign.await;
    assert_signed_in(&response);
    gate.add_permits(1);
    assert_eq!(refresh.await.unwrap(), RefreshOutcome::Normal);
    let person = f
        .store
        .list_principals()
        .await
        .unwrap()
        .into_iter()
        .find(|p| p.principal_id != "admin")
        .unwrap();
    assert_eq!(evidence(&f, &person.principal_id).await, [GROUP_ID]);
}

#[tokio::test]
async fn microsoft_directory_in_flight_list_leaves_a_new_admin_link_alone() {
    let f = oidc_browser_fixture(false).await;
    let admin = token(&f, "admin", PrincipalRole::Admin).await;
    token(&f, "target", PrincipalRole::User).await;
    let snapshot = enable_directory_with_mappings(&f).await;
    let state = f.broker.state();
    let waiting = Arc::new(crate::state::McpAdmissionBarrier {
        reached: tokio::sync::Notify::new(),
        release: tokio::sync::Semaphore::new(0),
    });
    *state.before_token_store_lock.lock().unwrap() = Some(waiting.clone());
    queue(&f, 200, None, user());
    queue(&f, 200, None, json!({"value":[]}));
    let link = admin_write(
        &f,
        &admin,
        Method::PUT,
        "/v1/admin/principals/target/login-methods/oidc/microsoft",
        Some(json!({"userObjectId": USER_OBJECT_ID})),
    );
    tokio::pin!(link);
    tokio::select! {
        () = waiting.reached.notified() => (),
        result = &mut link => panic!("link completed before the mutation lock: {result:?}"),
    }
    f.clock.advance_seconds(10);
    let gate = hold_graph(&f);
    list(&f, GROUP_ID, vec![user()]);
    let worker = state.clone();
    let pending =
        tokio::spawn(
            async move { crate::directory_refresh::refresh_accounts(&worker, snapshot).await },
        );
    wait_for_graph(&f).await;
    // Release the link up to the actual lock, then change the clock before it can write.
    let lock = state.policy_mutation_lock.lock().await;
    waiting.release.add_permits(1);
    tokio::task::yield_now().await;
    f.clock.advance_seconds(10);
    drop(lock);
    let (status, body) = link.await;
    assert_eq!(status, StatusCode::OK, "{body}");
    gate.add_permits(1);
    assert_eq!(pending.await.unwrap(), RefreshOutcome::Normal);
    let method = f
        .store
        .list_login_methods("target")
        .await
        .unwrap()
        .remove(0);
    assert_eq!(
        chrono::DateTime::parse_from_rfc3339(&method.created_at)
            .unwrap()
            .timestamp(),
        f.clock.now_timestamp()
    );
    assert!(evidence(&f, "target").await.is_empty());
}

#[tokio::test]
async fn microsoft_directory_newer_failed_read_fences_older_success() {
    let f = oidc_browser_fixture(false).await;
    let admin = token(&f, "admin", PrincipalRole::Admin).await;
    link_test_account(&f, "person", USER_OBJECT_ID).await;
    enable_directory_with_mappings(&f).await;
    list(&f, GROUP_ID, vec![user()]);
    assert_eq!(refresh(&f, &admin).await.0, StatusCode::OK);
    let gate = hold_graph(&f);
    queue(&f, 200, None, group());
    let older = refresh(&f, &admin);
    tokio::pin!(older);
    tokio::select! { _=wait_for_graph(&f)=>(), _=&mut older=>panic!("older read finished unexpectedly") }
    queue(&f, 503, None, json!({}));
    let (_, later) = refresh(&f, &admin).await;
    assert_eq!(
        later["result"][0]["directoryError"],
        "directory_unavailable"
    );
    queue(&f, 200, None, json!({"value":[]}));
    gate.add_permits(1);
    let (_, after) = older.await;
    assert_eq!(after["result"], later["result"]);
    assert_eq!(evidence(&f, "person").await, [GROUP_ID]);
}

#[tokio::test]
async fn microsoft_directory_jit_retries_when_its_only_verified_mapping_changes() {
    for (change, pending) in [
        ("refresh", false),
        ("failure", false),
        ("reenable", false),
        ("disable", false),
        ("refresh", true),
    ] {
        let f = oidc_browser_fixture(false).await;
        let admin = token(&f, "admin", PrincipalRole::Admin).await;
        if pending {
            token(&f, "pending", PrincipalRole::User).await;
            f.store
                .create_microsoft_enrollment(agent_access_core::MicrosoftEnrollmentCreateRequest {
                    principal_id: "pending".into(),
                    email: "ada@example.test".into(),
                    actor: "test".into(),
                    provider_generation: directory(&f).provider_generation(),
                })
                .await
                .unwrap();
        }
        let snapshot = enable_directory_with_mappings(&f).await;
        let store = snapshot.runtime.managed_store().unwrap();
        list(&f, GROUP_ID, vec![]);
        assert_eq!(refresh(&f, &admin).await.0, StatusCode::OK);
        let mapping = store
            .directory_mappings(Some(TEAM), true)
            .await
            .unwrap()
            .remove(0);
        let state = f.broker.state();
        let barrier = Arc::new(crate::state::McpBlockingBarrier::default());
        *state.sign_in_completion_barrier.lock().unwrap() = Some(barrier.clone());
        queue(&f, 200, None, user());
        queue(&f, 200, None, json!({"value":[{"id":GROUP_ID}]}));
        let login = sign_in(&f, None, FakeTokenClaims::valid(FIXED_NOW), "jit-recheck");
        tokio::pin!(login);
        tokio::select! {
            ()=barrier.reached.notified()=>(),
            _=&mut login=>panic!("completed before recheck"),
        }
        match change {
            "disable" | "reenable" => {
                store
                    .set_directory_binding_enabled(&mapping.binding_id, false, "test", None)
                    .await
                    .unwrap();
                if change == "reenable" {
                    let seq = state
                        .directory_refresh
                        .next_sequence(store, snapshot.generation)
                        .await
                        .unwrap();
                    store
                        .set_directory_binding_enabled(&mapping.binding_id, true, "test", Some(seq))
                        .await
                        .unwrap();
                    list(&f, GROUP_ID, vec![]);
                    assert_eq!(refresh(&f, &admin).await.0, StatusCode::OK);
                }
            }
            _ => {
                if change == "failure" {
                    queue(&f, 503, None, json!({}));
                } else {
                    list(&f, GROUP_ID, vec![]);
                }
                assert_eq!(refresh(&f, &admin).await.0, StatusCode::OK);
            }
        }
        barrier.release();
        let (_, response) = login.await;
        assert_callback_error(&response, "directory_unavailable", "jit-recheck");
        assert_eq!(
            store.list_principals().await.unwrap().len(),
            1 + usize::from(pending),
            "{change}"
        );
        if pending {
            assert!(
                store
                    .microsoft_enrollment("pending")
                    .await
                    .unwrap()
                    .is_some()
            );
            assert!(
                store
                    .list_login_methods("pending")
                    .await
                    .unwrap()
                    .is_empty()
            );
        }
        assert_eq!(
            db(&f)
                .await
                .query_one("SELECT count(*) FROM oidc_subject_flow_watermarks", &[])
                .await
                .unwrap()
                .get::<_, i64>(0),
            0,
            "{change}"
        );
    }
}

#[tokio::test]
async fn directory_first_refresh_during_jit_does_not_turn_an_ineligible_match_into_a_retry() {
    let f = oidc_browser_fixture(false).await;
    let admin = token(&f, "admin", PrincipalRole::Admin).await;
    enable_directory_with_mappings(&f).await;
    let gate = hold_graph(&f);
    queue(&f, 200, None, user());
    let login = sign_in(
        &f,
        None,
        FakeTokenClaims::valid(FIXED_NOW),
        "first-refresh-race",
    );
    tokio::pin!(login);
    tokio::select! { _=wait_for_graph(&f)=>(), _=&mut login=>panic!("callback finished before refresh") }
    list(&f, GROUP_ID, vec![]);
    assert_eq!(refresh(&f, &admin).await.0, StatusCode::OK);
    queue(&f, 200, None, json!({"value":[{"id":GROUP_ID}]}));
    gate.add_permits(1);
    assert_callback_error(
        &login.await.1,
        "oidc_admission_denied",
        "first-refresh-race",
    );
    assert_eq!(f.store.list_principals().await.unwrap().len(), 1);
}

#[tokio::test]
async fn microsoft_directory_timer_checks_contradictory_duplicates_and_excludes_disabled_members() {
    let f = oidc_browser_fixture(false).await;
    link_test_account(&f, "disputed", USER_OBJECT_ID).await;
    link_test_account(&f, "disabled", CLIENT_ID).await;
    let admin = token(&f, "admin", PrincipalRole::Admin).await;
    enable_directory_with_mappings(&f).await;
    list(&f, GROUP_ID, vec![member(CLIENT_ID, true)]);
    assert_eq!(refresh(&f, &admin).await.0, StatusCode::OK);
    assert!(evidence(&f, "disputed").await.is_empty());
    assert_eq!(evidence(&f, "disabled").await, [GROUP_ID]);
    list(
        &f,
        GROUP_ID,
        vec![
            member(USER_OBJECT_ID, false),
            member(USER_OBJECT_ID, true),
            member(CLIENT_ID, false),
        ],
    );
    queue(&f, 503, None, json!({}));
    pass(&f).await;
    assert!(evidence(&f, "disputed").await.is_empty());
    assert!(evidence(&f, "disabled").await.is_empty());
    assert!(
        f.store
            .microsoft_blocked_at("disputed")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        f.store
            .microsoft_blocked_at("disabled")
            .await
            .unwrap()
            .is_some()
    );
    let requests = &f.provider.state.lock().unwrap().graph_requests;
    assert_eq!(requests.len(), 5);
    assert!(requests.last().unwrap().contains(USER_OBJECT_ID));
}

#[tokio::test]
async fn microsoft_directory_discards_reads_across_mapping_disable_or_reenable() {
    for (reenable, fail) in [(false, false), (false, true), (true, false)] {
        let f = oidc_browser_fixture(false).await;
        link_test_account(&f, "person", USER_OBJECT_ID).await;
        let admin = token(&f, "admin", PrincipalRole::Admin).await;
        let snapshot = enable_directory_with_mappings(&f).await;
        let store = snapshot.runtime.managed_store().unwrap();
        let binding = store
            .directory_mappings(Some(TEAM), true)
            .await
            .unwrap()
            .remove(0)
            .binding_id;
        let pending = refresh(&f, &admin);
        let gate = hold_graph(&f);
        if fail {
            queue(&f, 503, None, json!({}));
        } else {
            list(&f, GROUP_ID, vec![user()]);
        }
        tokio::pin!(pending);
        tokio::select! { _=wait_for_graph(&f)=>(), result=&mut pending=>panic!("premature read: {result:?}") }
        store
            .set_directory_binding_enabled(&binding, false, "test", None)
            .await
            .unwrap();
        if reenable {
            let seq = f
                .broker
                .state()
                .directory_refresh
                .next_sequence(store, snapshot.generation)
                .await
                .unwrap();
            store
                .set_directory_binding_enabled(&binding, true, "test", Some(seq))
                .await
                .unwrap();
        }
        let before = store
            .directory_mappings(Some(TEAM), false)
            .await
            .unwrap()
            .remove(0);
        gate.add_permits(1);
        assert_eq!(pending.await.0, StatusCode::OK);
        let after = store
            .directory_mappings(Some(TEAM), false)
            .await
            .unwrap()
            .remove(0);
        assert_eq!(before.read_seq, after.read_seq);
        assert!(after.directory_error.is_none() && after.directory_refreshed_at.is_none());
        assert!(evidence(&f, "person").await.is_empty());
        if reenable {
            store
                .set_directory_binding_enabled(&binding, false, "test", None)
                .await
                .unwrap();
            store
                .set_directory_binding_enabled(&binding, true, "test", Some(1))
                .await
                .unwrap();
            assert_eq!(
                store.directory_mappings(Some(TEAM), false).await.unwrap()[0].read_seq,
                before.read_seq
            );
        }
    }
}

#[tokio::test]
async fn microsoft_directory_refresh_now_records_token_failure_for_every_active_mapping() {
    let f = oidc_browser_fixture(false).await;
    let admin = token(&f, "admin", PrincipalRole::Admin).await;
    add_mapping(&f, TENANT_ID).await;
    let inactive = f
        .store
        .create_external_group_binding(ExternalGroupBindingCreateRequest {
            group_id: TEAM.into(),
            external_group_id: CLIENT_ID.into(),
            actor: "test".into(),
        })
        .await
        .unwrap();
    f.store
        .set_external_group_binding_enabled(&inactive.binding_id, false, "test")
        .await
        .unwrap();
    enable_directory_with_mappings(&f).await;
    let before = f.store.directory_mappings(Some(TEAM), false).await.unwrap();
    {
        let mut fake = f.provider.state.lock().unwrap();
        for _ in 0..2 {
            fake.app_token_responses
                .push_back(fake_response(503, None, FakeBody::Json(json!({}))));
        }
    }
    let (status, body) = refresh(&f, &admin).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let after = f.store.directory_mappings(Some(TEAM), false).await.unwrap();
    assert_eq!(body["result"], json!(after));
    let failures: Vec<_> = after
        .iter()
        .filter(|row| row.status == "active")
        .map(|row| json!({"bindingId":row.binding_id,"code":"directory_unavailable"}))
        .collect();
    assert_eq!(failures.len(), 2);
    for (old, new) in before.iter().zip(&after) {
        assert_eq!(new.binding_id, old.binding_id);
        if new.status == "active" {
            assert!(new.read_seq > old.read_seq);
            assert_eq!(
                new.directory_error.as_deref(),
                Some("directory_unavailable")
            );
        } else {
            assert_eq!(new.read_seq, old.read_seq);
            assert_eq!(new.directory_error, old.directory_error);
        }
    }
    let audit = crate::tests::read_existing_audit_text(&f.audit_path);
    let refresh_record = audit
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .find(|record| record["action"] == "admin.groups.directory_refresh")
        .unwrap();
    let target = &refresh_record["providerAudit"]["management"]["target"];
    assert_eq!(target["mappingsRead"], 2);
    assert_eq!(target["mappingsFailed"], 2);
    assert_eq!(target["failures"], json!(failures));
    assert!(f.provider.state.lock().unwrap().graph_requests.is_empty());

    // If Microsoft starts issuing tokens during the request, the successful
    // mapping resumes independently of the one that still failed.
    let active = f.store.directory_mappings(Some(TEAM), true).await.unwrap();
    f.provider
        .state
        .lock()
        .unwrap()
        .app_token_responses
        .push_back(fake_response(503, None, FakeBody::Json(json!({}))));
    list(&f, &active[1].external_group_id, vec![]);
    assert_eq!(refresh(&f, &admin).await.0, StatusCode::OK);
    let updated = f.store.directory_mappings(Some(TEAM), true).await.unwrap();
    assert_eq!(
        updated[0].directory_error.as_deref(),
        Some("directory_unavailable")
    );
    assert!(updated[1].directory_error.is_none());
    assert!(updated[1].directory_refreshed_at.is_some());
}

#[tokio::test]
async fn microsoft_directory_token_failure_stops_later_reads_and_applies_completed_lists() {
    let f = oidc_browser_fixture(false).await;
    link_test_account(&f, "covered", USER_OBJECT_ID).await;
    link_test_account(&f, "uncovered", CLIENT_ID).await;
    add_mapping(&f, TENANT_ID).await;
    f.store
        .create_external_group_binding(ExternalGroupBindingCreateRequest {
            group_id: TEAM.into(),
            external_group_id: CLIENT_ID.into(),
            actor: "test".into(),
        })
        .await
        .unwrap();
    let snapshot = enable_directory_with_mappings(&f).await;
    let store = snapshot.runtime.managed_store().unwrap();
    let before = store.directory_mappings(Some(TEAM), true).await.unwrap();
    {
        let mut fake = f.provider.state.lock().unwrap();
        // Two short-lived tokens serve the first mapping's object and member reads.
        for _ in 0..2 {
            fake.app_token_responses.push_back(fake_response(200,None,FakeBody::Json(json!({"access_token":"fixture-graph-token","token_type":"Bearer","expires_in":30}))));
        }
        fake.app_token_responses
            .push_back(fake_response(500, None, FakeBody::Json(json!({}))));
    }
    list(&f, &before[0].external_group_id, vec![user()]);
    pass(&f).await;
    let after = store.directory_mappings(Some(TEAM), true).await.unwrap();
    assert_eq!(
        evidence(&f, "covered").await,
        [before[0].external_group_id.clone()]
    );
    assert_eq!(
        store
            .principal("covered")
            .await
            .unwrap()
            .display_name
            .as_deref(),
        Some("Directory Person")
    );
    assert!(after[0].directory_refreshed_at.is_some());
    assert_eq!(
        after[1].directory_error.as_deref(),
        Some("directory_unavailable")
    );
    assert_eq!(after[2].read_seq, before[2].read_seq);
    let fake = f.provider.state.lock().unwrap();
    assert_eq!(fake.app_tokens, 3);
    assert_eq!(fake.graph_requests.len(), 2);
}

#[tokio::test]
async fn microsoft_directory_token_failure_on_a_dispute_preserves_other_completed_disables() {
    for covered in ["a-covered", "z-covered"] {
        let f = oidc_browser_fixture(false).await;
        let ids = add_mapping(&f, TENANT_ID).await;
        link_test_account(&f, "disputed", USER_OBJECT_ID).await;
        link_test_account(&f, covered, CLIENT_ID).await;
        link_test_account(&f, "uncovered", GROUP_ID).await;
        enable_directory_with_mappings(&f).await;
        {
            let mut fake = f.provider.state.lock().unwrap();
            // The two groups each use a token for the object and member reads.
            for _ in 0..4 {
                fake.app_token_responses.push_back(fake_response(
                    200,
                    None,
                    FakeBody::Json(json!({
                        "access_token":"fixture-graph-token","token_type":"Bearer","expires_in":30
                    })),
                ));
            }
            fake.app_token_responses
                .push_back(fake_response(503, None, FakeBody::Json(json!({}))));
        }
        for (i, id) in ids.iter().enumerate() {
            list(
                &f,
                id,
                vec![member(USER_OBJECT_ID, i == 0), member(CLIENT_ID, false)],
            );
        }
        pass(&f).await;
        assert!(
            f.store
                .microsoft_blocked_at(covered)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            f.store
                .microsoft_blocked_at("disputed")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            f.store
                .microsoft_blocked_at("uncovered")
                .await
                .unwrap()
                .is_none()
        );
        let fake = f.provider.state.lock().unwrap();
        assert_eq!(fake.app_tokens, 5);
        assert_eq!(fake.graph_requests.len(), 4);
    }
}

#[tokio::test]
async fn microsoft_directory_superseded_snapshot_cannot_commit_its_mapping_reads() {
    let f = oidc_browser_fixture(false).await;
    link_test_account(&f, "person", USER_OBJECT_ID).await;
    let snapshot = enable_directory_with_mappings(&f).await;
    let state = f.broker.state();
    list(&f, GROUP_ID, vec![user()]);
    let pass = crate::directory_refresh::read_mappings(&state, &snapshot, None, None)
        .await
        .unwrap();
    state.publish_snapshot(Arc::new((*snapshot).clone())).await;
    assert!(matches!(
        crate::directory_refresh::apply_mappings(&state, &snapshot, pass, "test".into()).await,
        Err(agent_access_core::ManagedStoreError::VersionConflict)
    ));
    assert!(evidence(&f, "person").await.is_empty());
    assert!(
        f.store.directory_mappings(Some(TEAM), true).await.unwrap()[0]
            .directory_refreshed_at
            .is_none()
    );
}

#[tokio::test]
async fn microsoft_directory_startup_reconciles_a_marker_left_by_the_previous_process() {
    let f = oidc_browser_fixture(false).await;
    token(&f, "admin", PrincipalRole::Admin).await;
    let db = db(&f).await;
    db.execute("UPDATE oidc_provider_state SET directory_applied=1", &[])
        .await
        .unwrap();
    let mut config = f.config.clone();
    config.audit = None;
    let provider = f.provider.clone();
    let clock = f.clock.clone();
    drop(f.app);
    f.broker.stop().await;
    let restarted = TestBroker::start_with(
        TestBroker::config_builder(&config)
            .microsoft_oidc_components(Arc::new(provider), Arc::new(clock)),
    )
    .await;
    assert!(
        !db.query_one("SELECT directory_applied = 1 FROM oidc_provider_state", &[])
            .await
            .unwrap()
            .get::<_, bool>(0)
    );
    restarted.stop().await;
}

async fn saved_rows(f: &OidcBrowserFixture) -> Vec<Vec<String>> {
    let conn = db(f).await;
    let mut saved = Vec::new();
    for table in [
        "external_principal_groups",
        "oidc_membership_renewals",
        "browser_sessions",
        "oidc_provider_state",
        "oauth_registrations",
    ] {
        let columns = if table == "oidc_provider_state" {
            "directory_applied"
        } else {
            "*"
        };
        let sql = format!(
            "SELECT row_to_json(r)::text FROM (SELECT {columns} FROM main.{table}) r ORDER BY 1"
        );
        saved.push(
            conn.query(&sql, &[])
                .await
                .unwrap()
                .iter()
                .map(|row| row.get(0))
                .collect(),
        );
    }
    saved
}

fn unrelated_oauth(config: &mut BrokerConfig) {
    let registration = toml::from_str::<agent_access_provider::OAuthRegistrationConfig>(
        r#"
        adapter="gitlab"
        base_url="https://gitlab.example.test"
        redirect_uri="https://broker.example.test/v1/oauth/callback/gitlab"
        client_id="unrelated"
        client_secret_ref="file:/unused"
        client_auth="client_secret_post"
        rotation="rotate_both"
        [permission_profiles.default]
        scopes=["api"]
        audience="gitlab"
        target="https://gitlab.example.test"
    "#,
    )
    .unwrap();
    let mut registration = registration;
    registration.client_secret_ref = config
        .browser_auth
        .oidc
        .microsoft
        .client_secret_ref
        .clone()
        .unwrap();
    config
        .oauth
        .registrations
        .insert("gitlab".into(), registration);
}

#[tokio::test]
async fn microsoft_directory_rejected_activation_rolls_back_both_switch_directions_and_registration_removal()
 {
    // A failed reconciliation permanently withdraws that process. Each
    // candidate needs a fresh owner, even after the failed SQL rolled back.
    for from_on in [false, true] {
        for remove in [false, true] {
            reject_directory_activation(from_on, remove).await;
        }
    }
}

async fn reject_directory_activation(from_on: bool, remove: bool) {
    let f = oidc_browser_fixture_custom(
        false,
        true,
        temp_path("switch-rollback.audit"),
        unrelated_oauth,
    )
    .await;
    let (_, signed) = sign_in(
        &f,
        None,
        FakeTokenClaims::valid(FIXED_NOW),
        "switch-rollback-setup",
    )
    .await;
    assert_signed_in(&signed);
    token(&f, "admin", PrincipalRole::Admin).await;
    let state = f.broker.state();
    state.directory_refresh.stop();
    let conn = db(&f).await;
    let expired = f
        .store
        .create_external_group_binding(ExternalGroupBindingCreateRequest {
            external_group_id: TENANT_ID.into(),
            group_id: TEAM.into(),
            actor: "test".into(),
        })
        .await
        .unwrap();
    conn.execute("INSERT INTO external_principal_groups(login_method_id,binding_id,observed_at,evidence_at,valid_until,updated_at)
        SELECT login_method_id,$1,observed_at,'2000-01-01T00:00:00Z','2000-01-02T00:00:00Z',updated_at FROM external_principal_groups", &[&&expired.binding_id]).await.unwrap();
    if from_on {
        let mut config = f.config.clone();
        config.browser_auth.oidc.microsoft.directory_enabled = true;
        f.broker.reload_config(&config).await;
    }
    let before = saved_rows(&f).await;
    assert!(before.iter().all(|table| !table.is_empty()));
    assert_eq!(before[0].len(), if from_on { 1 } else { 2 });
    let generation = state.current().generation;
    // Fail the last operation of activation, after a removed registration
    // and any expired evidence would already have been deleted.
    let mut config = f.config.clone();
    config.browser_auth.oidc.microsoft.directory_enabled = !from_on;
    if remove {
        config.oauth.registrations.clear();
    }
    f.broker
        .running()
        .rewrite_config(super::super::super::ConfigDoc::from_config(&config).render())
        .unwrap();
    let barrier = Arc::new(crate::state::McpBlockingBarrier::default());
    *state.before_oauth_activation.lock().unwrap() = Some(barrier.clone());
    let reload = f.broker.running().reload();
    tokio::pin!(reload);
    tokio::select! {
        _=barrier.reached.notified()=>(),
        outcome=&mut reload=>panic!("candidate stopped before activation: {outcome:?}")
    }
    conn.batch_execute(
        "CREATE FUNCTION main.refuse_marker() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
            RAISE EXCEPTION 'fixture activation failure' USING ERRCODE = '58000';
         END $$;
         CREATE TRIGGER refuse_marker BEFORE UPDATE OF directory_applied ON main.oidc_provider_state
         FOR EACH ROW EXECUTE FUNCTION main.refuse_marker();",
    )
    .await
    .unwrap();
    barrier.release();
    let outcome = reload.await.unwrap();
    conn.batch_execute("DROP TRIGGER refuse_marker ON main.oidc_provider_state; DROP FUNCTION main.refuse_marker();").await.unwrap();
    assert!(!outcome.is_success(), "{outcome:?}");
    assert!(
        outcome
            .message()
            .unwrap_or_default()
            .contains("deployment reconciliation pending"),
        "{outcome:?}"
    );
    assert_eq!(saved_rows(&f).await, before);
    assert_eq!(state.current().generation, generation);
    assert_eq!(
        f.broker
            .runtime()
            .managed_store()
            .unwrap()
            .microsoft_directory_enabled(),
        from_on
    );
    assert!(!f.store.term().serving());
}

async fn directory_keys_fixture() -> OidcBrowserFixture {
    use agent_access_core::AccessKeyTypeConfig;
    oidc_browser_fixture_custom(false, false, temp_path("directory-keys.audit"), |config| {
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
    })
    .await
}

#[tokio::test]
async fn microsoft_directory_mapping_move_is_atomic_and_removal_withdraws_keys() {
    use agent_access_core::{
        AccessKeyTypesWrite, AdministratorAccessKeyRequest, GroupAccessKeyTypes, GroupPatchRequest,
    };
    let f = directory_keys_fixture().await;
    let (_, login) = sign_in(
        &f,
        None,
        FakeTokenClaims::valid(FIXED_NOW),
        "directory-key-setup",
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
    let ids = add_mapping(&f, TENANT_ID).await;
    let admin = token(&f, "admin", PrincipalRole::Admin).await;
    let snap = enable_directory_with_mappings(&f).await;
    let runtime = &snap.runtime;
    let store = runtime.managed_store().unwrap();
    store
        .patch_group_with_access(
            GroupPatchRequest {
                group_id: TEAM.into(),
                display_name: None,
                description: None,
                status: None,
                auto_enroll_new_microsoft_users: None,
                agent_token_issuance: None,
                updated_by: "test".into(),
            },
            Some(AccessKeyTypesWrite {
                setting: &GroupAccessKeyTypes::new(vec!["own".into()]).unwrap(),
                configured: runtime.access_key_types(),
            }),
            runtime.execution_context_registry(),
        )
        .await
        .unwrap();
    f.clock.advance_seconds(1);
    list(&f, &ids[0], vec![]);
    list(&f, &ids[1], vec![]);
    queue(&f, 200, None, user());
    pass(&f).await;
    assert!(store.group_members(TEAM).await.unwrap().is_empty());
    list(&f, &ids[0], vec![user()]);
    list(&f, &ids[1], vec![]);
    pass(&f).await;
    assert_eq!(store.group_members(TEAM).await.unwrap()[0].principal_id, id);
    let hasher = runtime.broker_token_hasher().unwrap();
    let key = store
        .mint_administrator_access_key(
            hasher,
            runtime.access_key_types(),
            &AdministratorAccessKeyRequest {
                principal_id: id.clone(),
                name: "dependent".into(),
                access_key_types: vec!["own".into()],
                lifetime: "1h".into(),
                created_by: "test".into(),
            },
        )
        .await
        .unwrap()
        .unwrap();
    let active = async || {
        store
            .resolve_access_key(hasher, runtime.access_key_types(), &|_| None, &key.key)
            .await
            .unwrap()
            .is_active()
    };
    assert!(active().await);
    let conn = db(&f).await;
    use sha2::{Digest, Sha256};
    let identity_token = "synthetic-directory-access-key-membership-token";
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
    assert_eq!(identity().await["groups"], json!([TEAM]));
    // A stale on handle after switch-off must honor expiry. Even current token
    // evidence never gives a key its linked group while the marker is clear.
    f.store.apply_directory_switch().await.unwrap();
    conn.execute("UPDATE external_principal_groups SET evidence_at='1999-12-31T00:00:00Z',valid_until='2000-01-01T00:00:00Z'", &[]).await
    .unwrap();
    assert!(store.group_members(TEAM).await.unwrap().is_empty());
    conn.execute(
        "UPDATE external_principal_groups SET valid_until='2099-01-01T00:00:00Z'",
        &[],
    )
    .await
    .unwrap();
    conn.execute(
        "UPDATE oidc_membership_refresh_state SET valid_until='2099-01-01T00:00:00Z'",
        &[],
    )
    .await
    .unwrap();
    assert_eq!(store.group_members(TEAM).await.unwrap().len(), 1);
    assert!(!active().await);
    assert_eq!(identity().await["groups"], json!([]));
    store.apply_directory_switch().await.unwrap();
    assert!(!active().await);
    assert_eq!(identity().await["groups"], json!([]));
    // The same list, newly confirmed, must restore key eligibility.
    f.clock.advance_seconds(1);
    list(&f, &ids[0], vec![user()]);
    list(&f, &ids[1], vec![]);
    pass(&f).await;
    assert!(active().await);
    assert_eq!(identity().await["groups"], json!([TEAM]));
    // The cap applies to the union even when neither source alone exceeds it.
    for i in 0..256 {
        let local = format!("local-{i}");
        store
            .create_group(
                GroupWriteRequest {
                    group_id: local.clone(),
                    display_name: None,
                    description: None,
                    agent_token_issuance: Default::default(),
                    auto_enroll_new_microsoft_users: false,
                    created_by: "test".into(),
                },
                runtime.execution_context_registry(),
            )
            .await
            .unwrap();
        store.add_group(&id, &local, "test").await.unwrap();
        if i == 254 {
            assert!(active().await);
            assert_eq!(identity().await["groups"].as_array().unwrap().len(), 256);
            // Simulate a local membership retained from before the directory link.
            conn.execute(
                "INSERT INTO principal_groups (principal_id, group_id, created_at, created_by)
                 VALUES ($1, $2, '2026-01-01T00:00:00Z', 'test')",
                &[&&id[..], &TEAM],
            )
            .await
            .unwrap();
            assert_eq!(identity().await["groups"].as_array().unwrap().len(), 256);
            store.remove_group(&id, TEAM).await.unwrap();
        }
    }
    assert_eq!(identity().await["reason"], "group_limit_exceeded");
    assert!(!active().await);
    for i in 0..256 {
        store
            .remove_group(&id, &format!("local-{i}"))
            .await
            .unwrap();
    }
    assert!(active().await);
    // A failure midway must roll back the first mapping's removal too.
    conn.batch_execute(
        "CREATE FUNCTION main.fail_add() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
            RAISE EXCEPTION 'move failed' USING ERRCODE = '58000';
         END $$;
         CREATE TRIGGER fail_add BEFORE INSERT ON main.external_principal_groups
         FOR EACH ROW EXECUTE FUNCTION main.fail_add();",
    )
    .await
    .unwrap();
    list(&f, &ids[0], vec![]);
    list(&f, &ids[1], vec![user()]);
    assert!(!refresh(&f, &admin).await.0.is_success());
    assert_eq!(evidence(&f, &id).await, [ids[0].clone()]);
    assert!(active().await);
    conn.batch_execute(
        "DROP TRIGGER fail_add ON main.external_principal_groups; DROP FUNCTION main.fail_add();",
    )
    .await
    .unwrap();
    list(&f, &ids[0], vec![]);
    list(&f, &ids[1], vec![user()]);
    pass(&f).await;
    assert_eq!(evidence(&f, &id).await, [ids[1].clone()]);
    assert!(active().await);
    list(&f, &ids[0], vec![]);
    list(&f, &ids[1], vec![]);
    queue(&f, 200, None, user());
    pass(&f).await;
    assert!(store.group_members(TEAM).await.unwrap().is_empty());
    assert!(!active().await);
    assert_eq!(identity().await["groups"], json!([]));
}

async fn admin_write(
    f: &OidcBrowserFixture,
    token: &str,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let response = f
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .extension(ConnectInfo(
                    "127.0.0.1:19001".parse::<SocketAddr>().unwrap(),
                ))
                .header(
                    agent_access_provider::REQUEST_ID_HEADER,
                    "directory-write-test",
                )
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(body.map_or_else(Body::empty, |v| Body::from(v.to_string())))
                .unwrap(),
        )
        .await
        .unwrap();
    (
        response.status(),
        super::super::super::response_json(response).await,
    )
}

#[tokio::test]
async fn microsoft_directory_verified_group_creation_and_reenable_refresh_immediately_and_lock_both_puts()
 {
    let f = oidc_browser_fixture(false).await;
    let admin = token(&f, "admin", PrincipalRole::Admin).await;
    link_test_account(&f, "person", USER_OBJECT_ID).await;
    enable_directory_with_mappings(&f).await;
    let object = TENANT_ID;
    let body = json!({"groupId":"verified","externalGroupId":object});
    let mut conflicting = body.clone();
    conflicting["autoEnrollNewMicrosoftUsers"] = json!(true);
    let (status, refused) = admin_write(
        &f,
        &admin,
        Method::POST,
        "/v1/admin/groups",
        Some(conflicting),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(
        refused["reasonCode"],
        "group_membership_managed_by_microsoft"
    );
    assert!(f.provider.state.lock().unwrap().graph_requests.is_empty());
    let create_audits = || {
        crate::tests::read_existing_audit_text(&f.audit_path)
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .filter(|row| row["action"] == "admin.groups.create")
            .collect::<Vec<_>>()
    };
    let records = create_audits();
    assert_eq!(records.len(), 1);
    assert_ne!(records[0]["decision"], "allow");
    assert_eq!(
        records[0]["providerAudit"]["management"]["target"]["externalGroupId"],
        object
    );
    queue(&f, 503, None, json!({}));
    assert_eq!(
        admin_write(
            &f,
            &admin,
            Method::POST,
            "/v1/admin/groups",
            Some(body.clone())
        )
        .await
        .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(f.store.group("verified").await.is_err());
    assert_eq!(create_audits().len(), 2);
    let ms_group = json!({"id":object,"displayName":"Verified","securityEnabled":true});
    queue(&f, 200, None, ms_group.clone());
    list(&f, object, vec![user()]);
    let (status, answer) =
        admin_write(&f, &admin, Method::POST, "/v1/admin/groups", Some(body)).await;
    assert!(status.is_success(), "{answer}");
    assert_eq!(evidence(&f, "person").await, [object]);
    let records = create_audits();
    assert_eq!(
        records.last().unwrap()["providerAudit"]["management"]["target"]["externalGroupId"],
        object
    );
    assert_eq!(answer["result"]["memberCount"], 1, "{answer}");
    assert_eq!(answer["result"]["linked"], true);
    assert_eq!(answer["result"]["localMemberCount"], 0);
    assert_eq!(answer["result"]["failingMappingCount"], 0);
    let binding = f
        .store
        .list_external_group_bindings(Some("verified"))
        .await
        .unwrap()
        .remove(0)
        .binding_id;
    let path = format!("/v1/admin/groups/verified/external-group-bindings/{binding}");
    let (status, answer) = admin_write(
        &f,
        &admin,
        Method::PATCH,
        &path,
        Some(json!({"status":"disabled"})),
    )
    .await;
    assert!(status.is_success(), "{answer}");
    for route in [
        "/v1/admin/principals/admin/groups/verified",
        "/v1/admin/groups/verified/members/admin",
    ] {
        let (status, error) = admin_write(&f, &admin, Method::PUT, route, None).await;
        assert_eq!(status, StatusCode::CONFLICT, "{error}");
        assert_eq!(error["reasonCode"], "group_membership_managed_by_microsoft");
    }
    let (_, error) = admin_write(
        &f,
        &admin,
        Method::PATCH,
        "/v1/admin/groups/verified",
        Some(json!({"autoEnrollNewMicrosoftUsers":true})),
    )
    .await;
    assert_eq!(error["reasonCode"], "group_membership_managed_by_microsoft");
    assert!(evidence(&f, "person").await.is_empty());
    queue(&f, 503, None, json!({}));
    let (status, answer) = admin_write(
        &f,
        &admin,
        Method::PATCH,
        &path,
        Some(json!({"status":"active"})),
    )
    .await;
    assert!(status.is_success(), "{answer}");
    assert_eq!(answer["result"]["directoryName"], "Directory Group");
    assert_eq!(answer["result"]["directoryError"], "directory_unavailable");
    assert_eq!(
        answer["result"].get("directoryRefreshedAt"),
        Some(&Value::Null)
    );
    let (status, group) = admin_write(
        &f,
        &admin,
        Method::PATCH,
        "/v1/admin/groups/verified",
        Some(json!({"displayName":"Changed"})),
    )
    .await;
    assert!(status.is_success(), "{group}");
    assert_eq!(group["result"]["linked"], true);
    assert_eq!(group["result"]["localMemberCount"], 0);
    assert_eq!(group["result"]["failingMappingCount"], 1);
    let mapping = f
        .store
        .directory_mappings(Some("verified"), true)
        .await
        .unwrap()
        .remove(0);
    assert!(mapping.directory_refreshed_at.is_none());
    assert_eq!(
        mapping.directory_error.as_deref(),
        Some("directory_unavailable")
    );
    assert!(evidence(&f, "person").await.is_empty());
}

async fn post_during_initial_refresh(
    f: &OidcBrowserFixture,
    path: &str,
    body: Value,
    action: &str,
    after_commit: impl AsyncFnOnce() -> Value,
) {
    let admin = token(f, "admin", PrincipalRole::Admin).await;
    enable_directory_with_mappings(f).await;
    queue(
        f,
        200,
        None,
        json!({"id":TENANT_ID,"displayName":"Picked group","securityEnabled":true}),
    );
    queue(f, 503, None, json!({}));
    let verification = hold_graph(f);
    let write = admin_write(f, &admin, Method::POST, path, Some(body));
    tokio::pin!(write);
    tokio::select! {
        _ = wait_for_graph(f) => (),
        result = &mut write => panic!("write completed before verification: {result:?}"),
    }
    let refresh = hold_graph(f);
    verification.add_permits(1);
    tokio::select! {
        _ = wait_for_graph(f) => (),
        result = &mut write => panic!("write completed before initial refresh: {result:?}"),
    }
    let committed = after_commit().await;
    refresh.add_permits(1);
    let (status, response) = write.await;
    assert_eq!(status, StatusCode::OK, "{response}");
    for (field, value) in committed.as_object().unwrap() {
        assert_eq!(
            response["result"].get(field),
            Some(value),
            "{field} in {response}"
        );
    }
    let decisions: Vec<_> = crate::tests::read_existing_audit_text(&f.audit_path)
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|row| row["action"] == action)
        .map(|row| row["decision"].clone())
        .collect();
    assert!(!decisions.is_empty());
    assert!(
        decisions.iter().all(|decision| decision == "allow"),
        "{decisions:?}"
    );
}

#[tokio::test]
async fn group_post_returns_committed_record_when_response_read_fails() {
    let f = oidc_browser_fixture(false).await;
    let group_id = "committed-group";
    post_during_initial_refresh(
        &f,
        "/v1/admin/groups",
        json!({"groupId":group_id,"displayName":"Committed name","externalGroupId":TENANT_ID}),
        "admin.groups.create",
        async || {
            let mut committed = json!(f.store.group(group_id).await.unwrap());
            committed["accessKeyTypes"] = json!(agent_access_core::GroupAccessKeyTypes::default());
            // Hide the display-name column after the successful commit.
            db(&f)
                .await
                .batch_execute(
                    "ALTER TABLE main.groups RENAME COLUMN display_name TO unreadable_display_name",
                )
                .await
                .unwrap();
            committed
        },
    )
    .await;
}

#[tokio::test]
async fn binding_post_returns_committed_record_when_mapping_is_deleted() {
    let f = oidc_browser_fixture(false).await;
    post_during_initial_refresh(
        &f,
        &format!("/v1/admin/groups/{TEAM}/external-group-bindings"),
        json!({"externalGroupId":TENANT_ID}),
        "admin.groups.external_group_bindings.create",
        async || {
            let committed = f
                .store
                .list_external_group_bindings(Some(TEAM))
                .await
                .unwrap()
                .into_iter()
                .find(|binding| binding.external_group_id == TENANT_ID)
                .unwrap();
            f.store
                .set_external_group_binding_enabled(&committed.binding_id, false, "test")
                .await
                .unwrap();
            f.store
                .delete_external_group_binding(&committed.binding_id)
                .await
                .unwrap();
            json!(committed)
        },
    )
    .await;
}

#[tokio::test]
async fn microsoft_directory_post_binding_returns_the_failed_first_refresh() {
    let f = oidc_browser_fixture(false).await;
    let admin = token(&f, "admin", PrincipalRole::Admin).await;
    enable_directory_with_mappings(&f).await;
    let path = format!("/v1/admin/groups/{TEAM}/external-group-bindings");
    queue(
        &f,
        200,
        None,
        json!({"id":TENANT_ID,"displayName":"Picked group","securityEnabled":true}),
    );
    queue(&f, 503, None, json!({}));
    let (status, response) = admin_write(
        &f,
        &admin,
        Method::POST,
        &path,
        Some(json!({"externalGroupId":TENANT_ID})),
    )
    .await;
    assert!(status.is_success(), "{response}");
    let created = &response["result"];
    assert_eq!(created["status"], "active");
    assert_eq!(created["directoryName"], "Picked group");
    assert_eq!(created.get("directoryRefreshedAt"), Some(&Value::Null));
    assert_eq!(created["directoryError"], "directory_unavailable");
    let (status, listed) = get(&f, &admin, &path).await;
    assert!(status.is_success());
    assert!(listed["result"].as_array().unwrap().contains(created));
}

#[tokio::test]
async fn microsoft_directory_link_refresh_records_token_failure_only_on_the_new_mapping() {
    let f = oidc_browser_fixture(false).await;
    let admin = token(&f, "admin", PrincipalRole::Admin).await;
    enable_directory_with_mappings(&f).await;
    let existing = f
        .store
        .directory_mappings(Some(TEAM), true)
        .await
        .unwrap()
        .remove(0);
    {
        let mut fake = f.provider.state.lock().unwrap();
        fake.app_token_responses.push_back(fake_response(
            200,
            None,
            FakeBody::Json(
                json!({"access_token":"fixture-graph-token","token_type":"Bearer","expires_in":30}),
            ),
        ));
        fake.app_token_responses
            .push_back(fake_response(503, None, FakeBody::Json(json!({}))));
    }
    queue(
        &f,
        200,
        None,
        json!({"id":TENANT_ID,"displayName":"Picked group","securityEnabled":true}),
    );
    let path = format!("/v1/admin/groups/{TEAM}/external-group-bindings");
    let (status, response) = admin_write(
        &f,
        &admin,
        Method::POST,
        &path,
        Some(json!({"externalGroupId":TENANT_ID})),
    )
    .await;
    assert!(status.is_success(), "{response}");
    assert_eq!(
        response["result"]["directoryError"],
        "directory_unavailable"
    );
    let mappings = f.store.directory_mappings(Some(TEAM), true).await.unwrap();
    let new = mappings
        .iter()
        .find(|m| m.external_group_id == TENANT_ID)
        .unwrap();
    assert!(new.read_seq > existing.read_seq);
    assert_eq!(
        new.directory_error.as_deref(),
        Some("directory_unavailable")
    );
    let unchanged = mappings
        .iter()
        .find(|m| m.binding_id == existing.binding_id)
        .unwrap();
    assert_eq!(unchanged.read_seq, existing.read_seq);
    assert_eq!(unchanged.directory_error, existing.directory_error);
    assert_eq!(f.provider.state.lock().unwrap().graph_requests.len(), 1); // link verification only
}

#[tokio::test]
async fn microsoft_directory_pending_completion_uses_token_email_to_match_and_graph_for_profile() {
    let f = oidc_browser_fixture_custom(
        false,
        false,
        temp_path("directory-pending.audit"),
        |config| {
            config.browser_auth.oidc.microsoft.jit_provisioning = false;
            config.usernames.email_domains = vec!["example.test".into()];
        },
    )
    .await;
    token(&f, "pending", PrincipalRole::User).await;
    // Use the Broker's configured username policy for the initial assignment.
    f.broker
        .runtime()
        .managed_store()
        .unwrap()
        .patch_principal(agent_access_core::PrincipalPatchRequest {
            principal_id: "pending".into(),
            email: Some(Some("original@example.test".into())),
            display_name: None,
            status: None,
        })
        .await
        .unwrap();
    let original = f
        .store
        .principal_account_username("pending")
        .await
        .unwrap()
        .name
        .unwrap();
    assert_eq!(original.account_username, "original");
    f.store
        .create_microsoft_enrollment(agent_access_core::MicrosoftEnrollmentCreateRequest {
            principal_id: "pending".into(),
            email: "ada@example.test".into(),
            actor: "test".into(),
            provider_generation: directory(&f).provider_generation(),
        })
        .await
        .unwrap();
    enable_directory_with_mappings(&f).await;
    queue(&f, 503, None, json!({}));
    let (_, refused) = sign_in(
        &f,
        None,
        FakeTokenClaims::valid(FIXED_NOW),
        "directory-pending-failed",
    )
    .await;
    assert_callback_error(
        &refused,
        "directory_unavailable",
        "directory-pending-failed",
    );
    queue(&f, 200, None, member(USER_OBJECT_ID, false));
    queue(&f, 200, None, json!({"value":[{"id":GROUP_ID}]}));
    let (_, denied) = sign_in(
        &f,
        None,
        FakeTokenClaims::valid(FIXED_NOW),
        "disabled-pending",
    )
    .await;
    assert_callback_error(&denied, "oidc_admission_denied", "disabled-pending");
    assert!(
        f.store
            .microsoft_enrollment("pending")
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        f.store
            .list_login_methods("pending")
            .await
            .unwrap()
            .is_empty()
    );
    assert!(evidence(&f, "pending").await.is_empty());
    queue(&f, 200, None, user());
    queue(&f, 200, None, json!({"value":[{"id":GROUP_ID}]}));
    let (_, signed) = sign_in(
        &f,
        None,
        FakeTokenClaims::valid(FIXED_NOW),
        "directory-pending-complete",
    )
    .await;
    assert_signed_in(&signed);
    let person = f.store.principal("pending").await.unwrap();
    assert_eq!(person.display_name.as_deref(), Some("Directory Person"));
    assert_eq!(person.email.as_deref(), Some("person@example.test"));
    assert_eq!(
        f.store
            .principal_account_username("pending")
            .await
            .unwrap()
            .name,
        Some(original)
    );
    // The mapping has never refreshed successfully, so the person read cannot grant it.
    assert!(evidence(&f, "pending").await.is_empty());
}

#[tokio::test]
async fn microsoft_directory_audit_caps_preserve_totals_and_every_http_outcome() {
    let f = oidc_browser_fixture(false).await;
    let admin = token(&f, "admin", PrincipalRole::Admin).await;
    let mut users = Vec::new();
    for number in 0..42 {
        let object = format!("00000000-0000-4000-8000-{number:012x}");
        link_test_account(&f, &format!("{:x>256}", number), &object).await;
        users.push(member(&object, true));
    }
    enable_directory_with_mappings(&f).await;
    for half in users.chunks(21) {
        list(&f, GROUP_ID, half.to_vec());
        assert_eq!(refresh(&f, &admin).await.0, StatusCode::OK);
    }
    for number in 0..10 {
        f.store
            .create_external_group_binding(ExternalGroupBindingCreateRequest {
                group_id: TEAM.into(),
                external_group_id: format!("10000000-0000-4000-8000-{number:012x}"),
                actor: "test".into(),
            })
            .await
            .unwrap();
    }
    for _ in 0..11 {
        queue(&f, 503, None, json!({}));
    }
    let (status, body) = refresh(&f, &admin).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"].as_array().unwrap().len(), 11);
    let audit = crate::tests::read_existing_audit_text(&f.audit_path);
    let rows: Vec<Value> = audit
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let updates: Vec<_> = rows
        .iter()
        .filter(|r| r["action"] == "microsoft_directory.members_updated")
        .collect();
    assert_eq!(updates.len(), 2);
    let change = &updates[1]["providerAudit"]["microsoftDirectory"];
    assert_eq!(change["addedCount"], 21);
    assert_eq!(change["removedCount"], 21);
    assert_eq!(change["added"].as_array().unwrap().len(), 20);
    assert_eq!(change["removed"].as_array().unwrap().len(), 20);
    assert!(updates[1].to_string().len() < 16 * 1024);
    let audits: Vec<_> = rows
        .iter()
        .filter(|r| r["action"] == "admin.groups.directory_refresh")
        .collect();
    assert_eq!(audits.len(), 3);
    let target = &audits[2]["providerAudit"]["management"]["target"];
    assert_eq!(target["mappingsRead"], 11);
    assert_eq!(target["mappingsFailed"], 11);
    assert_eq!(target["failures"].as_array().unwrap().len(), 10);
}

#[tokio::test]
async fn microsoft_directory_add_and_link_verify_before_writing_and_report_the_owner() {
    use agent_access_core::{
        AccessKeyTypesWrite, AdministratorAccessKeyRequest, PrincipalAccessKeyTypes,
        PrincipalAccessPatchRequest,
    };
    let f = directory_keys_fixture().await;
    let admin = token(&f, "admin", PrincipalRole::Admin).await;
    let auditor = token(&f, "auditor", PrincipalRole::Auditor).await;
    let (status, _) = admin_write(
        &f,
        &admin,
        Method::POST,
        "/v1/admin/principals",
        Some(json!({"principalId":"target","email":"original@example.test"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let runtime = f.broker.runtime();
    let hasher = runtime.broker_token_hasher().unwrap();
    f.store
        .patch_principal_access_with_access_key_types(
            PrincipalAccessPatchRequest {
                principal_id: "target".into(),
                role: None,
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
    let key = f
        .store
        .mint_administrator_access_key(
            hasher,
            runtime.access_key_types(),
            &AdministratorAccessKeyRequest {
                principal_id: "target".into(),
                name: "before link".into(),
                access_key_types: vec!["own".into()],
                lifetime: "1h".into(),
                created_by: "test".into(),
            },
        )
        .await
        .unwrap()
        .unwrap();
    let key_active = async || {
        f.store
            .resolve_access_key(hasher, runtime.access_key_types(), &|_| None, &key.key)
            .await
            .unwrap()
            .is_active()
    };
    assert!(key_active().await);
    token(&f, "reserved", PrincipalRole::User).await;
    let provider = directory(&f);
    f.store
        .create_microsoft_enrollment(agent_access_core::MicrosoftEnrollmentCreateRequest {
            principal_id: "reserved".into(),
            email: "pending@example.test".into(),
            actor: "test".into(),
            provider_generation: provider.provider_generation(),
        })
        .await
        .unwrap();
    let create = "/v1/admin/principals";
    let link = "/v1/admin/principals/target/login-methods/oidc/microsoft";
    let picked = json!({"microsoftUserObjectId": USER_OBJECT_ID});
    let bind = json!({"userObjectId":USER_OBJECT_ID});
    let (status, _) = admin_write(&f, &admin, Method::POST, create, Some(picked.clone())).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    enable_directory_with_mappings(&f).await;
    list(&f, GROUP_ID, vec![]);
    assert_eq!(refresh(&f, &admin).await.0, StatusCode::OK);
    let start = f.store.list_principals().await.unwrap().len();
    let audit = |body: &Value| {
        let broker_id = body["brokerRequestId"].as_str().unwrap();
        crate::tests::read_existing_audit_text(&f.audit_path)
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .filter(|record| record["brokerRequestId"] == broker_id)
            .collect::<Vec<_>>()
    };
    for (method, path, payload) in [(Method::POST, create, &picked), (Method::PUT, link, &bind)] {
        for (status, reason, reply) in [
            (503, "directory_unavailable", json!({})),
            (404, "directory_object_not_found", resource_not_found()),
        ] {
            queue(&f, status, None, reply);
            let (http, body) =
                admin_write(&f, &admin, method.clone(), path, Some(payload.clone())).await;
            assert_eq!(http.as_u16(), status, "{body}");
            assert_eq!(body["reasonCode"], reason);
            let records = audit(&body);
            assert_eq!(records.len(), 1, "{records:?}");
            assert_eq!(records[0]["decision"], "deny");
            let target = &records[0]["providerAudit"]["management"]["target"];
            assert_eq!(target["userObjectId"], USER_OBJECT_ID);
            if method == Method::POST {
                assert!(target["principal"].as_str().unwrap().starts_with("usr-"));
            } else {
                assert_eq!(target["principal"], "target");
            }
            assert!(target.get("directoryRead").is_none());
        }
        let mut reserved = user();
        reserved["mail"] = json!("PENDING@Example.Test");
        queue(&f, 200, None, reserved);
        queue(&f, 200, None, json!({"value":[]}));
        let (http, body) = admin_write(&f, &admin, method, path, Some(payload.clone())).await;
        assert_eq!(http, StatusCode::CONFLICT, "{body}");
        assert_eq!(
            body["target"]["conflict"]["principal"], "reserved",
            "{body}"
        );
    }
    assert_eq!(f.store.list_principals().await.unwrap().len(), start);
    assert!(
        f.store
            .list_login_methods("target")
            .await
            .unwrap()
            .is_empty()
    );
    let pending = f
        .store
        .microsoft_enrollment("reserved")
        .await
        .unwrap()
        .unwrap();
    for (method, path, body) in [
        (Method::POST, create, json!({"email":"person@example.test"})),
        (
            Method::PATCH,
            "/v1/admin/principals/reserved/login-methods/oidc/microsoft/enrollment",
            json!({"email":"another@example.test","enrollmentId":pending.enrollment_id,"expectedRevision":pending.revision}),
        ),
        (
            Method::POST,
            create,
            json!({"microsoftEnrollment":{"email":"person@example.test"}}),
        ),
        (Method::PUT, link, json!({})),
        (
            Method::POST,
            "/v1/admin/principals/target/login-methods/oidc/microsoft/enrollment",
            json!({"email":"person@example.test"}),
        ),
    ] {
        let (_, reply) = admin_write(&f, &admin, method, path, Some(body)).await;
        assert_eq!(
            reply["reasonCode"], "microsoft_object_id_required",
            "{reply}"
        );
    }
    for path in [
        "/v1/admin/directory/microsoft/users?q=ada".to_owned(),
        format!("/v1/admin/directory/microsoft/groups/{GROUP_ID}/members"),
    ] {
        assert_eq!(get(&f, &auditor, &path).await.0, StatusCode::FORBIDDEN);
    }
    let mut disabled = user();
    disabled["accountEnabled"] = json!(false);
    queue(&f, 200, None, disabled);
    queue(&f, 200, None, json!({"value":[{"id":GROUP_ID}]}));
    let (http, body) = admin_write(&f, &admin, Method::POST, create, Some(picked.clone())).await;
    assert!(http.is_success(), "{body}");
    let owner = body["result"]["principalId"].as_str().unwrap();
    assert!(owner.starts_with("usr-"));
    assert_eq!(f.store.principal(owner).await.unwrap().status, "disabled");
    let blocked = f.store.microsoft_blocked_at(owner).await.unwrap().unwrap();
    assert_eq!(body["result"]["microsoftBlockedAt"], blocked);
    let records = audit(&body);
    assert_eq!(records.len(), 2);
    for record in &records {
        assert_eq!(
            record["providerAudit"]["management"]["target"]["userObjectId"],
            USER_OBJECT_ID
        );
    }
    assert_eq!(
        records[1]["providerAudit"]["management"]["target"]["microsoftBlocked"],
        true
    );
    assert!(evidence(&f, owner).await.is_empty());
    f.clock.advance_seconds(1);
    list(&f, GROUP_ID, vec![]);
    queue(&f, 200, None, user());
    pass(&f).await;
    assert_eq!(f.store.principal(owner).await.unwrap().status, "active");
    assert!(f.store.microsoft_blocked_at(owner).await.unwrap().is_none());
    for (method, path, payload) in [(Method::POST, create, picked), (Method::PUT, link, bind)] {
        queue(&f, 200, None, user());
        queue(&f, 200, None, json!({"value":[]}));
        let (http, body) = admin_write(&f, &admin, method, path, Some(payload)).await;
        assert_eq!(http, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["target"]["conflict"]["principal"], owner, "{body}");
    }
    let mut other = user();
    other["id"] = json!(CLIENT_ID);
    other["mail"] = json!("linked@example.test");
    queue(&f, 200, None, other);
    queue(&f, 200, None, json!({"value":[{"id":GROUP_ID}]}));
    let (http, body) = admin_write(
        &f,
        &admin,
        Method::PUT,
        link,
        Some(json!({"userObjectId":CLIENT_ID})),
    )
    .await;
    assert!(http.is_success(), "{body}");
    assert_eq!(evidence(&f, "target").await, [GROUP_ID]);
    assert_eq!(
        f.store.principal("target").await.unwrap().email.as_deref(),
        Some("linked@example.test")
    );
    assert!(key_active().await);
    let records = audit(&body);
    assert_eq!(records.len(), 2);
    let completion = &records[1]["providerAudit"]["management"]["target"];
    assert_eq!(completion["userObjectId"], CLIENT_ID);
    assert_eq!(completion["blocked"], false);
    let change = &body["result"]["accountUsernameChange"];
    assert_eq!(change["renamed"], false);
    assert_eq!(change["before"]["accountUsername"], "original");
    assert_eq!(change["before"], change["after"]);
    assert_eq!(change["endedKeys"], 0);
    assert!(completion["accountUsernameChange"].is_null());
    let original = f
        .store
        .list_login_methods("target")
        .await
        .unwrap()
        .remove(0);
    let before = saved_rows(&f).await;
    let requests = f.provider.state.lock().unwrap().graph_requests.len();
    f.clock.advance_seconds(1);
    let (status, repeated) = admin_write(
        &f,
        &admin,
        Method::PUT,
        link,
        Some(json!({"userObjectId":CLIENT_ID.to_uppercase()})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{repeated}");
    assert_eq!(
        repeated["result"]["loginMethodId"],
        original.login_method_id
    );
    assert_eq!(repeated["result"]["updatedAt"], original.updated_at);
    assert_eq!(repeated["result"]["accountUsernameChange"], Value::Null);
    assert_eq!(saved_rows(&f).await, before);
    assert_eq!(
        f.provider.state.lock().unwrap().graph_requests.len(),
        requests
    );
    db(&f)
        .await
        .execute(
            "UPDATE principal_login_methods SET status='disabled' WHERE login_method_id=$1",
            &[&&original.login_method_id],
        )
        .await
        .unwrap();
    f.clock.advance_seconds(1);
    let mut renamed = user();
    renamed["id"] = json!(CLIENT_ID);
    renamed["mail"] = Value::Null;
    renamed["accountEnabled"] = json!(false);
    renamed["displayName"] = json!("Reactivated person");
    queue(&f, 200, None, renamed);
    queue(&f, 200, None, json!({"value":[]}));
    let (http, body) = admin_write(
        &f,
        &admin,
        Method::PUT,
        link,
        Some(json!({"userObjectId":CLIENT_ID})),
    )
    .await;
    assert!(http.is_success(), "{body}");
    let records = audit(&body);
    let completion = &records[1]["providerAudit"]["management"]["target"];
    assert_eq!(completion["userObjectId"], CLIENT_ID);
    assert_eq!(completion["blocked"], true);
    assert_eq!(
        f.store.principal("target").await.unwrap().status,
        "disabled"
    );
    assert!(
        f.store
            .microsoft_blocked_at("target")
            .await
            .unwrap()
            .is_some()
    );
    let reactivated = f
        .store
        .list_login_methods("target")
        .await
        .unwrap()
        .remove(0);
    assert_eq!(reactivated.login_method_id, original.login_method_id);
    assert!(reactivated.created_at > original.created_at);
    assert!(evidence(&f, "target").await.is_empty());
    let account = f.store.principal("target").await.unwrap();
    assert_eq!(account.email.as_deref(), Some("linked@example.test"));
    assert_eq!(account.display_name.as_deref(), Some("Reactivated person"));
}

#[tokio::test]
async fn microsoft_directory_repeated_link_does_not_apply_a_person_read_after_another_link_won() {
    let f = oidc_browser_fixture(false).await;
    let admin = token(&f, "admin", PrincipalRole::Admin).await;
    token(&f, "target", PrincipalRole::User).await;
    enable_directory(&f).await;
    let link = || {
        admin_write(
            &f,
            &admin,
            Method::PUT,
            "/v1/admin/principals/target/login-methods/oidc/microsoft",
            Some(json!({"userObjectId":USER_OBJECT_ID})),
        )
    };
    let gate = hold_graph(&f);
    queue(&f, 200, None, member(USER_OBJECT_ID, false));
    let older = link();
    tokio::pin!(older);
    tokio::select! { _=wait_for_graph(&f)=>(), result=&mut older=>panic!("premature link: {result:?}") }
    queue(&f, 200, None, user());
    let (status, first) = link().await;
    assert_eq!(status, StatusCode::OK, "{first}");
    f.clock.advance_seconds(1);
    gate.add_permits(1);
    let (status, repeated) = older.await;
    assert_eq!(status, StatusCode::OK, "{repeated}");
    assert_eq!(
        first["result"]["loginMethodId"],
        repeated["result"]["loginMethodId"]
    );
    assert_eq!(
        first["result"]["updatedAt"],
        repeated["result"]["updatedAt"]
    );
    assert_eq!(repeated["result"]["accountUsernameChange"], Value::Null);
    assert_eq!(f.store.principal("target").await.unwrap().status, "active");
    assert!(
        f.store
            .microsoft_blocked_at("target")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn microsoft_directory_busy_sign_in_add_and_link_audit_the_validated_person() {
    let f = oidc_browser_fixture(false).await;
    let admin = token(&f, "admin", PrincipalRole::Admin).await;
    token(&f, "target", PrincipalRole::User).await;
    enable_directory_with_mappings(&f).await;
    let pending = start_browser_login(&f, None).await;
    let mut held = Vec::new();
    for _ in 0..4 {
        let provider = directory(&f);
        let gate = hold_graph(&f);
        queue(&f, 200, None, user());
        let task = tokio::spawn(async move {
            provider
                .person(USER_OBJECT_ID, &Default::default())
                .await
                .is_ok()
        });
        wait_for_graph(&f).await;
        held.push((gate, task));
    }
    let audit_records = || {
        crate::tests::read_existing_audit_text(&f.audit_path)
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect::<Vec<_>>()
    };
    for (method, path, payload) in [
        (
            Method::POST,
            "/v1/admin/principals",
            json!({"microsoftUserObjectId":USER_OBJECT_ID.to_uppercase()}),
        ),
        (
            Method::PUT,
            "/v1/admin/principals/target/login-methods/oidc/microsoft",
            json!({"userObjectId":USER_OBJECT_ID}),
        ),
    ] {
        let (status, reply) = admin_write(&f, &admin, method, path, Some(payload)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{reply}");
        assert_eq!(reply["reasonCode"], "directory_unavailable");
        let records: Vec<_> = audit_records()
            .into_iter()
            .filter(|r| r["brokerRequestId"] == reply["brokerRequestId"])
            .collect();
        assert_eq!(records.len(), 1);
        let target = &records[0]["providerAudit"]["management"]["target"];
        assert_eq!(target["directoryRead"], "busy");
        assert_eq!(target["userObjectId"], USER_OBJECT_ID);
    }
    let response = finish_browser_login(&f, &pending, "directory-busy-signin").await;
    assert_callback_error(&response, "directory_unavailable", "directory-busy-signin");
    let records: Vec<_> = audit_records()
        .into_iter()
        .filter(|r| r["agentRequestId"] == "directory-busy-signin")
        .collect();
    assert_eq!(records.len(), 1);
    let details = &records[0]["providerAudit"]["oidc"];
    assert_eq!(details["directoryRead"], "busy");
    assert_eq!(details["userObjectId"], USER_OBJECT_ID);
    assert_eq!(f.provider.state.lock().unwrap().graph_requests.len(), 4);
    for (gate, task) in held {
        gate.add_permits(1);
        assert!(task.await.unwrap());
    }
}

#[tokio::test]
async fn microsoft_directory_admin_person_read_times_out_without_a_write_and_rechecks_mapping_progress()
 {
    let f = oidc_browser_fixture(false).await;
    let admin = token(&f, "admin", PrincipalRole::Admin).await;
    enable_directory_with_mappings(&f).await;
    list(&f, GROUP_ID, vec![]);
    assert_eq!(refresh(&f, &admin).await.0, StatusCode::OK);
    let create = || {
        admin_write(
            &f,
            &admin,
            Method::POST,
            "/v1/admin/principals",
            Some(json!({"microsoftUserObjectId":USER_OBJECT_ID})),
        )
    };
    let timed_out = hold_graph(&f);
    queue(&f, 200, None, user());
    let (status, body) = create().await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["reasonCode"], "directory_unavailable");
    assert_eq!(f.store.list_principals().await.unwrap().len(), 1);
    timed_out.add_permits(1);

    token(&f, "target", PrincipalRole::User).await;
    let before = f.store.principal("target").await.unwrap();
    for (method, route, payload) in [
        (
            Method::POST,
            "/v1/admin/principals",
            json!({"microsoftUserObjectId":USER_OBJECT_ID}),
        ),
        (
            Method::PUT,
            "/v1/admin/principals/target/login-methods/oidc/microsoft",
            json!({"userObjectId":USER_OBJECT_ID}),
        ),
    ] {
        let gate = hold_graph(&f);
        queue(&f, 200, None, user());
        let write = admin_write(&f, &admin, method, route, Some(payload));
        tokio::pin!(write);
        tokio::select! { _=wait_for_graph(&f)=>(), result=&mut write=>panic!("premature write: {result:?}") }
        list(&f, GROUP_ID, vec![]);
        assert_eq!(refresh(&f, &admin).await.0, StatusCode::OK);
        queue(&f, 200, None, json!({"value":[{"id":GROUP_ID}]}));
        gate.add_permits(1);
        let (status, body) = write.await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(body["reasonCode"], "directory_unavailable");
        assert_eq!(f.store.list_principals().await.unwrap().len(), 2);
        assert!(
            f.store
                .list_login_methods("target")
                .await
                .unwrap()
                .is_empty()
        );
        let after = f.store.principal("target").await.unwrap();
        assert_eq!(
            (&after.display_name, &after.email),
            (&before.display_name, &before.email)
        );
    }
    // One unchanged eligible match is sufficient, even if another was disabled.
    let mappings = add_mapping(&f, TENANT_ID).await;
    for id in &mappings {
        list(&f, id, vec![]);
    }
    assert_eq!(refresh(&f, &admin).await.0, StatusCode::OK);
    let gate = hold_graph(&f);
    queue(&f, 200, None, user());
    let write = create();
    tokio::pin!(write);
    tokio::select! { _=wait_for_graph(&f)=>(), result=&mut write=>panic!("premature write: {result:?}") }
    let binding = f
        .store
        .directory_mappings(Some(TEAM), true)
        .await
        .unwrap()
        .into_iter()
        .find(|m| m.external_group_id == TENANT_ID)
        .unwrap();
    f.store
        .set_directory_binding_enabled(&binding.binding_id, false, "test", None)
        .await
        .unwrap();
    queue(
        &f,
        200,
        None,
        json!({"value":[{"id":GROUP_ID},{"id":TENANT_ID}]}),
    );
    gate.add_permits(1);
    let (status, reply) = write.await;
    assert!(status.is_success(), "{reply}");
    assert_eq!(
        evidence(&f, reply["result"]["principalId"].as_str().unwrap()).await,
        [GROUP_ID]
    );
}

#[tokio::test]
async fn directory_existing_sign_in_ignores_expired_evidence_and_malformed_token_groups() {
    let f = oidc_browser_fixture(false).await;
    link_test_account(&f, "existing", USER_OBJECT_ID).await;
    enable_directory_with_mappings(&f).await;
    let mut claims = FakeTokenClaims::valid(FIXED_NOW);
    claims.issued_at -= 86401;
    let (_, accepted) = sign_in(&f, None, claims.clone(), "expired-evidence").await;
    assert_signed_in(&accepted);
    claims.groups = FakeGroupClaims::Malformed;
    let (_, accepted) = sign_in(&f, None, claims, "malformed-directory-claims").await;
    assert_signed_in(&accepted);
    assert!(f.provider.state.lock().unwrap().graph_requests.is_empty());
}

#[tokio::test]
async fn directory_new_sign_in_timeout_saves_nothing() {
    let f = oidc_browser_fixture(false).await;
    enable_directory_with_mappings(&f).await;
    let _gate = hold_graph(&f);
    queue(&f, 200, None, user());
    let (_, response) = sign_in(
        &f,
        None,
        FakeTokenClaims::valid(FIXED_NOW),
        "directory-callback-timeout",
    )
    .await;
    assert_callback_error(
        &response,
        "directory_unavailable",
        "directory-callback-timeout",
    );
    assert!(f.store.list_principals().await.unwrap().is_empty());
}

#[tokio::test]
async fn directory_pending_browser_flow_uses_published_mode_after_toggle() {
    let f = oidc_browser_fixture_with(false, true).await;
    token(&f, "admin", PrincipalRole::Admin).await;
    link_test_account(&f, "existing", USER_OBJECT_ID).await;
    let (_, signed) = sign_in(&f, None, FakeTokenClaims::valid(FIXED_NOW), "before-toggle").await;
    assert_signed_in(&signed);
    let method = f
        .store
        .list_login_methods("existing")
        .await
        .unwrap()
        .remove(0)
        .login_method_id;
    let renewal = async || {
        f.store
            .oidc_membership_renewal_material(&credential_key_ring(&f), &method)
            .await
            .unwrap()
            .unwrap()
    };
    let original = renewal().await;
    f.broker.state().directory_refresh.stop();
    let mut config = f.config.clone();
    for enabled in [true, false] {
        let mut claims = FakeTokenClaims::valid(FIXED_NOW);
        claims.name = Some("Token Name".into());
        f.provider.set_next_claims(claims);
        let pending = start_browser_login(&f, None).await;
        config.browser_auth.oidc.microsoft.directory_enabled = enabled;
        f.broker.reload_config(&config).await;
        assert_eq!(
            f.broker
                .runtime()
                .managed_store()
                .unwrap()
                .microsoft_directory_enabled(),
            enabled
        );
        let response = finish_browser_login(&f, &pending, "toggle-during-flow").await;
        assert_signed_in(&response);
        assert_eq!(renewal().await.token_version(), original.token_version());
        assert_eq!(renewal().await.refresh_token(), original.refresh_token());
        if enabled {
            let (_, response) =
                sign_in(&f, None, FakeTokenClaims::valid(FIXED_NOW), "while-paused").await;
            assert_signed_in(&response);
            assert_eq!(renewal().await.token_version(), original.token_version());
        }
        assert_eq!(
            f.store
                .principal("existing")
                .await
                .unwrap()
                .display_name
                .as_deref()
                == Some("Token Name"),
            !enabled
        );
        assert!(f.provider.state.lock().unwrap().graph_requests.is_empty());
    }
    assert_eq!(
        f.provider
            .requested_scopes()
            .iter()
            .map(|scopes| scopes.iter().any(|scope| scope == "offline_access"))
            .collect::<Vec<_>>(),
        [true, true, false, false]
    );
}

#[tokio::test]
async fn directory_concurrent_creation_keeps_existing_person_and_evidence_at_callback() {
    let f = oidc_browser_fixture(false).await;
    let admin = token(&f, "admin", PrincipalRole::Admin).await;
    enable_directory_with_mappings(&f).await;
    list(&f, GROUP_ID, vec![]);
    assert_eq!(refresh(&f, &admin).await.0, StatusCode::OK);
    let gate = hold_graph(&f);
    let mut old = user();
    old["displayName"] = json!("Stale Name");
    queue(&f, 200, None, old);
    let login = sign_in(
        &f,
        None,
        FakeTokenClaims::valid(FIXED_NOW),
        "concurrent-create",
    );
    tokio::pin!(login);
    tokio::select! { _=wait_for_graph(&f)=>(), _=&mut login=>panic!("callback finished before create") }
    queue(&f, 200, None, user());
    queue(&f, 200, None, json!({"value":[{"id":GROUP_ID}]}));
    let (status, reply) = admin_write(
        &f,
        &admin,
        Method::POST,
        "/v1/admin/principals",
        Some(json!({"microsoftUserObjectId":USER_OBJECT_ID})),
    )
    .await;
    assert!(status.is_success(), "{reply}");
    let id = reply["result"]["principalId"].as_str().unwrap();
    queue(&f, 200, None, json!({"value":[]}));
    gate.add_permits(1);
    assert_signed_in(&login.await.1);
    assert_eq!(f.store.list_principals().await.unwrap().len(), 2);
    assert_eq!(
        f.store.principal(id).await.unwrap().display_name.as_deref(),
        Some("Directory Person")
    );
    assert_eq!(evidence(&f, id).await, [GROUP_ID]);
}

#[tokio::test]
async fn directory_group_picker_omits_non_security_groups_and_link_verifies_them_by_id() {
    let f = oidc_browser_fixture(false).await;
    let admin = token(&f, "admin", PrincipalRole::Admin).await;
    enable_directory_with_mappings(&f).await;
    let search = "/v1/admin/directory/microsoft/groups?q=Directory";
    let distribution =
        json!({"id":TENANT_ID,"displayName":"Directory Mail","securityEnabled":false});
    let second = json!({"id":CLIENT_ID,"displayName":"Directory Readers","securityEnabled":true});
    queue(
        &f,
        200,
        None,
        json!({"value":[group(), distribution, second]}),
    );
    let (status, reply) = get(&f, &admin, search).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let ids: Vec<_> = reply["result"]["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["objectId"].as_str().unwrap())
        .collect();
    assert_eq!(ids, [GROUP_ID, CLIENT_ID]);

    queue(&f, 200, None, distribution.clone());
    let (status, reply) = admin_write(
        &f,
        &admin,
        Method::POST,
        &format!("/v1/admin/groups/{TEAM}/external-group-bindings"),
        Some(json!({"externalGroupId":TENANT_ID})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{reply}");
    assert_eq!(reply["reasonCode"], "directory_not_security_group");
    assert!(
        f.store
            .list_external_group_bindings(Some(TEAM))
            .await
            .unwrap()
            .iter()
            .all(|binding| binding.external_group_id != TENANT_ID)
    );

    let mut oversized: Vec<_> = (0..20)
        .map(|i| {
            json!({
                "id": format!("00000000-0000-0000-0000-{i:012}"), "securityEnabled": true
            })
        })
        .collect();
    oversized.push(distribution);
    queue(&f, 200, None, json!({"value":oversized}));
    let (status, reply) = get(&f, &admin, search).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{reply}");
    assert_eq!(reply["reasonCode"], "directory_unavailable");
}

#[tokio::test]
async fn directory_link_preserves_manual_members_and_reports_the_owner_on_conflict() {
    let f = oidc_browser_fixture(false).await;
    let admin = token(&f, "admin", PrincipalRole::Admin).await;
    let object = TENANT_ID;
    let create_body = json!({"groupId":"manual","externalGroupId":object});
    let (status, reply) = admin_write(
        &f,
        &admin,
        Method::POST,
        "/v1/admin/groups",
        Some(create_body),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{reply}");
    assert!(f.store.group("manual").await.is_err());
    enable_directory_with_mappings(&f).await;
    for id in ["manual", "other"] {
        assert!(
            admin_write(
                &f,
                &admin,
                Method::POST,
                "/v1/admin/groups",
                Some(json!({"groupId":id}))
            )
            .await
            .0
            .is_success()
        );
    }
    let member = "/v1/admin/groups/manual/members/admin";
    assert!(
        admin_write(&f, &admin, Method::PUT, member, None)
            .await
            .0
            .is_success()
    );
    let group = json!({"id":object,"displayName":"Directory Group","securityEnabled":true});
    queue(&f, 200, None, group.clone());
    list(&f, object, vec![]);
    let (status, reply) = admin_write(
        &f,
        &admin,
        Method::POST,
        "/v1/admin/groups/manual/external-group-bindings",
        Some(json!({"externalGroupId":object})),
    )
    .await;
    assert!(status.is_success(), "{reply}");
    let local = async || {
        db(&f).await.query_one("SELECT COUNT(*) FROM principal_groups WHERE group_id='manual' AND principal_id='admin'", &[]).await.unwrap().get::<_, i64>(0)
    };
    assert_eq!(local().await, 1);
    list(&f, object, vec![]);
    assert!(
        admin_write(
            &f,
            &admin,
            Method::POST,
            "/v1/admin/groups/manual/directory-refresh",
            None
        )
        .await
        .0
        .is_success()
    );
    assert_eq!(local().await, 1);
    queue(&f, 200, None, group);
    let (status, reply) = admin_write(
        &f,
        &admin,
        Method::POST,
        "/v1/admin/groups/other/external-group-bindings",
        Some(json!({"externalGroupId":object})),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{reply}");
    assert_eq!(reply["target"]["conflict"]["group"], "manual");
    assert!(
        admin_write(&f, &admin, Method::DELETE, member, None)
            .await
            .0
            .is_success()
    );
    assert_eq!(local().await, 0);
}

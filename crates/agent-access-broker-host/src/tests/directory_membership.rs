use super::*;
use agent_access_core::ExternalGroupBindingCreateRequest;

const TEAM: &str = "microsoft-users";
const REFRESH: &str = "/v1/admin/groups/microsoft-users/directory-refresh";

fn db(f: &OidcBrowserFixture) -> rusqlite::Connection {
    rusqlite::Connection::open(&f.config.managed_store.as_ref().unwrap().path).unwrap()
}

fn evidence(f: &OidcBrowserFixture, principal: &str) -> Vec<String> {
    let conn = db(f);
    conn.prepare(
        "SELECT b.external_group_id FROM external_principal_groups e
         JOIN principal_login_methods m USING(login_method_id)
         JOIN external_group_bindings b USING(binding_id)
         WHERE m.principal_id=?1 ORDER BY b.external_group_id",
    )
    .unwrap()
    .query_map([principal], |r| r.get(0))
    .unwrap()
    .collect::<Result<_, _>>()
    .unwrap()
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

fn second_mapping(f: &OidcBrowserFixture) -> Vec<String> {
    f.store
        .create_external_group_binding(ExternalGroupBindingCreateRequest {
            group_id: TEAM.into(),
            external_group_id: TENANT_ID.into(),
            actor: "test".into(),
        })
        .unwrap();
    f.store
        .directory_mappings(Some(TEAM), true)
        .unwrap()
        .into_iter()
        .map(|m| m.external_group_id)
        .collect()
}

#[tokio::test]
async fn microsoft_directory_timer_resolves_enabled_disagreements_before_committing_evidence() {
    for decision in [None, Some(true), Some(false)] {
        let f = oidc_browser_fixture(false).await;
        let ids = second_mapping(&f);
        link_test_account(&f, "person", USER_OBJECT_ID);
        let admin = token(&f, "admin", PrincipalRole::Admin);
        enable_directory_with_mappings(&f);
        list(&f, &ids[0], vec![]);
        list(&f, &ids[1], vec![member(USER_OBJECT_ID, true)]);
        assert_eq!(refresh(&f, &admin).await.0, StatusCode::OK);
        assert_eq!(evidence(&f, "person"), [ids[1].clone()]);
        let before = std::fs::read(&f.audit_path).unwrap();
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
        assert_eq!(evidence(&f, "person"), expected);
        assert_eq!(
            f.store.microsoft_blocked_at("person").unwrap().is_some(),
            decision == Some(false)
        );
        assert_eq!(f.provider.state.lock().unwrap().graph_requests.len(), 9);
        if decision.is_none() {
            assert_eq!(std::fs::read(&f.audit_path).unwrap(), before);
        }
    }
}

#[tokio::test]
async fn microsoft_directory_refresh_now_preserves_disputed_people_and_applies_other_changes() {
    let f = oidc_browser_fixture(false).await;
    let ids = second_mapping(&f);
    link_test_account(&f, "person", USER_OBJECT_ID);
    link_test_account(&f, "other", CLIENT_ID);
    let admin = token(&f, "admin", PrincipalRole::Admin);
    let auditor = token(&f, "auditor", PrincipalRole::Auditor);
    assert_eq!(refresh(&f, &admin).await.0, StatusCode::NOT_FOUND);
    enable_directory_with_mappings(&f);
    assert_eq!(refresh(&f, &auditor).await.0, StatusCode::FORBIDDEN);
    list(&f, &ids[0], vec![member(USER_OBJECT_ID, true)]);
    list(&f, &ids[1], vec![]);
    assert_eq!(refresh(&f, &admin).await.0, StatusCode::OK);
    for duplicates in [false, true] {
        list(
            &f,
            &ids[0],
            if duplicates {
                vec![member(USER_OBJECT_ID, false), member(USER_OBJECT_ID, true)]
            } else {
                vec![member(USER_OBJECT_ID, false)]
            },
        );
        let mut people = vec![member(CLIENT_ID, true)];
        if !duplicates {
            people.push(member(USER_OBJECT_ID, true));
        }
        list(&f, &ids[1], people);
        assert_eq!(refresh(&f, &admin).await.0, StatusCode::OK);
        assert_eq!(evidence(&f, "person"), [ids[0].clone()]);
        assert_eq!(evidence(&f, "other"), [ids[1].clone()]);
    }
    assert_eq!(f.provider.state.lock().unwrap().graph_requests.len(), 12);
}

#[tokio::test]
async fn microsoft_directory_disabled_failed_mapping_clears_warning_and_is_never_read() {
    let f = oidc_browser_fixture(false).await;
    let admin = token(&f, "admin", PrincipalRole::Admin);
    let snap = enable_directory_with_mappings(&f);
    let store = snap.runtime.managed_store().unwrap();
    queue(&f, 503, None, json!({}));
    let (status, body) = refresh(&f, &admin).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["result"][0]["directoryError"], "directory_unavailable");
    assert_eq!(store.microsoft_directory_failing_mappings().unwrap(), 1);
    let id = body["result"][0]["bindingId"].as_str().unwrap();
    store
        .set_external_group_binding_enabled(id, false, "test")
        .unwrap();
    assert_eq!(store.microsoft_directory_failing_mappings().unwrap(), 0);
    assert_eq!(
        store.group_directory_summaries(Some(TEAM)).unwrap()[TEAM].2,
        0
    );
    assert_eq!(refresh(&f, &admin).await.0, StatusCode::OK);
    pass(&f).await;
    assert_eq!(f.provider.state.lock().unwrap().graph_requests.len(), 1);
}

#[tokio::test]
async fn microsoft_directory_jit_uses_graph_and_existing_login_leaves_evidence_and_profile_alone() {
    let f = oidc_browser_fixture(false).await;
    let admin = token(&f, "admin", PrincipalRole::Admin);
    enable_directory_with_mappings(&f);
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
        .unwrap()
        .into_iter()
        .find(|p| p.principal_id != "admin")
        .unwrap()
        .principal_id;
    assert_eq!(evidence(&f, &id), [GROUP_ID]);
    let before = f.store.principal(&id).unwrap();
    assert_eq!(before.display_name.as_deref(), Some("Directory Person"));
    let n = f.provider.state.lock().unwrap().graph_requests.len();
    let (_, existing) = sign_in(&f, None, claims, "existing-directory").await;
    assert_signed_in(&existing);
    assert_eq!(evidence(&f, &id), [GROUP_ID]);
    let after = f.store.principal(&id).unwrap();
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

#[tokio::test]
async fn microsoft_directory_new_method_waiting_to_commit_survives_older_refresh() {
    let f = oidc_browser_fixture(false).await;
    let admin = token(&f, "admin", PrincipalRole::Admin);
    let snap = enable_directory_with_mappings(&f);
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
    assert!(refresh.await.unwrap());
    let person = f
        .store
        .list_principals()
        .unwrap()
        .into_iter()
        .find(|p| p.principal_id != "admin")
        .unwrap();
    assert_eq!(evidence(&f, &person.principal_id), [GROUP_ID]);
}

#[tokio::test]
async fn microsoft_directory_in_flight_list_leaves_a_new_admin_link_alone() {
    let f = oidc_browser_fixture(false).await;
    let admin = token(&f, "admin", PrincipalRole::Admin);
    token(&f, "target", PrincipalRole::User);
    let snapshot = enable_directory_with_mappings(&f);
    let state = f.broker.state();
    let gate = hold_graph(&f);
    list(&f, GROUP_ID, vec![user()]);
    let pending =
        tokio::spawn(
            async move { crate::directory_refresh::refresh_accounts(&state, snapshot).await },
        );
    wait_for_graph(&f).await;
    f.clock.advance_seconds(1);
    let (status, body) = admin_write(
        &f,
        &admin,
        Method::PUT,
        "/v1/admin/principals/target/login-methods/oidc/microsoft",
        Some(json!({"userObjectId": USER_OBJECT_ID})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    gate.add_permits(1);
    assert!(pending.await.unwrap());
    assert!(evidence(&f, "target").is_empty());
}

#[tokio::test]
async fn microsoft_directory_newer_failed_read_fences_older_success() {
    let f = oidc_browser_fixture(false).await;
    let admin = token(&f, "admin", PrincipalRole::Admin);
    link_test_account(&f, "person", USER_OBJECT_ID);
    enable_directory_with_mappings(&f);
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
    assert_eq!(evidence(&f, "person"), [GROUP_ID]);
}

fn saved_rows(f: &OidcBrowserFixture) -> Vec<Vec<Vec<rusqlite::types::Value>>> {
    let conn = db(f);
    [
        "external_principal_groups",
        "oidc_membership_renewals",
        "browser_sessions",
        "oidc_provider_state",
        "oauth_registrations",
    ]
    .iter()
    .map(|table| {
        let mut q = conn
            .prepare(&format!(
                "SELECT {} FROM {table} ORDER BY 1",
                if *table == "oidc_provider_state" {
                    "directory_applied"
                } else {
                    "*"
                }
            ))
            .unwrap();
        let n = q.column_count();
        q.query_map([], |r| (0..n).map(|i| r.get(i)).collect())
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    })
    .collect()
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
    token(&f, "admin", PrincipalRole::Admin);
    let state = f.broker.state();
    state.directory_refresh.stop();
    let conn = db(&f);
    let expired = f
        .store
        .create_external_group_binding(ExternalGroupBindingCreateRequest {
            external_group_id: TENANT_ID.into(),
            group_id: TEAM.into(),
            actor: "test".into(),
        })
        .unwrap();
    conn.execute("INSERT INTO external_principal_groups(login_method_id,binding_id,observed_at,evidence_at,valid_until,updated_at)
        SELECT login_method_id,?1,observed_at,'2000-01-01T00:00:00Z','2000-01-02T00:00:00Z',updated_at FROM external_principal_groups",[&expired.binding_id]).unwrap();
    for from_on in [false, true] {
        let before = saved_rows(&f);
        assert!(before.iter().all(|table| !table.is_empty()));
        assert_eq!(before[0].len(), if from_on { 1 } else { 2 });
        let generation = state.current().generation;
        state
            .directory_candidate_enabled
            .store(!from_on, std::sync::atomic::Ordering::Relaxed);
        // Fail the last operation of activation, after a removed registration
        // and any expired evidence would already have been deleted.
        for remove in [false, true] {
            let mut config = f.config.clone();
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
            conn.execute_batch("CREATE TRIGGER refuse_marker BEFORE UPDATE OF directory_applied ON oidc_provider_state
            BEGIN SELECT RAISE(ABORT,'fixture activation failure'); END;").unwrap();
            barrier.release();
            let outcome = reload.await.unwrap();
            conn.execute_batch("DROP TRIGGER refuse_marker").unwrap();
            assert!(!outcome.is_success(), "{outcome:?}");
            assert!(
                outcome
                    .message()
                    .unwrap_or_default()
                    .contains("OAuth state reconciliation failed"),
                "{outcome:?}"
            );
            assert_eq!(saved_rows(&f), before);
            assert_eq!(state.current().generation, generation);
            assert_eq!(
                f.broker
                    .runtime()
                    .managed_store()
                    .unwrap()
                    .microsoft_directory_enabled(),
                from_on
            );
        }
        f.broker.reload_config(&f.config).await;
        assert_eq!(
            conn.query_row(
                "SELECT directory_applied FROM oidc_provider_state",
                [],
                |r| r.get::<_, bool>(0)
            )
            .unwrap(),
            !from_on
        );
    }
}

#[tokio::test]
async fn microsoft_directory_mapping_move_is_atomic_and_removal_withdraws_keys() {
    use agent_access_core::{
        AccessKeyTypeConfig, AccessKeyTypesWrite, AdministratorAccessKeyRequest,
        GroupAccessKeyTypes, GroupPatchRequest,
    };
    let f =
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
        .await;
    let (_, login) = sign_in(
        &f,
        None,
        FakeTokenClaims::valid(FIXED_NOW),
        "directory-key-setup",
    )
    .await;
    assert_signed_in(&login);
    let id = f.store.list_principals().unwrap().remove(0).principal_id;
    let ids = second_mapping(&f);
    let admin = token(&f, "admin", PrincipalRole::Admin);
    let snap = enable_directory_with_mappings(&f);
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
        .unwrap();
    f.clock.advance_seconds(1);
    list(&f, &ids[0], vec![]);
    list(&f, &ids[1], vec![]);
    queue(&f, 200, None, user());
    pass(&f).await;
    assert!(store.group_members(TEAM).unwrap().is_empty());
    list(&f, &ids[0], vec![user()]);
    list(&f, &ids[1], vec![]);
    pass(&f).await;
    assert_eq!(store.group_members(TEAM).unwrap()[0].principal_id, id);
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
        .unwrap()
        .unwrap();
    let active = || {
        store
            .resolve_access_key(hasher, runtime.access_key_types(), &|_| None, &key.key)
            .unwrap()
            .is_active()
    };
    assert!(active());
    let conn = db(&f);
    use sha2::{Digest, Sha256};
    let identity_token = "synthetic-directory-access-key-membership-token";
    store
        .set_identity_token(&id, identity_token, runtime.credential_key_ring().unwrap())
        .unwrap();
    let fingerprint = format!("sha256:{:x}", Sha256::digest(identity_token.as_bytes()));
    let identity = || {
        json!(
            store
                .resolve_identity_token_fingerprint(&fingerprint)
                .unwrap()
        )
    };
    assert_eq!(identity()["groups"], json!([TEAM]));
    // The cap applies to the union even when neither source alone exceeds it.
    for i in 0..64 {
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
            .unwrap();
        store.add_group(&id, &local, "test").unwrap();
    }
    assert_eq!(identity()["reason"], "group_limit_exceeded");
    assert!(!active());
    for i in 0..64 {
        store.remove_group(&id, &format!("local-{i}")).unwrap();
    }
    assert!(active());
    // A failure midway must roll back the first mapping's removal too.
    conn.execute_batch("CREATE TRIGGER fail_add BEFORE INSERT ON external_principal_groups BEGIN SELECT RAISE(ABORT,'move failed'); END").unwrap();
    list(&f, &ids[0], vec![]);
    list(&f, &ids[1], vec![user()]);
    assert!(!refresh(&f, &admin).await.0.is_success());
    assert_eq!(evidence(&f, &id), [ids[0].clone()]);
    assert!(active());
    conn.execute_batch("DROP TRIGGER fail_add").unwrap();
    list(&f, &ids[0], vec![]);
    list(&f, &ids[1], vec![user()]);
    pass(&f).await;
    assert_eq!(evidence(&f, &id), [ids[1].clone()]);
    assert!(active());
    list(&f, &ids[0], vec![]);
    list(&f, &ids[1], vec![]);
    queue(&f, 200, None, user());
    pass(&f).await;
    assert!(store.group_members(TEAM).unwrap().is_empty());
    assert!(!active());
    assert_eq!(identity()["groups"], json!([]));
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
    let admin = token(&f, "admin", PrincipalRole::Admin);
    link_test_account(&f, "person", USER_OBJECT_ID);
    enable_directory_with_mappings(&f);
    let object = TENANT_ID;
    let body = json!({"groupId":"verified","externalGroupId":object});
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
    assert!(f.store.group("verified").is_err());
    let ms_group = json!({"id":object,"displayName":"Verified","securityEnabled":true});
    queue(&f, 200, None, ms_group.clone());
    list(&f, object, vec![user()]);
    let (status, answer) =
        admin_write(&f, &admin, Method::POST, "/v1/admin/groups", Some(body)).await;
    assert!(status.is_success(), "{answer}");
    assert_eq!(evidence(&f, "person"), [object]);
    let binding = f
        .store
        .list_external_group_bindings(Some("verified"))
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
    assert!(evidence(&f, "person").is_empty());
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
    let mapping = f
        .store
        .directory_mappings(Some("verified"), true)
        .unwrap()
        .remove(0);
    assert!(mapping.directory_refreshed_at.is_none());
    assert_eq!(
        mapping.directory_error.as_deref(),
        Some("directory_unavailable")
    );
    assert!(evidence(&f, "person").is_empty());
}

#[tokio::test]
async fn microsoft_directory_pending_completion_uses_token_email_to_match_and_graph_for_profile() {
    let f = oidc_browser_fixture_custom(
        false,
        false,
        temp_path("directory-pending.audit"),
        |config| {
            config.browser_auth.oidc.microsoft.jit_provisioning = false;
        },
    )
    .await;
    token(&f, "pending", PrincipalRole::User);
    f.store
        .create_microsoft_enrollment(agent_access_core::MicrosoftEnrollmentCreateRequest {
            principal_id: "pending".into(),
            email: "ada@example.test".into(),
            actor: "test".into(),
            provider_generation: directory(&f).provider_generation(),
        })
        .unwrap();
    enable_directory_with_mappings(&f);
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
    let person = f.store.principal("pending").unwrap();
    assert_eq!(person.display_name.as_deref(), Some("Directory Person"));
    assert_eq!(person.email.as_deref(), Some("person@example.test"));
    // The mapping has never refreshed successfully, so the person read cannot grant it.
    assert!(evidence(&f, "pending").is_empty());
}

#[tokio::test]
async fn microsoft_directory_audit_caps_preserve_totals_and_every_http_outcome() {
    let f = oidc_browser_fixture(false).await;
    let admin = token(&f, "admin", PrincipalRole::Admin);
    let mut users = Vec::new();
    for number in 0..42 {
        let object = format!("00000000-0000-4000-8000-{number:012x}");
        link_test_account(&f, &format!("{:x>256}", number), &object);
        users.push(member(&object, true));
    }
    enable_directory_with_mappings(&f);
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
            .unwrap();
    }
    for _ in 0..11 {
        queue(&f, 503, None, json!({}));
    }
    let (status, body) = refresh(&f, &admin).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"].as_array().unwrap().len(), 11);
    let audit = std::fs::read_to_string(&f.audit_path).unwrap();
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

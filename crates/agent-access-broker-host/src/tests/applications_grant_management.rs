//! Personal and administrative management of application sign-ins.
use super::installed_lifecycle::{refresh, renew};
use super::lapse::{age_grant, expire_broker_token};
use super::*;
use agent_access_core::{
    BrokerTokenClass, BrokerTokenIssueRequest, PrincipalRole, UNLISTED_APPLICATION_ID,
    UnlistedApplicationsConfig,
};

const OWN_ACCESS: &str = "/v1/applications/access";
const OWN_REMOVE: &str = "applications.grants.remove";
const ADMIN_REMOVE: &str = "admin.principals.application_access.grants.delete";
const UNKNOWN_ID: &str = "00000000-0000-4000-8000-000000000000";

fn admin_access_path(principal: &str) -> String {
    format!("/v1/admin/principals/{principal}/application-access")
}

fn grant_path(access_path: &str, access_id: &str, grant_id: &str) -> String {
    format!("{access_path}/{access_id}/grants/{grant_id}")
}

pub(super) async fn personal_access(apps: &Apps) -> Value {
    let response = apps
        .fixture
        .browser_request(Method::GET, OWN_ACCESS, None)
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    response_json(response).await["result"]["access"].clone()
}

fn access_for<'a>(entries: &'a Value, application_id: &str) -> &'a Value {
    entries
        .as_array()
        .unwrap()
        .iter()
        .find(|access| access["applicationId"] == application_id)
        .unwrap_or_else(|| panic!("missing application access entry for {application_id}"))
}

pub(super) fn assert_listed_grant(
    apps: &Apps,
    access: &Value,
    stored: &StoredGrant,
    lapsed: bool,
    live_token_count: u64,
) {
    let grant = access["grants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|grant| grant["grantId"] == stored.id)
        .unwrap_or_else(|| panic!("missing listed grant {}", stored.id));
    let deadline = apps
        .fixture
        .state
        .current()
        .runtime
        .applications()
        .get(access["applicationId"].as_str().unwrap())
        .and_then(|app| app.terms())
        .filter(|_| access["enabled"] == true)
        .map(|terms| {
            let last = chrono::DateTime::parse_from_rfc3339(&stored.last_used_at)
                .unwrap()
                .to_utc();
            (last + chrono::Duration::seconds(terms.refresh_idle_ttl_seconds as i64))
                .to_rfc3339_opts(SecondsFormat::AutoSi, true)
        });
    let mut expected = json!({
        "grantId": stored.id,
        "createdAt": stored.created_at,
        "lastUsedAt": stored.last_used_at,
        "refreshIdleDeadline": deadline,
        "lapsed": lapsed,
        "liveTokenCount": live_token_count,
    });
    if let Some(client_id) = &stored.client_id {
        expected["clientId"] = json!(client_id);
    }
    if let Some(resource) = &stored.resource {
        expected["resource"] = json!(resource);
    }
    assert_eq!(grant, &expected);
}

fn refresh_token(minted: &Value) -> &str {
    minted["refresh_token"].as_str().unwrap()
}

async fn remove_own_grant(apps: &Apps, path: &str) -> (StatusCode, Value) {
    let response = apps
        .fixture
        .browser_request(Method::DELETE, path, None)
        .await;
    (response.status(), response_json(response).await)
}

fn assert_removed(status: StatusCode, body: Value) {
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["result"], json!({"removed": true}));
}

fn grant_removal_audit(apps: &Apps, operation: &str) -> Vec<Value> {
    read_audit_records(&apps.fixture.audit_path)
        .into_iter()
        .filter(|record| record["action"] == operation)
        .collect()
}

fn assert_removal_audit(
    records: &[Value],
    actor: &str,
    target_principal: Option<&str>,
    application_id: &str,
    removed: &StoredGrant,
    revoked_tokens: u64,
) {
    let [preflight, completion] = records else {
        panic!("a grant removal must have one preflight and one completion record");
    };
    assert_eq!(preflight["brokerRequestId"], completion["brokerRequestId"]);
    for (record, phase) in [(preflight, "preflight"), (completion, "success")] {
        assert_eq!(record["principal"], actor);
        let audit = &record["providerAudit"]["management"];
        assert_eq!(audit["phase"], phase);
        let target = &audit["target"];
        assert_eq!(target["accessId"], removed.access_id);
        assert_eq!(target["grantId"], removed.id);
    }
    let mut expected_preflight = json!({"accessId": removed.access_id, "grantId": removed.id});
    if let Some(principal) = target_principal {
        expected_preflight["principal"] = json!(principal);
    }
    assert_eq!(
        preflight["providerAudit"]["management"]["target"],
        expected_preflight
    );
    let target = &completion["providerAudit"]["management"]["target"];
    assert_eq!(target["principal"], "alice");
    assert_eq!(target["applicationId"], application_id);
    assert_eq!(target["revokedTokens"], revoked_tokens);
    assert_eq!(
        target.get("clientId"),
        removed.client_id.as_ref().map(|id| json!(id)).as_ref()
    );
}

#[tokio::test]
async fn removing_shared_grants_audits_each_removed_client_id() {
    const TYPED: &str = "example-unlisted-editor";
    const ADDRESS: &str = "https://reader.example/oauth/client.json";
    let apps = installed_apps_with(|config| {
        config.unlisted_applications = UnlistedApplicationsConfig {
            enabled: true,
            connect: Some(ApplicationConnectLevel::ReadWrite),
            allowed_execution_contexts: Some(vec!["default".into()]),
            ..UnlistedApplicationsConfig::default()
        };
    })
    .await;
    let typed = issued_grant(&apps, &sign_in(&apps, TYPED, None).await).await;
    let addressed = issued_grant(&apps, &sign_in(&apps, ADDRESS, None).await).await;
    assert_eq!(typed.access_id, addressed.access_id);
    assert_eq!(typed.client_id.as_deref(), Some(TYPED));
    assert_eq!(addressed.client_id.as_deref(), Some(ADDRESS));

    let route = grant_path(OWN_ACCESS, &addressed.access_id, &addressed.id);
    let (status, body) = remove_own_grant(&apps, &route).await;
    assert_removed(status, body);
    assert_removal_audit(
        &grant_removal_audit(&apps, OWN_REMOVE),
        "alice",
        None,
        UNLISTED_APPLICATION_ID,
        &addressed,
        1,
    );

    let route = grant_path(&admin_access_path("alice"), &typed.access_id, &typed.id);
    let (status, body) = apps
        .bearer(Method::DELETE, &apps.fixture.admin_token, &route, None)
        .await;
    assert_removed(status, body);
    assert_removal_audit(
        &grant_removal_audit(&apps, ADMIN_REMOVE),
        "admin",
        Some("alice"),
        UNLISTED_APPLICATION_ID,
        &typed,
        1,
    );
}

#[tokio::test]
async fn personal_grant_removal_disconnects_only_the_last_sign_in_and_keeps_restrictions() {
    for restricted in [false, true] {
        let apps = installed_apps().await;
        let first = sign_in(&apps, EDITOR, None).await;
        let first_grant = issued_grant(&apps, &first).await;
        let access_id = &first_grant.access_id;
        let first = if restricted {
            let (status, body) = apps
                .bearer(
                    Method::PATCH,
                    &apps.fixture.admin_token,
                    &format!("{}/{access_id}", admin_access_path("alice")),
                    Some(r#"{"readOnly":true,"expectedVersion":1}"#),
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{body}");
            renew(&apps, EDITOR, refresh_token(&first)).await
        } else {
            first
        };
        let first_renewed = renew(&apps, EDITOR, refresh_token(&first)).await;
        let second = sign_in(&apps, EDITOR, Some(MCP_RESOURCE)).await;
        let second_grant = issued_grant(&apps, &second).await;
        let pending_code = approve(&apps, EDITOR, PORT_RETURN, &[]).await;
        let first_path = grant_path(OWN_ACCESS, access_id, &first_grant.id);
        let second_path = grant_path(OWN_ACCESS, access_id, &second_grant.id);

        let (status, body) = remove_own_grant(&apps, &first_path).await;
        assert_removed(status, body);
        for ended in [&first, &first_renewed] {
            assert_eq!(
                apps.invoke(credential(ended)).await,
                StatusCode::UNAUTHORIZED
            );
            assert_eq!(
                refresh(&apps, EDITOR, refresh_token(ended), &[]).await,
                invalid_grant()
            );
        }
        let listing = personal_access(&apps).await;
        let access = access_for(&listing, EDITOR);
        assert_eq!(access["connected"], true);
        assert_eq!(access["grants"].as_array().unwrap().len(), 1);
        assert_listed_grant(&apps, access, &second_grant, false, 1);
        assert_eq!(apps.invoke(credential(&second)).await, StatusCode::OK);
        let second_renewed = renew(&apps, EDITOR, refresh_token(&second)).await;
        assert_eq!(second_renewed["read_only"], restricted);
        let code_untouched = store_connection(&apps).await.query_one("SELECT consumed_at IS NULL FROM application_authorization_codes WHERE code_hash = $1", &[&token_hash(&apps, &pending_code)]).await.unwrap().get::<_, bool>(0);
        assert!(code_untouched);

        let (status, body) = remove_own_grant(&apps, &second_path).await;
        assert_removed(status, body);
        assert_eq!(
            apps.invoke(credential(&second)).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            apps.invoke(credential(&second_renewed)).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            refresh(&apps, EDITOR, refresh_token(&second_renewed), &[]).await,
            invalid_grant()
        );
        assert_eq!(
            exchange(&apps, EDITOR, &pending_code, VERIFIER, &[]).await,
            invalid_grant()
        );
        assert_eq!(personal_access(&apps).await, json!([]));
        assert!(application_grant_ids(&apps, EDITOR).await.is_empty());
        let records = grant_removal_audit(&apps, OWN_REMOVE);
        assert_eq!(records.len(), 4);
        assert_removal_audit(&records[..2], "alice", None, EDITOR, &first_grant, 2);
        assert_removal_audit(&records[2..], "alice", None, EDITOR, &second_grant, 2);

        let admin = apps.admin_access().await;
        if restricted {
            let kept = access_for(&admin, EDITOR);
            assert_eq!(kept["accessId"], access_id.as_str());
            assert_eq!(kept["connected"], false);
            assert_eq!(kept["enabled"], true);
            assert_eq!(kept["readOnly"], true);
            assert_eq!(kept["version"], 2);
            assert_eq!(kept["grants"], json!([]));
            let reconnected = sign_in(&apps, EDITOR, None).await;
            assert_eq!(reconnected["read_only"], true);
            assert_eq!(
                issued_grant(&apps, &reconnected).await.access_id,
                *access_id
            );
        } else {
            assert_eq!(admin, json!([]));
        }
    }
}

#[tokio::test]
async fn grant_deadlines_match_the_presented_sign_in_and_both_idle_boundaries() {
    let apps = installed_apps_with(|config| {
        for id in [EDITOR, APP] {
            config.applications.get_mut(id).unwrap().refresh_idle_ttl = "1h".into();
        }
    })
    .await;
    let public = sign_in(&apps, EDITOR, None).await;
    let sibling = sign_in(&apps, EDITOR, Some(MCP_RESOURCE)).await;
    let private = apps.connect().await;
    let first = issued_grant(&apps, &public).await;
    let other = issued_grant(&apps, &sibling).await;
    let confidential = issued_grant(&apps, &private).await;
    let snapshot = apps.fixture.state.current();
    let runtime = &snapshot.runtime;
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(
        "authorization",
        format!("Bearer {}", credential(&public)).parse().unwrap(),
    );
    let identity = runtime.resolve_identity(&headers).await.unwrap();
    let at = chrono::Utc::now();
    let tick = chrono::Duration::nanoseconds(1);
    let used = (at - chrono::Duration::hours(1))
        .with_timezone(&chrono::FixedOffset::west_opt(5 * 3600).unwrap())
        .to_rfc3339();
    let db = store_connection(&apps).await;
    assert_eq!(
        db.execute(
            "UPDATE application_grants SET last_used_at = $1 WHERE grant_id IN ($2, $3)",
            &[&used, &first.id, &confidential.id],
        )
        .await
        .unwrap(),
        2
    );
    for (as_of, public_lapsed, private_lapsed) in [
        (at - tick, false, false),
        (at, false, true),
        (at + tick, true, true),
    ] {
        let facts = runtime.owner_grant_deadlines("alice", as_of).await.unwrap();
        assert_eq!(facts.len(), 3);
        for (id, lapsed) in [
            (&first.id, public_lapsed),
            (&confidential.id, private_lapsed),
        ] {
            let grant = facts.iter().find(|f| f.grant_id == *id).unwrap();
            assert_eq!(grant.deadline, at);
            assert_eq!(grant.lapsed, lapsed);
            assert!(grant.short_idle);
            assert_eq!(grant.live_until.is_some(), lapsed);
        }
        assert!(
            !facts
                .iter()
                .find(|f| f.grant_id == other.id)
                .unwrap()
                .lapsed
        );
        let presented = runtime
            .caller_token_deadline(&identity, as_of)
            .await
            .unwrap()
            .unwrap();
        assert!(presented.application);
        assert!(presented.expires_at.unwrap() > at);
        let own = presented.grant.unwrap();
        assert_eq!(own.grant_id, first.id);
        assert_eq!(own.deadline, at);
        assert_eq!(own.lapsed, public_lapsed);
        assert!(own.live_until.is_none());
    }
    assert_eq!(issued_grant(&apps, &public).await.last_used_at, used);
    assert!(
        runtime
            .owner_agent_deadlines("alice", at)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        runtime
            .owner_grant_deadlines("admin", at)
            .await
            .unwrap()
            .is_empty()
    );
    let mut wrong_owner = identity.clone();
    wrong_owner.principal = "admin".into();
    assert!(
        runtime
            .caller_token_deadline(&wrong_owner, at)
            .await
            .is_err()
    );
    assert_eq!(
        db.execute(
            "UPDATE application_grants SET access_id = $1 WHERE grant_id = $2",
            &[&confidential.access_id, &first.id],
        )
        .await
        .unwrap(),
        1
    );
    assert!(runtime.caller_token_deadline(&identity, at).await.is_err());
}

#[tokio::test]
async fn confidential_lapse_stays_on_the_list_after_its_notice_ends() {
    let apps = installed_apps_with(|config| {
        config.applications.get_mut(APP).unwrap().refresh_idle_ttl = "1h".into();
    })
    .await;
    let private = apps.connect().await;
    let grant = issued_grant(&apps, &private).await;
    age_grant(&apps, &grant.id).await;
    let grant = issued_grant(&apps, &private).await;
    let snapshot = apps.fixture.state.current();
    let runtime = &snapshot.runtime;
    for live in [1_u64, 0] {
        let listed = personal_access(&apps).await;
        assert_listed_grant(&apps, access_for(&listed, APP), &grant, true, live);
        let facts = runtime
            .owner_grant_deadlines("alice", chrono::Utc::now())
            .await
            .unwrap();
        assert_eq!(facts.len(), live as usize);
        if live != 0 {
            assert!(facts[0].lapsed);
            expire_broker_token(&apps, &private, 1).await;
        }
    }
}

#[tokio::test]
async fn installed_grant_reminders_advance_only_after_successful_renewal() {
    let apps = installed_apps().await;
    let token = sign_in(&apps, EDITOR, None).await;
    let grant = issued_grant(&apps, &token).await;
    let snapshot = apps.fixture.state.current();
    let runtime = &snapshot.runtime;
    let now = chrono::Utc::now();
    let read = async || {
        let facts = runtime.owner_grant_deadlines("alice", now).await.unwrap();
        assert_eq!(facts.len(), 1);
        assert_eq!(facts[0].grant_id, grant.id);
        assert!(!facts[0].short_idle);
        facts[0].deadline
    };
    age_grant(&apps, &grant.id).await;
    let before = read().await;
    assert_eq!(
        refresh(&apps, EDITOR, "wrong-token", &[]).await,
        invalid_grant()
    );
    assert_eq!(read().await, before);
    renew(&apps, EDITOR, refresh_token(&token)).await;
    assert!(read().await > before);
}

#[tokio::test]
async fn personal_and_admin_lists_show_lapsed_live_and_confidential_grants_with_their_counts() {
    let apps = installed_apps_with(|config| {
        config
            .applications
            .get_mut(ASSISTANT)
            .unwrap()
            .refresh_idle_ttl = "1h".into();
    })
    .await;
    let older = sign_in(&apps, CLIENT_ADDRESS, Some(MCP_RESOURCE)).await;
    let renewed = renew(&apps, CLIENT_ADDRESS, refresh_token(&older)).await;
    let older_grant = issued_grant(&apps, &older).await;
    let newer = sign_in(&apps, CLIENT_ADDRESS, None).await;
    let newer_grant = issued_grant(&apps, &newer).await;
    let confidential = apps.connect().await;
    let confidential_grant = issued_grant(&apps, &confidential).await;

    age_grant(&apps, &older_grant.id).await;
    let older_grant = issued_grant(&apps, &older).await;
    for (lapsed_count, expires) in [(2, &older), (1, &renewed)] {
        for listing in [personal_access(&apps).await, apps.admin_access().await] {
            let installed = access_for(&listing, ASSISTANT);
            assert_eq!(installed["clientType"], "public");
            assert_eq!(installed["liveTokenCount"], lapsed_count + 1);
            assert_eq!(installed["grants"].as_array().unwrap().len(), 2);
            assert_listed_grant(&apps, installed, &older_grant, true, lapsed_count);
            assert_listed_grant(&apps, installed, &newer_grant, false, 1);

            let confidential = access_for(&listing, APP);
            assert_eq!(confidential["clientType"], "confidential");
            assert_eq!(confidential["grants"].as_array().unwrap().len(), 1);
            assert_listed_grant(&apps, confidential, &confidential_grant, false, 1);
        }
        expire_broker_token(&apps, expires, 1).await;
    }
    for listing in [personal_access(&apps).await, apps.admin_access().await] {
        let installed = access_for(&listing, ASSISTANT);
        assert_eq!(installed["connected"], true);
        assert_eq!(installed["liveTokenCount"], 1);
        assert_eq!(installed["grants"].as_array().unwrap().len(), 1);
        assert_listed_grant(&apps, installed, &newer_grant, false, 1);
    }
    assert!(
        application_grant_ids(&apps, ASSISTANT)
            .await
            .contains(&older_grant.id)
    );
}

async fn grant_for_other_person(apps: &Apps) -> StoredGrant {
    let pending = start(apps, EDITOR, PORT_RETURN, &[]).await;
    let snapshot = apps.fixture.state.current();
    let (store, runtime) = (apps.store(), &snapshot.runtime);
    let code = store
        .decide_application_authorization(
            runtime.broker_token_hasher().unwrap(),
            &pending,
            "admin",
            &|client_id| {
                runtime
                    .applications()
                    .resolve_client_id(client_id)
                    .map(|application| application.registration())
            },
            true,
        )
        .await
        .unwrap()
        .code
        .unwrap();
    let (status, minted) = exchange(apps, EDITOR, &code, VERIFIER, &[]).await;
    assert_eq!(status, StatusCode::OK, "{minted}");
    assert_eq!(minted["principal_id"], "admin");
    issued_grant(apps, &minted).await
}

fn assert_grant_not_found(status: StatusCode, body: Value) {
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["reasonCode"], "application_access_not_found");
    assert!(body["result"].is_null());
}

#[tokio::test]
async fn removing_a_grant_requires_the_right_owner_access_and_browser_session() {
    let apps = installed_apps().await;
    let alice = sign_in(&apps, EDITOR, None).await;
    let own = issued_grant(&apps, &alice).await;
    let another_application = sign_in(&apps, CLIENT_ADDRESS, None).await;
    let another = issued_grant(&apps, &another_application).await;
    let foreign = grant_for_other_person(&apps).await;
    let own_route = grant_path(OWN_ACCESS, &own.access_id, &own.id);

    let (status, body) = apps
        .bearer(
            Method::DELETE,
            &apps.fixture.management_token,
            &own_route,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["reasonCode"], "management_denied");
    let without_csrf = apps
        .app()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(&own_route)
                .extension(ConnectInfo(
                    "127.0.0.1:43100".parse::<SocketAddr>().unwrap(),
                ))
                .header(REQUEST_ID_HEADER, "grant-delete-without-csrf")
                .header("Cookie", &apps.fixture.cookie)
                .header("Host", "localhost")
                .header("Origin", "http://localhost")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(without_csrf.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        response_json(without_csrf).await["reasonCode"],
        "csrf_invalid"
    );

    for (access_id, grant_id) in [
        (own.access_id.as_str(), UNKNOWN_ID),
        (&own.access_id, &another.id),
        (&own.access_id, &foreign.id),
        (&foreign.access_id, &foreign.id),
        (UNKNOWN_ID, &own.id),
    ] {
        let (status, body) =
            remove_own_grant(&apps, &grant_path(OWN_ACCESS, access_id, grant_id)).await;
        assert_grant_not_found(status, body);
    }
    let alice_access = admin_access_path("alice");
    let another_person_access = admin_access_path("admin");
    for route in [
        grant_path(&alice_access, &own.access_id, UNKNOWN_ID),
        grant_path(&alice_access, &own.access_id, &another.id),
        grant_path(&alice_access, &foreign.access_id, &foreign.id),
        grant_path(&another_person_access, &own.access_id, &own.id),
    ] {
        let (status, body) = apps
            .bearer(Method::DELETE, &apps.fixture.admin_token, &route, None)
            .await;
        assert_grant_not_found(status, body);
    }
    let (status, another_person) = apps
        .bearer(
            Method::GET,
            &apps.fixture.admin_token,
            &another_person_access,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{another_person}");
    let foreign_entry = access_for(&another_person["result"]["access"], EDITOR);
    assert_listed_grant(&apps, foreign_entry, &foreign, false, 1);
    assert_eq!(apps.invoke(credential(&alice)).await, StatusCode::OK);
    assert_eq!(
        apps.invoke(credential(&another_application)).await,
        StatusCode::OK
    );
}

async fn auditor_token(apps: &Apps) -> String {
    let snapshot = apps.fixture.state.current();
    let runtime = &snapshot.runtime;
    let store = apps.store();
    store
        .create_principal(
            PrincipalWriteRequest {
                principal_id: "auditor".into(),
                kind: "user".into(),
                role: PrincipalRole::Auditor,
                display_name: None,
                email: None,
                external_subject: None,
                agent_token_issuance: Default::default(),
                self_service_enabled: None,
                created_by: "test".into(),
            },
            runtime.execution_context_registry(),
        )
        .await
        .unwrap();
    store
        .issue_broker_token(
            runtime.broker_token_hasher().unwrap(),
            BrokerTokenIssueRequest {
                principal_id: "auditor".into(),
                name: "example auditor".into(),
                token_class: BrokerTokenClass::Admin,
                scopes: json!({}),
                expires_at: None,
                created_by: "test".into(),
            },
        )
        .await
        .unwrap()
        .token
}

#[tokio::test]
async fn auditors_can_list_sign_ins_but_only_administrators_can_remove_them() {
    let apps = installed_apps().await;
    let first = sign_in(&apps, EDITOR, None).await;
    let second = sign_in(&apps, EDITOR, Some(MCP_RESOURCE)).await;
    let removed = issued_grant(&apps, &first).await;
    let surviving = issued_grant(&apps, &second).await;
    let auditor = auditor_token(&apps).await;
    let list = admin_access_path("alice");
    let route = grant_path(&list, &removed.access_id, &removed.id);
    let (status, listed) = apps.bearer(Method::GET, &auditor, &list, None).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    let access = access_for(&listed["result"]["access"], EDITOR);
    assert_listed_grant(&apps, access, &removed, false, 1);
    assert_listed_grant(&apps, access, &surviving, false, 1);

    let (status, body) = apps.bearer(Method::DELETE, &auditor, &route, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["reasonCode"], "management_denied");
    assert_eq!(apps.invoke(credential(&first)).await, StatusCode::OK);

    let (status, body) = apps
        .bearer(Method::DELETE, &apps.fixture.admin_token, &route, None)
        .await;
    assert_removed(status, body);
    assert_eq!(
        apps.invoke(credential(&first)).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        refresh(&apps, EDITOR, refresh_token(&first), &[]).await,
        invalid_grant()
    );
    assert_eq!(apps.invoke(credential(&second)).await, StatusCode::OK);
    let (status, listed) = apps.bearer(Method::GET, &auditor, &list, None).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    let access = access_for(&listed["result"]["access"], EDITOR);
    assert_eq!(access["grants"].as_array().unwrap().len(), 1);
    assert_listed_grant(&apps, access, &surviving, false, 1);

    let records: Vec<_> = grant_removal_audit(&apps, ADMIN_REMOVE)
        .into_iter()
        .filter(|record| record["decision"] == "allow")
        .collect();
    assert_removal_audit(&records, "admin", Some("alice"), EDITOR, &removed, 1);
}

#[tokio::test]
async fn grant_removal_refuses_broker_secrets_as_ids_before_building_an_audit_target() {
    let apps = installed_apps().await;
    let token = sign_in(&apps, EDITOR, None).await;
    let grant = issued_grant(&apps, &token).await;
    let supplied = "aab_example_pasted_value";
    let traces = install_trace_capture().start();
    let admin_access = admin_access_path("alice");
    let mut refusals = Vec::new();
    for (access_id, grant_id) in [
        (supplied, grant.id.as_str()),
        (grant.access_id.as_str(), supplied),
    ] {
        let personal_route = grant_path(OWN_ACCESS, access_id, grant_id);
        let admin_route = grant_path(&admin_access, access_id, grant_id);
        let personal = traces.run(remove_own_grant(&apps, &personal_route)).await;
        let admin = traces
            .run(apps.bearer(
                Method::DELETE,
                &apps.fixture.admin_token,
                &admin_route,
                None,
            ))
            .await;
        refusals.extend([personal, admin]);
    }
    let admin_principal_route =
        grant_path(&admin_access_path(supplied), &grant.access_id, &grant.id);
    refusals.push(
        traces
            .run(apps.bearer(
                Method::DELETE,
                &apps.fixture.admin_token,
                &admin_principal_route,
                None,
            ))
            .await,
    );
    for (status, body) in refusals {
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["reasonCode"], "input_invalid");
        assert!(body["target"].is_null());
        assert!(!body.to_string().contains(supplied));
    }
    for (operation, expected) in [(OWN_REMOVE, 2), (ADMIN_REMOVE, 3)] {
        let records = grant_removal_audit(&apps, operation);
        assert_eq!(records.len(), expected);
        for record in records {
            assert_eq!(record["decision"], "deny");
            let audit = &record["providerAudit"]["management"];
            assert!(audit["target"].is_null());
            assert_ne!(audit["phase"], "preflight");
        }
    }
    assert!(!read_audit_text(&apps.fixture.audit_path).contains(supplied));
    assert!(!json!(traces.take_events()).to_string().contains(supplied));
    assert_eq!(apps.invoke(credential(&token)).await, StatusCode::OK);
}

#[tokio::test]
async fn refused_admin_grant_removal_audits_the_checked_path_principal() {
    let apps = installed_apps().await;
    let token = sign_in(&apps, EDITOR, None).await;
    let grant = issued_grant(&apps, &token).await;
    let principal = "example-unregistered-person";
    let route = grant_path(&admin_access_path(principal), &grant.access_id, &grant.id);
    let (status, body) = apps
        .bearer(Method::DELETE, &apps.fixture.admin_token, &route, None)
        .await;
    assert_grant_not_found(status, body);

    let records = grant_removal_audit(&apps, ADMIN_REMOVE);
    let [preflight, refusal] = records.as_slice() else {
        panic!("the refused removal must have a preflight and a refusal record");
    };
    assert_eq!(
        preflight["providerAudit"]["management"]["phase"],
        "preflight"
    );
    assert_eq!(refusal["decision"], "deny");
    assert_eq!(preflight["brokerRequestId"], refusal["brokerRequestId"]);
    let target = json!({"principal": principal, "accessId": grant.access_id, "grantId": grant.id});
    for record in [preflight, refusal] {
        assert_eq!(record["principal"], "admin");
        assert_eq!(record["providerAudit"]["management"]["target"], target);
    }
    assert_eq!(apps.invoke(credential(&token)).await, StatusCode::OK);
}

#[tokio::test]
async fn neither_grant_removal_route_disconnects_a_hidden_lapsed_grant() {
    let apps = installed_apps_with(|config| {
        config
            .applications
            .get_mut(EDITOR)
            .unwrap()
            .refresh_idle_ttl = "1h".into();
    })
    .await;
    let old = sign_in(&apps, EDITOR, None).await;
    let hidden = issued_grant(&apps, &old).await;
    let pending_code = approve(&apps, EDITOR, PORT_RETURN, &[]).await;
    age_grant(&apps, &hidden.id).await;
    expire_broker_token(&apps, &old, 1).await;

    assert_eq!(personal_access(&apps).await, json!([]));
    let admin = apps.admin_access().await;
    let access = access_for(&admin, EDITOR);
    assert_eq!(access["connected"], false);
    assert_eq!(access["grants"], json!([]));
    let hidden_ids = BTreeSet::from([hidden.id.clone()]);
    assert_eq!(application_grant_ids(&apps, EDITOR).await, hidden_ids);

    let (status, body) = remove_own_grant(
        &apps,
        &grant_path(OWN_ACCESS, &hidden.access_id, &hidden.id),
    )
    .await;
    assert_grant_not_found(status, body);
    assert_eq!(application_grant_ids(&apps, EDITOR).await, hidden_ids);

    let route = grant_path(&admin_access_path("alice"), &hidden.access_id, &hidden.id);
    let (status, body) = apps
        .bearer(Method::DELETE, &apps.fixture.admin_token, &route, None)
        .await;
    assert_grant_not_found(status, body);
    assert_eq!(application_grant_ids(&apps, EDITOR).await, hidden_ids);

    let (status, minted) = exchange(&apps, EDITOR, &pending_code, VERIFIER, &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        issued_grant(&apps, &minted).await.access_id,
        hidden.access_id
    );
    assert_eq!(apps.invoke(credential(&minted)).await, StatusCode::OK);
}

#[tokio::test]
async fn whole_access_removal_deletes_hidden_lapsed_grant_rows() {
    for admin_remove in [false, true] {
        let apps = installed_apps_with(|config| {
            config
                .applications
                .get_mut(EDITOR)
                .unwrap()
                .refresh_idle_ttl = "1h".into();
        })
        .await;
        let expired = sign_in(&apps, EDITOR, None).await;
        let live = sign_in(&apps, EDITOR, None).await;
        let hidden = issued_grant(&apps, &expired).await;
        age_grant(&apps, &hidden.id).await;
        expire_broker_token(&apps, &expired, 1).await;
        assert!(
            application_grant_ids(&apps, EDITOR)
                .await
                .contains(&hidden.id)
        );
        let list = personal_access(&apps).await;
        let access = access_for(&list, EDITOR);
        assert_eq!(access["grants"].as_array().unwrap().len(), 1);
        assert_listed_grant(&apps, access, &issued_grant(&apps, &live).await, false, 1);

        let access_id = &hidden.access_id;
        let (status, body) = if admin_remove {
            apps.bearer(
                Method::DELETE,
                &apps.fixture.admin_token,
                &format!(
                    "{}/{access_id}?expectedVersion=1",
                    admin_access_path("alice")
                ),
                None,
            )
            .await
        } else {
            let response = apps
                .fixture
                .browser_request(Method::DELETE, &format!("{OWN_ACCESS}/{access_id}"), None)
                .await;
            (response.status(), response_json(response).await)
        };
        assert_removed(status, body);
        assert!(application_grant_ids(&apps, EDITOR).await.is_empty());
        assert_eq!(
            apps.invoke(credential(&live)).await,
            StatusCode::UNAUTHORIZED
        );
    }
}

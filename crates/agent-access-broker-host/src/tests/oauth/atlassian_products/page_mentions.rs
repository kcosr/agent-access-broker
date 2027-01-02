//! Exercise actual consent, scope evidence, admission and delegated requests.
use super::*;
use crate::tests::confluence_page_mentions::{
    assert_audit, assert_contacts, assert_unavailable, calls, complete, mount_page,
};

const BEARER: &str = "Bearer atlassian-access-1";
const USER_SCOPE: &str = "read:user:confluence";

async fn connected(server: &MockServer, configured: bool) -> OAuthFixture {
    let mut granted = profile_scopes();
    granted.push(USER_SCOPE.into());
    let requested = if configured {
        granted.clone()
    } else {
        profile_scopes()
    };
    let fixture = products_fixture_with_scopes(server, false, requested).await;
    fixture
        .grant_collection("confluence", "mentions.resolve", "confluence-alice")
        .await;

    // The access token and matching site advertise user reads in *both* cases.
    // Excess upstream grants must not extend the configured permission profile.
    let mut scopes = CONFLUENCE_SCOPES.to_vec();
    scopes.push(USER_SCOPE);
    let sites = json!([site(CLOUD_ID, &JIRA_SCOPES), site(CLOUD_ID, &scopes)]);
    mount_consent(server, Some(&granted.join(" ")), sites).await;
    assert_eq!(
        fixture.atlassian_connect("connect").await.status(),
        StatusCode::OK
    );
    fixture
}

fn inputs() -> Value {
    json!({"pageId":"123456","includePageProperties":true})
}

async fn delegated_read(configured: bool, directory_status: u16, outcome: &str) {
    let server = MockServer::start().await;
    let fixture = connected(&server, configured).await;
    let consented = server.received_requests().await.unwrap().len();
    mount_page(&server, "~alice", BEARER, directory_status, None).await;
    let (status, envelope) = fixture
        .invoke_product("confluence", "page.view", "delegated-contacts", inputs())
        .await;
    assert_eq!(status, StatusCode::OK, "{envelope}");
    assert_unavailable(&envelope["result"]);
    assert_audit(&fixture.audit_path, &envelope, "page.view", outcome);
    let mut expected = vec!["page", "space", "body"];
    if configured {
        expected.push("directory");
    }
    expected.extend(["page", "space"]);
    assert_eq!(calls(&server, BEARER).await, expected);
    assert_eq!(refreshes(&server, consented).await, 0);
    assert_eq!(
        fixture.atlassian_connection().await.status,
        OAuthConnectionStatus::Ready
    );
}

async fn read_token(fixture: &OAuthFixture, actions: &[&str]) -> String {
    fixture
        .runtime
        .managed_store()
        .unwrap()
        .issue_broker_token(
            fixture.runtime.broker_token_hasher().unwrap(),
            BrokerTokenIssueRequest {
                principal_id: "alice".into(),
                name: "contacts".into(),
                token_class: BrokerTokenClass::AgentInvoke,
                scopes: json!({
                    "readOnly":true, "allowedExecutionContexts":["default"],
                    "allowedServices":["confluence"],
                    "serviceRestrictions":{"confluence":{"actions":actions}}
                }),
                expires_at: None,
                created_by: "test".into(),
            },
        )
        .await
        .unwrap()
        .token
}

#[tokio::test]
async fn read_only_tokens_require_both_action_ids_and_a_current_permission() {
    let server = MockServer::start().await;
    let fixture = connected(&server, true).await;
    mount_page(&server, "~alice", BEARER, 200, None).await;
    let permission_only = read_token(&fixture, &["mentions.resolve"]).await;
    let (status, denied) = fixture
        .invoke_as(
            &permission_only,
            "confluence",
            "page.view",
            "no-page",
            inputs(),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{denied}");
    assert!(denied.get("result").is_none());
    assert!(calls(&server, BEARER).await.is_empty());

    let mut expected = Vec::new();
    for (id, actions) in [
        ("narrow", &["page.view"][..]),
        ("obsolete", &["page.view", "page.mentions.view"][..]),
    ] {
        let token = read_token(&fixture, actions).await;
        let (status, envelope) = fixture
            .invoke_as(&token, "confluence", "page.view", id, inputs())
            .await;
        assert_eq!(status, StatusCode::OK, "{envelope}");
        assert_contacts(&envelope["result"], false);
        assert!(envelope["result"].get("mentionResolution").is_none());
        assert_audit(&fixture.audit_path, &envelope, "page.view", "unproved");
        expected.extend(["page", "space", "body", "page", "space"]);
        assert_eq!(calls(&server, BEARER).await, expected);
    }

    let token = read_token(&fixture, &["page.view", "mentions.resolve"]).await;
    let (status, envelope) = fixture
        .invoke_as(&token, "confluence", "page.view", "both", inputs())
        .await;
    assert_eq!(status, StatusCode::OK, "{envelope}");
    assert_contacts(&envelope["result"], true);
    assert_eq!(envelope["result"]["mentionResolution"], complete());
    assert_audit(&fixture.audit_path, &envelope, "page.view", "complete");
    expected.extend(["page", "space", "body", "directory", "page", "space"]);
    assert_eq!(calls(&server, BEARER).await, expected);

    let grant = fixture
        .runtime
        .managed_store()
        .unwrap()
        .policy_grants()
        .await
        .unwrap()
        .into_iter()
        .find(|grant| grant.actions == ["mentions.resolve"])
        .unwrap();
    fixture
        .runtime
        .disable_managed_policy_grant(agent_access_core::ManagedPolicyGrantStatusRequest {
            grant_id: grant.grant_id,
            expected_version: grant.version,
            updated_by: "admin".into(),
        })
        .await
        .unwrap();
    let (status, envelope) = fixture
        .invoke_as(&token, "confluence", "page.view", "revoked", inputs())
        .await;
    assert_eq!(status, StatusCode::OK, "{envelope}");
    assert_contacts(&envelope["result"], false);
    assert!(envelope["result"].get("mentionResolution").is_none());
    assert_audit(&fixture.audit_path, &envelope, "page.view", "unproved");
    expected.extend(["page", "space", "body", "page", "space"]);
    assert_eq!(calls(&server, BEARER).await, expected);
}

#[tokio::test]
async fn only_the_mandatory_page_401_spends_the_single_recovery() {
    let server = MockServer::start().await;
    let fixture = connected(&server, true).await;
    let consented = server.received_requests().await.unwrap().len();
    Mock::given(method("GET"))
        .and(path(format!("{CONFLUENCE_GATEWAY}/api/v2/pages/123456")))
        .and(query_param("body-format", "storage"))
        .and(header_is("authorization", BEARER))
        .respond_with(ResponseTemplate::new(401))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .and(body_partial_json(
            json!({"grant_type":"refresh_token","refresh_token":"atlassian-refresh-1"}),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(token(2, None)))
        .expect(1)
        .mount(&server)
        .await;
    let renewed = "Bearer atlassian-access-2";
    mount_page(&server, "~alice", renewed, 401, None).await;

    let (status, envelope) = fixture
        .invoke_product("confluence", "page.view", "renewed-contacts", inputs())
        .await;
    assert_eq!(status, StatusCode::OK, "{envelope}");
    assert_unavailable(&envelope["result"]);
    assert_audit(
        &fixture.audit_path,
        &envelope,
        "page.view",
        "upstream_denied",
    );
    assert_eq!(
        calls(&server, renewed).await,
        [
            "page",
            "space",
            "body",
            "body",
            "directory",
            "page",
            "space"
        ]
    );
    assert_eq!(refreshes(&server, consented).await, 1);
    assert_eq!(
        fixture.atlassian_connection().await.status,
        OAuthConnectionStatus::Ready
    );
}

#[tokio::test]
async fn excess_scope_does_not_authorize_the_directory() {
    delegated_read(false, 200, "scope_missing").await;
}

#[tokio::test]
async fn directory_denials_do_not_reject_refresh_or_replay_the_page_credential() {
    for status in [401, 403] {
        delegated_read(true, status, "upstream_denied").await;
    }
}

async fn snapshot_read(fixture: &OAuthFixture, id: &str, inputs: Value) -> (StatusCode, Value) {
    fixture
        .runtime
        .managed_store()
        .unwrap()
        .term()
        .admit()
        .unwrap()
        .scope(fixture.invoke_product("confluence", "page.view", id, inputs))
        .await
}

// The fixture's observer alone stays connected during the cut. Check writes
// without reading or comparing the stored credential material.
async fn oauth_row_version(observer: &tokio_postgres::Client) -> String {
    observer.query_one(
        "SELECT xmin::text FROM main.oauth_slots WHERE owner_principal_id='alice' AND registration_id='atlassian'",
        &[],
    ).await.unwrap().get(0)
}

#[tokio::test]
async fn snapshot_page_mentions_respect_scope_and_keep_valid_access_during_a_cut() {
    for (configured, directory_status, outcome) in [
        (true, 200, "complete"),
        (false, 200, "scope_missing"),
        (true, 401, "upstream_denied"),
    ] {
        let server = MockServer::start().await;
        let fixture = connected(&server, configured).await;
        mount_page(&server, "~alice", BEARER, directory_status, None).await;
        let consented = server.received_requests().await.unwrap().len();
        let store = fixture.runtime.managed_store().unwrap();
        store.activate_request_snapshot().await;
        let observer = store.disconnect_for_test().await;
        let before = oauth_row_version(&observer).await;

        let (status, envelope) = snapshot_read(&fixture, "snapshot-contacts", inputs()).await;
        assert_eq!(status, StatusCode::OK, "{envelope}");
        if configured && directory_status == 200 {
            assert_contacts(&envelope["result"], true);
            assert_eq!(envelope["result"]["mentionResolution"], complete());
        } else {
            assert_unavailable(&envelope["result"]);
        }
        assert_audit(&fixture.audit_path, &envelope, "page.view", outcome);
        let mut expected = vec!["page", "space", "body"];
        if configured {
            expected.push("directory");
        }
        expected.extend(["page", "space"]);

        // A rejection would immediately fence this version, even if the
        // mandatory persistence of that rejection could not complete.
        if directory_status == 401 {
            let (status, next) =
                snapshot_read(&fixture, "still-valid", json!({"pageId":"123456"})).await;
            assert_eq!(status, StatusCode::OK, "{next}");
            assert_eq!(next["result"]["id"], "123456");
            assert_eq!(
                next["result"]["mentionResolution"]["reason"],
                "insufficient_permissions"
            );
            expected.extend(["page", "space", "body", "directory", "page", "space"]);
        }
        assert_eq!(calls(&server, BEARER).await, expected);
        assert_eq!(refreshes(&server, consented).await, 0);
        assert_eq!(oauth_row_version(&observer).await, before);
    }
}

#[tokio::test]
async fn snapshot_mandatory_release_401_fences_the_version_during_a_cut() {
    let server = MockServer::start().await;
    let fixture = connected(&server, true).await;
    mount_page(&server, "~alice", BEARER, 200, Some(401)).await;
    let consented = server.received_requests().await.unwrap().len();
    let store = fixture.runtime.managed_store().unwrap();
    store.activate_request_snapshot().await;
    let _observer = store.disconnect_for_test().await;

    // The directory succeeded but the mandatory confirmation rejected the
    // page credential. Its rejection cannot be persisted while disconnected.
    let (status, denied) = snapshot_read(&fixture, "rejected-at-release", inputs()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{denied}");
    assert_eq!(denied["reasonCode"], "managed_store_unavailable");
    assert!(denied.get("result").is_none());

    let (status, next) = snapshot_read(&fixture, "fenced-page", json!({"pageId":"123456"})).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{next}");
    assert_eq!(next["reasonCode"], "managed_store_outcome_unknown");
    assert!(next.get("result").is_none());
    assert_eq!(
        calls(&server, BEARER).await,
        ["page", "space", "body", "directory", "page"]
    );
    assert_eq!(refreshes(&server, consented).await, 0);
}

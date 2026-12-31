//! Exercise actual consent, scope evidence, admission and delegated requests.
use super::*;
use crate::tests::confluence_page_mentions::{assert_audit, assert_unavailable, calls, mount_page};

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
    fixture.grant_collection("confluence", "page.mentions.view", "confluence-alice");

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
    json!({"pageId":"123456","includePageProperties":true,"resolveMentions":true})
}

async fn delegated_read(configured: bool, directory_status: u16, outcome: &str) {
    let server = MockServer::start().await;
    let fixture = connected(&server, configured).await;
    let consented = server.received_requests().await.unwrap().len();
    mount_page(&server, "~alice", BEARER, directory_status, false).await;
    let (status, envelope) = fixture
        .invoke_product("confluence", "page.view", "delegated-contacts", inputs())
        .await;
    assert_eq!(status, StatusCode::OK, "{envelope}");
    assert_unavailable(&envelope["result"]);
    assert_audit(&fixture.audit_path, &envelope, "page.view", Some(outcome));
    let mut expected = vec!["page", "space", "body"];
    if configured {
        expected.push("directory");
    }
    expected.extend(["page", "space"]);
    assert_eq!(calls(&server, BEARER).await, expected);
    assert_eq!(refreshes(&server, consented).await, 0);
    assert_eq!(
        fixture.atlassian_connection().status,
        OAuthConnectionStatus::Ready
    );
}

#[tokio::test]
async fn an_action_caveat_limits_the_inline_read_despite_both_grants_and_oauth_scope() {
    let server = MockServer::start().await;
    let fixture = connected(&server, true).await;
    let token = fixture
        .runtime
        .managed_store()
        .unwrap()
        .issue_broker_token(
            fixture.runtime.broker_token_hasher().unwrap(),
            BrokerTokenIssueRequest {
                principal_id: "alice".into(),
                name: "page only".into(),
                token_class: BrokerTokenClass::AgentInvoke,
                scopes: json!({
                    "readOnly":true, "allowedExecutionContexts":["default"],
                    "allowedServices":["confluence"],
                    "serviceRestrictions":{"confluence":{"actions":["page.view"]}}
                }),
                expires_at: None,
                created_by: "test".into(),
            },
        )
        .unwrap()
        .token;
    mount_page(&server, "~alice", BEARER, 200, false).await;
    let (status, envelope) = fixture
        .invoke_as(
            &token,
            "confluence",
            "page.view",
            "narrow-contacts",
            inputs(),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{envelope}");
    assert_unavailable(&envelope["result"]);
    assert_audit(
        &fixture.audit_path,
        &envelope,
        "page.view",
        Some("companion_unproved"),
    );
    assert_eq!(
        calls(&server, BEARER).await,
        ["page", "space", "body", "page", "space"]
    );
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
    mount_page(&server, "~alice", renewed, 401, false).await;

    let (status, envelope) = fixture
        .invoke_product("confluence", "page.view", "renewed-contacts", inputs())
        .await;
    assert_eq!(status, StatusCode::OK, "{envelope}");
    assert_unavailable(&envelope["result"]);
    assert_audit(
        &fixture.audit_path,
        &envelope,
        "page.view",
        Some("upstream_denied"),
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
        fixture.atlassian_connection().status,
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

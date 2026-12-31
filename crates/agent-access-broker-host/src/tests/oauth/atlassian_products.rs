//! Jira and Confluence through a person's `atlassian` OAuth connection: the
//! real Jira and Confluence providers and the `atlassian` dialect against
//! one stub serving Atlassian's OAuth endpoints and, in place of
//! `https://api.atlassian.com`, the gateway routes `/ex/jira/{cloudId}` and
//! `/ex/confluence/{cloudId}`. The providers' configuration is the
//! production shape; only the gateway origin of the served providers moves.
use super::atlassian_dialect::{
    CALLBACK, CLOUD_ID, OTHER_CLOUD_ID, mount_consent, mount_sites, site, token,
};
use super::*;
use agent_access_atlassian::ATLASSIAN_OAUTH_AUDIENCE;
use agent_access_core::{
    ConnectionConfig, ConnectionOAuthConfig, CreateResourceRequest,
    ManagedPolicyGrantCreateRequest, OAuthConnectionStatus, PrincipalWriteRequest, ProvidersConfig,
};
use agent_access_provider::test_support::TestHost;
use agent_access_provider::{OAuthClientAuth, OAuthRotation, OAuthScopeMode, OAuthTokenEncoding};
use wiremock::matchers::{body_partial_json, query_param, query_param_is_missing};

#[path = "atlassian_products/page_mentions.rs"]
mod page_mentions;

const JIRA_GATEWAY: &str = "/ex/jira/11111111-2222-4333-8444-555555555555/rest/api/3";
const CONFLUENCE_GATEWAY: &str = "/ex/confluence/11111111-2222-4333-8444-555555555555/wiki";
/// Jira work scopes. Watcher candidate search requires additional consent.
const JIRA_SCOPES: [&str; 2] = ["read:jira-work", "write:jira-work"];
/// The sample profile's combined classic and granular Confluence scopes.
const CONFLUENCE_SCOPES: [&str; 15] = [
    "read:confluence-content.all",
    "write:confluence-content",
    "search:confluence",
    "write:confluence-file",
    "readonly:content.attachment:confluence",
    "read:page:confluence",
    "write:page:confluence",
    "delete:page:confluence",
    "read:space:confluence",
    "read:content.metadata:confluence",
    "read:hierarchical-content:confluence",
    "read:attachment:confluence",
    "read:comment:confluence",
    "write:comment:confluence",
    "delete:comment:confluence",
];

/// The shared registration's configured scopes, including identity and refresh.
fn profile_scopes() -> Vec<String> {
    ["read:me", "offline_access"]
        .into_iter()
        .chain(JIRA_SCOPES)
        .chain(CONFLUENCE_SCOPES)
        .map(str::to_owned)
        .collect()
}

/// The site's two product containers in `accessible-resources`.
fn both_products(cloud_id: &str) -> Value {
    json!([
        site(cloud_id, &JIRA_SCOPES),
        site(cloud_id, &CONFLUENCE_SCOPES)
    ])
}

/// Jira on the site through the gateway; `gateway` adds the stub's route
/// to the allowlist of the served provider.
fn jira_config(gateway: Option<&str>) -> agent_access_jira::JiraProviderConfig {
    let mut hosts = vec![
        "https://example.atlassian.net/rest/api/3/**".to_owned(),
        "https://api.atlassian.com/ex/jira/**".to_owned(),
    ];
    hosts.extend(gateway.map(|gateway| format!("{gateway}/ex/jira/**")));
    serde_json::from_value(json!({
        "tenant_host": "example.atlassian.net",
        "cloud_id": CLOUD_ID,
        "allowed_upstream_hosts": hosts,
    }))
    .unwrap()
}

/// Confluence on the site through the gateway; `gateway` adds the stub's
/// route to the allowlist of the served provider.
fn confluence_config(gateway: Option<&str>) -> agent_access_confluence::ConfluenceProviderConfig {
    let mut hosts = vec![
        "https://example.atlassian.net/wiki/**".to_owned(),
        "https://api.atlassian.com/ex/confluence/**".to_owned(),
    ];
    hosts.extend(gateway.map(|gateway| format!("{gateway}/ex/confluence/**")));
    serde_json::from_value(json!({
        "tenant_host": "example.atlassian.net",
        "cloud_id": CLOUD_ID,
        "allowed_upstream_hosts": hosts,
        "content": { "page_formats": ["storage"] },
    }))
    .unwrap()
}

/// The OAuth fixture with Jira and Confluence on one site, both consuming
/// an `atlassian` connection through an `atlassian` registration for the
/// site, with the token profile `atlassian-bearer-token` beside OAuth when
/// `token_profile` is set; `atlassian` serves the OAuth endpoints and the
/// gateway. Alice has `per_user` grants on project `ENG` and space
/// `~alice`.
async fn products_fixture(atlassian: &MockServer, token_profile: bool) -> OAuthFixture {
    products_fixture_with_scopes(atlassian, token_profile, profile_scopes()).await
}

async fn products_fixture_with_scopes(
    atlassian: &MockServer,
    token_profile: bool,
    scopes: Vec<String>,
) -> OAuthFixture {
    let gateway = atlassian.uri();
    let host = TestHost::default();
    let providers = vec![
        agent_access_jira::test_support::provider_with_gateway(
            jira_config(Some(&gateway)),
            &host.context(),
            &gateway,
        )
        .unwrap(),
        agent_access_confluence::test_support::provider_with_gateway(
            confluence_config(Some(&gateway)),
            &host.context(),
            &gateway,
        )
        .unwrap(),
    ];
    let dialect = agent_access_atlassian::test_support::dialect(&atlassian.uri());
    let fixture = oauth_fixture_with(
        None,
        |_, config| {
            let stub = config.oauth.registrations.remove("stub").unwrap();
            config.credentials.connections.remove("oauth_stub");
            config.credentials.per_user.remove("oauth_stub");
            config.oauth.registrations.insert(
                "atlassian".into(),
                OAuthRegistrationConfig {
                    login_binding: None,
                    adapter: OAuthAdapter::new("atlassian"),
                    base_url: "https://auth.atlassian.com".into(),
                    redirect_uri: CALLBACK.into(),
                    client_id: "broker-app".into(),
                    client_secret_ref: stub.client_secret_ref,
                    adapter_settings: Default::default(),
                    client_auth: OAuthClientAuth::ClientSecretPost,
                    encoding: OAuthTokenEncoding::Json,
                    rotation: OAuthRotation::RotateRefresh,
                    allow_insecure_loopback: true,
                    permission_profiles: BTreeMap::from([(
                        "default".into(),
                        OAuthPermissionProfile {
                            scope_mode: OAuthScopeMode::Explicit,
                            scopes: Some(scopes),
                            audience: ATLASSIAN_OAUTH_AUDIENCE.into(),
                            target: CLOUD_ID.into(),
                        },
                    )]),
                },
            );
            config.credentials.connections.insert(
                "atlassian".into(),
                ConnectionConfig {
                    display_name: Some("Atlassian".into()),
                    token_profiles: token_profile.then(|| vec!["atlassian-bearer-token".into()]),
                    service_account_token_profiles: None,
                    oauth: Some(ConnectionOAuthConfig {
                        registration: "atlassian".into(),
                        profile: "default".into(),
                    }),
                },
            );
            for product in ["jira", "confluence"] {
                config
                    .credentials
                    .per_user
                    .insert(product.into(), connection_credential("atlassian"));
            }
            config.providers = ProvidersConfig::new(Arc::new(
                crate::test_composition::backend_registry_with_dialect(dialect),
            ))
            .with(agent_access_fake::FakeProviderConfig::default())
            .with(jira_config(None))
            .with(confluence_config(None));
        },
        providers,
    )
    .await;
    for (id, resource_type, value) in [
        (
            "jira-eng",
            agent_access_jira::JIRA_PROJECT_RESOURCE.id().clone(),
            "ENG",
        ),
        (
            "confluence-alice",
            agent_access_confluence::CONFLUENCE_SPACE_RESOURCE
                .id()
                .clone(),
            "~alice",
        ),
    ] {
        fixture
            .runtime
            .create_managed_resource(CreateResourceRequest {
                id: Some(id.into()),
                browser_url: None,
                display_name: None,
                resource_type,
                selector: ResourceSelector::Exact {
                    value: value.into(),
                },
                allowed_execution_contexts: vec!["default".into()],
                enabled: true,
                attributes: Default::default(),
                created_by: "admin".into(),
            })
            .await
            .unwrap();
    }
    fixture
        .grant_product("alice", "jira", &["issue.view", "comment.list"], "jira-eng")
        .await;
    fixture
        .grant_product(
            "alice",
            "confluence",
            &["page.view", "search"],
            "confluence-alice",
        )
        .await;
    fixture
}

impl OAuthFixture {
    async fn grant_collection(&self, service: &str, action: &str, resource: &str) {
        self.runtime
            .create_managed_policy_grant(ManagedPolicyGrantCreateRequest {
                grant_id: None,
                subjects: vec!["user:alice".into()],
                service: service.into(),
                actions: vec![action.into()],
                resources: ResourceSelection {
                    resource_ids: vec![resource.into()],
                    resource_group_ids: vec![],
                },
                execution_contexts: vec!["default".into()],
                credential_mode: "per_user".into(),
                priority: None,
                status: None,
                description: None,
                created_by: "admin".into(),
            })
            .await
            .unwrap();
    }

    async fn grant_product(
        &self,
        principal: &str,
        service: &str,
        actions: &[&str],
        resource: &str,
    ) {
        self.runtime
            .create_managed_policy_grant(ManagedPolicyGrantCreateRequest {
                grant_id: Some(format!("{principal}-{service}")),
                subjects: vec![format!("user:{principal}")],
                service: service.into(),
                actions: actions.iter().map(|action| action.to_string()).collect(),
                resources: ResourceSelection {
                    resource_ids: vec![resource.into()],
                    resource_group_ids: Vec::new(),
                },
                execution_contexts: vec!["default".into()],
                credential_mode: "per_user".into(),
                priority: None,
                status: None,
                description: None,
                created_by: "admin".into(),
            })
            .await
            .unwrap();
    }

    /// Runs alice's consent on the `atlassian` registration with `intent`,
    /// returning the callback response.
    async fn atlassian_connect(&self, intent: &str) -> axum::response::Response {
        let connect = self
            .browser(
                Method::POST,
                "/v1/oauth/connect",
                "atlassian-products-connect",
                Some(json!({"registration": "atlassian", "intent": intent})),
            )
            .await;
        let status = connect.status();
        let connect = response_json(connect).await;
        assert_eq!(status, StatusCode::OK, "{connect}");
        let authorization_url =
            url::Url::parse(connect["result"]["authorizationUrl"].as_str().unwrap()).unwrap();
        let state = authorization_url
            .query_pairs()
            .find(|(key, _)| key == "state")
            .unwrap()
            .1
            .into_owned();
        self.browser(
            Method::GET,
            &format!(
                "/v1/oauth/callback/atlassian?{}",
                url::form_urlencoded::Serializer::new(String::new())
                    .append_pair("state", &state)
                    .append_pair("code", "one-use-code")
                    .finish()
            ),
            "atlassian-products-callback",
            None,
        )
        .await
    }

    /// Connects alice with access token `number`, granting the profile, for
    /// both products on the site; the access expires in `expires_in`
    /// seconds.
    async fn atlassian_connected(&self, atlassian: &MockServer, number: u32, intent: &str) {
        self.atlassian_connected_expiring(atlassian, number, intent, 3600)
            .await;
    }

    async fn atlassian_connected_expiring(
        &self,
        atlassian: &MockServer,
        number: u32,
        intent: &str,
        expires_in: u64,
    ) {
        let mut grant = token(number, Some(&profile_scopes().join(" ")));
        grant["expires_in"] = json!(expires_in);
        Mock::given(method("POST"))
            .and(path("/oauth/token"))
            .and(body_partial_json(
                json!({"grant_type": "authorization_code"}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(grant))
            .up_to_n_times(1)
            .with_priority(1)
            .mount(atlassian)
            .await;
        Mock::given(method("GET"))
            .and(path("/me"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "account_id": "5b10ac8d82e05b22cc7d4ef5",
                "email": "alice@example.com",
                "name": "Alice Example",
                "account_status": "active"
            })))
            .mount(atlassian)
            .await;
        mount_sites(atlassian, both_products(CLOUD_ID)).await;
        let callback = self.atlassian_connect(intent).await;
        assert_eq!(callback.status(), StatusCode::OK);
        assert_eq!(
            self.atlassian_connection().await.status,
            OAuthConnectionStatus::Ready
        );
    }

    async fn invoke_as(
        &self,
        token: &str,
        service: &str,
        action: &str,
        request_id: &str,
        inputs: Value,
    ) -> (StatusCode, Value) {
        let response = authed_json_request(
            self.app.clone(),
            Method::POST,
            format!("/v1/invoke/{service}/{action}"),
            request_id,
            "Authorization",
            format!("Bearer {token}"),
            Some(&json!({"inputs": inputs}).to_string()),
        )
        .await;
        (response.status(), response_json(response).await)
    }

    async fn invoke_product(
        &self,
        service: &str,
        action: &str,
        request_id: &str,
        inputs: Value,
    ) -> (StatusCode, Value) {
        self.invoke_as(&self.agent_token, service, action, request_id, inputs)
            .await
    }

    async fn atlassian_connection(&self) -> agent_access_core::OAuthConnection {
        self.runtime
            .oauth_manager()
            .unwrap()
            .status("alice", "atlassian")
            .await
            .unwrap()
    }
}

/// The method, path and presented authorization of each gateway request
/// `atlassian` got since `skip` earlier ones.
async fn gateway_requests(atlassian: &MockServer, skip: usize) -> Vec<String> {
    atlassian
        .received_requests()
        .await
        .unwrap()
        .iter()
        .skip(skip)
        .filter(|request| request.url.path().starts_with("/ex/"))
        .map(|request| {
            format!(
                "{} {} {}",
                request.method,
                request.url.path(),
                header(request, "authorization").unwrap_or("-")
            )
        })
        .collect()
}

/// Refresh-token grants Atlassian received since `skip` earlier requests.
async fn refreshes(atlassian: &MockServer, skip: usize) -> usize {
    atlassian
        .received_requests()
        .await
        .unwrap()
        .iter()
        .skip(skip)
        .filter(|request| {
            request.url.path() == "/oauth/token"
                && serde_json::from_slice::<Value>(&request.body)
                    .is_ok_and(|body| body["grant_type"] == "refresh_token")
        })
        .count()
}

/// Serves `route` on the gateway to access token `number` with `response`.
async fn mount_gateway(
    atlassian: &MockServer,
    route: &str,
    number: u32,
    response: ResponseTemplate,
) {
    Mock::given(method("GET"))
        .and(path(route))
        .and(header_is(
            "authorization",
            format!("Bearer atlassian-access-{number}").as_str(),
        ))
        .respond_with(response)
        .mount(atlassian)
        .await;
}

fn jira_issue() -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({
        "id": "10001",
        "key": "ENG-1",
        "fields": {
            "project": { "key": "ENG" },
            "summary": "Broken build",
            "status": { "name": "Open" },
            "issuetype": { "name": "Task" },
            "description": null
        }
    }))
}

fn personal_search_result() -> Value {
    json!({
        "id": "123456", "type": "page", "status": "current", "title": "Notes",
        "space": {"key": "~alice"}, "version": {"number": 7}
    })
}

async fn mount_personal_page(atlassian: &MockServer, token_number: u32) -> [String; 2] {
    let node = format!("{CONFLUENCE_GATEWAY}/api/v2/pages/123456");
    let space = format!("{CONFLUENCE_GATEWAY}/api/v2/spaces/7");
    let page = json!({
        "id":"123456", "spaceId":"7", "status":"current", "parentId":null,
        "title":"Notes", "authorId":"creator-1", "version":{"number":7,"authorId":"editor-1"}
    });
    // Only the execution read requests a body. The surrounding location
    // checks use the same v2 page URL without body-format.
    let get_page = || {
        Mock::given(method("GET"))
            .and(path(node.as_str()))
            .and(header_is(
                "authorization",
                format!("Bearer atlassian-access-{token_number}").as_str(),
            ))
    };
    get_page()
        .and(query_param_is_missing("body-format"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&page))
        .expect(2)
        .mount(atlassian)
        .await;
    let mut with_body = page;
    with_body["body"] = json!({"storage":{"representation":"storage","value":"<p>notes</p>"}});
    get_page()
        .and(query_param("status", "current"))
        .and(query_param("body-format", "storage"))
        .respond_with(ResponseTemplate::new(200).set_body_json(with_body))
        .expect(1)
        .mount(atlassian)
        .await;
    mount_gateway(
        atlassian,
        &space,
        token_number,
        ResponseTemplate::new(200).set_body_json(json!({
            "id":"7", "key":"~alice", "status":"current", "homepageId":"123456"
        })),
    )
    .await;
    [node, space]
}

/// Alice reads a Jira issue and lists its comments, both lookup-backed,
/// then reads a page in her personal space and searches it, all through
/// the gateway with her one Atlassian connection. Audit names the
/// connection.
#[tokio::test]
async fn a_person_reads_jira_and_a_personal_confluence_space_through_the_gateway() {
    let atlassian = MockServer::start().await;
    let fixture = products_fixture(&atlassian, false).await;
    fixture.atlassian_connected(&atlassian, 1, "connect").await;
    let consented = atlassian.received_requests().await.unwrap().len();
    let issue = format!("{JIRA_GATEWAY}/issue/ENG-1");
    let comments = format!("{issue}/comment");
    let search = format!("{CONFLUENCE_GATEWAY}/rest/api/content/search");
    mount_gateway(&atlassian, &issue, 1, jira_issue()).await;
    mount_gateway(
        &atlassian,
        &comments,
        1,
        ResponseTemplate::new(200)
            .set_body_json(json!({"startAt": 0, "maxResults": 50, "total": 0, "comments": []})),
    )
    .await;
    let [page, space] = mount_personal_page(&atlassian, 1).await;
    Mock::given(method("GET"))
        .and(path(search.as_str()))
        .and(query_param(
            "cql",
            "type = page AND ((((space = \"~alice\")))) AND (contributor = currentUser())",
        ))
        .and(header_is("authorization", "Bearer atlassian-access-1"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"results": [personal_search_result()]})),
        )
        .mount(&atlassian)
        .await;

    let (status, body) = fixture
        .invoke_product(
            "jira",
            "issue.view",
            "jira-issue",
            json!({"issue": "ENG-1"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["result"]["key"], "ENG-1");
    let (status, body) = fixture
        .invoke_product(
            "jira",
            "comment.list",
            "jira-comments",
            json!({"issue": "ENG-1"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = fixture
        .invoke_product(
            "confluence",
            "page.view",
            "confluence-page",
            json!({"pageId": "123456"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["result"]["space"], "~alice");
    assert_eq!(
        body["result"]["body"],
        json!({"format":"markdown","value":"notes"})
    );
    assert_eq!(
        body["result"]["createdBy"],
        json!({"accountId":"creator-1","displayName":null})
    );
    assert_eq!(
        body["result"]["updatedBy"],
        json!({"accountId":"editor-1","displayName":null})
    );
    let (status, body) = fixture
        .invoke_product(
            "confluence",
            "search",
            "confluence-search",
            json!({"query": {"type": "cql", "value": "contributor = currentUser()"}}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["result"]["pages"][0]["space"], "~alice", "{body}");

    let bearer = "Bearer atlassian-access-1";
    assert_eq!(
        gateway_requests(&atlassian, consented).await,
        [
            // issue.view: lookups before policy and at execution, then the read.
            format!("GET {issue} {bearer}"),
            format!("GET {issue} {bearer}"),
            format!("GET {issue} {bearer}"),
            // comment.list: the same lookups, then the comments.
            format!("GET {issue} {bearer}"),
            format!("GET {issue} {bearer}"),
            format!("GET {comments} {bearer}"),
            // page.view: current evidence before policy, the read, then the
            // final page/space proof before releasing content.
            format!("GET {page} {bearer}"),
            format!("GET {space} {bearer}"),
            format!("GET {page} {bearer}"),
            format!("GET {page} {bearer}"),
            format!("GET {space} {bearer}"),
            format!("GET {search} {bearer}"),
        ]
    );
    let audit = read_audit_records(&fixture.audit_path);
    let invocations = audit
        .iter()
        .filter(|record| record["service"] == "jira" || record["service"] == "confluence")
        .collect::<Vec<_>>();
    assert_eq!(invocations.len(), 4);
    for record in invocations {
        assert_eq!(record["credentialMode"], "per_user", "{record}");
        assert_eq!(record["credentialConnection"], "atlassian", "{record}");
        assert_eq!(record["decision"], "allow", "{record}");
    }
}

/// Product scopes permit ordinary reads, but neither grants account access
/// nor includes the profile scopes required by the product identity routes.
#[tokio::test]
async fn account_view_uses_only_the_authorized_personal_oauth_subject() {
    let atlassian = MockServer::start().await;
    let fixture = products_fixture(&atlassian, false).await;
    fixture.atlassian_connected(&atlassian, 1, "connect").await;
    let consented = atlassian.received_requests().await.unwrap().len();
    for (product, resource) in [("jira", "jira-eng"), ("confluence", "confluence-alice")] {
        let (status, _) = fixture
            .invoke_product(product, "account.view", "no-account-grant", json!({}))
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        fixture.grant_account_view(product).await;
        let issue = async |restricted: bool| {
            let mut scopes = json!({
                "readOnly":true, "allowedExecutionContexts":["default"], "allowedServices":[product],
                "serviceRestrictions":{(product):{"actions":["account.view"]}}
            });
            if restricted {
                scopes["serviceRestrictions"][product]["resources"] =
                    json!({"resourceIds":[resource]});
            }
            fixture
                .runtime
                .managed_store()
                .unwrap()
                .issue_broker_token(
                    fixture.runtime.broker_token_hasher().unwrap(),
                    BrokerTokenIssueRequest {
                        principal_id: "alice".into(),
                        name: format!("{product}-account-{restricted}"),
                        token_class: BrokerTokenClass::AgentInvoke,
                        scopes,
                        expires_at: None,
                        created_by: "test".into(),
                    },
                )
                .await
                .unwrap()
                .token
        };
        let (status, denied) = fixture
            .invoke_as(
                &issue(true).await,
                product,
                "account.view",
                "resource-restricted",
                json!({}),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{denied}");
        let (status, body) = fixture
            .invoke_as(
                &issue(false).await,
                product,
                "account.view",
                "read-account",
                json!({}),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body["result"],
            json!({"accountId":"5b10ac8d82e05b22cc7d4ef5"})
        );
        assert!(!body.to_string().contains("alice@example.com"));
    }
    assert_eq!(
        atlassian.received_requests().await.unwrap().len(),
        consented
    );
    let records = read_audit_records(&fixture.audit_path);
    let allowed = records
        .iter()
        .filter(|r| r["action"] == "account.view" && r["decision"] == "allow")
        .collect::<Vec<_>>();
    assert_eq!(allowed.len(), 2);
    for record in allowed {
        assert_eq!(record["credentialMode"], "per_user");
        assert!(!record.to_string().contains("5b10ac8d82e05b22cc7d4ef5"));
        assert!(!record.to_string().contains("alice@example.com"));
    }
}

/// Listing uses the admitted person's real connection, refreshes a rejected
/// access token once, and filters live keys without project-detail lookups.
#[tokio::test]
async fn jira_project_listing_uses_oauth_refresh_and_filters_the_live_collection() {
    let atlassian = MockServer::start().await;
    let fixture = products_fixture(&atlassian, false).await;
    fixture
        .grant_collection("jira", "project.list", "jira-eng")
        .await;
    fixture.atlassian_connected(&atlassian, 1, "connect").await;
    let consented = atlassian.received_requests().await.unwrap().len();
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .and(body_partial_json(
            json!({"grant_type":"refresh_token", "refresh_token":"atlassian-refresh-1"}),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(token(2, None)))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&atlassian)
        .await;
    let collection = format!("{JIRA_GATEWAY}/project/search");
    mount_gateway(
        &atlassian,
        &collection,
        1,
        ResponseTemplate::new(401).set_body_string("PRIVATE_REJECTION"),
    )
    .await;
    Mock::given(method("GET"))
        .and(path(collection.as_str()))
        .and(header_is("authorization", "Bearer atlassian-access-2"))
        .and(query_param("startAt", "0"))
        .and(query_param("maxResults", "2"))
        .and(query_param("orderBy", "key"))
        .and(query_param("status", "live"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "startAt":0, "maxResults":2, "isLast":true, "values":[
                {"id":"10","key":"ENG","name":"Engineering"},
                {"id":"999","key":"HIDDEN","name":"PRIVATE_PROJECT"}
            ]
        })))
        .mount(&atlassian)
        .await;
    let (status, body) = fixture
        .invoke_product(
            "jira",
            "project.list",
            "jira-project-oauth",
            json!({"maxResults":2}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["result"]["count"], 1);
    assert_eq!(body["result"]["items"][0]["key"], "ENG");
    assert_eq!(body["result"]["scanStatus"], "exhausted");
    assert!(!body.to_string().contains("PRIVATE_"));
    assert_eq!(refreshes(&atlassian, consented).await, 1);
    assert_eq!(
        gateway_requests(&atlassian, consented).await,
        [
            format!("GET {collection} Bearer atlassian-access-1"),
            format!("GET {collection} Bearer atlassian-access-2"),
        ]
    );
}

#[tokio::test]
async fn watcher_search_missing_scope_rejects_both_versions_and_other_jira_reads_recover() {
    let atlassian = MockServer::start().await;
    let fixture = products_fixture(&atlassian, false).await;
    fixture
        .grant_collection("jira", "issue.watcher.candidate.search", "jira-eng")
        .await;
    fixture.atlassian_connected(&atlassian, 1, "connect").await;
    let consented = atlassian.received_requests().await.unwrap().len();
    for number in 1..=2 {
        Mock::given(method("POST"))
            .and(path("/oauth/token"))
            .and(body_partial_json(json!({
                "grant_type": "refresh_token",
                "refresh_token": format!("atlassian-refresh-{number}")
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(token(number + 1, None)))
            .expect(1)
            .mount(&atlassian)
            .await;
    }
    let issue = format!("{JIRA_GATEWAY}/issue/ENG-1");
    let by_id = format!("{JIRA_GATEWAY}/issue/10001");
    for number in 1..=3 {
        mount_gateway(&atlassian, &issue, number, jira_issue()).await;
        mount_gateway(&atlassian, &by_id, number, jira_issue()).await;
    }
    let search = format!("{JIRA_GATEWAY}/user/viewissue/search");
    mount_gateway(&atlassian, &search, 1, ResponseTemplate::new(401)).await;
    let replayed = Arc::new(tokio::sync::Notify::new());
    let on_replay = replayed.clone();
    Mock::given(method("GET"))
        .and(path(search.as_str()))
        .and(header_is("authorization", "Bearer atlassian-access-2"))
        .respond_with(move |_: &wiremock::Request| {
            on_replay.notify_one();
            ResponseTemplate::new(401).set_body_string("PRIVATE_SCOPE_REJECTION")
        })
        .expect(1)
        .mount(&atlassian)
        .await;

    let candidate_search = fixture.invoke_product(
        "jira",
        "issue.watcher.candidate.search",
        "watcher-search-missing-scope",
        json!({"issue": "ENG-1", "query": "Alice"}),
    );
    let concurrent_view = async {
        tokio::time::timeout(Duration::from_secs(10), replayed.notified())
            .await
            .expect("candidate search must replay its first 401");
        fixture
            .invoke_product(
                "jira",
                "issue.view",
                "watcher-concurrent-view",
                json!({"issue": "ENG-1"}),
            )
            .await
    };
    let ((_, failed), (status, viewed)) = tokio::join!(candidate_search, concurrent_view);
    assert_eq!(failed["reasonCode"], "credential_invalid", "{failed}");
    assert!(!failed.to_string().contains("PRIVATE_SCOPE_REJECTION"));
    assert_eq!(status, StatusCode::OK, "{viewed}");

    // Once the second 401 has fenced version 2, later reads use version 3.
    let before_view = atlassian.received_requests().await.unwrap().len();
    let (status, viewed) = fixture
        .invoke_product(
            "jira",
            "issue.view",
            "watcher-subsequent-view",
            json!({"issue": "ENG-1"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{viewed}");
    let requests = gateway_requests(&atlassian, before_view).await;
    assert!(!requests.is_empty());
    assert!(
        requests
            .iter()
            .all(|call| call.ends_with("Bearer atlassian-access-3"))
    );
    assert_eq!(refreshes(&atlassian, consented).await, 2);
}

#[tokio::test]
async fn jira_project_listing_honors_token_resource_and_action_ceilings() {
    let atlassian = MockServer::start().await;
    let fixture = products_fixture(&atlassian, false).await;
    fixture
        .runtime
        .create_managed_resource(CreateResourceRequest {
            id: Some("jira-ops".into()),
            browser_url: None,
            display_name: None,
            resource_type: agent_access_jira::JIRA_PROJECT_RESOURCE.id().clone(),
            selector: ResourceSelector::Exact {
                value: "OPS".into(),
            },
            allowed_execution_contexts: vec!["default".into()],
            enabled: true,
            attributes: Default::default(),
            created_by: "admin".into(),
        })
        .await
        .unwrap();
    for resource in ["jira-eng", "jira-ops"] {
        fixture
            .grant_collection("jira", "project.list", resource)
            .await;
    }
    fixture.atlassian_connected(&atlassian, 1, "connect").await;
    let collection = format!("{JIRA_GATEWAY}/project/search");
    mount_gateway(
        &atlassian,
        &collection,
        1,
        ResponseTemplate::new(200).set_body_json(json!({
            "startAt":0,"maxResults":2,"isLast":true,"values":[
                {"id":"10","key":"ENG","name":"Engineering"},
                {"id":"20","key":"OPS","name":"Operations"}
            ]
        })),
    )
    .await;
    let issue = async |name: &str, actions: Vec<&str>| {
        fixture.runtime.managed_store().unwrap().issue_broker_token(
            fixture.runtime.broker_token_hasher().unwrap(),BrokerTokenIssueRequest {
                principal_id:"alice".into(),name:name.into(),token_class:BrokerTokenClass::AgentInvoke,
                scopes:json!({"readOnly": false, "allowedExecutionContexts":["default"],"allowedServices":["jira"],"serviceRestrictions":{"jira":{"actions":actions,"resources":{"resourceIds":["jira-eng"]}}}}),
                expires_at:None,created_by:"test".into(),
            }
        ).await.unwrap().token
    };
    let narrow = issue("one project", vec!["project.list"]).await;
    let search_only = issue("search only", vec!["search"]).await;
    let (status, broad) = fixture
        .invoke_product(
            "jira",
            "project.list",
            "list-broad",
            json!({"maxResults":2}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{broad}");
    assert_eq!(broad["result"]["count"], 2);
    let (status, narrow) = fixture
        .invoke_as(
            &narrow,
            "jira",
            "project.list",
            "list-narrow",
            json!({"maxResults":2}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{narrow}");
    assert_eq!(narrow["result"]["count"], 1);
    assert_eq!(narrow["result"]["items"][0]["key"], "ENG");
    assert!(!narrow.to_string().contains("Operations"));
    let before = atlassian.received_requests().await.unwrap().len();
    let (status, denied) = fixture
        .invoke_as(
            &search_only,
            "jira",
            "project.list",
            "list-token-denied",
            json!({"maxResults":2}),
        )
        .await;
    assert!(!status.is_success(), "{denied}");
    assert_eq!(atlassian.received_requests().await.unwrap().len(), before);
}

#[tokio::test]
async fn confluence_space_listing_uses_oauth_refresh_and_filters_the_live_collection() {
    let atlassian = MockServer::start().await;
    let fixture = products_fixture(&atlassian, false).await;
    fixture
        .grant_collection("confluence", "space.list", "confluence-alice")
        .await;
    fixture.atlassian_connected(&atlassian, 1, "connect").await;
    let consented = atlassian.received_requests().await.unwrap().len();
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .and(body_partial_json(
            json!({"grant_type":"refresh_token", "refresh_token":"atlassian-refresh-1"}),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(token(2, None)))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&atlassian)
        .await;
    let collection = format!("{CONFLUENCE_GATEWAY}/api/v2/spaces");
    mount_gateway(
        &atlassian,
        &collection,
        1,
        ResponseTemplate::new(401).set_body_string("PRIVATE_REJECTION"),
    )
    .await;
    Mock::given(method("GET"))
        .and(path(collection.as_str()))
        .and(header_is("authorization", "Bearer atlassian-access-2"))
                .and(query_param("limit", "2"))
                .and(query_param("status", "current"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "results":[
                {"id":"10","key":"~alice","name":"Engineering","type":"personal","status":"current"},
                {"id":"999","key":"HIDDEN","name":"PRIVATE_SPACE","type":"global","status":"current"}
            ]
        })))
        .mount(&atlassian)
        .await;
    let (status, body) = fixture
        .invoke_product(
            "confluence",
            "space.list",
            "confluence-space-oauth",
            json!({"maxResults":2}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["result"]["count"], 1);
    assert_eq!(body["result"]["items"][0]["key"], "~alice");
    assert_eq!(body["result"]["scanStatus"], "exhausted");
    assert!(!body.to_string().contains("PRIVATE_"));
    assert_eq!(refreshes(&atlassian, consented).await, 1);
    assert_eq!(
        gateway_requests(&atlassian, consented).await,
        [
            format!("GET {collection} Bearer atlassian-access-1"),
            format!("GET {collection} Bearer atlassian-access-2"),
        ]
    );
}

#[tokio::test]
async fn confluence_space_listing_honors_token_resource_and_action_ceilings() {
    let atlassian = MockServer::start().await;
    let fixture = products_fixture(&atlassian, false).await;
    fixture
        .runtime
        .create_managed_resource(CreateResourceRequest {
            id: Some("confluence-ops".into()),
            browser_url: None,
            display_name: None,
            resource_type: agent_access_confluence::CONFLUENCE_SPACE_RESOURCE
                .id()
                .clone(),
            selector: ResourceSelector::Exact {
                value: "OPS".into(),
            },
            allowed_execution_contexts: vec!["default".into()],
            enabled: true,
            attributes: Default::default(),
            created_by: "admin".into(),
        })
        .await
        .unwrap();
    for resource in ["confluence-alice", "confluence-ops"] {
        fixture
            .grant_collection("confluence", "space.list", resource)
            .await;
    }
    fixture.atlassian_connected(&atlassian, 1, "connect").await;
    let collection = format!("{CONFLUENCE_GATEWAY}/api/v2/spaces");
    mount_gateway(
        &atlassian,
        &collection,
        1,
        ResponseTemplate::new(200).set_body_json(json!({
            "results":[
                {"id":"10","key":"~alice","name":"Engineering","type":"personal","status":"current"},
                {"id":"20","key":"OPS","name":"Operations","type":"global","status":"current"}
            ]
        })),
    )
    .await;
    let issue = async |name: &str, actions: Vec<&str>| {
        fixture.runtime.managed_store().unwrap().issue_broker_token(
            fixture.runtime.broker_token_hasher().unwrap(),BrokerTokenIssueRequest {
                principal_id:"alice".into(),name:name.into(),token_class:BrokerTokenClass::AgentInvoke,
                scopes:json!({"readOnly": false, "allowedExecutionContexts":["default"],"allowedServices":["confluence"],"serviceRestrictions":{"confluence":{"actions":actions,"resources":{"resourceIds":["confluence-alice"]}}}}),
                expires_at:None,created_by:"test".into(),
            }
        ).await.unwrap().token
    };
    let narrow = issue("one project", vec!["space.list"]).await;
    let search_only = issue("search only", vec!["search"]).await;
    let (status, broad) = fixture
        .invoke_product(
            "confluence",
            "space.list",
            "list-broad",
            json!({"maxResults":2}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{broad}");
    assert_eq!(broad["result"]["count"], 2);
    let (status, narrow) = fixture
        .invoke_as(
            &narrow,
            "confluence",
            "space.list",
            "list-narrow",
            json!({"maxResults":2}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{narrow}");
    assert_eq!(narrow["result"]["count"], 1);
    assert_eq!(narrow["result"]["items"][0]["key"], "~alice");
    assert!(!narrow.to_string().contains("Operations"));
    let before = atlassian.received_requests().await.unwrap().len();
    let (status, denied) = fixture
        .invoke_as(
            &search_only,
            "confluence",
            "space.list",
            "list-token-denied",
            json!({"maxResults":2}),
        )
        .await;
    assert!(!status.is_success(), "{denied}");
    assert_eq!(atlassian.received_requests().await.unwrap().len(), before);
}

/// Another request refreshes while one is in flight with the earlier
/// access, which Atlassian then rejects: the in-flight request marks it
/// rejected and recovers once with the stored successor, without refreshing
/// again.
#[tokio::test]
async fn a_request_in_flight_across_a_refresh_recovers_once_with_the_successor() {
    let atlassian = MockServer::start().await;
    let fixture = products_fixture(&atlassian, false).await;
    // Access 1 is due for refresh two seconds after consent.
    fixture
        .atlassian_connected_expiring(&atlassian, 1, "connect", 2)
        .await;
    let consented = atlassian.received_requests().await.unwrap().len();
    // The refresh rotates the family once.
    let mut successor = token(2, None);
    successor["expires_in"] = json!(3600);
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .and(body_partial_json(json!({
            "grant_type": "refresh_token",
            "refresh_token": "atlassian-refresh-1"
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(successor))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&atlassian)
        .await;
    let issue = format!("{JIRA_GATEWAY}/issue/ENG-1");
    // The in-flight request reaches Atlassian after the refresh.
    mount_gateway(
        &atlassian,
        &issue,
        1,
        ResponseTemplate::new(401).set_delay(Duration::from_secs(3)),
    )
    .await;
    mount_gateway(&atlassian, &issue, 2, jira_issue()).await;

    let in_flight = fixture.invoke_product(
        "jira",
        "issue.view",
        "jira-in-flight",
        json!({"issue": "ENG-1"}),
    );
    let refreshing = async {
        tokio::time::sleep(Duration::from_millis(2100)).await;
        fixture
            .invoke_product(
                "jira",
                "issue.view",
                "jira-refreshing",
                json!({"issue": "ENG-1"}),
            )
            .await
    };
    let ((in_flight_status, in_flight), (refreshing_status, refreshing)) =
        tokio::join!(in_flight, refreshing);
    assert_eq!(in_flight_status, StatusCode::OK, "{in_flight}");
    assert_eq!(refreshing_status, StatusCode::OK, "{refreshing}");
    assert_eq!(refreshes(&atlassian, consented).await, 1);
    let mut requests = gateway_requests(&atlassian, consented).await;
    requests.sort();
    let mut expected = vec![format!("GET {issue} Bearer atlassian-access-1")];
    expected.extend(std::iter::repeat_n(
        format!("GET {issue} Bearer atlassian-access-2"),
        6,
    ));
    assert_eq!(requests, expected);
    assert_eq!(
        fixture.atlassian_connection().await.status,
        OAuthConnectionStatus::Ready
    );
}

/// A refresh whose response is lost after Atlassian rotated the refresh
/// token leaves the family uncertain: Jira and Confluence requests fail as
/// needing reconnect without reaching the gateway or sending the old
/// refresh token again, and reconnecting restores access.
#[tokio::test]
async fn a_refresh_response_lost_in_transit_requires_reconnect() {
    let atlassian = MockServer::start().await;
    let fixture = products_fixture(&atlassian, false).await;
    fixture
        .atlassian_connected_expiring(&atlassian, 1, "connect", 1)
        .await;
    let consented = atlassian.received_requests().await.unwrap().len();
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .and(body_partial_json(json!({"grant_type": "refresh_token"})))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/json")
                .set_body_string(r#"{"access_token":"atlassian-access-2","refresh_tok"#),
        )
        .expect(1)
        .mount(&atlassian)
        .await;
    tokio::time::sleep(Duration::from_millis(1100)).await;

    for (service, action, inputs) in [
        ("confluence", "page.view", json!({"pageId": "123456"})),
        ("jira", "issue.view", json!({"issue": "ENG-1"})),
    ] {
        let (status, body) = fixture
            .invoke_product(service, action, &format!("{service}-uncertain"), inputs)
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["reasonCode"], "credential_invalid", "{body}");
        assert_eq!(
            body["error"]["message"], "oauth_refresh_uncertain",
            "{body}"
        );
    }
    assert_eq!(refreshes(&atlassian, consented).await, 1);
    assert!(gateway_requests(&atlassian, consented).await.is_empty());
    let connection = fixture.atlassian_connection().await;
    assert_eq!(connection.status, OAuthConnectionStatus::ReconnectRequired);
    assert_eq!(
        connection.reason.as_deref(),
        Some("oauth_refresh_uncertain")
    );

    // Reconnecting issues a new family.
    atlassian.reset().await;
    fixture
        .atlassian_connected(&atlassian, 3, "reconnect")
        .await;
    mount_personal_page(&atlassian, 3).await;
    let (status, body) = fixture
        .invoke_product(
            "confluence",
            "page.view",
            "confluence-reconnected",
            json!({"pageId": "123456"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["result"]["body"]["value"], "notes");
}

/// With `atlassian-bearer-token` beside OAuth, people use OAuth and a
/// service account uses its administrator-provisioned scoped token, both
/// through the gateway.
#[tokio::test]
async fn service_accounts_use_their_bearer_token_through_the_gateway_beside_oauth() {
    let atlassian = MockServer::start().await;
    let fixture = products_fixture(&atlassian, true).await;
    let store = fixture.runtime.managed_store().unwrap().clone();
    store
        .create_principal(
            PrincipalWriteRequest {
                agent_token_issuance: Default::default(),
                role: agent_access_core::PrincipalRole::User,
                self_service_enabled: None,
                principal_id: "robot".into(),
                kind: "service_account".into(),
                display_name: None,
                email: None,
                external_subject: None,
                created_by: "test".into(),
            },
            &agent_access_core::ConfiguredExecutionContexts::from_config(None).unwrap(),
        )
        .await
        .unwrap();
    fixture
        .grant_product("robot", "jira", &["issue.view"], "jira-eng")
        .await;
    let hasher = fixture.runtime.broker_token_hasher().unwrap();
    let issue_token = async |principal: &str, token_class: BrokerTokenClass, scopes: Value| {
        store
            .issue_broker_token(
                hasher,
                BrokerTokenIssueRequest {
                    principal_id: principal.into(),
                    name: format!("{principal} token"),
                    token_class,
                    scopes,
                    expires_at: None,
                    created_by: "test".into(),
                },
            )
            .await
            .unwrap()
            .token
    };
    let admin = issue_token("admin", BrokerTokenClass::Admin, json!({})).await;
    let robot = issue_token(
        "robot",
        BrokerTokenClass::AgentInvoke,
        json!({"readOnly": false, "allowedExecutionContexts": ["default"]}),
    )
    .await;
    let response = authed_json_request(
        fixture.app.clone(),
        Method::PUT,
        "/v1/admin/principals/robot/credentials/connections/atlassian",
        "atlassian-robot-token",
        "Authorization",
        format!("Bearer {admin}"),
        Some(&json!({"secret": {"token": "robot-scoped-token"}}).to_string()),
    )
    .await;
    let status = response.status();
    let stored = response_json(response).await;
    assert_eq!(status, StatusCode::OK, "{stored}");
    assert_eq!(stored["result"]["profile"], "atlassian-bearer-token");

    fixture.atlassian_connected(&atlassian, 1, "connect").await;
    let consented = atlassian.received_requests().await.unwrap().len();
    let issue = format!("{JIRA_GATEWAY}/issue/ENG-1");
    mount_gateway(&atlassian, &issue, 1, jira_issue()).await;
    Mock::given(method("GET"))
        .and(path(issue.as_str()))
        .and(header_is("authorization", "Bearer robot-scoped-token"))
        .respond_with(jira_issue())
        .mount(&atlassian)
        .await;

    let (status, body) = fixture
        .invoke_as(
            &robot,
            "jira",
            "issue.view",
            "jira-robot",
            json!({"issue": "ENG-1"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = fixture
        .invoke_product(
            "jira",
            "issue.view",
            "jira-alice",
            json!({"issue": "ENG-1"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let mut expected = vec![format!("GET {issue} Bearer robot-scoped-token"); 3];
    expected.extend(vec![format!("GET {issue} Bearer atlassian-access-1"); 3]);
    assert_eq!(gateway_requests(&atlassian, consented).await, expected);
    let audit = read_audit_records(&fixture.audit_path);
    let jira = audit
        .iter()
        .filter(|record| record["service"] == "jira")
        .collect::<Vec<_>>();
    assert_eq!(jira.len(), 2);
    assert!(
        jira.iter()
            .all(|record| record["credentialConnection"] == "atlassian")
    );
}

/// Owner decision 8, option A: the shared profile needs both products on the
/// configured site. A consent for another site, or without Confluence,
/// installs nothing, so neither product can act; and an account whose
/// refresh shows the site lost Confluence leaves both products unusable
/// until it is reconnected, without reaching the gateway.
#[tokio::test]
async fn a_wrong_site_or_a_missing_product_leaves_the_connection_ineligible() {
    let atlassian = MockServer::start().await;
    let fixture = products_fixture(&atlassian, false).await;
    let jira_only = ["read:me", "offline_access"]
        .into_iter()
        .chain(JIRA_SCOPES)
        .collect::<Vec<_>>()
        .join(" ");
    for (scope, sites) in [
        (profile_scopes().join(" "), both_products(OTHER_CLOUD_ID)),
        (jira_only.clone(), json!([site(CLOUD_ID, &JIRA_SCOPES)])),
    ] {
        atlassian.reset().await;
        mount_consent(&atlassian, Some(&scope), sites).await;
        let callback = fixture.atlassian_connect("connect").await;
        assert_eq!(callback.status(), StatusCode::BAD_REQUEST);
        let body = response_json(callback).await;
        assert_eq!(
            body["error"]["message"], "oauth_permission_denied",
            "{body}"
        );
        assert!(fixture.atlassian_connection().await.connection_id.is_none());
        for (service, action, inputs) in [
            ("jira", "issue.view", json!({"issue": "ENG-1"})),
            ("confluence", "page.view", json!({"pageId": "123456"})),
        ] {
            let (status, body) = fixture
                .invoke_product(service, action, "atlassian-unconnected", inputs)
                .await;
            assert_ne!(status, StatusCode::OK, "{body}");
        }
        assert!(gateway_requests(&atlassian, 0).await.is_empty());
    }

    // A connected account whose refresh shows the site without Confluence.
    atlassian.reset().await;
    fixture
        .atlassian_connected_expiring(&atlassian, 1, "connect", 1)
        .await;
    atlassian.reset().await;
    let mut successor = token(2, None);
    successor["expires_in"] = json!(3600);
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(successor))
        .mount(&atlassian)
        .await;
    mount_sites(&atlassian, json!([site(CLOUD_ID, &JIRA_SCOPES)])).await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    for (service, action, inputs) in [
        ("jira", "issue.view", json!({"issue": "ENG-1"})),
        ("confluence", "page.view", json!({"pageId": "123456"})),
    ] {
        let (status, body) = fixture
            .invoke_product(service, action, "atlassian-ineligible", inputs)
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["reasonCode"], "credential_invalid", "{body}");
        assert_eq!(
            body["error"]["message"], "oauth_permission_denied",
            "{body}"
        );
    }
    assert!(gateway_requests(&atlassian, 0).await.is_empty());
    // The refreshed site no longer grants Confluence, which the shared
    // profile requires.
    let connection = fixture.atlassian_connection().await;
    assert!(
        connection
            .targets
            .iter()
            .all(|target| target.id != CLOUD_ID || !target.scopes.contains("read:page:confluence")),
        "{:?}",
        connection.targets
    );
}

/// One existing consent authorizes both product gateways. Exercise each
/// service's real multi-step proof path with PostgreSQL unreachable.
#[tokio::test]
async fn snapshot_oauth_jira_and_confluence_use_existing_access_during_a_cut() {
    let atlassian = MockServer::start().await;
    let fixture = products_fixture(&atlassian, false).await;
    fixture.atlassian_connected(&atlassian, 1, "connect").await;
    let consented = atlassian.received_requests().await.unwrap().len();
    let issue = format!("{JIRA_GATEWAY}/issue/ENG-1");
    mount_gateway(&atlassian, &issue, 1, jira_issue()).await;
    let [page, space] = mount_personal_page(&atlassian, 1).await;

    let store = fixture.runtime.managed_store().unwrap();
    store.activate_request_snapshot().await;
    let _control = store.disconnect_for_test().await;
    let (status, body) = store
        .term()
        .admit()
        .unwrap()
        .scope(fixture.invoke_product(
            "jira",
            "issue.view",
            "jira-existing-access",
            json!({"issue": "ENG-1"}),
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["result"]["key"], "ENG-1");
    let (status, body) = store
        .term()
        .admit()
        .unwrap()
        .scope(fixture.invoke_product(
            "confluence",
            "page.view",
            "confluence-existing-access",
            json!({"pageId": "123456"}),
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["result"]["space"], "~alice");
    assert_eq!(
        body["result"]["body"],
        json!({"format":"markdown","value":"notes"})
    );
    let bearer = "Bearer atlassian-access-1";
    assert_eq!(
        gateway_requests(&atlassian, consented).await,
        [
            format!("GET {issue} {bearer}"),
            format!("GET {issue} {bearer}"),
            format!("GET {issue} {bearer}"),
            format!("GET {page} {bearer}"),
            format!("GET {space} {bearer}"),
            format!("GET {page} {bearer}"),
            format!("GET {page} {bearer}"),
            format!("GET {space} {bearer}"),
        ]
    );
    assert_eq!(refreshes(&atlassian, consented).await, 0);
}

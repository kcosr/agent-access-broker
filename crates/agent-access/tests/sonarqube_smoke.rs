//! Production Broker admission and HTTP transport against a synthetic SonarQube Server.
use agent_access_broker_host::test_support::{FixtureDir, IsolatedBroker, RunningBroker};
use agent_access_core::{
    BrokerTokenClass, BrokerTokenHasher, BrokerTokenIssueRequest, BrokerTokensConfig,
    ConfiguredExecutionContexts, EXECUTION_CONTEXT_HEADER, ManagedResourceCatalog, ManagedStore,
    ManagedStoreConfig, ManagedStoreOpenMode, PolicyConfig, PrincipalRole, PrincipalWriteRequest,
};
use agent_access_provider::REQUEST_ID_HEADER;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use reqwest::{Client, RequestBuilder, StatusCode, header::RETRY_AFTER};
use serde_json::{Value, json};
use std::process::Command;
use wiremock::{
    Mock, MockBuilder, MockServer, Request, ResponseTemplate,
    matchers::{header, method, path, query_param},
};

#[path = "sonarqube_smoke/credentials.rs"]
mod credentials;
#[path = "common/list_mcp.rs"]
mod list_mcp;
#[path = "sonarqube_smoke/reads.rs"]
mod reads;
#[path = "sonarqube_smoke/writes.rs"]
mod writes;

const SONAR_TOKEN: &str = "sonarqube-fixture-user-token";
const CALLER_HEADER: &str = "X-Agent-Access-Identity-Token";
const CONTEXT_CALLER: &str = "broker-fixture-context-caller";
const EXACT_CALLER: &str = "broker-exact-project-token";
const ALL_CALLER: &str = "broker-all-projects-token";
const RESTRICTED_CALLER: &str = "broker-restricted-projects-token";
const NO_GRANT_CALLER: &str = "broker-no-grant-token";
const FIRST_PROJECT: &str = "Example:Payments-v2._";
const SECOND_PROJECT: &str = "Example:Operations";
const SHOW_PATH: &str = "/sonarqube/api/components/show";
const ANALYSIS_DATE: &str = "2026-05-05T12:34:56+0530";
const PRIVATE_UPSTREAM_VALUE: &str = "PRIVATE_UPSTREAM_SONAR_DATA";

struct SonarFixture {
    server: MockServer,
    broker: RunningBroker,
    client: Client,
}

impl SonarFixture {
    async fn start(actions: &[&str]) -> Self {
        Self::start_configured(actions, |_, _| ()).await.0
    }

    async fn start_configured<T>(
        actions: &[&str],
        configure: impl FnOnce(&FixtureDir, &mut toml::Value) -> T,
    ) -> (Self, T) {
        let server = MockServer::start().await;
        let application = IsolatedBroker::new(
            agent_access_broker::composition().unwrap(),
            agent_access_broker::build_identity(),
        )
        .unwrap();
        let directory = application.directory();
        let actions = json!(actions);
        let base = toml_string(format!("{}/sonarqube", server.uri()));
        let allowed = toml_string(format!("{}/sonarqube/api/**", server.uri()));
        let document = format!(
            r#"
[execution_context]
allowed_values = ["default", "internal"]
default_context = "default"

[identity]
mode = "required"
authority = "toml"

[[identity.sources]]
name = "local"
type = "static_principals"
header = "{CALLER_HEADER}"
scheme = "raw"

[[identity.sources.principals]]
principal = "exact-agent"
token_refs = [{exact_token}]

[[identity.sources.principals]]
principal = "all-agent"
token_refs = [{all_token}]

[[identity.sources.principals]]
principal = "restricted-agent"
token_refs = [{restricted_token}]

[[identity.sources.principals]]
principal = "no-grant-agent"
token_refs = [{no_grant_token}]

[identity.trusted_callers.fixture]
credential_ref = {context_token}
context_mode = "asserted"
allowed_execution_contexts = ["default", "internal"]

[credentials.service.sonarqube]
type = "bearer_token"
token_ref = {service_token}

[providers.sonarqube]
base_url = {base}
allowed_upstream_hosts = [{allowed}]

[policy]
authority = "toml"
default_decision = "deny"

[[policy.resources]]
id = "payments"
resource_type = "sonarqube_project"
selector = {{ kind = "exact", value = "{FIRST_PROJECT}" }}
allowed_execution_contexts = ["default"]

[[policy.resources]]
id = "all-projects"
resource_type = "sonarqube_project"
selector = {{ kind = "all" }}
allowed_execution_contexts = ["default"]

[[policy.resource_groups]]
id = "projects-except-payments"
name = "Projects except payments"
included_resource_ids = ["all-projects"]
excluded_resource_ids = ["payments"]

[[policy.grants]]
subjects = ["user:exact-agent"]
service = "sonarqube"
actions = {actions}
resources = {{ resource_ids = ["payments"] }}
execution_contexts = ["default"]
credential_mode = "service"

[[policy.grants]]
subjects = ["user:all-agent"]
service = "sonarqube"
actions = {actions}
resources = {{ resource_ids = ["all-projects"] }}
execution_contexts = ["default"]
credential_mode = "service"

[[policy.grants]]
subjects = ["user:restricted-agent"]
service = "sonarqube"
actions = {actions}
resources = {{ resource_group_ids = ["projects-except-payments"] }}
execution_contexts = ["default"]
credential_mode = "service"

[limits]
upload_spool_dir = {spool}

[audit]
type = "jsonl"
path = {audit}
"#,
            exact_token = secret_ref(directory, "exact-token", EXACT_CALLER),
            all_token = secret_ref(directory, "all-token", ALL_CALLER),
            restricted_token = secret_ref(directory, "restricted-token", RESTRICTED_CALLER),
            no_grant_token = secret_ref(directory, "no-grant-token", NO_GRANT_CALLER),
            context_token = secret_ref(directory, "context-caller-token", CONTEXT_CALLER),
            service_token = secret_ref(directory, "sonarqube-user-token", SONAR_TOKEN),
            spool = toml_string(directory.join("upload-spool").display()),
            audit = toml_string(directory.join("audit.jsonl").display()),
        );
        let mut document: toml::Value = toml::from_str(&document).unwrap();
        let configured = configure(directory, &mut document);
        let broker = application
            .config_document(toml::to_string(&document).unwrap())
            .start()
            .await
            .unwrap_or_else(|error| panic!("{error:#}"));
        (
            Self {
                server,
                broker,
                client: Client::builder().no_proxy().build().unwrap(),
            },
            configured,
        )
    }

    fn request(&self, action: &str, inputs: Value) -> RequestBuilder {
        self.client
            .post(format!(
                "{}/v1/invoke/sonarqube/{action}",
                self.broker.public_url()
            ))
            .header(REQUEST_ID_HEADER, uuid::Uuid::new_v4().to_string())
            .json(&json!({"inputs": inputs}))
    }

    fn invocation(
        &self,
        caller: &str,
        context: &str,
        action: &str,
        inputs: Value,
    ) -> RequestBuilder {
        let request = self.request(action, inputs).header(CALLER_HEADER, caller);
        if context == "default" {
            request
        } else {
            request
                .header(
                    "X-Agent-Access-Caller-Authorization",
                    format!("Bearer {CONTEXT_CALLER}"),
                )
                .header(EXECUTION_CONTEXT_HEADER, context)
        }
    }

    async fn invoke(
        &self,
        caller: &str,
        context: &str,
        action: &str,
        inputs: Value,
    ) -> (StatusCode, Value) {
        let response = self
            .invocation(caller, context, action, inputs)
            .send()
            .await
            .unwrap();
        (response.status(), response.json().await.unwrap())
    }

    async fn invoke_with_broker_token(
        &self,
        token: &str,
        action: &str,
        inputs: Value,
    ) -> (StatusCode, Value) {
        let response = self
            .request(action, inputs)
            .bearer_auth(token)
            .send()
            .await
            .unwrap();
        (response.status(), response.json().await.unwrap())
    }

    async fn requests(&self) -> Vec<Request> {
        self.server.received_requests().await.unwrap()
    }

    async fn stop(self) {
        self.broker.shutdown();
        assert!(self.broker.join().await.unwrap().is_clean());
    }
}

fn toml_string(value: impl std::fmt::Display) -> String {
    serde_json::to_string(&value.to_string()).unwrap()
}

fn secret_ref(directory: &FixtureDir, name: &str, value: &str) -> String {
    let path = directory.secret_file(name, value).unwrap();
    toml_string(format!("file:{}", path.display()))
}

fn issue_fixture_tokens<const N: usize>(
    directory: &FixtureDir,
    config: &mut toml::Value,
    principal: &str,
    tokens: [(&str, Value); N],
) -> [String; N] {
    let (store, contexts, hasher) = configure_managed_token_store(directory, config);
    let subject = format!("user:{principal}");
    config["policy"]["grants"]
        .as_array_mut()
        .unwrap()
        .retain(|grant| grant["subjects"][0].as_str() == Some(subject.as_str()));
    create_fixture_principal(&store, &contexts, principal, PrincipalRole::User);

    let policy: PolicyConfig = config["policy"].clone().try_into().unwrap();
    let catalog = ManagedResourceCatalog {
        resources: policy.resources,
        resource_groups: policy.resource_groups,
        ..Default::default()
    };
    tokens.map(|(name, scopes)| {
        store
            .issue_broker_token_with_catalog(
                &hasher,
                BrokerTokenIssueRequest {
                    principal_id: principal.into(),
                    name: name.into(),
                    token_class: BrokerTokenClass::AgentInvoke,
                    scopes,
                    expires_at: None,
                    created_by: "test".into(),
                },
                Some(&catalog),
            )
            .unwrap()
            .token
    })
}

fn configure_managed_token_store(
    directory: &FixtureDir,
    config: &mut toml::Value,
) -> (ManagedStore, ConfiguredExecutionContexts, BrokerTokenHasher) {
    let hash_key = directory
        .secret_file("token-hash-key", URL_SAFE_NO_PAD.encode([41_u8; 32]))
        .unwrap();
    let encryption_key = directory
        .secret_file("encryption-key", URL_SAFE_NO_PAD.encode([42_u8; 32]))
        .unwrap();
    let hash_ref = format!("file:{}", hash_key.display());
    let store_config = ManagedStoreConfig {
        kind: "sqlite".into(),
        path: directory.join("broker-tokens.sqlite").display().to_string(),
        auto_migrate: true,
        require_registered_principal_for_invocation: true,
    };

    config["identity"]["authority"] = "managed".into();
    config["identity"]["sources"] = toml::Value::try_from(json!([{
        "name": "broker-tokens",
        "type": "broker_tokens",
        "header": "Authorization",
        "scheme": "Bearer"
    }]))
    .unwrap();
    for (name, value) in [
        (
            "managed_store",
            json!({
                "type": store_config.kind,
                "path": store_config.path,
                "auto_migrate": store_config.auto_migrate,
                "require_registered_principal_for_invocation":
                    store_config.require_registered_principal_for_invocation
            }),
        ),
        ("broker_tokens", json!({"hash_key_ref": hash_ref})),
        (
            "credential_encryption",
            json!({
                "active_key": "fixture",
                "keys": [{"id": "fixture", "provider": "file", "path": encryption_key}]
            }),
        ),
    ] {
        config
            .as_table_mut()
            .unwrap()
            .insert(name.into(), toml::Value::try_from(value).unwrap());
    }

    let contexts = config["execution_context"].clone().try_into().unwrap();
    let contexts = ConfiguredExecutionContexts::from_config(Some(&contexts)).unwrap();
    let store =
        ManagedStore::open(&store_config, &contexts, ManagedStoreOpenMode::Startup).unwrap();
    let hasher = BrokerTokenHasher::load(&BrokerTokensConfig {
        hash_key_ref: hash_ref,
        ..Default::default()
    })
    .unwrap();
    (store, contexts, hasher)
}

fn create_fixture_principal(
    store: &ManagedStore,
    contexts: &ConfiguredExecutionContexts,
    principal: &str,
    role: PrincipalRole,
) {
    store
        .create_principal(
            PrincipalWriteRequest {
                agent_token_issuance: Default::default(),
                principal_id: principal.into(),
                kind: "user".into(),
                role,
                display_name: None,
                email: None,
                external_subject: None,
                self_service_enabled: None,
                created_by: "test".into(),
            },
            contexts,
        )
        .unwrap();
}

fn project_show(project_key: &str) -> Value {
    // SonarSource's bundled components/show example supplies component and ancestors.
    // A root project has qualifier TRK and no ancestors.
    json!({
        "component": {
            "key": project_key,
            "qualifier": "TRK",
            "name": "Synthetic project",
            "analysisDate": ANALYSIS_DATE,
            "description": PRIVATE_UPSTREAM_VALUE,
            "version": "2.6.0",
            "tags": ["payments", PRIVATE_UPSTREAM_VALUE],
            "visibility": "private"
        },
        "ancestors": []
    })
}

fn sonar_error(status: u16) -> ResponseTemplate {
    ResponseTemplate::new(status).set_body_json(json!({
        "errors": [{"msg": PRIVATE_UPSTREAM_VALUE}]
    }))
}

fn cli(fixture: &SonarFixture) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_agent-access"));
    command.args([
        "--url",
        &fixture.broker.public_url(),
        "--token-value",
        EXACT_CALLER,
        "--identity-header",
        CALLER_HEADER,
        "--identity-scheme",
        "raw",
    ]);
    command
}

fn project_request(project_key: &str) -> MockBuilder {
    Mock::given(method("GET"))
        .and(path(SHOW_PATH))
        .and(query_param("component", project_key))
        .and(header("authorization", format!("Bearer {SONAR_TOKEN}")))
}

fn assert_show_call(request: &Request, project_key: &str) {
    assert_eq!(request.method.as_str(), "GET");
    assert_eq!(request.url.path(), SHOW_PATH);
    let query: Vec<_> = request.url.query_pairs().collect();
    assert_eq!(query.len(), 1);
    assert_eq!(
        (query[0].0.as_ref(), query[0].1.as_ref()),
        ("component", project_key)
    );
    assert_eq!(
        request.headers["authorization"].to_str().unwrap(),
        format!("Bearer {SONAR_TOKEN}")
    );
    assert_eq!(request.headers["accept"], "application/json");
    assert!(request.body.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn project_view_authorizes_locally_and_uses_the_configured_service_token() {
    let fixture = SonarFixture::start(&["project.view", "issue.search"]).await;
    project_request(FIRST_PROJECT)
        .respond_with(ResponseTemplate::new(200).set_body_json(project_show(FIRST_PROJECT)))
        .mount(&fixture.server)
        .await;
    project_request(SECOND_PROJECT)
        .respond_with(ResponseTemplate::new(200).set_body_json(project_show(SECOND_PROJECT)))
        .mount(&fixture.server)
        .await;

    let catalog = fixture
        .client
        .get(format!("{}/v1/spec/catalog", fixture.broker.public_url()))
        .header(CALLER_HEADER, EXACT_CALLER)
        .header(REQUEST_ID_HEADER, uuid::Uuid::new_v4().to_string())
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    let service = catalog["services"]
        .as_array()
        .unwrap()
        .iter()
        .find(|service| service["service"] == "sonarqube")
        .unwrap();
    let action = service["actions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|action| action["action"] == "project.view")
        .unwrap();
    assert_eq!(action["readOnly"], true);
    let openapi = fixture
        .client
        .get(format!(
            "{}/v1/spec/openapi.json",
            fixture.broker.public_url()
        ))
        .header(CALLER_HEADER, EXACT_CALLER)
        .header(REQUEST_ID_HEADER, uuid::Uuid::new_v4().to_string())
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    let operation = &openapi["paths"]["/v1/invoke/sonarqube/project.view"]["post"];
    assert_eq!(operation["x-agent-access-read-only"], true);
    assert!(action["documentation"].is_object());
    assert_eq!(
        operation["x-agent-access-documentation"],
        action["documentation"]
    );
    assert!(fixture.requests().await.is_empty());

    for (caller, context, key) in [
        (EXACT_CALLER, "default", SECOND_PROJECT),
        (EXACT_CALLER, "default", "example:Payments-v2._"),
        (EXACT_CALLER, "internal", FIRST_PROJECT),
        (ALL_CALLER, "internal", FIRST_PROJECT),
        (NO_GRANT_CALLER, "default", FIRST_PROJECT),
    ] {
        let (status, response) = fixture
            .invoke(caller, context, "project.view", json!({"projectKey": key}))
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{response}");
        assert_eq!(response["decision"], "deny", "{response}");
        assert_eq!(
            response["reasonCode"], "service_action_denied",
            "{response}"
        );
        assert!(fixture.requests().await.is_empty());
    }

    let (status, response) = fixture
        .invoke(
            EXACT_CALLER,
            "default",
            "project.view",
            json!({"projectKey": FIRST_PROJECT}),
        )
        .await;
    let expected = json!({
        "projectKey": FIRST_PROJECT, "name": "Synthetic project", "lastAnalysisAt": ANALYSIS_DATE
    });
    assert_eq!(status, StatusCode::OK, "{response}");
    assert_eq!(response["decision"], "allow", "{response}");
    assert_eq!(response["result"], expected);

    let output = cli(&fixture)
        .args([
            "invoke",
            "sonarqube.project.view",
            "--input-json",
            &json!({"projectKey": FIRST_PROJECT}).to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let cli_response = serde_json::from_slice::<Value>(&output.stdout).unwrap();
    assert_eq!(cli_response["result"], expected);

    let mut mcp = list_mcp::StdioMcp::start(cli(&fixture));
    mcp.request(
        "initialize",
        json!({
            "protocolVersion": "2025-11-25", "capabilities": {},
            "clientInfo": {"name": "sonarqube-project-smoke", "version": "1"}
        }),
    )
    .await;
    mcp.notify("notifications/initialized", json!({}));
    let listing = mcp.request("tools/list", json!({})).await;
    let tools = listing["result"]["tools"].as_array().unwrap();
    let find_tool = |action| {
        tools
            .iter()
            .find(|tool| {
                tool["_meta"]["agent-access/service"] == "sonarqube"
                    && tool["_meta"]["agent-access/action"] == action
            })
            .unwrap()
    };
    let tool = find_tool("project.view");
    assert_eq!(
        tool["inputSchema"]["properties"]["inputs"]["required"],
        json!(["projectKey"])
    );
    let issue_search_tool = find_tool("issue.search");
    let issue_search = &issue_search_tool["inputSchema"]["properties"]["inputs"];
    let pull_request = &issue_search["properties"]["pullRequest"];
    assert_eq!(issue_search["required"], json!(["projectKey"]));
    assert_eq!(
        pull_request,
        &json!({
            "type": "string",
            "minLength": 1,
            "maxLength": 128,
            "pattern": "^[!-~]+$",
            "description": "Exact pull request key. Provide branch or pullRequest. Omit both for main."
        })
    );
    let described_search = mcp
        .request(
            "tools/call",
            json!({
                "name": "actions_describe",
                "arguments": {"service": "sonarqube", "action": "issue.search"}
            }),
        )
        .await;
    assert_eq!(
        described_search["result"]["structuredContent"]["mcpTool"]["inputSchema"],
        issue_search_tool["inputSchema"]
    );
    let described = mcp
        .request(
            "tools/call",
            json!({
                "name": "actions_describe",
                "arguments": {"service": "sonarqube", "action": "project.view"}
            }),
        )
        .await;
    let detail = &described["result"]["structuredContent"];
    assert_eq!(detail["mcpTool"]["name"], tool["name"]);
    assert_eq!(detail["mcpTool"]["inputSchema"], tool["inputSchema"]);
    assert_eq!(detail["documentation"], action["documentation"]);
    assert_eq!(fixture.requests().await.len(), 2);
    let called = mcp
        .request(
            "tools/call",
            json!({"name": tool["name"], "arguments": {"inputs": {"projectKey": FIRST_PROJECT}}}),
        )
        .await;
    assert_eq!(called["result"]["isError"], false, "{called}");
    assert_eq!(called["result"]["structuredContent"]["result"], expected);
    mcp.finish().await;

    let requests = fixture.requests().await;
    assert_eq!(requests.len(), 3);
    for request in &requests {
        assert_show_call(request, FIRST_PROJECT);
    }
    let audit = fixture.broker.audit().unwrap();
    audit.require_action("sonarqube", "project.view");
    let audit_text = audit.text();
    for private in [SONAR_TOKEN, EXACT_CALLER, PRIVATE_UPSTREAM_VALUE] {
        assert!(!audit_text.contains(private));
    }
    fixture.stop().await;
}

#[tokio::test]
async fn project_view_all_grants_include_unregistered_projects_and_respect_group_exclusions() {
    let fixture = SonarFixture::start(&["project.view"]).await;
    project_request(SECOND_PROJECT)
        .respond_with(ResponseTemplate::new(200).set_body_json(project_show(SECOND_PROJECT)))
        .mount(&fixture.server)
        .await;

    let (status, response) = fixture
        .invoke(
            RESTRICTED_CALLER,
            "default",
            "project.view",
            json!({"projectKey": FIRST_PROJECT}),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{response}");
    assert_eq!(response["decision"], "deny", "{response}");
    assert_eq!(
        response["reasonCode"], "service_action_denied",
        "{response}"
    );
    assert!(fixture.requests().await.is_empty());

    for caller in [ALL_CALLER, RESTRICTED_CALLER] {
        let (status, response) = fixture
            .invoke(
                caller,
                "default",
                "project.view",
                json!({"projectKey": SECOND_PROJECT}),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{response}");
        assert_eq!(response["result"]["projectKey"], SECOND_PROJECT);
    }
    let requests = fixture.requests().await;
    assert_eq!(requests.len(), 2);
    for request in &requests {
        assert_show_call(request, SECOND_PROJECT);
    }
    fixture.stop().await;
}

#[tokio::test]
async fn project_view_conceals_failed_upstream_project_proofs() {
    let fixture = SonarFixture::start(&["project.view"]).await;
    let qualifiers = [
        ("apparent:application", "APP"),
        ("apparent:file", "FIL"),
        ("apparent:portfolio", "VW"),
        ("apparent:subportfolio", "SVW"),
    ];
    let typed_components = qualifiers.map(|(key, qualifier)| {
        (
            key,
            ResponseTemplate::new(200).set_body_json(json!({
                "component": {"key": key, "qualifier": qualifier, "name": PRIVATE_UPSTREAM_VALUE}
            })),
        )
    });
    let cases = [
        (
            "apparent:wrong-casing",
            ResponseTemplate::new(200).set_body_json(json!({
                "component": {
                    "key": "Apparent:Wrong-Casing", "qualifier": "TRK", "name": PRIVATE_UPSTREAM_VALUE
                }
            })),
        ),
        (
            "apparent:ancestor",
            ResponseTemplate::new(200).set_body_json(json!({
                "component": {
                    "key": "apparent:ancestor", "qualifier": "TRK", "name": PRIVATE_UPSTREAM_VALUE
                },
                "ancestors": [{"key": PRIVATE_UPSTREAM_VALUE}]
            })),
        ),
        (
            "apparent:ref",
            ResponseTemplate::new(200).set_body_json(json!({
                "component": {
                    "key": "apparent:ref", "qualifier": "TRK", "name": PRIVATE_UPSTREAM_VALUE,
                    "pullRequest": "42"
                }
            })),
        ),
        (
            "apparent:missing-component",
            ResponseTemplate::new(200).set_body_json(json!({"diagnostic": PRIVATE_UPSTREAM_VALUE})),
        ),
        ("apparent:invalid", sonar_error(400)),
        ("apparent:forbidden", sonar_error(403)),
        ("apparent:absent", sonar_error(404)),
    ];
    let mut expected_message = None;
    for (index, (key, upstream)) in typed_components.into_iter().chain(cases).enumerate() {
        project_request(key)
            .respond_with(upstream)
            .mount(&fixture.server)
            .await;
        let (status, response) = fixture
            .invoke(
                ALL_CALLER,
                "default",
                "project.view",
                json!({"projectKey": key}),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{response}");
        assert_eq!(response["decision"], "deny", "{response}");
        assert_eq!(response["reasonCode"], "scope_unresolved", "{response}");
        let message = response["error"]["message"].as_str().unwrap();
        assert_eq!(
            message,
            expected_message
                .get_or_insert_with(|| message.to_string())
                .as_str()
        );
        assert!(!response.to_string().contains(PRIVATE_UPSTREAM_VALUE));
        let requests = fixture.requests().await;
        assert_eq!(requests.len(), index + 1);
        assert_show_call(requests.last().unwrap(), key);
    }
    let audit = fixture.broker.audit().unwrap();
    let records = audit.require_action("sonarqube", "project.view");
    assert!(
        records
            .iter()
            .all(|record| record.get("upstreamStatus").is_none())
    );
    assert!(!audit.text().contains(PRIVATE_UPSTREAM_VALUE));
    fixture.stop().await;
}

#[tokio::test]
async fn project_view_reports_upstream_failures_without_retrying_or_following_redirects() {
    let fixture = SonarFixture::start(&["project.view"]).await;
    let redirect = format!("{}/sonarqube/api/redirect-target", fixture.server.uri());
    for (index, (key, upstream_status, broker_status, reason, decision)) in [
        (
            "upstream:unauthorized",
            401,
            StatusCode::FAILED_DEPENDENCY,
            "upstream_unauthorized",
            "deny",
        ),
        (
            "upstream:throttle",
            429,
            StatusCode::TOO_MANY_REQUESTS,
            "upstream_rate_limited",
            "error",
        ),
        (
            "upstream:error",
            500,
            StatusCode::FAILED_DEPENDENCY,
            "upstream_failed",
            "error",
        ),
        (
            "upstream:redirect",
            302,
            StatusCode::BAD_GATEWAY,
            "upstream_protocol_failed",
            "error",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let upstream = match upstream_status {
            429 => sonar_error(429).insert_header("Retry-After", "11"),
            302 => sonar_error(302).insert_header("Location", redirect.as_str()),
            status => sonar_error(status),
        };
        project_request(key)
            .respond_with(upstream)
            .mount(&fixture.server)
            .await;
        let raw = fixture
            .invocation(
                ALL_CALLER,
                "default",
                "project.view",
                json!({"projectKey": key}),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(raw.status(), broker_status);
        if upstream_status == 429 {
            assert_eq!(raw.headers()[RETRY_AFTER], "11");
        } else {
            assert!(!raw.headers().contains_key(RETRY_AFTER));
        }
        let response = raw.json::<Value>().await.unwrap();
        assert_eq!(response["decision"], decision, "{response}");
        assert_eq!(response["reasonCode"], reason, "{response}");
        if upstream_status == 429 {
            assert_eq!(response["result"]["retryAfterSeconds"], 11, "{response}");
        }
        assert!(!response.to_string().contains(PRIVATE_UPSTREAM_VALUE));
        let requests = fixture.requests().await;
        assert_eq!(requests.len(), index + 1);
        assert_show_call(requests.last().unwrap(), key);

        let audit = fixture.broker.audit().unwrap();
        let request_id = response["agentRequestId"].as_str().unwrap();
        let records = audit.require_request(request_id, "sonarqube", "project.view");
        assert!(
            records
                .iter()
                .any(|record| record["upstreamStatus"] == upstream_status),
            "{records:?}"
        );
        assert!(!audit.text().contains(PRIVATE_UPSTREAM_VALUE));
    }
    fixture.stop().await;
}

#[tokio::test]
async fn project_view_grant_without_service_credential_fails_offline_validation() {
    let fixture = SonarFixture::start(&["project.view"]).await;
    let generation = fixture.broker.config_generation();
    let mut config: toml::Value =
        toml::from_str(&std::fs::read_to_string(fixture.broker.config_path()).unwrap()).unwrap();
    config["credentials"]["service"]
        .as_table_mut()
        .unwrap()
        .remove("sonarqube")
        .unwrap();
    fixture
        .broker
        .rewrite_config(toml::to_string(&config).unwrap())
        .unwrap();
    let rejected = fixture.broker.reload().await.unwrap();
    assert_eq!(rejected.status(), 400, "{rejected:?}");
    assert_eq!(
        rejected.reason_code(),
        Some("config_validation_failed"),
        "{rejected:?}"
    );
    assert!(
        rejected
            .message()
            .unwrap()
            .contains("uses service credentials for sonarqube but they are not configured"),
        "{rejected:?}"
    );
    assert_eq!(fixture.broker.config_generation(), generation);
    assert!(fixture.requests().await.is_empty());
    fixture.stop().await;
}

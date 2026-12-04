//! Production Broker admission and HTTP transport against a synthetic SonarQube Server.
use agent_access_broker_host::test_support::{FixtureDir, IsolatedBroker, RunningBroker};
use agent_access_core::EXECUTION_CONTEXT_HEADER;
use agent_access_provider::REQUEST_ID_HEADER;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use std::process::Command;
use wiremock::{
    Mock, MockBuilder, MockServer, Request, ResponseTemplate,
    matchers::{header, method, path, query_param},
};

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

struct SonarFixture {
    server: MockServer,
    broker: RunningBroker,
    client: Client,
}

impl SonarFixture {
    async fn start(actions: &[&str]) -> Self {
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
        let broker = application
            .config_document(document)
            .start()
            .await
            .unwrap_or_else(|error| panic!("{error:#}"));
        Self {
            server,
            broker,
            client: Client::builder().no_proxy().build().unwrap(),
        }
    }

    async fn invoke(
        &self,
        caller: &str,
        context: &str,
        action: &str,
        inputs: Value,
    ) -> (StatusCode, Value) {
        let request = self
            .client
            .post(format!(
                "{}/v1/invoke/sonarqube/{action}",
                self.broker.public_url()
            ))
            .header(CALLER_HEADER, caller)
            .header(REQUEST_ID_HEADER, uuid::Uuid::new_v4().to_string())
            .json(&json!({"inputs": inputs}));
        let request = if context == "default" {
            request
        } else {
            request
                .header(
                    "X-Agent-Access-Caller-Authorization",
                    format!("Bearer {CONTEXT_CALLER}"),
                )
                .header(EXECUTION_CONTEXT_HEADER, context)
        };
        let response = request.send().await.unwrap();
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

fn project_show(project_key: &str) -> Value {
    // SonarSource's bundled components/show example supplies component and ancestors.
    // A root project has qualifier TRK and no ancestors.
    json!({
        "component": {
            "key": project_key,
            "qualifier": "TRK",
            "name": "Synthetic project",
            "description": "UNPROJECTED_SONAR_DESCRIPTION",
            "visibility": "private"
        },
        "ancestors": []
    })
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
    assert!(request.body.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn project_view_authorizes_locally_and_uses_the_configured_service_token() {
    let fixture = SonarFixture::start(&["project.view"]).await;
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
    assert!(fixture.requests().await.is_empty());

    for (caller, context, key) in [
        (EXACT_CALLER, "default", SECOND_PROJECT),
        (EXACT_CALLER, "default", "example:Payments-v2._"),
        (EXACT_CALLER, "internal", FIRST_PROJECT),
        (NO_GRANT_CALLER, "default", FIRST_PROJECT),
    ] {
        let (status, response) = fixture
            .invoke(caller, context, "project.view", json!({"projectKey": key}))
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{response}");
        assert_eq!(response["decision"], "deny", "{response}");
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
    let expected = json!({"projectKey": FIRST_PROJECT, "name": "Synthetic project"});
    assert_eq!(status, StatusCode::OK, "{response}");
    assert_eq!(response["decision"], "allow", "{response}");
    assert_eq!(response["result"], expected);

    let output = Command::new(env!("CARGO_BIN_EXE_agent-access"))
        .args([
            "--url",
            &fixture.broker.public_url(),
            "--token-value",
            EXACT_CALLER,
            "--identity-header",
            CALLER_HEADER,
            "--identity-scheme",
            "raw",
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
    let cli = serde_json::from_slice::<Value>(&output.stdout).unwrap();
    assert_eq!(cli["result"], expected);

    let requests = fixture.requests().await;
    assert_eq!(requests.len(), 2);
    for request in &requests {
        assert_show_call(request, FIRST_PROJECT);
    }
    let audit = fixture.broker.audit().unwrap();
    audit.require_action("sonarqube", "project.view");
    let audit_text = audit.text();
    for private in [SONAR_TOKEN, EXACT_CALLER, "UNPROJECTED_SONAR_DESCRIPTION"] {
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
    let cases = [
        (
            "apparent:application",
            ResponseTemplate::new(200).set_body_json(json!({
                "component": {
                    "key": "apparent:application", "qualifier": "APP", "name": "PRIVATE_PROOF_VALUE"
                }
            })),
        ),
        (
            "apparent:file",
            ResponseTemplate::new(200).set_body_json(json!({
                "component": {
                    "key": "apparent:file", "qualifier": "FIL", "name": "PRIVATE_PROOF_VALUE"
                }
            })),
        ),
        (
            "apparent:wrong-casing",
            ResponseTemplate::new(200).set_body_json(json!({
                "component": {
                    "key": "Apparent:Wrong-Casing", "qualifier": "TRK", "name": "PRIVATE_PROOF_VALUE"
                }
            })),
        ),
        (
            "apparent:ancestor",
            ResponseTemplate::new(200).set_body_json(json!({
                "component": {
                    "key": "apparent:ancestor", "qualifier": "TRK", "name": "PRIVATE_PROOF_VALUE"
                },
                "ancestors": [{"key": "PRIVATE_PROOF_VALUE"}]
            })),
        ),
        (
            "apparent:ref",
            ResponseTemplate::new(200).set_body_json(json!({
                "component": {
                    "key": "apparent:ref", "qualifier": "TRK", "name": "PRIVATE_PROOF_VALUE",
                    "pullRequest": "42"
                }
            })),
        ),
        (
            "apparent:forbidden",
            ResponseTemplate::new(403).set_body_json(json!({"message": "PRIVATE_PROOF_VALUE"})),
        ),
        (
            "apparent:absent",
            ResponseTemplate::new(404).set_body_json(json!({"message": "PRIVATE_PROOF_VALUE"})),
        ),
    ];
    let mut expected_message = None;
    for (index, (key, upstream)) in cases.into_iter().enumerate() {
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
        assert!(!response.to_string().contains("PRIVATE_PROOF_VALUE"));
        let requests = fixture.requests().await;
        assert_eq!(requests.len(), index + 1);
        assert_show_call(requests.last().unwrap(), key);
    }
    let audit = fixture.broker.audit().unwrap();
    audit.require_action("sonarqube", "project.view");
    assert!(!audit.text().contains("PRIVATE_PROOF_VALUE"));
    fixture.stop().await;
}

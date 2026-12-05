//! Shared client setup for the focused native provider acceptance tests.
use agent_access_broker_host::test_support::{IsolatedBroker, RunningBroker};
use agent_access_provider::REQUEST_ID_HEADER;
use serde_json::{Value, json};
use std::{process::Command, time::Duration};

pub fn configure_bearer_mcp(application: &IsolatedBroker, document: &mut toml::Value) {
    document["identity"]["sources"][0]["header"] = "Authorization".into();
    document["identity"]["sources"][0]["scheme"] = "Bearer".into();
    document.as_table_mut().unwrap().insert(
        "mcp".into(),
        toml::Value::try_from(
            json!({"enabled":true,"public_url":format!("{}/mcp", application.public_url())}),
        )
        .unwrap(),
    );
    std::fs::write(
        application.directory().join("provider-actions-cli.toml"),
        "",
    )
    .unwrap();
}

pub fn command(broker: &RunningBroker) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_agent-access"));
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("AGENT_ACCESS_") {
            command.env_remove(key);
        }
    }
    command
        .arg("--config")
        .arg(broker.directory().join("provider-actions-cli.toml"))
        .args([
            "--url",
            &broker.public_url(),
            "--token-value",
            "agent-token",
            "--identity-header",
            "Authorization",
            "--identity-scheme",
            "Bearer",
        ]);
    command
}

pub fn run(broker: &RunningBroker, args: &[&str]) -> Value {
    let output = command(broker).args(args).output().unwrap();
    assert!(
        output.status.success(),
        "{args:?}: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

pub fn send(broker: &RunningBroker, service: &str, action: &str, inputs: &Value) -> Value {
    run(
        broker,
        &[
            "send",
            "--request-json",
            &json!({"version":"agent-access.send.v2","kind":"invoke","service":service,"action":action,"inputs":inputs}).to_string(),
        ],
    )
}

pub fn assert_projections(
    broker: &RunningBroker,
    service: &str,
    action: &str,
    read_only: bool,
    sensitive: &[&str],
) -> Value {
    let catalog = run(broker, &["spec", "catalog"]);
    let spec = catalog["services"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["service"] == service)
        .unwrap()["actions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["action"] == action)
        .unwrap();
    assert_eq!(spec["readOnly"], read_only);
    assert_eq!(spec["inputSchema"]["type"], "object");

    let openapi = run(broker, &["spec", "openapi"]);
    let operation = &openapi["paths"][format!("/v1/invoke/{service}/{action}")]["post"];
    let send_schema = run(broker, &["spec", "send-schema"]);
    let variant = send_schema["oneOf"]
        .as_array()
        .unwrap()
        .iter()
        .find(|variant| {
            variant["properties"]["service"]["const"] == service
                && variant["properties"]["action"]["const"] == action
        })
        .unwrap();
    for projected in [operation, variant] {
        assert_eq!(projected["x-agent-access-read-only"], read_only);
        if !sensitive.is_empty() {
            assert_eq!(
                projected["x-agent-access-sensitive-output-pointers"],
                json!(sensitive)
            );
        }
    }
    spec.clone()
}

pub struct HttpMcp {
    client: reqwest::Client,
    endpoint: String,
    token: String,
    session: String,
    include_text_copy: bool,
}

impl HttpMcp {
    pub async fn start(
        broker: &RunningBroker,
        service: &str,
        token: &str,
        include_text_copy: bool,
    ) -> Self {
        let mut connection = Self {
            client: reqwest::Client::builder()
                .timeout(Duration::from_secs(15))
                .build()
                .unwrap(),
            endpoint: format!(
                "{}/mcp/{service}?outputSchemas=on&includeTextCopy={include_text_copy}",
                broker.public_url(),
            ),
            token: token.to_owned(),
            session: String::new(),
            include_text_copy,
        };
        let response = connection
            .post(json!({
                "jsonrpc":"2.0","id":1,"method":"initialize","params":{
                    "protocolVersion":"2025-11-25","capabilities":{},
                    "clientInfo":{"name":"provider-actions-test","version":"1"}
                }
            }))
            .await;
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        connection.session = response.headers()["mcp-session-id"]
            .to_str()
            .unwrap()
            .to_owned();
        assert_eq!(
            rpc_json(response).await["result"]["protocolVersion"],
            "2025-11-25"
        );
        let initialized = connection
            .post(json!({"jsonrpc":"2.0","method":"notifications/initialized"}))
            .await;
        assert_eq!(initialized.status(), reqwest::StatusCode::ACCEPTED);
        connection
    }

    async fn post(&self, value: Value) -> reqwest::Response {
        let request = self
            .client
            .post(&self.endpoint)
            .bearer_auth(&self.token)
            .header("accept", "application/json, text/event-stream")
            .header("mcp-protocol-version", "2025-11-25")
            .header(REQUEST_ID_HEADER, uuid::Uuid::new_v4().to_string())
            .json(&value);
        let request = if self.session.is_empty() {
            request
        } else {
            request.header("mcp-session-id", &self.session)
        };
        request.send().await.unwrap()
    }

    pub async fn list(&self) -> Value {
        rpc_json(
            self.post(json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}))
                .await,
        )
        .await
    }

    pub async fn call(&self, tool: &Value, arguments: Value) -> Value {
        let response = rpc_json(
            self.post(json!({
                "jsonrpc":"2.0","id":3,"method":"tools/call",
                "params":{"name":tool["name"],"arguments":arguments}
            }))
            .await,
        )
        .await;
        let result = &response["result"];
        assert_eq!(
            result["content"].as_array().unwrap().is_empty(),
            !self.include_text_copy,
            "{response}",
        );
        let structured = &result["structuredContent"];
        let validator = jsonschema::validator_for(&tool["outputSchema"]).unwrap();
        assert!(validator.is_valid(structured), "{response}, tool={tool}");
        result.clone()
    }

    pub async fn close(self) {
        let response = self
            .client
            .delete(&self.endpoint)
            .bearer_auth(&self.token)
            .header("mcp-session-id", &self.session)
            .header("mcp-protocol-version", "2025-11-25")
            .send()
            .await
            .unwrap();
        assert!(response.status().is_success(), "{}", response.status());
    }
}

async fn rpc_json(response: reqwest::Response) -> Value {
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let body = response.text().await.unwrap();
    if body.trim_start().starts_with('{') {
        return serde_json::from_str(&body).unwrap();
    }
    body.lines()
        .filter_map(|line| line.strip_prefix("data:"))
        .filter_map(|line| serde_json::from_str::<Value>(line.trim()).ok())
        .find(|value| value.get("id").is_some())
        .unwrap_or_else(|| panic!("missing MCP response: {body}"))
}

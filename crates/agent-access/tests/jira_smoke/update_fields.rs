//! Real Broker admission, projections, audit and CLI around the Jira provider.
//! The in-memory Jira seam records mutations without contacting an upstream.
use super::*;
use serde_json::{Value, json};

const ACTION: &str = "issue.update";
const TOOL: &str = "jira.issue.update";
const FIELD: &str = "customfield_12345";
const ISSUE_ID: &str = "10001";
const PRIVATE: &str = "private-custom-field-value";
const BODY_LIMIT: usize = 128;

async fn start(backend: Arc<StubJiraBackend>, allowed_field_ids: &[&str]) -> RunningBroker {
    start_with_custom_fields(
        backend,
        json!({"update_allowed_field_ids": allowed_field_ids}),
    )
    .await
}

async fn start_with_custom_fields(
    backend: Arc<StubJiraBackend>,
    custom_fields: Value,
) -> RunningBroker {
    let application = IsolatedBroker::new(
        agent_access_broker::composition().unwrap(),
        agent_access_broker::build_identity(),
    )
    .unwrap();
    let mut document: toml::Value = toml::from_str(&jira_document(
        application.directory(),
        JiraAccess::AgentService,
    ))
    .unwrap();
    document["identity"]["sources"][0]["header"] = "Authorization".into();
    document["identity"]["sources"][0]["scheme"] = "Bearer".into();
    document.as_table_mut().unwrap().insert(
        "mcp".into(),
        toml::Value::try_from(json!({
            "enabled":true, "public_url":format!("{}/mcp", application.public_url())
        }))
        .unwrap(),
    );
    document["providers"]["jira"]
        .as_table_mut()
        .unwrap()
        .insert(
            "custom_fields".into(),
            toml::Value::try_from(custom_fields).unwrap(),
        );
    document["providers"]["jira"]["content"]
        .as_table_mut()
        .unwrap()
        .insert("max_body_bytes".into(), (BODY_LIMIT as i64).into());
    for grant in document["policy"]["grants"].as_array_mut().unwrap() {
        grant["actions"] = toml::Value::try_from(vec![ACTION]).unwrap();
    }
    let config = document["providers"]["jira"].clone().try_into().unwrap();
    application
        .config_document(toml::to_string(&document).unwrap())
        .provider_fixture(
            "jira",
            ProviderFixture::instance(jira_service(config, Default::default(), backend)),
        )
        .start()
        .await
        .unwrap()
}

fn command(base: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_agent-access"));
    command.args([
        "--url",
        base,
        "--token-value",
        "agent-token",
        "--identity-header",
        "Authorization",
        "--identity-scheme",
        "Bearer",
    ]);
    command
}

fn run(base: &str, arguments: &[&str]) -> Value {
    let output = command(base).args(arguments).output().unwrap();
    assert_success("issue-update CLI", &output);
    serde_json::from_slice(&output.stdout).unwrap()
}

fn backend() -> Arc<StubJiraBackend> {
    let issue = JiraIssue {
        id: ISSUE_ID.into(),
        key: "PROJ-1".into(),
        project: "PROJ".into(),
        summary: None,
        status: None,
        issue_type: None,
        description: None,
        created: None,
        updated: None,
        creator: None,
        reporter: None,
        assignee: None,
        priority: None,
        labels: None,
    };
    Arc::new(StubJiraBackend {
        issues: BTreeMap::from([
            (issue.key.clone(), issue.clone()),
            (
                "OTHER-1".into(),
                JiraIssue {
                    id: "20002".into(),
                    key: "OTHER-1".into(),
                    project: "OTHER".into(),
                    ..issue
                },
            ),
        ]),
        ..Default::default()
    })
}

fn acknowledgement(response: &Value, changed_fields: &[&str]) {
    assert_eq!(response["decision"], "allow", "{response}");
    let result = &response["result"];
    assert_eq!(result["operation"], ACTION);
    assert_eq!(result["issue"]["id"], ISSUE_ID);
    assert_eq!(result["issue"]["key"], "PROJ-1");
    assert_eq!(result["issue"]["project"], "PROJ");
    assert_eq!(result["changedFields"], json!(changed_fields));
    assert!(result["notifyUsers"].is_null());
    assert!(!result.to_string().contains(PRIVATE));
}

fn denial(response: &Value, reason: &str) {
    assert_eq!(response["decision"], "deny", "{response}");
    assert_eq!(response["reasonCode"], reason, "{response}");
    assert!(response["result"].is_null(), "{response}");
    assert!(!response.to_string().contains(PRIVATE));
}

fn refused(base: &str, arguments: &[&str], reason: &str) -> Value {
    let output = command(base).args(arguments).output().unwrap();
    assert_eq!(
        output.status.code(),
        Some(if reason == "input_invalid" { 3 } else { 2 }),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let value = serde_json::from_slice(&output.stdout).unwrap();
    denial(&value, reason);
    value
}

fn inputs(value: Value) -> Value {
    json!({"issue":"PROJ-1","expectedIssueId":ISSUE_ID,"customFields":[{"fieldId":FIELD,"value":value}]})
}

fn send(inputs: &Value) -> Value {
    json!({"version":"agent-access.send.v2","kind":"invoke","service":"jira","action":ACTION,"inputs":inputs})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jira_update_grant_projects_broader_write_authority_and_value_free_audit() {
    let backend = backend();
    let broker = start(backend.clone(), &[FIELD]).await;
    let base = broker.public_url();
    let catalog = run(&base, &["spec", "catalog"]);
    let actions = catalog["services"]
        .as_array()
        .unwrap()
        .iter()
        .find(|service| service["service"] == "jira")
        .unwrap()["actions"]
        .as_array()
        .unwrap();
    assert_eq!(
        actions.len(),
        1,
        "the grant authorizes the combined update only"
    );
    let action = &actions[0];
    assert_eq!(action["action"], ACTION);
    assert_eq!(action["readOnly"], false);
    assert_eq!(action["lookupRequired"], true);
    assert_eq!(action["requiredScopeTypes"], json!(["project"]));
    assert_eq!(action["documentation"]["allowedFieldIds"], json!([FIELD]));
    let input_properties = &action["inputSchema"]["properties"];
    assert_eq!(input_properties["clearFields"]["type"], "array");
    assert_eq!(input_properties["customFields"]["type"], "array");

    let openapi = run(&base, &["spec", "openapi"]);
    let operation = &openapi["paths"]["/v1/invoke/jira/issue.update"]["post"];
    assert!(
        openapi["paths"]
            .get("/v1/invoke/jira/issue.custom_field.set")
            .is_none()
    );
    assert_eq!(operation["x-agent-access-read-only"], false);
    assert_eq!(
        operation["x-agent-access-documentation"],
        action["documentation"]
    );
    let schema = run(&base, &["spec", "send-schema"]);
    let variant = schema["oneOf"]
        .as_array()
        .unwrap()
        .iter()
        .find(|variant| {
            variant["properties"]["service"]["const"] == "jira"
                && variant["properties"]["action"]["const"] == ACTION
        })
        .unwrap();
    assert_eq!(variant["x-agent-access-read-only"], false);
    assert_eq!(
        variant["x-agent-access-documentation"],
        action["documentation"]
    );
    assert!(backend.credential_observations.lock().unwrap().is_empty());

    let directory = tempfile::tempdir().unwrap();
    let fields_file = directory.path().join("update-fields.json");
    std::fs::write(
        &fields_file,
        json!([{"fieldId": FIELD, "value": {"id": PRIVATE}}]).to_string(),
    )
    .unwrap();
    let typed = run(
        &base,
        &[
            "jira",
            "issue",
            "update",
            "PROJ-1",
            "--expected-issue-id",
            ISSUE_ID,
            "--priority-id",
            "2",
            "--clear-assignee",
            "--custom-fields-file",
            fields_file.to_str().unwrap(),
        ],
    );
    acknowledgement(&typed, &["priority", "assignee", FIELD]);
    let invoked = run(
        &base,
        &[
            "invoke",
            TOOL,
            "--input-json",
            &inputs(json!(false)).to_string(),
        ],
    );
    acknowledgement(&invoked, &[FIELD]);

    let mut request = inputs(Value::Null);
    request["clearFields"] = json!(["labels"]);
    let sent = run(
        &base,
        &["send", "--request-json", &send(&request).to_string()],
    );
    acknowledgement(&sent, &["labels", FIELD]);

    let edits = backend.updated_issues.lock().unwrap().clone();
    let expected = [
        json!({"priority": {"id": "2"}, "assignee": null, FIELD: {"id": PRIVATE}}),
        json!({FIELD: false}),
        json!({"labels": [], FIELD: null}),
    ];
    assert_eq!(edits.len(), expected.len());
    for ((id, request), expected) in edits.iter().zip(expected) {
        assert_eq!(id, ISSUE_ID);
        assert_eq!(request.additional_fields, *expected.as_object().unwrap());
        assert!(request.label_changes.is_none());
    }
    let steps = [
        ("issue_metadata", "jira-lookup-token"),
        ("issue_metadata", "jira-lookup-token"),
        ("update_issue", "jira-token"),
        ("issue", "jira-token"),
    ];
    assert_credential_observations(&backend, &steps.repeat(3));
    let audit = broker.audit().unwrap().text();
    assert!(audit.contains("\"action\":\"issue.update\""));
    assert!(audit.contains(FIELD));
    assert!(!audit.contains(PRIVATE));

    let response: Value = reqwest::Client::new()
        .post(format!("{base}/v1/invoke/jira/issue.custom_field.set"))
        .bearer_auth("agent-token")
        .header(REQUEST_ID_HEADER, "jira-retired-action-smoke")
        .json(&json!({"inputs":{"issue":"PROJ-1","fieldId":FIELD,"value":PRIVATE}}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    denial(&response, "service_action_denied");
    assert_eq!(backend.updated_issues.lock().unwrap().len(), 3);
    stop(broker).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jira_update_allowlist_and_project_refusals_preserve_admission_and_private_audit() {
    let backend = backend();
    let broker = start(backend.clone(), &[]).await;
    let base = broker.public_url();
    let catalog = run(&base, &["spec", "catalog"]);
    let actions = catalog["services"]
        .as_array()
        .unwrap()
        .iter()
        .find(|service| service["service"] == "jira")
        .unwrap()["actions"]
        .as_array()
        .unwrap();
    assert_eq!(
        actions.len(),
        1,
        "an empty allowlist must still allow standard field updates"
    );
    assert_eq!(actions[0]["action"], ACTION);
    assert_eq!(actions[0]["documentation"]["allowedFieldIds"], json!([]));

    refused(
        &base,
        &[
            "invoke",
            TOOL,
            "--input-json",
            &inputs(json!(PRIVATE)).to_string(),
        ],
        "jira_custom_field_not_allowed",
    );
    for value in [json!(PRIVATE), json!(PRIVATE.repeat(BODY_LIMIT))] {
        let request =
            json!({"issue": "OTHER-1", "customFields": [{"fieldId": FIELD, "value": value}]});
        refused(
            &base,
            &["invoke", TOOL, "--input-json", &request.to_string()],
            "scope_unresolved",
        );
    }
    assert!(backend.updated_issues.lock().unwrap().is_empty());
    assert_credential_observations(&backend, &[("issue_metadata", "jira-lookup-token"); 3]);
    let audit = broker.audit().unwrap().text();
    assert!(audit.contains("jira_custom_field_not_allowed"));
    assert!(audit.contains(FIELD));
    assert!(!audit.contains(PRIVATE));
    stop(broker).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jira_update_default_allow_refuses_denied_and_noncanonical_fields() {
    let backend = backend();
    let broker = start_with_custom_fields(
        backend.clone(),
        json!({
            "update_default_policy": "allow", "update_denied_field_ids": [FIELD],
        }),
    )
    .await;
    let client = reqwest::Client::new();
    let invoke = |field| {
        let mut request = inputs(json!(PRIVATE));
        request["customFields"][0]["fieldId"] = json!(field);
        client
            .post(format!("{}/v1/invoke/jira/{ACTION}", broker.public_url()))
            .bearer_auth("agent-token")
            .header(REQUEST_ID_HEADER, uuid::Uuid::new_v4().to_string())
            .json(&json!({"inputs": request}))
            .send()
    };

    for invalid in [
        "customfield_012345",
        "Customfield_12345",
        " customfield_12345 ",
        "summary",
        "project",
        "security",
    ] {
        let response = invoke(invalid).await.unwrap();
        assert_eq!(
            response.status(),
            reqwest::StatusCode::BAD_REQUEST,
            "{invalid}"
        );
        denial(&response.json().await.unwrap(), "input_invalid");
    }
    assert!(backend.credential_observations.lock().unwrap().is_empty());

    let response = invoke(FIELD).await.unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::FORBIDDEN);
    denial(
        &response.json().await.unwrap(),
        "jira_custom_field_not_allowed",
    );
    assert!(backend.updated_issues.lock().unwrap().is_empty());
    assert_credential_observations(&backend, &[("issue_metadata", "jira-lookup-token")]);
    stop(broker).await;
}

async fn rpc_body(response: reqwest::Response) -> Value {
    assert!(response.status().is_success(), "{}", response.status());
    let body = response.text().await.unwrap();
    if body.trim_start().starts_with('{') {
        return serde_json::from_str(&body).unwrap();
    }
    let responses = body
        .lines()
        .filter_map(|line| line.strip_prefix("data:"))
        .filter_map(|line| serde_json::from_str::<Value>(line.trim()).ok())
        .filter(|value| value.get("id").is_some())
        .collect::<Vec<_>>();
    assert_eq!(responses.len(), 1, "{body}");
    responses.into_iter().next().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jira_update_clear_intent_and_size_are_visible_across_invoke_send_and_mcp() {
    let backend = backend();
    let broker = start(backend.clone(), &[FIELD]).await;
    let base = broker.public_url();
    let initialize = json!({"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"update-fields-smoke","version":"1"}});
    let mut stdio = list_mcp::StdioMcp::start(command(&base));
    assert!(
        stdio
            .request("initialize", initialize.clone())
            .await
            .get("error")
            .is_none()
    );
    stdio.notify("notifications/initialized", json!({}));
    let listing = stdio.request("tools/list", json!({})).await;
    let name = agent_access_core::mcp::tool_name("jira", ACTION);
    let tool = listing["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|tool| tool["name"] == name)
        .unwrap();
    let described = stdio
        .request(
            "tools/call",
            json!({"name":"actions_describe","arguments":{"service":"jira","action":ACTION}}),
        )
        .await;
    assert_eq!(described["result"]["structuredContent"]["readOnly"], false);
    assert_eq!(
        tool["inputSchema"]["properties"]["inputs"]["properties"]["clearFields"]["type"],
        "array"
    );
    let client = reqwest::Client::new();
    let endpoint = format!("{base}/mcp");
    let rpc = |message: Value, session: Option<&str>| {
        let mut request = client
            .post(&endpoint)
            .bearer_auth("agent-token")
            .header("Accept", "application/json, text/event-stream")
            .json(&message);
        if let Some(session) = session {
            request = request
                .header("mcp-session-id", session)
                .header("mcp-protocol-version", "2025-11-25");
        }
        request
    };
    let initialized = rpc(
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":initialize}),
        None,
    )
    .send()
    .await
    .unwrap();
    let session = initialized.headers()["mcp-session-id"]
        .to_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        rpc_body(initialized).await["result"]["protocolVersion"],
        "2025-11-25"
    );
    assert!(
        rpc(
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            Some(&session)
        )
        .send()
        .await
        .unwrap()
        .status()
        .is_success()
    );
    let http_listing = rpc_body(
        rpc(
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
            Some(&session),
        )
        .send()
        .await
        .unwrap(),
    )
    .await;
    let http_tool = http_listing["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|tool| tool["name"] == name)
        .unwrap();
    let described = rpc_body(rpc(json!({"jsonrpc":"2.0","id":20,"method":"tools/call","params":{"name":"actions_describe","arguments":{"service":"jira","action":ACTION}}}), Some(&session)).send().await.unwrap()).await;
    assert_eq!(described["result"]["structuredContent"]["readOnly"], false);
    assert_eq!(
        http_tool["inputSchema"]["properties"]["inputs"]["properties"]["clearFields"]["type"],
        "array"
    );
    assert!(backend.credential_observations.lock().unwrap().is_empty());

    for (index, (request, reason)) in [
        (
            json!({"issue":"PROJ-1","summary":"Update", "assigneeAccountId":null}),
            "input_invalid",
        ),
        (
            json!({"issue":"PROJ-1","customFields":[{"fieldId": FIELD}]}),
            "input_invalid",
        ),
        (
            inputs(json!(PRIVATE.repeat(BODY_LIMIT))),
            "body_size_denied",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        refused(
            &base,
            &["invoke", TOOL, "--input-json", &request.to_string()],
            reason,
        );
        refused(
            &base,
            &["send", "--request-json", &send(&request).to_string()],
            reason,
        );
        let called = stdio
            .request(
                "tools/call",
                json!({"name":name,"arguments":{"inputs":request}}),
            )
            .await;
        assert_eq!(called["result"]["isError"], true, "{called}");
        denial(&called["result"]["structuredContent"], reason);
        let called = rpc_body(rpc(json!({"jsonrpc":"2.0","id":3+index,"method":"tools/call","params":{"name":name,"arguments":{"inputs":request}}}), Some(&session)).send().await.unwrap()).await;
        assert_eq!(called["result"]["isError"], true, "{called}");
        denial(&called["result"]["structuredContent"], reason);
        if reason == "input_invalid" {
            assert!(
                backend.credential_observations.lock().unwrap().is_empty(),
                "ambiguous null or a missing custom value must not perform a scope lookup"
            );
        } else {
            assert_credential_observations(&backend, &[("issue_metadata", "jira-lookup-token"); 4]);
        }
        assert!(backend.updated_issues.lock().unwrap().is_empty());
    }
    // Clearing the standard assignee requires an explicit operation. The
    // custom value may still be explicitly null because the member is required.
    for (index, clear) in [false, true].into_iter().enumerate() {
        let mut request = inputs(Value::Null);
        let changed_fields: &[&str] = if clear {
            request["clearFields"] = json!(["assigneeAccountId"]);
            &["assignee", FIELD]
        } else {
            &[FIELD]
        };
        let called = stdio
            .request(
                "tools/call",
                json!({"name":name,"arguments":{"inputs":request}}),
            )
            .await;
        assert_eq!(called["result"]["isError"], false, "{called}");
        acknowledgement(&called["result"]["structuredContent"], changed_fields);
        let called = rpc_body(
            rpc(
                json!({
                    "jsonrpc":"2.0","id":6+index,"method":"tools/call",
                    "params":{"name":name,"arguments":{"inputs":request}},
                }),
                Some(&session),
            )
            .send()
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(called["result"]["isError"], false, "{called}");
        acknowledgement(&called["result"]["structuredContent"], changed_fields);
    }
    {
        let writes = backend.updated_issues.lock().unwrap();
        assert_eq!(writes.len(), 4);
        for (index, (id, request)) in writes.iter().enumerate() {
            assert_eq!(id, ISSUE_ID);
            assert_eq!(request.additional_fields[FIELD], Value::Null);
            assert_eq!(
                request.additional_fields.get("assignee"),
                (index >= 2).then_some(&Value::Null)
            );
        }
    }
    let audit = broker.audit().unwrap().text();
    assert!(audit.contains("body_size_denied"));
    assert!(audit.contains("input_invalid"));
    assert!(!audit.contains(PRIVATE));
    stdio.finish().await;
    assert!(
        client
            .delete(&endpoint)
            .bearer_auth("agent-token")
            .header("mcp-session-id", &session)
            .header("mcp-protocol-version", "2025-11-25")
            .send()
            .await
            .unwrap()
            .status()
            .is_success()
    );
    stop(broker).await;
}

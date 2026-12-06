//! Verify the typed update command lowers an explicit edit to one Broker call.
//! Synthetic Broker responses isolate CLI lowering from provider validation.
use serde_json::{Value, json};
use std::path::Path;
use std::process::Command;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

fn command(directory: &Path, broker: &MockServer) -> Command {
    let config = directory.join("client.toml");
    std::fs::write(&config, "").unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_agent-access"));
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("AGENT_ACCESS_") {
            command.env_remove(key);
        }
    }
    command
        .arg("--config")
        .arg(config)
        .args(["--url", &broker.uri(), "--no-token"]);
    command
}

fn catalog() -> Value {
    json!({
        "version":"agent-access.catalog.v3", "identity":{}, "routes":[],
        "send":{"version":"agent-access.send.v2","catalogRequired":true},
        "services":[{
            "service":"jira", "displayName":"Jira", "surface":"invoke", "scopedMcpReady":true,
            "scopeTypes":[], "actions":[{
                "action":"issue.update", "scopedMcpName":"issue.update",
                "readOnly":false, "description":"Update Jira issue fields",
                "requiredScopeTypes":[], "credentialModes":[],
                "inputSchema":{"type":"object"}, "io":{"type":"json"},
                "responseKind":"response_envelope", "exitPolicy":"invoke_decision",
                "outputContentFormats":[]
            }]
        }]
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn typed_jira_update_sends_mixed_edits_through_one_invocation() {
    let custom_fields = json!([
        {"fieldId": "customfield_12345", "value": null},
        {"fieldId": "customfield_12346", "value": "http://example.com/report/#/issues/123"},
        {"fieldId": "customfield_12347", "value": "{\"id\": \"10002\"}"},
        {"fieldId": "customfield_12348", "value": [false, 12.5, {"id": "10002"}]},
    ]);
    let broker = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/spec/catalog"))
        .respond_with(ResponseTemplate::new(200).set_body_json(catalog()))
        .expect(1)
        .mount(&broker)
        .await;
    let response = json!({
        "agentRequestId":"agent-test", "brokerRequestId":"broker-test",
        "decision":"allow", "result":{
            "operation":"issue.update",
            "issue":{"id":"10001","key":"PROJ-123","project":"PROJ","webUrl":"https://example.atlassian.net/browse/PROJ-123"},
            "changedFields":["priority","labels","assignee","versions","fixVersions","customfield_12345","customfield_12346","customfield_12347","customfield_12348"],
            "notifyUsers":null,
        }
    });
    Mock::given(method("POST"))
        .and(path("/v1/invoke/jira/issue.update"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&response))
        .expect(1)
        .mount(&broker)
        .await;
    let directory = tempfile::tempdir().unwrap();
    let fields_file = directory.path().join("custom-fields.json");
    std::fs::write(&fields_file, custom_fields.to_string()).unwrap();
    let destination = directory.path().join("result.json");
    let output = command(directory.path(), &broker)
        .args([
            "jira",
            "issue",
            "update",
            "--issue-url",
            "https://example.atlassian.net/browse/PROJ-123",
            "--expected-issue-id",
            "10001",
            "--priority-id",
            "2",
            "--clear-assignee",
            "--clear-fix-versions",
            "--add-label",
            "triage",
            "--remove-label",
            "obsolete",
            "--affected-version-id",
            "17",
            "--affected-version-id",
            "19",
            "--custom-fields-file",
        ])
        .arg(&fields_file)
        .arg("--output")
        .arg(&destination)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let requests = broker.received_requests().await.unwrap();
    let request = requests
        .iter()
        .find(|request| request.method == "POST")
        .unwrap();
    let body: Value = serde_json::from_slice(&request.body).unwrap();
    assert_eq!(
        body["inputs"],
        json!({
            "url": "https://example.atlassian.net/browse/PROJ-123",
            "expectedIssueId": "10001",
            "priorityId": "2",
            "clearFields": ["assigneeAccountId", "fixVersionIds"],
            "labelChanges": {"add": ["triage"], "remove": ["obsolete"]},
            "affectedVersionIds": ["17", "19"],
            "customFields": custom_fields,
        })
    );
    let receipt: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(receipt["operationStatus"], "succeeded");
    assert_eq!(receipt["output"]["status"], "succeeded");
    let stored: Value = serde_json::from_slice(&std::fs::read(destination).unwrap()).unwrap();
    assert_eq!(stored, response);
    broker.verify().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn typed_jira_update_validates_and_bounds_custom_fields_file_before_network() {
    let broker = MockServer::start().await;
    let directory = tempfile::tempdir().unwrap();
    let fields_file = directory.path().join("custom-fields.json");
    for (contents, detail) in [
        (
            r#"{"secret":"test"}"#.to_string(),
            "must contain a valid JSON array",
        ),
        (
            "[".repeat(1024 * 1024 + 1),
            "exceeds the CLI safety limit of 1048576 bytes",
        ),
    ] {
        std::fs::write(&fields_file, contents).unwrap();
        let output = command(directory.path(), &broker)
            .args([
                "jira",
                "issue",
                "update",
                "PROJ-123",
                "--custom-fields-file",
            ])
            .arg(&fields_file)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(3));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(detail), "{stderr}");
        assert!(!stderr.contains("secret"));
    }
    assert!(broker.received_requests().await.unwrap().is_empty());
}

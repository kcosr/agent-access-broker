//! Broker projection and transport checks for the separately granted trace read.
use super::*;
use provider_actions::{HttpMcp, assert_projections, command, configure_bearer_mcp, run, send};
use serde_json::{Value, json};

const READ: &str = "job.trace.read";
const DOWNLOAD: &str = "job.trace.download";
pub(super) const TAIL: &str = "synthetic CI trace detail\n";

async fn start(action: &str) -> (RunningBroker, Arc<StubGitlabBackend>) {
    let backend = stub_backend();
    let application = IsolatedBroker::new(
        agent_access_broker::composition().unwrap(),
        agent_access_broker::build_identity(),
    )
    .unwrap();
    let mut document = gitlab_per_user_document();
    document.grants[0].actions = vec![action.into()];
    let mut config: toml::Value =
        toml::from_str(&document.render(application.directory())).unwrap();
    configure_bearer_mcp(&application, &mut config);
    let broker = application
        .config_document(toml::to_string(&config).unwrap())
        .provider_fixture(
            "gitlab",
            ProviderFixture::instance(gitlab_service(document.provider, backend.clone())),
        )
        .start()
        .await
        .unwrap();
    (broker, backend)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn provider_trace_read_has_one_grant_and_matches_across_transports() {
    let (broker, backend) = start(READ).await;
    let spec = assert_projections(&broker, "gitlab", READ, true, &["/result/text"]);
    assert_eq!(spec["lookupRequired"], true);
    assert_eq!(spec["requiredScopeTypes"], json!(["repository"]));

    let inputs = json!({"project":"sip/service","jobId":9001,"maxBytes":1024});
    let typed = run(
        &broker,
        &[
            "gitlab",
            "job",
            "trace-read",
            "sip/service",
            "9001",
            "--max-bytes",
            "1024",
        ],
    );
    assert_eq!(typed["decision"], "allow", "{typed}");
    let expected = json!({
        "project":"sip/service",
        "projectId":42,
        "jobId":9001,
        "pipelineId":321,
        "jobStatus":"failed",
        "text":TAIL,
        "sourceStart":0,
        "sourceEnd":TAIL.len(),
        "scannedBytes":TAIL.len(),
        "leadingTextOmitted":false,
        "pendingUtf8Bytes":0,
        "reachedEnd":true,
    });
    assert_eq!(typed["result"], expected);
    assert_eq!(send(&broker, "gitlab", READ, &inputs)["result"], expected);

    let mut stdio = list_mcp::StdioMcp::start(command(&broker));
    stdio
        .request(
            "initialize",
            json!({
                "protocolVersion":"2025-11-25", "capabilities":{},
                "clientInfo":{"name":"trace-read-smoke","version":"1"}
            }),
        )
        .await;
    stdio.notify("notifications/initialized", json!({}));
    let listed = stdio.request("tools/list", json!({})).await;
    let tools = listed["result"]["tools"].as_array().unwrap();
    assert!(
        tools
            .iter()
            .all(|tool| tool["name"] != "gitlab_job_trace_download")
    );
    let read = tools
        .iter()
        .find(|tool| tool["name"] == "gitlab_job_trace_read")
        .unwrap();
    assert_eq!(
        read["_meta"]["agent-access/sensitive-output-pointers"],
        json!(["/result/text"])
    );
    let response = stdio
        .request(
            "tools/call",
            json!({"name":read["name"],"arguments":{"inputs":inputs}}),
        )
        .await;
    assert_eq!(response["result"]["structuredContent"]["result"], expected);
    stdio.finish().await;

    for include_text_copy in [true, false] {
        let http = HttpMcp::start(&broker, "gitlab", "agent-token", include_text_copy).await;
        let listed = http.list().await;
        let tools = listed["result"]["tools"].as_array().unwrap();
        assert!(tools.iter().all(|tool| tool["name"] != DOWNLOAD));
        let read = tools.iter().find(|tool| tool["name"] == READ).unwrap();
        assert_eq!(
            read["_meta"]["agent-access/sensitive-output-pointers"],
            json!(["/result/text"])
        );
        let result = http.call(read, json!({"inputs":inputs})).await;
        assert_eq!(result["isError"], false, "{result}");
        assert_eq!(result["structuredContent"]["result"], expected);
        if include_text_copy {
            let text = result["content"][0]["text"].as_str().unwrap();
            let text: Value = serde_json::from_str(text).unwrap();
            assert_eq!(text, result["structuredContent"]);
        }
        let outside = http
            .call(
                read,
                json!({"inputs":{
                    "project":"secret/service","jobId":9001,"maxBytes":1024
                }}),
            )
            .await;
        assert_eq!(outside["isError"], true, "{outside}");
        assert_eq!(outside["structuredContent"]["decision"], "deny");

        let oversized = http
            .call(
                read,
                json!({"inputs":{
                    "project":"sip/service","jobId":9006,"maxBytes":1024
                }}),
            )
            .await;
        assert_eq!(oversized["isError"], true, "{oversized}");
        let denied = &oversized["structuredContent"];
        assert_eq!(denied["reasonCode"], "gitlab_job_trace_scan_exceeded");
        assert_eq!(denied["result"]["scannedBytes"], 0);
        assert_eq!(denied["result"]["reachedEnd"], false);
        assert!(denied["result"].get("text").is_none());
        http.close().await;
    }
    assert_eq!(backend_operation_count(&backend, "job_trace_read"), 5);
    assert!(
        backend.credential_observations.lock().unwrap().iter()
            .filter(|observation| observation.operation == "job_trace_read")
            .all(|observation| observation.credential == bearer_credential("gitlab-per-user-token"))
    );

    let output = broker.directory().join("not-granted.txt");
    let refused = command(&broker)
        .args(["gitlab", "job", "trace", "sip/service", "9001", "--output"])
        .arg(&output)
        .output()
        .unwrap();
    assert!(!refused.status.success());
    assert!(!output.exists());
    assert_eq!(backend_operation_count(&backend, "job_trace"), 0);
    let audit = broker.audit().unwrap();
    assert!(audit.records().iter().any(|record| record["action"] == READ
        && record["brokerRequestId"] == typed["brokerRequestId"]
        && record["objectIds"]["job"] == "sip/service:job/9001"));
    assert!(!audit.text().contains(TAIL.trim_end()));
    stop(broker).await;

    let (raw, backend) = start(DOWNLOAD).await;
    let output = raw.directory().join("trace.txt");
    run(
        &raw,
        &[
            "gitlab",
            "job",
            "trace",
            "sip/service",
            "9001",
            "--output",
            output.to_str().unwrap(),
        ],
    );
    assert_eq!(std::fs::read(output).unwrap(), b"job trace contents");
    let denied = reqwest::Client::new()
        .post(format!("{}/v1/invoke/gitlab/{READ}", raw.public_url()))
        .bearer_auth("agent-token")
        .header(agent_access_provider::REQUEST_ID_HEADER, "trace-raw-only")
        .json(&json!({"inputs":inputs}))
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), reqwest::StatusCode::FORBIDDEN);
    let denied: Value = denied.json().await.unwrap();
    assert_eq!(denied["decision"], "deny", "{denied}");
    assert_eq!(backend_operation_count(&backend, "job_trace_read"), 0);
    stop(raw).await;
}

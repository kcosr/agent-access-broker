//! Exercise the stdio subprocess on the HTTP boundary. A scoped tool's public
//! name deliberately differs from the action ID used on the invocation route.
use super::*;
use agent_access_core::{ApiCatalog, mcp::StdioAction};
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{body_json, method, path, query_param},
};

fn source() -> Value {
    let mut catalog = serde_json::to_value(agent_access_core::empty_catalog(json!({}))).unwrap();
    catalog["services"] = json!([{
        "service":"fake","displayName":"Fake","surface":"invoke","scopedMcpReady":true,
        "scopeTypes":[],"actions":[{
            "action":"item.read","scopedMcpName":"viewItem","description":"Read item","readOnly":true,
            "requiredScopeTypes":[],"credentialModes":[],"inputSchema":{"type":"object"},
            "io":{"type":"json"},"responseKind":"response_envelope","exitPolicy":"invoke_decision",
            "resultSchemas":{"success":{"type":"object","properties":{"value":{"type":"string"}}}}
        }]
    }]);
    catalog
}

async fn start(server: &MockServer, service: Option<&str>) -> (tempfile::TempDir, McpProcess) {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("client.toml");
    std::fs::write(
        &config,
        format!(
            "[service]\nurl={:?}\n[identity]\ndisabled=true\n",
            server.uri()
        ),
    )
    .unwrap();
    let mut process = McpProcess::start_view(&config, service);
    process.initialize().await;
    (dir, process)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scoped_call_without_listing_only_resolves_its_name_and_invokes_once() {
    let server = MockServer::start().await;
    let current = stdio_broker::mount(&server, source()).await;
    Mock::given(method("POST"))
        .and(path("/v1/invoke/fake/item.read"))
        .and(body_json(json!({"inputs":{"message":"from-file"}})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "agentRequestId":"a","brokerRequestId":"b","decision":"allow",
            "service":"fake","action":"item.read","resourceScopes":{},"result":{"value":"accepted"}
        })))
        .expect(1)
        .mount(&server)
        .await;
    let (dir, mut process) = start(&server, Some("fake")).await;
    let input = dir.path().join("request.json");
    std::fs::write(&input, r#"{"message":"from-file"}"#).unwrap();
    let call = json!({"name":"viewItem","arguments":{"requestFile":input}});
    let response = process.send_request("tools/call", call.clone()).await;
    assert_eq!(
        response["result"]["structuredContent"]["decision"], "allow",
        "{response}"
    );
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].url.path(), "/v1/spec/catalog");
    assert!(requests[0].body.is_empty());
    let mut query = requests[0]
        .url
        .query_pairs()
        .into_owned()
        .collect::<Vec<_>>();
    query.sort();
    assert_eq!(
        json!(query),
        json!([
            ["format", "stdio-v1"],
            ["name", "viewItem"],
            ["op", "resolve"],
            ["outputSchemas", "on"],
            ["service", "fake"]
        ])
    );
    assert_eq!(requests[1].url.path(), "/v1/invoke/fake/item.read");

    // Capture the advertised schema on this same connection before changing
    // the fixture. A second call must resolve again even after a listing.
    process.request("tools/list", json!({})).await;
    process.tools.check_call("viewItem", &response);
    current.lock().unwrap()["services"][0]["actions"][0]["scopedMcpName"] = json!("renamed");
    let gone = process.request("tools/call", call).await;
    assert_eq!(gone["error"]["code"], -32602, "{gone}");
    assert_eq!(server.received_requests().await.unwrap().len(), 4);
    process.finish().await;
    server.verify().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn incompatible_broker_never_falls_back_to_fetching_a_catalog() {
    for reply in [
        ResponseTemplate::new(400).set_body_json(json!({
            "agentRequestId":"a","brokerRequestId":"b","decision":"deny",
            "reasonCode":"input_invalid","error":{"message":"format must be json"}
        })),
        ResponseTemplate::new(200).set_body_json(source()),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/spec/catalog"))
            .and(query_param("op", "list"))
            .and(query_param("format", "stdio-v1"))
            .respond_with(reply)
            .expect(1)
            .mount(&server)
            .await;
        let (_dir, mut process) = start(&server, None).await;
        let rejected = process.request("tools/list", json!({})).await;
        assert_eq!(rejected["error"]["code"], -32603, "{rejected}");
        assert!(
            rejected["error"]["message"]
                .as_str()
                .unwrap()
                .contains("upgrade the Broker"),
            "{rejected}"
        );
        process.finish().await;
        server.verify().await;
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resolve_rejects_mismatched_view_name_or_target_before_reading_files() {
    let server = MockServer::start().await;
    stdio_broker::mount(&server, source()).await;
    let (dir, mut process) = start(&server, Some("fake")).await;
    process.request("tools/list", json!({})).await;
    let catalog: ApiCatalog = serde_json::from_value(source()).unwrap();
    let spec = &catalog.services[0].actions[0];
    for (scope, name, service) in [
        ("other", "viewItem", "fake"),
        ("fake", "wrongName", "fake"),
        ("fake", "viewItem", "other"),
    ] {
        server.reset().await;
        Mock::given(method("GET"))
            .and(path("/v1/spec/catalog"))
            .and(query_param("op", "resolve"))
            .and(query_param("format", "stdio-v1"))
            .and(query_param("name", "viewItem"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "format":"stdio-v1","service":scope,"result":{"op":"resolve","name":name,
                    "target":{"action":StdioAction::new(service, spec)}}
            })))
            .expect(1)
            .mount(&server)
            .await;
        let rejected = process
            .request(
                "tools/call",
                json!({
                    "name":"viewItem","arguments":{"requestFile":dir.path().join("missing.json")}
                }),
            )
            .await;
        assert_eq!(rejected["result"]["isError"], true, "{rejected}");
        assert_eq!(
            rejected["result"]["structuredContent"]["error"]["message"],
            "invalid broker stdio-v1 response",
            "{rejected}"
        );
        server.verify().await;
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }
    process.finish().await;
}

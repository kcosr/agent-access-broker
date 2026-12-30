//! Production Broker, Confluence HTTP adapter and CLI/MCP against a synthetic
//! mixed tree. These tests establish transport enforcement, not live Cloud shapes.
use super::search_access::{self as access, GrantShape, Tokens};
use super::*;
use crate::managed_fixture::ManagedBroker;
use serde_json::{Value, json};
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path_regex},
};

const CLOUD: &str = "11111111-2222-4333-8444-555555555555";
const PREFIX: &str = "/ex/confluence/11111111-2222-4333-8444-555555555555/wiki";
const FOLDER: &str = "https://example.atlassian.net/wiki/content/folder/10";
const ACTIONS: &[&str] = &[
    "page.view",
    "page.update",
    "page.create",
    "attachment.download",
    "attachment.list",
    "search",
];

async fn start(server: &MockServer, grant_folder: bool) -> (RunningBroker, Tokens) {
    start_with_content_resource(server, grant_folder, "subtree", FOLDER, |_| {}).await
}

async fn start_with_content_resource(
    server: &MockServer,
    grant_content: bool,
    selector_kind: &str,
    selector_value: &str,
    configure_grants: impl FnOnce(&mut Vec<toml::Value>),
) -> (RunningBroker, Tokens) {
    let application = IsolatedBroker::new(
        agent_access_broker::composition().unwrap(),
        agent_access_broker::build_identity(),
    )
    .unwrap();
    let mut document: toml::Value =
        toml::from_str(&confluence_document(application.directory(), ACTIONS)).unwrap();
    let lookup = document["credentials"]["lookup"].clone();
    let (pg, tokens) = access::configure(
        &application,
        &mut document,
        "confluence",
        "confluence_space",
        ["ENG", "OPS"],
        ACTIONS,
        GrantShape::Finite,
    )
    .await;
    // The issued tokens retain live resource references. Change the first
    // reference into a folder ceiling, while the grant can remain space-wide.
    document["policy"]["resources"][0]["resource_type"] = "confluence_content".into();
    document["policy"]["resources"][0]["selector"] =
        toml::Value::try_from(json!({"kind":selector_kind,"value":selector_value})).unwrap();
    document["policy"]["resources"][1]["selector"] =
        toml::Value::try_from(json!({"kind":"exact","value":"ENG"})).unwrap();
    document["policy"]["grants"][0]["resources"] = toml::Value::try_from(
        json!({"resource_ids":[if grant_content { "first" } else { "second" }]}),
    )
    .unwrap();
    configure_grants(document["policy"]["grants"].as_array_mut().unwrap());
    document["credentials"]
        .as_table_mut()
        .unwrap()
        .insert("lookup".into(), lookup);
    document["providers"]["confluence"]
        .as_table_mut()
        .unwrap()
        .insert("cloud_id".into(), CLOUD.into());
    document["providers"]["confluence"]["allowed_upstream_hosts"] =
        toml::Value::try_from(vec!["https://api.atlassian.com/ex/confluence/**"]).unwrap();
    for kind in ["lookup", "service"] {
        document["credentials"][kind]["confluence"]
            .as_table_mut()
            .unwrap()
            .insert("profile".into(), "atlassian-scoped-api-token".into());
    }
    document.as_table_mut().unwrap().insert(
        "mcp".into(),
        toml::Value::try_from(
            json!({"enabled":true,"public_url":format!("{}/mcp",application.public_url())}),
        )
        .unwrap(),
    );
    let mut config: ConfluenceProviderConfig = document["providers"]["confluence"]
        .clone()
        .try_into()
        .unwrap();
    config
        .allowed_upstream_hosts
        .push(format!("{}/**", server.uri()));
    let gateway = server.uri();
    let broker = application
        .managed_document(&pg, toml::to_string(&document).unwrap())
        .provider_fixture(
            "confluence",
            ProviderFixture::factory(move |context| {
                agent_access_confluence::test_support::provider_with_gateway(
                    config.clone(),
                    context.build_context(),
                    &gateway,
                )
                .unwrap()
            }),
        )
        .start()
        .await
        .unwrap();
    (broker, tokens)
}

#[derive(Default)]
struct Upstream {
    versions: BTreeMap<String, u64>,
    writes: Vec<Value>,
    creations: Vec<Value>,
    corrupt_creation_parent: bool,
    move_root_for_execution: bool,
    hide_root_for_execution: bool,
    update_conflict: bool,
    owner_parent: Option<&'static str>,
    attachment_pages: Vec<(String, bool)>,
}

impl Upstream {
    fn node(&self, id: &str) -> Value {
        let mut value = node(id, *self.versions.get(id).unwrap_or(&1));
        if id == "103"
            && let Some(parent) = self.owner_parent
        {
            value["parentId"] = json!(parent);
            value["parentType"] = json!("folder");
        }
        value
    }
}

fn node(id: &str, version: u64) -> Value {
    let (kind, parent_id, parent_type) = match id {
        "10" | "20" => ("folder", Value::Null, Value::Null),
        "101" => ("page", json!("10"), json!("folder")),
        "102" => ("page", json!("20"), json!("folder")),
        "103" => ("page", json!("101"), json!("page")),
        _ => panic!("unknown synthetic node"),
    };
    json!({"id":id,"type":kind,"spaceId":"1","status":"current","title":"Runbook",
        "parentId":parent_id,"parentType":parent_type,"version":{"number":version}})
}

async fn mount(server: &MockServer) -> Arc<Mutex<Upstream>> {
    let state = Arc::new(Mutex::new(Upstream::default()));
    let served = state.clone();
    let service_auth = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("service@example.com:confluence-token")
    );
    // CQL search, attachment uploads and binary downloads still use v1.
    Mock::given(method("GET"))
        .and(path_regex(format!(
            "^{PREFIX}/rest/api/content/[0-9]+(/child/attachment)?$"
        )))
        .respond_with(ResponseTemplate::new(410))
        .with_priority(1)
        .expect(0)
        .mount(server)
        .await;
    Mock::given(path_regex(format!("^{PREFIX}/")))
        .respond_with(move |request: &wiremock::Request| {
            let mut state = served.lock().unwrap();
            let path = request.url.path().strip_prefix(PREFIX).unwrap();
            let execution = request
                .headers
                .get("authorization")
                .and_then(|value| value.to_str().ok())
                == Some(service_auth.as_str());
            if request.method == "GET" {
                if path == "/api/v2/spaces" {
                    assert!(
                        request
                            .url
                            .query_pairs()
                            .any(|(key, value)| key == "keys" && value == "ENG")
                    );
                    return ResponseTemplate::new(200).set_body_json(json!({"results":[
                        {"id":"1","key":"ENG","status":"current","homepageId":"101"}
                    ]}));
                }
                if path == "/api/v2/spaces/1" {
                    return ResponseTemplate::new(200).set_body_json(
                        json!({"id":"1","key":"ENG","status":"current","homepageId":"101"}),
                    );
                }
                if path == "/api/v2/pages" {
                    let id = request
                        .url
                        .query_pairs()
                        .find(|(key, _)| key == "id")
                        .unwrap()
                        .1
                        .into_owned();
                    let value = state.node(&id);
                    return ResponseTemplate::new(200).set_body_json(json!({"results":[value]}));
                }
                if path == "/rest/api/content/search" {
                    let results = ["101", "102"].map(|id| {
                        let mut value = state.node(id);
                        value["space"] = json!({"id":"1","key":"ENG"});
                        value
                    });
                    return ResponseTemplate::new(200).set_body_json(json!({"results":results}));
                }
                if path == "/rest/api/content/103/child/attachment/att202/download" {
                    assert!(execution);
                    return ResponseTemplate::new(302).insert_header(
                        "Location", format!("{PREFIX}/download/attachments/103/continued.txt"),
                    );
                }
                if path == "/download/attachments/103/continued.txt" {
                    assert!(execution);
                    return ResponseTemplate::new(200).set_body_string("linked bytes");
                }
                if let Some(id) = path
                    .strip_prefix("/api/v2/pages/")
                    .and_then(|path| path.strip_suffix("/attachments"))
                {
                    let query = request.url.query_pairs().collect::<BTreeMap<_, _>>();
                    assert_eq!(query["status"], "current");
                    assert!(!query.contains_key("start"));
                    assert!(!query.contains_key("expand"));
                    let continued = query.get("cursor").is_some_and(|cursor| cursor == "next+token=");
                    state.attachment_pages.push((id.to_string(), continued));
                    let mut value = json!({"results":[{
                        "id":if continued {"att202"} else {"att201"},
                        "title":if continued {"continued.txt"} else {"first.txt"},
                        "pageId":id,"status":"current","mediaType":"text/plain","fileSize":12
                    }]});
                    if !continued {
                        value["_links"] = json!({"next":format!(
                            "/wiki/api/v2/pages/{id}/attachments?status=current&limit={}&cursor=next%2Btoken%3D",
                            query["limit"]
                        )});
                    }
                    return ResponseTemplate::new(200).set_body_json(value);
                }
                for prefix in ["/api/v2/pages/", "/api/v2/folders/"] {
                    if let Some(id) = path.strip_prefix(prefix) {
                        if !["10", "20", "101", "102", "103"].contains(&id) {
                            return ResponseTemplate::new(404);
                        }
                        if id == "10" && execution && state.hide_root_for_execution {
                            return ResponseTemplate::new(403);
                        }
                        let mut value = state.node(id);
                        if id == "10" && execution && state.move_root_for_execution {
                            value["parentId"] = json!("20");
                            value["parentType"] = json!("folder");
                        }
                        let query = request.url.query_pairs().collect::<BTreeMap<_, _>>();
                        if let Some(format) = query.get("body-format") {
                            assert_eq!(prefix, "/api/v2/pages/");
                            assert_eq!(query["status"], "current");
                            assert!(execution);
                            let format = format.as_ref();
                            let body = match format {
                                "atlas_doc_format" => json!({
                                    "type":"doc","version":1,"content":[
                                        {"type":"paragraph","content":[{"type":"text","text":"Allowed body"}]}
                                    ]
                                }).to_string(),
                                "storage" => "<p>Allowed storage body</p>".to_string(),
                                other => panic!("unexpected page format {other}"),
                            };
                            value["body"] = json!({(format):{"representation":format,"value":body}});
                        }
                        return ResponseTemplate::new(200).set_body_json(value);
                    }
                }
            }
            if request.method == "POST" && path == "/api/v2/pages" {
                assert!(
                    request
                        .url
                        .query_pairs()
                        .any(|(key, value)| key == "root-level" && value == "false")
                );
                let body: Value = serde_json::from_slice(&request.body).unwrap();
                let id = (201 + state.creations.len()).to_string();
                let value = json!({"id":id,"type":"page","spaceId":body["spaceId"],
                    "status":"current","title":body["title"],"parentId":body["parentId"],
                    "parentType":if state.corrupt_creation_parent {"page"} else {"folder"},
                    "version":{"number":1},"body":{"storage":body["body"]}});
                state.creations.push(body);
                return ResponseTemplate::new(201).set_body_json(value);
            }
            if request.method == "PUT" && path.starts_with("/api/v2/pages/") {
                let body: Value = serde_json::from_slice(&request.body).unwrap();
                if state.update_conflict {
                    return ResponseTemplate::new(409).set_body_json(json!({
                        "message":"synthetic approval required"
                    }));
                }
                let id = body["id"].as_str().unwrap();
                let version = body["version"]["number"].as_u64().unwrap();
                state.versions.insert(id.into(), version);
                let mut value = node(id, version);
                value["title"] = body["title"].clone();
                state.writes.push(body);
                return ResponseTemplate::new(200).set_body_json(value);
            }
            ResponseTemplate::new(404)
        })
        .mount(server)
        .await;
    state
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn content_folder_creation_preserves_typed_parent_across_cli_invoke_send_and_receipts() {
    let server = MockServer::start().await;
    let state = mount(&server).await;
    let (broker, tokens) = start(&server, true).await;
    let parent = json!({"kind":"folder","id":"10"});
    let content = "<p>folder creation private content</p>";
    let body_path = broker.directory().join("folder-create.html");
    std::fs::write(&body_path, content).unwrap();
    let inputs = json!({"space":"ENG","title":"Folder child","parent":parent,
        "contentFormat":"storage","content":content});
    let send_path = broker.directory().join("folder-create.send.json");
    std::fs::write(
        &send_path,
        json!({"version":"agent-access.send.v2","kind":"invoke",
        "service":"confluence","action":"page.create","inputs":inputs})
        .to_string(),
    )
    .unwrap();
    for unreadable in [false, true] {
        state.lock().unwrap().corrupt_creation_parent = unreadable;
        let expected_success = !unreadable;
        let responses = [
            access::run(
                &broker,
                &tokens.narrowed,
                &[
                    "confluence",
                    "page",
                    "create",
                    "--space",
                    "ENG",
                    "--title",
                    "Folder child",
                    "--parent-kind",
                    "folder",
                    "--parent-id",
                    "10",
                    "--content-format",
                    "storage",
                    "--content-file",
                    body_path.to_str().unwrap(),
                ],
                expected_success,
            ),
            access::invoke(
                &broker,
                &tokens.narrowed,
                "confluence.page.create",
                &inputs,
                expected_success,
            ),
            access::run(
                &broker,
                &tokens.narrowed,
                &["send", "--request-file", send_path.to_str().unwrap()],
                expected_success,
            ),
        ];
        for (index, response) in responses.into_iter().enumerate() {
            assert!(!response.to_string().contains("parentPageId"), "{response}");
            assert!(!response.to_string().contains(content), "{response}");
            if unreadable {
                assert_eq!(
                    response["result"]["mutationStatus"], "applied_unverified",
                    "{response}"
                );
                assert_eq!(response["result"]["retrySafe"], false);
                assert_eq!(response["result"]["verificationStage"], "mutation_response");
                assert_eq!(
                    response["result"]["safeLocators"],
                    json!({"space":"ENG","parent":parent})
                );
            } else {
                assert_eq!(response["decision"], "allow", "{response}");
                assert_eq!(response["result"]["pageId"], (201 + index).to_string());
                assert_eq!(response["result"]["parent"], parent);
                assert_eq!(response["result"]["placement"], "requested_parent");
            }
        }
    }
    {
        let state = state.lock().unwrap();
        assert_eq!(
            state.creations.len(),
            6,
            "each requested mutation is sent exactly once, including accepted unreadable responses"
        );
        for body in &state.creations {
            assert_eq!(body["parentId"], "10");
            assert_eq!(body["spaceId"], "1");
            assert_eq!(body["status"], "current");
            assert_eq!(body["body"]["value"], content);
            assert_eq!(
                body.as_object()
                    .unwrap()
                    .keys()
                    .map(String::as_str)
                    .collect::<std::collections::BTreeSet<_>>(),
                ["body", "parentId", "spaceId", "status", "title"]
                    .into_iter()
                    .collect()
            );
        }
    }
    let audit = broker.audit().unwrap();
    let records = audit.require_action("confluence", "page.create");
    assert_eq!(records.len(), 6);
    for (index, record) in records.iter().enumerate() {
        assert!(
            record["auditInputs"]
                .as_array()
                .unwrap()
                .iter()
                .any(|input| input["input"] == "parent" && input["value"] == parent),
            "{record}"
        );
        assert!(!record.to_string().contains("parentPageId"), "{record}");
        if index < 3 {
            assert_eq!(record["objectIds"]["parent"], parent);
            assert_eq!(record["providerAudit"]["parent"], parent);
        }
    }
    assert!(!audit.text().contains(content));
    stop(broker).await;
}

fn allowed(value: &Value, id: &str) {
    assert_eq!(value["decision"], "allow", "{value}");
    assert_eq!(value["result"]["id"], id, "{value}");
    assert_eq!(
        value["result"]["body"],
        json!({"format":"markdown","value":"Allowed body"})
    );
}

fn allowed_search(value: &Value) {
    assert_eq!(value["decision"], "allow", "{value}");
    let pages = value["result"]["pages"].as_array().unwrap();
    assert_eq!(pages.len(), 1, "{value}");
    assert_eq!(pages[0]["id"], "101", "{value}");
    assert!(value["result"]["nextPageToken"].is_null(), "{value}");
    assert_eq!(value["result"]["scanStatus"], "exhausted", "{value}");
    assert!(!value.to_string().contains("/pages/102"));
}

fn denied(value: &Value) {
    assert_eq!(value["decision"], "deny", "{value}");
    assert!(value.get("result").is_none(), "{value}");
    assert!(
        value["resourceScopes"]
            .as_object()
            .is_none_or(|scopes| scopes.is_empty()),
        "{value}"
    );
    assert!(!value.to_string().contains("Allowed body"));
}

async fn rpc_body(response: reqwest::Response) -> Value {
    assert!(response.status().is_success());
    let text = response.text().await.unwrap();
    if text.trim_start().starts_with('{') {
        return serde_json::from_str(&text).unwrap();
    }
    text.lines()
        .filter_map(|line| line.strip_prefix("data:"))
        .filter_map(|line| serde_json::from_str::<Value>(line.trim()).ok())
        .find(|v| v.get("id").is_some())
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subtree_and_lower_all_spaces_search_release_siblings_without_lineage_reads() {
    let server = MockServer::start().await;
    mount(&server).await;
    let (broker, tokens) =
        start_with_content_resource(&server, true, "subtree", FOLDER, |grants| {
            let mut all = grants[0].clone();
            all.as_table_mut()
                .unwrap()
                .insert("priority".into(), (-1).into());
            all["actions"] = toml::Value::try_from(["search"]).unwrap();
            all["resources"] = toml::Value::try_from(json!({"resource_ids":["all"]})).unwrap();
            grants.push(all);
        })
        .await;

    let value = access::http(
        &broker,
        &tokens.unrestricted,
        "confluence",
        "search",
        &json!({"query":{"type":"text","value":"Runbook"}}),
    )
    .await;
    assert_eq!(value["decision"], "allow", "{value}");
    let pages = value["result"]["pages"].as_array().unwrap();
    assert_eq!(
        pages
            .iter()
            .map(|page| page["id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["101", "102"]
    );
    let requests = server.received_requests().await.unwrap();
    assert_eq!(
        requests.len(),
        1,
        "the all-spaces grant makes ancestry irrelevant"
    );
    assert!(requests[0].url.path().ends_with("/rest/api/content/search"));
    let cql = requests[0]
        .url
        .query_pairs()
        .find(|(key, _)| key == "cql")
        .unwrap()
        .1;
    assert!(!cql.contains("ancestor"), "{cql}");
    stop(broker).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn discovered_content_identity_invokes_by_id_and_is_rejected_as_a_browser_url() {
    let server = MockServer::start().await;
    mount(&server).await;
    let (broker, tokens) = start_with_content_resource(
        &server,
        true,
        "exact",
        "https://example.atlassian.net/wiki/content/page/101",
        |_| {},
    )
    .await;
    let token = &tokens.unrestricted;
    let discovery = access::run(
        &broker,
        token,
        &[
            "resource-access",
            "describe",
            "--service",
            "confluence",
            "--action",
            "page.view",
        ],
        true,
    );
    assert!(server.received_requests().await.unwrap().is_empty());
    let reference = discovery["registeredResources"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"] == "first")
        .expect("authorized exact content reference");
    assert_eq!(reference["type"], "confluence_content");
    let identity = reference["value"].as_str().unwrap();
    let id = identity
        .strip_prefix("https://example.atlassian.net/wiki/content/page/")
        .expect("typed stable page identity from discovery");
    assert_eq!(id, "101");
    allowed(
        &access::run(&broker, token, &["confluence", "page", "view", id], true),
        id,
    );
    let requests = server.received_requests().await.unwrap().len();
    assert!(
        requests > 0,
        "the successful ID invocation uses real HTTP metadata"
    );

    // Valid caller and execution credentials allow the ordinary provider parser
    // to run. Identity text is never interpreted as a browser navigation URL.
    for value in [
        access::run(
            &broker,
            token,
            &["confluence", "page", "view", "--page-url", identity],
            false,
        ),
        access::invoke(
            &broker,
            token,
            "confluence.page.view",
            &json!({"url":identity}),
            false,
        ),
        access::http(
            &broker,
            token,
            "confluence",
            "page.view",
            &json!({"url":identity}),
        )
        .await,
    ] {
        denied(&value);
        assert_eq!(value["reasonCode"], "locator_invalid", "{value}");
    }
    assert_eq!(server.received_requests().await.unwrap().len(), requests);
    let unauthenticated = reqwest::Client::new()
        .post(format!(
            "{}/v1/invoke/confluence/page.view",
            broker.public_url()
        ))
        .header(
            agent_access_provider::REQUEST_ID_HEADER,
            "identity-discovery-fixture",
        )
        .json(&json!({"inputs":{"url":identity}}))
        .send()
        .await
        .unwrap();
    assert_eq!(unauthenticated.status(), reqwest::StatusCode::UNAUTHORIZED);
    let body: Value = unauthenticated.json().await.unwrap();
    assert_eq!(body["reasonCode"], "identity_required", "{body}");
    assert_eq!(server.received_requests().await.unwrap().len(), requests);
    stop(broker).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn content_folder_ceiling_matches_cli_send_http_and_both_mcp_transports() {
    let server = MockServer::start().await;
    let state = mount(&server).await;
    let (broker, tokens) = start(&server, false).await;
    let token = &tokens.narrowed;
    // The subtree includes both a direct child and a deeper descendant, but a
    // sibling under another folder remains outside even with the broad grant.
    for id in ["101", "103"] {
        let inputs = json!({"pageId":id});
        for value in [
            access::run(&broker, token, &["confluence", "page", "view", id], true),
            access::invoke(&broker, token, "confluence.page.view", &inputs, true),
            access::send(&broker, token, "confluence", "page.view", &inputs),
            access::http(&broker, token, "confluence", "page.view", &inputs).await,
        ] {
            allowed(&value, id);
        }
    }
    denied(&access::invoke(
        &broker,
        token,
        "confluence.page.view",
        &json!({"pageId":"102"}),
        false,
    ));
    denied(
        &access::http(
            &broker,
            token,
            "confluence",
            "page.view",
            &json!({"pageId":"102"}),
        )
        .await,
    );
    let search = json!({"query":{"type":"text","value":"Runbook"}});
    // The synthetic search deliberately returns a sibling outside the indexed
    // subtree. Current metadata must remove it before any transport can release it.
    for value in [
        access::run(
            &broker,
            token,
            &["confluence", "page", "search", "--text", "Runbook"],
            true,
        ),
        access::invoke(&broker, token, "confluence.search", &search, true),
        access::send(&broker, token, "confluence", "search", &search),
        access::http(&broker, token, "confluence", "search", &search).await,
    ] {
        allowed_search(&value);
    }
    for request in server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|request| request.url.path().ends_with("/rest/api/content/search"))
    {
        let cql = request
            .url
            .query_pairs()
            .find(|(name, _)| name == "cql")
            .unwrap()
            .1;
        assert!(cql.contains("ancestor = 10"), "{cql}");
        assert!(cql.contains("space = \"ENG\""), "{cql}");
        assert!(cql.contains("AND (title ~ \"Runbook\")"), "{cql}");
    }
    let initialize = json!({"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"content-grants","version":"1"}});
    let mut stdio = list_mcp::StdioMcp::start(access::cli(&broker, token));
    assert!(
        stdio
            .request("initialize", initialize.clone())
            .await
            .get("error")
            .is_none()
    );
    stdio.notify("notifications/initialized", json!({}));
    let client = reqwest::Client::new();
    let endpoint = format!("{}/mcp", broker.public_url());
    let rpc = |message: Value, session: Option<&str>| {
        let mut request = client
            .post(&endpoint)
            .bearer_auth(token)
            .header("Accept", "application/json, text/event-stream")
            .json(&message);
        if let Some(session) = session {
            request = request
                .header("mcp-session-id", session)
                .header("mcp-protocol-version", "2025-11-25");
        }
        request
    };
    let response = rpc(
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":initialize}),
        None,
    )
    .send()
    .await
    .unwrap();
    let session = response.headers()["mcp-session-id"]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(rpc_body(response).await.get("error").is_none());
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
    for (index, id) in ["101", "102"].into_iter().enumerate() {
        let params = json!({"name":agent_access_core::mcp::tool_name("confluence","page.view"),"arguments":{"inputs":{"pageId":id}}});
        let local = stdio.request("tools/call", params.clone()).await;
        let remote = rpc_body(
            rpc(
                json!({"jsonrpc":"2.0","id":index+2,"method":"tools/call","params":params}),
                Some(&session),
            )
            .send()
            .await
            .unwrap(),
        )
        .await;
        for response in [local, remote] {
            if id == "101" {
                allowed(&response["result"]["structuredContent"], id);
            } else {
                denied(&response["result"]["structuredContent"]);
            }
        }
    }
    let params = json!({"name":agent_access_core::mcp::tool_name("confluence","search"),"arguments":{"inputs":search}});
    let local = stdio.request("tools/call", params.clone()).await;
    let remote = rpc_body(
        rpc(
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":params}),
            Some(&session),
        )
        .send()
        .await
        .unwrap(),
    )
    .await;
    for response in [local, remote] {
        allowed_search(&response["result"]["structuredContent"]);
    }
    stdio.finish().await;
    let writes_before = state.lock().unwrap().writes.len();
    denied(&access::http(&broker,token,"confluence","page.update",&json!({"pageId":"102","baseVersion":1,"contentFormat":"storage","content":"<p>Forbidden</p>"})).await);
    assert_eq!(
        state.lock().unwrap().writes.len(),
        writes_before,
        "outside token boundary must send no PUT"
    );
    // Ordinary discovery stays offline and reveals only the positive folder.
    let before = server.received_requests().await.unwrap().len();
    let discovery = access::run(
        &broker,
        token,
        &[
            "resource-access",
            "describe",
            "--service",
            "confluence",
            "--action",
            "page.view",
        ],
        true,
    );
    assert!(discovery.to_string().contains("location"));
    assert_eq!(server.received_requests().await.unwrap().len(), before);
    stop(broker).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn content_grant_denies_sibling_and_execution_move_or_hidden_ancestor_before_put() {
    for (moved, hidden) in [(false, false), (true, false), (false, true)] {
        let server = MockServer::start().await;
        let state = mount(&server).await;
        let (broker, tokens) = start(&server, true).await;
        let token = &tokens.unrestricted;
        denied(
            &access::http(
                &broker,
                token,
                "confluence",
                "page.view",
                &json!({"pageId":"102"}),
            )
            .await,
        );
        state.lock().unwrap().move_root_for_execution = moved;
        state.lock().unwrap().hide_root_for_execution = hidden;
        let result=access::http(&broker,token,"confluence","page.update",&json!({"pageId":"101","baseVersion":1,"contentFormat":"storage","content":"<p>Approved update</p>"})).await;
        if moved || hidden {
            assert_eq!(result["decision"], "deny", "{result}");
            assert_eq!(result["reasonCode"], "scope_unresolved", "{result}");
            assert!(result.get("result").is_none(), "{result}");
            assert_eq!(
                result["resourceScopes"],
                json!({"page_location":["https://example.atlassian.net/wiki/content/page/101"]}),
                "final denial keeps only the admitted operation location: {result}"
            );
            assert!(!result.to_string().contains("Allowed body"));
            assert!(!result.to_string().contains("/folder/20"));
            assert!(
                state.lock().unwrap().writes.is_empty(),
                "changed or hidden ancestry must prevent the write"
            );
        } else {
            assert_eq!(result["decision"], "allow", "{result}");
            assert_eq!(result["result"]["pageId"], "101", "{result}");
            let state = state.lock().unwrap();
            assert_eq!(state.writes.len(), 1);
            let fields = state.writes[0]
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect::<std::collections::BTreeSet<_>>();
            assert_eq!(
                fields,
                ["body", "id", "status", "title", "version"]
                    .into_iter()
                    .collect()
            );
            assert_eq!(state.writes[0]["version"]["number"], 2);
        }
        stop(broker).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn content_page_update_distinguishes_local_version_mismatch_from_upstream_conflict() {
    let server = MockServer::start().await;
    let state = mount(&server).await;
    let (broker, tokens) = start(&server, true).await;
    let token = &tokens.unrestricted;
    let local = access::http(&broker, token, "confluence", "page.update", &json!({
        "pageId":"101", "baseVersion":2, "contentFormat":"storage", "content":"<p>Approved update</p>"
    })).await;
    assert_eq!(local["reasonCode"], "version_conflict", "{local}");
    assert_eq!(local["result"]["currentVersion"], 1, "{local}");
    assert!(
        !server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .any(|request| request.method == "PUT")
    );

    state.lock().unwrap().update_conflict = true;
    let response = reqwest::Client::new()
        .post(format!("{}/v1/invoke/confluence/page.update", broker.public_url()))
        .bearer_auth(token)
        .header(agent_access_provider::REQUEST_ID_HEADER, "confluence-upstream-conflict")
        .json(&json!({"inputs":{
            "pageId":"101", "baseVersion":1, "contentFormat":"storage", "content":"<p>Approved update</p>"
        }}))
        .send().await.unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::CONFLICT);
    let conflict: Value = response.json().await.unwrap();
    assert_eq!(conflict["decision"], "error", "{conflict}");
    assert_eq!(
        conflict["reasonCode"], "confluence_update_conflict",
        "{conflict}"
    );
    assert_eq!(
        conflict["result"],
        json!({"pageId":"101","space":"ENG","expectedBaseVersion":1})
    );
    assert!(!conflict.to_string().contains("currentVersion"));
    assert!(!conflict.to_string().contains("mutationStatus"));
    assert!(!conflict.to_string().contains("synthetic approval required"));
    let requests = server.received_requests().await.unwrap();
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.method == "PUT")
            .count(),
        1,
        "a completed upstream conflict must never be replayed"
    );
    assert!(state.lock().unwrap().writes.is_empty());
    stop(broker).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gateway_page_view_uses_only_the_selected_v2_body_format() {
    let server = MockServer::start().await;
    mount(&server).await;
    let (broker, tokens) = start(&server, true).await;
    for (format, expected) in [
        ("storage", json!("<p>Allowed storage body</p>")),
        ("text", json!("Allowed body")),
    ] {
        let response = access::run(
            &broker,
            &tokens.narrowed,
            &[
                "confluence",
                "page",
                "view",
                "103",
                "--output-content-format",
                format,
            ],
            true,
        );
        assert_eq!(
            response["result"]["body"],
            json!({"format":format,"value":expected})
        );
    }
    let requests = server.received_requests().await.unwrap();
    let formats = requests
        .iter()
        .flat_map(|request| request.url.query_pairs())
        .filter_map(|(name, value)| (name == "body-format").then_some(value))
        .collect::<Vec<_>>();
    assert_eq!(formats, ["storage", "atlas_doc_format"]);
    stop(broker).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gateway_download_confirms_v2_membership_before_fetching_v1_bytes() {
    let server = MockServer::start().await;
    let state = mount(&server).await;
    let (broker, tokens) = start(&server, true).await;
    let output = broker.directory().join("continued.txt");
    let download = |id, success| {
        access::run(
            &broker,
            &tokens.narrowed,
            &[
                "confluence",
                "page",
                "attachment",
                "download",
                "103",
                "--attachment-id",
                id,
                "--output",
                output.to_str().unwrap(),
            ],
            success,
        )
    };
    let absent = download("att203", false);
    assert_eq!(absent["decision"], "deny", "{absent}");
    assert_eq!(absent["reasonCode"], "scope_unresolved", "{absent}");
    assert!(!output.exists());
    let found = download("att202", true);
    assert_eq!(found["decision"], "allow", "{found}");
    assert_eq!(std::fs::read(&output).unwrap(), b"linked bytes");
    assert_eq!(
        state.lock().unwrap().attachment_pages,
        [
            ("103".into(), false),
            ("103".into(), true),
            ("103".into(), false),
            ("103".into(), true)
        ]
    );
    let requests = server.received_requests().await.unwrap();
    let paths = requests
        .iter()
        .map(|request| request.url.path().strip_prefix(PREFIX).unwrap())
        .filter(|path| path.contains("/attachment"))
        .collect::<Vec<_>>();
    assert_eq!(
        paths,
        [
            "/api/v2/pages/103/attachments",
            "/api/v2/pages/103/attachments",
            "/api/v2/pages/103/attachments",
            "/api/v2/pages/103/attachments",
            "/rest/api/content/103/child/attachment/att202/download",
            "/download/attachments/103/continued.txt"
        ]
    );
    stop(broker).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn content_owner_list_cursor_survives_unrelated_publication_and_authorized_movement() {
    let server = MockServer::start().await;
    let state = mount(&server).await;
    let (broker, tokens) = start(&server, true).await;
    let token = &tokens.unrestricted;
    let first = access::http(
        &broker,
        token,
        "confluence",
        "attachment.list",
        &json!({"pageId":"103","maxResults":1}),
    )
    .await;
    assert_eq!(first["decision"], "allow", "{first}");
    assert_eq!(first["result"]["attachments"][0]["attachmentId"], "att201");
    let cursor = first["result"]["nextPageToken"].as_str().unwrap();
    assert!(!cursor.contains("next+token="));
    let inputs = json!({"pageId":"103","maxResults":1,"nextPageToken":cursor});

    // The owner remains independently bound even when another page has the
    // same current authority. This is not a cursor for any page in the grant.
    let wrong_owner = access::http(
        &broker,
        token,
        "confluence",
        "attachment.list",
        &json!({"pageId":"101","maxResults":1,"nextPageToken":cursor}),
    )
    .await;
    assert_eq!(wrong_owner["reasonCode"], "input_invalid", "{wrong_owner}");
    assert_eq!(state.lock().unwrap().attachment_pages.len(), 1);

    let mut document: toml::Value =
        toml::from_str(&std::fs::read_to_string(broker.config_path()).unwrap()).unwrap();
    document["policy"]["resources"]
        .as_array_mut()
        .unwrap()
        .push(
            toml::Value::try_from(json!({
                "id":"unrelated-publication","resource_type":"confluence_space",
                "selector":{"kind":"exact","value":"UNRELATED"},
                "allowed_execution_contexts":["default"]
            }))
            .unwrap(),
        );
    let generation = broker.config_generation();
    broker
        .rewrite_config(toml::to_string(&document).unwrap())
        .unwrap();
    let reload = broker.reload().await.unwrap();
    assert!(reload.is_success(), "{:?}", reload.message());
    assert!(broker.config_generation() > generation);

    // Reauthorize this same owner after a policy publication, then after a
    // move from page101 to folder10: its lineage changes inside the same space
    // and the same subtree grant still covers it. Neither event expires a
    // valid owner-list cursor or binds it to the old policy/lineage digest.
    for parent in [None, Some("10")] {
        state.lock().unwrap().owner_parent = parent;
        let resumed = access::http(&broker, token, "confluence", "attachment.list", &inputs).await;
        assert_eq!(resumed["decision"], "allow", "{resumed}");
        assert_eq!(resumed["result"]["page"]["id"], "103");
        assert_eq!(
            resumed["result"]["attachments"][0]["attachmentId"],
            "att202"
        );
        assert_eq!(resumed["result"]["nextPageToken"], Value::Null);
        assert_eq!(resumed["result"]["hasMore"], false);
    }
    assert_eq!(
        state.lock().unwrap().attachment_pages,
        [
            ("103".into(), false),
            ("103".into(), true),
            ("103".into(), true)
        ]
    );
    let records = broker
        .audit()
        .unwrap()
        .require_action("confluence", "attachment.list");
    let initial_policy = records[0]["policyGeneration"].as_u64().unwrap();
    let continued_policy = records[2]["policyGeneration"].as_u64().unwrap();
    assert!(continued_policy > initial_policy, "{records:?}");

    // Current containment is checked again before fetching the next page.
    state.lock().unwrap().owner_parent = Some("20");
    let outside = access::http(&broker, token, "confluence", "attachment.list", &inputs).await;
    denied(&outside);
    assert_eq!(state.lock().unwrap().attachment_pages.len(), 3);

    // Restoring the location cannot recover an action removed from policy.
    state.lock().unwrap().owner_parent = Some("10");
    document["policy"]["grants"][0]["actions"]
        .as_array_mut()
        .unwrap()
        .retain(|action| action.as_str() != Some("attachment.list"));
    broker
        .rewrite_config(toml::to_string(&document).unwrap())
        .unwrap();
    let reload = broker.reload().await.unwrap();
    assert!(reload.is_success(), "{:?}", reload.message());
    let revoked = access::http(&broker, token, "confluence", "attachment.list", &inputs).await;
    denied(&revoked);
    assert_eq!(state.lock().unwrap().attachment_pages.len(), 3);
    stop(broker).await;
}

//! Real Broker admission and the native Jira Cloud adapter against synthetic responses.
use super::*;
use provider_actions::{HttpMcp, assert_projections, command, configure_bearer_mcp, run, send};
use serde_json::Value;
use wiremock::{
    Mock, MockServer, Request, ResponseTemplate,
    matchers::{method, path},
};

const READ: &str = "issue_type.fields.list";
const WRITE: &str = "issue.create";
const CLOUD: &str = "11111111-2222-4333-8444-555555555555";
const API: &str = "/ex/jira/11111111-2222-4333-8444-555555555555/rest/api/3";
const FIELD: &str = "customfield_10421";
const OPTION_ID: &str = "84001234567890";
const OPTION_LABEL: &str = "Private fixture option label";
const SUMMARY: &str = "Synthetic issue from create field discovery";

async fn mount(server: &MockServer) {
    let created_issue = json!({"id":"20001","key":"PROJ-9","fields":{
        "project":{"id":"10001","key":"PROJ"},
        "issuetype":{"id":"10003","name":"Task","subtask":false},
        "summary":SUMMARY
    }});
    for (method_name, route, status, body) in [
        (
            "GET",
            "project/PROJ",
            200,
            json!({"id":"10001","key":"PROJ","name":"Fixture project"}),
        ),
        (
            "GET",
            "project/10001",
            200,
            json!({"id":"10001","key":"PROJ","name":"Fixture project"}),
        ),
        ("POST", "issue", 201, json!({"id":"20001","key":"PROJ-9"})),
        ("GET", "issue/20001", 200, created_issue.clone()),
        ("GET", "issue/PROJ-9", 200, created_issue),
    ] {
        Mock::given(method(method_name))
            .and(path(format!("{API}/{route}")))
            .respond_with(ResponseTemplate::new(status).set_body_json(body))
            .mount(server)
            .await;
    }
    Mock::given(method("GET"))
        .and(path(format!(
            "{API}/issue/createmeta/10001/issuetypes/10003"
        )))
        .respond_with(|request: &Request| {
            let query: BTreeMap<_, _> = request.url.query_pairs().collect();
            let max_results = query["maxResults"].parse::<u32>().unwrap();
            assert_eq!(query["startAt"], "0");
            assert!(matches!(max_results, 1 | 50));
            ResponseTemplate::new(200).set_body_json(json!({
                "startAt":0,"maxResults":max_results,"total":1,
                "fields":[{
                    "fieldId":FIELD,"key":FIELD,"name":"Customer impact",
                    "schema":{"type":"option",
                        "custom":"com.atlassian.jira.plugin.system.customfieldtypes:select",
                        "customId":10421},
                    "operations":["set"],"required":true,"hasDefaultValue":false,
                    "allowedValues":[{"id":OPTION_ID,"value":OPTION_LABEL,"disabled":false}]
                }]
            }))
        })
        .mount(server)
        .await;
}

async fn start(server: &MockServer, read_only: bool) -> (RunningBroker, String) {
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
    configure_bearer_mcp(&application, &mut document);
    document["policy"]["grants"][0]["actions"] = toml::Value::try_from(vec![READ, WRITE]).unwrap();
    let token = if read_only {
        transitions::configure_read_only_token(&application, &mut document)
    } else {
        "agent-token".to_owned()
    };
    document["credentials"]
        .as_table_mut()
        .unwrap()
        .remove("lookup");
    document["credentials"]["service"]["jira"]
        .as_table_mut()
        .unwrap()
        .insert("profile".into(), "atlassian-scoped-api-token".into());
    let jira = document["providers"]["jira"].as_table_mut().unwrap();
    jira.insert("cloud_id".into(), CLOUD.into());
    jira.insert(
        "allowed_upstream_hosts".into(),
        toml::Value::try_from(vec![
            "https://api.atlassian.com/ex/jira/**",
            "https://example.atlassian.net/rest/api/3/**",
        ])
        .unwrap(),
    );
    jira.insert(
        "custom_fields".into(),
        toml::Value::try_from(json!({"create_allowed_field_ids":[FIELD]})).unwrap(),
    );

    let mut config: JiraProviderConfig = document["providers"]["jira"].clone().try_into().unwrap();
    config
        .allowed_upstream_hosts
        .push(format!("{}/**", server.uri()));
    let gateway = server.uri();
    let broker = application
        .config_document(toml::to_string(&document).unwrap())
        .provider_fixture(
            "jira",
            ProviderFixture::factory(move |context| {
                agent_access_jira::test_support::provider_with_gateway(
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
    (broker, token)
}

fn read_inputs() -> Value {
    json!({"project":"PROJ","issueTypeId":"10003","maxResults":1})
}

fn write_inputs() -> Value {
    json!({
        "project":"PROJ","issueTypeId":"10003","summary":SUMMARY,
        "customFields":[{"fieldId":FIELD,"value":{"optionId":OPTION_ID}}]
    })
}

async fn invoke(broker: &RunningBroker, token: &str, action: &str, inputs: Value) -> Value {
    reqwest::Client::new()
        .post(format!("{}/v1/invoke/jira/{action}", broker.public_url()))
        .bearer_auth(token)
        .header(REQUEST_ID_HEADER, uuid::Uuid::new_v4().to_string())
        .json(&json!({"inputs":inputs}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

fn assert_read(envelope: &Value) {
    assert_eq!(envelope["decision"], "allow", "{envelope}");
    let result = &envelope["result"];
    assert_eq!(result["operation"], READ);
    assert_eq!(result["count"], 1);
    assert_eq!(result["isLast"], true);
    assert_eq!(
        result["fields"],
        json!([{
            "id":FIELD,"name":"Customer impact","type":"option",
            "required":true,"hasDefaultValue":false,"brokerInput":"customFields",
            "options":[{"id":OPTION_ID,"label":OPTION_LABEL}],"optionsStatus":"complete"
        }])
    );
}

fn assert_create(envelope: &Value) {
    assert_eq!(envelope["decision"], "allow", "{envelope}");
    assert_eq!(envelope["action"], WRITE);
    let result = &envelope["result"];
    assert_eq!(result["operation"], WRITE);
    assert_eq!(result["issue"]["key"], "PROJ-9");
    assert_eq!(result["issue"]["summary"], SUMMARY);
}

fn assert_write(envelope: &Value) {
    assert_create(envelope);
    let result = &envelope["result"];
    assert_eq!(result["customFieldIds"], json!([FIELD]));
    assert!(!result.to_string().contains(OPTION_ID));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn provider_create_fields_delivers_cli_send_and_mcp_with_project_scope() {
    let server = MockServer::start().await;
    mount(&server).await;
    let (broker, token) = start(&server, false).await;
    let read_spec = assert_projections(&broker, "jira", READ, true, &["/result/fields"]);
    let write_spec = assert_projections(&broker, "jira", WRITE, false, &[]);
    for spec in [read_spec, write_spec.clone()] {
        assert_eq!(spec["lookupRequired"], false);
        assert_eq!(spec["requiredScopeTypes"], json!(["project"]));
    }
    assert_eq!(
        write_spec["documentation"]["allowedFieldIds"],
        json!([FIELD])
    );
    assert_eq!(
        write_spec["inputSchema"]["properties"]["customFields"]["type"],
        "array"
    );
    assert_eq!(
        write_spec["inputSchema"]["required"],
        json!(["project", "issueTypeId", "summary"])
    );
    assert!(server.received_requests().await.unwrap().is_empty());

    assert_read(&run(
        &broker,
        &[
            "jira",
            "issue-type",
            "fields",
            "list",
            "--project",
            "PROJ",
            "--issue-type-id",
            "10003",
            "--max-results",
            "1",
        ],
    ));
    assert_read(&send(&broker, "jira", READ, &read_inputs()));

    let create = [
        "jira",
        "issue",
        "create",
        "--project",
        "PROJ",
        "--issue-type-id",
        "10003",
        "--summary",
        SUMMARY,
    ];
    let before_plain = server.received_requests().await.unwrap().len();
    let plain = run(&broker, &create);
    assert_create(&plain);
    assert!(plain["result"].get("customFieldIds").is_none());
    let after_plain = server.received_requests().await.unwrap();
    let [post, readback] = &after_plain[before_plain..] else {
        panic!("ordinary create should only send the create and readback requests");
    };
    assert_eq!(post.method.as_str(), "POST");
    assert_eq!(post.url.path(), format!("{API}/issue"));
    assert_eq!(
        post.body_json::<Value>().unwrap(),
        json!({"fields":{
            "project":{"key":"PROJ"},"issuetype":{"id":"10003"},"summary":SUMMARY
        }})
    );
    assert_eq!(readback.method.as_str(), "GET");
    assert_eq!(readback.url.path(), format!("{API}/issue/PROJ-9"));

    let fields = broker.directory().join("create-fields.json");
    std::fs::write(&fields, write_inputs()["customFields"].to_string()).unwrap();
    let mut create_with_fields = create.to_vec();
    create_with_fields.extend(["--custom-fields-file", fields.to_str().unwrap()]);
    assert_write(&run(&broker, &create_with_fields));
    assert_write(&send(&broker, "jira", WRITE, &write_inputs()));

    let mut stdio = list_mcp::StdioMcp::start(command(&broker));
    stdio
        .request(
            "initialize",
            json!({
                "protocolVersion":"2025-11-25", "capabilities":{},
                "clientInfo":{"name":"jira-create-fields","version":"1"}
            }),
        )
        .await;
    stdio.notify("notifications/initialized", json!({}));
    let http = HttpMcp::start(&broker, "jira", &token, false).await;
    let listing = http.list().await;
    let tools = listing["result"]["tools"].as_array().unwrap();
    let describe = tools
        .iter()
        .find(|tool| tool["name"] == "actions_describe")
        .unwrap();
    let detail = http
        .call(describe, json!({"service":"jira","action":WRITE}))
        .await;
    assert_eq!(detail["structuredContent"]["readOnly"], false);
    assert_eq!(
        detail["structuredContent"]["documentation"]["allowedFieldIds"],
        json!([FIELD])
    );
    for (action, name, inputs, check) in [
        (
            READ,
            "jira_issue_type_fields_list",
            read_inputs(),
            assert_read as fn(&Value),
        ),
        (WRITE, "jira_issue_create", write_inputs(), assert_write),
    ] {
        let tool = tools.iter().find(|tool| tool["name"] == action).unwrap();
        let arguments = json!({"inputs":inputs});
        let local = stdio
            .request("tools/call", json!({"name":name,"arguments":arguments}))
            .await;
        assert_eq!(local["result"]["isError"], false, "{local}");
        check(&local["result"]["structuredContent"]);
        let remote = http.call(tool, arguments).await;
        assert_eq!(remote["isError"], false, "{remote}");
        check(&remote["structuredContent"]);
    }

    let before = server.received_requests().await.unwrap();
    let mut wrong_project = write_inputs();
    wrong_project["project"] = json!("OPS");
    for (action, inputs) in [
        (
            READ,
            json!({"project":"OPS","issueTypeId":"10003","maxResults":1}),
        ),
        (WRITE, wrong_project),
    ] {
        let denied = invoke(&broker, &token, action, inputs).await;
        assert_eq!(denied["decision"], "deny", "{denied}");
    }
    assert_eq!(
        server.received_requests().await.unwrap().len(),
        before.len()
    );
    let posts = before[after_plain.len()..]
        .iter()
        .filter(|request| request.method.as_str() == "POST");
    let expected = json!({"fields":{
        "project":{"id":"10001"},"issuetype":{"id":"10003"},
        "summary":SUMMARY,(FIELD):{"id":OPTION_ID}
    }});
    let mut writes = 0;
    for post in posts {
        assert_eq!(post.url.path(), format!("{API}/issue"));
        assert_eq!(post.body_json::<Value>().unwrap(), expected);
        writes += 1;
    }
    assert_eq!(writes, 4);
    let authorization = format!("Basic {}", BASE64.encode("service@example.com:jira-token"));
    assert!(before.iter().all(|request| {
        request.headers["authorization"].as_bytes() == authorization.as_bytes()
    }));
    let audit = broker.audit().unwrap().text();
    assert!(audit.contains(READ) && audit.contains(WRITE));
    assert!(!audit.contains(OPTION_ID) && !audit.contains(OPTION_LABEL));
    stdio.finish().await;
    http.close().await;
    stop(broker).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn provider_create_fields_read_only_token_refuses_create_before_upstream() {
    let server = MockServer::start().await;
    mount(&server).await;
    let (broker, token) = start(&server, true).await;
    let http = HttpMcp::start(&broker, "jira", &token, true).await;
    let listing = http.list().await;
    let tools = listing["result"]["tools"].as_array().unwrap();
    assert!(tools.iter().all(|tool| tool["name"] != WRITE));
    let read = tools.iter().find(|tool| tool["name"] == READ).unwrap();
    assert_read(&http.call(read, json!({"inputs":read_inputs()})).await["structuredContent"]);

    let before = server.received_requests().await.unwrap().len();
    let denied = invoke(&broker, &token, WRITE, write_inputs()).await;
    assert_eq!(denied["decision"], "deny", "{denied}");
    assert_eq!(denied["reason"], "broker token is read-only", "{denied}");
    assert_eq!(server.received_requests().await.unwrap().len(), before);
    http.close().await;
    stop(broker).await;
}

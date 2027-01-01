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
const DESCRIPTION_ADF: &str = r#"{"type":"doc","version":1,"content":[{"type":"paragraph","content":[{"type":"text","text":"Fixture description"}]}]}"#;
const PRIORITY_ID: &str = "3";
const LABELS: [&str; 2] = ["fixture-billing", "fixture-triage"];
const ASSIGNEE_ID: &str = "712020:12345678-1234-1234-1234-123456789abc";
const DUE_DATE: &str = "2027-01-15";
const COMPONENT_IDS: [&str; 2] = ["41001", "41021"];
const AFFECTED_VERSION_IDS: [&str; 2] = ["51010", "51011"];
const FIX_VERSION_IDS: [&str; 2] = ["51012", "51013"];
const STANDARD_FIELD_IDS: [&str; 7] = [
    "priority",
    "labels",
    "assignee",
    "duedate",
    "components",
    "versions",
    "fixVersions",
];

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
    let components: Vec<_> = (41001..=41021)
        .map(|id| json!({"id":id.to_string(),"name":format!("Fixture component {id}")}))
        .collect();
    let metadata = json!([
        {
            "fieldId":FIELD,"key":FIELD,"name":"Customer impact",
            "schema":{"type":"option",
                "custom":"com.atlassian.jira.plugin.system.customfieldtypes:select",
                "customId":10421},
            "operations":["set"],"required":true,"hasDefaultValue":false,
            "allowedValues":[{"id":OPTION_ID,"value":OPTION_LABEL,"disabled":false}]
        },
        {
            "fieldId":"priority","key":"priority","name":"Priority",
            "schema":{"type":"priority","system":"priority"},"operations":["set"],"required":false,
            "allowedValues":[{"id":PRIORITY_ID,"name":"Fixture priority"}]
        },
        {
            "fieldId":"labels","key":"labels","name":"Labels",
            "schema":{"type":"array","items":"string","system":"labels"},
            "operations":["set"],"required":false
        },
        {
            "fieldId":"assignee","key":"assignee","name":"Assignee",
            "schema":{"type":"user","system":"assignee"},"operations":["set"],"required":false
        },
        {
            "fieldId":"duedate","key":"duedate","name":"Due date",
            "schema":{"type":"date","system":"duedate"},"operations":["set"],"required":false
        },
        {
            "fieldId":"components","key":"components","name":"Components",
            "schema":{"type":"array","items":"component","system":"components"},
            "operations":["set"],"required":false,"allowedValues":components
        },
        {
            "fieldId":"versions","key":"versions","name":"Affected versions",
            "schema":{"type":"array","items":"version","system":"versions"},
            "operations":["set"],"required":false,"allowedValues":[
                {"id":AFFECTED_VERSION_IDS[0],"name":"Fixture released version","released":true},
                {"id":AFFECTED_VERSION_IDS[1],"name":"Fixture affected version","archived":false},
                {"id":"51014","name":"Fixture archived version","archived":true}
            ]
        },
        {
            "fieldId":"fixVersions","key":"fixVersions","name":"Fix versions",
            "schema":{"type":"array","items":"version","system":"fixVersions"},
            "operations":["set"],"required":false,"allowedValues":[
                {"id":FIX_VERSION_IDS[0],"name":"Fixture fix version"},
                {"id":FIX_VERSION_IDS[1],"name":"Fixture next fix version"}
            ]
        }
    ]);
    Mock::given(method("GET"))
        .and(path(format!(
            "{API}/issue/createmeta/10001/issuetypes/10003"
        )))
        .respond_with(move |request: &Request| {
            let query: BTreeMap<_, _> = request.url.query_pairs().collect();
            let max_results = query["maxResults"].parse::<u32>().unwrap();
            assert_eq!(query["startAt"], "0");
            assert!(matches!(max_results, 8 | 50));
            ResponseTemplate::new(200).set_body_json(json!({
                "startAt":0,"maxResults":max_results,"total":8,"fields":metadata
            }))
        })
        .mount(server)
        .await;
}

async fn start(server: &MockServer, read_only: bool) -> (RunningBroker, String) {
    start_with_custom_fields(
        server,
        read_only,
        json!({"create_allowed_field_ids": [FIELD]}),
    )
    .await
}

async fn start_with_custom_fields(
    server: &MockServer,
    read_only: bool,
    custom_fields: Value,
) -> (RunningBroker, String) {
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
    let (pg, token) = if read_only {
        transitions::configure_read_only_token(&application, &mut document).await
    } else {
        (None, "agent-token".to_owned())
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
        toml::Value::try_from(custom_fields).unwrap(),
    );

    let mut config: JiraProviderConfig = document["providers"]["jira"].clone().try_into().unwrap();
    config
        .allowed_upstream_hosts
        .push(format!("{}/**", server.uri()));
    let gateway = server.uri();
    let broker = application
        .managed_document(pg.as_ref(), toml::to_string(&document).unwrap())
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
    json!({"project":"PROJ","issueTypeId":"10003","maxResults":8})
}

fn write_inputs() -> Value {
    json!({
        "project":"PROJ","issueTypeId":"10003","summary":SUMMARY,
        "priorityId":PRIORITY_ID,"labels":LABELS,"assigneeAccountId":ASSIGNEE_ID,"dueDate":DUE_DATE,
        "componentIds":COMPONENT_IDS,"affectedVersionIds":AFFECTED_VERSION_IDS,"fixVersionIds":FIX_VERSION_IDS,
        "contentFormat":"adf","content":serde_json::from_str::<Value>(DESCRIPTION_ADF).unwrap(),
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
    assert_eq!(result["count"], 8);
    assert_eq!(result["isLast"], true);
    let fields = result["fields"].as_array().unwrap();
    assert_eq!(
        fields[0],
        json!({
            "id":FIELD,"name":"Customer impact","type":"option",
            "required":true,"hasDefaultValue":false,"brokerInput":"customFields",
            "options":[{"id":OPTION_ID,"label":OPTION_LABEL}],"optionsStatus":"complete"
        })
    );
    for (field, (id, kind, input)) in fields[1..].iter().zip([
        ("priority", "priority", "priorityId"),
        ("labels", "labels", "labels"),
        ("assignee", "user", "assigneeAccountId"),
        ("duedate", "date", "dueDate"),
        ("components", "component", "componentIds"),
        ("versions", "version", "affectedVersionIds"),
        ("fixVersions", "version", "fixVersionIds"),
    ]) {
        assert_eq!(field["id"], id);
        assert_eq!(field["type"], kind);
        assert_eq!(field["brokerInput"], input);
    }
    assert_eq!(
        fields[1]["options"],
        json!([{"id":PRIORITY_ID,"label":"Fixture priority"}])
    );
    assert_eq!(fields[5]["optionsStatus"], "truncated");
    assert_eq!(fields[5]["options"].as_array().unwrap().len(), 20);
    assert_eq!(fields[5]["options"][19]["id"], "41020");
    assert_eq!(
        fields[6]["options"],
        json!([
            {"id":AFFECTED_VERSION_IDS[0],"label":"Fixture released version"},
            {"id":AFFECTED_VERSION_IDS[1],"label":"Fixture affected version"}
        ])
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
    assert_eq!(result["standardFieldIds"], json!(STANDARD_FIELD_IDS));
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
    for (field, kind) in [
        ("priorityId", "string"),
        ("labels", "array"),
        ("assigneeAccountId", "string"),
        ("dueDate", "string"),
        ("componentIds", "array"),
        ("affectedVersionIds", "array"),
        ("fixVersionIds", "array"),
    ] {
        assert_eq!(write_spec["inputSchema"]["properties"][field]["type"], kind);
    }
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
            "8",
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
    assert!(plain["result"].get("standardFieldIds").is_none());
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
    create_with_fields.extend([
        "--custom-fields-file",
        fields.to_str().unwrap(),
        "--priority-id",
        PRIORITY_ID,
        "--assignee-account-id",
        ASSIGNEE_ID,
        "--due-date",
        DUE_DATE,
        "--content-format",
        "adf",
        "--content",
        DESCRIPTION_ADF,
    ]);
    for (flag, values) in [
        ("--label", LABELS),
        ("--component-id", COMPONENT_IDS),
        ("--affected-version-id", AFFECTED_VERSION_IDS),
        ("--fix-version-id", FIX_VERSION_IDS),
    ] {
        for value in values {
            create_with_fields.extend([flag, value]);
        }
    }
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
    let local_listing = stdio.request("tools/list", json!({})).await;
    let local_tools = local_listing["result"]["tools"].as_array().unwrap();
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
    assert_eq!(detail["structuredContent"]["mcpTool"]["name"], WRITE);
    assert!(
        detail["structuredContent"]["mcpTool"]
            .get("annotations")
            .is_none()
    );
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
        assert_eq!(tool["annotations"], json!({"readOnlyHint": action == READ}));
        let local_tool = local_tools
            .iter()
            .find(|tool| tool["name"] == name)
            .unwrap();
        assert_eq!(local_tool["annotations"], tool["annotations"]);
        assert_eq!(
            local_tool["inputSchema"]["properties"]["outputPath"]["type"],
            "string"
        );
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
            json!({"project":"OPS","issueTypeId":"10003","maxResults":8}),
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
        "summary":SUMMARY,"description":serde_json::from_str::<Value>(DESCRIPTION_ADF).unwrap(),
        "priority":{"id":PRIORITY_ID},"labels":LABELS,
        "assignee":{"id":ASSIGNEE_ID},"duedate":DUE_DATE,
        "components":COMPONENT_IDS.map(|id| json!({"id":id})),
        "versions":AFFECTED_VERSION_IDS.map(|id| json!({"id":id})),
        "fixVersions":FIX_VERSION_IDS.map(|id| json!({"id":id})),
        (FIELD):{"id":OPTION_ID}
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
    for value in [
        OPTION_ID,
        OPTION_LABEL,
        ASSIGNEE_ID,
        DUE_DATE,
        LABELS[0],
        COMPONENT_IDS[1],
        AFFECTED_VERSION_IDS[0],
        FIX_VERSION_IDS[0],
        "Fixture description",
    ] {
        assert!(
            !audit.contains(value),
            "audit exposed a submitted value or option label"
        );
    }
    stdio.finish().await;
    http.close().await;
    stop(broker).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jira_create_default_allow_refuses_a_denied_field_before_contacting_jira() {
    let server = MockServer::start().await;
    let (broker, token) = start_with_custom_fields(
        &server,
        false,
        json!({"create_default_policy": "allow", "create_denied_field_ids": [FIELD]}),
    )
    .await;
    let response = reqwest::Client::new()
        .post(format!("{}/v1/invoke/jira/{WRITE}", broker.public_url()))
        .bearer_auth(&token)
        .header(REQUEST_ID_HEADER, uuid::Uuid::new_v4().to_string())
        .json(&json!({"inputs": write_inputs()}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::FORBIDDEN);
    let envelope: Value = response.json().await.unwrap();
    assert_eq!(envelope["decision"], "deny", "{envelope}");
    assert_eq!(
        envelope["reasonCode"], "jira_custom_field_not_allowed",
        "{envelope}"
    );
    assert!(server.received_requests().await.unwrap().is_empty());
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

//! Worklogs through the real Broker, clients and Jira gateway adapter.
use super::gateway::{self, API};
use super::list_mcp::StdioMcp;
use super::provider_actions::{HttpMcp, assert_projections, command, run, send};
use super::*;
use serde_json::Value;
use wiremock::{
    Mock, MockServer, Request, ResponseTemplate,
    matchers::{method, path, query_param},
};

const LIST: &str = "worklog.list";
const VIEW: &str = "worklog.view";
const ISSUE_URL: &str = "https://example.atlassian.net/browse/PROJ-1";
const NOTE: &str = "Private worklog note";
const LOOKUP: &str = "GET /issue/PROJ-1";
const CONFIRM: &str = "GET /issue/10001";
const PAGE: &str = "GET /issue/10001/worklog";
const ITEM: &str = "GET /issue/10001/worklog/351";

fn issue_ref() -> Value {
    json!({"id":"10001","key":"PROJ-1","project":"PROJ","webUrl":ISSUE_URL})
}

fn entry() -> Value {
    json!({
        "id":"351","issueId":"10001","self":"https://discard.example.test",
        "author":{"accountId":"acct-private","displayName":"Private Worker","emailAddress":"discard@example.test"},
        "started":"2024-12-14T09:30:00.000-0500","updated":"2024-12-14T15:10:00.000+0000",
        "timeSpentSeconds":1800,"comment":jira_adf_text(NOTE),
        "visibility":{"type":"group","identifier":"private-group","value":"Discarded group name"}
    })
}

async fn mount(server: &MockServer) {
    for locator in ["PROJ-1", "10001"] {
        Mock::given(method("GET"))
            .and(path(format!("{API}/issue/{locator}")))
            .and(query_param("fields", "project"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id":"10001","key":"PROJ-1","fields":{"project":{"key":"PROJ"}}
            })))
            .mount(server)
            .await;
    }
    Mock::given(method("GET"))
        .and(path(format!("{API}/issue/10001/worklog")))
        .respond_with(|request: &Request| {
            let query = request.url.query_pairs().collect::<BTreeMap<_, _>>();
            ResponseTemplate::new(200).set_body_json(json!({
                "startAt":query["startAt"].parse::<u32>().unwrap(),
                "maxResults":query["maxResults"].parse::<u32>().unwrap(),
                "total":7,"worklogs":[entry()]
            }))
        })
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{API}/issue/10001/worklog/351")))
        .respond_with(ResponseTemplate::new(200).set_body_json(entry()))
        .mount(server)
        .await;
}

fn assert_requests(requests: &[Request], expected: &[&str]) {
    let actual = requests
        .iter()
        .map(|request| {
            format!(
                "{} {}",
                request.method,
                request.url.path().strip_prefix(API).unwrap()
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(actual, expected);
}

fn assert_service_read(requests: &[Request], expected: &[&str]) {
    assert_requests(requests, expected);
    for (index, request) in requests.iter().enumerate() {
        let credentials = if index < 2 {
            "lookup@example.com:jira-lookup-token"
        } else {
            "service@example.com:jira-token"
        };
        assert!(
            request.headers["authorization"] == format!("Basic {}", BASE64.encode(credentials))
        );
    }
}

async fn invoke(
    broker: &RunningBroker,
    token: &str,
    action: &str,
    inputs: Value,
) -> reqwest::Response {
    reqwest::Client::new()
        .post(format!("{}/v1/invoke/jira/{action}", broker.public_url()))
        .bearer_auth(token)
        .header(REQUEST_ID_HEADER, uuid::Uuid::new_v4().to_string())
        .json(&json!({"inputs":inputs}))
        .send()
        .await
        .unwrap()
}

async fn sensitive_read(broker: &RunningBroker, action: &str, inputs: Value) -> Value {
    let response = invoke(broker, "agent-token", action, inputs).await;
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "no-store");
    response.json::<Value>().await.unwrap()["result"].clone()
}

fn tool<'a>(listing: &'a Value, action: &str) -> &'a Value {
    listing["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|tool| tool["_meta"]["agent-access/action"] == action)
        .unwrap_or_else(|| panic!("{action} missing from tools/list"))
}

async fn check_mcp(broker: &RunningBroker, cases: &[(&str, Value, &Value, &[&str])]) {
    let mut local = StdioMcp::start(command(broker));
    local
        .request(
            "initialize",
            json!({
                "protocolVersion":"2025-11-25","capabilities":{},
                "clientInfo":{"name":"jira-worklogs","version":"1"}
            }),
        )
        .await;
    local.notify("notifications/initialized", json!({}));
    let local_listing = local.request("tools/list", json!({})).await;
    let http = HttpMcp::start(broker, "jira", "agent-token", false).await;
    let listing = http.list().await;
    for &(action, ref inputs, expected, sensitive) in cases {
        let local_tool = tool(&local_listing, action);
        let remote_tool = tool(&listing, action);
        for current in [local_tool, remote_tool] {
            assert_eq!(
                current["_meta"]["agent-access/sensitive-output-pointers"],
                json!(sensitive)
            );
        }
        let arguments = json!({"inputs":inputs});
        let response = local
            .request(
                "tools/call",
                json!({"name":local_tool["name"],"arguments":arguments}),
            )
            .await;
        let remote = http.call(remote_tool, arguments).await;
        for result in [&response["result"], &remote] {
            assert_eq!(result["isError"], false, "{result}");
            assert_eq!(&result["structuredContent"]["result"], expected);
            assert_eq!(
                result["_meta"]["agent-access/sensitive-output-pointers"],
                json!(sensitive)
            );
        }
    }
    http.close().await;
    local.finish().await;
}

fn check_audit(broker: &RunningBroker, actions: &[&str]) {
    let audit = broker.audit().unwrap();
    for action in actions {
        audit.require_action("jira", action);
    }
    let text = audit.text();
    for private in [
        NOTE,
        "acct-private",
        "Private Worker",
        "private-group",
        "discard@example.test",
        "1734134400000",
        "1734220800000",
        "2024-12-14T14:30",
        "2024-12-14T15:10",
        "timeSpentSeconds",
    ] {
        assert!(!text.contains(private), "worklog detail leaked into audit");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn list_and_view_use_confirmed_issue_and_project_only_requested_content() {
    let server = MockServer::start().await;
    mount(&server).await;
    let broker = gateway::start(&server, &[LIST, VIEW], None).await;
    assert_projections(&broker, "jira", LIST, true, &["/result/worklogs"]);
    assert_projections(&broker, "jira", VIEW, true, &["/result/worklog"]);
    let metadata = run(
        &broker,
        &[
            "jira",
            "issue",
            "worklog",
            "list",
            "PROJ-1",
            "--expected-issue-id",
            "10001",
            "--start-at",
            "3",
            "--max-results",
            "2",
            "--started-after",
            "1734134400000",
            "--started-before",
            "1734220800000",
        ],
    );
    let mut row = json!({
        "id":"351","author":{"accountId":"acct-private","displayName":"Private Worker"},
        "updateAuthor":null,"started":"2024-12-14T14:30:00.000Z","created":null,
        "updated":"2024-12-14T15:10:00.000Z","timeSpentSeconds":1800,
        "visibility":{"type":"group","identifier":"private-group"}
    });
    assert_eq!(
        metadata["result"],
        json!({
            "operation":LIST,"issue":issue_ref(),"startAt":3,"maxResults":2,"count":1,
            "total":7,"isLast":false,"nextStartAt":4,"includeBodies":false,"worklogs":[row]
        })
    );
    let view = run(
        &broker,
        &[
            "jira",
            "issue",
            "worklog",
            "view",
            "--issue-url",
            ISSUE_URL,
            "--worklog-id",
            "351",
            "--output-content-format",
            "adf",
        ],
    );
    row["comment"] = json!({"format":"adf","value":jira_adf_text(NOTE)});
    assert_eq!(
        view["result"],
        json!({"operation":VIEW,"issue":issue_ref(),"worklog":row})
    );
    let list_inputs = json!({"issue":"PROJ-1","includeBodies":true});
    let page = send(&broker, "jira", LIST, &list_inputs);
    row["comment"] = json!({"format":"markdown","value":NOTE});
    assert_eq!(page["result"]["worklogs"], json!([row]));
    let view_inputs = json!({"issue":"PROJ-1","worklogId":"351"});
    let single = sensitive_read(&broker, VIEW, view_inputs.clone()).await;
    assert_eq!(single["worklog"], row);
    let requests = server.received_requests().await.unwrap();
    let reads = [PAGE, ITEM, PAGE, ITEM];
    assert_eq!(requests.len(), reads.len() * 5);
    for (chunk, read) in requests.as_chunks::<5>().0.iter().zip(reads) {
        assert_service_read(chunk, &[LOOKUP, LOOKUP, CONFIRM, read, CONFIRM]);
    }
    let query = requests[3].url.query_pairs().collect::<BTreeMap<_, _>>();
    assert_eq!(query.len(), 4);
    assert_eq!(query["startedAfter"], "1734134400000");
    assert_eq!(query["startedBefore"], "1734220800000");
    let query = requests[13].url.query_pairs().collect::<BTreeMap<_, _>>();
    assert_eq!(query.len(), 2);
    assert_eq!(query["startAt"], "0");
    assert_eq!(query["maxResults"], "20");
    check_mcp(
        &broker,
        &[
            (LIST, list_inputs, &page["result"], &["/result/worklogs"]),
            (VIEW, view_inputs, &single, &["/result/worklog"]),
        ],
    )
    .await;
    check_audit(&broker, &[LIST, VIEW]);
    stop(broker).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn notes_require_view_in_the_list_credential_mode() {
    for personal in [None, Some(&[VIEW][..])] {
        let server = MockServer::start().await;
        mount(&server).await;
        let broker = gateway::start(&server, &[LIST], personal).await;
        let response = invoke(
            &broker,
            "agent-token",
            LIST,
            json!({"issue":"PROJ-1","includeBodies":true}),
        )
        .await;
        assert_eq!(response.status(), reqwest::StatusCode::FORBIDDEN);
        let denial = response.json::<Value>().await.unwrap();
        assert_eq!(denial["reasonCode"], "service_action_denied");
        assert_requests(&server.received_requests().await.unwrap(), &[LOOKUP]);
        let page = sensitive_read(&broker, LIST, json!({"issue":"PROJ-1"})).await;
        assert_eq!(page["includeBodies"], false);
        assert_eq!(page["maxResults"], 50);
        assert!(page["worklogs"][0].get("comment").is_none());
        check_audit(&broker, &[LIST]);
        stop(broker).await;
    }
}

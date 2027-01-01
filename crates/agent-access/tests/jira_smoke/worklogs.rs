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

async fn mount_metadata(server: &MockServer) {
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
}
async fn mount(server: &MockServer) {
    mount_metadata(server).await;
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
    for (index, &(action, ref inputs, expected, sensitive)) in cases.iter().enumerate() {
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
            if !sensitive.is_empty() {
                assert_eq!(
                    result["_meta"]["agent-access/sensitive-output-pointers"],
                    json!(sensitive)
                );
            }
        }
        if sensitive.is_empty() {
            continue;
        }
        let file = broker.directory().join(format!("mcp-{index}.json"));
        let saved = local
            .request(
                "tools/call",
                json!({
                    "name":local_tool["name"],"arguments":{"inputs":inputs,"outputPath":file}
                }),
            )
            .await;
        assert_eq!(saved["result"]["isError"], false, "{saved}");
        assert!(saved["result"].get("_meta").is_none());
        check_saved(&saved["result"]["structuredContent"], &file, expected);
    }
    http.close().await;
    local.finish().await;
}

fn check_saved(receipt: &Value, file: &std::path::Path, expected: &Value) {
    assert_eq!(receipt["output"]["sensitive"], true);
    assert!(receipt.get("result").is_none());
    assert!(!receipt.to_string().contains(NOTE));
    let stored: Value = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
    assert_eq!(&stored["result"], expected);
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

const ISSUE: &str = "issue.view";
const ISSUE_SENSITIVE: &[&str] = &["/result/worklogPage", "/result/timeTracking"];

async fn mount_issue_view(server: &MockServer, tracking: Value) {
    mount(server).await;
    Mock::given(method("GET"))
        .and(path(format!("{API}/issue/PROJ-1")))
        .and(query_param("expand", "names,schema"))
        .and(query_param(
            "fields",
            "*all,-comment,-attachment,-worklog,-subtasks,-parent,-issuelinks",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id":"10001","key":"PROJ-1","names":{},"schema":{},
            "fields":{
                "project":{"key":"PROJ"},"summary":"Combined read",
                "issuetype":{"name":"Task"},"status":{"name":"Open"},
                "description":jira_adf_text("Issue text"),
                "timetracking":tracking,"worklog":{"worklogs":[entry()]}
            }
        })))
        .mount(server)
        .await;
    for locator in ["PROJ-1", "10001"] {
        Mock::given(method("GET"))
            .and(path(format!("{API}/issue/{locator}/comment")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "startAt":0,"maxResults":20,"total":1,
                "comments":[{"id":"88","body":jira_adf_text("Issue comment")}]
            })))
            .mount(server)
            .await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn issue_view_has_independent_expansions_and_sensitive_saved_output() {
    let server = MockServer::start().await;
    mount_issue_view(
        &server,
        json!({"remainingEstimateSeconds":0,"timeSpentSeconds":7200}),
    )
    .await;
    let broker = gateway::start(
        &server,
        &[ISSUE, "comment.list", "comment.view", LIST, VIEW],
        None,
    )
    .await;
    assert_projections(&broker, "jira", ISSUE, true, ISSUE_SENSITIVE);
    let plain_inputs = json!({"issue":"PROJ-1"});
    let plain = sensitive_read(&broker, ISSUE, plain_inputs.clone()).await;
    assert_eq!(
        plain["timeTracking"],
        json!({"originalEstimateSeconds":null,"remainingEstimateSeconds":0,"timeSpentSeconds":7200})
    );
    assert!(plain.get("worklogPage").is_none());
    assert!(!plain.to_string().contains(NOTE));
    let comments = send(
        &broker,
        "jira",
        ISSUE,
        &json!({"issue":"PROJ-1","includeComments":true}),
    );
    let logs = send(
        &broker,
        "jira",
        ISSUE,
        &json!({"issue":"PROJ-1","includeWorklogs":true}),
    );
    assert!(comments["result"].get("worklogPage").is_none());
    assert!(logs["result"].get("commentPage").is_none());
    let combined = run(
        &broker,
        &[
            "jira",
            "issue",
            "view",
            "PROJ-1",
            "--include-comments",
            "--include-worklogs",
        ],
    );
    let combined = &combined["result"];
    assert_eq!(combined["commentPage"], comments["result"]["commentPage"]);
    assert_eq!(combined["worklogPage"], logs["result"]["worklogPage"]);
    assert_eq!(combined["description"]["value"], "Issue text");
    assert_eq!(
        combined["commentPage"]["comments"][0]["body"]["value"],
        "Issue comment"
    );
    let page = &combined["worklogPage"];
    assert_eq!(
        page["worklogs"][0]["comment"],
        json!({"format":"markdown","value":NOTE})
    );
    assert_eq!(page["nextStartAt"], 1);
    assert_eq!(page["maxResults"], 20);
    let full = "GET /issue/PROJ-1";
    let requests = server.received_requests().await.unwrap();
    let mut remaining = requests.as_slice();
    for expected in [
        &[LOOKUP, LOOKUP, full][..],
        &[LOOKUP, LOOKUP, full, "GET /issue/PROJ-1/comment"],
        &[LOOKUP, LOOKUP, full, PAGE, CONFIRM],
        &[
            LOOKUP,
            LOOKUP,
            full,
            "GET /issue/10001/comment",
            PAGE,
            CONFIRM,
        ],
    ] {
        let (calls, rest) = remaining.split_at(expected.len());
        assert_service_read(calls, expected);
        remaining = rest;
    }
    assert!(remaining.is_empty());
    let file = broker.directory().join("plain.json");
    let receipt = run(
        &broker,
        &[
            "jira",
            "issue",
            "view",
            "PROJ-1",
            "--output",
            file.to_str().unwrap(),
        ],
    );
    check_saved(&receipt, &file, &plain);
    check_mcp(
        &broker,
        &[
            (ISSUE, plain_inputs, &plain, ISSUE_SENSITIVE),
            (
                ISSUE,
                json!({"issue":"PROJ-1","includeComments":true,"includeWorklogs":true}),
                combined,
                ISSUE_SENSITIVE,
            ),
        ],
    )
    .await;
    check_audit(&broker, &[ISSUE]);
    stop(broker).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plain_issue_with_null_totals_is_sensitive_and_worklog_denial_withholds_comments() {
    let server = MockServer::start().await;
    mount_issue_view(&server, Value::Null).await;
    let broker = gateway::start(
        &server,
        &[ISSUE, "comment.list", "comment.view", LIST],
        None,
    )
    .await;
    let denied = invoke(
        &broker,
        "agent-token",
        ISSUE,
        json!({"issue":"PROJ-1","includeWorklogs":true,"includeComments":true}),
    )
    .await;
    assert_eq!(denied.status(), reqwest::StatusCode::FORBIDDEN);
    assert_eq!(
        denied.json::<Value>().await.unwrap()["reasonCode"],
        "service_action_denied"
    );
    assert_requests(&server.received_requests().await.unwrap(), &[LOOKUP]);
    let plain = sensitive_read(&broker, ISSUE, json!({"issue":"PROJ-1"})).await;
    assert_eq!(plain.get("timeTracking"), Some(&Value::Null));
    let comments = sensitive_read(
        &broker,
        ISSUE,
        json!({"issue":"PROJ-1","includeComments":true}),
    )
    .await;
    assert_eq!(comments["commentPage"]["count"], 1);
    assert!(!comments.to_string().contains(NOTE));
    stop(broker).await;
}

#[path = "worklogs/search.rs"]
mod search;
#[path = "worklogs/writes.rs"]
mod writes;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn worklog_notes_fit_inline_until_the_mcp_text_copy_exceeds_the_cap() {
    let server = MockServer::start().await;
    mount_metadata(&server).await;
    let mut row = entry();
    let note = NOTE.repeat(2000);
    row["comment"] = jira_adf_text(&note);
    Mock::given(method("GET"))
        .and(path(format!("{API}/issue/10001/worklog/351")))
        .respond_with(ResponseTemplate::new(200).set_body_json(row))
        .expect(2)
        .mount(&server)
        .await;
    let (broker, ()) = gateway::start_with(&server, &[VIEW], None, async |_, doc| {
        doc["mcp"]
            .as_table_mut()
            .unwrap()
            .insert("max_response_bytes".into(), (64_i64 * 1024).into());
        (None, ())
    })
    .await;
    for copy in [false, true] {
        let client = HttpMcp::start(&broker, "jira", "agent-token", copy).await;
        let tools = client.list().await;
        let reply = client
            .call(
                tool(&tools, VIEW),
                json!({"inputs":{"issue":"PROJ-1","worklogId":"351"}}),
            )
            .await;
        let delivered = &reply["structuredContent"];
        assert_eq!(reply["isError"], copy);
        if copy {
            assert_eq!(delivered["error"]["code"], "mcp_response_too_large");
            assert_eq!(delivered["resultAvailable"], false);
            assert_eq!(delivered["retrySafe"], false);
            assert_eq!(delivered["execution"]["completion"], "completed");
            assert!(!reply.to_string().contains(NOTE));
        } else {
            assert_eq!(delivered["result"]["worklog"]["comment"]["value"], note);
        }
        client.close().await;
    }
    stop(broker).await;
}

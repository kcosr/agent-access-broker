//! Watcher actions through the real Broker, CLI and native Jira HTTP transport.
use super::gateway::{self, API};
use super::list_mcp::StdioMcp;
use super::provider_actions::{self, HttpMcp};
use super::*;
use serde_json::Value;
use std::{
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant},
};
use wiremock::{
    Mock, MockServer, Request, ResponseTemplate,
    matchers::{body_json, method, path, query_param},
};

const SEARCH: &str = "issue.watcher.candidate.search";
const LIST: &str = "issue.watcher.list";
const ADD: &str = "issue.watcher.add";
const REMOVE: &str = "issue.watcher.remove";
const ID: &str = "10001";
const SECRET_NAME: &str = "Synthetic Private Watcher";
const ACCOUNT: &str = "acct-private-a";
const QUERY: &str = "private+picker@example";
const DELAY: Duration = Duration::from_millis(750);

fn metadata(id: &str, key: &str, project: &str) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({
        "id":id, "key":key, "fields":{"project":{"key":project}}
    }))
}

async fn mount_issue(server: &MockServer, delay: Duration) {
    for locator in ["PROJ-1", ID] {
        Mock::given(method("GET"))
            .and(path(format!("{API}/issue/{locator}")))
            .and(query_param("fields", "project"))
            .respond_with(metadata(ID, "PROJ-1", "PROJ").set_delay(delay))
            .mount(server)
            .await;
    }
}

async fn http(
    broker: &RunningBroker,
    token: &str,
    action: &str,
    inputs: Value,
) -> (reqwest::StatusCode, Value) {
    let response = reqwest::Client::new()
        .post(format!("{}/v1/invoke/jira/{action}", broker.public_url()))
        .bearer_auth(token)
        .header(REQUEST_ID_HEADER, uuid::Uuid::new_v4().to_string())
        .json(&json!({"inputs":inputs}))
        .send()
        .await
        .unwrap();
    (response.status(), response.json().await.unwrap())
}

fn tool<'a>(listing: &'a Value, action: &str) -> &'a Value {
    listing["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|tool| tool["_meta"]["agent-access/action"] == action)
        .unwrap_or_else(|| panic!("{action} missing from tools/list"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watcher_picker_roster_and_grants_use_issue_scope_and_selected_credential() {
    let server = MockServer::start().await;
    mount_issue(&server, Duration::ZERO).await;
    let candidate = json!({"accountId":ACCOUNT,"displayName":SECRET_NAME,"emailAddress":"private-roster@example.test"});
    Mock::given(method("GET"))
        .and(path(format!("{API}/user/viewissue/search")))
        .and(query_param("issueKey", "PROJ-1"))
        .and(query_param("query", QUERY))
        .and(query_param("startAt", "998"))
        .and(query_param("maxResults", "2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([candidate])))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{API}/issue/{ID}/watchers")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "watchCount":8, "isWatching":false, "watchers":[
                {"displayName":"withheld"}, {"accountId":"zzz","active":true},
                {"accountId":ACCOUNT, "displayName":SECRET_NAME, "active":false}
            ]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{API}/issue/OTHER-1")))
        .respond_with(metadata("99999", "OTHER-1", "OTHER"))
        .mount(&server)
        .await;
    let broker = gateway::start(&server, &[SEARCH], Some(&[LIST])).await;
    let selected = provider_actions::run(
        &broker,
        &[
            "jira",
            "issue",
            "watcher",
            "candidate",
            "search",
            "PROJ-1",
            "--query",
            QUERY,
            "--start-at",
            "998",
        ],
    );
    let selected = &selected["result"];
    assert_eq!(selected["items"][0]["accountId"], ACCOUNT, "{selected}");
    assert_eq!(selected["items"][0]["displayName"], SECRET_NAME);
    assert!(selected["items"][0].get("emailAddress").is_none());
    assert_eq!(selected["issue"]["id"], ID);
    assert_eq!(selected["nextStartAt"], Value::Null);

    let (status, roster) = http(
        &broker,
        "agent-token",
        LIST,
        json!({"issue":"PROJ-1","expectedIssueId":ID,"maxResults":1}),
    )
    .await;
    assert!(status.is_success(), "{roster}");
    let roster = &roster["result"];
    assert_eq!(roster["items"].as_array().unwrap().len(), 1);
    assert_eq!(roster["items"][0]["accountId"], ACCOUNT);
    assert_eq!(roster["watchCount"], 8);
    assert_eq!(roster["isWatching"], false);
    assert_eq!(roster["nextStartAt"], 1);

    for (action, input) in [
        (LIST, json!({"issue":"OTHER-1"})),
        (ADD, json!({"issue":"PROJ-1","accountIds":[ACCOUNT]})),
    ] {
        let (status, denied) = http(&broker, "agent-token", action, input).await;
        assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{denied}");
        assert_eq!(denied["decision"], "deny");
        assert!(denied["result"].is_null());
    }
    let requests = server.received_requests().await.unwrap();
    let credential = |suffix: &str| {
        requests
            .iter()
            .find(|r| r.url.path().ends_with(suffix))
            .unwrap()
            .headers["authorization"]
            .to_str()
            .unwrap()
    };
    assert_eq!(
        credential("viewissue/search"),
        format!("Basic {}", BASE64.encode("service@example.com:jira-token"))
    );
    assert_eq!(credential("/watchers"), "Bearer jira-per-user-token");
    assert!(requests.iter().all(|r| r.method.as_str() == "GET"));
    let audit = broker.audit().unwrap().text();
    for action in [SEARCH, LIST] {
        assert!(audit.contains(action));
    }
    for sensitive in [
        ACCOUNT,
        SECRET_NAME,
        QUERY,
        "private-roster@example.test",
        "withheld",
    ] {
        assert!(
            !audit.contains(sensitive),
            "watcher identity leaked into audit"
        );
    }
    stop(broker).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watcher_writes_do_not_disclose_an_issue_only_the_lookup_account_can_see() {
    let server = MockServer::start().await;
    let canonical = "PROJ-872";
    let hidden_id = "1287419382";
    let lookup = format!(
        "Basic {}",
        BASE64.encode("lookup@example.com:jira-lookup-token")
    );
    let execution = format!("Basic {}", BASE64.encode("service@example.com:jira-token"));
    Mock::given(method("GET"))
        .and(path(format!("{API}/issue/PROJ-1")))
        .and(wiremock::matchers::header("authorization", lookup.as_str()))
        .respond_with(metadata(hidden_id, canonical, "PROJ"))
        .expect(4)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{API}/issue/{hidden_id}")))
        .and(wiremock::matchers::header(
            "authorization",
            execution.as_str(),
        ))
        .respond_with(ResponseTemplate::new(404))
        .expect(2)
        .mount(&server)
        .await;
    let broker = gateway::start(&server, &[ADD, REMOVE], None).await;
    for action in [ADD, REMOVE] {
        let (status, body) = http(
            &broker,
            "agent-token",
            action,
            json!({"issue":"PROJ-1","accountIds":[ACCOUNT]}),
        )
        .await;
        assert!(status.is_client_error(), "{body}");
        assert!(body.pointer("/result/items").is_none(), "{body}");
        for private in [canonical, hidden_id, ACCOUNT] {
            assert!(!body.to_string().contains(private), "disclosed {private}");
        }
    }
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 6);
    assert!(requests.iter().all(|r| r.method.as_str() == "GET"));
    stop(broker).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watcher_partial_receipts_reach_cli_http_mcp_and_json_send() {
    let server = MockServer::start().await;
    mount_issue(&server, Duration::ZERO).await;
    let collection = format!("{API}/issue/{ID}/watchers");
    for (account, status) in [(ACCOUNT, 204), ("acct-throttled", 429)] {
        Mock::given(method("POST"))
            .and(path(&collection))
            .and(body_json(json!(account)))
            .respond_with(ResponseTemplate::new(status).insert_header("Retry-After", "2"))
            .expect(4)
            .mount(&server)
            .await;
    }
    let broker = gateway::start(&server, &[ADD], None).await;
    let inputs =
        json!({"issue":"PROJ-1","accountIds":[ACCOUNT,"acct-throttled","acct-unattempted"]});
    let partial = |body: &Value| {
        assert_eq!(body["reasonCode"], "mutation_verification_failed", "{body}");
        let result = &body["result"];
        assert_eq!(result["status"], "partial");
        assert_eq!(
            result["items"],
            json!([
                {"accountId":ACCOUNT,"status":"accepted"},
                {"accountId":"acct-throttled","status":"not_applied","reason":"rate_limited"},
                {"accountId":"acct-unattempted","status":"not_attempted"}
            ])
        );
        assert_eq!(result["mutationStatus"], "applied_unverified");
        assert_eq!(result["retrySafe"], false);
    };
    let (status, body) = http(&broker, "agent-token", ADD, inputs.clone()).await;
    assert!(!status.is_success());
    partial(&body);

    let output = provider_actions::command(&broker)
        .args([
            "jira",
            "issue",
            "watcher",
            "add",
            "PROJ-1",
            "--account-id",
            ACCOUNT,
            "--account-id",
            "acct-throttled",
            "--account-id",
            "acct-unattempted",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    partial(&serde_json::from_slice(&output.stderr).unwrap());

    let request = json!({"version":"agent-access.send.v2","kind":"invoke","service":"jira","action":ADD,"inputs":inputs});
    let destination = broker.directory().join("watcher-output.json");
    std::fs::write(&destination, "original destination").unwrap();
    let sent = provider_actions::command(&broker)
        .args(["send", "--request-json", &request.to_string(), "--output"])
        .arg(&destination)
        .output()
        .unwrap();
    assert!(!sent.status.success());
    partial(&serde_json::from_slice(&sent.stdout).unwrap());
    assert_eq!(
        std::fs::read_to_string(destination).unwrap(),
        "original destination"
    );

    let remote = HttpMcp::start(&broker, "jira", "agent-token", false).await;
    let catalog = remote.list().await;
    let response = remote
        .call(tool(&catalog, ADD), json!({"inputs":inputs}))
        .await;
    assert_eq!(response["isError"], true);
    partial(&response["structuredContent"]);
    remote.close().await;

    let writes = server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .filter(|r| r.method.as_str() == "POST")
        .count();
    assert_eq!(writes, 8);
    let audit = broker.audit().unwrap().text();
    for value in [ACCOUNT, "acct-throttled", "acct-unattempted"] {
        assert!(!audit.contains(value));
    }
    stop(broker).await;
}

async fn qualify_full_batch(stdio: bool) {
    let server = MockServer::start().await;
    mount_issue(&server, DELAY).await;
    Mock::given(method(if stdio { "DELETE" } else { "POST" }))
        .and(path(format!("{API}/issue/{ID}/watchers")))
        .respond_with(ResponseTemplate::new(204).set_delay(DELAY))
        .expect(10)
        .mount(&server)
        .await;
    let action = if stdio { REMOVE } else { ADD };
    let broker = gateway::start(&server, &[action], None).await;
    let accounts = (0..10)
        .map(|i| format!("private-watcher-{i}"))
        .collect::<Vec<_>>();
    let (envelope, elapsed) = if stdio {
        // The harness normally gives a stdio request 15s. Leave the CLI's own default
        // timeout in effect and measure the user-facing round trip against 30s.
        let mut process = StdioMcp::start_with_timeout(
            provider_actions::command(&broker),
            Duration::from_secs(35),
        );
        process.request("initialize", json!({"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"watcher-latency","version":"1"}})).await;
        process.notify("notifications/initialized", json!({}));
        let listed = process.request("tools/list", json!({})).await;
        let name = &tool(&listed, action)["name"];
        let started = Instant::now();
        let response = process.request("tools/call", json!({"name":name,"arguments":{"inputs":{"issue":"PROJ-1","accountIds":accounts}}})).await;
        let elapsed = started.elapsed();
        assert_eq!(response["result"]["isError"], false, "{response}");
        process.finish().await;
        (response["result"]["structuredContent"].clone(), elapsed)
    } else {
        let mut command = provider_actions::command(&broker);
        command.args(["jira", "issue", "watcher", "add", "PROJ-1"]);
        for account in &accounts {
            command.args(["--account-id", account]);
        }
        let started = Instant::now();
        let output = command.output().unwrap();
        let elapsed = started.elapsed();
        assert_success("full watcher batch", &output);
        (
            serde_json::from_slice::<Value>(&output.stdout).unwrap(),
            elapsed,
        )
    };
    assert!(
        elapsed < Duration::from_secs(30),
        "{action} took {elapsed:?}"
    );
    assert_eq!(envelope["result"]["status"], "complete", "{envelope}");
    let expected = accounts
        .iter()
        .map(|id| json!({"accountId":id,"status":"accepted"}))
        .collect::<Vec<_>>();
    assert_eq!(envelope["result"]["items"], json!(expected));
    let requests = server.received_requests().await.unwrap();
    assert_eq!(
        requests.len(),
        22,
        "two lookup/confirmation reads, ten visibility checks and ten writes"
    );
    let writes = requests.iter().filter(|r| r.method.as_str() != "GET");
    for (request, id) in writes.zip(&accounts) {
        if stdio {
            assert_eq!(
                request.url.query_pairs().collect::<Vec<_>>(),
                [("accountId".into(), id.as_str().into())]
            );
            assert!(request.body.is_empty());
        } else {
            assert_eq!(request.body_json::<String>().unwrap(), *id);
            assert!(request.url.query().is_none());
        }
    }
    eprintln!(
        "{action}: ten accounts, {} gateway requests at 750ms, elapsed {elapsed:?}",
        requests.len()
    );
    stop(broker).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watcher_full_batch_typed_cli_default_timeout() {
    qualify_full_batch(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watcher_full_batch_stdio_mcp_default_timeout() {
    qualify_full_batch(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watcher_write_stops_on_cross_project_move_despite_broad_jira_access() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("{API}/issue/PROJ-1")))
        .respond_with(metadata(ID, "PROJ-1", "PROJ"))
        .mount(&server)
        .await;
    let writes = Arc::new(AtomicUsize::new(0));
    let observed = writes.clone();
    Mock::given(method("GET"))
        .and(path(format!("{API}/issue/{ID}")))
        .respond_with(move |_: &Request| {
            if observed.load(Ordering::SeqCst) == 0 {
                metadata(ID, "PROJ-1", "PROJ")
            } else {
                metadata(ID, "OTHER-1", "OTHER")
            }
        })
        .mount(&server)
        .await;
    let recorded = writes.clone();
    Mock::given(method("DELETE"))
        .and(path(format!("{API}/issue/{ID}/watchers")))
        .respond_with(move |_: &Request| {
            recorded.fetch_add(1, Ordering::SeqCst);
            ResponseTemplate::new(204)
        })
        .mount(&server)
        .await;
    let broker = gateway::start(&server, &[REMOVE], None).await;
    let (_, result) = http(
        &broker,
        "agent-token",
        REMOVE,
        json!({"issue":"PROJ-1","accountIds":["acct-1","acct-2","acct-3"]}),
    )
    .await;
    assert_eq!(
        result["result"]["items"],
        json!([
            {"accountId":"acct-1","status":"accepted"},
            {"accountId":"acct-2","status":"not_attempted","reason":"issue_changed"},
            {"accountId":"acct-3","status":"not_attempted"}
        ]),
        "{result}"
    );
    assert!(!result.to_string().contains("OTHER"));
    assert_eq!(writes.load(Ordering::SeqCst), 1);
    stop(broker).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watcher_read_only_token_and_terminal_audit_failure() {
    let server = MockServer::start().await;
    mount_issue(&server, Duration::ZERO).await;
    Mock::given(method("GET"))
        .and(path(format!("{API}/issue/{ID}/watchers")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"watchers":[]})))
        .mount(&server)
        .await;
    let (broker, read_only) = gateway::start_with(
        &server,
        &[LIST, ADD],
        None,
        transitions::configure_read_only_token,
    )
    .await;
    let (status, roster) = http(&broker, &read_only, LIST, json!({"issue":"PROJ-1"})).await;
    assert!(status.is_success(), "{roster}");
    let (status, denied) = http(
        &broker,
        &read_only,
        ADD,
        json!({"issue":"PROJ-1","accountIds":[ACCOUNT]}),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{denied}");
    assert_eq!(denied["decision"], "deny");
    assert!(
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .all(|r| r.method.as_str() == "GET")
    );
    stop(broker).await;

    let broker = gateway::start(&server, &[ADD], None).await;
    let audit = broker.audit().unwrap().path().to_path_buf();
    // The first ordinary audit can be deferred until after the provider
    // responds. Ensure the test has an actual file to move at that point.
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&audit)
        .unwrap();
    let saved = broker.directory().join("saved-audit.jsonl");
    let (path_to_break, backup) = (audit.clone(), saved.clone());
    Mock::given(method("POST"))
        .and(path(format!("{API}/issue/{ID}/watchers")))
        .and(body_json(json!(ACCOUNT)))
        .respond_with(move |_: &Request| {
            std::fs::rename(&path_to_break, &backup).unwrap();
            std::fs::create_dir(&path_to_break).unwrap();
            ResponseTemplate::new(204)
        })
        .expect(1)
        .mount(&server)
        .await;
    let (status, delivered) = http(
        &broker,
        "agent-token",
        ADD,
        json!({"issue":"PROJ-1","accountIds":[ACCOUNT]}),
    )
    .await;
    broker.flush_audit_for_tests().await;
    std::fs::remove_dir(&audit).unwrap();
    std::fs::rename(&saved, &audit).unwrap();
    assert_eq!(broker.audit_delivery_status()["dropped"], 1);
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(delivered["result"]["status"], "complete");
    assert_eq!(
        delivered["result"]["items"],
        json!([{"accountId":ACCOUNT,"status":"accepted"}])
    );
    assert_eq!(
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| request.method.as_str() == "POST")
            .count(),
        1
    );
    assert!(!broker.audit().unwrap().text().contains(ACCOUNT));
    stop(broker).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watcher_http_mcp_wire_cap_with_and_without_text_copy() {
    let server = MockServer::start().await;
    mount_issue(&server, Duration::ZERO).await;
    let name = SECRET_NAME.repeat(60);
    let watchers: Vec<_> = (0..50)
        .map(|index| {
            json!({
                "accountId": format!("private-roster-{index:02}"), "displayName": name
            })
        })
        .collect();
    Mock::given(method("GET"))
        .and(path(format!("{API}/issue/{ID}/watchers")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"watchers":watchers})))
        .expect(3)
        .mount(&server)
        .await;
    let (broker, ()) = gateway::start_with(&server, &[LIST], None, async |_, doc| {
        doc["mcp"]
            .as_table_mut()
            .unwrap()
            .insert("max_response_bytes".into(), (64_i64 * 1024).into());
        (None, ())
    })
    .await;

    // A 25-row structured page fits until the optional text copy duplicates it.
    // A 50-row page exceeds the minimum supported wire cap either way.
    for (text_copy, rows, overflows) in [(false, 25, false), (true, 25, true), (false, 50, true)] {
        let client = HttpMcp::start(&broker, "jira", "agent-token", text_copy).await;
        let listed = client.list().await;
        let response = client
            .call(
                tool(&listed, LIST),
                json!({"inputs":{"issue":"PROJ-1","maxResults":rows}}),
            )
            .await;
        assert_eq!(response["isError"], overflows);
        let delivered = &response["structuredContent"];
        if overflows {
            assert_eq!(delivered["error"]["code"], "mcp_response_too_large");
            assert_eq!(delivered["resultAvailable"], false);
            assert_eq!(delivered["retrySafe"], false);
            assert_eq!(delivered["execution"]["completion"], "completed");
            assert!(delivered.get("result").is_none());
            assert!(!response.to_string().contains(SECRET_NAME));
        } else {
            assert_eq!(delivered["result"]["items"].as_array().unwrap().len(), rows);
        }
        client.close().await;
    }
    stop(broker).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watcher_acknowledged_write_survives_local_output_commit_failure() {
    let server = MockServer::start().await;
    mount_issue(&server, Duration::ZERO).await;
    let broker = gateway::start(&server, &[ADD], None).await;
    let destination = broker.directory().join("watcher-result.json");
    let blocked_destination = destination.clone();
    Mock::given(method("POST"))
        .and(path(format!("{API}/issue/{ID}/watchers")))
        .and(body_json(json!(ACCOUNT)))
        .respond_with(move |_: &Request| {
            // The CLI has reserved its temporary file. Prevent the final rename
            // while Jira accepts the membership change.
            std::fs::create_dir(&blocked_destination).unwrap();
            ResponseTemplate::new(204)
        })
        .expect(1)
        .mount(&server)
        .await;
    let output = provider_actions::command(&broker)
        .args([
            "jira",
            "issue",
            "watcher",
            "add",
            "PROJ-1",
            "--account-id",
            ACCOUNT,
            "--output",
        ])
        .arg(&destination)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty());
    let receipt: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(receipt["operationStatus"], "succeeded", "{receipt}");
    assert_eq!(receipt["action"], ADD);
    assert_eq!(receipt["output"]["status"], "failed");
    assert_eq!(receipt["output"]["destinationReplaced"], false);
    assert!(
        receipt["message"]
            .as_str()
            .unwrap()
            .contains("Do not repeat")
    );
    assert!(!receipt.to_string().contains(ACCOUNT));
    assert!(destination.is_dir());
    let requests = server.received_requests().await.unwrap();
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.method.as_str() != "GET")
            .count(),
        1
    );
    stop(broker).await;
}

use super::*;

const ADD: &str = "worklog.add";
const UPDATE: &str = "worklog.update";
const DELETE: &str = "worklog.delete";
const WRITES: &[&str] = &[ADD, UPDATE, DELETE];
const START: &str = "2024-12-14T14:30:00Z";
const UPDATED: &str = "2024-12-14T15:10:00Z";

fn add_inputs() -> Value {
    json!({"issue":"PROJ-1","started":START,"timeSpentSeconds":1800,"contentFormat":"plain_text","content":NOTE})
}

fn acknowledgment(action: &str, estimate: &str) -> Value {
    json!({"operation":action,"issue":issue_ref(),"worklogId":"351","adjustEstimate":estimate})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn personal_writes_preserve_restrictions_and_return_only_acknowledgments() {
    let server = MockServer::start().await;
    mount(&server).await;
    let mut added = entry();
    added["visibility"] = Value::Null;
    let mut edited = entry();
    edited["timeSpentSeconds"] = json!(2400);
    for (verb, suffix, response) in [
        ("POST", "", ResponseTemplate::new(201).set_body_json(added)),
        (
            "PUT",
            "/351",
            ResponseTemplate::new(200).set_body_json(edited),
        ),
        ("DELETE", "/351", ResponseTemplate::new(204)),
    ] {
        Mock::given(method(verb))
            .and(path(format!("{API}/issue/10001/worklog{suffix}")))
            .respond_with(response)
            .mount(&server)
            .await;
    }
    let broker = gateway::start(&server, &[LIST], Some(WRITES)).await;
    for action in WRITES {
        assert_projections(&broker, "jira", action, false, &[]);
    }
    let add = run(
        &broker,
        &[
            "jira",
            "issue",
            "worklog",
            "add",
            "PROJ-1",
            "--started",
            START,
            "--time-spent-seconds",
            "1800",
            "--content-format",
            "plain_text",
            "--content",
            NOTE,
        ],
    );
    assert_eq!(add["result"], acknowledgment(ADD, "leave"));
    let edit = run(
        &broker,
        &[
            "jira",
            "issue",
            "worklog",
            "update",
            "PROJ-1",
            "--worklog-id",
            "351",
            "--expected-updated",
            UPDATED,
            "--time-spent-seconds",
            "2400",
            "--adjust-estimate",
            "auto",
        ],
    );
    assert_eq!(edit["result"], acknowledgment(UPDATE, "auto"));
    let delete = run(
        &broker,
        &[
            "jira",
            "issue",
            "worklog",
            "delete",
            "PROJ-1",
            "--worklog-id",
            "351",
            "--expected-updated",
            UPDATED,
            "--expected-issue-id",
            "10001",
        ],
    );
    assert_eq!(delete["result"], acknowledgment(DELETE, "leave"));

    let requests = server.received_requests().await.unwrap();
    assert_requests(
        &requests,
        &[
            LOOKUP,
            LOOKUP,
            CONFIRM,
            "POST /issue/10001/worklog",
            LOOKUP,
            LOOKUP,
            CONFIRM,
            ITEM,
            CONFIRM,
            "PUT /issue/10001/worklog/351",
            LOOKUP,
            LOOKUP,
            CONFIRM,
            ITEM,
            CONFIRM,
            "DELETE /issue/10001/worklog/351",
        ],
    );
    assert!(
        requests
            .iter()
            .all(|r| r.headers["authorization"] == "Bearer jira-per-user-token")
    );
    let writes = requests
        .iter()
        .filter(|request| request.method.as_str() != "GET")
        .collect::<Vec<_>>();
    assert_eq!(writes[0].url.query(), Some("adjustEstimate=leave"));
    assert_eq!(
        writes[0].body_json::<Value>().unwrap(),
        json!({
            "started":"2024-12-14T14:30:00.000+0000","timeSpentSeconds":1800,"comment":jira_adf_text(NOTE)
        })
    );
    assert_eq!(writes[1].url.query(), Some("adjustEstimate=auto"));
    assert_eq!(
        writes[1].body_json::<Value>().unwrap(),
        json!({
            "timeSpentSeconds":2400,"visibility":{"type":"group","identifier":"private-group"}
        })
    );
    assert_eq!(writes[2].url.query(), Some("adjustEstimate=leave"));
    assert!(writes[2].body.is_empty());

    let cases: &[(&str, Value, &Value, &[&str])] = &[
        (ADD, add_inputs(), &add["result"], &[]),
        (
            UPDATE,
            json!({"issue":"PROJ-1","worklogId":"351","expectedUpdated":UPDATED,"timeSpentSeconds":2400,"adjustEstimate":"auto"}),
            &edit["result"],
            &[],
        ),
        (
            DELETE,
            json!({"issue":"PROJ-1","worklogId":"351","expectedUpdated":UPDATED,"expectedIssueId":"10001"}),
            &delete["result"],
            &[],
        ),
    ];
    for (action, inputs, expected, _) in cases {
        assert_eq!(&send(&broker, "jira", action, inputs)["result"], *expected);
    }
    check_mcp(&broker, cases).await;
    for action in [UPDATE, DELETE] {
        assert!(audited_inputs(&broker, action).iter().all(|inputs| {
            inputs
                .as_array()
                .unwrap()
                .contains(&audit_input("worklogId", "Worklog ID", "351"))
        }));
    }
    check_audit(&broker, WRITES);
    stop(broker).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stale_worklogs_stop_before_dispatch_and_failed_add_is_not_replayed() {
    let server = MockServer::start().await;
    mount(&server).await;
    Mock::given(method("POST"))
        .and(path(format!("{API}/issue/10001/worklog")))
        .respond_with(ResponseTemplate::new(503).set_body_string("private failure message"))
        .expect(1)
        .mount(&server)
        .await;
    let broker = gateway::start(&server, &[LIST], Some(WRITES)).await;
    let response = invoke(
        &broker,
        "agent-token",
        DELETE,
        json!({
            "issue":"PROJ-1","worklogId":"351","expectedUpdated":"2024-12-14T15:09:00Z"
        }),
    )
    .await;
    assert!(!response.status().is_success());
    let stale = response.json::<Value>().await.unwrap();
    assert_eq!(stale["reasonCode"], "version_conflict");
    assert!(stale["result"].is_null());
    assert!(!stale.to_string().contains(NOTE));
    assert_requests(
        &server.received_requests().await.unwrap(),
        &[LOOKUP, LOOKUP, CONFIRM, ITEM],
    );

    let http = HttpMcp::start(&broker, "jira", "agent-token", true).await;
    let listing = http.list().await;
    let failed = http
        .call(tool(&listing, ADD), json!({"inputs":add_inputs()}))
        .await;
    assert_eq!(failed["isError"], true);
    assert_eq!(
        failed["structuredContent"]["result"]["mutationStatus"],
        "unknown"
    );
    assert_eq!(failed["structuredContent"]["result"]["retrySafe"], false);
    assert!(!failed.to_string().contains("private failure message"));
    assert!(!failed.to_string().contains(NOTE));
    http.close().await;
    assert!(
        !broker
            .audit()
            .unwrap()
            .text()
            .contains("private failure message")
    );
    check_audit(&broker, &[ADD, DELETE]);
    stop(broker).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn service_write_grants_fail_startup_and_read_only_tokens_cannot_write() {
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
    document["policy"]["grants"][0]["actions"] = toml::Value::try_from(WRITES).unwrap();
    let error = application
        .config_document(toml::to_string(&document).unwrap())
        .start()
        .await
        .expect_err("service worklog grants must fail configuration");
    let errors = error
        .downcast_ref::<agent_access_core::ConfigError>()
        .unwrap()
        .errors();
    for action in WRITES {
        let expected = format!("credential mode service is unsupported for jira.{action}");
        assert!(
            errors.iter().any(|error| error.contains(&expected)),
            "{errors:?}"
        );
    }

    let server = MockServer::start().await;
    mount(&server).await;
    let (broker, token) = gateway::start_with(
        &server,
        &[LIST],
        Some(WRITES),
        async |application, document| {
            let token = transitions::configure_read_only_token(application, document).await;
            document["policy"]["grants"][1]
                .as_table_mut()
                .unwrap()
                .insert(
                    "execution_contexts".into(),
                    toml::Value::try_from(vec!["default"]).unwrap(),
                );
            token
        },
    )
    .await;
    let denied = invoke(&broker, &token, ADD, add_inputs()).await;
    assert_eq!(denied.status(), reqwest::StatusCode::FORBIDDEN);
    assert_eq!(
        denied.json::<Value>().await.unwrap()["reason"],
        "broker token is read-only"
    );
    assert!(server.received_requests().await.unwrap().is_empty());
    stop(broker).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn accepted_add_with_lost_terminal_audit_returns_the_acknowledgment_once() {
    let server = MockServer::start().await;
    mount(&server).await;
    let broker = gateway::start(&server, &[LIST], Some(WRITES)).await;
    let audit = broker.audit().unwrap().path().to_path_buf();
    // The first ordinary audit can be deferred until after the provider
    // responds. Ensure the test has an actual file to move at that point.
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&audit)
        .unwrap();
    let saved = broker.directory().join("saved-audit.jsonl");
    let (original, backup) = (audit.clone(), saved.clone());
    Mock::given(method("POST"))
        .and(path(format!("{API}/issue/10001/worklog")))
        .respond_with(move |_: &Request| {
            std::fs::rename(&original, &backup).unwrap();
            std::fs::create_dir(&original).unwrap();
            ResponseTemplate::new(201).set_body_json(json!({"id":"351","issueId":"10001"}))
        })
        .expect(1)
        .mount(&server)
        .await;
    let response = invoke(&broker, "agent-token", ADD, add_inputs()).await;
    broker.flush_audit_for_tests().await;
    std::fs::remove_dir(&audit).unwrap();
    std::fs::rename(&saved, &audit).unwrap();
    assert_eq!(broker.audit_delivery_status()["dropped"], 1);
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let delivered = response.json::<Value>().await.unwrap();
    assert_eq!(delivered["result"], acknowledgment(ADD, "leave"));
    assert!(!delivered.to_string().contains(NOTE));
    assert!(!broker.audit().unwrap().text().contains(NOTE));
    assert_requests(
        &server.received_requests().await.unwrap(),
        &[LOOKUP, LOOKUP, CONFIRM, "POST /issue/10001/worklog"],
    );
    stop(broker).await;
}

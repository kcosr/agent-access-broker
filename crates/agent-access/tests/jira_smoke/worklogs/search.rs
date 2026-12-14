use super::*;

const SEARCH: &str = "worklog.search";
const JQL: &str = r#"worklogAuthor = "acct-private" AND worklogComment ~ "Private worklog note""#;
const UPSTREAM_TOKEN: &str = "private-jira-next-page";

async fn mount_search(server: &MockServer) {
    Mock::given(method("GET")).and(path(format!("{API}/search/jql")))
        .respond_with(|request: &Request| {
            let query = request.url.query_pairs().collect::<BTreeMap<_,_>>();
            let issue = json!({"id":"10001","key":"PROJ-1","fields":{
                "project":{"key":"PROJ"},"summary":"private summary","worklog":{"worklogs":[entry()]}
            }});
            let page = if query["maxResults"]=="2" {
                json!({"issues":[issue,{"id":"20002","key":"HIDDEN-2","fields":{"project":{"key":"HIDDEN"}}}],"isLast":true})
            } else if query.contains_key("nextPageToken") {
                json!({"issues":[{"id":"10002","key":"PROJ-2","fields":{"project":{"key":"PROJ"}}}],"startAt":1,"isLast":true})
            } else {
                json!({"issues":[issue],"isLast":false,"nextPageToken":UPSTREAM_TOKEN})
            };
            ResponseTemplate::new(200).set_body_json(page)
        }).mount(server).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn candidates_are_project_only_and_continuations_work_across_clients() {
    let server = MockServer::start().await;
    mount_search(&server).await;
    let broker = gateway::start(&server, &[SEARCH, "search"], None).await;
    assert_projections(&broker, "jira", SEARCH, true, &["/result/issues"]);
    let mut typed = vec![
        "jira",
        "issue",
        "worklog",
        "search",
        "--jql",
        JQL,
        "--project",
        "PROJ",
        "--max-results",
        "1",
    ];
    let first = run(&broker, &typed);
    assert_eq!(first["result"]["issues"], json!([issue_ref()]));
    let token = first["result"]["nextPageToken"].as_str().unwrap();
    assert!(!token.is_empty());
    assert!(!first.to_string().contains(UPSTREAM_TOKEN));

    let inputs = json!({"query":{"type":"jql","value":JQL},"projects":["PROJ"],"maxResults":1,"nextPageToken":token});
    let last = send(&broker, "jira", SEARCH, &inputs);
    let last = &last["result"];
    assert_eq!(last["issues"][0]["key"], "PROJ-2");
    assert_eq!(last["isLast"], true);
    typed.extend(["--next-page-token", token]);
    assert_eq!(&run(&broker, &typed)["result"], last);
    assert!(last["nextPageToken"].is_null());
    assert_eq!(&sensitive_read(&broker, SEARCH, inputs.clone()).await, last);
    let invoked = run(
        &broker,
        &[
            "invoke",
            "jira.worklog.search",
            "--input-json",
            &inputs.to_string(),
        ],
    );
    assert_eq!(&invoked["result"], last);
    check_mcp(
        &broker,
        &[(SEARCH, inputs.clone(), last, &["/result/issues"])],
    )
    .await;

    let requests = server.received_requests().await.unwrap();
    for (index, request) in requests.iter().enumerate() {
        assert_eq!(request.url.path(), format!("{API}/search/jql"));
        let query = request.url.query_pairs().collect::<BTreeMap<_, _>>();
        assert_eq!(query["fields"], "project");
        assert_eq!(query["jql"], format!("({JQL}) AND project IN (PROJ)"));
        assert_eq!(query["maxResults"], "1");
        assert_eq!(
            query.get("nextPageToken").map(|s| s.as_ref()),
            (index != 0).then_some(UPSTREAM_TOKEN)
        );
    }
    let wrong_action = json!({"query":{"type":"jql","value":"status = Open"},"projects":["PROJ"],"maxResults":1,"nextPageToken":token});
    for (action, inputs, reason) in [
        ("search", wrong_action, "input_invalid"),
        (LIST, json!({"issue":"PROJ-1"}), "scope_unresolved"),
        (
            SEARCH,
            json!({"query":{"type":"jql","value":"worklogAuthor = currentUser()"}}),
            "input_invalid",
        ),
        (
            SEARCH,
            json!({"query":{"type":"jql","value":JQL},"projects":["OTHER"]}),
            "service_action_denied",
        ),
    ] {
        let denied = invoke(&broker, "agent-token", action, inputs).await;
        assert!(!denied.status().is_success());
        assert_eq!(denied.json::<Value>().await.unwrap()["reasonCode"], reason);
    }
    assert_eq!(
        server.received_requests().await.unwrap().len(),
        requests.len()
    );

    let rejected = invoke(
        &broker,
        "agent-token",
        SEARCH,
        json!({"query":{"type":"jql","value":JQL},"maxResults":2}),
    )
    .await;
    assert!(!rejected.status().is_success());
    let rejected = rejected.json::<Value>().await.unwrap();
    assert_eq!(rejected["reasonCode"], "scope_unresolved");
    assert!(rejected["result"].is_null());
    assert!(!rejected.to_string().contains("HIDDEN-2"));

    let audit = broker.audit().unwrap();
    let records = audit.require_action("jira", SEARCH);
    let facts = &records[0]["providerAudit"];
    assert_eq!(facts["queryAstVersion"], 6);
    assert_eq!(facts["queryShape"]["filter"]["type"], "and");
    assert_eq!(
        records.last().unwrap()["providerAudit"]["searchResultValidation"]["issueIndex"],
        1
    );
    let text = serde_json::to_string(&records).unwrap();
    for private in [
        NOTE,
        "acct-private",
        "PROJ-1",
        "HIDDEN-2",
        "canonicalCallerJqlHash",
        "textOperandHashes",
        "private summary",
        UPSTREAM_TOKEN,
        token,
    ] {
        assert!(!text.contains(private), "candidate data leaked into audit");
    }
    stop(broker).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn time_report_checks_each_author_and_instant_and_flags_gaps() {
    use chrono::DateTime;
    let server = MockServer::start().await;
    mount_metadata(&server).await;
    mount_search(&server).await;
    // Only the first row falls in the requested work week for this account.
    let rows = [
        (Some("acct-private"), "2026-12-06T19:00:00.000-0500"),
        (Some("other"), "2026-12-07T00:00:00.000+0000"),
        (Some("acct-private"), "2026-12-14T00:00:00.000+0000"),
        (None, "2026-12-10T14:30:00.000+0000"),
    ].into_iter().enumerate().map(|(index,(author,started))|json!({
        "id":(index+1).to_string(),"issueId":"10001","author":author.map(|id|json!({"accountId":id})),
        "started":started,"timeSpentSeconds":1800
    })).collect::<Vec<_>>();
    Mock::given(method("GET"))
        .and(path(format!("{API}/issue/10001/worklog")))
        .and(query_param("startedAfter", "1796601599999"))
        .and(query_param("startedBefore", "1797206400001"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"total":4,"worklogs":rows})))
        .expect(1)
        .mount(&server)
        .await;
    let broker = gateway::start(&server, &[SEARCH, LIST], None).await;
    let candidates=sensitive_read(&broker,SEARCH,json!({
        "query":{"type":"jql","value":r#"worklogAuthor = "acct-private" AND worklogDate >= 2026-12-06 AND worklogDate < 2026-12-15"#},
        "projects":["PROJ"],"maxResults":1
    })).await;
    // A one-page search budget leaves more candidates to check.
    assert!(candidates["nextPageToken"].is_string());
    let issue = &candidates["issues"][0];
    let list = sensitive_read(
        &broker,
        LIST,
        json!({"issue":issue["key"],"expectedIssueId":issue["id"],
        "startedAfter":1796601599999_i64,"startedBefore":1797206400001_i64}),
    )
    .await;
    let mut missing_author = false;
    let mut subtotal = 0_i64;
    for row in list["worklogs"].as_array().unwrap() {
        let Some(id) = row["author"]["accountId"].as_str() else {
            missing_author = true;
            continue;
        };
        let start = DateTime::parse_from_rfc3339(row["started"].as_str().unwrap())
            .unwrap()
            .timestamp_millis();
        if id == "acct-private" && (1_796_601_600_000..1_797_206_400_000).contains(&start) {
            subtotal = subtotal
                .checked_add(row["timeSpentSeconds"].as_i64().unwrap())
                .unwrap();
        }
    }
    assert_eq!(subtotal, 1800);
    assert!(missing_author);
    stop(broker).await;
}

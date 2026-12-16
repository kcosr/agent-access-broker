use super::*;

pub(super) const ISSUE_SEARCH_PATH: &str = "/sonarqube/api/issues/search";
const GATE_PATH: &str = "/sonarqube/api/qualitygates/project_status";
const MEASURES_PATH: &str = "/sonarqube/api/measures/component";
pub(super) const PR: &str = "42";
const OTHER_PR: &str = "43";
pub(super) const FOREIGN_PROJECT: &str = "Private:Foreign-project";
const PRIVATE_FIELD: &str = "PRIVATE_UNPROJECTED_SONAR_DATA";
const CURSOR_PROJECTS: &str = "cursor-token-projects";

fn sonar_read(route: &str, query: &[(&str, &str)]) -> MockBuilder {
    sonar_read_with_token(route, query, SONAR_TOKEN)
}

pub(super) fn sonar_read_with_token(
    route: &str,
    query: &[(&str, &str)],
    token: &str,
) -> MockBuilder {
    let mut builder = Mock::given(method("GET"))
        .and(path(route))
        .and(header("authorization", format!("Bearer {token}")));
    for (name, value) in query {
        builder = builder.and(query_param(*name, *value));
    }
    builder
}

pub(super) fn assert_read(request: &Request, route: &str, query: &[(&str, &str)]) {
    assert_read_with_token(request, route, query, SONAR_TOKEN);
}

pub(super) fn assert_read_with_token(
    request: &Request,
    route: &str,
    query: &[(&str, &str)],
    token: &str,
) {
    assert_eq!(request.method.as_str(), "GET");
    assert_eq!(request.url.path(), route);
    assert_eq!(
        request.headers["authorization"].to_str().unwrap(),
        format!("Bearer {token}")
    );
    assert!(request.body.is_empty());
    let mut actual: Vec<_> = request.url.query_pairs().collect();
    actual.sort_unstable();
    let actual: Vec<_> = actual
        .iter()
        .map(|(key, value)| (key.as_ref(), value.as_ref()))
        .collect();
    let mut expected = query.to_vec();
    expected.sort_unstable();
    assert_eq!(actual, expected);
}

pub(super) async fn mount_project(
    fixture: &SonarFixture,
    project: &str,
    pull_request: Option<&str>,
) {
    let mut query = vec![("component", project)];
    let mut body = project_show(project);
    if let Some(pull_request) = pull_request {
        query.push(("pullRequest", pull_request));
        body["component"]["pullRequest"] = json!(pull_request);
    }
    sonar_read(SHOW_PATH, &query)
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(&fixture.server)
        .await;
}

pub(super) fn issue(project: &str, key: &str, pull_request: Option<&str>) -> Value {
    let mut issue = json!({
        "key": key,
        "project": project,
        "component": format!("{project}:src/events.rs"),
        "rule": "rust:synthetic-rule",
        "message": "Review this event conversion",
        "issueStatus": "OPEN",
        "line": 17,
        "severity": "CRITICAL",
        "type": "BUG",
        "impacts": [
            {"softwareQuality": "RELIABILITY", "severity": "HIGH"},
            {"softwareQuality": "MAINTAINABILITY", "severity": "MEDIUM"}
        ],
        "creationDate": "2026-05-05T08:00:00+0000",
        "updateDate": "2026-05-05T12:00:00+0000",
        "author": PRIVATE_FIELD,
        "comments": [{"markdown": PRIVATE_FIELD}]
    });
    if let Some(pull_request) = pull_request {
        issue["pullRequest"] = json!(pull_request);
    }
    issue
}

pub(super) fn page_result(index: u64, size: u64, total: u64, items: Vec<Value>) -> Value {
    json!({
        "paging": {"pageIndex": index, "pageSize": size, "total": total},
        "issues": items,
        "facets": [{"property": "projects", "values": [{"val": PRIVATE_FIELD, "count": total}]}],
        "components": [{"key": PRIVATE_FIELD}],
        "users": [{"login": PRIVATE_FIELD}]
    })
}

fn page_query<'a>(
    project: &'a str,
    pull_request: Option<&'a str>,
    page: &'a str,
    page_size: &'a str,
) -> Vec<(&'a str, &'a str)> {
    let mut query = vec![
        ("components", project),
        ("s", "CREATION_DATE"),
        ("asc", "true"),
        ("p", page),
        ("ps", page_size),
    ];
    if let Some(pull_request) = pull_request {
        query.push(("pullRequest", pull_request));
    }
    query
}

pub(super) async fn mount_page(fixture: &SonarFixture, query: &[(&str, &str)], body: Value) {
    sonar_read(ISSUE_SEARCH_PATH, query)
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(&fixture.server)
        .await;
}

pub(super) fn config(fixture: &SonarFixture) -> toml::Value {
    toml::from_str(&std::fs::read_to_string(fixture.broker.config_path()).unwrap()).unwrap()
}

pub(super) async fn reload(fixture: &SonarFixture, document: &toml::Value) {
    fixture
        .broker
        .rewrite_config(toml::to_string(document).unwrap())
        .unwrap();
    let outcome = fixture.broker.reload().await.unwrap();
    assert!(outcome.is_success());
}

fn all_agent_grant(grant: &toml::Value) -> bool {
    grant["subjects"][0].as_str() == Some("user:all-agent")
}

#[tokio::test]
async fn pull_request_reads_preserve_mqr_findings_and_current_measurements() {
    let fixture = SonarFixture::start(&["quality_gate.view", "measure.list", "issue.search"]).await;
    mount_project(&fixture, FIRST_PROJECT, Some(PR)).await;
    let root = [("component", FIRST_PROJECT), ("pullRequest", PR)];
    let gate = [("projectKey", FIRST_PROJECT), ("pullRequest", PR)];
    let measures = [
        ("component", FIRST_PROJECT),
        ("pullRequest", PR),
        ("metricKeys", "coverage,new_coverage"),
    ];
    sonar_read(GATE_PATH, &gate)
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "projectStatus": {"status": "ERROR", "conditions": [{
                "metricKey": "new_software_quality_security_issues",
                "status": "ERROR", "comparator": "GT", "errorThreshold": "0", "actualValue": "1"
            }]},
            "ignored": PRIVATE_FIELD
        })))
        .mount(&fixture.server)
        .await;
    sonar_read(MEASURES_PATH, &measures)
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "component": {
                "key": FIRST_PROJECT, "qualifier": "TRK", "pullRequest": PR, "measures": [
                    {"metric": "new_coverage", "period": {"value": "79.1"}, "ignored": PRIVATE_FIELD},
                    {"metric": "ncloc", "value": "350"},
                    {"metric": "coverage", "value": "87.5"}
                ]
            }
        })))
        .mount(&fixture.server)
        .await;
    let mut findings = page_query(FIRST_PROJECT, Some(PR), "1", "10");
    findings.extend([
        ("issueStatuses", "OPEN"),
        ("createdAfter", "2026-05-01T00:00:00+0000"),
        ("createdBefore", "2026-06-01T00:00:00+0000"),
    ]);
    mount_page(
        &fixture,
        &findings,
        page_result(
            1,
            10,
            1,
            vec![issue(FIRST_PROJECT, "finding-one", Some(PR))],
        ),
    )
    .await;

    let (status, response) = fixture
        .invoke(
            EXACT_CALLER,
            "default",
            "quality_gate.view",
            json!({"projectKey": FIRST_PROJECT, "pullRequest": PR}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{response}");
    assert_eq!(
        response["result"],
        json!({
            "projectKey": FIRST_PROJECT, "pullRequest": PR, "status": "ERROR",
            "conditions": [{
                "metricKey": "new_software_quality_security_issues",
                "status": "ERROR", "comparator": "GT", "errorThreshold": "0", "actualValue": "1"
            }]
        })
    );

    let (status, response) = fixture
        .invoke(
            EXACT_CALLER,
            "default",
            "measure.list",
            json!({"projectKey": FIRST_PROJECT, "pullRequest": PR, "metricKeys": ["coverage", "new_coverage"]}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{response}");
    assert_eq!(
        response["result"],
        json!({
            "projectKey": FIRST_PROJECT, "pullRequest": PR, "measures": [
                {"metricKey": "coverage", "value": "87.5"},
                {"metricKey": "new_coverage", "newCodeValue": "79.1"}
            ]
        })
    );

    let (status, response) = fixture
        .invoke(
            EXACT_CALLER,
            "default",
            "issue.search",
            json!({
                "projectKey": FIRST_PROJECT, "pullRequest": PR, "pageSize": 10,
                "issueStatuses": ["OPEN"],
                "createdFrom": "2026-05-01T00:00:00Z",
                "createdBefore": "2026-06-01T00:00:00Z"
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{response}");
    assert_eq!(
        response["result"],
        json!({
            "projectKey": FIRST_PROJECT, "pullRequest": PR, "windowLimited": false,
            "issues": [{
                "issueKey": "finding-one", "projectKey": FIRST_PROJECT, "pullRequest": PR,
                "componentKey": format!("{FIRST_PROJECT}:src/events.rs"), "ruleKey": "rust:synthetic-rule",
                "message": "Review this event conversion", "status": "OPEN", "line": 17,
                "severity": "CRITICAL", "type": "BUG",
                "impacts": [
                    {"softwareQuality": "RELIABILITY", "severity": "HIGH"},
                    {"softwareQuality": "MAINTAINABILITY", "severity": "MEDIUM"}
                ],
                "createdAt": "2026-05-05T08:00:00+0000", "updatedAt": "2026-05-05T12:00:00+0000"
            }]
        })
    );
    let requests = fixture.requests().await;
    assert_eq!(requests.len(), 6);
    assert_read(&requests[0], SHOW_PATH, &root);
    assert_read(&requests[1], GATE_PATH, &gate);
    assert_read(&requests[2], SHOW_PATH, &root);
    assert_read(&requests[3], MEASURES_PATH, &measures);
    assert_read(&requests[4], SHOW_PATH, &root);
    assert_read(&requests[5], ISSUE_SEARCH_PATH, &findings);
    let audit = fixture.broker.audit().unwrap();
    audit.require_action("sonarqube", "issue.search");
    assert!(!audit.text().contains(PRIVATE_FIELD));
    fixture.stop().await;
}

#[tokio::test]
async fn issue_reads_verify_project_ownership_and_the_requested_pull_request() {
    let fixture = SonarFixture::start(&["issue.search", "issue.view"]).await;
    mount_project(&fixture, FIRST_PROJECT, Some(PR)).await;
    mount_project(&fixture, FIRST_PROJECT, Some(OTHER_PR)).await;
    mount_project(&fixture, FIRST_PROJECT, None).await;

    let (status, denied) = fixture
        .invoke(
            EXACT_CALLER,
            "default",
            "issue.search",
            json!({"projectKey": SECOND_PROJECT, "pullRequest": PR}),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{denied}");
    assert_eq!(denied["reasonCode"], "service_action_denied", "{denied}");
    assert!(fixture.requests().await.is_empty());

    for (requested_pr, unexpected) in [
        (PR, issue(FOREIGN_PROJECT, "foreign-finding", Some(PR))),
        (OTHER_PR, issue(FIRST_PROJECT, "foreign-finding", Some(PR))),
    ] {
        let query = page_query(FIRST_PROJECT, Some(requested_pr), "1", "25");
        mount_page(
            &fixture,
            &query,
            page_result(
                1,
                25,
                2,
                vec![
                    issue(FIRST_PROJECT, "owned-finding", Some(requested_pr)),
                    unexpected,
                ],
            ),
        )
        .await;
        let before = fixture.requests().await.len();
        let (status, response) = fixture
            .invoke(
                EXACT_CALLER,
                "default",
                "issue.search",
                json!({"projectKey": FIRST_PROJECT, "pullRequest": requested_pr}),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{response}");
        assert_eq!(response["reasonCode"], "scope_unresolved", "{response}");
        assert!(response.get("result").is_none(), "{response}");
        for token in [
            FOREIGN_PROJECT,
            "foreign-finding",
            "owned-finding",
            PRIVATE_FIELD,
        ] {
            assert!(!response.to_string().contains(token), "{response}");
        }
        let requests = fixture.requests().await;
        assert_eq!(requests.len(), before + 2);
        assert_read(
            &requests[before],
            SHOW_PATH,
            &[("component", FIRST_PROJECT), ("pullRequest", requested_pr)],
        );
        assert_read(&requests[before + 1], ISSUE_SEARCH_PATH, &query);
    }

    for (key, owner) in [
        ("pr-finding", FIRST_PROJECT),
        ("hidden-finding", FOREIGN_PROJECT),
    ] {
        let query = [
            ("components", FIRST_PROJECT),
            ("issues", key),
            ("p", "1"),
            ("ps", "2"),
            ("additionalFields", "transitions"),
        ];
        let mut row = issue(owner, key, Some(PR));
        row["issueStatus"] = json!("IN_SANDBOX");
        row["transitions"] = json!(["accept", "confirm", "reopen", "falsepositive"]);
        mount_page(&fixture, &query, page_result(1, 2, 1, vec![row])).await;

        let before = fixture.requests().await.len();
        let (status, response) = fixture
            .invoke(
                EXACT_CALLER,
                "default",
                "issue.view",
                json!({"projectKey": FIRST_PROJECT, "issueKey": key}),
            )
            .await;
        if owner == FIRST_PROJECT {
            assert_eq!(status, StatusCode::OK, "{response}");
            let result = &response["result"];
            assert_eq!(result["issue"]["issueKey"], key);
            assert_eq!(result["issue"]["pullRequest"], PR);
            assert_eq!(result["issue"]["status"], "IN_SANDBOX");
            let mut available = result["upstreamTransitions"]
                .as_array()
                .unwrap()
                .iter()
                .map(|value| value.as_str().unwrap())
                .collect::<Vec<_>>();
            available.sort_unstable();
            assert_eq!(available, ["accept", "falsepositive", "reopen"]);
        } else {
            assert_eq!(status, StatusCode::FORBIDDEN, "{response}");
            assert_eq!(response["reasonCode"], "scope_unresolved", "{response}");
            assert!(response.get("result").is_none(), "{response}");
            assert!(
                !response.to_string().contains(FOREIGN_PROJECT),
                "{response}"
            );
        }
        let requests = fixture.requests().await;
        assert_eq!(requests.len(), before + 2);
        assert_show_call(&requests[before], FIRST_PROJECT);
        assert_read(&requests[before + 1], ISSUE_SEARCH_PATH, &query);
    }
    let audit = fixture.broker.audit().unwrap();
    audit.require_action("sonarqube", "issue.view");
    let records = audit.text();
    for token in [FOREIGN_PROJECT, "foreign-finding", PRIVATE_FIELD] {
        assert!(!records.contains(token));
    }
    fixture.stop().await;
}

#[tokio::test]
async fn issue_search_uses_grant_precedence_for_the_individual_project() {
    let fixture = SonarFixture::start(&["issue.search"]).await;
    let mut document = config(&fixture);
    let grants = document["policy"]["grants"].as_array_mut().unwrap();
    let broad = grants
        .iter_mut()
        .find(|grant| all_agent_grant(grant))
        .unwrap();
    broad
        .as_table_mut()
        .unwrap()
        .insert("priority".into(), 1.into());
    let mut exact = broad.clone();
    exact["priority"] = 20.into();
    exact["resources"]["resource_ids"] = toml::Value::try_from(["payments"]).unwrap();
    grants.push(exact);
    reload(&fixture, &document).await;
    assert!(fixture.requests().await.is_empty());

    for (project, priority, resource) in [
        (FIRST_PROJECT, 20, "payments"),
        (SECOND_PROJECT, 1, "all-projects"),
    ] {
        mount_project(&fixture, project, None).await;
        let query = page_query(project, None, "1", "25");
        mount_page(&fixture, &query, page_result(1, 25, 0, vec![])).await;
        let before = fixture.requests().await.len();
        let (status, response) = fixture
            .invoke(
                ALL_CALLER,
                "default",
                "issue.search",
                json!({"projectKey": project}),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{response}");
        let id = response["agentRequestId"].as_str().unwrap();
        let audit = fixture.broker.audit().unwrap();
        let records = audit.require_request(id, "sonarqube", "issue.search");
        let matched = records
            .iter()
            .find_map(|record| record["matchedGrant"].as_object())
            .unwrap_or_else(|| panic!("expected matched grant in {records:?}"));
        assert_eq!(matched["priority"], priority);
        assert_eq!(matched["resources"]["resourceIds"], json!([resource]));
        let requests = fixture.requests().await;
        assert_eq!(requests.len(), before + 2);
        assert_show_call(&requests[before], project);
        assert_read(&requests[before + 1], ISSUE_SEARCH_PATH, &query);
    }
    fixture.stop().await;
}

#[tokio::test]
async fn issue_cursor_is_bound_to_authorized_inputs_and_reauthorized_on_every_page() {
    let fixture = SonarFixture::start(&["issue.search"]).await;
    let mut document = config(&fixture);
    let both_contexts = toml::Value::try_from(["default", "internal"]).unwrap();
    let resources = document["policy"]["resources"].as_array_mut().unwrap();
    let all_projects = resources
        .iter_mut()
        .find(|resource| resource["id"].as_str() == Some("all-projects"))
        .unwrap();
    all_projects["allowed_execution_contexts"] = both_contexts.clone();
    let grants = document["policy"]["grants"].as_array_mut().unwrap();
    grants
        .iter_mut()
        .find(|grant| all_agent_grant(grant))
        .unwrap()["execution_contexts"] = both_contexts;
    reload(&fixture, &document).await;
    assert!(fixture.requests().await.is_empty());

    mount_project(&fixture, FIRST_PROJECT, Some(PR)).await;
    let first = page_query(FIRST_PROJECT, Some(PR), "1", "10");
    let second = page_query(FIRST_PROJECT, Some(PR), "2", "10");
    mount_page(&fixture, &first, page_result(1, 10, 10_001, vec![])).await;
    mount_page(
        &fixture,
        &second,
        page_result(2, 10, 12, vec![issue(FIRST_PROJECT, "page-two", Some(PR))]),
    )
    .await;

    let inputs = json!({"projectKey": FIRST_PROJECT, "pullRequest": PR, "pageSize": 10});
    let (status, response) = fixture
        .invoke(ALL_CALLER, "default", "issue.search", inputs.clone())
        .await;
    assert_eq!(status, StatusCode::OK, "{response}");
    assert_eq!(response["result"]["issues"], json!([]));
    assert_eq!(response["result"]["windowLimited"], false);
    let cursor = response["result"]["nextCursor"].as_str().unwrap();
    let mut resumed = inputs;
    resumed["cursor"] = json!(cursor);

    let mut wrong_project = resumed.clone();
    wrong_project["projectKey"] = json!(SECOND_PROJECT);
    let mut wrong_ref = resumed.clone();
    wrong_ref["pullRequest"] = json!(OTHER_PR);
    let mut wrong_size = resumed.clone();
    wrong_size["pageSize"] = json!(25);
    let mut wrong_filter = resumed.clone();
    wrong_filter["issueStatuses"] = json!(["OPEN"]);
    let mut forged = resumed.clone();
    let first_character = if cursor.starts_with('A') { 'B' } else { 'A' };
    forged["cursor"] = json!(format!("{first_character}{}", &cursor[1..]));

    for (caller, context, request) in [
        (ALL_CALLER, "default", wrong_project),
        (ALL_CALLER, "default", wrong_ref),
        (ALL_CALLER, "default", wrong_size),
        (ALL_CALLER, "default", wrong_filter),
        (EXACT_CALLER, "default", resumed.clone()),
        (ALL_CALLER, "internal", resumed.clone()),
        (ALL_CALLER, "default", forged),
    ] {
        let (status, response) = fixture
            .invoke(caller, context, "issue.search", request)
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
        assert_eq!(response["reasonCode"], "input_invalid", "{response}");
        assert!(response.get("result").is_none(), "{response}");
        assert!(!response.to_string().contains(cursor), "{response}");
        assert_eq!(fixture.requests().await.len(), 2);
    }

    let (status, response) = fixture
        .invoke(ALL_CALLER, "default", "issue.search", resumed.clone())
        .await;
    assert_eq!(status, StatusCode::OK, "{response}");
    assert_eq!(response["result"]["issues"][0]["issueKey"], "page-two");
    assert!(response["result"].get("nextCursor").is_none(), "{response}");
    assert_eq!(response["result"]["windowLimited"], false);
    let requests = fixture.requests().await;
    assert_eq!(requests.len(), 4);
    let root = [("component", FIRST_PROJECT), ("pullRequest", PR)];
    assert_read(&requests[0], SHOW_PATH, &root);
    assert_read(&requests[1], ISSUE_SEARCH_PATH, &first);
    assert_read(&requests[2], SHOW_PATH, &root);
    assert_read(&requests[3], ISSUE_SEARCH_PATH, &second);

    let mut revoked = document.clone();
    revoked["policy"]["grants"]
        .as_array_mut()
        .unwrap()
        .retain(|grant| !all_agent_grant(grant));
    reload(&fixture, &revoked).await;
    let (status, response) = fixture
        .invoke(ALL_CALLER, "default", "issue.search", resumed.clone())
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{response}");
    assert_eq!(
        response["reasonCode"], "service_action_denied",
        "{response}"
    );
    assert_eq!(fixture.requests().await.len(), 4);

    reload(&fixture, &document).await;
    let (status, response) = fixture
        .invoke(ALL_CALLER, "default", "issue.search", resumed)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
    assert_eq!(response["reasonCode"], "input_invalid", "{response}");
    assert_eq!(fixture.requests().await.len(), 4);
    let audit = fixture.broker.audit().unwrap();
    audit.require_action("sonarqube", "issue.search");
    assert!(!audit.text().contains(cursor));
    fixture.stop().await;
}

#[tokio::test]
async fn issue_cursor_continuation_enforces_current_broker_token_resources() {
    let (fixture, [original, equivalent, narrowed]) =
        SonarFixture::start_configured(&["issue.search"], async |directory, document| {
            document["policy"]["resource_groups"]
                .as_array_mut()
                .unwrap()
                .push(
                    toml::Value::try_from(json!({
                        "id": CURSOR_PROJECTS,
                        "name": "Cursor token projects",
                        "included_resource_ids": ["all-projects"],
                        "excluded_resource_ids": []
                    }))
                    .unwrap(),
                );
            let scopes = |group| {
                json!({
                    "readOnly": false,
                    "allowedServices": ["sonarqube"],
                    "allowedExecutionContexts": ["default"],
                    "serviceRestrictions": {
                        "sonarqube": {
                            "actions": ["issue.search"],
                            "resources": {"resourceGroupIds": [group]}
                        }
                    }
                })
            };
            issue_fixture_tokens(
                directory,
                document,
                "all-agent",
                [
                    ("Original cursor token", scopes(CURSOR_PROJECTS)),
                    ("Equivalent cursor token", scopes(CURSOR_PROJECTS)),
                    ("Narrower cursor token", scopes("projects-except-payments")),
                ],
            )
            .await
        })
        .await;

    mount_project(&fixture, FIRST_PROJECT, Some(PR)).await;
    let first = page_query(FIRST_PROJECT, Some(PR), "1", "1");
    let second = page_query(FIRST_PROJECT, Some(PR), "2", "1");
    mount_page(
        &fixture,
        &first,
        page_result(1, 1, 2, vec![issue(FIRST_PROJECT, "page-one", Some(PR))]),
    )
    .await;
    mount_page(
        &fixture,
        &second,
        page_result(2, 1, 2, vec![issue(FIRST_PROJECT, "page-two", Some(PR))]),
    )
    .await;
    let generation = fixture.broker.config_generation();
    let mut inputs = json!({"projectKey": FIRST_PROJECT, "pullRequest": PR, "pageSize": 1});
    let (status, response) = fixture
        .invoke_with_broker_token(&original, "issue.search", inputs.clone())
        .await;
    assert_eq!(status, StatusCode::OK, "{response}");
    assert_eq!(response["result"]["issues"][0]["issueKey"], "page-one");
    inputs["cursor"] = json!(response["result"]["nextCursor"].as_str().unwrap());
    assert_eq!(fixture.requests().await.len(), 2);

    let (status, response) = fixture
        .invoke_with_broker_token(&narrowed, "issue.search", inputs.clone())
        .await;
    assert_token_resource_denial(status, &response);
    assert_eq!(fixture.requests().await.len(), 2);

    let (status, response) = fixture
        .invoke_with_broker_token(&equivalent, "issue.search", inputs.clone())
        .await;
    assert_eq!(status, StatusCode::OK, "{response}");
    assert_eq!(response["result"]["issues"][0]["issueKey"], "page-two");
    assert!(response["result"].get("nextCursor").is_none(), "{response}");
    assert_eq!(fixture.broker.config_generation(), generation);
    let requests = fixture.requests().await;
    assert_eq!(requests.len(), 4);
    let root = [("component", FIRST_PROJECT), ("pullRequest", PR)];
    assert_read(&requests[0], SHOW_PATH, &root);
    assert_read(&requests[1], ISSUE_SEARCH_PATH, &first);
    assert_read(&requests[2], SHOW_PATH, &root);
    assert_read(&requests[3], ISSUE_SEARCH_PATH, &second);

    // The original token's group ID stays fixed, but its live membership narrows.
    let mut document = config(&fixture);
    let group = document["policy"]["resource_groups"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|group| group["id"].as_str() == Some(CURSOR_PROJECTS))
        .unwrap();
    group["excluded_resource_ids"] = toml::Value::try_from(["payments"]).unwrap();
    reload(&fixture, &document).await;
    assert!(fixture.broker.config_generation() > generation);
    let (status, response) = fixture
        .invoke_with_broker_token(&original, "issue.search", inputs)
        .await;
    assert_token_resource_denial(status, &response);
    assert_eq!(fixture.requests().await.len(), 4);
    fixture.stop().await;
}

fn assert_token_resource_denial(status: StatusCode, response: &Value) {
    assert_eq!(status, StatusCode::FORBIDDEN, "{response}");
    assert_eq!(
        response["reasonCode"], "service_action_denied",
        "{response}"
    );
    assert_eq!(
        response["reason"], "broker token is not allowed to invoke the resolved resource",
        "{response}"
    );
    assert!(response.get("result").is_none(), "{response}");
}

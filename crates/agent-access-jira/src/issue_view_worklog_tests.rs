//! Expanded issue views exercise the real lookup, issue and collection routes.
use super::*;
use agent_access_provider::test_support::ScopeRequestFixture;
use wiremock::matchers::{header, query_param};

const PROOFS: [&str; 4] = [
    "comment.list",
    "comment.view",
    "worklog.list",
    "worklog.view",
];

fn provider(api: &MockServer) -> JiraProvider {
    let mut config = jira_config();
    config.content.max_body_bytes = 4 * 1024 * 1024;
    config.allowed_upstream_hosts = vec![format!("{}/**", api.uri())];
    let limits = ProviderLimits::default();
    let backend = HttpJiraBackend::new_with_api_base(
        config.clone(),
        limits.clone(),
        Url::parse(&format!("{}/rest/api/3/", api.uri())).unwrap(),
    );
    JiraProvider::with_backend(config, limits, Arc::new(backend))
}

fn issue(id: &str) -> Value {
    json!({
        "id":id, "key":"PROJ-1",
        "fields":{
            "project":{"key":"PROJ"},
            "summary":"visible issue",
            "worklog":{"worklogs":[{"id":"unexpected-embedded-entry"}]}
        }
    })
}

fn page(note: Value) -> Value {
    json!({
        "startAt":0, "maxResults":20, "total":2,
        "worklogs":[{
            "issueId":"10001","id":"7001","timeSpentSeconds":987654,
            "started":"2026-12-14T09:30:00.000-0500","comment":note
        }]
    })
}

fn ok(body: Value) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(body)
}

async fn lookup(api: &MockServer, id: &str) {
    Mock::given(method("GET"))
        .and(path("/rest/api/3/issue/OLD-1"))
        .and(header("Authorization", "Bearer lookup-token"))
        .and(query_param("fields", "project"))
        .respond_with(ok(issue(id)))
        .up_to_n_times(1)
        .mount(api)
        .await;
}

async fn execution(api: &MockServer, route: &str, response: ResponseTemplate) {
    Mock::given(method("GET"))
        .and(path(format!("/rest/api/3/issue/{route}")))
        .and(header("Authorization", "Bearer execution-token"))
        .respond_with(response)
        .mount(api)
        .await;
}

async fn invoke(
    api: &MockServer,
    provider: &JiraProvider,
    comments: bool,
    worklogs: bool,
    proofs: u8,
    recheck_id: &str,
) -> Result<ProviderResult, ProviderError> {
    let inputs = json!({"url":"https://example.atlassian.net/browse/OLD-1","includeComments":comments,"includeWorklogs":worklogs});
    let fixture = ScopeRequestFixture::new("jira", "issue.view", inputs.clone())
        .lookup_credential(bearer_credential("lookup-token"));
    lookup(api, "10001").await;
    let resolved = provider.resolve_scopes(fixture.request()).await.unwrap();
    assert_eq!(resolved.scopes().unwrap()["project"], ["PROJ"]);
    assert_eq!(resolved.state().is_some(), worklogs);
    let mut request = InvocationBuilder::new("jira", "issue.view")
        .inputs(inputs)
        .resources(resolved.scopes().unwrap().clone())
        .credential(bearer_credential("execution-token"))
        .lookup_credential(bearer_credential("lookup-token"));
    if let Some(state) = resolved.state() {
        request = request.state(state.clone());
    }
    for (bit, name) in PROOFS.iter().enumerate() {
        if proofs & (1 << bit) != 0 {
            request = request.authorize_companion_read(*name);
        }
    }
    lookup(api, recheck_id).await;
    provider.invoke_checked(request.build()).await
}

#[tokio::test]
async fn every_expansion_requires_exactly_its_own_pair_before_any_execution_reads() {
    for comments in [false, true] {
        for worklogs in [false, true] {
            for proofs in 0..16 {
                let api = MockServer::start().await;
                let provider = provider(&api);
                let mut full = issue("10001");
                full["fields"]["timetracking"] = json!({"timeSpentSeconds":7654321});
                execution(&api, "PROJ-1", ok(full)).await;
                let comment_path = if worklogs {
                    "10001/comment"
                } else {
                    "PROJ-1/comment"
                };
                execution(&api, comment_path, ok(json!({"comments":[]}))).await;
                execution(&api, "10001/worklog", ok(page(adf_text("private-note")))).await;
                execution(&api, "10001", ok(issue("10001"))).await;
                let result = invoke(&api, &provider, comments, worklogs, proofs, "10001").await;
                let requests = api.received_requests().await.unwrap();
                if (comments && proofs & 0b0011 != 0b0011)
                    || (worklogs && proofs & 0b1100 != 0b1100)
                {
                    let error = result.unwrap_err();
                    assert_eq!(error.reason_code(), ReasonCode::ServiceActionDenied);
                    assert!(error.result.is_none());
                    assert_eq!(requests.len(), 1);
                    continue;
                }
                let response = result.unwrap();
                let mut expected = vec!["OLD-1", "OLD-1", "PROJ-1"];
                if comments {
                    expected.push(comment_path);
                }
                if worklogs {
                    expected.extend(["10001/worklog", "10001"]);
                }
                let paths: Vec<_> = requests
                    .iter()
                    .map(|r| r.url.path().trim_start_matches("/rest/api/3/issue/"))
                    .collect();
                assert_eq!(paths, expected);
                let result = &response.result;
                assert!(!result.to_string().contains("unexpected-embedded-entry"));
                assert_eq!(result["timeTracking"]["timeSpentSeconds"], 7654321);
                assert_eq!(result.get("commentPage").is_some(), comments);
                assert_eq!(result.get("worklogPage").is_some(), worklogs);
                if worklogs {
                    let request = &requests[requests.len() - 2];
                    let query: BTreeMap<_, _> = request.url.query_pairs().collect();
                    assert_eq!(query.len(), 2);
                    assert_eq!(query["startAt"], "0");
                    assert_eq!(query["maxResults"], "20");
                    let page = &result["worklogPage"];
                    assert_eq!(page["includeBodies"], true);
                    assert_eq!(page["nextStartAt"], 1);
                    assert_eq!(page["worklogs"][0]["comment"], adf_text("private-note"));
                    assert_eq!(
                        response.audit.as_ref().unwrap()["worklogs"],
                        json!({"count":1})
                    );
                }
                for metadata in [response.audit, response.object_ids] {
                    let text = metadata.unwrap().to_string();
                    for private in ["private-note", "7654321", "987654", "7001", "2026-12-14"] {
                        assert!(!text.contains(private));
                    }
                }
            }
        }
    }
}

#[tokio::test]
async fn malformed_current_key_fails_before_collection_reads() {
    for key in ["invalid-key", "OTHER-1"] {
        let api = MockServer::start().await;
        let mut full = issue("10001");
        full["key"] = json!(key);
        execution(&api, "PROJ-1", ok(full)).await;
        let error = invoke(&api, &provider(&api), true, true, 15, "10001")
            .await
            .unwrap_err();
        assert_eq!(error.reason_code(), ReasonCode::UpstreamProtocolFailed);
        assert_eq!(api.received_requests().await.unwrap().len(), 3);
        assert!(error.result.is_none());
    }
}

#[tokio::test]
async fn changed_issue_or_lost_visibility_discards_the_entire_view() {
    for (lookup_id, full_id, confirmation, reason, count) in [
        (
            "10002",
            "10001",
            ok(issue("10001")),
            ReasonCode::ScopeUnresolved,
            2,
        ),
        (
            "10001",
            "10002",
            ok(issue("10001")),
            ReasonCode::ScopeUnresolved,
            3,
        ),
        (
            "10001",
            "malformed",
            ok(issue("10001")),
            ReasonCode::UpstreamProtocolFailed,
            3,
        ),
        (
            "10001",
            "10001",
            ok(issue("10002")),
            ReasonCode::ScopeUnresolved,
            6,
        ),
        (
            "10001",
            "10001",
            ResponseTemplate::new(403),
            ReasonCode::UpstreamForbidden,
            6,
        ),
    ] {
        let api = MockServer::start().await;
        execution(&api, "PROJ-1", ok(issue(full_id))).await;
        execution(&api, "10001/comment", ok(json!({"comments":[]}))).await;
        execution(&api, "10001/worklog", ok(page(adf_text("private-note")))).await;
        execution(&api, "10001", confirmation).await;
        let error = invoke(&api, &provider(&api), true, true, 15, lookup_id)
            .await
            .unwrap_err();
        assert_eq!(error.reason_code(), reason);
        assert!(error.result.is_none());
        assert!(!error.message.contains("10002"));
        assert!(!error.message.contains("private-note"));
        assert_eq!(api.received_requests().await.unwrap().len(), count);
    }
}

#[tokio::test]
async fn disabled_tracking_only_fails_the_requested_expansion() {
    let api = MockServer::start().await;
    let provider = provider(&api);
    execution(&api, "PROJ-1", ok(issue("10001"))).await;
    execution(
        &api,
        "10001/worklog",
        ResponseTemplate::new(400).set_body_string("private-disabled"),
    )
    .await;
    let plain = invoke(&api, &provider, false, false, 0, "10001")
        .await
        .unwrap();
    assert_eq!(plain.result.get("timeTracking"), Some(&Value::Null));
    assert!(plain.audit.unwrap().get("timeTracking").is_none());
    assert_eq!(api.received_requests().await.unwrap().len(), 3);
    let error = invoke(&api, &provider, false, true, 15, "10001")
        .await
        .unwrap_err();
    assert_eq!(error.reason_code(), ReasonCode::UpstreamFailed);
    assert!(error.result.is_none());
    assert!(!error.message.contains("private-disabled"));
    assert_eq!(api.received_requests().await.unwrap().len(), 7);
}

#[tokio::test]
async fn worklog_notes_share_the_native_complexity_limit_with_the_issue_and_comments() {
    let api = MockServer::start().await;
    let provider = provider(&api);
    let large = json!({"type":"doc","version":1,"content":vec![json!({"type":"paragraph","content":[]}); 45_000]});
    let mut full = issue("10001");
    full["fields"]["description"] = large.clone();
    execution(&api, "PROJ-1", ok(full)).await;
    execution(
        &api,
        "10001/comment",
        ok(json!({"comments":[{"id":"10011","body":large}]})),
    )
    .await;
    execution(&api, "10001/worklog", ok(page(large))).await;
    execution(&api, "10001", ok(issue("10001"))).await;
    invoke(&api, &provider, false, true, 15, "10001")
        .await
        .unwrap();
    let error = invoke(&api, &provider, true, true, 15, "10001")
        .await
        .unwrap_err();
    assert_eq!(error.reason_code(), ReasonCode::UpstreamProtocolFailed);
    assert!(error.result.is_none());
    assert_eq!(api.received_requests().await.unwrap().len(), 11);
}

#[test]
fn worklog_expansion_requires_a_boolean_and_accepts_no_paging_overrides() {
    for input in [
        json!({"issue":"PROJ-1","includeWorklogs":null}),
        json!({"issue":"PROJ-1","includeWorklogs":"true"}),
        json!({"issue":"PROJ-1","includeWorklogs":1}),
        json!({"issue":"PROJ-1","includeWorklogs":true,"startAt":1}),
        json!({"issue":"PROJ-1","includeWorklogs":true,"expectedIssueId":"10001"}),
    ] {
        assert_eq!(
            parse_issue_view_inputs(&input, &jira_config())
                .unwrap_err()
                .reason_code(),
            ReasonCode::InputInvalid
        );
    }
}

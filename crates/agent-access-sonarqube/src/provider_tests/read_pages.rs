use super::{Fixture, PRIVATE_MESSAGE, PROJECT, SHOW_PATH, TOKEN, resources};
use crate::{SERVICE, USER_TOKEN_PROFILE, upstream::scope_unresolved};
use agent_access_provider::test_support::{
    InvocationBuilder, bearer_credential, credential_with_profile,
};
use agent_access_provider::{
    CredentialMode, Decision, InvocationIdentity, ProviderLimits, ReasonCode,
};
use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

const ISSUES_PATH: &str = "/fixture/sonar/api/issues/search";
const GATE_PATH: &str = "/fixture/sonar/api/qualitygates/project_status";
const MEASURES_PATH: &str = "/fixture/sonar/api/measures/component";
const PROJECT_QUERY_VALUE: &str = "Example%3APayments_v2.0";
const ISSUE: &str = "opaque-issue_1";

fn read_call(action: &str, inputs: Value) -> InvocationBuilder {
    InvocationBuilder::new(SERVICE, action)
        .inputs(inputs)
        .resources(resources(&[PROJECT]))
        .credential(bearer_credential(TOKEN))
}

fn project_proof(reference: Option<(&str, &str)>) -> Value {
    let mut proof = json!({
        "component": {"key": PROJECT, "qualifier": "TRK", "name": "Synthetic project"},
        "ancestors": [],
    });
    if let Some((field, value)) = reference {
        proof["component"][field] = json!(value);
    }
    proof
}

fn issue_row(key: &str) -> Value {
    json!({
        "key": key,
        "project": PROJECT,
        "component": format!("{PROJECT}:src/main.rs"),
        "rule": "rust:S1",
        "issueStatus": "OPEN",
        "message": "Synthetic finding",
        "description": PRIVATE_MESSAGE,
    })
}

fn page(index: u32, size: u32, total: u64, issues: Vec<Value>) -> Value {
    json!({
        "paging": {"pageIndex": index, "pageSize": size, "total": total},
        "issues": issues,
    })
}

async fn mount_read_pair(
    server: &MockServer,
    reference: Option<(&str, &str)>,
    data_path: &str,
    payload: Value,
) {
    server.reset().await;
    Mock::given(method("GET"))
        .and(path(SHOW_PATH))
        .respond_with(ResponseTemplate::new(200).set_body_json(project_proof(reference)))
        .expect(1)
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path(data_path))
        .respond_with(ResponseTemplate::new(200).set_body_json(payload))
        .expect(1)
        .mount(server)
        .await;
}

fn assert_read(request: &Request, route: &str, query: &str) {
    assert_eq!(request.method.as_str(), "GET");
    assert_eq!(request.url.path(), route);
    assert_eq!(request.url.query(), Some(query), "{route}");
    assert_eq!(
        request.headers["authorization"].to_str().unwrap(),
        format!("Bearer {TOKEN}")
    );
    assert_eq!(
        request.headers["accept"].to_str().unwrap(),
        "application/json"
    );
    assert!(request.body.is_empty());
}

#[tokio::test]
async fn exact_issue_lookup_denies_every_unproven_identity_without_upstream_details() {
    let server = MockServer::start().await;
    let fixture = Fixture::new(&server.uri(), ProviderLimits::default());
    let mut conflicting_refs = issue_row(ISSUE);
    conflicting_refs["branch"] = json!("feature/lookalike");
    conflicting_refs["pullRequest"] = json!("42");
    for (case, response) in [
        ("zero rows", page(1, 2, 0, vec![])),
        (
            "two rows",
            page(1, 2, 2, vec![issue_row(ISSUE), issue_row("opaque-issue_2")]),
        ),
        (
            "total greater than one",
            page(1, 2, 2, vec![issue_row(ISSUE)]),
        ),
        (
            "total smaller than one",
            page(1, 2, 0, vec![issue_row(ISSUE)]),
        ),
        (
            "wrong issue key",
            page(1, 2, 1, vec![issue_row("opaque-issue_2")]),
        ),
        (
            "conflicting ref markers",
            page(1, 2, 1, vec![conflicting_refs]),
        ),
    ] {
        mount_read_pair(&server, None, ISSUES_PATH, response).await;
        let error = fixture
            .invoke(read_call(
                "issue.view",
                json!({"projectKey": PROJECT, "issueKey": ISSUE}),
            ))
            .await
            .unwrap_err();
        assert_eq!(error, scope_unresolved(), "{case}");

        let requests = server.received_requests().await.unwrap();
        let [proof, lookup] = requests.as_slice() else {
            panic!(
                "{case}: expected one proof and one lookup, got {}",
                requests.len()
            );
        };
        assert_read(
            proof,
            SHOW_PATH,
            &format!("component={PROJECT_QUERY_VALUE}"),
        );
        assert_read(
            lookup,
            ISSUES_PATH,
            &format!(
                "components={PROJECT_QUERY_VALUE}&issues={ISSUE}&p=1&ps=2&additionalFields=transitions"
            ),
        );
    }
}

fn assert_invalid_page(error: agent_access_provider::ProviderError, case: &str) {
    assert_eq!(
        error.reason_code(),
        ReasonCode::UpstreamProtocolFailed,
        "{case}"
    );
    assert_eq!(error.decision(), Decision::Error, "{case}");
    assert_eq!(error.upstream_status, Some(200), "{case}");
    assert!(error.result.is_none(), "{case}");
}

#[tokio::test]
async fn issue_search_rejects_inconsistent_paging_before_releasing_rows() {
    let server = MockServer::start().await;
    let fixture = Fixture::new(&server.uri(), ProviderLimits::default());
    for (case, response) in [
        ("wrong pageIndex", page(2, 1, 1, vec![issue_row(ISSUE)])),
        ("wrong pageSize", page(1, 2, 1, vec![issue_row(ISSUE)])),
        (
            "missing total",
            json!({"paging": {"pageIndex": 1, "pageSize": 1}, "issues": []}),
        ),
        (
            "negative total",
            json!({"paging": {"pageIndex": 1, "pageSize": 1, "total": -1}, "issues": []}),
        ),
        (
            "fractional total",
            json!({"paging": {"pageIndex": 1, "pageSize": 1, "total": 1.25}, "issues": []}),
        ),
        ("rows beyond total", page(1, 1, 0, vec![issue_row(ISSUE)])),
        (
            "rows beyond page size",
            page(1, 1, 2, vec![issue_row(ISSUE), issue_row("opaque-issue_2")]),
        ),
    ] {
        mount_read_pair(&server, None, ISSUES_PATH, response).await;
        let error = fixture
            .invoke(read_call(
                "issue.search",
                json!({"projectKey": PROJECT, "pageSize": 1}),
            ))
            .await
            .unwrap_err();
        assert_invalid_page(error, case);
        assert_eq!(server.received_requests().await.unwrap().len(), 2, "{case}");
    }

    // A page can fit its individual size and still be beyond the current total
    // after applying the offset carried by the issued cursor.
    mount_read_pair(
        &server,
        None,
        ISSUES_PATH,
        page(1, 1, 2, vec![issue_row(ISSUE)]),
    )
    .await;
    let first = fixture
        .invoke(read_call(
            "issue.search",
            json!({"projectKey": PROJECT, "pageSize": 1}),
        ))
        .await
        .unwrap();
    let cursor = first.result["nextCursor"].as_str().unwrap();
    mount_read_pair(
        &server,
        None,
        ISSUES_PATH,
        page(2, 1, 1, vec![issue_row("opaque-issue_2")]),
    )
    .await;
    let error = fixture
        .invoke(read_call(
            "issue.search",
            json!({"projectKey": PROJECT, "pageSize": 1, "cursor": cursor}),
        ))
        .await
        .unwrap_err();
    assert_invalid_page(error, "resumed rows beyond the remaining total");
    let requests = server.received_requests().await.unwrap();
    let [proof, search] = requests.as_slice() else {
        panic!("expected one proof and one resumed search");
    };
    assert_read(
        proof,
        SHOW_PATH,
        &format!("component={PROJECT_QUERY_VALUE}"),
    );
    assert_read(
        search,
        ISSUES_PATH,
        &format!("components={PROJECT_QUERY_VALUE}&s=CREATION_DATE&asc=true&p=2&ps=1"),
    );
}

#[tokio::test]
async fn issue_search_cursors_reject_a_different_credential_mode_for_the_same_principal() {
    const PERSONAL_TOKEN: &str = "sonar-personal-fixture-token";
    let server = MockServer::start().await;
    let fixture = Fixture::new(&server.uri(), ProviderLimits::default());
    for (initial_mode, different_mode, token, credential) in [
        (
            CredentialMode::Service,
            CredentialMode::PerUser,
            TOKEN,
            bearer_credential(TOKEN),
        ),
        (
            CredentialMode::PerUser,
            CredentialMode::Service,
            PERSONAL_TOKEN,
            credential_with_profile(bearer_credential(PERSONAL_TOKEN), USER_TOKEN_PROFILE),
        ),
    ] {
        mount_read_pair(
            &server,
            None,
            ISSUES_PATH,
            page(1, 1, 2, vec![issue_row(ISSUE)]),
        )
        .await;
        let search = |mode| {
            read_call(
                "issue.search",
                json!({"projectKey": PROJECT, "pageSize": 1}),
            )
            .identity(InvocationIdentity::new("fixture-user", true))
            .credential_mode(mode)
            .credential(credential.clone())
        };
        let first = fixture.invoke(search(initial_mode)).await.unwrap();
        let cursor = first.result["nextCursor"].as_str().unwrap();

        let requests = server.received_requests().await.unwrap();
        let [proof, data] = requests.as_slice() else {
            panic!("expected one project proof and one search for {initial_mode:?}");
        };
        for (request, route) in [(proof, SHOW_PATH), (data, ISSUES_PATH)] {
            assert_eq!(request.url.path(), route);
            assert_eq!(
                request.headers["authorization"].to_str().unwrap(),
                format!("Bearer {token}")
            );
        }

        // Keep the same bearer material and caller so only the admitted mode changes.
        let error = fixture
            .invoke(search(different_mode).input("cursor", json!(cursor)))
            .await
            .unwrap_err();
        assert_eq!(error.decision(), Decision::Deny);
        assert_eq!(error.reason_code(), ReasonCode::InputInvalid);
        assert!(error.result.is_none());
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
    }
}

#[tokio::test]
async fn issue_search_cursors_stop_at_the_window_and_report_truncation_only_when_needed() {
    let server = MockServer::start().await;
    let fixture = Fixture::new(&server.uri(), ProviderLimits::default());
    for total in [10_000, 10_001] {
        server.reset().await;
        Mock::given(method("GET"))
            .and(path(SHOW_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(project_proof(None)))
            .expect(100)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(ISSUES_PATH))
            .respond_with(move |request: &Request| {
                let index: u32 = request
                    .url
                    .query_pairs()
                    .find(|(key, _)| key == "p")
                    .unwrap()
                    .1
                    .parse()
                    .unwrap();
                // Sparse index hydration can give an otherwise nonterminal page
                // no remaining rows. The scoped total controls the cursor.
                let issues = if index == 100 {
                    vec![issue_row(ISSUE)]
                } else {
                    Vec::new()
                };
                ResponseTemplate::new(200).set_body_json(page(index, 100, total, issues))
            })
            .expect(100)
            .mount(&server)
            .await;

        let mut inputs = json!({"projectKey": PROJECT, "pageSize": 100});
        for index in 1..=100 {
            let response = fixture
                .invoke(read_call("issue.search", inputs.clone()))
                .await
                .unwrap();
            if index < 100 {
                assert_eq!(response.result["windowLimited"], false);
                assert_eq!(response.result["issues"], json!([]));
                inputs["cursor"] = json!(response.result["nextCursor"].as_str().unwrap());
            } else {
                assert_eq!(response.result["issues"][0]["issueKey"], ISSUE);
                assert_eq!(response.result["windowLimited"], total > 10_000);
                assert!(response.result.get("nextCursor").is_none());
            }
        }

        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 200, "total {total}");
        let (request_pairs, _) = requests.as_chunks::<2>();
        for (index, [proof, data]) in request_pairs.iter().enumerate() {
            assert_read(
                proof,
                SHOW_PATH,
                &format!("component={PROJECT_QUERY_VALUE}"),
            );
            assert_read(
                data,
                ISSUES_PATH,
                &format!(
                    "components={PROJECT_QUERY_VALUE}&s=CREATION_DATE&asc=true&p={}&ps=100",
                    index + 1
                ),
            );
        }
    }
}

#[tokio::test]
async fn reads_encode_exact_named_main_branch_pull_request_and_filter_queries() {
    const BRANCH: &str = "feature/a+b & résumé";
    const ENCODED_BRANCH: &str = "feature%2Fa%2Bb+%26+r%C3%A9sum%C3%A9";
    const PULL_REQUEST: &str = "MR:42+&";
    const ENCODED_PULL_REQUEST: &str = "MR%3A42%2B%26";

    let server = MockServer::start().await;
    let fixture = Fixture::new(&server.uri(), ProviderLimits::default());
    let cases = [
        (
            "quality_gate.view",
            json!({"projectKey": PROJECT, "branch": "main"}),
            None,
            GATE_PATH,
            json!({"projectStatus": {"status": "OK"}}),
            format!("component={PROJECT_QUERY_VALUE}&branch=main"),
            format!("projectKey={PROJECT_QUERY_VALUE}&branch=main"),
            json!({"projectKey": PROJECT, "status": "OK", "conditions": []}),
        ),
        (
            "measure.list",
            json!({
                "projectKey": PROJECT,
                "branch": BRANCH,
                "metricKeys": ["new_coverage", "coverage"],
            }),
            Some(("branch", BRANCH)),
            MEASURES_PATH,
            json!({"component": {
                "key": PROJECT,
                "qualifier": "TRK",
                "branch": BRANCH,
                "measures": [
                    {"metric": "coverage", "value": "85.0"},
                    {"metric": "new_coverage", "period": {"value": "90.0"}},
                ],
            }}),
            format!("component={PROJECT_QUERY_VALUE}&branch={ENCODED_BRANCH}"),
            format!(
                "component={PROJECT_QUERY_VALUE}&metricKeys=new_coverage%2Ccoverage&branch={ENCODED_BRANCH}"
            ),
            json!({
                "projectKey": PROJECT,
                "branch": BRANCH,
                "measures": [
                    {"metricKey": "new_coverage", "newCodeValue": "90.0"},
                    {"metricKey": "coverage", "value": "85.0"},
                ],
            }),
        ),
        (
            "issue.search",
            json!({
                "projectKey": PROJECT,
                "branch": BRANCH,
                "issueStatuses": ["OPEN", "IN_SANDBOX"],
                "newCodeOnly": true,
            }),
            Some(("branch", BRANCH)),
            ISSUES_PATH,
            page(1, 25, 0, vec![]),
            format!("component={PROJECT_QUERY_VALUE}&branch={ENCODED_BRANCH}"),
            format!(
                "components={PROJECT_QUERY_VALUE}&s=CREATION_DATE&asc=true&p=1&ps=25&branch={ENCODED_BRANCH}&issueStatuses=IN_SANDBOX%2COPEN&inNewCodePeriod=true"
            ),
            json!({"projectKey": PROJECT, "branch": BRANCH, "issues": [], "windowLimited": false}),
        ),
        (
            "issue.search",
            json!({
                "projectKey": PROJECT,
                "pullRequest": PULL_REQUEST,
                "createdFrom": "2026-07-02T00:00:00Z",
                "createdBefore": "2026-07-22T14:08:01Z",
            }),
            Some(("pullRequest", PULL_REQUEST)),
            ISSUES_PATH,
            page(1, 25, 0, vec![]),
            format!("component={PROJECT_QUERY_VALUE}&pullRequest={ENCODED_PULL_REQUEST}"),
            format!(
                "components={PROJECT_QUERY_VALUE}&s=CREATION_DATE&asc=true&p=1&ps=25&pullRequest={ENCODED_PULL_REQUEST}&createdAfter=2026-07-02T00%3A00%3A00%2B0000&createdBefore=2026-07-22T14%3A08%3A01%2B0000"
            ),
            json!({"projectKey": PROJECT, "pullRequest": PULL_REQUEST, "issues": [], "windowLimited": false}),
        ),
    ];
    for (action, inputs, reference, data_path, payload, proof_query, data_query, expected) in cases
    {
        mount_read_pair(&server, reference, data_path, payload).await;
        let result = fixture.invoke(read_call(action, inputs)).await.unwrap();
        assert_eq!(result.result, expected, "{action}");
        let requests = server.received_requests().await.unwrap();
        let [proof, data] = requests.as_slice() else {
            panic!(
                "{action}: expected one proof and one data request, got {}",
                requests.len()
            );
        };
        assert_read(proof, SHOW_PATH, &proof_query);
        assert_read(data, data_path, &data_query);
    }
}

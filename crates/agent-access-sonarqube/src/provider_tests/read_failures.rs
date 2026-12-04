use super::*;
use wiremock::Request;

const PULL_REQUEST: &str = "42";
const ISSUE_KEY: &str = "Issue-7";
const CREATED_FROM: &str = "2026-07-22T14:08:01Z";
const CREATED_AFTER: &str = "2026-07-22T14:08:01+0000";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReadAction {
    QualityGate,
    Measures,
    IssueView,
    IssueSearch { created_from: bool },
}

const READ_ACTIONS: [ReadAction; 5] = [
    ReadAction::QualityGate,
    ReadAction::Measures,
    ReadAction::IssueView,
    ReadAction::IssueSearch {
        created_from: false,
    },
    ReadAction::IssueSearch { created_from: true },
];

impl ReadAction {
    fn name(self) -> &'static str {
        match self {
            Self::QualityGate => "quality_gate.view",
            Self::Measures => "measure.list",
            Self::IssueView => "issue.view",
            Self::IssueSearch { .. } => "issue.search",
        }
    }

    fn path(self) -> &'static str {
        match self {
            Self::QualityGate => "/fixture/sonar/api/qualitygates/project_status",
            Self::Measures => "/fixture/sonar/api/measures/component",
            Self::IssueView | Self::IssueSearch { .. } => "/fixture/sonar/api/issues/search",
        }
    }

    fn request(self) -> InvocationBuilder {
        let mut inputs = json!({"projectKey": PROJECT});
        if self == Self::IssueView {
            inputs["issueKey"] = json!(ISSUE_KEY);
        } else {
            inputs["pullRequest"] = json!(PULL_REQUEST);
        }
        if matches!(self, Self::IssueSearch { created_from: true }) {
            inputs["createdFrom"] = json!(CREATED_FROM);
        }
        InvocationBuilder::new(SERVICE, self.name())
            .inputs(inputs)
            .resources(resources(&[PROJECT]))
            .credential(bearer_credential(TOKEN))
    }

    fn proof(self, qualifier: &str) -> ResponseTemplate {
        let mut body = json!({"component": {"key": PROJECT, "qualifier": qualifier}});
        if self != Self::IssueView {
            body["component"]["pullRequest"] = json!(PULL_REQUEST);
        }
        ResponseTemplate::new(200).set_body_json(body)
    }

    fn assert_proof_request(self, request: &Request) {
        let mut query = vec![("component", PROJECT)];
        if self != Self::IssueView {
            query.push(("pullRequest", PULL_REQUEST));
        }
        assert_get(request, SHOW_PATH, query);
    }

    fn assert_data_request(self, request: &Request) {
        let query = match self {
            Self::QualityGate => vec![("projectKey", PROJECT), ("pullRequest", PULL_REQUEST)],
            Self::Measures => vec![
                ("component", PROJECT),
                ("metricKeys", "ncloc,coverage,duplicated_lines_density"),
                ("pullRequest", PULL_REQUEST),
            ],
            Self::IssueView => vec![
                ("components", PROJECT),
                ("issues", ISSUE_KEY),
                ("p", "1"),
                ("ps", "2"),
                ("additionalFields", "transitions"),
            ],
            Self::IssueSearch { created_from } => {
                let mut query = vec![
                    ("components", PROJECT),
                    ("s", "CREATION_DATE"),
                    ("asc", "true"),
                    ("p", "1"),
                    ("ps", "25"),
                    ("pullRequest", PULL_REQUEST),
                ];
                if created_from {
                    query.push(("createdAfter", CREATED_AFTER));
                }
                query
            }
        };
        assert_get(request, self.path(), query);
    }
}

fn assert_get(request: &Request, expected_path: &str, mut expected_query: Vec<(&str, &str)>) {
    assert_eq!(request.method.as_str(), "GET");
    assert_eq!(request.url.path(), expected_path);
    assert_eq!(
        request.headers["authorization"].to_str().unwrap(),
        format!("Bearer {TOKEN}")
    );
    assert_eq!(
        request.headers["accept"].to_str().unwrap(),
        "application/json"
    );
    assert!(request.body.is_empty());
    let query: Vec<_> = request.url.query_pairs().collect();
    let mut query: Vec<_> = query
        .iter()
        .map(|(key, value)| (key.as_ref(), value.as_ref()))
        .collect();
    query.sort_unstable();
    expected_query.sort_unstable();
    assert_eq!(query, expected_query);
}

async fn mount_reply(server: &MockServer, request_path: &str, response: ResponseTemplate) {
    Mock::given(method("GET"))
        .and(path(request_path))
        .respond_with(response)
        .expect(1)
        .mount(server)
        .await;
}

async fn read_failure(
    fixture: &Fixture,
    server: &MockServer,
    action: ReadAction,
    response: ResponseTemplate,
) -> ProviderError {
    server.reset().await;
    mount_reply(server, SHOW_PATH, action.proof("TRK")).await;
    mount_reply(server, action.path(), response).await;
    let error = fixture.invoke(action.request()).await.unwrap_err();
    let received = server.received_requests().await.unwrap();
    let [proof, data] = received.as_slice() else {
        panic!(
            "{action:?} sent {} requests, expected proof and data only",
            received.len()
        );
    };
    action.assert_proof_request(proof);
    action.assert_data_request(data);
    error
}

#[tokio::test]
async fn subsequent_read_failures_pin_stage_specific_reason_decision_and_facts() {
    let server = MockServer::start().await;
    let fixture = Fixture::new(&server.uri(), ProviderLimits::default());
    for action in READ_ACTIONS {
        let (bad_request_decision, bad_request_reason) = match action {
            ReadAction::IssueSearch { .. } => (Decision::Deny, ReasonCode::InputInvalid),
            _ => (Decision::Error, ReasonCode::UpstreamFailed),
        };
        let (forbidden_reason, not_found_reason) = match action {
            ReadAction::IssueView => (ReasonCode::ScopeUnresolved, ReasonCode::ScopeUnresolved),
            _ => (ReasonCode::UpstreamForbidden, ReasonCode::ResourceNotFound),
        };
        for (status, decision, reason) in [
            (302, Decision::Error, ReasonCode::UpstreamProtocolFailed),
            (400, bad_request_decision, bad_request_reason),
            (401, Decision::Deny, ReasonCode::UpstreamUnauthorized),
            (403, Decision::Deny, forbidden_reason),
            (404, Decision::Deny, not_found_reason),
            (429, Decision::Error, ReasonCode::UpstreamRateLimited),
            (503, Decision::Error, ReasonCode::UpstreamFailed),
        ] {
            let response = sonar_error(status)
                .insert_header("Location", "/fixture/sonar/api/private-redirect")
                .insert_header("Retry-After", "19");
            let error = read_failure(&fixture, &server, action, response).await;
            assert_eq!(error.decision(), decision, "{action:?}, HTTP {status}");
            assert_eq!(error.reason_code(), reason, "{action:?}, HTTP {status}");
            if reason == ReasonCode::ScopeUnresolved {
                assert_eq!(error, scope_unresolved(), "{action:?}, HTTP {status}");
            } else {
                assert_eq!(error.upstream_status, Some(status), "{action:?}");
                assert!(error.upstream_duration_ms.is_some(), "{action:?}");
            }
            assert!(!format!("{error:?}").contains("private-redirect"));
            if status == 429 {
                let retry = error.result.as_deref().unwrap();
                assert_eq!(retry["limitScope"], "upstream");
                assert_eq!(retry["service"], SERVICE);
                assert_eq!(retry["retryAfterSeconds"], 19);
                assert!(retry.get("mutationStatus").is_none());
            } else {
                assert!(error.result.is_none(), "{action:?}, HTTP {status}");
            }
            if let (ReadAction::IssueSearch { created_from }, 400) = (action, status) {
                let expected = if created_from {
                    "SonarQube rejected the issue search. Check createdFrom against the SonarQube Server clock"
                } else {
                    "SonarQube rejected the issue search filters"
                };
                assert_eq!(error.message, expected);
            }
        }
    }
}

#[tokio::test]
async fn failed_project_proof_stops_each_subsequent_read() {
    let server = MockServer::start().await;
    let fixture = Fixture::new(&server.uri(), ProviderLimits::default());
    for action in READ_ACTIONS {
        for response in [sonar_error(404), action.proof("VW")] {
            server.reset().await;
            mount_reply(&server, SHOW_PATH, response).await;
            let error = fixture.invoke(action.request()).await.unwrap_err();
            assert_eq!(error, scope_unresolved(), "{action:?}");
            let received = server.received_requests().await.unwrap();
            let [proof] = received.as_slice() else {
                panic!(
                    "{action:?} sent {} requests after a failed proof",
                    received.len()
                );
            };
            action.assert_proof_request(proof);
        }
    }
}

#[tokio::test]
async fn subsequent_reads_enforce_the_response_byte_caps() {
    let server = MockServer::start().await;
    for (limits, size) in [
        (ProviderLimits::default(), 2 * 1024 * 1024 + 1),
        (
            ProviderLimits::default().with_max_upstream_response_bytes(128),
            129,
        ),
    ] {
        let fixture = Fixture::new(&server.uri(), limits);
        let body = "x".repeat(size);
        for action in READ_ACTIONS {
            let error = read_failure(
                &fixture,
                &server,
                action,
                ResponseTemplate::new(200).set_body_string(&body),
            )
            .await;
            assert_eq!(error.decision(), Decision::Error, "{action:?}");
            assert_eq!(
                error.reason_code(),
                ReasonCode::UpstreamProtocolFailed,
                "{action:?}"
            );
            assert_eq!(error.upstream_status, Some(200), "{action:?}");
            assert_eq!(
                error.message, "The SonarQube response exceeded the response byte limit",
                "{action:?}",
            );
            assert!(error.result.is_none(), "{action:?}");
        }
    }
}

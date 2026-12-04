use super::*;
use agent_access_provider::MutationReceipt;
use wiremock::matchers::query_param;

const ISSUE: &str = "fixture-issue";
const ISSUE_LOOKUP_PATH: &str = "/fixture/sonar/api/issues/search";
const COMMENT_PATH: &str = "/fixture/sonar/api/issues/add_comment";
const TRANSITION_PATH: &str = "/fixture/sonar/api/issues/do_transition";

fn project_proof(qualifier: &str) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({
        "component": {"key": PROJECT, "qualifier": qualifier},
    }))
}

async fn mount_project_proof(server: &MockServer, response: ResponseTemplate) {
    Mock::given(method("GET"))
        .and(path(SHOW_PATH))
        .and(query_param("component", PROJECT))
        .respond_with(response)
        .expect(1)
        .mount(server)
        .await;
}

async fn mount_issue_lookup(
    server: &MockServer,
    include_transitions: bool,
    response: ResponseTemplate,
) {
    let mut lookup = Mock::given(method("GET"))
        .and(path(ISSUE_LOOKUP_PATH))
        .and(query_param("components", PROJECT))
        .and(query_param("issues", ISSUE))
        .and(query_param("p", "1"))
        .and(query_param("ps", "2"));
    if include_transitions {
        lookup = lookup.and(query_param("additionalFields", "transitions"));
    }
    lookup.respond_with(response).expect(1).mount(server).await;
}

async fn mount_preflight(server: &MockServer, issue: Value, include_transitions: bool) {
    mount_project_proof(server, project_proof("TRK")).await;
    mount_issue_lookup(
        server,
        include_transitions,
        ResponseTemplate::new(200).set_body_json(json!({
            "paging": {"pageIndex": 1, "pageSize": 2, "total": 1},
            "issues": [issue],
        })),
    )
    .await;
}

fn call(action: &str, input: (&str, &str)) -> InvocationBuilder {
    let mut inputs = json!({"projectKey": PROJECT, "issueKey": ISSUE});
    inputs[input.0] = json!(input.1);
    InvocationBuilder::new(SERVICE, action)
        .inputs(inputs)
        .resources(resources(&[PROJECT]))
        .credential(bearer_credential(TOKEN))
}

fn issue() -> Value {
    json!({
        "project": PROJECT,
        "key": ISSUE,
        "pullRequest": "42",
        "issueStatus": "IN_SANDBOX",
        "transitions": ["reopen"],
    })
}

#[tokio::test]
async fn write_receipts_are_retained_for_presentation_failures() {
    let server = MockServer::start().await;
    let fixture = Fixture::new(&server.uri(), ProviderLimits::default());

    for (action, post_path, input, transition) in [
        (
            "issue.comment.add",
            COMMENT_PATH,
            ("text", PRIVATE_MESSAGE),
            false,
        ),
        (
            "issue.transition.apply",
            TRANSITION_PATH,
            ("transition", "reopen"),
            true,
        ),
    ] {
        server.reset().await;
        mount_preflight(&server, issue(), transition).await;
        let mut updated = issue();
        if transition {
            updated["issueStatus"] = json!("OPEN");
        }
        updated["comments"] = json!([PRIVATE_MESSAGE]);
        Mock::given(method("POST"))
            .and(path(post_path))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"issue": updated})))
            .expect(1)
            .mount(&server)
            .await;
        let result = fixture.invoke(call(action, input)).await.unwrap();
        let locators = json!({"projectKey": PROJECT, "issueKey": ISSUE});
        let receipt = if transition {
            assert_eq!(result.result["status"], "OPEN");
            MutationReceipt::applied()
        } else {
            MutationReceipt::applied_unverified("mutation_response", locators.clone())
        };
        assert_eq!(
            result.presentation_recovery_receipt.as_ref(),
            Some(&receipt)
        );
        assert_eq!(result.result["mutationStatus"], receipt.status().as_str());
        assert_eq!(result.result["retrySafe"], false);
        assert_eq!(result.object_ids, Some(locators));
        assert!(!format!("{result:?}").contains(PRIVATE_MESSAGE));
        assert_eq!(server.received_requests().await.unwrap().len(), 3);
        server.verify().await;
    }
}

#[tokio::test]
async fn an_unconfirmed_write_uses_only_preflight_locators_in_its_receipt() {
    let server = MockServer::start().await;
    let fixture = Fixture::new(&server.uri(), ProviderLimits::default());
    let mut wrong_project = issue();
    wrong_project["project"] = json!(PRIVATE_MESSAGE);
    let mut wrong_key = issue();
    wrong_key["key"] = json!("other-issue");
    let mut wrong_ref = issue();
    wrong_ref["pullRequest"] = json!("43");
    let mut malformed_status = issue();
    malformed_status["issueStatus"] = json!(7);

    for (action, route, input, transition) in [
        (
            "issue.comment.add",
            COMMENT_PATH,
            ("text", PRIVATE_MESSAGE),
            false,
        ),
        (
            "issue.transition.apply",
            TRANSITION_PATH,
            ("transition", "reopen"),
            true,
        ),
    ] {
        let mut outcomes = vec![
            (json!({}), ReasonCode::UpstreamProtocolFailed),
            (
                json!({"issue": &wrong_project}),
                ReasonCode::ScopeUnresolved,
            ),
            (json!({"issue": &wrong_key}), ReasonCode::ScopeUnresolved),
            (json!({"issue": &wrong_ref}), ReasonCode::ScopeUnresolved),
        ];
        if transition {
            outcomes.extend([
                (
                    json!({"issue": issue()}),
                    ReasonCode::MutationVerificationFailed,
                ),
                (
                    json!({"issue": &malformed_status}),
                    ReasonCode::UpstreamProtocolFailed,
                ),
            ]);
        }
        for (response, reason) in outcomes {
            server.reset().await;
            mount_preflight(&server, issue(), transition).await;
            Mock::given(method("POST"))
                .and(path(route))
                .respond_with(ResponseTemplate::new(200).set_body_json(response))
                .expect(1)
                .mount(&server)
                .await;
            let error = fixture.invoke(call(action, input)).await.unwrap_err();
            assert_eq!(error.reason_code(), reason, "{action}");
            assert_eq!(
                error.result.as_deref(),
                Some(&json!({
                    "mutationStatus": "applied_unverified",
                    "retrySafe": false,
                    "verificationStage": "mutation_response",
                    "safeLocators": {"projectKey": PROJECT, "issueKey": ISSUE},
                }))
            );
            if reason == ReasonCode::ScopeUnresolved {
                assert_eq!(error.decision(), Decision::Deny);
                assert!(error.upstream_status.is_none());
                assert!(error.upstream_duration_ms.is_none());
            } else {
                assert_eq!(error.decision(), Decision::Error);
                assert_eq!(error.upstream_status, Some(200));
            }
            assert_eq!(server.received_requests().await.unwrap().len(), 3);
            server.verify().await;
        }
    }
}

#[tokio::test]
async fn failed_write_preflight_stops_without_a_mutation_receipt() {
    let server = MockServer::start().await;
    let fixture = Fixture::new(&server.uri(), ProviderLimits::default());
    for (action, input, transition) in [
        ("issue.comment.add", ("text", PRIVATE_MESSAGE), false),
        ("issue.transition.apply", ("transition", "reopen"), true),
    ] {
        for response in [sonar_error(404), project_proof("VW")] {
            server.reset().await;
            mount_project_proof(&server, response).await;
            let error = fixture.invoke(call(action, input)).await.unwrap_err();
            assert_eq!(error, scope_unresolved(), "{action}");
            assert_eq!(server.received_requests().await.unwrap().len(), 1);
            server.verify().await;
        }
        for (status, decision, reason) in [
            (401, Decision::Deny, ReasonCode::UpstreamUnauthorized),
            (403, Decision::Deny, ReasonCode::ScopeUnresolved),
            (404, Decision::Deny, ReasonCode::ScopeUnresolved),
            (429, Decision::Error, ReasonCode::UpstreamRateLimited),
            (503, Decision::Error, ReasonCode::UpstreamFailed),
        ] {
            server.reset().await;
            mount_project_proof(&server, project_proof("TRK")).await;
            mount_issue_lookup(
                &server,
                transition,
                sonar_error(status).insert_header("Retry-After", "19"),
            )
            .await;
            let error = fixture.invoke(call(action, input)).await.unwrap_err();
            assert_eq!(error.decision(), decision, "{action}, HTTP {status}");
            assert_eq!(error.reason_code(), reason, "{action}, HTTP {status}");
            if reason == ReasonCode::ScopeUnresolved {
                assert_eq!(error, scope_unresolved());
            } else {
                assert_eq!(error.upstream_status, Some(status));
            }
            if status == 429 {
                let result = error.result.as_deref().unwrap();
                assert_eq!(result["retryAfterSeconds"], 19);
                assert!(result.get("mutationStatus").is_none());
            } else {
                assert!(error.result.is_none());
            }
            assert_eq!(server.received_requests().await.unwrap().len(), 2);
            server.verify().await;
        }
    }
}

#[tokio::test]
async fn invalid_or_unavailable_transition_prevents_dispatch() {
    let server = MockServer::start().await;
    let fixture = Fixture::new(&server.uri(), ProviderLimits::default());
    let mut malformed = issue();
    malformed["transitions"] = json!([7]);
    let mut missing = issue();
    missing.as_object_mut().unwrap().remove("transitions");
    for (row, reason) in [
        (issue(), ReasonCode::VersionConflict),
        (missing, ReasonCode::VersionConflict),
        (malformed, ReasonCode::UpstreamProtocolFailed),
    ] {
        server.reset().await;
        mount_preflight(&server, row, true).await;
        let error = fixture
            .invoke(call("issue.transition.apply", ("transition", "accept")))
            .await
            .unwrap_err();
        assert_eq!(error.reason_code(), reason);
        assert!(error.result.is_none());
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
        server.verify().await;
    }
}

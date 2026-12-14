//! Worklogs follow the confirmed ID, including after key and project moves.
use super::*;
use crate::worklogs::{LIST, VIEW};
use agent_access_provider::presentation::{
    ResponseOptions, present_result, resolve_response_options,
};

const BASIC: &str = "Basic YWxpY2VAZXhhbXBsZS5jb206dG9rZW4=";
const BEARER: &str = "Bearer service-token";

fn entry() -> Value {
    json!({
        "id":"7","issueId":"10001","started":"2026-12-14T09:30:00.000-0500","timeSpentSeconds":901,
        "author":{"accountId":"private-id","displayName":"private-display","emailAddress":"discard"},
        "self":"discard","properties":["discard"],"renderedBody":"discard",
        "comment":{"type":"doc","version":1,"content":[{"type":"paragraph","content":[{"type":"text","text":"private-note"}]}]}
    })
}

async fn once(server: &MockServer, route: &str, auth: &str, status: u16, body: Value) {
    Mock::given(method("GET"))
        .and(path(route))
        .and(header("authorization", auth))
        .respond_with(ResponseTemplate::new(status).set_body_json(body))
        .up_to_n_times(1)
        .expect(1)
        .mount(server)
        .await;
}

fn lookup() -> ExecutionCredential {
    basic_credential("alice@example.com", "token")
}

async fn admitted(
    provider: &JiraProvider,
    action: &str,
    inputs: Value,
    execution: ExecutionCredential,
) -> InvocationBuilder {
    let fixture =
        ScopeRequestFixture::new("jira", action, inputs.clone()).lookup_credential(lookup());
    let scope = provider.resolve_scopes(fixture.request()).await.unwrap();
    assert_eq!(scope.scopes().unwrap(), &eng_scopes());
    InvocationBuilder::new("jira", action)
        .inputs(inputs)
        .resources(eng_scopes())
        .credential(execution)
        .lookup_credential(lookup())
        .state(scope.state().unwrap().clone())
}

#[tokio::test]
async fn worklog_reads_pin_moved_issue_use_execution_route_and_project_selected_notes() {
    for (action, inputs, execution, base, auth, suffix, query, pointer) in [
        (
            LIST,
            json!({"issue":"OLD-2"}),
            lookup(),
            SITE,
            BASIC,
            "",
            Some("startAt=0&maxResults=50"),
            None,
        ),
        (
            LIST,
            json!({"issue":"OLD-2","expectedIssueId":"10001","includeBodies":true,"startAt":2,"startedAfter":12345,"startedBefore":56789}),
            bearer_credential("service-token"),
            GATEWAY,
            BEARER,
            "",
            Some("startAt=2&maxResults=20&startedAfter=12345&startedBefore=56789"),
            Some("/worklogs/0/comment"),
        ),
        (
            VIEW,
            json!({"url":"https://example.atlassian.net/browse/OLD-2","worklogId":"7"}),
            bearer_credential("service-token"),
            GATEWAY,
            BEARER,
            "/7",
            None,
            Some("/worklog/comment"),
        ),
    ] {
        let server = MockServer::start().await;
        let provider = provider(&server);
        let original = format!("{SITE}/issue/OLD-2");
        let pinned = format!("{base}/issue/10001");
        let target = format!("{pinned}/worklog{suffix}");
        let canonical = issue("ENG-1");
        let reply = if action == VIEW {
            entry()
        } else {
            json!({"worklogs":[entry()],"startAt":inputs["startAt"].as_u64().unwrap_or_default()})
        };
        answer(&server, "GET", &original, BASIC, 200, canonical.clone()).await;
        answer(&server, "GET", &pinned, auth, 200, canonical).await;
        answer(&server, "GET", &target, auth, 200, reply).await;
        let mut request = admitted(&provider, action, inputs, execution).await;
        if action == LIST && pointer.is_some() {
            request = request.authorize_companion_read(VIEW);
        }
        let outcome = provider.invoke_checked(request.build()).await.unwrap();
        assert_eq!(outcome.result["issue"]["key"], "ENG-1");
        assert_eq!(outcome.result["issue"]["id"], "10001");
        assert!(!outcome.result.to_string().contains("discard"));
        assert_eq!(
            outcome.result.to_string().contains("private-note"),
            pointer.is_some()
        );
        let audit = outcome.audit.unwrap().to_string();
        for secret in ["private", "12345", "56789", "901"] {
            assert!(!audit.contains(secret));
        }
        let descriptor = jira_descriptor(&provider.config);
        let action = descriptor.action(action).unwrap();
        for format in action.presentation.unwrap().output_content_formats() {
            let options = resolve_response_options(
                action.presentation,
                None,
                ResponseOptions::new(Some(*format), None),
            )
            .unwrap();
            let mut selected = outcome.result.clone();
            present_result(&options, &mut selected, 4096, 65536).unwrap();
            crate::result_conformance::assert_selected_conforms(action, *format, &selected);
            if let Some(pointer) = pointer {
                assert_eq!(
                    selected.pointer(pointer).unwrap()["format"],
                    format.as_str()
                );
            }
        }
        let wire = server.received_requests().await.unwrap();
        assert_eq!(wire.len(), 5);
        for (request, expected) in wire
            .iter()
            .zip([&original, &original, &pinned, &target, &pinned])
        {
            assert_eq!(request.url.path(), expected);
            assert_eq!(
                request.url.query(),
                if expected == &target {
                    query
                } else {
                    Some("fields=project")
                }
            );
        }
    }
}

#[tokio::test]
async fn worklog_list_needs_its_own_view_proof_before_execution() {
    let server = MockServer::start().await;
    let provider = provider(&server);
    once(
        &server,
        &format!("{SITE}/issue/ENG-1"),
        BASIC,
        200,
        issue("ENG-1"),
    )
    .await;
    let request = admitted(
        &provider,
        LIST,
        json!({"issue":"ENG-1","includeBodies":true}),
        lookup(),
    )
    .await
    .authorize_companion_read("comment.view")
    .build();
    let error = provider.invoke_checked(request).await.unwrap_err();
    assert_eq!(error.reason_code(), ReasonCode::ServiceActionDenied);
    assert_eq!(requests(&server).await.len(), 1);
}

#[tokio::test]
async fn worklog_reads_stop_on_key_reuse_guard_mismatch_or_lost_visibility() {
    for (failure, count, reason) in [
        ("reused", 2, ReasonCode::ScopeUnresolved),
        ("oversize", 2, ReasonCode::UpstreamProtocolFailed),
        ("hidden", 3, ReasonCode::UpstreamForbidden),
        ("expected", 3, ReasonCode::ScopeUnresolved),
        ("moved", 5, ReasonCode::ScopeUnresolved),
        ("revoked", 5, ReasonCode::UpstreamForbidden),
        ("foreign", 5, ReasonCode::UpstreamProtocolFailed),
        ("status", 4, ReasonCode::UpstreamProtocolFailed),
    ] {
        let server = MockServer::start().await;
        let provider = provider(&server);
        let original = format!("{SITE}/issue/ENG-1");
        let pinned = format!("{GATEWAY}/issue/10001");
        let mut inputs = json!({"issue":"ENG-1","worklogId":"7"});
        if matches!(failure, "expected" | "hidden") {
            inputs["expectedIssueId"] = json!("10002");
        }
        once(&server, &original, BASIC, 200, issue("ENG-1")).await;
        let request = admitted(&provider, VIEW, inputs, bearer_credential("service-token")).await;
        let mut current = issue("ENG-1");
        if failure == "reused" {
            current["id"] = json!("10002");
        } else if failure == "oversize" {
            current["id"] = json!("1".repeat(33));
        }
        once(&server, &original, BASIC, 200, current).await;
        if count >= 3 {
            once(
                &server,
                &pinned,
                BEARER,
                if failure == "hidden" { 403 } else { 200 },
                issue("ENG-1"),
            )
            .await;
        }
        if count >= 4 {
            let mut item = entry();
            if failure == "foreign" {
                item["issueId"] = json!("10002");
            }
            once(
                &server,
                &format!("{pinned}/worklog/7"),
                BEARER,
                if failure == "status" { 201 } else { 200 },
                item,
            )
            .await;
        }
        if count == 5 {
            once(
                &server,
                &pinned,
                BEARER,
                if failure == "revoked" { 403 } else { 200 },
                issue(if failure == "moved" { "ENG-2" } else { "ENG-1" }),
            )
            .await;
        }
        let error = provider.invoke_checked(request.build()).await.unwrap_err();
        assert_eq!(error.reason_code(), reason, "{failure}");
        assert!(error.result.is_none());
        assert!(
            !error.message.contains("private")
                && !error.message.contains("ENG-2")
                && !error.message.contains("10002")
        );
        assert_eq!(requests(&server).await.len(), count);
    }
}

#[tokio::test]
async fn worklog_resolution_rejects_issue_ids_that_cannot_be_reused_as_guards() {
    let server = MockServer::start().await;
    let provider = provider(&server);
    for id in ["1".repeat(33), "../1".into(), "01".into()] {
        let mut metadata = issue("ENG-1");
        metadata["id"] = json!(id);
        once(
            &server,
            &format!("{SITE}/issue/ENG-1"),
            BASIC,
            200,
            metadata,
        )
        .await;
        let fixture = ScopeRequestFixture::new("jira", LIST, json!({"issue":"ENG-1"}))
            .lookup_credential(lookup());
        assert_eq!(
            provider
                .resolve_scopes(fixture.request())
                .await
                .unwrap_err()
                .reason_code(),
            ReasonCode::UpstreamProtocolFailed
        );
    }
}

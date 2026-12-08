use super::*;
use agent_access_provider::test_support::{
    InvocationBuilder, ScopeRequestFixture, basic_credential,
};
use wiremock::matchers::{basic_auth, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

const KEY: &str = "PROJ-1";

fn provider(server: &MockServer) -> JiraProvider {
    let limits = ProviderLimits::default();
    let mut config = crate::tests::jira_config();
    let base = format!("{}/rest/api/3/", server.uri());
    config.allowed_upstream_hosts = vec![format!("{base}**")];
    let backend = HttpJiraBackend::new_with_api_base(
        config.clone(),
        limits.clone(),
        Url::parse(&base).unwrap(),
    );
    JiraProvider::from_backend(config, limits, Arc::new(backend))
}

async fn metadata_once(server: &MockServer, id: &str, key: &str, project: &str) {
    Mock::given(method("GET"))
        .and(path(format!("/rest/api/3/issue/{KEY}")))
        .and(query_param("fields", "project"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": id, "key": key, "fields": {"project": {"key": project}}
        })))
        .up_to_n_times(1)
        .expect(1)
        .mount(server)
        .await;
}

fn lookup_credential() -> ExecutionCredential {
    basic_credential("lookup@example.com", "lookup")
}

fn invocation(action: &str, inputs: Value) -> InvocationBuilder {
    InvocationBuilder::new("jira", action)
        .inputs(inputs)
        .resources(BTreeMap::from([("project".into(), vec!["PROJ".into()])]))
        .credential(basic_credential("user@example.com", "user"))
        .lookup_credential(lookup_credential())
}

#[tokio::test]
async fn watcher_invocation_refuses_same_project_key_reuse_without_expected_id() {
    let server = MockServer::start().await;
    let provider = provider(&server);
    let inputs = json!({"issue": KEY, "accountIds": ["target"]});
    metadata_once(&server, "10001", KEY, "PROJ").await;
    let fixture = ScopeRequestFixture::new("jira", ADD, inputs.clone())
        .lookup_credential(lookup_credential());
    let scope = provider.resolve_scopes(fixture.request()).await.unwrap();
    assert_eq!(scope.scopes().unwrap()["project"], ["PROJ"]);
    metadata_once(&server, "10002", KEY, "PROJ").await;
    let request = invocation(ADD, inputs)
        .state(scope.state().unwrap().clone())
        .build();
    let error = provider.invoke_checked(request).await.unwrap_err();
    assert_eq!(error.reason_code(), ReasonCode::ScopeUnresolved);
    assert!(error.result.is_none());
    assert!(!error.message.contains("10002"));
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
}

#[tokio::test]
async fn watcher_invocation_fails_closed_without_its_typed_state() {
    let server = MockServer::start().await;
    let provider = provider(&server);
    for state in [None, Some(ProviderState::new("other operation"))] {
        let request = invocation(ADD, json!({"issue": KEY, "accountIds": ["a"]}));
        let request = match state {
            Some(state) => request.state(state),
            None => request,
        };
        let error = provider.invoke_checked(request.build()).await.unwrap_err();
        assert_eq!(
            error.reason_code(),
            ReasonCode::BrokerProviderContractFailed
        );
        assert!(error.result.is_none());
    }
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn watcher_expected_id_is_checked_only_after_execution_visibility() {
    let server = MockServer::start().await;
    let provider = provider(&server);
    for (id, expected, failure) in [
        ("10001", "10001", None),
        ("10001", "10002", None),
        (
            "../10001",
            "10001",
            Some(ReasonCode::UpstreamProtocolFailed),
        ),
    ] {
        metadata_once(&server, id, "MOVED-42", "MOVED").await;
        let fixture = ScopeRequestFixture::new(
            "jira",
            LIST,
            json!({"issue": KEY, "expectedIssueId": expected}),
        )
        .lookup_credential(lookup_credential());
        let scope = provider.resolve_scopes(fixture.request()).await;
        if let Some(reason) = failure {
            assert_eq!(scope.unwrap_err().reason_code(), reason);
        } else {
            let resolution = scope.unwrap();
            assert_eq!(resolution.scopes().unwrap()["project"], ["MOVED"]);
            let state = ProviderState::require::<JiraIssueMetadata>(resolution.state()).unwrap();
            assert_eq!(state.key, "MOVED-42");
            assert_eq!(state.id, "10001");
            if expected != state.id {
                metadata_once(&server, id, "MOVED-42", "MOVED").await;
                Mock::given(method("GET"))
                    .and(path(format!("/rest/api/3/issue/{id}")))
                    .and(basic_auth("user@example.com", "user"))
                    .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                        "id":id, "key":"MOVED-42", "fields":{"project":{"key":"MOVED"}}
                    })))
                    .expect(1)
                    .mount(&server)
                    .await;
                let request = invocation(LIST, json!({"issue": KEY, "expectedIssueId": expected}))
                    .resources(resolution.scopes().unwrap().clone())
                    .state(resolution.state().unwrap().clone())
                    .build();
                let before = server.received_requests().await.unwrap().len();
                let error = provider.invoke_checked(request).await.unwrap_err();
                assert_eq!(error.reason_code(), ReasonCode::ScopeUnresolved);
                assert!(error.result.is_none());
                assert_eq!(server.received_requests().await.unwrap().len(), before + 2);
            }
        }
    }
}

#[test]
fn watcher_parser_rejects_extra_fields_nulls_invalid_batches_and_oversized_queries() {
    for (action, bad) in [
        (ADD, json!({"issue": KEY})),
        (REMOVE, json!({"issue": KEY, "accountIds": []})),
        (ADD, json!({"issue": KEY, "accountIds": ["a", "a"]})),
        (ADD, json!({"issue": KEY, "accountIds": ["a", "a/b"]})),
        (ADD, json!({"issue": KEY, "accountIds": ["x".repeat(129)]})),
        (
            ADD,
            json!({"issue": KEY, "accountIds": (1..=11).map(|i|i.to_string()).collect::<Vec<_>>()}),
        ),
        (
            REMOVE,
            json!({"issue": KEY, "accountIds": (1..=20).map(|i|i.to_string()).collect::<Vec<_>>()}),
        ),
        (
            ADD,
            json!({"issue": KEY, "accountIds": ["a"], "expectedIssueId": "01"}),
        ),
        (
            ADD,
            json!({"issue": KEY, "accountIds": ["a"], "expectedIssueId": null}),
        ),
        (
            ADD,
            json!({"issue": KEY, "accountIds": ["a"], "startAt": null}),
        ),
        (LIST, json!({"issue": KEY, "query": null})),
        (LIST, json!({"issue": KEY, "maxResults": 0})),
        (SEARCH, json!({"issue": KEY, "query": "x"})),
        (SEARCH, json!({"issue": KEY, "query": "ac\n"})),
        (SEARCH, json!({"issue": KEY, "query": "中".repeat(43)})),
        (
            SEARCH,
            json!({"issue": KEY, "query": "joe", "startAt": 1000}),
        ),
        (
            SEARCH,
            json!({"issue": KEY, "query": "joe", "maxResults": 51}),
        ),
    ] {
        assert!(parse(action, &bad).is_err(), "{action} accepted {bad}");
    }
    let Operation::Read {
        query,
        start_at,
        max_results,
    } = parse(SEARCH, &json!({"issue":KEY, "query":"  Ã中  "}))
        .unwrap()
        .operation
    else {
        panic!()
    };
    assert_eq!(query.as_deref(), Some("Ã中"));
    assert_eq!((start_at, max_results), (0, 25));
    let Operation::Write(ids) = parse(ADD, &json!({"issue":KEY, "accountIds":["zZ","Zz"]}))
        .unwrap()
        .operation
    else {
        panic!()
    };
    assert_eq!(ids, ["zZ", "Zz"]);
}

#[tokio::test]
async fn watcher_reads_use_execution_access_and_release_no_rows_after_a_change() {
    for (action, initial_forbidden) in [(SEARCH, false), (LIST, false), (LIST, true)] {
        let server = MockServer::start().await;
        let provider = provider(&server);
        let original = ResponseTemplate::new(200).set_body_json(json!({
            "id":"10001", "key":KEY, "fields":{"project":{"key":"PROJ"}}
        }));
        Mock::given(method("GET"))
            .and(path(format!("/rest/api/3/issue/{KEY}")))
            .and(basic_auth("lookup@example.com", "lookup"))
            .respond_with(original.clone())
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/rest/api/3/issue/10001"))
            .and(basic_auth("user@example.com", "user"))
            .respond_with(if initial_forbidden {
                ResponseTemplate::new(403)
            } else {
                original
            })
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
        let mut inputs = json!({"issue": KEY});
        if action == SEARCH {
            inputs["query"] = json!("person");
        }
        if initial_forbidden {
            inputs["expectedIssueId"] = json!("99999");
        }
        let fixture = ScopeRequestFixture::new("jira", action, inputs.clone())
            .lookup_credential(lookup_credential());
        let resolution = provider.resolve_scopes(fixture.request()).await.unwrap();
        if !initial_forbidden {
            let user = json!({"accountId":"private-person", "displayName":"Private name"});
            let (endpoint, page, after, moved) = if action == SEARCH {
                (
                    "/rest/api/3/user/viewissue/search",
                    json!([user]),
                    KEY,
                    json!({"id":"10002","key":KEY,"fields":{"project":{"key":"PROJ"}}}),
                )
            } else {
                (
                    "/rest/api/3/issue/10001/watchers",
                    json!({"watchers":[user]}),
                    "10001",
                    json!({"id":"10001","key":"OTHER-8","fields":{"project":{"key":"OTHER"}}}),
                )
            };
            Mock::given(method("GET"))
                .and(path(endpoint))
                .and(basic_auth("user@example.com", "user"))
                .respond_with(ResponseTemplate::new(200).set_body_json(page))
                .expect(1)
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path(format!("/rest/api/3/issue/{after}")))
                .and(basic_auth("user@example.com", "user"))
                .respond_with(ResponseTemplate::new(200).set_body_json(moved))
                .expect(1)
                .mount(&server)
                .await;
        }
        let request = invocation(action, inputs)
            .state(resolution.state().unwrap().clone())
            .build();
        let error = provider.invoke_checked(request).await.unwrap_err();
        assert_eq!(
            error.reason_code(),
            if initial_forbidden {
                ReasonCode::UpstreamForbidden
            } else {
                ReasonCode::ScopeUnresolved
            }
        );
        assert!(error.result.is_none());
        assert!(!error.message.contains("private-person"));
        assert_eq!(
            server.received_requests().await.unwrap().len(),
            if initial_forbidden { 3 } else { 5 }
        );
    }
}

#[tokio::test]
async fn watcher_mutations_conceal_lookup_only_issue_until_execution_can_see_it() {
    use agent_access_provider::host::{provider_finalization_context, with_provider_finalization};

    const ALIAS: &str = "OLD-1";
    const ID: &str = "88763";
    const CANONICAL: &str = "PROJ-87";
    let changed = ResponseTemplate::new(200).set_body_json(json!({
        "id": "77844", "key": "PRIVATE-4", "fields": { "project": {"key": "PRIVATE"} }
    }));
    let visible = ResponseTemplate::new(200).set_body_json(json!({
        "id": ID, "key": CANONICAL, "fields": { "project": {"key": "PROJ"} }
    }));
    // No execution response represents a cutoff before the first execution GET.
    let failures = [
        (
            Some(ResponseTemplate::new(403)),
            None,
            ReasonCode::UpstreamForbidden,
        ),
        (
            Some(ResponseTemplate::new(403)),
            Some(ID),
            ReasonCode::UpstreamForbidden,
        ),
        (
            Some(ResponseTemplate::new(403)),
            Some("77111"),
            ReasonCode::UpstreamForbidden,
        ),
        (
            Some(ResponseTemplate::new(404)),
            None,
            ReasonCode::ScopeUnresolved,
        ),
        (Some(changed), None, ReasonCode::ScopeUnresolved),
        (Some(visible), Some("77111"), ReasonCode::ScopeUnresolved),
        (None, None, ReasonCode::OperationFailed),
    ];
    for action in [ADD, REMOVE] {
        for (response, expected, reason) in &failures {
            let server = MockServer::start().await;
            let provider = provider(&server);
            Mock::given(method("GET"))
                .and(path(format!("/rest/api/3/issue/{ALIAS}")))
                .and(query_param("fields", "project"))
                .and(basic_auth("lookup@example.com", "lookup"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "id":ID, "key":CANONICAL, "fields":{"project":{"key":"PROJ"}}
                })))
                .expect(2)
                .mount(&server)
                .await;
            if let Some(response) = response {
                Mock::given(method("GET"))
                    .and(path(format!("/rest/api/3/issue/{ID}")))
                    .and(query_param("fields", "project"))
                    .and(basic_auth("user@example.com", "user"))
                    .respond_with(response.clone())
                    .expect(1)
                    .mount(&server)
                    .await;
            }
            let mut inputs =
                json!({"issue":ALIAS, "accountIds":["account-secret","untouched-account"]});
            if let Some(expected) = expected {
                inputs["expectedIssueId"] = json!(expected);
            }
            let fixture = ScopeRequestFixture::new("jira", action, inputs.clone())
                .lookup_credential(lookup_credential());
            let resolution = provider.resolve_scopes(fixture.request()).await.unwrap();
            let request = invocation(action, inputs)
                .resources(resolution.scopes().unwrap().clone())
                .state(resolution.state().unwrap().clone())
                .build();
            let deadline = response.is_none().then(tokio::time::Instant::now);
            let error = with_provider_finalization(
                provider_finalization_context(deadline),
                provider.invoke_checked(request),
            )
            .await
            .unwrap_err();
            assert_eq!(error.reason_code(), *reason);
            assert!(
                error.result.is_none(),
                "unverified issue appeared in the batch result"
            );
            assert!(error.object_ids.is_none());
            for private in [
                ID,
                CANONICAL,
                "PRIVATE-4",
                "77844",
                "account-secret",
                "untouched-account",
            ] {
                assert!(!error.message.contains(private));
                if let Some(audit) = error.audit.as_deref() {
                    assert!(!audit.to_string().contains(private));
                }
            }
            let requests = server.received_requests().await.unwrap();
            assert!(requests.iter().all(|r| r.method == Method::GET));
            assert_eq!(requests.len(), if response.is_some() { 3 } else { 2 });
        }
    }
}

use super::*;
use agent_access_provider::test_support::{InvocationBuilder, basic_credential};
use std::sync::Mutex;
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

mod deadlines;

const START: &str = "2026-12-14T09:30:00.01-05:00";
const UPDATED: &str = "2026-12-14T15:10:00Z";

fn args(action: &str) -> Value {
    match action {
        ADD => json!({"issue":"OLD-1","started":START,"timeSpentSeconds":1553}),
        UPDATE => {
            json!({"issue":"OLD-1","worklogId":"351","expectedUpdated":UPDATED,"timeSpentSeconds":1553})
        }
        DELETE => json!({"issue":"OLD-1","worklogId":"351","expectedUpdated":UPDATED}),
        _ => unreachable!(),
    }
}

fn current() -> Value {
    json!({
        "id":"351","issueId":"10042","updated":"2026-12-14T16:10:00.000+0100",
        "author":{"accountId":"private-another-account"},
        "comment":{"type":"doc","version":1,"content":[{"type":"paragraph","content":[
            {"type":"text","text":"private-old-note"}
        ]}]},
        "visibility":{"type":"group","identifier":"private-group-id","value":"private-group-name"},
    })
}

fn confirmation() -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({
        "id":"10042","key":"OPS-24","fields":{"project":{"key":"OPS"}}
    }))
}

fn acknowledged(action: &str) -> ResponseTemplate {
    match action {
        ADD => ResponseTemplate::new(201).set_body_json(json!({"issueId":"10042","id":"351"})),
        UPDATE => ResponseTemplate::new(200).set_body_json(current()),
        DELETE => ResponseTemplate::new(204),
        _ => unreachable!(),
    }
}

struct Fixture {
    jira: MockServer,
    provider: JiraProvider,
    request: InvocationBuilder,
}

impl Fixture {
    async fn new(action: &str, response: ResponseTemplate) -> Self {
        Self::with_reads(action, current(), confirmation(), response).await
    }

    async fn with_reads(
        action: &str,
        entry: Value,
        last: ResponseTemplate,
        response: ResponseTemplate,
    ) -> Self {
        let jira = MockServer::start().await;
        let reads = Mutex::new(
            [
                last,
                ResponseTemplate::new(200).set_body_json(entry),
                confirmation(),
                confirmation(),
            ]
            .to_vec(),
        );
        Mock::given(method("GET"))
            .respond_with(move |_: &Request| reads.lock().unwrap().pop().expect("unexpected read"))
            .mount(&jira)
            .await;
        let verb = match action {
            ADD => "POST",
            UPDATE => "PUT",
            DELETE => "DELETE",
            _ => unreachable!(),
        };
        Mock::given(method(verb))
            .respond_with(response)
            .mount(&jira)
            .await;

        let mut config = crate::tests::jira_config();
        config.content.comment_formats.clear();
        config.allowed_upstream_hosts = vec![format!("{}/rest/api/3/**", jira.uri())];
        let mut limits = ProviderLimits::default();
        limits.max_upstream_response_bytes = 4096;
        let backend = HttpJiraBackend::new_with_api_base(
            config.clone(),
            limits.clone(),
            Url::parse(&format!("{}/rest/api/3/", jira.uri())).unwrap(),
        );
        let provider = JiraProvider::with_backend(config, limits, Arc::new(backend));
        let request = InvocationBuilder::new("jira", action)
            .inputs(args(action))
            .credential_mode(CredentialMode::PerUser)
            .credential(basic_credential("alice@example.test", "personal"))
            .lookup_credential(basic_credential("lookup@example.test", "lookup"))
            .resources(BTreeMap::from([("project".into(), vec!["OPS".into()])]))
            .state(ProviderState::new(JiraIssueMetadata {
                id: "10042".into(),
                key: "OPS-24".into(),
                project: "OPS".into(),
            }));
        Self {
            jira,
            provider,
            request,
        }
    }

    async fn run(&self) -> Result<ProviderResult, ProviderError> {
        self.provider
            .invoke_checked(self.request.clone().build())
            .await
    }

    async fn mutations(&self) -> Vec<Request> {
        self.jira
            .received_requests()
            .await
            .unwrap()
            .into_iter()
            .filter(|request| request.method.as_str() != "GET")
            .collect()
    }

    fn attribute(&mut self, action: &str) {
        self.provider.attribution = ProviderAttributionConfig::from_patterns(
            &jira_descriptor(&self.provider.config),
            &[action.into()],
        );
    }
}

fn assert_private(text: &str) {
    for forbidden in [
        "private-",
        "1553",
        START,
        UPDATED,
        "2026-12-14T16:10:00.000+0100",
        "adjustEstimate=",
        "http://",
    ] {
        assert!(!text.contains(forbidden), "unexpected {forbidden} field");
    }
}

#[test]
fn personal_actions_only_audit_locators_and_estimate_mode() {
    for action in descriptors() {
        assert!(!action.read_only);
        assert_eq!(action.credential_modes, ["per_user"]);
        assert_eq!(action.lookup, LookupRequirement::ScopeResolution);
        assert_eq!(action.required_scope_types(), ["project"]);
        let mut expected = vec![
            ("issue", "Issue"),
            ("url", "URL"),
            ("expectedIssueId", "Expected issue ID"),
            ("adjustEstimate", "Estimate mode"),
        ];
        if action.action != ADD {
            expected.push(("worklogId", "Worklog ID"));
        }
        assert_eq!(
            action
                .audit_inputs
                .iter()
                .map(|field| (field.input(), field.label()))
                .collect::<Vec<_>>(),
            expected
        );
    }
}

#[test]
fn input_contract_is_closed_and_requires_positive_seconds_strict_instants_and_nonempty_changes() {
    let config = crate::tests::jira_config();
    let rejected = |action: &str, value: Value| {
        let error = parse(action, &value, &config).err().expect("invalid input");
        assert_private(&error.message);
    };
    for (key, value) in [
        ("started", json!("2026-12-14T09:30:00.0000Z")),
        ("started", json!("2026-02-29T09:30:00Z")),
        ("started", json!("2026-12-14T09:30:00")),
        ("started", json!("2026-12-14T09:30:00-0500")),
        ("started", json!("2026-12-14T23:59:60Z")),
        ("started", json!("9999-12-31T23:59:59-01:00")),
        ("timeSpentSeconds", json!(0)),
        ("timeSpentSeconds", json!(1.5)),
        ("timeSpentSeconds", json!(2147483648_u64)),
        ("timeSpentSeconds", json!(-1)),
        ("timeSpentSeconds", json!("1553")),
        ("timeSpent", json!("1d")),
        ("adjustEstimate", json!("manual")),
        ("adjustEstimate", Value::Null),
        ("author", json!("private-author")),
        ("visibility", json!({})),
        ("notifyUsers", json!(false)),
        ("properties", json!([])),
        ("overrideEditableFlag", json!(true)),
        ("expectedIssueId", json!("00")),
        ("worklogId", json!("351")),
        ("expectedUpdated", json!(UPDATED)),
        ("content", json!("private-text")),
        ("contentFormat", json!("adf")),
    ] {
        let mut inputs = args(ADD);
        inputs[key] = value;
        rejected(ADD, inputs);
    }
    let mut maximum = args(ADD);
    maximum["timeSpentSeconds"] = json!(i32::MAX);
    assert!(parse(ADD, &maximum, &config).is_ok());
    rejected(UPDATE, args(DELETE));
    rejected(DELETE, args(UPDATE));
    for (format, content) in [
        ("plain_text", json!("   ")),
        ("markdown", json!("")),
        (
            "adf",
            json!({"type":"doc","version":1,"content":[{"type":"paragraph","content":[]}]}),
        ),
        ("adf", Value::Null),
    ] {
        let mut inputs = args(DELETE);
        inputs["contentFormat"] = json!(format);
        inputs["content"] = content;
        rejected(UPDATE, inputs);
    }
    for action in [UPDATE, DELETE] {
        for (key, value) in [
            ("worklogId", json!("351/other")),
            ("expectedUpdated", json!("2026-12-14T12:00:00.12345Z")),
            ("expectedUpdated", Value::Null),
        ] {
            let mut inputs = args(action);
            inputs[key] = value;
            rejected(action, inputs);
        }
    }
}

#[tokio::test]
async fn personal_identity_payloads_and_other_author_permission_decisions() {
    for action in [ADD, UPDATE, DELETE] {
        let mut fixture = Fixture::new(action, acknowledged(action)).await;
        fixture.attribute(action);
        let success = fixture.run().await.unwrap();
        assert_eq!(
            success.presentation_recovery_receipt,
            Some(MutationReceipt::applied())
        );
        assert_eq!(
            success.result,
            json!({"operation":action,"worklogId":"351","adjustEstimate":"leave",
            "issue":{"id":"10042","key":"OPS-24","project":"OPS","webUrl":"https://example.atlassian.net/browse/OPS-24"}})
        );
        assert_eq!(success.object_ids.unwrap()["worklogId"], "351");
        assert_private(&success.audit.unwrap().to_string());
        let requests = fixture.jira.received_requests().await.unwrap();
        assert_eq!(requests.len(), if action == ADD { 3 } else { 5 });
        let write = requests.last().unwrap();
        assert_eq!(requests[0].url.path(), "/rest/api/3/issue/OLD-1");
        let execution = &write.headers["authorization"];
        assert_ne!(&requests[0].headers["authorization"], execution);
        for (i, read) in requests[1..requests.len() - 1].iter().enumerate() {
            assert_eq!(&read.headers["authorization"], execution);
            assert_eq!(
                read.url.path(),
                if i == 1 {
                    "/rest/api/3/issue/10042/worklog/351"
                } else {
                    "/rest/api/3/issue/10042"
                }
            );
        }
        assert_eq!(
            write.url.path(),
            if action == ADD {
                "/rest/api/3/issue/10042/worklog"
            } else {
                "/rest/api/3/issue/10042/worklog/351"
            }
        );
        assert_eq!(write.url.query(), Some("adjustEstimate=leave"));
        match action {
            ADD => assert_eq!(
                write.body_json::<Value>().unwrap(),
                json!({"started":"2026-12-14T14:30:00.010+0000","timeSpentSeconds":1553})
            ),
            UPDATE => assert_eq!(
                write.body_json::<Value>().unwrap(),
                json!({"timeSpentSeconds":1553,"visibility":{"type":"group","identifier":"private-group-id"}})
            ),
            DELETE => assert!(write.body.is_empty()),
            _ => unreachable!(),
        }
        if action != ADD {
            let fixture =
                Fixture::new(action, ResponseTemplate::new(403).set_body_json(current())).await;
            let denied = fixture.run().await.unwrap_err();
            assert_eq!(denied.reason_code(), ReasonCode::UpstreamForbidden);
            assert!(denied.result.is_none());
            assert_eq!(denied.object_ids.as_deref().unwrap()["worklogId"], "351");
            assert_private(&format!("{denied:?}"));
            assert_eq!(fixture.mutations().await.len(), 1);
        }
    }
}

#[tokio::test]
async fn issue_comment_policy_does_not_disable_notes_and_attribution_requires_submitted_content() {
    for action in [ADD, UPDATE] {
        let mut fixture = Fixture::new(action, acknowledged(action)).await;
        fixture.attribute(action);
        fixture.request = fixture
            .request
            .input("adjustEstimate", json!("auto"))
            .input("contentFormat", json!("markdown"))
            .input("content", json!("private-new-note"));
        let result = fixture.run().await.unwrap();
        assert_eq!(result.result["adjustEstimate"], "auto");
        assert_private(&result.result.to_string());
        let audit = result.audit.unwrap();
        assert_eq!(audit["attribution"]["applied"], true);
        assert_eq!(audit["attribution"]["target"], "comment");
        assert_private(&audit.to_string());
        let writes = fixture.mutations().await;
        let body = writes[0].body_json::<Value>().unwrap();
        assert_eq!(writes[0].url.query(), Some("adjustEstimate=auto"));
        let note = body["comment"].to_string();
        assert!(note.contains("private-new-note"));
        assert!(!note.contains("private-old-note"));
        assert!(note.contains(if action == ADD {
            "Added via Agent Access Broker"
        } else {
            "Updated via Agent Access Broker"
        }));
    }
}

#[tokio::test]
async fn preflight_rejects_service_scope_drift_and_invalid_or_stale_targets_without_a_write() {
    for action in [ADD, UPDATE, DELETE] {
        let mut fixture = Fixture::new(action, acknowledged(action)).await;
        fixture.request = fixture.request.credential_mode(CredentialMode::Service);
        assert_eq!(
            fixture.run().await.unwrap_err().reason_code(),
            ReasonCode::ServiceActionDenied
        );
        assert!(fixture.jira.received_requests().await.unwrap().is_empty());

        fixture.request = fixture
            .request
            .credential_mode(CredentialMode::PerUser)
            .input("expectedIssueId", json!("99"));
        let error = fixture.run().await.unwrap_err();
        assert_eq!(error.reason_code(), ReasonCode::ScopeUnresolved);
        assert!(error.object_ids.is_none());
        assert_eq!(fixture.jira.received_requests().await.unwrap().len(), 2);
        assert!(fixture.mutations().await.is_empty());
    }
    for action in [UPDATE, DELETE] {
        for (key, value, reason) in [
            ("updated", Value::Null, ReasonCode::VersionConflict),
            (
                "updated",
                json!("2026-12-14T15:10:00.001+0000"),
                ReasonCode::VersionConflict,
            ),
            (
                "updated",
                json!("private-bad-time"),
                ReasonCode::UpstreamProtocolFailed,
            ),
            ("issueId", json!("991"), ReasonCode::UpstreamProtocolFailed),
            ("id", json!("992"), ReasonCode::UpstreamProtocolFailed),
        ] {
            let mut entry = current();
            entry[key] = value;
            let fixture =
                Fixture::with_reads(action, entry, confirmation(), acknowledged(action)).await;
            let error = fixture.run().await.unwrap_err();
            assert_eq!(error.reason_code(), reason);
            assert!(error.result.is_none());
            assert_private(&format!("{error:?}"));
            assert!(fixture.mutations().await.is_empty());
        }
        let moved = ResponseTemplate::new(200).set_body_json(
            json!({"id":"10042","key":"SECRET-11","fields":{"project":{"key":"SECRET"}}}),
        );
        let fixture = Fixture::with_reads(action, current(), moved, acknowledged(action)).await;
        let error = fixture.run().await.unwrap_err();
        assert_eq!(error.reason_code(), ReasonCode::ScopeUnresolved);
        assert!(error.result.is_none());
        assert!(!format!("{error:?}").contains("SECRET"));
        assert!(fixture.mutations().await.is_empty());
    }
}

#[tokio::test]
async fn updates_send_just_canonical_restrictions_and_refuse_ambiguous_ones() {
    for visibility in [
        json!({"type":"group","value":"private-name"}),
        json!({"type":"role","identifier":"private-role","value":"private-conflict"}),
        json!({"type":"other","identifier":"private-id"}),
        json!(["private-id"]),
    ] {
        let mut entry = current();
        entry["visibility"] = visibility;
        let fixture =
            Fixture::with_reads(UPDATE, entry, confirmation(), acknowledged(UPDATE)).await;
        let error = fixture.run().await.unwrap_err();
        assert_eq!(error.reason_code(), ReasonCode::UpstreamProtocolFailed);
        assert!(error.result.is_none());
        assert_private(&format!("{error:?}"));
        assert!(fixture.mutations().await.is_empty());
    }
    for visibility in [
        Value::Null,
        json!({"type":"role","identifier":"private-role","value":"private-role","extra":true}),
    ] {
        let mut entry = current();
        entry["visibility"] = visibility.clone();
        let response = ResponseTemplate::new(200).set_body_json(entry.clone());
        let fixture = Fixture::with_reads(UPDATE, entry, confirmation(), response).await;
        fixture.run().await.unwrap();
        let body = fixture.mutations().await[0].body_json::<Value>().unwrap();
        let mut expected = json!({"timeSpentSeconds":1553});
        if !visibility.is_null() {
            expected["visibility"] = json!({"type":"role","identifier":"private-role"});
        }
        assert_eq!(body, expected);
    }
}

#[tokio::test]
async fn limits_cover_source_attribution_request_and_acknowledgement_before_dispatch() {
    for (source, limit, attribution) in [
        ("x".repeat(201), 200, false),
        ("x".to_string(), 110, false),
        ("x".to_string(), 150, true),
    ] {
        let mut fixture = Fixture::new(ADD, acknowledged(ADD)).await;
        fixture.request = fixture
            .request
            .input("contentFormat", json!("plain_text"))
            .input("content", json!(source));
        fixture.provider.config.content.max_body_bytes = limit;
        if attribution {
            fixture.attribute(ADD);
        }
        let error = fixture.run().await.unwrap_err();
        assert_eq!(error.reason_code(), ReasonCode::BodySizeDenied);
        assert!(error.result.is_none());
        assert!(fixture.mutations().await.is_empty());
    }
    let mut fixture = Fixture::new(ADD, acknowledged(ADD)).await;
    let success = json!({"operation":ADD,"worklogId":"351","adjustEstimate":"leave",
            "issue":{"id":"10042","key":"OPS-24","project":"OPS","webUrl":"https://example.atlassian.net/browse/OPS-24"}});
    fixture.provider.limits.max_upstream_response_bytes = success.to_string().len() as u64;
    let error = fixture.run().await.unwrap_err();
    assert!(error.result.is_none());
    assert!(fixture.mutations().await.is_empty());
}

#[tokio::test]
async fn unsafe_acknowledgements_keep_only_known_locators_and_never_retry() {
    let wrong_entry = |field: &str, value: Value| {
        let mut entry = current();
        entry[field] = value;
        ResponseTemplate::new(200).set_body_json(entry)
    };
    for (action, response) in [
        (ADD, ResponseTemplate::new(200).set_body_json(current())),
        (
            ADD,
            ResponseTemplate::new(201).set_body_string("private-non-json"),
        ),
        (
            ADD,
            ResponseTemplate::new(201).set_body_string("x".repeat(5000)),
        ),
        (
            ADD,
            ResponseTemplate::new(201).set_body_json(json!({"issueId":"99","id":"777"})),
        ),
        (
            ADD,
            ResponseTemplate::new(201)
                .set_body_json(json!({"issueId":"10042","id":"1".repeat(33)})),
        ),
        (UPDATE, ResponseTemplate::new(201).set_body_json(current())),
        (UPDATE, wrong_entry("id", json!("777"))),
        (UPDATE, wrong_entry("visibility", Value::Null)),
        (
            UPDATE,
            wrong_entry(
                "visibility",
                json!({"type":"group","identifier":"private-other-id"}),
            ),
        ),
        (DELETE, ResponseTemplate::new(200)),
    ] {
        let fixture = Fixture::new(action, response).await;
        let error = fixture.run().await.unwrap_err();
        assert_eq!(error.reason_code(), ReasonCode::UpstreamProtocolFailed);
        let result = error.result.as_deref().unwrap();
        assert_eq!(result["mutationStatus"], "applied_unverified");
        assert_eq!(result["retrySafe"], false);
        assert_eq!(result["verificationStage"], "mutation_response");
        assert_eq!(
            error.audit.as_deref().unwrap()["failureStage"],
            "mutation_response"
        );
        let mut locators = json!({"issueId":"10042","issueKey":"OPS-24"});
        if action != ADD {
            locators["worklogId"] = json!("351");
        }
        assert_eq!(result["safeLocators"], locators);
        assert_eq!(error.object_ids.as_deref(), Some(&locators));
        assert_private(&format!("{error:?}"));
        assert_eq!(fixture.mutations().await.len(), 1);
    }
}

#[tokio::test]
async fn definitive_rejections_have_no_receipt_but_lost_or_ambiguous_outcomes_do() {
    for (status, reason) in [
        (400, ReasonCode::InputInvalid),
        (401, ReasonCode::UpstreamUnauthorized),
        (404, ReasonCode::ScopeUnresolved),
        (422, ReasonCode::InputInvalid),
        (429, ReasonCode::UpstreamRateLimited),
        (503, ReasonCode::UpstreamFailed),
        (307, ReasonCode::UpstreamProtocolFailed),
    ] {
        let response = ResponseTemplate::new(status)
            .insert_header("Retry-After", "9")
            .insert_header("Location", "/private-redirect")
            .set_body_json(json!({"errors":{"worklog":"private-error"}}));
        let fixture = Fixture::new(ADD, response).await;
        let error = fixture.run().await.unwrap_err();
        assert_eq!(error.reason_code(), reason);
        assert_private(&format!("{error:?}"));
        match status {
            503 | 307 => {
                let result = error.result.unwrap();
                assert_eq!(result["mutationStatus"], "unknown");
                assert_eq!(result["retrySafe"], false);
            }
            429 => {
                let result = error.result.unwrap();
                assert_eq!(result["retryAfterSeconds"], 9);
                assert!(result.get("mutationStatus").is_none());
            }
            _ => assert!(error.result.is_none()),
        }
        assert_eq!(fixture.mutations().await.len(), 1);
    }
}

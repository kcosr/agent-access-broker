use super::*;
use wiremock::matchers::{header, query_param};

const ACTION: &str = "issue.update";
const FIELD_ID: &str = "customfield_12345";
const OTHER_FIELD_ID: &str = "customfield_99999";
const ISSUE_ID: &str = "10001";
const ISSUE_ROUTE: &str = "/rest/api/3/issue/10001";
const KEY_ROUTE: &str = "/rest/api/3/issue/PROJ-1";
const SENTINEL: &str = "private custom-field value sentinel";
const LOOKUP_AUTH: &str = "Basic bG9va3VwQGV4YW1wbGUuY29tOmxvb2t1cC10b2tlbg==";
const EXECUTION_AUTH: &str = "Basic c2VydmljZUBleGFtcGxlLmNvbTp0b2tlbg==";

fn custom_inputs(value: Value) -> Value {
    json!({
        "issue": "PROJ-1", "expectedIssueId": ISSUE_ID,
        "customFields": [{"fieldId": FIELD_ID, "value": value}],
    })
}

fn invocation(inputs: Value) -> ProviderInvocation {
    InvocationBuilder::new("jira", ACTION)
        .inputs(inputs)
        .resources(BTreeMap::from([("project".into(), vec!["PROJ".into()])]))
        .credential(test_credential())
        .lookup_credential(test_lookup_credential())
        .build()
}

struct Fixture {
    api: MockServer,
    provider: JiraProvider,
}

impl Fixture {
    async fn new(response: ResponseTemplate) -> Self {
        let api = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(KEY_ROUTE))
            .and(query_param("fields", "project"))
            .and(header("Authorization", LOOKUP_AUTH))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": ISSUE_ID, "key": "PROJ-1", "fields": {"project": {"key": "PROJ"}},
            })))
            .mount(&api)
            .await;
        Mock::given(method("PUT"))
            .and(path(ISSUE_ROUTE))
            .and(header("Authorization", EXECUTION_AUTH))
            .respond_with(response)
            .mount(&api)
            .await;
        Mock::given(method("GET"))
            .and(path(ISSUE_ROUTE))
            .and(header("Authorization", EXECUTION_AUTH))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": ISSUE_ID, "key": "PROJ-1", "fields": {
                    "project": {"key": "PROJ"}, "summary": "Readback summary",
                },
            })))
            .mount(&api)
            .await;
        let mut config = jira_config();
        config.custom_fields.update_allowed_field_ids =
            vec![FIELD_ID.into(), "customfield_9".into()];
        config.allowed_upstream_hosts = vec![format!("{}/rest/api/3/**", api.uri())];
        let limits = ProviderLimits::default().with_max_upstream_response_bytes(1024);
        let backend = HttpJiraBackend::new_with_api_base(
            config.clone(),
            limits.clone(),
            Url::parse(&format!("{}/rest/api/3/", api.uri())).unwrap(),
        );
        Self {
            api,
            provider: JiraProvider::from_backend(config, limits, Arc::new(backend)),
        }
    }

    async fn invoke(&self, inputs: Value) -> Result<ProviderResult, ProviderError> {
        self.provider.invoke_checked(invocation(inputs)).await
    }

    async fn requests(&self) -> Vec<wiremock::Request> {
        self.api.received_requests().await.unwrap()
    }
}

#[test]
fn issue_update_schema_preserves_custom_value_types_and_explicit_clear_intent() {
    let config = jira_config();
    let descriptor = config.descriptor();
    let action = descriptor.action(ACTION).unwrap();
    let validator = jsonschema::validator_for(&action.input_schema).unwrap();
    assert!(!action.read_only);
    assert_eq!(action.required_scope_types(), ["project"]);
    assert_eq!(action.lookup, LookupRequirement::ScopeResolution);
    assert!(descriptor.action("issue.custom_field.set").is_none());

    for value in [
        json!(1),
        json!(1.5),
        json!("{\"nested\":true}"),
        json!({"id": "17"}),
        json!(["a", false, null]),
        json!(true),
        Value::Null,
    ] {
        let candidate = custom_inputs(value);
        assert!(parse_issue_update_inputs(&candidate, &config).is_ok());
        assert!(validator.is_valid(&candidate), "{candidate}");
    }
    let explicit_clear = json!({"issue": "PROJ-1", "clearFields": ["assigneeAccountId"]});
    assert!(parse_issue_update_inputs(&explicit_clear, &config).is_ok());
    assert!(validator.is_valid(&explicit_clear));
    for candidate in [
        json!({"issue": "PROJ-1", "expectedIssueId": ISSUE_ID}),
        json!({"issue": "PROJ-1", "expectedIssueId": "010001", "summary": "Updated"}),
        json!({"issue": "PROJ-1", "summary": "Updated", "assigneeAccountId": null}),
        json!({"issue": "PROJ-1", "summary": "Updated", "dueDate": null}),
        json!({"issue": "PROJ-1", "labels": []}),
        json!({"issue": "PROJ-1", "componentIds": []}),
        json!({"issue": "PROJ-1", "affectedVersionIds": []}),
        json!({"issue": "PROJ-1", "fixVersionIds": []}),
        json!({"issue": "PROJ-1", "clearFields": []}),
        json!({"issue": "PROJ-1", "clearFields": ["priorityId"]}),
        json!({"issue": "PROJ-1", "clearFields": ["labels", "labels"]}),
        json!({"issue": "PROJ-1", "clearFields": ["dueDate"], "dueDate": "2028-02-29"}),
        json!({"issue": "PROJ-1", "clearFields": ["labels"], "labelChanges": {"add": ["triaged"]}}),
        json!({"issue": "PROJ-1", "labels": ["triaged"], "labelChanges": {"add": ["new"]}}),
        json!({"issue": "PROJ-1", "labelChanges": {"add": ["triaged"], "remove": ["triaged"]}}),
        json!({"issue": "PROJ-1", "labelChanges": {"remove": []}}),
        json!({"issue": "PROJ-1", "customFields": [{"fieldId": FIELD_ID}]}),
        json!({"issue": "PROJ-1", "customFields": [{"fieldId": "customfield_01", "value": null}]}),
        json!({"issue": "PROJ-1", "customFields": [{"fieldId": "summary", "value": "ignored"}]}),
        json!({"issue": "PROJ-1", "customFields": [
            {"fieldId": FIELD_ID, "value": "first"}, {"fieldId": FIELD_ID, "value": "second"},
        ]}),
    ] {
        let error = parse_issue_update_inputs(&candidate, &config).unwrap_err();
        assert_eq!(
            error.reason_code(),
            ReasonCode::InputInvalid,
            "{candidate}: {error:?}"
        );
    }
}

#[test]
fn issue_update_allowlist_rejects_old_key_and_requires_bounded_canonical_ids() {
    assert!(
        serde_json::from_value::<JiraProviderConfig>(json!({
            "tenant_host": "example.atlassian.net",
            "custom_fields": {"allowed_field_ids": []},
        }))
        .is_err()
    );
    let mut config = jira_config();
    assert!(config.custom_fields.update_allowed_field_ids.is_empty());
    let limits = ProviderLimits::default();
    let context = ValidationContext::new(
        "development",
        "managed",
        &limits,
        ServiceCredentialKinds::default()
            .with_service(Some(CredentialSource::static_kind("basic_api_token"))),
    );
    for fields in [
        vec!["summary".into()],
        vec!["customfield_0".into()],
        vec!["customfield_01".into()],
        vec![FIELD_ID.into(), FIELD_ID.into()],
        vec![format!("customfield_{}", "1".repeat(117))],
        (1..=101).map(|id| format!("customfield_{id}")).collect(),
    ] {
        config.custom_fields.update_allowed_field_ids = fields;
        let mut errors = Vec::new();
        config.validate(&context, &mut errors);
        assert!(
            errors
                .iter()
                .any(|error| error.contains("custom_fields.update_allowed_field_ids")),
            "{errors:?}"
        );
    }
    config.custom_fields.update_allowed_field_ids = vec![FIELD_ID.into()];
    let mut errors = Vec::new();
    config.validate(&context, &mut errors);
    assert!(errors.is_empty(), "{errors:?}");
    assert_eq!(
        config
            .descriptor()
            .action(ACTION)
            .unwrap()
            .documentation
            .as_ref()
            .unwrap()["allowedFieldIds"],
        json!([FIELD_ID]),
    );
}

#[tokio::test]
async fn issue_update_sends_one_immutable_id_put_with_mixed_fields_and_label_delta() {
    let fixture = Fixture::new(ResponseTemplate::new(204)).await;
    let description = adf_text("Replacement description");
    let custom_value = json!({"text": SENTINEL, "data": [false, 2, null]});
    let result = fixture.invoke(json!({
        "issue": "PROJ-1", "expectedIssueId": ISSUE_ID, "notifyUsers": false,
        "summary": "Updated summary", "content": description, "contentFormat": "adf",
        "priorityId": "2", "labelChanges": {"add": ["triaged", "support"], "remove": ["needs-triage", "old"]},
        "assigneeAccountId": "712020:a1-b2", "dueDate": "2028-02-29",
        "componentIds": ["42"], "affectedVersionIds": ["10", "11"], "fixVersionIds": ["12"],
        "customFields": [{"fieldId": FIELD_ID, "value": custom_value}, {"fieldId": "customfield_9", "value": null}],
    })).await.unwrap();

    let requests = fixture.requests().await;
    assert_eq!(requests.len(), 3);
    assert_eq!(requests[0].method.as_str(), "GET");
    assert_eq!(requests[0].url.path(), KEY_ROUTE);
    assert_eq!(requests[0].url.query(), Some("fields=project"));
    assert_eq!(requests[1].method.as_str(), "PUT");
    assert_eq!(requests[1].url.path(), ISSUE_ROUTE);
    assert_eq!(requests[1].url.query(), Some("notifyUsers=false"));
    assert_eq!(
        serde_json::from_slice::<Value>(&requests[1].body).unwrap(),
        json!({
            "fields": {
                "summary": "Updated summary", "description": description,
                "priority": {"id": "2"}, "assignee": {"id": "712020:a1-b2"}, "duedate": "2028-02-29",
                "components": [{"id": "42"}], "versions": [{"id": "10"}, {"id": "11"}],
                "fixVersions": [{"id": "12"}], FIELD_ID: custom_value, "customfield_9": null,
            },
            "update": {"labels": [
                {"add": "triaged"}, {"add": "support"}, {"remove": "needs-triage"}, {"remove": "old"},
            ]},
        })
    );
    assert_eq!(requests[2].method.as_str(), "GET");
    assert_eq!(requests[2].url.path(), ISSUE_ROUTE);
    let readback_fields = requests[2]
        .url
        .query_pairs()
        .find(|(name, _)| name == "fields")
        .unwrap()
        .1;
    assert!(readback_fields.contains("summary"));
    assert!(!readback_fields.contains("customfield"));
    assert_eq!(result.result["operation"], ACTION);
    assert_eq!(result.result["issue"]["id"], ISSUE_ID);
    assert_eq!(result.result["issue"]["summary"], "Readback summary");
    assert_eq!(
        result.result["changedFields"],
        json!([
            "summary",
            "description",
            "priority",
            "labels",
            "assignee",
            "duedate",
            "components",
            "versions",
            "fixVersions",
            "customfield_9",
            FIELD_ID,
        ])
    );
    assert_eq!(result.result["notifyUsers"], false);
    let audit = result.audit.as_ref().unwrap();
    assert_eq!(audit["changedFields"], result.result["changedFields"]);
    assert_eq!(audit["standardFieldCount"], 7);
    assert_eq!(audit["customFieldIds"], json!(["customfield_9", FIELD_ID]));
    assert_eq!(audit["customFieldCount"], 2);
    assert_eq!(audit["labelAddCount"], 2);
    assert_eq!(audit["labelRemoveCount"], 2);
    for output in [result.result.to_string(), audit.to_string()] {
        assert!(!output.contains(SENTINEL), "{output}");
    }
}

#[tokio::test]
async fn issue_update_lowers_explicit_clears_and_label_only_edits_without_empty_envelopes() {
    let fixture = Fixture::new(ResponseTemplate::new(204)).await;
    for (inputs, expected_body, fields) in [
        (
            json!({"issue": "PROJ-1", "clearFields": [
                "assigneeAccountId", "dueDate", "labels", "componentIds", "affectedVersionIds", "fixVersionIds",
            ]}),
            json!({"fields": {
                "assignee": null, "duedate": null, "labels": [], "components": [], "versions": [], "fixVersions": [],
            }}),
            json!([
                "labels",
                "assignee",
                "duedate",
                "components",
                "versions",
                "fixVersions"
            ]),
        ),
        (
            json!({"issue": "PROJ-1", "labelChanges": {"add": ["new"]}}),
            json!({"update": {"labels": [{"add": "new"}]}}),
            json!(["labels"]),
        ),
        (
            json!({"issue": "PROJ-1", "labels": ["triaged"]}),
            json!({"fields": {"labels": ["triaged"]}}),
            json!(["labels"]),
        ),
    ] {
        let previous = fixture.requests().await.len();
        let result = fixture.invoke(inputs).await.unwrap();
        assert_eq!(result.result["changedFields"], fields);
        assert!(result.result["notifyUsers"].is_null());
        let received = fixture.requests().await;
        let requests = &received[previous..];
        assert_eq!(requests.len(), 3);
        assert_eq!(requests[1].url.path(), ISSUE_ROUTE);
        assert!(requests[1].url.query().is_none());
        assert_eq!(
            serde_json::from_slice::<Value>(&requests[1].body).unwrap(),
            expected_body
        );
    }
}

#[tokio::test]
async fn issue_update_default_allow_sends_unlisted_fields_and_denies_exceptions() {
    let mut fixture = Fixture::new(ResponseTemplate::new(204)).await;
    fixture.provider.config.custom_fields = serde_json::from_value(json!({
        "update_default_policy": "allow",
        "update_denied_field_ids": [FIELD_ID],
    }))
    .unwrap();

    let mut inputs = custom_inputs(json!(SENTINEL));
    let denied = fixture.invoke(inputs.clone()).await.unwrap_err();
    assert_eq!(
        denied.reason_code().as_str(),
        "jira_custom_field_not_allowed"
    );
    let audit = denied.audit.unwrap().to_string();
    assert!(audit.contains(FIELD_ID));
    assert!(!audit.contains(SENTINEL));
    assert!(fixture.requests().await.is_empty());

    inputs["customFields"][0]["fieldId"] = json!(OTHER_FIELD_ID);
    let result = fixture.invoke(inputs).await.unwrap();
    assert_eq!(result.result["changedFields"], json!([OTHER_FIELD_ID]));
    let requests = fixture.requests().await;
    assert_eq!(requests.len(), 3);
    assert_eq!(requests[1].method.as_str(), "PUT");
    assert_eq!(requests[1].url.path(), ISSUE_ROUTE);
    assert_eq!(
        requests[1].body_json::<Value>().unwrap(),
        json!({"fields": {OTHER_FIELD_ID: SENTINEL}})
    );
}

#[tokio::test]
async fn issue_update_checks_allowlist_and_combined_budget_before_reconfirmation() {
    let mut fixture = Fixture::new(ResponseTemplate::new(204)).await;
    let disallowed = json!({"issue": "PROJ-1", "customFields": [
        {"fieldId": FIELD_ID, "value": "approved"}, {"fieldId": OTHER_FIELD_ID, "value": SENTINEL},
    ]});
    let error = fixture.invoke(disallowed).await.unwrap_err();
    assert_eq!(
        error.reason_code().as_str(),
        "jira_custom_field_not_allowed"
    );
    let audit = error.audit.unwrap().to_string();
    assert!(audit.contains(OTHER_FIELD_ID));
    assert!(!audit.contains(SENTINEL));
    assert!(fixture.requests().await.is_empty());

    let mut inputs = custom_inputs(json!(SENTINEL));
    inputs["customFields"]
        .as_array_mut()
        .unwrap()
        .push(json!({"fieldId": "customfield_9", "value": SENTINEL}));
    inputs["labelChanges"] = json!({"add": ["triaged"]});
    let additions = json!({
        "fields": {FIELD_ID: SENTINEL, "customfield_9": SENTINEL},
        "update": {"labels": [{"add": "triaged"}]},
    });
    let limit = serde_json::to_vec(&additions).unwrap().len() as u64;
    fixture.provider.config.content.max_body_bytes = limit - 1;
    let error = fixture.invoke(inputs.clone()).await.unwrap_err();
    assert_eq!(error.reason_code(), ReasonCode::BodySizeDenied);
    let audit = error.audit.unwrap().to_string();
    assert!(audit.contains(FIELD_ID));
    assert!(!audit.contains(SENTINEL));
    assert!(fixture.requests().await.is_empty());

    // The limit measures the combined Jira edit data, not the caller's JSON.
    fixture.provider.config.content.max_body_bytes = limit;
    fixture.invoke(inputs).await.unwrap();
    assert_eq!(fixture.requests().await.len(), 3);
}

#[tokio::test]
async fn issue_update_expected_id_and_current_project_checks_precede_put() {
    let fixture = Fixture::new(ResponseTemplate::new(204)).await;
    let outside = InvocationBuilder::from(invocation(custom_inputs(Value::Null)))
        .resources(BTreeMap::from([("project".into(), vec!["OTHER".into()])]))
        .build();
    assert_eq!(
        fixture
            .provider
            .invoke_checked(outside)
            .await
            .unwrap_err()
            .reason_code(),
        ReasonCode::ScopeUnresolved,
    );
    let mut wrong = custom_inputs(json!(SENTINEL));
    wrong["expectedIssueId"] = json!("20002");
    let error = fixture.invoke(wrong).await.unwrap_err();
    assert_eq!(error.reason_code(), ReasonCode::ScopeUnresolved);
    assert!(error.result.is_none());
    let audit = error.audit.unwrap().to_string();
    assert!(audit.contains(FIELD_ID));
    assert!(!audit.contains(SENTINEL));
    let requests = fixture.requests().await;
    assert_eq!(requests.len(), 2);
    assert!(
        requests
            .iter()
            .all(|request| request.method.as_str() == "GET" && request.url.path() == KEY_ROUTE)
    );
}

#[tokio::test]
async fn issue_update_rejects_noncanonical_provider_id_without_put() {
    for id in ["0", "01", "../10001"] {
        let fixture = Fixture::new(ResponseTemplate::new(204)).await;
        Mock::given(method("GET"))
            .and(path(KEY_ROUTE))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": id, "key": "PROJ-1", "fields": {"project": {"key": "PROJ"}},
            })))
            .with_priority(1)
            .expect(1)
            .mount(&fixture.api)
            .await;
        let error = fixture
            .invoke(custom_inputs(Value::Null))
            .await
            .unwrap_err();
        assert_eq!(error.reason_code(), ReasonCode::UpstreamProtocolFailed);
        let requests = fixture.requests().await;
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].method.as_str(), "GET");
    }
}

#[tokio::test]
async fn issue_update_extended_refusals_filter_field_ids_and_keep_receipts_unset() {
    for (response, status, reason, has_fields) in [
        (ResponseTemplate::new(400).set_body_json(json!({
            "errors": {FIELD_ID: SENTINEL, OTHER_FIELD_ID: SENTINEL, "assignee": SENTINEL}, "errorMessages": [SENTINEL],
        })), 400, "input_invalid", true),
        (ResponseTemplate::new(422).set_body_json(json!({
            "errors": {FIELD_ID: SENTINEL}, "errorMessages": [SENTINEL],
        })), 422, "input_invalid", true),
        (ResponseTemplate::new(400).insert_header("Content-Type", "application/json").set_body_string("{malformed"), 400, "input_invalid", false),
        (ResponseTemplate::new(422).set_body_json(json!({
            "errors": {FIELD_ID: SENTINEL.repeat(1024)},
        })), 422, "input_invalid", false),
        (ResponseTemplate::new(409).set_body_json(json!({"errorMessages": [SENTINEL]})), 409, "upstream_failed", false),
    ] {
        let fixture = Fixture::new(response).await;
        let capture = agent_access_provider::test_support::install_trace_capture().start();
        let error = capture.run(agent_access_provider::host::with_provider_context(
            CorrelationContext::for_tests(), "jira".to_string(), ACTION.to_string(),
            agent_access_provider::host::with_hook_context(
                agent_access_provider::host::hook_context(
                    "jira", ACTION, HookPhase::Invocation, JIRA_BACKEND.domain_reasons(),
                ), fixture.invoke(custom_inputs(json!(SENTINEL))),
            ),
        )).await.unwrap_err();
        assert_eq!(error.reason_code().as_str(), reason, "{status}: {error:?}");
        if matches!(status, 400 | 422) {
            assert_eq!(error.upstream_status, Some(status));
        }
        assert!(error.result.is_none());
        assert_eq!(
            error.object_ids.as_deref(),
            Some(&json!({"issueId": ISSUE_ID, "issueKey": "PROJ-1"}))
        );
        assert_eq!(error.message.contains(FIELD_ID), has_fields, "{error:?}");
        assert!(!error.message.contains(OTHER_FIELD_ID), "{error:?}");
        assert!(!error.message.contains("assignee"), "{error:?}");
        assert!(!format!("{error:?}").contains(SENTINEL));
        assert!(error.audit.unwrap().to_string().contains(FIELD_ID));
        let events = capture.take_events();
        assert!(!events.iter().any(|event| event["event"] == "provider_contract_failed"));
        let writes: Vec<_> = events.iter().filter(|event| {
            event["event"] == "upstream_request_completed" && event["upstreamOperation"] == ACTION
        }).collect();
        assert_eq!(writes.len(), 1, "{events:?}");
        assert_eq!(writes[0]["reasonCode"], reason);
        assert_eq!(writes[0]["http.statusCode"], status);
        assert!(!serde_json::to_string(&events).unwrap().contains(SENTINEL));
        assert_eq!(fixture.requests().await.len(), 2);
    }
}

#[tokio::test]
async fn issue_update_accepted_write_with_failed_readback_keeps_safe_receipt_and_audit() {
    for (readback, reason, upstream_failure) in [
        (
            ResponseTemplate::new(403).set_body_string(SENTINEL),
            ReasonCode::UpstreamForbidden,
            Some("forbidden"),
        ),
        (
            ResponseTemplate::new(200).set_body_json(json!({
                "id": ISSUE_ID, "key": "PROJ-2", "fields": {
                    "project": {"key": "PROJ"}, "summary": SENTINEL,
                },
            })),
            ReasonCode::ScopeUnresolved,
            None,
        ),
    ] {
        let fixture = Fixture::new(ResponseTemplate::new(204)).await;
        Mock::given(method("GET"))
            .and(path(ISSUE_ROUTE))
            .respond_with(readback)
            .with_priority(1)
            .mount(&fixture.api)
            .await;
        let error = fixture
            .invoke(custom_inputs(json!(SENTINEL)))
            .await
            .unwrap_err();
        let locators = json!({"issueId": ISSUE_ID, "issueKey": "PROJ-1"});
        assert_eq!(error.reason_code(), reason);
        assert!(!format!("{error:?}").contains(SENTINEL));
        let receipt = error.result.unwrap();
        assert_eq!(receipt["mutationStatus"], "applied_unverified");
        assert_eq!(receipt["verificationStage"], "post_update_readback");
        assert_eq!(receipt["safeLocators"], locators);
        assert_eq!(error.object_ids.as_deref(), Some(&locators));
        assert_eq!(error.upstream_status, Some(204));
        assert!(error.upstream_duration_ms.is_some());
        let audit = error.audit.unwrap();
        assert_eq!(audit["failurePhase"], "post_update_readback");
        assert_eq!(audit["upstreamFailure"].as_str(), upstream_failure);
        assert_eq!(audit["customFieldIds"], json!([FIELD_ID]));
        assert_eq!(fixture.requests().await.len(), 3);
    }
}

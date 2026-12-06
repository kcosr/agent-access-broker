use super::*;
use agent_access_provider::test_support::{
    InvocationBuilder, basic_credential, in_invocation_hook, install_trace_capture,
};
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

const READ: &str = "issue_type.fields.list";
const CREATE: &str = "issue.create";
const PROJECT_KEY_ROUTE: &str = "/rest/api/3/project/PROJ";
const PROJECT_ID_ROUTE: &str = "/rest/api/3/project/10001";
const FIELDS_ROUTE: &str = "/rest/api/3/issue/createmeta/10001/issuetypes/10003";
const CREATE_ROUTE: &str = "/rest/api/3/issue";
const ISSUE_ROUTE: &str = "/rest/api/3/issue/12001";
const FIELD_ID: &str = "customfield_10421";
const OPTION_ID: &str = "10114";
const ASSIGNEE: &str = "712020:12345678-1234-1234-1234-123456789abc";
const LABEL: &str = "fixture-triage";
const DUE_DATE: &str = "2028-02-29";
const STANDARD_FIELD_IDS: [&str; 7] = [
    "priority",
    "labels",
    "assignee",
    "duedate",
    "components",
    "versions",
    "fixVersions",
];
const SENTINEL: &str = "sensitive Jira fixture detail";
const SERVICE_AUTH: &str = "Basic c2VydmljZUBleGFtcGxlLmNvbTp0b2tlbg==";

struct Fixture {
    api: MockServer,
    provider: JiraProvider,
}

impl Fixture {
    async fn new(response_cap: u64) -> Self {
        Self::with_custom_fields(
            response_cap,
            json!({"create_allowed_field_ids": [FIELD_ID]}),
        )
        .await
    }

    async fn with_custom_fields(response_cap: u64, custom_fields: Value) -> Self {
        let api = MockServer::start().await;
        let config: JiraProviderConfig = serde_json::from_value(json!({
            "tenant_host": "example.atlassian.net",
            "allowed_upstream_hosts": [format!("{}/rest/api/3/**", api.uri())],
            "custom_fields": custom_fields
        }))
        .unwrap();
        let limits = ProviderLimits::default().with_max_upstream_response_bytes(response_cap);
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

    async fn project(&self, route: &str, id: &str, key: &str) {
        Mock::given(method("GET"))
            .and(path(route))
            .and(header("Authorization", SERVICE_AUTH))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": id, "key": key, "name": "Fixture project"
            })))
            .expect(1)
            .mount(&self.api)
            .await;
    }

    async fn fields(&self, start: u32, size: u32, response: ResponseTemplate) {
        Mock::given(method("GET"))
            .and(path(FIELDS_ROUTE))
            .and(query_param("startAt", start.to_string()))
            .and(query_param("maxResults", size.to_string()))
            .and(header("Authorization", SERVICE_AUTH))
            .respond_with(response)
            .expect(1)
            .mount(&self.api)
            .await;
    }

    async fn create(&self, response: ResponseTemplate) {
        Mock::given(method("POST"))
            .and(path(CREATE_ROUTE))
            .and(header("Authorization", SERVICE_AUTH))
            .respond_with(response)
            .expect(1)
            .mount(&self.api)
            .await;
    }

    async fn created_issue(&self, fields: Value) {
        self.create(
            ResponseTemplate::new(201).set_body_json(json!({"id": "12001", "key": "PROJ-1"})),
        )
        .await;
        Mock::given(method("GET"))
            .and(path(ISSUE_ROUTE))
            .and(header("Authorization", SERVICE_AUTH))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "12001", "key": "PROJ-1", "fields": fields
            })))
            .expect(1)
            .mount(&self.api)
            .await;
    }

    async fn invoke(&self, action: &str, inputs: Value) -> Result<ProviderResult, ProviderError> {
        self.provider
            .invoke_checked(invocation(action, inputs, "PROJ"))
            .await
    }

    async fn create_preflight(&self) {
        self.create_preflight_with_fields(vec![select_field()])
            .await;
    }

    async fn create_preflight_with_fields(&self, fields: Vec<Value>) {
        self.project(PROJECT_KEY_ROUTE, "10001", "PROJ").await;
        self.fields(0, 50, fields_response(0, 50, fields.len() as u32, fields))
            .await;
        self.project(PROJECT_ID_ROUTE, "10001", "PROJ").await;
    }

    async fn requests(&self) -> Vec<Request> {
        self.api.received_requests().await.unwrap()
    }
}

fn invocation(action: &str, inputs: Value, project: &str) -> ProviderInvocation {
    InvocationBuilder::new("jira", action)
        .inputs(inputs)
        .resources(BTreeMap::from([("project".into(), vec![project.into()])]))
        .credential(basic_credential("service@example.com", "token"))
        .build()
}

fn read_inputs() -> Value {
    json!({"project": "PROJ", "issueTypeId": "10003"})
}

fn ordinary_create_inputs() -> Value {
    json!({"project": "PROJ", "issueTypeId": "10003", "summary": "Check rollout"})
}

fn create_inputs(option_id: &str) -> Value {
    let mut inputs = ordinary_create_inputs();
    inputs["customFields"] = json!([{"fieldId": FIELD_ID, "value": {"optionId": option_id}}]);
    inputs
}

fn select_field() -> Value {
    json!({
        "fieldId": FIELD_ID, "key": FIELD_ID, "name": "Customer impact",
        "required": true, "hasDefaultValue": true, "defaultValue": SENTINEL,
        "operations": ["set"],
        "schema": {
            "type": "option", "customId": 10421,
            "custom": "com.atlassian.jira.plugin.system.customfieldtypes:select"
        },
        "allowedValues": [{"id": OPTION_ID, "value": "High", "self": SENTINEL}]
    })
}

fn summary_field() -> Value {
    json!({
        "fieldId": "summary", "key": "summary", "name": "Summary",
        "required": true, "operations": ["set"], "schema": {"type": "string", "system": "summary"}
    })
}

fn system_field(id: &str, field_type: &str, items: Option<&str>) -> Value {
    let mut field = json!({
        "fieldId": id, "key": id, "name": id, "required": false, "operations": ["set"],
        "schema": {"type": field_type, "system": id}
    });
    if let Some(items) = items {
        field["schema"]["items"] = json!(items);
    }
    field
}

fn standard_fields() -> Vec<Value> {
    let mut priority = system_field("priority", "priority", None);
    priority["allowedValues"] = json!([{"id": "301", "name": "High", "self": SENTINEL}]);
    let mut components = system_field("components", "array", Some("component"));
    components["allowedValues"] = json!(
        (61001..=61021)
            .map(|id| json!({"id": id.to_string(), "name": format!("Component {id}")}))
            .collect::<Vec<_>>()
    );
    let mut affected = system_field("versions", "array", Some("version"));
    affected["allowedValues"] = json!([
        {"id": "72001", "name": "Archived", "archived": true},
        {"id": "72002", "name": "Released", "archived": false, "released": true}
    ]);
    let mut fixes = system_field("fixVersions", "array", Some("version"));
    fixes["allowedValues"] = json!([{"id": "73001", "name": "Next"}]);
    vec![
        priority,
        system_field("labels", "array", Some("string")),
        system_field("assignee", "user", None),
        system_field("duedate", "date", None),
        components,
        affected,
        fixes,
    ]
}

fn fields_response(start: u32, size: u32, total: u32, fields: Vec<Value>) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({
        "fields": fields, "startAt": start, "maxResults": size, "total": total,
        "results": SENTINEL
    }))
}

#[tokio::test]
async fn create_field_metadata_projects_ordered_rows_with_bounded_enabled_options() {
    let fixture = Fixture::new(4096).await;
    fixture.project(PROJECT_KEY_ROUTE, "10001", "PROJ").await;
    fixture.project(PROJECT_ID_ROUTE, "10001", "PROJ").await;
    let mut select = select_field();
    let mut choices = select["allowedValues"].as_array().unwrap().clone();
    choices.push(json!({"id": "10115", "value": "Disabled", "disabled": true}));
    choices.extend((10116..10136).map(|id| json!({"id": id.to_string(), "value": "Other"})));
    select["allowedValues"] = json!(choices);
    fixture
        .fields(
            3,
            4,
            fields_response(3, 2, 6, vec![summary_field(), select]),
        )
        .await;

    let mut inputs = read_inputs();
    inputs["startAt"] = json!(3);
    inputs["maxResults"] = json!(4);
    let response = fixture.invoke(READ, inputs).await.unwrap();
    let fields = response.result["fields"].as_array().unwrap();
    assert_eq!(response.result["count"], 2);
    assert_eq!(response.result["isLast"], false);
    assert_eq!(response.result["nextStartAt"], 5);
    assert_eq!(fields[0]["id"], "summary");
    assert_eq!(fields[0]["brokerInput"], "summary");
    assert!(fields[0]["hasDefaultValue"].is_null());
    assert_eq!(fields[1]["id"], FIELD_ID);
    assert_eq!(fields[1]["type"], "option");
    assert_eq!(fields[1]["required"], true);
    assert_eq!(fields[1]["hasDefaultValue"], true);
    assert_eq!(fields[1]["brokerInput"], "customFields");
    assert_eq!(fields[1]["optionsStatus"], "truncated");
    let options = fields[1]["options"].as_array().unwrap();
    assert_eq!(options.len(), 20);
    assert_eq!(options[0], json!({"id": OPTION_ID, "label": "High"}));
    assert!(options.iter().all(|option| option["id"] != "10115"));
    assert!(!response.result.to_string().contains(SENTINEL));
    assert!(!format!("{:?}", response.audit).contains("Customer impact"));
    assert_eq!(
        fixture
            .requests()
            .await
            .iter()
            .map(|request| request.url.path())
            .collect::<Vec<_>>(),
        [PROJECT_KEY_ROUTE, FIELDS_ROUTE, PROJECT_ID_ROUTE]
    );
}

#[tokio::test]
async fn create_field_listing_uses_the_create_policy_and_supported_metadata() {
    let other = "customfield_10422";
    let unsupported = "customfield_10423";
    let mut other_field = select_field();
    other_field["fieldId"] = json!(other);
    other_field["key"] = json!(other);
    other_field["schema"]["customId"] = json!(10422);
    let mut unsupported_field = select_field();
    unsupported_field["fieldId"] = json!(unsupported);
    unsupported_field["key"] = json!(unsupported);
    unsupported_field["schema"] = json!({"type":"array","items":"option","customId":10423});
    unsupported_field
        .as_object_mut()
        .unwrap()
        .remove("allowedValues");
    for (config, expected) in [
        (
            json!({"create_allowed_field_ids":[FIELD_ID, unsupported]}),
            [json!("customFields"), Value::Null, Value::Null],
        ),
        (
            json!({"create_default_policy":"allow", "create_denied_field_ids":[FIELD_ID]}),
            [Value::Null, json!("customFields"), Value::Null],
        ),
    ] {
        let fixture = Fixture::with_custom_fields(4096, config).await;
        fixture.project(PROJECT_KEY_ROUTE, "10001", "PROJ").await;
        fixture
            .fields(
                0,
                20,
                fields_response(
                    0,
                    20,
                    3,
                    vec![
                        select_field(),
                        other_field.clone(),
                        unsupported_field.clone(),
                    ],
                ),
            )
            .await;
        fixture.project(PROJECT_ID_ROUTE, "10001", "PROJ").await;
        let response = fixture.invoke(READ, read_inputs()).await.unwrap();
        let fields = response.result["fields"].as_array().unwrap();
        assert_eq!(fields.len(), 3);
        for ((row, id), broker_input) in fields
            .iter()
            .zip([FIELD_ID, other, unsupported])
            .zip(expected)
        {
            assert_eq!(row["id"], id);
            assert_eq!(row["brokerInput"], broker_input, "{row}");
        }
    }
}

#[tokio::test]
async fn create_field_actions_refuse_wrong_scope_and_project_aliases() {
    for (action, inputs, size) in [
        (READ, read_inputs(), 20),
        (CREATE, create_inputs(OPTION_ID), 50),
    ] {
        let fixture = Fixture::new(4096).await;
        let error = fixture
            .provider
            .invoke_checked(invocation(action, inputs.clone(), "OTHER"))
            .await
            .unwrap_err();
        assert_eq!(error.reason_code(), ReasonCode::ScopeUnresolved);
        assert!(fixture.requests().await.is_empty());

        fixture.project(PROJECT_KEY_ROUTE, "10001", "RENAMED").await;
        let error = fixture.invoke(action, inputs.clone()).await.unwrap_err();
        assert_eq!(error.reason_code(), ReasonCode::ScopeUnresolved);
        assert_eq!(fixture.requests().await.len(), 1);

        for (id, key) in [("20001", "PROJ"), ("10001", "RENAMED")] {
            let fixture = Fixture::new(4096).await;
            fixture.project(PROJECT_KEY_ROUTE, "10001", "PROJ").await;
            fixture.project(PROJECT_ID_ROUTE, id, key).await;
            fixture
                .fields(0, size, fields_response(0, size, 1, vec![select_field()]))
                .await;
            let error = fixture.invoke(action, inputs.clone()).await.unwrap_err();
            assert_eq!(error.reason_code(), ReasonCode::ScopeUnresolved);
            assert!(error.result.is_none());
            let requests = fixture.requests().await;
            assert_eq!(requests.len(), 3);
            assert!(
                requests
                    .iter()
                    .all(|request| request.method.as_str() == "GET")
            );
        }
    }
}

#[tokio::test]
async fn create_field_metadata_rejects_missing_invalid_and_oversized_pages() {
    for response in [
        ResponseTemplate::new(200).set_body_json(json!({
            "results": [select_field()], "startAt": 0, "maxResults": 20, "total": 1
        })),
        fields_response(1, 20, 2, vec![select_field()]),
        fields_response(0, 20, 1, vec![]),
        fields_response(0, 20, 2, vec![select_field(), select_field()]),
        ResponseTemplate::new(200).set_body_string(SENTINEL.repeat(200)),
    ] {
        let fixture = Fixture::new(1024).await;
        fixture.project(PROJECT_KEY_ROUTE, "10001", "PROJ").await;
        fixture.fields(0, 20, response).await;
        let error = fixture.invoke(READ, read_inputs()).await.unwrap_err();
        assert_eq!(error.reason_code(), ReasonCode::UpstreamProtocolFailed);
        assert!(error.result.is_none());
        assert!(!format!("{error:?}").contains(SENTINEL));
        assert_eq!(fixture.requests().await.len(), 2);
    }
}

#[tokio::test]
async fn standard_create_metadata_projects_native_types_and_enabled_choices() {
    let fixture = Fixture::new(4096).await;
    fixture.project(PROJECT_KEY_ROUTE, "10001", "PROJ").await;
    fixture.project(PROJECT_ID_ROUTE, "10001", "PROJ").await;
    let fields = standard_fields();
    fixture
        .fields(0, 20, fields_response(0, 20, 7, fields))
        .await;
    let response = fixture.invoke(READ, read_inputs()).await.unwrap();
    let fields = response.result["fields"].as_array().unwrap();
    let expected = [
        ("priority", "priorityId"),
        ("labels", "labels"),
        ("user", "assigneeAccountId"),
        ("date", "dueDate"),
        ("component", "componentIds"),
        ("version", "affectedVersionIds"),
        ("version", "fixVersionIds"),
    ];
    assert_eq!(fields.len(), expected.len());
    for ((field, id), (kind, input)) in fields.iter().zip(STANDARD_FIELD_IDS).zip(expected) {
        assert_eq!(field["id"], id);
        assert_eq!(field["type"], kind);
        assert_eq!(field["brokerInput"], input);
    }
    assert_eq!(fields[0]["optionsStatus"], "complete");
    assert_eq!(
        fields[0]["options"],
        json!([{"id": "301", "label": "High"}])
    );
    assert!(fields[2].get("options").is_none());
    assert_eq!(fields[4]["optionsStatus"], "truncated");
    let components = fields[4]["options"].as_array().unwrap();
    assert_eq!(components.len(), 20);
    assert_eq!(components[19]["id"], "61020");
    assert_eq!(fields[5]["optionsStatus"], "complete");
    assert_eq!(
        fields[5]["options"],
        json!([{"id": "72002", "label": "Released"}])
    );
    assert_eq!(
        fields[6]["options"],
        json!([{"id": "73001", "label": "Next"}])
    );
    assert!(!response.result.to_string().contains(SENTINEL));
}

#[tokio::test]
async fn mixed_create_uses_full_choice_lists_and_one_post_to_the_confirmed_project() {
    let fixture = Fixture::new(4096).await;
    fixture.project(PROJECT_KEY_ROUTE, "10001", "PROJ").await;
    fixture.project(PROJECT_ID_ROUTE, "10001", "PROJ").await;
    let mut first_page = standard_fields();
    first_page.push(summary_field());
    fixture
        .fields(0, 50, fields_response(0, 8, 9, first_page))
        .await;
    let mut select = select_field();
    select["allowedValues"] = json!(
        (10114..10135)
            .map(|id| json!({"id": id.to_string(), "value": "Choice"}))
            .collect::<Vec<_>>()
    );
    fixture
        .fields(8, 50, fields_response(8, 1, 9, vec![select]))
        .await;
    fixture
        .created_issue(json!({
            "project": {"id": "10001", "key": "PROJ"}, "summary": "Check rollout",
            FIELD_ID: {"id": "10134", "value": SENTINEL}
        }))
        .await;
    let mut inputs = create_inputs("10134");
    inputs["priorityId"] = json!("301");
    inputs["labels"] = json!([LABEL, "release"]);
    inputs["assigneeAccountId"] = json!(ASSIGNEE);
    inputs["dueDate"] = json!(DUE_DATE);
    inputs["componentIds"] = json!(["61021", "61001"]);
    inputs["affectedVersionIds"] = json!(["72002"]);
    inputs["fixVersionIds"] = json!(["73001"]);
    let response = fixture.invoke(CREATE, inputs).await.unwrap();
    assert_eq!(response.result["operation"], CREATE);
    assert_eq!(response.result["issue"]["id"], "12001");
    assert_eq!(response.result["issue"]["key"], "PROJ-1");
    assert_eq!(response.result["customFieldIds"], json!([FIELD_ID]));
    assert_eq!(
        response.result["standardFieldIds"],
        json!(STANDARD_FIELD_IDS)
    );
    assert_eq!(
        response.presentation_recovery_receipt,
        Some(MutationReceipt::applied())
    );
    assert!(!response.result.to_string().contains(SENTINEL));
    let audit = response.audit.as_ref().unwrap();
    assert_eq!(audit["standardFieldIds"], json!(STANDARD_FIELD_IDS));
    assert_eq!(audit["standardFieldCount"], 7);
    let audit_text = audit.to_string();
    for private in [ASSIGNEE, LABEL, DUE_DATE, "61021", "10134", SENTINEL] {
        assert!(!audit_text.contains(private), "{audit_text}");
    }
    let requests = fixture.requests().await;
    assert_eq!(
        requests
            .iter()
            .map(|request| request.url.path())
            .collect::<Vec<_>>(),
        [
            PROJECT_KEY_ROUTE,
            FIELDS_ROUTE,
            FIELDS_ROUTE,
            PROJECT_ID_ROUTE,
            CREATE_ROUTE,
            ISSUE_ROUTE
        ],
    );
    assert_eq!(requests[4].method.as_str(), "POST");
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.method.as_str() == "POST")
            .count(),
        1
    );
    assert!(requests[4].url.query().is_none());
    assert_eq!(
        serde_json::from_slice::<Value>(&requests[4].body).unwrap(),
        json!({"fields": {
            "project": {"id": "10001"}, "issuetype": {"id": "10003"},
            "summary": "Check rollout",
            "priority": {"id": "301"}, "labels": [LABEL, "release"],
            "assignee": {"id": ASSIGNEE}, "duedate": DUE_DATE,
            "components": [{"id": "61021"}, {"id": "61001"}],
            "versions": [{"id": "72002"}], "fixVersions": [{"id": "73001"}],
            FIELD_ID: {"id": "10134"}
        }})
    );
}

#[tokio::test]
async fn standard_only_create_uses_preflight_with_an_empty_custom_allowlist() {
    let fixture = Fixture::with_custom_fields(4096, json!({})).await;
    fixture
        .create_preflight_with_fields(vec![system_field("assignee", "user", None)])
        .await;
    fixture
        .created_issue(json!({
            "project": {"id": "10001", "key": "PROJ"}, "summary": "Check rollout"
        }))
        .await;
    let mut inputs = ordinary_create_inputs();
    inputs["assigneeAccountId"] = json!(ASSIGNEE);
    let response = fixture.invoke(CREATE, inputs).await.unwrap();
    assert_eq!(response.result["standardFieldIds"], json!(["assignee"]));
    assert!(response.result.get("customFieldIds").is_none());
    let requests = fixture.requests().await;
    assert_eq!(requests.len(), 5);
    let post = &requests[3];
    assert_eq!(post.method.as_str(), "POST");
    assert_eq!(
        serde_json::from_slice::<Value>(&post.body).unwrap(),
        json!({"fields": {
            "project": {"id": "10001"}, "issuetype": {"id": "10003"},
            "summary": "Check rollout", "assignee": {"id": ASSIGNEE}
        }})
    );
}

#[tokio::test]
async fn malformed_standard_create_inputs_fail_before_contacting_jira() {
    let fixture = Fixture::new(4096).await;
    for (key, value) in [
        ("priorityId", json!(SENTINEL)),
        ("priorityId", json!("01")),
        ("priorityId", json!(301)),
        ("labels", Value::Null),
        ("labels", json!([])),
        ("labels", json!([SENTINEL])),
        ("labels", json!(["duplicate", "duplicate"])),
        ("labels", json!(["é".repeat(128)])),
        ("assigneeAccountId", json!("-1")),
        ("assigneeAccountId", json!("person@example.com")),
        ("dueDate", json!("2027-02-29")),
        ("dueDate", json!("0000-01-01")),
        ("dueDate", json!(SENTINEL)),
        ("componentIds", json!([])),
        ("componentIds", json!(["61001", "61001"])),
        ("affectedVersionIds", json!(["0"])),
        (
            "fixVersionIds",
            json!((73001..=73021).map(|id| id.to_string()).collect::<Vec<_>>()),
        ),
    ] {
        let mut inputs = ordinary_create_inputs();
        inputs[key] = value;
        let error = fixture.invoke(CREATE, inputs).await.unwrap_err();
        assert_eq!(
            error.reason_code(),
            ReasonCode::InputInvalid,
            "{key}: {error:?}"
        );
        assert!(error.result.is_none());
        assert!(!format!("{error:?}").contains(SENTINEL));
    }
    assert!(fixture.requests().await.is_empty());
}

#[tokio::test]
async fn standard_create_preflight_requires_matching_schema_set_and_observed_options() {
    let mut priority = system_field("priority", "priority", None);
    priority["allowedValues"] = json!([{"id": "301", "name": "High"}]);
    let mut wrong_key = priority.clone();
    wrong_key["key"] = json!("other");
    let mut wrong_system = priority.clone();
    wrong_system["schema"]["system"] = json!("other");
    let mut wrong_type = priority.clone();
    wrong_type["schema"]["type"] = json!("string");
    let mut no_set = priority.clone();
    no_set["operations"] = json!(["add"]);
    let mut duplicate_choices = priority.clone();
    duplicate_choices["allowedValues"] = json!([
        {"id": "301", "name": SENTINEL}, {"id": "301", "name": "High"}
    ]);
    let mut unreadable_choice = priority.clone();
    unreadable_choice["allowedValues"] = json!([{"id": "301", "value": SENTINEL}]);
    let mut archived = system_field("versions", "array", Some("version"));
    archived["allowedValues"] = json!([{"id": "72001", "name": "Archived", "archived": true}]);
    let mut invalid_archive_flag = archived.clone();
    invalid_archive_flag["allowedValues"][0]["archived"] = json!("false");

    for (field, key, value) in [
        (wrong_key, "priorityId", json!("301")),
        (wrong_system, "priorityId", json!("301")),
        (wrong_type, "priorityId", json!("301")),
        (no_set, "priorityId", json!("301")),
        (
            system_field("priority", "priority", None),
            "priorityId",
            json!("301"),
        ),
        (duplicate_choices, "priorityId", json!("301")),
        (unreadable_choice, "priorityId", json!("301")),
        (priority, "priorityId", json!("302")),
        (archived, "affectedVersionIds", json!(["72001"])),
        (invalid_archive_flag, "affectedVersionIds", json!(["72001"])),
    ] {
        let fixture = Fixture::new(4096).await;
        fixture.project(PROJECT_KEY_ROUTE, "10001", "PROJ").await;
        fixture
            .fields(0, 50, fields_response(0, 50, 1, vec![field]))
            .await;
        let mut inputs = ordinary_create_inputs();
        inputs[key] = value;
        let error = fixture.invoke(CREATE, inputs).await.unwrap_err();
        assert_eq!(
            error.reason_code(),
            ReasonCode::InputInvalid,
            "{key}: {error:?}"
        );
        assert!(error.result.is_none());
        assert!(!format!("{error:?}").contains(SENTINEL));
        let requests = fixture.requests().await;
        assert_eq!(requests.len(), 2);
        assert!(
            requests
                .iter()
                .all(|request| request.method.as_str() == "GET")
        );
    }
}

#[tokio::test]
async fn standard_create_does_not_post_when_metadata_exceeds_the_response_cap() {
    let fixture = Fixture::new(1024).await;
    fixture.project(PROJECT_KEY_ROUTE, "10001", "PROJ").await;
    let mut priority = system_field("priority", "priority", None);
    priority["allowedValues"] = json!([{"id": "301", "name": SENTINEL.repeat(100)}]);
    fixture
        .fields(0, 50, fields_response(0, 50, 1, vec![priority]))
        .await;
    let mut inputs = ordinary_create_inputs();
    inputs["priorityId"] = json!("301");
    let error = fixture.invoke(CREATE, inputs).await.unwrap_err();
    assert_eq!(error.reason_code(), ReasonCode::UpstreamProtocolFailed);
    assert!(
        error
            .message
            .contains("response exceeded the configured byte cap")
    );
    assert!(error.result.is_none());
    assert!(!format!("{error:?}").contains(SENTINEL));
    let requests = fixture.requests().await;
    assert_eq!(requests.len(), 2);
    assert!(
        requests
            .iter()
            .all(|request| request.method.as_str() == "GET")
    );
}

#[tokio::test]
async fn ordinary_issue_create_omits_custom_fields_and_metadata_preflight() {
    let fixture = Fixture::with_custom_fields(4096, json!({})).await;
    fixture
        .create(ResponseTemplate::new(201).set_body_json(json!({"id": "12001", "key": "PROJ-1"})))
        .await;
    let issue_by_key = "/rest/api/3/issue/PROJ-1";
    Mock::given(method("GET"))
        .and(path(issue_by_key))
        .and(header("Authorization", SERVICE_AUTH))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "12001", "key": "PROJ-1",
            "fields": {"project": {"key": "PROJ"}, "summary": "Check rollout"}
        })))
        .expect(1)
        .mount(&fixture.api)
        .await;

    let response = fixture
        .invoke(CREATE, ordinary_create_inputs())
        .await
        .unwrap();
    assert_eq!(response.result["operation"], CREATE);
    assert_eq!(response.result["issue"]["id"], "12001");
    assert!(response.result.get("customFieldIds").is_none());
    assert!(response.result.get("standardFieldIds").is_none());
    let requests = fixture.requests().await;
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].method.as_str(), "POST");
    assert_eq!(requests[0].url.path(), CREATE_ROUTE);
    assert_eq!(
        serde_json::from_slice::<Value>(&requests[0].body).unwrap(),
        json!({"fields": {
            "project": {"key": "PROJ"}, "issuetype": {"id": "10003"}, "summary": "Check rollout"
        }})
    );
    assert_eq!(requests[1].url.path(), issue_by_key);
}

#[tokio::test]
async fn issue_create_rejects_present_null_and_empty_fields_and_retired_action() {
    let fixture = Fixture::new(4096).await;
    for fields in [Value::Null, json!([])] {
        let mut inputs = ordinary_create_inputs();
        inputs["customFields"] = fields;
        let error = fixture.invoke(CREATE, inputs).await.unwrap_err();
        assert_eq!(error.reason_code(), ReasonCode::InputInvalid);
        assert!(error.result.is_none());
    }
    let error = fixture
        .invoke("issue.create.with_fields", create_inputs(OPTION_ID))
        .await
        .unwrap_err();
    assert_eq!(error.reason_code(), ReasonCode::ServiceActionDenied);
    assert!(error.result.is_none());
    assert!(fixture.requests().await.is_empty());
}

#[tokio::test]
async fn additional_create_fields_share_a_byte_cap_before_jira_requests() {
    let ids: Vec<_> = (10421..10433)
        .map(|id| format!("customfield_{id}"))
        .collect();
    let mut fixture =
        Fixture::with_custom_fields(4096, json!({"create_allowed_field_ids": ids})).await;
    let custom = json!(
        ids.iter()
            .map(|id| json!({"fieldId": id, "value": "c".repeat(1024)}))
            .collect::<Vec<_>>()
    );
    assert!(serde_json::to_vec(&custom).unwrap().len() < 16 * 1024);

    let labels = json!(
        (0..20)
            .map(|index| format!("{index:02}{}", "s".repeat(253)))
            .collect::<Vec<_>>()
    );
    let mut mixed = ordinary_create_inputs();
    mixed["labels"] = labels.clone();
    mixed["customFields"] = custom.clone();
    let error = fixture.invoke(CREATE, mixed).await.unwrap_err();
    assert_eq!(error.reason_code(), ReasonCode::BodySizeDenied);
    assert_eq!(
        error.message,
        "Jira additional create fields exceed the configured byte cap"
    );

    fixture.provider.config.content.max_body_bytes = 512;
    let mut standard_only = ordinary_create_inputs();
    standard_only["labels"] = labels;
    let error = fixture.invoke(CREATE, standard_only).await.unwrap_err();
    assert_eq!(error.reason_code(), ReasonCode::BodySizeDenied);
    assert_eq!(
        error.message,
        "Jira additional create fields exceed the configured byte cap"
    );

    let mut custom_only = ordinary_create_inputs();
    custom_only["customFields"] = custom;
    let error = fixture.invoke(CREATE, custom_only).await.unwrap_err();
    assert_eq!(error.reason_code(), ReasonCode::BodySizeDenied);
    assert_eq!(
        error.message,
        "Jira create custom fields exceed the configured byte cap"
    );
    assert!(fixture.requests().await.is_empty());
}

#[tokio::test]
async fn create_field_allowlist_denies_without_contacting_jira() {
    for config in [
        json!({"update_allowed_field_ids": [FIELD_ID]}),
        json!({"update_allowed_field_ids": [FIELD_ID], "create_allowed_field_ids": ["customfield_10422"]}),
    ] {
        let fixture = Fixture::with_custom_fields(4096, config).await;
        let error = fixture
            .invoke(CREATE, create_inputs(OPTION_ID))
            .await
            .unwrap_err();
        assert_eq!(
            error.reason_code().as_str(),
            "jira_custom_field_not_allowed"
        );
        assert!(error.result.is_none());
        assert!(fixture.requests().await.is_empty());
    }
}

#[tokio::test]
async fn create_default_allow_applies_policy_and_live_metadata() {
    let denied_field = "customfield_10422";
    let config = json!({"create_default_policy":"allow", "create_denied_field_ids":[denied_field]});
    let fixture = Fixture::with_custom_fields(4096, config.clone()).await;
    let mut denied_inputs = create_inputs(OPTION_ID);
    denied_inputs["customFields"][0]["fieldId"] = json!(denied_field);
    let denied = fixture.invoke(CREATE, denied_inputs).await.unwrap_err();
    assert_eq!(
        denied.reason_code().as_str(),
        "jira_custom_field_not_allowed"
    );
    assert!(fixture.requests().await.is_empty());

    fixture.create_preflight().await;
    fixture
        .created_issue(json!({"project":{"id":"10001","key":"PROJ"}, "summary":"Check rollout"}))
        .await;
    let result = fixture
        .invoke(CREATE, create_inputs(OPTION_ID))
        .await
        .unwrap();
    assert_eq!(result.result["customFieldIds"], json!([FIELD_ID]));
    let requests = fixture.requests().await;
    assert_eq!(requests.len(), 5);
    assert_eq!(requests[3].method.as_str(), "POST");
    assert_eq!(
        requests[3].body_json::<Value>().unwrap()["fields"][FIELD_ID],
        json!({"id": OPTION_ID})
    );

    let mut unsupported = select_field();
    unsupported["schema"] = json!({"type":"array","items":"option","customId":10421});
    let mut disabled = select_field();
    disabled["allowedValues"][0]["disabled"] = json!(true);
    for (field, message) in [
        (summary_field(), "is absent from the Jira create metadata"),
        (unsupported, "does not have supported Jira create metadata"),
        (disabled, "is not enabled"),
    ] {
        let fixture = Fixture::with_custom_fields(4096, config.clone()).await;
        fixture.project(PROJECT_KEY_ROUTE, "10001", "PROJ").await;
        fixture
            .fields(0, 50, fields_response(0, 50, 1, vec![field]))
            .await;
        let error = fixture
            .invoke(CREATE, create_inputs(OPTION_ID))
            .await
            .unwrap_err();
        assert_eq!(error.reason_code(), ReasonCode::InputInvalid, "{error:?}");
        assert!(error.message.contains(message), "{error:?}");
        let requests = fixture.requests().await;
        assert_eq!(requests.len(), 2);
        assert!(
            requests
                .iter()
                .all(|request| request.method.as_str() == "GET")
        );
    }
}

#[tokio::test]
async fn create_field_preflight_refuses_invalid_or_incomplete_metadata() {
    let mut disabled = select_field();
    disabled["allowedValues"][0]["disabled"] = json!(true);
    let mut mismatched = select_field();
    mismatched["schema"]["customId"] = json!(10422);
    let mut wrong_key = select_field();
    wrong_key["key"] = json!("customfield_10422");
    let mut no_set = select_field();
    no_set["operations"] = json!(["add"]);
    let eight_pages: Vec<_> = (0..8)
        .map(|start| {
            let mut field = summary_field();
            field["fieldId"] = json!(format!("summary{start}"));
            fields_response(start, 1, 9, vec![field])
        })
        .collect();
    for (responses, reason, message) in [
        (
            vec![fields_response(0, 50, 1, vec![disabled])],
            ReasonCode::InputInvalid,
            "is not enabled",
        ),
        (
            vec![fields_response(0, 50, 1, vec![mismatched])],
            ReasonCode::InputInvalid,
            "does not have supported Jira create metadata",
        ),
        (
            vec![fields_response(0, 50, 1, vec![wrong_key])],
            ReasonCode::InputInvalid,
            "does not have supported Jira create metadata",
        ),
        (
            vec![fields_response(0, 50, 1, vec![no_set])],
            ReasonCode::InputInvalid,
            "does not have supported Jira create metadata",
        ),
        (
            vec![fields_response(0, 50, 1, vec![summary_field()])],
            ReasonCode::InputInvalid,
            "is absent from the Jira create metadata",
        ),
        (
            vec![
                fields_response(0, 1, 2, vec![summary_field()]),
                fields_response(1, 1, 3, vec![select_field()]),
            ],
            ReasonCode::UpstreamProtocolFailed,
            "metadata page was invalid",
        ),
        (
            vec![
                fields_response(0, 1, 2, vec![summary_field()]),
                fields_response(1, 1, 2, vec![summary_field()]),
            ],
            ReasonCode::UpstreamProtocolFailed,
            "metadata page was invalid",
        ),
        (
            vec![ResponseTemplate::new(200).set_body_string(SENTINEL.repeat(200))],
            ReasonCode::UpstreamProtocolFailed,
            "response exceeded the configured byte cap",
        ),
        (
            eight_pages,
            ReasonCode::UpstreamProtocolFailed,
            "preflight page limit was reached",
        ),
    ] {
        let fixture = Fixture::new(4096).await;
        fixture.project(PROJECT_KEY_ROUTE, "10001", "PROJ").await;
        let expected_requests = 1 + responses.len();
        for (start, response) in responses.into_iter().enumerate() {
            fixture.fields(start as u32, 50, response).await;
        }
        let error = fixture
            .invoke(CREATE, create_inputs(OPTION_ID))
            .await
            .unwrap_err();
        assert_eq!(error.reason_code(), reason, "{error:?}");
        assert!(error.message.contains(message), "{error:?}");
        assert!(error.result.is_none());
        let diagnostic = format!("{error:?}");
        assert!(!diagnostic.contains(OPTION_ID));
        assert!(!diagnostic.contains(SENTINEL));
        let requests = fixture.requests().await;
        assert_eq!(requests.len(), expected_requests);
        assert!(
            requests
                .iter()
                .all(|request| request.method.as_str() == "GET")
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn create_field_post_rejections_report_safe_keys_without_reflecting_values() {
    let reflected = format!("{SENTINEL} {OPTION_ID} {ASSIGNEE}");
    for (status, response, expect_names) in [
        (
            400,
            ResponseTemplate::new(400).set_body_json(json!({"errors": {
                "summary": reflected, "description": reflected, FIELD_ID: reflected,
                "customfield_10422": reflected, "priority": reflected, "assignee": reflected,
                SENTINEL: reflected
            }})),
            true,
        ),
        (
            422,
            ResponseTemplate::new(422).set_body_json(json!({"errors": {
                "summary": reflected, "description": reflected, FIELD_ID: reflected,
                "customfield_10422": reflected, "priority": reflected, "assignee": reflected
            }})),
            true,
        ),
        (
            400,
            ResponseTemplate::new(400).set_body_json(json!({"errorMessages": [reflected]})),
            false,
        ),
        (
            422,
            ResponseTemplate::new(422).set_body_string(reflected.clone()),
            false,
        ),
        (
            400,
            ResponseTemplate::new(400).set_body_string(reflected.repeat(200)),
            false,
        ),
    ] {
        let fixture = Fixture::new(1024).await;
        let mut priority = system_field("priority", "priority", None);
        priority["allowedValues"] = json!([{"id": "301", "name": "High"}]);
        fixture
            .create_preflight_with_fields(vec![select_field(), priority])
            .await;
        fixture.create(response).await;
        let mut inputs = create_inputs(OPTION_ID);
        // Exercise custom-only 400s and mixed-field 422s.
        if status == 422 {
            inputs["priorityId"] = json!("301");
        }
        let capture = install_trace_capture().start();
        let error = capture
            .run(agent_access_provider::host::with_provider_context(
                CorrelationContext::for_tests(),
                "jira".to_string(),
                CREATE.to_string(),
                in_invocation_hook("jira", CREATE, fixture.invoke(CREATE, inputs)),
            ))
            .await
            .unwrap_err();
        assert_eq!(error.reason_code(), ReasonCode::InputInvalid);
        assert_eq!(error.upstream_status, Some(status));
        assert!(error.result.is_none());
        for field in [
            "summary",
            "description",
            FIELD_ID,
            "customfield_10422",
            "priority",
            "assignee",
        ] {
            assert_eq!(error.message.contains(field), expect_names, "{error:?}");
        }
        let diagnostic = format!("{error:?}");
        assert!(!diagnostic.contains(OPTION_ID));
        assert!(!diagnostic.contains(SENTINEL));
        assert!(!diagnostic.contains(ASSIGNEE));
        let events = capture.take_upstream_requests();
        let writes = events
            .iter()
            .filter(|event| {
                event["upstreamOperation"] == CREATE && event["http.statusCode"] == status
            })
            .collect::<Vec<_>>();
        assert_eq!(writes.len(), 1, "{events:?}");
        assert_eq!(writes[0]["reasonCode"], "input_invalid");
        let traces = serde_json::to_string(&events).unwrap();
        assert!(!traces.contains(OPTION_ID));
        assert!(!traces.contains(SENTINEL));
        assert!(!traces.contains(ASSIGNEE));
        let requests = fixture.requests().await;
        assert_eq!(requests.len(), 4);
        assert_eq!(requests[3].method.as_str(), "POST");
    }
}

#[tokio::test]
async fn create_field_invalid_create_response_keeps_only_the_project_in_safe_locators() {
    for (response, issue_id, issue_key, reason) in [
        (
            json!({"id": "12001"}),
            Some("12001"),
            None,
            ReasonCode::UpstreamProtocolFailed,
        ),
        (
            json!({"id": SENTINEL, "key": "PROJ-1"}),
            None,
            Some("PROJ-1"),
            ReasonCode::UpstreamProtocolFailed,
        ),
        (
            json!({"id": "12001", "key": "OTHER-1"}),
            Some("12001"),
            Some("OTHER-1"),
            ReasonCode::ScopeUnresolved,
        ),
    ] {
        let fixture = Fixture::new(4096).await;
        fixture.create_preflight().await;
        fixture
            .create(ResponseTemplate::new(201).set_body_json(response))
            .await;
        let error = fixture
            .invoke(CREATE, create_inputs(OPTION_ID))
            .await
            .unwrap_err();
        assert_eq!(error.reason_code(), reason);
        assert_eq!(
            *error.result.as_deref().unwrap(),
            json!({
                "mutationStatus": "applied_unverified",
                "retrySafe": false,
                "verificationStage": "mutation_response",
                "safeLocators": {"project": "PROJ"}
            })
        );
        let locators = error.object_ids.as_ref().unwrap();
        let audit = error.audit.as_ref().unwrap();
        assert_eq!(audit["failurePhase"], "create_response_validation");
        for (key, evidence) in [("issueId", issue_id), ("issueKey", issue_key)] {
            assert_eq!(locators.get(key).and_then(Value::as_str), evidence);
            assert_eq!(audit.get(key).and_then(Value::as_str), evidence);
        }
        assert!(!format!("{error:?}").contains(SENTINEL));
        let requests = fixture.requests().await;
        assert_eq!(requests.len(), 4);
        assert_eq!(requests[3].method.as_str(), "POST");
    }
}

#[tokio::test]
async fn create_field_write_with_failed_readback_keeps_accepted_receipt_and_audit() {
    for (readback, reason, upstream_failure) in [
        (
            ResponseTemplate::new(200).set_body_json(json!({
                "id": "12001", "key": "PROJ-1", "fields": {
                    "project": {"id": "20001", "key": "PROJ"},
                    "summary": SENTINEL
                }
            })),
            ReasonCode::ScopeUnresolved,
            None,
        ),
        (
            ResponseTemplate::new(403).set_body_string(SENTINEL),
            ReasonCode::UpstreamForbidden,
            Some("forbidden"),
        ),
    ] {
        let fixture = Fixture::new(4096).await;
        fixture.create_preflight().await;
        fixture
            .create(ResponseTemplate::new(201).set_body_json(json!({
                "id": "12001", "key": "PROJ-1"
            })))
            .await;
        Mock::given(method("GET"))
            .and(path(ISSUE_ROUTE))
            .and(header("Authorization", SERVICE_AUTH))
            .respond_with(readback)
            .expect(1)
            .mount(&fixture.api)
            .await;

        let error = fixture
            .invoke(CREATE, create_inputs(OPTION_ID))
            .await
            .unwrap_err();
        let locators = json!({"project": "PROJ", "issueId": "12001", "issueKey": "PROJ-1"});
        assert_eq!(error.reason_code(), reason);
        assert_eq!(
            *error.result.as_deref().unwrap(),
            json!({
                "mutationStatus": "applied_unverified",
                "retrySafe": false,
                "verificationStage": "post_create_readback",
                "safeLocators": locators
            })
        );
        assert_eq!(error.object_ids.as_deref(), Some(&locators));
        assert_eq!(error.upstream_status, Some(201));
        let audit = error.audit.as_deref().unwrap();
        assert_eq!(audit["failurePhase"], "post_create_readback");
        assert_eq!(audit["upstreamFailure"].as_str(), upstream_failure);
        assert!(!format!("{error:?}").contains(SENTINEL));
        assert_eq!(fixture.requests().await.len(), 5);
    }
}

#[tokio::test]
async fn create_field_write_with_oversized_result_keeps_accepted_receipt() {
    let cap = 1024;
    let fixture = Fixture::new(cap).await;
    fixture.create_preflight().await;
    let fields = json!({
        "project": {"id": "10001", "key": "PROJ"},
        "summary": SENTINEL.repeat(28),
    });
    assert!(
        serde_json::to_vec(&json!({
            "id": "12001", "key": "PROJ-1", "fields": fields
        }))
        .unwrap()
        .len() as u64
            <= cap
    );
    fixture.created_issue(fields).await;

    let error = fixture
        .invoke(CREATE, create_inputs(OPTION_ID))
        .await
        .unwrap_err();
    assert_eq!(error.reason_code(), ReasonCode::UpstreamProtocolFailed);
    assert_eq!(
        error.message,
        "provider response exceeded the configured byte cap"
    );
    assert_eq!(
        *error.result.as_deref().unwrap(),
        json!({
            "mutationStatus": "applied_unverified",
            "retrySafe": false,
            "verificationStage": "post_create_readback",
            "safeLocators": {"project": "PROJ", "issueId": "12001", "issueKey": "PROJ-1"}
        })
    );
    assert_eq!(
        error.audit.as_deref().unwrap()["failurePhase"],
        "post_create_readback"
    );
    assert_eq!(error.upstream_status, Some(201));
    assert!(!format!("{error:?}").contains(SENTINEL));
    assert_eq!(fixture.requests().await.len(), 5);
}

pub(super) async fn create_with_description(description: Value) -> ProviderResult {
    let fixture = Fixture::new(4096).await;
    fixture.create_preflight().await;
    fixture
        .create(ResponseTemplate::new(201).set_body_json(json!({
            "id": "12001", "key": "PROJ-1"
        })))
        .await;
    Mock::given(method("GET"))
        .and(path(ISSUE_ROUTE))
        .and(header("Authorization", SERVICE_AUTH))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "12001", "key": "PROJ-1", "fields": {
                "project": {"id": "10001", "key": "PROJ"},
                "summary": "Check rollout", "description": description
            }
        })))
        .expect(1)
        .mount(&fixture.api)
        .await;
    let mut inputs = create_inputs(OPTION_ID);
    inputs["contentFormat"] = json!("adf");
    inputs["content"] = description;
    let response = fixture.invoke(CREATE, inputs).await.unwrap();
    let requests = fixture.requests().await;
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.method.as_str() == "POST")
            .count(),
        1
    );
    response
}

//! Jira's published inputs stay visible across transports while the real
//! provider enforces relationships that are documented in field descriptions.
use super::input_explanations::invoke;
use super::mcp::{Fixture, TOKEN_A, structured};
use super::*;
use agent_access_core::ApiCatalog;
use agent_access_core::mcp::{OutputSchemas, ProjectionMode, project_catalog, tool_name};
use agent_access_core::output_schema::MAX_OUTPUT_SCHEMA_BYTES;
use agent_access_provider::ActionIo;

async fn fixture() -> Fixture {
    Fixture::new(|config| {
        let mut credential = config.credentials.service["fake"].clone();
        credential.kind = "basic_api_token".into();
        credential.username_ref = credential.token_ref.clone();
        // Worklog mutations require a personal grant. Use the same test
        // principal for every action so this fixture covers the full catalog.
        let store = std::path::Path::new(&config.audit.as_ref().unwrap().path)
            .with_file_name("jira-user.json");
        std::fs::write(
            &store,
            json!({"credentials":[{
                "principal":"mcp-user", "type":"basic_api_token",
                "username_ref":credential.username_ref, "token_ref":credential.token_ref
            }]})
            .to_string(),
        )
        .unwrap();
        config.credentials.per_user.insert(
            "jira".into(),
            serde_json::from_value(
                json!({"type":"secret_store","provider":"local_file","path":store}),
            )
            .unwrap(),
        );
        credential.read_only = Some(true);
        config.credentials.lookup.insert("jira".into(), credential);
        let jira_config = serde_json::from_value::<agent_access_jira::JiraProviderConfig>(json!({
            "tenant_host": "example.atlassian.net",
            "allowed_upstream_hosts": ["https://example.atlassian.net/rest/api/3/**"],
            "content": {"comment_formats": ["adf"]},
            "custom_fields": {"create_allowed_field_ids": ["customfield_12345"]}
        }))
        .unwrap();
        let actions = agent_access_jira::jira_descriptor(&jira_config)
            .actions
            .into_iter()
            .map(|action| action.action)
            .collect();
        config.providers.insert(jira_config);
        config.policy.grants = vec![PolicyGrantConfig {
            subjects: vec!["user:mcp-user".into()],
            execution_contexts: None,
            service: "jira".into(),
            actions,
            resources: selected_resources(&[("jira-project", &["PROJ"])]),
            credential_mode: "per_user".into(),
            priority: None,
        }];
    })
    .await
}

async fn spec(fixture: &Fixture, name: &str) -> Value {
    let response = spec_get(
        fixture.app.clone(),
        &format!("/v1/spec/{name}"),
        &format!("jira-plain-{name}"),
        Some(TOKEN_A),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    response_json(response).await
}

fn requires(schema: &Value, field: &str) -> bool {
    schema["required"]
        .as_array()
        .is_some_and(|required| required.iter().any(|value| value == field))
}

fn tool<'a>(tools: &'a [Value], action: &str) -> &'a Value {
    let name = tool_name("jira", action);
    tools.iter().find(|tool| tool["name"] == name).unwrap()
}

#[tokio::test]
async fn jira_plain_inputs_project_through_stdio_http_send_and_openapi() {
    let fixture = fixture().await;
    let catalog_value = spec(&fixture, "catalog").await;
    let catalog: ApiCatalog = serde_json::from_value(catalog_value.clone()).unwrap();
    let openapi = spec(&fixture, "openapi.json").await;
    let send = spec(&fixture, "send-schema.json").await;
    let stdio = project_catalog(&catalog, ProjectionMode::Stdio, OutputSchemas::On).unwrap();
    let session = fixture.initialize().await;
    let listing = fixture.rpc(&session, 2, "tools/list", json!({})).await;
    assert!(listing["result"].get("nextCursor").is_none());
    let http = listing["result"]["tools"].as_array().unwrap();
    let jira = catalog
        .services
        .iter()
        .find(|service| service.service == "jira")
        .unwrap();
    assert_eq!(jira.actions.len(), 37);
    assert!(jira.actions.iter().all(|action| !matches!(
        action.action.as_str(),
        "issue.create.with_fields" | "issue.custom_field.set"
    )));
    for action in &jira.actions {
        let schema = &action.input_schema;
        assert_eq!(schema["type"], "object", "{}", action.action);
        assert_eq!(schema["additionalProperties"], false, "{}", action.action);
        for keyword in ["oneOf", "anyOf", "allOf", "if", "then", "else", "not"] {
            assert!(
                schema.get(keyword).is_none(),
                "{}: {keyword}",
                action.action
            );
        }
        let stdio_arguments = &tool(&stdio, &action.action)["inputSchema"];
        let stdio_inputs = &stdio_arguments["properties"]["inputs"];
        let send_variant = send_action_variant(&send, "jira", &action.action);
        let send_inputs = &send_variant["properties"]["inputs"];
        let operation = &openapi["paths"][format!("/v1/invoke/jira/{}", action.action)]["post"];
        let content = &operation["requestBody"]["content"];
        let mut local_schema = schema.clone();
        let openapi_inputs = if let ActionIo::MultipartUpload { plan } = &action.io {
            assert_eq!(*plan, attachment_upload_plan(&["issue"], None));
            assert_eq!(plan.metadata_pointer, "/attachments");
            assert_eq!(plan.locator_inputs, ["issue"]);
            assert_eq!(schema["properties"]["issue"]["type"], "string");
            assert!(requires(schema, "issue"));
            assert!(requires(schema, "attachments"));
            local_schema["properties"]
                .as_object_mut()
                .unwrap()
                .remove("attachments");
            local_schema["required"]
                .as_array_mut()
                .unwrap()
                .retain(|field| field != "attachments");
            assert!(requires(stdio_arguments, "files"));
            assert!(requires(send_variant, "files"));
            assert_eq!(stdio_arguments["properties"]["files"]["minItems"], 1);
            &content["multipart/form-data"]["schema"]["properties"]["request"]["contentSchema"]["properties"]
                ["inputs"]
        } else {
            &content["application/json"]["schema"]["properties"]["inputs"]
        };
        assert_eq!(openapi_inputs, schema, "OpenAPI {}", action.action);
        assert_eq!(send_inputs, &local_schema, "send {}", action.action);
        for key in ["type", "properties", "required", "additionalProperties"] {
            assert_eq!(
                stdio_inputs.get(key),
                local_schema.get(key),
                "stdio {}: {key}",
                action.action
            );
        }
        let has_required_inputs = local_schema["required"]
            .as_array()
            .is_some_and(|fields| !fields.is_empty());
        assert_eq!(
            requires(send_variant, "inputs"),
            has_required_inputs,
            "send {}",
            action.action
        );
        assert!(!requires(stdio_arguments, "inputs"));
        assert_eq!(
            stdio_arguments["properties"]["requestFile"]["type"],
            "string"
        );
        if matches!(action.io, ActionIo::Json) {
            let http_arguments = &tool(http, &action.action)["inputSchema"];
            assert_eq!(
                &http_arguments["properties"]["inputs"], schema,
                "HTTP MCP {}",
                action.action
            );
            assert!(requires(http_arguments, "inputs"));
        } else {
            assert!(
                !http
                    .iter()
                    .any(|tool| tool["name"] == tool_name("jira", &action.action))
            );
        }
    }

    let create = catalog_action(&catalog_value, "jira", "issue.create");
    assert_eq!(
        create["documentation"]["allowedFieldIds"],
        json!(["customfield_12345"])
    );
    assert_eq!(
        create["inputSchema"]["properties"]["customFields"]["type"],
        "array"
    );
    assert!(!requires(&create["inputSchema"], "customFields"));
    let standard_inputs = [
        ("priorityId", json!("3")),
        ("labels", json!(["billing", "triage"])),
        (
            "assigneeAccountId",
            json!("712020:12345678-1234-1234-1234-123456789abc"),
        ),
        ("dueDate", json!("2027-01-15")),
        ("componentIds", json!(["10008"])),
        ("affectedVersionIds", json!(["10012"])),
        ("fixVersionIds", json!(["10020"])),
    ];
    let create_inputs = &create["inputSchema"];
    for (field, value) in &standard_inputs {
        let property = &create_inputs["properties"][field];
        assert!(!requires(create_inputs, field), "{field}");
        if value.is_array() {
            assert_eq!(property["type"], "array", "{field}");
            assert_eq!(property["items"]["type"], "string", "{field}");
        } else {
            assert_eq!(property["type"], "string", "{field}");
        }
    }
    let create_result = &create["resultSchemas"]["success"];
    assert_eq!(
        create_result["properties"]["customFieldIds"]["type"],
        "array"
    );
    assert!(!requires(create_result, "customFieldIds"));
    let standard_ids = &create_result["properties"]["standardFieldIds"];
    assert_eq!(standard_ids["type"], "array");
    assert_eq!(
        standard_ids["items"]["enum"],
        json!([
            "priority",
            "labels",
            "assignee",
            "duedate",
            "components",
            "versions",
            "fixVersions"
        ])
    );
    let create_response = &openapi["paths"]["/v1/invoke/jira/issue.create"]["post"]["responses"]["200"]
        ["content"]["application/json"]["schema"];
    for result in [
        create_result,
        &tool(&stdio, "issue.create")["outputSchema"]["anyOf"][0]["properties"]["result"]["anyOf"]
            [0],
        &tool(http, "issue.create")["outputSchema"]["anyOf"][0]["properties"]["result"]["anyOf"][0],
        &create_response["properties"]["result"]["anyOf"][0],
    ] {
        assert_eq!(&result["properties"]["standardFieldIds"], standard_ids);
        assert!(!requires(result, "standardFieldIds"));
    }
    assert!(
        openapi["paths"]
            .get("/v1/invoke/jira/issue.create.with_fields")
            .is_none()
    );

    let list = &catalog_action(&catalog_value, "jira", "comment.list")["inputSchema"];
    for field in ["issue", "url"] {
        assert_eq!(list["properties"][field]["type"], "string");
        assert!(!requires(list, field));
        assert!(
            list["properties"][field]["description"]
                .as_str()
                .unwrap()
                .contains("Give exactly one of issue or url.")
        );
    }
    let list_validator = jsonschema::validator_for(list).unwrap();
    for locator in [
        json!({"issue": "PROJ-1"}),
        json!({"url": "https://example.atlassian.net/browse/PROJ-1"}),
    ] {
        assert!(list_validator.is_valid(&locator));
    }
    let view = catalog_action(&catalog_value, "jira", "issue.view");
    for option in ["includeComments", "includeWorklogs"] {
        let schema = &view["inputSchema"];
        assert_eq!(schema["properties"][option]["type"], "boolean");
        assert_eq!(schema["properties"][option]["default"], false);
        assert!(!requires(schema, option));
    }
    let companions = json!([
        "comment.list",
        "comment.view",
        "worklog.list",
        "worklog.view"
    ]);
    let sensitive = json!(["/result/worklogPage", "/result/timeTracking"]);
    assert_eq!(view["companionReadActions"], companions);
    assert_eq!(view["sensitiveOutputPointers"], sensitive);
    for variant in [
        &openapi["paths"]["/v1/invoke/jira/issue.view"]["post"],
        send_action_variant(&send, "jira", "issue.view"),
    ] {
        assert_eq!(variant["x-agent-access-companion-read-actions"], companions);
        assert_eq!(
            variant["x-agent-access-sensitive-output-pointers"],
            sensitive
        );
    }
    let schemas = &view["resultSchemas"];
    let bytes: usize = schemas
        .as_object()
        .unwrap()
        .values()
        .map(|schema| serde_json::to_vec(schema).unwrap().len())
        .sum();
    eprintln!("issue.view inlined provider result schemas: {bytes} bytes");
    assert!(bytes <= 8192);
    assert!(requires(&schemas["success"], "timeTracking"));
    assert!(!requires(&schemas["success"], "worklogPage"));
    let properties = &schemas["success"]["properties"];
    assert_eq!(
        properties["timeTracking"]["description"],
        "Totals may include worklogs you cannot list."
    );
    assert_eq!(
        properties["commentPage"]["properties"]["nextStartAt"]["description"],
        "Resume comment.list with the same options."
    );
    for (transport, tools) in [("stdio", stdio.as_slice()), ("HTTP", http.as_slice())] {
        let view = tool(tools, "issue.view");
        assert_eq!(
            view["_meta"]["agent-access/sensitive-output-pointers"],
            sensitive
        );
        let output = &view["outputSchema"];
        let bytes = serde_json::to_vec(output).unwrap().len();
        eprintln!("issue.view {transport} MCP output schema: {bytes} bytes");
        assert!(bytes <= MAX_OUTPUT_SCHEMA_BYTES);
        let result = &output["anyOf"][0]["properties"]["result"]["anyOf"][0];
        assert!(requires(result, "timeTracking"));
        let entry = &result["properties"]["worklogPage"]["properties"]["worklogs"]["items"];
        assert!(requires(entry, "comment"));
    }
    let comment = &catalog_action(&catalog_value, "jira", "comment.add")["inputSchema"];
    assert!(requires(comment, "content"));
    assert!(requires(comment, "contentFormat"));
    let update = &catalog_action(&catalog_value, "jira", "issue.update")["inputSchema"];
    assert!(!requires(update, "content"));
    assert!(!requires(update, "summary"));
    for (field, description) in [
        ("summary", "Supply at least one field edit per request."),
        ("content", "Required with contentFormat."),
    ] {
        assert!(
            update["properties"][field]["description"]
                .as_str()
                .unwrap()
                .contains(description)
        );
    }
    let update_validator = jsonschema::validator_for(update).unwrap();
    for (content, format) in [
        (json!("Text"), "plain_text"),
        (
            json!({"type": "doc", "version": 1, "content": [], "extension": true}),
            "adf",
        ),
    ] {
        assert!(
            update_validator
                .is_valid(&json!({"issue": "PROJ-1", "content": content, "contentFormat": format}))
        );
    }
    for content in [json!(null), json!(true), json!(7), json!([])] {
        assert!(
            !update_validator
                .is_valid(&json!({"issue": "PROJ-1", "content": content, "contentFormat": "adf"}))
        );
    }

    let send_validator = jsonschema::validator_for(&send).unwrap();
    let mut create_request = json!({
        "version": "agent-access.send.v2",
        "kind": "invoke",
        "service": "jira",
        "action": "issue.create",
        "inputs": {"project": "PROJ", "issueTypeId": "10001", "summary": "Create a fixture issue"}
    });
    assert!(send_validator.is_valid(&create_request));
    create_request["inputs"]["customFields"] =
        json!([{"fieldId": "customfield_12345", "value": {"optionId": "10201"}}]);
    assert!(send_validator.is_valid(&create_request));
    for (field, value) in &standard_inputs {
        create_request["inputs"][field] = value.clone();
    }
    assert!(send_validator.is_valid(&create_request));
    for (field, value) in &standard_inputs {
        let mut invalid = create_request.clone();
        invalid["inputs"][field] = Value::Null;
        assert!(!send_validator.is_valid(&invalid), "{field}: null");
        if value.is_array() {
            invalid["inputs"][field] = json!([]);
            assert!(!send_validator.is_valid(&invalid), "{field}: empty array");
        }
    }
    create_request["action"] = json!("issue.create.with_fields");
    assert!(!send_validator.is_valid(&create_request));

    for action in ["comment.list", "issue.update"] {
        let mut request = json!({"version": "agent-access.send.v2", "kind": "invoke", "service": "jira", "action": action});
        assert!(send_validator.is_valid(&request));
        request["inputs"] = json!({});
        assert!(send_validator.is_valid(&request));
        request["inputs"] = json!(null);
        assert!(!send_validator.is_valid(&request));
    }
    for inputs in [
        json!({}),
        json!({"content": "text", "contentFormat": "plain_text"}),
    ] {
        let request = json!({"version": "agent-access.send.v2", "kind": "invoke", "service": "jira", "action": "comment.add", "inputs": inputs});
        assert_eq!(
            send_validator.is_valid(&request),
            inputs.get("content").is_some()
        );
    }
    assert!(!send_validator.is_valid(&json!({"version": "agent-access.send.v2", "kind": "invoke", "service": "jira", "action": "comment.add"})));
}

#[tokio::test]
async fn jira_schema_accepts_relations_that_the_provider_still_refuses() {
    let fixture = fixture().await;
    let catalog = spec(&fixture, "catalog").await;
    let session = fixture.initialize().await;
    let cases = [
        (
            "worklog.update",
            json!({"issue":"PROJ-1", "worklogId":"351", "expectedUpdated":"2026-12-14T10:00:00Z"}),
            "Change started, timeSpentSeconds or the worklog note",
        ),
        (
            "comment.list",
            json!({}),
            "jira.comment.list requires issue or url",
        ),
        (
            "comment.list",
            json!({"issue": "PROJ-1", "url": "https://example.atlassian.net/browse/PROJ-1"}),
            "jira.comment.list accepts issue or url, not both",
        ),
        (
            "issue.update",
            json!({"issue": "PROJ-1"}),
            "jira.issue.update requires summary or content with contentFormat or an additional field edit",
        ),
        (
            "issue.update",
            json!({"issue": "PROJ-1", "content": "private-body-sentinel"}),
            "jira.issue.update requires content and contentFormat together",
        ),
        (
            "issue.update",
            json!({"issue": "PROJ-1", "contentFormat": "plain_text"}),
            "jira.issue.update requires content and contentFormat together",
        ),
        (
            "issue.update",
            json!({"issue": "PROJ-1", "content": "private-body-sentinel", "contentFormat": "adf"}),
            "jira.issue.update content must be an object for adf",
        ),
        (
            "issue.update",
            json!({"issue": "PROJ-1", "content": {"extension": "private-body-sentinel"}, "contentFormat": "markdown"}),
            "jira.issue.update content must be a string for markdown",
        ),
    ];
    for (index, (action, inputs, message)) in cases.into_iter().enumerate() {
        let schema = &catalog_action(&catalog, "jira", action)["inputSchema"];
        assert!(
            jsonschema::validator_for(schema).unwrap().is_valid(&inputs),
            "{action}: {inputs}"
        );
        let response = invoke(
            &fixture,
            &format!("jira-plain-refusal-{index}"),
            "jira",
            action,
            inputs.clone(),
        )
        .await;
        assert_eq!(response["reason"], message);
        let called = fixture
            .call(
                &session,
                10 + index as u64,
                &tool_name("jira", action),
                json!({"inputs": inputs}),
            )
            .await;
        let envelope = structured(&called);
        assert_eq!(called["result"]["isError"], true);
        assert_eq!(envelope["reason"], message);
        assert_eq!(envelope["decision"], "deny");
        assert_eq!(envelope["reasonCode"], "input_invalid");
        assert!(envelope.get("result").is_none());
        assert!(!called.to_string().contains("private-body-sentinel"));
        assert!(!response.to_string().contains("private-body-sentinel"));
    }
    assert!(!read_audit_text(&fixture.audit_path).contains("private-body-sentinel"));

    // JSON invocation still normalizes omitted inputs to an object; HTTP MCP
    // requires its explicit inputs argument before invoking the provider.
    let omitted: agent_access_core::InvokeRequest = serde_json::from_value(json!({})).unwrap();
    assert_eq!(omitted.inputs, json!({}));
    let response = fixture
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/invoke/jira/comment.list")
                .extension(ConnectInfo(
                    "127.0.0.1:45010".parse::<SocketAddr>().unwrap(),
                ))
                .header(AUTHORIZATION, format!("Bearer {TOKEN_A}"))
                .header(CONTENT_TYPE, "application/json")
                .header(REQUEST_ID_HEADER, "jira-plain-omitted-inputs")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        response_json(response).await["reason"],
        "jira.comment.list requires issue or url"
    );
    for arguments in [json!({}), json!({"inputs": null}), json!({"inputs": []})] {
        let result = fixture
            .call(&session, 30, &tool_name("jira", "comment.list"), arguments)
            .await;
        assert_eq!(result["result"]["isError"], true);
        assert_eq!(
            structured(&result),
            &json!({"error": {
                "code": "mcp_tool_error",
                "message": "inputs is required and must be a JSON object"
            }})
        );
    }
}

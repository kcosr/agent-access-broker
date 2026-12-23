use super::*;

fn configurations() -> Vec<JiraProviderConfig> {
    let enabled = jira_config();
    let mut default = enabled.clone();
    default.content.comment_formats.clear();
    let mut bounded = enabled.clone();
    bounded.listing.max_results = 1;
    bounded.comments.max_results = 1;
    bounded.comments.body_max_results = 1;
    bounded.search.max_results = 1;
    let mut other_tenant = enabled.clone();
    other_tenant.tenant_host = "other.atlassian.net".into();
    other_tenant.allowed_upstream_hosts = vec!["https://other.atlassian.net/rest/api/3/**".into()];
    vec![default, enabled, bounded, other_tenant]
}

fn contains_placeholder(value: &Value) -> bool {
    match value {
        Value::String(text) => text
            .strip_prefix('<')
            .and_then(|text| text.strip_suffix('>'))
            .is_some_and(|text| {
                !text.is_empty()
                    && text
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
            }),
        Value::Array(values) => values.iter().any(contains_placeholder),
        Value::Object(fields) => fields.values().any(contains_placeholder),
        _ => false,
    }
}

#[test]
fn documentation_omits_invalid_tenant_urls_before_config_validation() {
    let limits = ProviderLimits::default();
    let context = ValidationContext::new(
        "development",
        "managed",
        &limits,
        ServiceCredentialKinds::default()
            .with_service(Some(CredentialSource::static_kind("basic_api_token"))),
    );
    for tenant in [
        "",
        "invalid host",
        "https://example.atlassian.net",
        "example.atlassian.net:443",
        "Example.atlassian.net",
        "example.atlassian.net/path",
        " example.atlassian.net",
    ] {
        let mut config = jira_config();
        config.tenant_host = tenant.into();
        let descriptor = config.descriptor();
        let examples = descriptor
            .action("issue.view")
            .unwrap()
            .documentation
            .as_ref()
            .unwrap()["inputExamples"]
            .as_array()
            .unwrap();
        assert!(
            examples
                .iter()
                .all(|example| example["inputs"].get("url").is_none())
        );
        assert!(
            examples
                .iter()
                .any(|example| example["inputs"]["issue"] == "PROJ-123")
        );
        let mut errors = Vec::new();
        config.validate(&context, &mut errors);
        assert!(
            errors.iter().any(|error| error
                == "providers.jira.tenant_host must be a lowercase, normalized bare host name"),
            "{errors:?}"
        );
    }
}

fn parse_example(
    action: &str,
    inputs: &Value,
    config: &JiraProviderConfig,
) -> Result<(), ProviderError> {
    match action {
        account::VIEW => account::parse_inputs(inputs),
        "project.list" => project_list::parse_inputs(inputs, &config.listing).map(|_| ()),
        "project.view" => project_view::parse_inputs(inputs).map(|_| ()),
        worklog_search::ACTION => {
            let parsed = worklog_search::parse_inputs(inputs)?;
            let projects = requested_projects(&parsed)?;
            let scope = if projects.is_empty() {
                EffectiveSearchScope::AllExcept(BTreeSet::new())
            } else {
                EffectiveSearchScope::Finite(projects)
            };
            // The personal-access example uses currentUser().
            build_worklog_search_query(&parsed.query, &scope, CredentialMode::PerUser).map(|_| ())
        }
        "search" => {
            let parsed = parse_search_inputs(inputs)?;
            let projects = requested_projects(&parsed)?;
            let projects = if projects.is_empty() {
                BTreeSet::from(["PROJ".to_string()])
            } else {
                projects
            };
            build_jira_search_query(
                &parsed.query,
                &EffectiveSearchScope::Finite(projects),
                &config.search,
                CredentialMode::Service,
            )
            .map(|_| ())
        }
        "issue.view" => parse_issue_view_inputs(inputs, config).map(|_| ()),
        "issue.update" => parse_issue_update_inputs(inputs, config).map(|_| ()),
        worklogs::LIST | worklogs::VIEW => worklogs::parse(action, inputs, config).map(|_| ()),
        action if worklog_writes::is_write(action) => {
            worklog_writes::parse(action, inputs, config).map(|_| ())
        }
        watchers::SEARCH | watchers::LIST | watchers::ADD | watchers::REMOVE => {
            watchers::parse(action, inputs).map(|_| ())
        }
        "issue.transition.list" => transitions::parse_list(inputs, config).map(|_| ()),
        "issue.transition.apply" => transitions::parse_apply(inputs, config).map(|_| ()),
        "issue.create" => parse_issue_create_inputs(inputs, config).map(|_| ()),
        "issue.child.create" => parse_issue_child_create_inputs(inputs, config).map(|_| ()),
        "issue.parent.set" => parse_issue_parent_set_inputs(inputs, config).map(|_| ()),
        "issue.dependency.add" => parse_issue_dependency_add_inputs(inputs, config).map(|_| ()),
        "issue_type.list" => parse_issue_type_list_inputs(inputs).map(|_| ()),
        create_fields::LIST => create_fields::parse_list(inputs).map(|_| ()),
        "comment.list" => parse_comment_list_inputs(inputs, config).map(|_| ()),
        "comment.view" => parse_comment_view_inputs(action, inputs, config).map(|_| ()),
        "comment.add" => parse_comment_add_inputs(inputs, config).map(|_| ()),
        "comment.reply" => parse_comment_reply_inputs(inputs, config).map(|_| ()),
        "comment.update" => parse_comment_update_inputs(inputs, config).map(|_| ()),
        "attachment.list" => parse_attachment_list_inputs(inputs, config).map(|_| ()),
        "attachment.download" => parse_attachment_download_inputs(inputs).map(|_| ()),
        "verify" => parse_verify_inputs(inputs).map(|_| ()),
        _ => panic!("no example parser for {action}"),
    }
}

#[test]
fn documentation_examples_pass_real_input_and_content_parsers() {
    let mut checked = 0;
    for config in configurations() {
        let descriptor = jira_descriptor(&config);
        descriptor.validate().unwrap();
        for action in &descriptor.actions {
            let documentation = action.documentation.as_ref().unwrap();
            for key in ["examples", "inputExamples"] {
                for example in documentation[key].as_array().into_iter().flatten() {
                    let inputs = if key == "examples" {
                        example
                    } else {
                        assert!(!example["label"].as_str().unwrap().is_empty());
                        &example["inputs"]
                    };
                    parse_example(&action.action, inputs, &config)
                        .unwrap_or_else(|error| panic!("{} {key}: {error:?}", action.action));
                    if key == "inputExamples" {
                        assert!(
                            !contains_placeholder(inputs),
                            "{} contains an example placeholder",
                            action.action
                        );
                        if let Some(format) = inputs.get("contentFormat") {
                            assert!(
                                action.input_schema["properties"]["contentFormat"]["enum"]
                                    .as_array()
                                    .unwrap()
                                    .contains(format)
                            );
                        }
                        if let (Some(requested), Some(maximum)) = (
                            inputs["maxResults"].as_u64(),
                            action.input_schema["properties"]["maxResults"]["maximum"].as_u64(),
                        ) {
                            assert!(requested <= maximum);
                        }
                    }
                    checked += 1;
                }
            }
        }
    }
    assert!(checked >= 90, "all documented examples must be exercised");
}

#[test]
fn documentation_upload_locators_accept_adapter_metadata_and_body_parts() {
    let config = jira_config();
    let descriptor = jira_descriptor(&config);
    let action = descriptor.action("attachment.add").unwrap();
    let examples = action.documentation.as_ref().unwrap()["uploadLocators"]
        .as_array()
        .unwrap();
    assert!(!examples.is_empty());
    for example in examples {
        let mut inputs = example["inputs"].clone();
        inputs["attachments"] = json!([{
            "field": "file", "filename": "notes.txt", "contentType": "text/plain",
            "size": 4, "sha256": sha256_hex(b"data")
        }]);
        let parsed = parse_attachment_add_inputs(&inputs).unwrap();
        let part = BrokerBodyPart::in_memory(
            "file",
            Some("notes.txt".into()),
            Some("text/plain".into()),
            b"data".to_vec(),
        );
        prepare_attachment_uploads(&parsed.attachments, &[part], &config.attachments).unwrap();
    }
}

#[test]
fn every_published_action_declares_bundled_result_schemas() {
    let mut published = BTreeSet::new();
    for config in configurations() {
        let descriptor = jira_descriptor(&config);
        descriptor.validate().unwrap();
        for action in &descriptor.actions {
            assert!(
                action.result_schemas.is_some(),
                "{} declares no result schemas",
                action.action
            );
            published.insert(action.action.clone());
        }
    }
    // Comment writes appear only with ADF comment bodies; the bundle covers
    // every configuration's actions and declares no other.
    assert_eq!(published.len(), 38);
    assert!(published.contains(account::VIEW));
    assert!(published.contains(worklog_search::ACTION));
    assert!(published.contains("issue.create"));
    assert!(!published.contains("issue.create.with_fields"));
    assert!(published.contains("issue.transition.list"));
    assert!(published.contains("issue.transition.apply"));
    assert_eq!(
        RESULT_SCHEMAS.actions(),
        published.iter().map(String::as_str).collect::<Vec<_>>()
    );
}

#[test]
fn create_and_update_documentation_publish_the_default_and_active_exceptions() {
    let mut config = jira_config();
    for (policy, list, active_key, inactive_key) in [
        ("deny", "allowed", "allowedFieldIds", "deniedFieldIds"),
        ("allow", "denied", "deniedFieldIds", "allowedFieldIds"),
    ] {
        config.custom_fields = serde_json::from_value(json!({
            "create_default_policy": policy,
            "update_default_policy": policy,
            (format!("create_{list}_field_ids")): ["customfield_10001"],
            (format!("update_{list}_field_ids")): ["customfield_10002"],
        }))
        .unwrap();
        let descriptor = jira_descriptor(&config);
        for (action, id) in [
            ("issue.create", "customfield_10001"),
            ("issue.update", "customfield_10002"),
        ] {
            let guidance = descriptor
                .action(action)
                .unwrap()
                .documentation
                .as_ref()
                .unwrap();
            assert_eq!(guidance["customFieldDefaultPolicy"], policy);
            assert_eq!(guidance[active_key], json!([id]));
            assert!(guidance.get(inactive_key).is_none(), "{action}: {guidance}");
        }
    }
}

#[test]
fn worklog_continuation_template_preserves_the_first_query_and_page_options() {
    let config = jira_config();
    let descriptor = jira_descriptor(&config);
    let action = descriptor.action(worklog_search::ACTION).unwrap();
    let guidance = action.documentation.as_ref().unwrap();
    let mut inputs = guidance["inputTemplates"][0]["inputs"].clone();
    assert_eq!(inputs["nextPageToken"], "<nextPageToken>");
    inputs["nextPageToken"] = json!("returned-page-token");
    parse_example(worklog_search::ACTION, &inputs, &config).unwrap();
    assert!(
        jsonschema::validator_for(&action.input_schema)
            .unwrap()
            .is_valid(&inputs)
    );
    inputs.as_object_mut().unwrap().remove("nextPageToken");
    assert_eq!(inputs, guidance["inputExamples"][0]["inputs"]);
}

#[test]
fn issue_create_template_matches_parser_and_create_allowlist() {
    let mut config = jira_config();
    config.custom_fields.update_allowed_field_ids = vec!["customfield_10002".into()];
    let initial = jira_descriptor(&config);
    let action = initial.action("issue.create").unwrap();
    assert_eq!(
        action.documentation.as_ref().unwrap()["allowedFieldIds"],
        json!([])
    );

    config.custom_fields.create_allowed_field_ids = vec!["customfield_10001".into()];
    let configured = jira_descriptor(&config);
    let action = configured.action("issue.create").unwrap();
    let guidance = action.documentation.as_ref().unwrap();
    assert_eq!(guidance["allowedFieldIds"], json!(["customfield_10001"]));
    let mut inputs = guidance["inputTemplates"][0]["inputs"].clone();
    inputs["project"] = json!("PROJ");
    inputs["issueTypeId"] = json!("10003");
    inputs["customFields"][0]["fieldId"] = json!("customfield_10001");
    inputs["customFields"][0]["value"]["optionId"] = json!("10114");
    parse_example("issue.create", &inputs, &config).unwrap();
    let validator = jsonschema::validator_for(&action.input_schema).unwrap();
    assert!(validator.is_valid(&inputs));
    for fields in [Value::Null, json!([])] {
        inputs["customFields"] = fields;
        assert!(!validator.is_valid(&inputs));
    }
    inputs.as_object_mut().unwrap().remove("customFields");
    assert!(validator.is_valid(&inputs));
}

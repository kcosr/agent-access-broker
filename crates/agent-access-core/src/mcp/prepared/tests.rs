use super::*;
use crate::mcp::tests::{catalog, content_action};
use agent_access_provider::{ActionDescriptor, ScopedMcpNameSource, ServiceDescriptor};
use rmcp::model::Tool;

fn fixture() -> ApiCatalog {
    let mut catalog = catalog();
    let service = &mut catalog.services[0];
    service.display_name = "Café \"привет\"\\\n".into();
    let mut action = content_action();
    // The shortest decimal for this f64 used to reparse as 1.0. Both the
    // SDK page and the action detail must preserve the schema and its length.
    action.input_schema["properties"]["threshold"] =
        json!({"type":"number","minimum":0.9999999999999999_f64});
    action.result_schemas = Some(crate::ApiResultSchemas {
        success: Arc::new(json!({
            "type":"object",
            "properties":{"description":{"type":"string","description":"三\\\"\n"}}
        })),
        error: None,
    });
    service.actions.push(action);
    catalog
}

fn prepare(catalog: &ApiCatalog, enabled: bool) -> Vec<PreparedAction> {
    let service = &catalog.services[0];
    service
        .actions
        .iter()
        .map(|spec| PreparedAction::new(&service.service, &service.display_name, spec, enabled))
        .collect()
}

fn select(
    helpers: &PreparedHelpers,
    actions: &[PreparedAction],
    schemas: OutputSchemas,
    preference: Option<OutputContentFormat>,
    budget: usize,
) -> Result<PreparedRegistry, ProjectionError> {
    select_mode(
        helpers,
        actions,
        ProjectionMode::Http,
        schemas,
        preference,
        budget,
    )
}

fn select_mode(
    helpers: &PreparedHelpers,
    actions: &[PreparedAction],
    mode: ProjectionMode,
    schemas: OutputSchemas,
    preference: Option<OutputContentFormat>,
    budget: usize,
) -> Result<PreparedRegistry, ProjectionError> {
    PreparedRegistry::select(
        helpers,
        &helpers.0.view,
        std::iter::once(PreparedService {
            service: "gitlab",
            scoped_mcp_ready: true,
            availability: None,
            actions: actions.iter().collect(),
        }),
        mode,
        schemas,
        preference,
        budget,
    )
}

fn check_tool(
    expected: &ToolRegistry,
    tool: &SelectedTool,
    definition: Value,
    view: &McpView,
    mode: ProjectionMode,
) {
    let wire = tool.encode();
    let mut page = vec![b'['];
    tool.write_encoded(&mut page);
    assert_eq!(&page[1..], wire);
    if mode == ProjectionMode::Stdio {
        assert_eq!(wire, serde_json::to_vec(&definition).unwrap());
    }
    assert_eq!(
        tool.raw_bytes(),
        serde_json::to_vec(&definition).unwrap().len()
    );
    assert_eq!(wire.len(), tool.encoded_len());
    assert_eq!(serde_json::from_slice::<Value>(&wire).unwrap(), definition);
    let sdk: Tool = serde_json::from_value(definition.clone()).unwrap();
    let delivered: Tool = serde_json::from_slice(&wire).unwrap();
    let canonical = serde_json::to_vec(&sdk).unwrap();
    assert_eq!(serde_json::to_vec(&delivered).unwrap(), canonical);
    assert_eq!(tool.encoded_len(), canonical.len());
    assert_eq!(expected.resolve(tool.name()), Some(tool.target()));
    for arguments in [
        json!({}),
        json!({"inputs":{}}),
        json!({"service":"other"}),
        json!({"extra":1,"bad-key":"value"}),
    ] {
        let arguments = arguments.as_object().unwrap();
        let reference = check_declared_arguments(arguments, &definition["inputSchema"]);
        assert_eq!(
            tool.check_declared_arguments(arguments)
                .err()
                .map(|e| e.to_string()),
            reference.err().map(|e| e.to_string())
        );
        if matches!(tool.target(), ToolTarget::Helper(_)) {
            let legacy = validate_helper_arguments_for_view(tool.name(), arguments, mode, view);
            assert_eq!(
                tool.validate_helper_arguments(arguments, view)
                    .err()
                    .map(|e| e.to_string()),
                legacy.err().map(|e| e.to_string())
            );
        }
    }
    if let ToolTarget::Action { service, action } = tool.target() {
        let detail = expected.action_detail(service, action).unwrap();
        let serialized = serde_json::to_string(&detail).unwrap();
        assert_eq!(tool.detail(), detail);
        let extra = serde_json::to_vec(&serialized).unwrap().len() - serialized.len() - 2;
        assert_eq!(tool.detail_lengths(), (serialized.len(), extra));
    }
}

#[test]
fn selected_definitions_match_raw_sdk_and_escaped_detail_bytes() {
    use OutputContentFormat::{Adf, Markdown, Storage, Text};
    let mut catalog = fixture();
    let upload = &mut catalog.services[0].actions[2];
    upload.input_schema["properties"]["attachments"] = json!({"type":"array"});
    upload.input_schema["required"] = json!(["project", "attachments", "secret"]);
    for (mode, enabled) in [
        (ProjectionMode::Http, true),
        (ProjectionMode::Stdio, true),
        (ProjectionMode::Stdio, false),
    ] {
        let actions = prepare(&catalog, enabled);
        for view in [McpView::Aggregate, McpView::Service("gitlab".into())] {
            let helpers = PreparedHelpers::new(&view, enabled);
            for schemas in [OutputSchemas::On, OutputSchemas::Off] {
                for preference in [None, Some(Markdown), Some(Text), Some(Adf), Some(Storage)] {
                    let mut projected = catalog.clone();
                    apply_output_content_preference(&mut projected, preference);
                    let expected =
                        ToolRegistry::build(&projected, &view, mode, schemas, usize::MAX).unwrap();
                    let definitions = expected.definitions();
                    let exact = serde_json::to_vec(&definitions).unwrap().len();
                    assert!(
                        select_mode(&helpers, &actions, mode, schemas, preference, exact - 1)
                            .is_err()
                    );
                    let selected =
                        select_mode(&helpers, &actions, mode, schemas, preference, exact).unwrap();
                    assert_eq!(selected.tools().len(), definitions.len());
                    assert!(
                        selected
                            .tools()
                            .windows(2)
                            .all(|p| p[0].name() < p[1].name())
                    );
                    for definition in definitions {
                        let tool = selected
                            .resolve(definition["name"].as_str().unwrap())
                            .unwrap();
                        let resolved = match (mode, tool.target()) {
                            (ProjectionMode::Stdio, ToolTarget::Action { service, action }) => {
                                let original = catalog.services[0]
                                    .actions
                                    .iter()
                                    .find(|spec| &spec.action == action)
                                    .unwrap();
                                Some(StdioAction::new(service, original))
                            }
                            _ => None,
                        };
                        assert_eq!(tool.stdio_action(), resolved.as_ref());
                        check_tool(&expected, tool, definition, &view, mode);
                    }
                    for spec in &projected.services[0].actions {
                        let detail = json!({"scopedMcpName":"one","resultSchemas":{"success":{}}});
                        assert_eq!(
                            selected.describe_action("gitlab", &spec.action, detail.clone()),
                            expected.describe_action("gitlab", spec, detail)
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn complete_budget_charges_both_transports_even_with_http_disabled() {
    let catalog = fixture();
    let exact = [ProjectionMode::Http, ProjectionMode::Stdio].map(|mode| {
        let tools = project_catalog(&catalog, mode, OutputSchemas::On).unwrap();
        serde_json::to_vec(&tools).unwrap().len()
    });
    let budget = *exact.iter().max().unwrap();
    for enabled in [false, true] {
        let helpers = PreparedHelpers::new(&McpView::Aggregate, enabled);
        let actions = prepare(&catalog, enabled);
        for n in [budget - 1, budget, budget + 1] {
            assert_eq!(
                check_prepared_catalog(&helpers, actions.iter(), n).is_ok(),
                n >= budget
            );
        }
        assert_eq!(helpers.0.http.is_some(), enabled);
        assert_eq!(actions[0].data.http.is_some(), enabled);
        assert!(actions[1].data.http.is_none());
        assert!(actions.iter().all(|action| action.data.stdio.is_some()));
        assert_eq!(
            select(&helpers, &actions, OutputSchemas::On, None, exact[0]).is_ok(),
            enabled
        );
    }
}

#[test]
fn collision_with_visible_file_omits_json_but_charges_its_definition() {
    let mut catalog = fixture();
    let helpers = PreparedHelpers::new(&McpView::Aggregate, true);
    let original = prepare(&catalog, true);
    let budget = serde_json::to_vec(
        &project_catalog(&catalog, ProjectionMode::Http, OutputSchemas::On).unwrap(),
    )
    .unwrap()
    .len();
    catalog.services[0].actions[1].action = "file_write".into();
    let mut actions = prepare(&catalog, true);
    assert!(select(&helpers, &actions, OutputSchemas::On, None, budget - 1).is_err());
    let selection = select(&helpers, &actions, OutputSchemas::On, None, budget).unwrap();
    assert!(selection.resolve("gitlab_file_write").is_none());
    assert_eq!(
        selection.describe_action("gitlab", "file.write", json!({"resultSchemas":{}})),
        json!({"service":"gitlab","mcpToolUnavailable":"name_conflict","resultSchemas":{}})
    );
    assert_eq!(
        selection.describe_action("gitlab", "file_write", json!({})),
        json!({"service":"gitlab"})
    );
    actions.remove(1);
    let actual = select(&helpers, &actions, OutputSchemas::On, None, budget).unwrap();
    let expected = select(&helpers, &original, OutputSchemas::On, None, budget).unwrap();
    assert_eq!(
        actual.resolve("gitlab_file_write").unwrap().fingerprint(),
        expected.resolve("gitlab_file_write").unwrap().fingerprint()
    );
    actions.push(actions[0].clone());
    assert!(select(&helpers, &actions, OutputSchemas::On, None, usize::MAX).is_err());
}

#[test]
fn readiness_uses_only_live_actions_and_preserves_name_diagnostics() {
    let mut descriptor =
        ServiceDescriptor::new("gitlab", "GitLab").with_actions(vec![ActionDescriptor::new(
            "read",
            "Read",
            json!({"type":"object"}),
        )]);
    let helpers = PreparedHelpers::new(&McpView::Service("gitlab".into()), true);
    let mut disabled = descriptor.actions[0].clone();
    disabled.action = "write".into();
    disabled.scoped_mcp_name_source = ScopedMcpNameSource::Imported {
        name: Some("invalid name".into()),
    };
    for budget in [1, usize::MAX] {
        for active in [false, true] {
            let expected = evaluate_scoped_mcp_readiness(&descriptor, budget);
            let mut catalog = crate::empty_catalog(json!({}));
            catalog
                .services
                .push(crate::api_service_spec(&descriptor, true).unwrap());
            let actions = prepare(&catalog, true);
            if !active {
                descriptor.actions.push(disabled.clone());
            }
            assert_eq!(
                prepared_readiness(&descriptor, &helpers, actions.iter(), budget),
                expected
            );
        }
        descriptor.actions.pop();
    }
}

#[test]
fn setup_only_service_retains_helpers_without_exposing_actions() {
    let view = McpView::Service("gitlab".into());
    let helpers = PreparedHelpers::new(&view, true);
    let select = |availability| {
        PreparedRegistry::select(
            &helpers,
            &view,
            std::iter::once(PreparedService {
                service: "gitlab",
                scoped_mcp_ready: true,
                availability,
                actions: vec![],
            }),
            ProjectionMode::Http,
            OutputSchemas::On,
            None,
            usize::MAX,
        )
    };
    for state in [
        crate::AvailabilityState::Unknown,
        crate::AvailabilityState::Unavailable,
    ] {
        assert_eq!(select(Some(state)).unwrap().tools().len(), NAMES.len());
    }
    assert!(select(None).is_err());
    assert!(select(Some(crate::AvailabilityState::Available)).is_err());
}

#[test]
fn relabel_reuses_schema_and_changes_only_affected_fingerprints() {
    let helpers = PreparedHelpers::new(&McpView::Aggregate, true);
    let mut actions = prepare(&fixture(), true);
    let select = |actions: &[PreparedAction]| {
        select(&helpers, actions, OutputSchemas::On, None, usize::MAX).unwrap()
    };
    let before = select(&actions);
    let relabeled = actions[0].relabel("New display \"name\"");
    assert!(Arc::ptr_eq(&relabeled.data, &actions[0].data));
    actions[0] = relabeled;
    let after = select(&actions);
    for tool in before.tools() {
        let changed = after.resolve(tool.name()).unwrap();
        assert_eq!(
            tool.fingerprint() != changed.fingerprint(),
            tool.name() == "gitlab_file_write"
        );
        assert_eq!(
            tool.encode() != changed.encode(),
            tool.name() == "gitlab_file_write"
        );
    }
}

#[test]
fn stdio_shares_large_inputs_with_or_without_http_and_fingerprints_what_is_sent() {
    use OutputContentFormat::{Adf, Markdown, Storage, Text};
    let mut spec = content_action();
    spec.sensitive_input_pointers.clear();
    spec.input_schema = json!({
        "type":"object",
        "description":"Résumé\n\"🧭".repeat(8192) + "...   ",
        "properties":{"inputs":{"type":"string","description":"🌐".repeat(1024)}},
        "examples":[{"outputContentFormat":null,"inputs":null}]
    });
    let mut fingerprints = Vec::new();
    for enabled in [false, true] {
        let view = McpView::Aggregate;
        let helpers = PreparedHelpers::new(&view, enabled);
        let original = serde_json::value::to_raw_value(&spec.input_schema)
            .unwrap()
            .into();
        let action = PreparedAction::prepare("gitlab", "GitLab", &spec, enabled, &original);
        // The catalog's original leaf backs both sides of the stdio
        // description insertion. An enabled HTTP listener shares it too.
        assert_eq!(Arc::strong_count(&original), 2 + usize::from(enabled));
        let fingerprint = |action: &PreparedAction, spec: &ApiActionSpec, preference| {
            let selected = select_mode(
                &helpers,
                std::slice::from_ref(action),
                ProjectionMode::Stdio,
                OutputSchemas::Off,
                preference,
                usize::MAX,
            )
            .unwrap();
            let tool = selected.resolve("gitlab_issue_view").unwrap();
            let mut expected = spec.clone();
            apply_action_output_content_preference(&mut expected, preference);
            assert_eq!(
                tool.detail()["inputSchema"],
                input_schema(&expected, ProjectionMode::Stdio)
            );
            tool.fingerprint()
        };
        let default = fingerprint(&action, &spec, None);
        assert_eq!(default, fingerprint(&action, &spec, Some(Text)));
        assert_ne!(default, fingerprint(&action, &spec, Some(Markdown)));
        assert_eq!(
            fingerprint(&action, &spec, Some(Adf)),
            fingerprint(&action, &spec, Some(Storage))
        );
        assert_ne!(
            default,
            fingerprint(&action.relabel("Renamed"), &spec, None)
        );
        let mut changed = spec.clone();
        changed.input_schema["properties"]["inputs"]["description"] =
            json!("🌐".repeat(1023) + "🧭");
        let other = PreparedAction::new("gitlab", "GitLab", &changed, enabled);
        assert_ne!(default, fingerprint(&other, &changed, None));
        fingerprints.push(default);
    }
    assert_eq!(fingerprints[0], fingerprints[1]);
}

#[test]
fn stdio_collision_charges_both_tools_until_one_is_hidden() {
    let mut catalog = fixture();
    let view = McpView::Aggregate;
    let helpers = PreparedHelpers::new(&view, false);
    // Changing the scoped name is unnecessary. Both aggregate wire names
    // now become gitlab_file_write while the canonical actions differ.
    catalog.services[0].actions[1].action = "file_write".into();
    let actions = prepare(&catalog, false);
    let select = |actions: &[PreparedAction], budget| {
        select_mode(
            &helpers,
            actions,
            ProjectionMode::Stdio,
            OutputSchemas::On,
            None,
            budget,
        )
    };
    let reference = |budget| {
        ToolRegistry::build(
            &catalog,
            &view,
            ProjectionMode::Stdio,
            OutputSchemas::On,
            budget,
        )
    };
    let definitions = reference(usize::MAX).unwrap().definitions();
    let visible = serde_json::to_vec(&definitions).unwrap().len();
    assert!(select(&actions, visible).is_err());
    let exact = catalog.services[0].actions[..2]
        .iter()
        .fold(visible, |bytes, action| {
            let shown = format!(
                "{}{}",
                catalog.services[0].display_name,
                description_suffix("gitlab", action)
            );
            bytes
                + 1
                + serde_json::to_vec(&action_definition(
                    "gitlab",
                    action,
                    "gitlab_file_write",
                    &shown,
                    ProjectionMode::Stdio,
                    OutputSchemas::On,
                ))
                .unwrap()
                .len()
        });
    for budget in [exact - 1, exact, exact + 1] {
        assert_eq!(reference(budget).is_ok(), budget >= exact);
        assert_eq!(select(&actions, budget).is_ok(), budget >= exact);
    }
    let all = select(&actions, exact).unwrap();
    assert!(all.resolve("gitlab_file_write").is_none());
    for name in ["file.write", "file_write"] {
        assert!(all.action_unavailable("gitlab", name).is_some());
    }
    let narrow = select(&actions[1..], exact).unwrap();
    let file = narrow.resolve("gitlab_file_write").unwrap();
    assert!(matches!(
        file.stdio_action().unwrap().io,
        ActionIo::RawDownload { .. }
    ));
}

#[test]
fn stdio_shares_utf8_between_relocated_references_without_http() {
    let mut spec = content_action();
    spec.sensitive_input_pointers.clear();
    let mut pieces = (0..17)
        .map(|i| json!({"$ref":"#/$defs/leaf", "description":format!("{i} {}", "🌏\n\"α".repeat(1024))}))
        .collect::<Vec<_>>();
    // Keep both ends short. Sharing must come from inside the input.
    pieces.push(json!({"$ref":"#/$defs/leaf"}));
    spec.input_schema = json!({
        "$defs":{"leaf":{"type":"object"}},
        "allOf":pieces,
        "examples":[{"$ref":"#/$defs/literal"}],
        "type":"object"
    });
    let original = serde_json::value::to_raw_value(&spec.input_schema)
        .unwrap()
        .into();
    let action = PreparedAction::prepare("gitlab", "GitLab", &spec, false, &original);
    assert_eq!(Arc::strong_count(&original), 2);
    let helpers = PreparedHelpers::new(&McpView::Aggregate, false);
    for preference in [None, Some(OutputContentFormat::Markdown)] {
        let selected = select_mode(
            &helpers,
            std::slice::from_ref(&action),
            ProjectionMode::Stdio,
            OutputSchemas::On,
            preference,
            usize::MAX,
        )
        .unwrap();
        let tool = selected.resolve("gitlab_issue_view").unwrap();
        let mut expected = spec.clone();
        apply_action_output_content_preference(&mut expected, preference);
        let definition = action_definition(
            "gitlab",
            &expected,
            tool.name(),
            &format!("GitLab{}", description_suffix("gitlab", &expected)),
            ProjectionMode::Stdio,
            OutputSchemas::On,
        );
        let bytes = serde_json::to_vec(&definition).unwrap();
        assert_eq!(tool.encoded_len(), bytes.len());
        assert_eq!(tool.encode(), bytes);
        assert_eq!(tool.detail()["inputSchema"], definition["inputSchema"]);
    }
}

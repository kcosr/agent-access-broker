use super::*;
use agent_access_provider::{ResourceType, ResourceTypeDescriptor, attachment_upload_plan};

fn check(document: JsonDocument, expected: &Value) {
    let expected = serde_json::to_string(expected).unwrap();
    assert_eq!(document.len(), Some(expected.len()));
    let actual: Vec<u8> = document.into_chunks().flatten().collect();
    assert_eq!(String::from_utf8(actual).unwrap(), expected);
}

fn measured(catalog: &ApiCatalog) -> [usize; 3] {
    [
        serde_json::to_value(catalog).unwrap(),
        openapi_from_catalog(catalog, RenderAuthMode::Omit, &[], "broker_session"),
        send_schema_from_catalog(catalog),
    ]
    .map(|value| serde_json::to_vec(&value).unwrap().len())
}

#[test]
fn synthetic_lengths_and_served_bytes_match_all_renderers() {
    let descriptor = ServiceDescriptor::new("demo", "Demo \"Δ\"\\\n")
        .with_resource_scopes(BTreeMap::from([
            ("document".into(), ApiResourceScopeSpec::new(ResourceType::new("project").unwrap(), vec!["exact".into()])),
            ("project".into(), ApiResourceScopeSpec::new(ResourceType::new("project").unwrap(), vec!["all".into()])),
        ]))
        .with_actions(vec![
            ActionDescriptor::new("view", "A \"view\"", json!({"type":"object","properties":{"name":{"$ref":"#/$defs/name"}},"$defs":{"name":{"type":"string"}}})),
            ActionDescriptor::new("upload", "Upload", json!({"type":"object","properties":{"project":{"$ref":"#"},"attachments":{"type":"array"}}}))
                .multipart_upload(attachment_upload_plan(&["project"], Some(2))),
            ActionDescriptor::new("download", "Download", json!({"type":"object"})).raw_download(),
        ]);
    let mut spec = api_service_spec(&descriptor, true).unwrap();
    // Exercise both the shared payload and the position-dependent form.
    for action in &mut spec.actions {
        action.input_schema["description"] = json!("🧰\"".repeat(400));
    }
    spec.actions[0].documentation = Some(json!({"example":"\\\n", "name":null}));
    spec.actions[2].result_schemas = Some(ApiResultSchemas {
        success: Arc::new(json!({"type":"object","properties":{"size":{"type":"integer"}}})),
        error: None,
    });
    let owner = PreparedApiService::new(&descriptor);
    let actions = spec
        .actions
        .iter()
        .map(|action| PreparedApiAction::new("demo", action))
        .collect::<Vec<_>>();
    let mut selection = ApiServiceSelection {
        service: &owner,
        actions: actions.iter().collect(),
        scoped_mcp_ready: true,
        resource_scopes: descriptor.resource_scopes.iter().collect(),
        availability: None,
    };
    let mut catalog = empty_catalog(json!({}));
    let empty = PreparedApiRoutes::prepare(&[], &[]);
    assert_eq!(empty.synthetic_lengths(&[]).unwrap(), measured(&catalog));
    let mut metadata = ResourceTypeDescriptor::new(
        ResourceType::from_static("project"),
        "Project",
        "Projects",
        "demo",
        |_| true,
        &[],
    )
    .metadata();
    metadata.removed = true;
    metadata.imported_service = Some("demo".into());
    catalog.resource_types.push(metadata);
    catalog.services.push(spec);
    let routes = PreparedApiRoutes::prepare(&[], &catalog.resource_types);
    let lengths = routes
        .synthetic_lengths(std::slice::from_ref(&selection))
        .unwrap();
    let expected = measured(&catalog);
    assert_eq!(lengths, expected);
    for (size, measured) in expected.into_iter().zip(lengths) {
        for budget in [size - 1, size, size + 1] {
            assert_eq!(measured <= budget, size <= budget);
        }
    }
    catalog.identity = json!({"subject":"π\\\n"});
    catalog.execution_context = Some(ExecutionContext::new("external").unwrap());
    let spec = &mut catalog.services[0];
    spec.actions.remove(0);
    selection.actions.remove(0);
    spec.resource_scopes.remove("project");
    spec.scope_types.retain(|scope| scope != "project");
    selection
        .resource_scopes
        .retain(|name, _| name.as_str() != "project");
    spec.availability = Some(crate::ServiceAvailability {
        state: crate::AvailabilityState::Partial,
        requirements: Vec::new(),
        message: "limited".into(),
    });
    selection.availability.clone_from(&spec.availability);
    let mut route = get_management_route(
        "/v1/invoke/demo/upload",
        "example.get",
        RouteAccess::AdminRead,
    );
    route.browser_session_only = true;
    catalog.routes.push(route.clone());
    route.operation = "example.override".into();
    route.browser_session_only = false;
    catalog.routes.push(route.clone());
    route.method = "POST".into();
    route.operation = "example.post".into();
    route.request_body_kind = RequestBodyKind::RawJson;
    catalog.routes.push(route);
    let routes = PreparedApiRoutes::prepare(&catalog.routes, &catalog.resource_types);
    let visible: Vec<_> = routes.routes().iter().collect();
    let services = [selection];
    check(
        routes
            .catalog(
                &services,
                &visible,
                &catalog.identity,
                catalog.execution_context.as_ref(),
            )
            .unwrap(),
        &serde_json::to_value(&catalog).unwrap(),
    );
    check(
        routes.send_schema(&services, &visible),
        &send_schema_from_catalog(&catalog),
    );
    let headers = [
        "X-Secondary".into(),
        "Authorization".into(),
        "Authorization".into(),
    ];
    let config = PreparedOpenApi::new(&headers, "special_cookie", |_, _| {});
    for auth in [RenderAuthMode::Include, RenderAuthMode::Omit] {
        check(
            routes.openapi(&services, &visible, &config, auth),
            &openapi_from_catalog(&catalog, auth, &headers, "special_cookie"),
        );
        let replace = |doc: &mut Value, _: RenderAuthMode| {
            doc["paths"]["/v1/invoke/demo/upload"] = json!({"servers":[],"options":{}});
        };
        let config = PreparedOpenApi::new(&headers, "special_cookie", replace);
        let mut expected = openapi_from_catalog(&catalog, auth, &headers, "special_cookie");
        replace(&mut expected, auth);
        check(
            routes.openapi(&services, &visible, &config, auth),
            &expected,
        );
    }
    // An unavailable caller summary still has an empty action array, and
    // no visible scope or browser security may leak into this view.
    let mut services = services;
    services[0].actions.clear();
    services[0].resource_scopes.clear();
    catalog.services[0].actions.clear();
    catalog.services[0].resource_scopes.clear();
    catalog.services[0].scope_types.clear();
    catalog.routes.clear();
    check(
        routes
            .catalog(
                &services,
                &[],
                &catalog.identity,
                catalog.execution_context.as_ref(),
            )
            .unwrap(),
        &serde_json::to_value(&catalog).unwrap(),
    );
    check(
        routes.openapi(&services, &[], &config, RenderAuthMode::Include),
        &openapi_from_catalog(
            &catalog,
            RenderAuthMode::Include,
            &headers,
            "special_cookie",
        ),
    );
}

#[test]
fn dense_references_are_shared_and_only_visited_positions_change_width() {
    let schema = json!({
        "$defs":{"a/~ %41":{"$anchor":"item","type":"string"}},
        "allOf":vec![json!({"$ref":"#item"}); 2048],
        "properties":{"a":{"$ref":"#"},"b":{"$ref":"#/$defs/a~1~0%20%2541"}},
        "examples":[{"$ref":"#/oneOf/0/properties/inputs"}],
        "const":{"$ref":"#item","$anchor":"ignored"},
        "default":"#/oneOf/1/properties/inputs"
    });
    let spec = api_action_spec("demo", &ActionDescriptor::new("view", "View", schema)).unwrap();
    let PreparedSend::Indexed(variant) = PreparedApiAction::new("demo", &spec).send.unwrap() else {
        panic!("expected indexed references")
    };
    assert_eq!(variant.offsets.len(), 2050);
    for index in [0, 9, 10, 99, 100, 999, 1000] {
        let mut expected = invoke_send_variant("demo", &spec);
        relocate_variant(&mut expected, index);
        let mut document = JsonDocument::new();
        document.variant(&variant, index);
        if index != 0 {
            assert_eq!(Arc::strong_count(&variant.offsets), 2);
        }
        check(document, &expected);
        assert_eq!(Arc::strong_count(&variant.offsets), 1);
    }
}

#[test]
fn an_unprepared_scope_cannot_produce_a_partial_document() {
    let service = PreparedApiService::new(&ServiceDescriptor::new("demo", "Demo"));
    let key = String::from("new");
    let scope = ApiResourceScopeSpec::new(ResourceType::new("project").unwrap(), Vec::new());
    let invalid = ApiServiceSelection {
        service: &service,
        actions: Vec::new(),
        resource_scopes: BTreeMap::from([(&key, &scope)]),
        availability: None,
        scoped_mcp_ready: false,
    };
    let routes = PreparedApiRoutes::prepare(&[], &[]);
    assert!(routes.catalog(&[invalid], &[], &json!({}), None).is_none());
}

#[test]
fn send_offsets_follow_the_post_multipart_schema_and_anchor_walker() {
    let inputs = json!({
        "$defs": {
            "sample": {"$anchor":"target","type":"string"},
            "nested": {"properties":{"a/b": {"$ref":"#target"}}}
        },
        "properties": {
            "attachments": {"items":{"$ref":"#target"}},
            "project": {"$ref":"#target"},
            "name": {"$ref":"#/$defs/sample"},
            "file": {"$ref":"#missing"},
            "value": {"const": {"$ref":"#target","$anchor":"target"}}
        }
    });
    let descriptor = ActionDescriptor::new("upload", "Upload", inputs)
        .multipart_upload(attachment_upload_plan(&["project"], Some(1)));
    let spec = api_action_spec("demo", &descriptor).unwrap();
    let PreparedSend::Indexed(variant) = PreparedApiAction::new("demo", &spec).send.unwrap() else {
        panic!("expected indexed references")
    };
    assert_eq!(variant.offsets.len(), 3);
    let mut expected = invoke_send_variant("demo", &spec);
    assert!(
        expected
            .pointer("/properties/inputs/properties/attachments")
            .is_none()
    );
    relocate_variant(&mut expected, 12);
    assert_eq!(
        expected
            .pointer("/properties/inputs/properties/value/const/$ref")
            .unwrap(),
        "#target"
    );
    let mut document = JsonDocument::new();
    document.variant(&variant, 12);
    check(document, &expected);
}

#[test]
fn configured_route_schemas_and_all_security_variants_match() {
    static PROJECT: ResourceTypeDescriptor = ResourceTypeDescriptor::new(
        ResourceType::from_static("project"),
        "Project",
        "Projects",
        "sample",
        |_| true,
        &[],
    );
    let registry = ResourceTypeRegistry::new([&PROJECT]).unwrap();
    let mut catalog = empty_catalog(json!({}));
    catalog.routes = http_route_specs(&registry);
    catalog.resource_types = registry.metadata();
    let prepared = PreparedApiRoutes::new(&registry, &catalog.resource_types);
    let routes: Vec<_> = prepared.routes().iter().collect();
    check(
        prepared
            .catalog(&[], &routes, &catalog.identity, None)
            .unwrap(),
        &serde_json::to_value(&catalog).unwrap(),
    );
    check(
        prepared.send_schema(&[], &routes),
        &send_schema_from_catalog(&catalog),
    );
    let config = PreparedOpenApi::new(&[], "test_cookie", |_, _| {});
    for auth in [RenderAuthMode::Omit, RenderAuthMode::Include] {
        check(
            prepared.openapi(&[], &routes, &config, auth),
            &openapi_from_catalog(&catalog, auth, &[], "test_cookie"),
        );
    }
}

//! The fixture has two owner domains and one permission. A projection is
//! checked by evaluating its emitted clauses against the actual read point.
use super::*;

fn limited_read(ids: &[&str]) -> ParsedAgentInvokeTokenCaveats<'static> {
    let mut ceiling = token(selection(ids, &[]), "view");
    ceiling.caveats.read_only = true;
    ceiling
        .caveats
        .service_restrictions
        .as_mut()
        .unwrap()
        .get_mut(SERVICE)
        .unwrap()
        .actions
        .push(NAMES.into());
    ceiling
}

fn container_point(kind: &str, id: usize) -> ContainmentEvidence {
    ContainmentEvidence::new(
        kind,
        ORIGIN,
        vec![ContainmentObligation::Content(ContentLocation::new(
            content(kind, id),
            vec![ResourceContainer::new(area_type(), "ENG")],
            ContainmentEvidenceLevel::ContainerOnly,
        ))],
    )
}

fn evaluate(runtime: &BrokerRuntime, access: &LocationAccess, point: &ContainmentEvidence) -> bool {
    let LocationProjection::Complete {
        boundaries,
        clauses,
    } = &access.projection
    else {
        panic!("expected a bounded projection")
    };
    let typed = |selectors: &[LocationSelector]| {
        selectors
            .iter()
            .map(|s| {
                runtime
                    .resource_types
                    .registry()
                    .typed_selector(&s.resource_type, &s.selector)
                    .unwrap()
            })
            .collect()
    };
    let matches: Vec<_> = boundaries
        .iter()
        .map(|b| {
            ContainmentBoundary::new(typed(&b.included), typed(&b.excluded))
                .matches_evidence(point)
                .unwrap()
        })
        .collect();
    clauses.iter().any(|c| {
        c.credential_mode == "service"
            && c.required.iter().all(|&i| matches[i])
            && c.excluded_requests.iter().all(|&i| !matches[i])
    })
}

async fn check(
    runtime: &BrokerRuntime,
    fixture: &Fixture,
    action: &str,
    evidence: ContainmentEvidence,
    ceiling: Option<&ParsedAgentInvokeTokenCaveats<'_>>,
    expected: bool,
) -> LocationAccess {
    let snapshot = runtime.policy_snapshot();
    let project = |snapshot: &PolicySnapshot| {
        runtime
            .supplemental_access_projection(
                snapshot,
                &identity(),
                &context(),
                SERVICE,
                action,
                NAMES,
                ceiling,
                "service",
            )
            .unwrap()
    };
    let preview = project(&snapshot);
    assert_eq!(project(&snapshot.for_discovery()), preview);
    assert_eq!(
        evaluate(runtime, &preview, &evidence),
        expected,
        "{preview:?}"
    );
    fixture.state.lock().unwrap().evidence = Some(evidence);
    let calls = fixture.scope_calls.load(Ordering::SeqCst);
    let request = ceiling.map_or_else(|| operation(action), |t| token_operation(action, t));
    let response = runtime.invoke(request, InvokeRequest::new(json!({}))).await;
    assert_eq!(
        response.envelope.decision,
        Decision::Allow,
        "{:?}",
        response.envelope
    );
    assert_eq!(response.envelope.result.unwrap()["names"], expected);
    assert_eq!(fixture.scope_calls.load(Ordering::SeqCst), calls + 1);
    preview
}

#[tokio::test]
async fn subtree_permission_needs_primary_or_token_lineage_even_at_the_root() {
    let (mut config, backend) = fixture();
    config.policy.grants = vec![
        grant("group:agents", "view", "service", 0, &["eng"]),
        grant("group:agents", NAMES, "service", 0, &["document-subtree"]),
    ];
    let runtime = BrokerRuntime::new(config.clone()).await.unwrap();
    let root = container_point("document", 1);
    let conditional = check(&runtime, &backend, "view", root, None, false).await;
    assert!(conditional.is_empty());
    // Even if the provider volunteers ancestry, the final check and preview
    // are tied to the requested level.
    check(&runtime, &backend, "view", point(1, 10), None, false).await;
    assert_eq!(
        backend.state.lock().unwrap().requested_level,
        Some(ContainmentEvidenceLevel::ContainerOnly)
    );
    let ceiling = limited_read(&["folder-a"]);
    check(
        &runtime,
        &backend,
        "view",
        point(1, 10),
        Some(&ceiling),
        true,
    )
    .await;
    assert_eq!(
        backend.state.lock().unwrap().requested_level,
        Some(ContainmentEvidenceLevel::CompleteLineage)
    );
    config.policy.grants[0].resources = selection(&["folder-a"], &[]);
    let runtime = BrokerRuntime::new(config).await.unwrap();
    check(&runtime, &backend, "view", point(1, 10), None, true).await;
    check(&runtime, &backend, "view", point(2, 10), None, false).await;
}

#[tokio::test]
async fn possible_competitor_must_outrank_or_tie_the_best_definite_grant() {
    for (mode, priority, expected) in [
        ("service", 1, true),
        ("per_user", -1, true),
        ("per_user", 0, false),
        ("per_user", 1, false),
    ] {
        let (mut config, backend) = fixture();
        config.policy.grants = vec![
            grant("group:agents", "view", "service", 0, &["eng"]),
            grant("group:agents", NAMES, "service", 0, &["eng"]),
            grant("group:other", NAMES, mode, priority, &["folder-a"]),
        ];
        let runtime = BrokerRuntime::new(config).await.unwrap();
        let preview = check(
            &runtime,
            &backend,
            "view",
            container_point("document", 2),
            None,
            expected,
        )
        .await;
        assert_eq!(preview.is_empty(), !expected);
        // Complete lineage rules out this competitor, even when higher.
        let ceiling = limited_read(&["folder-b"]);
        check(
            &runtime,
            &backend,
            "view",
            point(2, 20),
            Some(&ceiling),
            true,
        )
        .await;
    }
}

#[tokio::test]
async fn unknown_exclusions_are_local_and_competitors_can_be_ruled_out_by_known_exclusions() {
    let (mut config, backend) = fixture();
    config.policy.resource_groups = vec![
        ResourceGroupDefinition {
            id: "without-tree".into(),
            name: "Without tree".into(),
            included_resource_ids: vec!["eng".into()],
            excluded_resource_ids: vec!["folder-a".into()],
        },
        ResourceGroupDefinition {
            id: "without-one".into(),
            name: "Without one".into(),
            included_resource_ids: vec!["folder-a".into()],
            excluded_resource_ids: vec!["document-one".into()],
        },
    ];
    let mut filtered = grant("group:agents", NAMES, "service", 2, &[]);
    filtered.resources = selection(&[], &["without-tree"]);
    config.policy.grants = vec![
        grant("group:agents", "view", "service", 0, &["eng"]),
        filtered,
    ];
    let runtime = BrokerRuntime::new(config.clone()).await.unwrap();
    let point = container_point("document", 1);
    assert!(
        check(&runtime, &backend, "view", point.clone(), None, false)
            .await
            .is_empty()
    );
    let mut other = grant("group:other", NAMES, "per_user", 1, &[]);
    other.resources = selection(&[], &["without-one"]);
    config.policy.grants.push(other);
    config
        .policy
        .grants
        .push(grant("group:agents", NAMES, "service", 0, &["eng"]));
    let runtime = BrokerRuntime::new(config).await.unwrap();
    check(&runtime, &backend, "view", point, None, true).await;
    check(
        &runtime,
        &backend,
        "view",
        container_point("document", 2),
        None,
        false,
    )
    .await;
}

#[tokio::test]
async fn independent_domains_do_not_create_actions_or_cross_token_ceilings() {
    let (mut config, backend) = fixture();
    config.policy.grants.push(grant(
        "group:agents",
        NAMES,
        "service",
        0,
        &["document-one", "journal-one"],
    ));
    let dormant = BrokerRuntime::new(config.clone()).await.unwrap();
    assert!(
        dormant
            .agent_token_options_for_identity(&identity())
            .services
            .is_empty()
    );
    assert!(
        dormant
            .service_discovery(&identity(), &context(), SERVICE)
            .await
            .is_none()
    );
    config.policy.grants.extend(
        ["view", "journal.view"]
            .map(|action| grant("group:agents", action, "service", 0, &["eng"])),
    );
    let runtime = BrokerRuntime::new(config).await.unwrap();
    let options = runtime.agent_token_options_for_identity(&identity());
    let service = options
        .services
        .iter()
        .find(|entry| entry.service == SERVICE)
        .unwrap();
    assert!(service.actions.iter().all(|action| action.action != NAMES));
    let [choice] = service.supplemental_permissions.as_slice() else {
        panic!("one permission")
    };
    assert_eq!(choice.permission.id, NAMES);
    assert_eq!(choice.permission.bindings.len(), 2);
    assert_eq!(choice.execution_contexts, [context()]);
    let caller = identity();
    let execution_context = context();
    let discovery = runtime
        .service_discovery(&caller, &execution_context, SERVICE)
        .await
        .unwrap();
    let access = discovery
        .resource_access(&ResourceAccessQuery::default())
        .unwrap();
    assert!(!serde_json::to_string(&access).unwrap().contains(NAMES));
    check(
        &runtime,
        &backend,
        "journal.view",
        container_point("journal", 30),
        None,
        true,
    )
    .await;
    check(
        &runtime,
        &backend,
        "journal.view",
        container_point("journal", 31),
        None,
        false,
    )
    .await;
    let point = container_point("document", 1);
    let ceiling = token(selection(&["eng"], &[]), "view");
    check(
        &runtime,
        &backend,
        "view",
        point.clone(),
        Some(&ceiling),
        false,
    )
    .await;
    let ceiling = limited_read(&["eng"]);
    check(&runtime, &backend, "view", point, Some(&ceiling), true).await;
    check(
        &runtime,
        &backend,
        "view",
        container_point("document", 2),
        Some(&ceiling),
        false,
    )
    .await;
}

#[tokio::test]
async fn three_way_intersection_can_be_empty_despite_pairwise_overlap() {
    let (mut config, _) = fixture();
    config
        .policy
        .resources
        .push(resource("three", content_type(), exact("document", 3)));
    config.policy.grants = vec![
        grant(
            "group:agents",
            "view",
            "service",
            0,
            &["document-one", "document-two"],
        ),
        grant(
            "group:agents",
            NAMES,
            "service",
            0,
            &["document-two", "three"],
        ),
    ];
    let runtime = BrokerRuntime::new(config).await.unwrap();
    let ceiling = limited_read(&["document-one", "three"]);
    let projection = runtime
        .supplemental_access_projection(
            &runtime.policy_snapshot(),
            &identity(),
            &context(),
            SERVICE,
            "view",
            NAMES,
            Some(&ceiling),
            "service",
        )
        .unwrap();
    assert!(projection.is_empty());
}

#[tokio::test]
async fn management_distinguishes_unusable_usable_and_withheld_conditions() {
    use SupplementalAccessState::{AtInvocation, NotUsable};
    let (mut config, _) = fixture();
    config.policy.grants = vec![
        grant("group:agents", "view", "service", 0, &["eng"]),
        grant("group:agents", NAMES, "service", 0, &["document-subtree"]),
    ];
    let runtime = BrokerRuntime::new(config).await.unwrap();
    for (selector, expected) in [
        ("eng", NotUsable),
        ("document-subtree", AtInvocation),
        ("folder-a", AtInvocation),
    ] {
        let preview = runtime
            .preview_agent_token_access(&identity(), &limited_read(&[selector]).caveats)
            .unwrap();
        let [entry] = preview.supplemental_permissions.as_slice() else {
            panic!("{preview:?}")
        };
        assert_eq!(entry.service, SERVICE);
        assert_eq!(entry.permission, NAMES);
        assert_eq!(entry.action, "view");
        assert_eq!(entry.execution_context, context());
        assert_eq!(entry.credential_mode, "service");
        assert_eq!(entry.state, expected);
        assert_eq!(entry.domain, "document");
        assert_eq!(entry.coverage.is_some(), selector != "folder-a");
        if selector == "folder-a" {
            assert!(
                !serde_json::to_string(&preview)
                    .unwrap()
                    .contains(&locator("document", 1))
            );
        }
    }
    let limited = token(selection(&["eng"], &[]), "view");
    let preview = runtime
        .preview_agent_token_access(&identity(), &limited.caveats)
        .unwrap();
    assert!(preview.supplemental_permissions.is_empty());

    let selection = selection(&["eng"], &[]);
    let draft = |actions: &[String]| {
        runtime
            .preview_policy_resources(SERVICE, actions, &[context()], &selection, "service")
            .unwrap()
    };
    let inert = draft(&[NAMES.into()]);
    assert!(inert.access.is_empty() && inert.supplemental_permissions.is_empty());
    let combined = draft(&[NAMES.into(), "view".into()]);
    assert_eq!(combined.access.len(), 1);
    let [entry] = combined.supplemental_permissions.as_slice() else {
        panic!("draft")
    };
    assert_eq!(entry.state, AtInvocation);
    assert_eq!(entry.action, "view");
}

#[tokio::test]
async fn a_space_reader_can_see_conditional_eligibility_without_learning_the_exact_root() {
    let (mut config, _) = fixture();
    config.policy.grants = vec![
        grant("group:agents", "view", "service", 0, &["eng"]),
        grant("group:agents", NAMES, "service", 0, &["document-one"]),
    ];
    let runtime = BrokerRuntime::new(config).await.unwrap();
    let preview = runtime
        .preview_agent_token_access(&identity(), &limited_read(&["eng"]).caveats)
        .unwrap();
    let [entry] = preview.supplemental_permissions.as_slice() else {
        panic!("{preview:?}")
    };
    assert_eq!(entry.state, SupplementalAccessState::AtInvocation);
    assert_eq!(entry.domain, "document");
    assert!(entry.coverage.is_none());
    let wire = serde_json::to_value(&preview).unwrap();
    assert!(wire["supplementalPermissions"][0].get("coverage").is_none());
    assert!(!wire.to_string().contains(&locator("document", 1)));
}

#[tokio::test]
async fn read_only_identity_keeps_explicit_permission_and_respects_its_action_limit() {
    let (mut config, _) = fixture();
    config.policy.grants = ["view", NAMES]
        .map(|action| grant("group:agents", action, "service", 0, &["eng"]))
        .into();
    let runtime = BrokerRuntime::new(config).await.unwrap();
    for (mut ceiling, expected) in [
        (limited_read(&["eng"]), true),
        (token(selection(&["eng"], &[]), "view"), false),
    ] {
        // The attested identity path supplies the read-only ceiling.
        ceiling.caveats.read_only = false;
        let mut request = token_operation("view", &ceiling);
        let source = request.operation.identity.source.as_mut().unwrap();
        source.name = "forwarded_identity".into();
        source.kind = "forwarded_identity".into();
        source.token_id = None;
        source.read_only_access = Some(true);
        let result = runtime.invoke(request, InvokeRequest::new(json!({}))).await;
        assert_eq!(result.envelope.decision, Decision::Allow);
        assert_eq!(result.envelope.result.unwrap()["names"], expected);
    }
}

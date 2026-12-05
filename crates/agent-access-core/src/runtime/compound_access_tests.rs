//! Compound gateway views are the intersection of independently winning modes.
use super::*;

const SERVICE: &str = "gitlab_git";
const PUSH: &str = "repo.push";
const TAG: &str = "repo.tag.create";

fn config() -> BrokerConfig {
    let mut config = base_fake_config();
    let mut gateway = git_gateway_config();
    gateway.credential_modes = vec!["service".into(), "per_user".into()];
    config.gateways.insert(SERVICE.into(), gateway);
    config.credentials.service.insert(
        SERVICE.into(),
        fake_service_credential(format!(
            "file:{}",
            write_temp_secret("synthetic-compound-token").display(),
        )),
    );
    config.credentials.per_user.insert(
        SERVICE.into(),
        fake_per_user_credential(write_temp_secret(r#"{"credentials":[]}"#).to_str().unwrap()),
    );
    config.policy.grants.clear();
    config
        .policy
        .resource_groups
        .push(crate::ResourceGroupDefinition {
            id: "sip-except-service".into(),
            name: "Public SIP".into(),
            included_resource_ids: vec!["repository-namespace-sip".into()],
            excluded_resource_ids: vec!["repository-sip-service".into()],
        });
    config
}

fn grant(action: &str, mode: &str, ids: &[&str], priority: i32) -> PolicyGrantConfig {
    PolicyGrantConfig {
        subjects: vec!["group:agents".into()],
        service: SERVICE.into(),
        actions: vec![action.into()],
        resources: resource_selection(ids),
        execution_contexts: None,
        credential_mode: mode.into(),
        priority: Some(priority),
    }
}

fn caveats(
    actions: Option<&[&str]>,
    resources: Option<ResourceSelection>,
    read_only: bool,
) -> AgentInvokeTokenCaveats {
    AgentInvokeTokenCaveats {
        read_only,
        allowed_services: None,
        allowed_execution_contexts: None,
        service_restrictions: actions.map(|actions| {
            BTreeMap::from([(
                SERVICE.into(),
                crate::AgentTokenServiceRestriction {
                    actions: actions.iter().map(|action| (*action).into()).collect(),
                    resources,
                },
            )])
        }),
    }
}

fn view(runtime: &BrokerRuntime, token: &AgentInvokeTokenCaveats) -> Value {
    serde_json::to_value(
        runtime
            .preview_agent_token_access(&agent_one_identity(), token)
            .unwrap(),
    )
    .unwrap()
}

fn tag_entry(value: &Value) -> Option<&Value> {
    value["access"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["action"] == TAG)
}

#[test]
fn compound_access_keeps_options_constituent_and_previews_combined() {
    let mut config = config();
    config.policy.grants = vec![
        grant(
            PUSH,
            "service",
            &["repository-sip-service", "repository-sip-tool"],
            0,
        ),
        grant(TAG, "service", &["repository-sip-service"], 0),
    ];
    let runtime = BrokerRuntime::new(config).unwrap();
    let identity = agent_one_identity();
    let options = runtime.agent_token_options_for_identity(&identity);
    let service = options
        .services
        .iter()
        .find(|service| service.service == SERVICE)
        .unwrap();
    let tag = service
        .actions
        .iter()
        .find(|action| action.action == TAG)
        .unwrap();
    assert_eq!(tag.supplemental_to.as_deref(), Some(PUSH));
    let only_tag = caveats(Some(&[TAG]), None, false);
    assert!(tag_entry(&view(&runtime, &only_tag)).is_none());
    assert!(tag_entry(&view(&runtime, &caveats(Some(&[PUSH]), None, false))).is_none());
    let both = view(&runtime, &caveats(Some(&[PUSH, TAG]), None, false));
    let tag = tag_entry(&both).unwrap();
    assert_eq!(tag["supplementalTo"], PUSH);
    assert_eq!(tag["projectionStatus"], "complete");
    assert_eq!(
        tag["clauses"],
        json!([{"included":[{"kind":"exact","value":"sip/service"}],"excluded":[]}])
    );
    assert!(tag_entry(&view(&runtime, &caveats(None, None, true))).is_none());
    let tag_preview = runtime
        .preview_policy_resources(
            SERVICE,
            &[TAG.into()],
            &[default_execution_context()],
            &resource_selection(&["repository-sip-service"]),
            "service",
        )
        .unwrap();
    let preview = serde_json::to_value(tag_preview).unwrap();
    assert_eq!(preview["access"][0]["supplementalTo"], PUSH);
    assert!(preview["access"][0].get("projectionStatus").is_none());
    let page = runtime
        .service_discovery(&identity, &default_execution_context(), SERVICE)
        .unwrap()
        .resource_access(&ResourceAccessQuery {
            action: Some(TAG.into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(page.registered_resources.items.len(), 1);
    assert_eq!(page.registered_resources.items[0].value, "sip/service");
    let wire = serde_json::to_value(&page).unwrap();
    assert_eq!(wire["access"][0]["projectionStatus"], "complete");
    assert_eq!(wire["access"][0]["supplementalTo"], PUSH);
    assert_eq!(
        serde_json::from_value::<ResourceAccessDescription>(wire.clone()).unwrap(),
        page
    );
    let mut malformed = wire;
    malformed["access"][0]["reasonCode"] = json!("resource_access_too_complex");
    assert!(serde_json::from_value::<ResourceAccessDescription>(malformed).is_err());
    assert!(serde_json::from_value::<EffectiveAccessPreview>(both).is_ok());
}

#[test]
fn tag_only_setup_options_do_not_claim_effective_access_or_require_push_selection() {
    let mut config = config();
    config.policy.grants = vec![grant(TAG, "service", &["repository-sip-service"], 0)];
    let runtime = BrokerRuntime::new(config).unwrap();
    let identity = agent_one_identity();
    let options = runtime.agent_token_options_for_identity(&identity);
    let service = options
        .services
        .iter()
        .find(|service| service.service == SERVICE)
        .unwrap();
    assert_eq!(service.actions.len(), 1);
    assert_eq!(service.actions[0].action, TAG);
    assert!(!service.actions[0].scalar_access().unwrap()[&default_execution_context()].is_empty());
    assert!(tag_entry(&view(&runtime, &caveats(None, None, false))).is_none());
    assert!(
        runtime
            .visible_services_for_management(&identity)
            .iter()
            .any(|service| service.service == SERVICE
                && service.actions.iter().any(|action| action.action == TAG))
    );
    let page = runtime
        .service_discovery(&identity, &default_execution_context(), SERVICE)
        .unwrap()
        .resource_access(&ResourceAccessQuery::default())
        .unwrap();
    assert!(page.access.is_empty());
}

fn variants(action: &str) -> Vec<Vec<PolicyGrantConfig>> {
    let mut variants = vec![vec![]];
    for mode in ["service", "per_user"] {
        for id in [
            "repository-sip-service",
            "repository-namespace-sip",
            "repository-all",
        ] {
            variants.push(vec![grant(action, mode, &[id], 0)]);
        }
        let mut excluded = grant(action, mode, &[], 0);
        excluded
            .resources
            .resource_group_ids
            .push("sip-except-service".into());
        variants.push(vec![excluded]);
        for priority in [-1, 0, 1] {
            variants.push(vec![
                grant(action, mode, &["repository-all"], 0),
                grant(
                    action,
                    if mode == "service" {
                        "per_user"
                    } else {
                        "service"
                    },
                    &["repository-sip-service"],
                    priority,
                ),
            ]);
        }
        let mut principal = grant(action, mode, &["repository-sip-service"], -10);
        principal.subjects = vec!["user:agent-one".into()];
        variants.push(vec![
            grant(
                action,
                if mode == "service" {
                    "per_user"
                } else {
                    "service"
                },
                &["repository-all"],
                10,
            ),
            principal,
        ]);
    }
    variants
}

#[test]
fn compound_projection_matches_independent_policy_for_finite_rank_mode_ceiling_matrix() {
    let base = config();
    let runtime = BrokerRuntime::new(base.clone()).unwrap();
    let identity = agent_one_identity();
    let context = default_execution_context();
    let tokens = [
        caveats(None, None, false),
        caveats(Some(&[PUSH]), None, false),
        caveats(Some(&[TAG]), None, false),
        caveats(
            Some(&[PUSH, TAG]),
            Some(resource_selection(&["repository-sip-service"])),
            false,
        ),
        caveats(
            Some(&[PUSH, TAG]),
            Some(ResourceSelection {
                resource_ids: vec![],
                resource_group_ids: vec!["sip-except-service".into()],
            }),
            false,
        ),
        caveats(None, None, true),
    ];
    let mut checked = 0;
    for push in variants(PUSH) {
        for tag in variants(TAG) {
            let mut config = base.clone();
            config.policy.grants = push.iter().chain(&tag).cloned().collect();
            let snapshot = PolicySnapshot::from_config(&config, 7);
            for caveats in &tokens {
                let token = ParsedAgentInvokeTokenCaveats {
                    token_id: None,
                    caveats: caveats.clone(),
                    read_only_access: false,
                    application_key: false,
                };
                let projected = runtime
                    .compound_resource_clauses(
                        &snapshot,
                        &identity,
                        &context,
                        SERVICE,
                        TAG,
                        Some(&token),
                        |_| true,
                    )
                    .unwrap();
                for target in ["sip/service", "sip/tool", "other/tool"] {
                    let scopes = BTreeMap::from([("repository".into(), vec![target.into()])]);
                    let selected = |action| {
                        runtime
                            .enforce_agent_invoke_token_caveats_with(
                                Some(&token),
                                SERVICE,
                                action,
                                &context,
                            )
                            .ok()?;
                        runtime
                            .enforce_agent_invoke_token_resource_caveats_with(
                                &snapshot,
                                &context,
                                Some(&token),
                                SERVICE,
                                action,
                                &scopes,
                            )
                            .ok()?;
                        runtime
                            .select_policy(&snapshot, &identity, &context, SERVICE, action, &scopes)
                            .ok()
                    };
                    let admitted = selected(PUSH)
                        .zip(selected(TAG))
                        .is_some_and(|(push, tag)| push.credential_mode == tag.credential_mode);
                    assert_eq!(
                        projected.iter().any(|clause| clause.matches(target)),
                        admitted,
                        "push={push:?} tag={tag:?} target={target} caveats={caveats:?}"
                    );
                    checked += 1;
                }
            }
        }
    }
    assert_eq!(checked, 5_202);
}

#[test]
fn compound_projection_complexity_is_unknown_and_never_partial() {
    let mut config = config();
    let mut ids = Vec::new();
    for index in 0..256 {
        let id = format!("large-{index}");
        ids.push(id.clone());
        config.policy.resources.push(ResourceDefinition {
            id,
            display_name: None,
            browser_url: None,
            resource_type: agent_access_provider::GIT_REPOSITORY_RESOURCE.id().clone(),
            selector: ResourceSelector::Exact {
                value: format!("large/project-{index}"),
            },
            allowed_execution_contexts: vec![DEFAULT_EXECUTION_CONTEXT.into()],
            enabled: true,
        });
    }
    let ids = ids.iter().map(String::as_str).collect::<Vec<_>>();
    config.policy.grants = vec![
        grant(PUSH, "service", &ids, 0),
        grant(TAG, "service", &ids, 0),
    ];
    let runtime = BrokerRuntime::new(config).unwrap();
    let start = std::time::Instant::now();
    let preview = view(&runtime, &caveats(None, None, false));
    let tag = tag_entry(&preview).unwrap();
    assert_eq!(tag["projectionStatus"], "too_complex");
    assert_eq!(tag["reasonCode"], "resource_access_too_complex");
    assert!(tag.get("clauses").is_none());
    let identity = agent_one_identity();
    let context = default_execution_context();
    let page = runtime
        .service_discovery(&identity, &context, SERVICE)
        .unwrap()
        .resource_access(&ResourceAccessQuery {
            action: Some(TAG.into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(page.access.len(), 1);
    assert!(page.access[0].coverage().is_none());
    assert!(page.registered_resources.items.is_empty());
    let wire = serde_json::to_value(&page).unwrap();
    assert_eq!(wire["access"][0]["projectionStatus"], "too_complex");
    assert!(wire["access"][0].get("coverage").is_none());
    assert_eq!(
        serde_json::from_value::<ResourceAccessDescription>(wire.clone()).unwrap(),
        page
    );
    let mut malformed = wire;
    malformed["access"][0]["coverage"] = json!([]);
    assert!(serde_json::from_value::<ResourceAccessDescription>(malformed).is_err());
    assert!(serde_json::from_value::<EffectiveAccessPreview>(preview).is_ok());
    let options = runtime.agent_token_options_for_identity(&identity);
    assert_eq!(
        options
            .services
            .iter()
            .find(|service| service.service == SERVICE)
            .unwrap()
            .actions
            .len(),
        2
    );
    eprintln!(
        "compound 256-selector exhaustion, both effective and resource-access views: {:?}",
        start.elapsed()
    );
}

#[test]
fn compound_usable_access_requires_the_one_selected_credential_while_setup_stays_available() {
    let mut config = config();
    config.policy.grants = vec![
        grant(PUSH, "per_user", &["repository-sip-service"], 0),
        grant(TAG, "per_user", &["repository-sip-service"], 0),
    ];
    let runtime = BrokerRuntime::new(config).unwrap();
    let identity = agent_one_identity();
    assert!(tag_entry(&view(&runtime, &caveats(None, None, false))).is_some());
    let options = runtime.agent_token_options_for_identity(&identity);
    assert_eq!(
        options
            .services
            .iter()
            .find(|service| service.service == SERVICE)
            .unwrap()
            .actions
            .len(),
        2
    );
    let context = default_execution_context();
    let page = runtime
        .service_discovery(&identity, &context, SERVICE)
        .unwrap()
        .resource_access(&ResourceAccessQuery::default())
        .unwrap();
    assert!(page.access.is_empty());
    assert!(page.registered_resources.items.is_empty());
    assert_eq!(page.availability.state, AvailabilityState::Unavailable);
}

#[test]
fn compound_projection_retains_disabled_exclusions_and_context_ineligible_boundaries() {
    let mut config = config();
    config.policy.grants = vec![
        grant(PUSH, "service", &["repository-namespace-sip"], 0),
        grant(TAG, "service", &[], 0),
    ];
    config.policy.grants[1].resources.resource_group_ids = vec!["sip-except-service".into()];
    config
        .policy
        .resources
        .iter_mut()
        .find(|resource| resource.id == "repository-sip-service")
        .unwrap()
        .enabled = false;
    let runtime = BrokerRuntime::new(config.clone()).unwrap();
    let snapshot = runtime.policy_snapshot();
    let identity = agent_one_identity();
    let context = default_execution_context();
    let projected = runtime
        .compound_resource_clauses(&snapshot, &identity, &context, SERVICE, TAG, None, |_| true)
        .unwrap();
    assert!(!projected.iter().any(|clause| clause.matches("sip/service")));
    assert!(projected.iter().any(|clause| clause.matches("sip/tool")));
    config
        .policy
        .resources
        .iter_mut()
        .find(|resource| resource.id == "repository-namespace-sip")
        .unwrap()
        .allowed_execution_contexts = vec!["another-context".into()];
    let snapshot = PolicySnapshot::from_config(&config, 8);
    assert!(
        runtime
            .compound_resource_clauses(&snapshot, &identity, &context, SERVICE, TAG, None, |_| true)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn compound_effective_visibility_uses_singletons_after_union_of_precedence_blockers() {
    let mut config = config();
    config.policy.grants = vec![
        grant(
            PUSH,
            "service",
            &["repository-sip-service", "repository-sip-tool"],
            0,
        ),
        grant(PUSH, "per_user", &["repository-sip-service"], 1),
        grant(PUSH, "per_user", &["repository-sip-tool"], 1),
        grant(
            TAG,
            "service",
            &["repository-sip-service", "repository-sip-tool"],
            0,
        ),
    ];
    let runtime = BrokerRuntime::new(config).unwrap();
    assert!(tag_entry(&view(&runtime, &caveats(None, None, false))).is_none());
    let identity = agent_one_identity();
    let context = default_execution_context();
    let page = runtime
        .service_discovery(&identity, &context, SERVICE)
        .unwrap()
        .resource_access(&ResourceAccessQuery::default())
        .unwrap();
    assert!(page.access.iter().all(|entry| entry.action() != TAG));
}

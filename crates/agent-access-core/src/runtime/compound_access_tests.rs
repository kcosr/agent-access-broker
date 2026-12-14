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

#[tokio::test]
async fn compound_access_keeps_options_constituent_and_previews_combined() {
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
    let runtime = BrokerRuntime::new(config).await.unwrap();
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
        .await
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

#[tokio::test]
async fn tag_only_setup_options_do_not_claim_effective_access_or_require_push_selection() {
    let mut config = config();
    config.policy.grants = vec![grant(TAG, "service", &["repository-sip-service"], 0)];
    let runtime = BrokerRuntime::new(config).await.unwrap();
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
        .await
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

#[tokio::test]
async fn compound_projection_matches_independent_policy_for_finite_rank_mode_ceiling_matrix() {
    let base = config();
    let runtime = BrokerRuntime::new(base.clone()).await.unwrap();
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

#[tokio::test]
async fn compound_projection_complexity_is_unknown_and_never_partial() {
    let mut config = config();
    let mut ids = Vec::new();
    for index in 0..96 {
        let id = format!("large-{index}");
        ids.push(id.clone());
        config.policy.resources.push(ResourceDefinition {
            id,
            display_name: None,
            browser_url: None,
            resource_type: agent_access_provider::GIT_REPOSITORY_RESOURCE.id().clone(),
            selector: ResourceSelector::Namespace {
                value: format!("large/group-{index}"),
            },
            allowed_execution_contexts: vec![DEFAULT_EXECUTION_CONTEXT.into()],
            enabled: true,
        });
    }
    let ids = ids.iter().map(String::as_str).collect::<Vec<_>>();
    // Distinct symbolic boundaries require the bounded generic cross product;
    // unlike exact singletons, they cannot use the exact-set union/merge path.
    config.policy.grants = ids
        .iter()
        .flat_map(|id| {
            [
                grant(PUSH, "service", &[id], 0),
                grant(TAG, "service", &[id], 0),
            ]
        })
        .collect();
    let runtime = BrokerRuntime::new(config).await.unwrap();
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
        .await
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
        "compound 96-by-96 namespace exhaustion, both effective and resource-access views: {:?}",
        start.elapsed()
    );
}

#[tokio::test]
async fn compound_usable_access_requires_the_one_selected_credential_while_setup_stays_available() {
    let mut config = config();
    config.policy.grants = vec![
        grant(PUSH, "per_user", &["repository-sip-service"], 0),
        grant(TAG, "per_user", &["repository-sip-service"], 0),
    ];
    let runtime = BrokerRuntime::new(config).await.unwrap();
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
        .await
        .unwrap()
        .resource_access(&ResourceAccessQuery::default())
        .unwrap();
    assert!(page.access.is_empty());
    assert!(page.registered_resources.items.is_empty());
    assert_eq!(page.availability.state, AvailabilityState::Unavailable);
}

#[tokio::test]
async fn compound_projection_retains_disabled_exclusions_and_context_ineligible_boundaries() {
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
    let runtime = BrokerRuntime::new(config.clone()).await.unwrap();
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

#[tokio::test]
async fn compound_effective_visibility_uses_singletons_after_union_of_precedence_blockers() {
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
    let runtime = BrokerRuntime::new(config).await.unwrap();
    assert!(tag_entry(&view(&runtime, &caveats(None, None, false))).is_none());
    let identity = agent_one_identity();
    let context = default_execution_context();
    let page = runtime
        .service_discovery(&identity, &context, SERVICE)
        .await
        .unwrap()
        .resource_access(&ResourceAccessQuery::default())
        .unwrap();
    assert!(page.access.iter().all(|entry| entry.action() != TAG));
}

#[tokio::test]
async fn compound_resource_coverage_never_names_an_exclusion_from_a_competing_mode() {
    let mut config = config();
    let mut competitor = grant(PUSH, "per_user", &[], 1);
    competitor.resources.resource_group_ids = vec!["sip-except-service".into()];
    config.policy.grants = vec![
        grant(PUSH, "service", &["repository-all"], 0),
        competitor,
        grant(TAG, "service", &["repository-all"], 0),
    ];
    config
        .policy
        .resources
        .iter_mut()
        .find(|resource| resource.id == "repository-sip-service")
        .unwrap()
        .enabled = false;
    let runtime = BrokerRuntime::new(config).await.unwrap();
    let identity = agent_one_identity();
    let context = default_execution_context();
    let discovery = runtime
        .service_discovery(&identity, &context, SERVICE)
        .await
        .unwrap();
    for action in [PUSH, TAG] {
        let page = discovery
            .resource_access(&ResourceAccessQuery {
                action: Some(action.into()),
                ..Default::default()
            })
            .unwrap();
        let coverage = page.access[0].coverage().unwrap();
        assert_eq!(coverage.len(), 1);
        assert_eq!(coverage[0].selector, ResourceSelector::All);
        assert!(coverage[0].restricted);
        assert!(
            !serde_json::to_string(&page)
                .unwrap()
                .contains("sip/service"),
            "a disabled exclusion identity must not become positive disclosure"
        );
    }
    // The hidden identity is nevertheless reachable by the lower service grant;
    // disclosure filtering does not change actual authority.
    let snapshot = runtime.policy_snapshot();
    let reach = runtime
        .compound_resource_clauses(&snapshot, &identity, &context, SERVICE, TAG, None, |_| true)
        .unwrap();
    assert!(reach.iter().any(|clause| clause.matches("sip/service")));
}

#[tokio::test]
async fn compound_resource_coverage_omits_exact_entries_contained_by_unrestricted_namespace() {
    let mut config = config();
    config.policy.grants = vec![
        grant(PUSH, "service", &["repository-all"], 0),
        grant(TAG, "service", &["repository-namespace-sip"], 0),
        grant(TAG, "service", &["repository-sip-service"], 0),
    ];
    let runtime = BrokerRuntime::new(config).await.unwrap();
    let identity = agent_one_identity();
    let context = default_execution_context();
    let page = runtime
        .service_discovery(&identity, &context, SERVICE)
        .await
        .unwrap()
        .resource_access(&ResourceAccessQuery {
            action: Some(TAG.into()),
            ..Default::default()
        })
        .unwrap();
    let coverage = page.access[0].coverage().unwrap();
    assert_eq!(coverage.len(), 1);
    assert_eq!(
        coverage[0].selector,
        ResourceSelector::Namespace {
            value: "sip".into()
        }
    );
    assert!(!coverage[0].restricted);
    assert!(
        page.registered_resources
            .items
            .iter()
            .any(|entry| entry.value == "sip/service")
    );
}

#[tokio::test]
async fn compound_coverage_completes_for_512_repositories_in_group_and_individual_grants() {
    for individual_grants in [false, true] {
        let mut config = config();
        let mut ids = Vec::new();
        for index in 0..512 {
            let id = format!("scale-{index:04}");
            ids.push(id.clone());
            config.policy.resources.push(ResourceDefinition {
                id,
                display_name: None,
                browser_url: None,
                resource_type: agent_access_provider::GIT_REPOSITORY_RESOURCE.id().clone(),
                selector: ResourceSelector::Exact {
                    value: format!("scale/project-{index:04}"),
                },
                allowed_execution_contexts: vec![DEFAULT_EXECUTION_CONTEXT.into()],
                enabled: true,
            });
        }
        if individual_grants {
            config.policy.grants = ids
                .iter()
                .flat_map(|id| {
                    [
                        grant(PUSH, "service", &[id], 0),
                        grant(TAG, "service", &[id], 0),
                    ]
                })
                .collect();
        } else {
            config
                .policy
                .resource_groups
                .push(crate::ResourceGroupDefinition {
                    id: "all-scale-repositories".into(),
                    name: "Scale repositories".into(),
                    included_resource_ids: ids,
                    excluded_resource_ids: Vec::new(),
                });
            config.policy.grants = [PUSH, TAG]
                .iter()
                .map(|action| {
                    let mut grant = grant(action, "service", &[], 0);
                    grant.resources.resource_group_ids = vec!["all-scale-repositories".into()];
                    grant
                })
                .collect();
        }
        let runtime = BrokerRuntime::new(config).await.unwrap();
        let identity = agent_one_identity();
        let context = default_execution_context();
        let start = std::time::Instant::now();
        let preview = runtime
            .preview_agent_token_access(&identity, &caveats(None, None, false))
            .unwrap();
        let tag = preview
            .access
            .iter()
            .find(|entry| entry.action == TAG)
            .unwrap();
        let clauses = tag.clauses().expect("exact coverage must complete");
        for index in 0..512 {
            assert!(
                clauses
                    .iter()
                    .any(|clause| clause.matches(&format!("scale/project-{index:04}")))
            );
        }
        let preview_elapsed = start.elapsed();
        let start = std::time::Instant::now();
        let page = runtime
            .service_discovery(&identity, &context, SERVICE)
            .await
            .unwrap()
            .resource_access(&ResourceAccessQuery {
                action: Some(TAG.into()),
                ..Default::default()
            })
            .unwrap();
        let coverage = page.access[0]
            .coverage()
            .expect("exact disclosure must complete");
        assert_eq!(coverage.len(), 512);
        assert!(coverage.iter().all(|entry| !entry.restricted));
        assert_eq!(
            serde_json::to_value(&page).unwrap()["access"][0]["projectionStatus"],
            "complete"
        );
        eprintln!(
            "compound 512 repositories, individual_grants={individual_grants}: preview={preview_elapsed:?}, resource_access={:?}",
            start.elapsed()
        );
    }
}

fn independent_projection_grants(count: usize, namespaces: bool) -> BrokerConfig {
    let mut config = config();
    for index in 0..count {
        let id = format!("independent-{index:03}");
        let value = format!("independent/team-{index:03}");
        config.policy.resources.push(ResourceDefinition {
            id: id.clone(),
            display_name: None,
            browser_url: None,
            resource_type: agent_access_provider::GIT_REPOSITORY_RESOURCE.id().clone(),
            selector: if namespaces {
                ResourceSelector::Namespace { value }
            } else {
                ResourceSelector::Exact {
                    value: format!("{value}/project"),
                }
            },
            allowed_execution_contexts: vec![DEFAULT_EXECUTION_CONTEXT.into()],
            enabled: true,
        });
        config.policy.grants.push(grant(PUSH, "service", &[&id], 0));
    }
    config
        .policy
        .grants
        .push(grant(TAG, "service", &["repository-all"], 0));
    config
}

#[tokio::test]
async fn compound_namespace_preview_completes_without_resource_disclosure_work() {
    for count in [128, 64] {
        let runtime = BrokerRuntime::new(independent_projection_grants(count, true))
            .await
            .unwrap();
        let identity = agent_one_identity();
        let context = default_execution_context();
        let preview = runtime
            .preview_agent_token_access(&identity, &caveats(None, None, false))
            .unwrap();
        let clauses = preview
            .access
            .iter()
            .find(|entry| entry.action == TAG)
            .unwrap()
            .clauses()
            .expect("independent namespace preview must complete");
        assert_eq!(clauses.len(), count);
        for index in 0..count {
            assert!(
                clauses.iter().any(|clause| {
                    clause.matches(&format!("independent/team-{index:03}/project"))
                })
            );
        }
        assert!(
            !clauses
                .iter()
                .any(|clause| clause.matches("outside/project"))
        );
        let page = runtime
            .service_discovery(&identity, &context, SERVICE)
            .await
            .unwrap()
            .resource_access(&ResourceAccessQuery {
                action: Some(TAG.into()),
                ..Default::default()
            })
            .unwrap();
        if count == 64 {
            let coverage = page.access[0].coverage().unwrap();
            assert_eq!(coverage.len(), count);
            assert!(coverage.iter().all(|entry| !entry.restricted));
        } else {
            // Broad disclosure separately proves complete coverage by subtracting
            // reach boundaries. Its unchanged pair budget may still be exhausted.
            let wire = serde_json::to_value(&page).unwrap();
            assert_eq!(wire["access"][0]["projectionStatus"], "too_complex");
            assert!(wire["access"][0].get("coverage").is_none());
            assert!(page.registered_resources.items.is_empty());
        }
    }
}

#[tokio::test]
async fn compound_exact_views_complete_with_a_higher_band_competitor() {
    let mut config = independent_projection_grants(96, false);
    for grant in config
        .policy
        .grants
        .iter_mut()
        .filter(|grant| grant.actions == [PUSH])
    {
        grant
            .resources
            .resource_ids
            .push("repository-sip-service".into());
    }
    config
        .policy
        .grants
        .push(grant(PUSH, "per_user", &["repository-sip-service"], 1));
    let runtime = BrokerRuntime::new(config).await.unwrap();
    let identity = agent_one_identity();
    let context = default_execution_context();
    let preview = runtime
        .preview_agent_token_access(&identity, &caveats(None, None, false))
        .unwrap();
    let clauses = preview
        .access
        .iter()
        .find(|entry| entry.action == TAG)
        .unwrap()
        .clauses()
        .expect("independent exact preview must complete with precedence blockers");
    for index in 0..96 {
        assert!(
            clauses
                .iter()
                .any(|clause| { clause.matches(&format!("independent/team-{index:03}/project")) })
        );
    }
    assert!(!clauses.iter().any(|clause| clause.matches("sip/service")));
    let page = runtime
        .service_discovery(&identity, &context, SERVICE)
        .await
        .unwrap()
        .resource_access(&ResourceAccessQuery {
            action: Some(TAG.into()),
            limit: Some(100),
            ..Default::default()
        })
        .unwrap();
    let coverage = page.access[0]
        .coverage()
        .expect("independent exact disclosure must complete with precedence blockers");
    assert_eq!(coverage.len(), 96);
    assert!(coverage.iter().all(|entry| !entry.restricted));
    assert!(coverage.iter().all(|entry| {
        entry.selector
            != (ResourceSelector::Exact {
                value: "sip/service".into(),
            })
    }));
    assert_eq!(page.registered_resources.items.len(), 96);
    assert!(
        page.registered_resources
            .items
            .iter()
            .all(|entry| entry.value != "sip/service")
    );
}

#[tokio::test]
async fn compound_disclosure_candidates_cannot_borrow_reach_from_a_different_mode() {
    let mut config = config();
    configure_lookup_trace_per_user_for_service(&mut config, SERVICE, "synthetic-mode-token");
    config
        .policy
        .resource_groups
        .push(crate::ResourceGroupDefinition {
            id: "sip-except-tool".into(),
            name: "SIP except tool".into(),
            included_resource_ids: vec!["repository-namespace-sip".into()],
            excluded_resource_ids: vec!["repository-sip-tool".into()],
        });
    config.policy.grants = [PUSH, TAG]
        .iter()
        .map(|action| {
            let mut grant = grant(action, "service", &[], 1);
            grant.resources.resource_group_ids = vec!["sip-except-tool".into()];
            grant
        })
        .collect();
    config.policy.grants.extend([
        grant(
            PUSH,
            "per_user",
            &["repository-sip-service", "repository-other-tool"],
            0,
        ),
        grant(
            TAG,
            "per_user",
            &["repository-sip-service", "repository-target-service"],
            0,
        ),
    ]);
    let runtime = BrokerRuntime::new(config).await.unwrap();
    let identity = agent_one_identity();
    let context = default_execution_context();
    let page = runtime
        .service_discovery(&identity, &context, SERVICE)
        .await
        .unwrap()
        .resource_access(&ResourceAccessQuery {
            action: Some(TAG.into()),
            ..Default::default()
        })
        .unwrap();
    let coverage = page.access[0].coverage().unwrap();
    assert_eq!(coverage.len(), 1);
    assert_eq!(
        coverage[0].selector,
        ResourceSelector::Namespace {
            value: "sip".into()
        }
    );
    assert!(coverage[0].restricted);
    // The personal constituents independently reach other/tool and target/service;
    // their common authored exact selector is blocked under that mode.
    let snapshot = runtime.policy_snapshot();
    assert!(
        runtime
            .compound_resource_clauses(&snapshot, &identity, &context, SERVICE, TAG, None, |mode| {
                mode == "per_user"
            })
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn compound_disclosure_uses_only_ready_modes_and_proves_restriction_over_their_union() {
    for personal_ready in [false, true] {
        let mut config = config();
        if personal_ready {
            configure_lookup_trace_per_user_for_service(
                &mut config,
                SERVICE,
                "synthetic-ready-token",
            );
        }
        config
            .policy
            .resource_groups
            .push(crate::ResourceGroupDefinition {
                id: "all-except-tool".into(),
                name: "Repositories except tool".into(),
                included_resource_ids: vec!["repository-all".into()],
                excluded_resource_ids: vec!["repository-sip-tool".into()],
            });
        config.policy.grants = [PUSH, TAG]
            .iter()
            .flat_map(|action| {
                let mut shared = grant(action, "service", &[], 1);
                shared.resources.resource_group_ids = vec!["all-except-tool".into()];
                [
                    shared,
                    grant(action, "per_user", &["repository-namespace-sip"], 0),
                ]
            })
            .collect();
        let runtime = BrokerRuntime::new(config).await.unwrap();
        let identity = agent_one_identity();
        let context = default_execution_context();
        let page = runtime
            .service_discovery(&identity, &context, SERVICE)
            .await
            .unwrap()
            .resource_access(&ResourceAccessQuery {
                action: Some(TAG.into()),
                ..Default::default()
            })
            .unwrap();
        let coverage = page.access[0].coverage().unwrap();
        assert_eq!(
            coverage.len(),
            1,
            "unavailable personal namespace must not lend a label"
        );
        assert_eq!(coverage[0].selector, ResourceSelector::All);
        assert_eq!(
            coverage[0].restricted, !personal_ready,
            "a ready personal mode fills the shared mode's hole"
        );
    }
}

async fn tag_resource_access(runtime: &BrokerRuntime) -> ResourceAccessDescription {
    let identity = agent_one_identity();
    let context = default_execution_context();
    runtime
        .service_discovery(&identity, &context, SERVICE)
        .await
        .unwrap()
        .resource_access(&ResourceAccessQuery {
            action: Some(TAG.into()),
            ..Default::default()
        })
        .unwrap()
}

async fn assert_unready_compound_mode_preserves_ready_budget(unready_mode: &str) {
    let mut config = config();
    let ready_mode = if unready_mode == "service" {
        configure_lookup_trace_per_user_for_service(&mut config, SERVICE, "synthetic-ready-token");
        "per_user"
    } else {
        "service"
    };
    let shared_secret = write_temp_secret("synthetic-shared-token");
    config.credentials.service.insert(
        SERVICE.into(),
        fake_service_credential(format!("file:{}", shared_secret.display())),
    );
    let ready_resource = if ready_mode == "service" {
        "repository-namespace-sip"
    } else {
        "repository-sip-service"
    };
    config.policy.grants = [PUSH, TAG]
        .iter()
        .map(|action| grant(action, ready_mode, &[ready_resource], 0))
        .collect();
    for index in 0..96 {
        let id = format!("unready-{index:03}");
        config.policy.resources.push(ResourceDefinition {
            id: id.clone(),
            display_name: None,
            browser_url: None,
            resource_type: agent_access_provider::GIT_REPOSITORY_RESOURCE.id().clone(),
            selector: ResourceSelector::Namespace {
                value: format!("unready/team-{index:03}"),
            },
            allowed_execution_contexts: vec![DEFAULT_EXECUTION_CONTEXT.into()],
            enabled: true,
        });
        config.policy.grants.extend([
            grant(PUSH, unready_mode, &[&id], 0),
            grant(TAG, unready_mode, &[&id], 0),
        ]);
    }
    let runtime = BrokerRuntime::new(config).await.unwrap();
    if unready_mode == "service" {
        // Keep the configured mode eligible while making its material unavailable.
        std::fs::remove_file(shared_secret).unwrap();
    }
    let identity = agent_one_identity();
    let context = default_execution_context();
    assert!(
        runtime
            .compound_resource_clauses(
                &runtime.policy_snapshot(),
                &identity,
                &context,
                SERVICE,
                TAG,
                None,
                |mode| mode == unready_mode,
            )
            .is_err(),
        "the unavailable mode must actually exhaust its projection budget"
    );
    let page = tag_resource_access(&runtime).await;
    assert_eq!(page.availability.state, AvailabilityState::Partial);
    assert!(
        page.availability
            .requirements
            .iter()
            .any(|r| r.credential_mode == unready_mode)
    );
    let coverage = page.access[0]
        .coverage()
        .expect("an unavailable mode must not consume the ready mode's budget");
    assert_eq!(coverage.len(), 1);
    assert_eq!(
        coverage[0].selector,
        if ready_mode == "service" {
            ResourceSelector::Namespace {
                value: "sip".into(),
            }
        } else {
            ResourceSelector::Exact {
                value: "sip/service".into(),
            }
        }
    );
    assert!(!coverage[0].restricted);
    assert!(!page.registered_resources.items.is_empty());
    assert!(
        page.registered_resources
            .items
            .iter()
            .all(|resource| resource.value.starts_with("sip/"))
    );
    assert!(
        !serde_json::to_string(&page.access)
            .unwrap()
            .contains("unready/")
    );
}

#[tokio::test]
async fn compound_unready_personal_mode_preserves_ready_service_budget() {
    assert_unready_compound_mode_preserves_ready_budget("per_user").await;
}

#[tokio::test]
async fn compound_unready_service_mode_preserves_ready_personal_budget() {
    assert_unready_compound_mode_preserves_ready_budget("service").await;
}

#[tokio::test]
async fn compound_unready_mode_does_not_add_its_finite_spend_to_the_ready_mode() {
    let mut config = config();
    let repository_count = 512;
    for mode in ["service", "per_user"] {
        let mut ids = Vec::new();
        for index in 0..repository_count {
            let id = format!("{mode}-exact-{index:03}");
            config.policy.resources.push(ResourceDefinition {
                id: id.clone(),
                display_name: None,
                browser_url: None,
                resource_type: agent_access_provider::GIT_REPOSITORY_RESOURCE.id().clone(),
                selector: ResourceSelector::Exact {
                    value: format!("{mode}/project-{index:03}"),
                },
                allowed_execution_contexts: vec![DEFAULT_EXECUTION_CONTEXT.into()],
                enabled: true,
            });
            ids.push(id);
        }
        let ids = ids.iter().map(String::as_str).collect::<Vec<_>>();
        config
            .policy
            .grants
            .extend([grant(PUSH, mode, &ids, 0), grant(TAG, mode, &ids, 0)]);
    }
    // Each mode alone has complete disclosure, not just a successful reach proof.
    for mode in ["service", "per_user"] {
        let mut isolated = config.clone();
        isolated
            .policy
            .grants
            .retain(|grant| grant.credential_mode == mode);
        configure_lookup_trace_per_user_for_service(
            &mut isolated,
            SERVICE,
            "synthetic-ready-token",
        );
        let page = tag_resource_access(&BrokerRuntime::new(isolated).await.unwrap()).await;
        assert_eq!(page.access[0].coverage().unwrap().len(), repository_count);
    }
    let page = tag_resource_access(&BrokerRuntime::new(config.clone()).await.unwrap()).await;
    assert_eq!(page.availability.state, AvailabilityState::Partial);
    let coverage = page.access[0]
        .coverage()
        .expect("discard the unready mode's finite spend");
    assert_eq!(coverage.len(), repository_count);
    assert!(coverage.iter().all(|entry| matches!(&entry.selector,
        ResourceSelector::Exact { value } if value.starts_with("service/"))));
    assert!(
        page.registered_resources
            .items
            .iter()
            .all(|entry| entry.value.starts_with("service/"))
    );

    // Both usable modes still share one entry budget: accepting one mode must
    // preserve its spend when the next mode is evaluated.
    configure_lookup_trace_per_user_for_service(&mut config, SERVICE, "synthetic-ready-token");
    let page = tag_resource_access(&BrokerRuntime::new(config).await.unwrap()).await;
    assert!(page.access[0].coverage().is_none());
    assert!(page.registered_resources.items.is_empty());
    assert_eq!(
        serde_json::to_value(page).unwrap()["access"][0]["projectionStatus"],
        "too_complex"
    );
}

use super::*;

mod stdio;

#[tokio::test]
async fn cloudbees_ci_catalog_and_discovery_follow_job_grant_and_context() {
    let mut config = context_aware_fake_config("");
    let token_path = temp_path("cloudbees-ci-discovery.identity-token");
    std::fs::write(&token_path, "ci-discovery-token").unwrap();
    config.identity = IdentityConfig {
        trusted_callers: Default::default(),
        mode: "required".into(),
        authority: "toml".into(),
        sources: vec![IdentitySourceConfig {
            name: "ci-discovery".into(),
            kind: "static_principals".into(),
            header: "Authorization".into(),
            scheme: "Bearer".into(),
            principals: vec![StaticPrincipalConfig {
                principal: "ci-user".into(),
                token_refs: vec![format!("file:{}", token_path.display())],
            }],
        }],
        groups: vec![],
    };
    install_context_caller(&mut config);
    config.policy.grants[0].subjects = vec!["user:ci-user".into()];
    config
        .providers
        .insert(agent_access_cloudbees_ci::CloudbeesCiProviderConfig {
            listing: Default::default(),
            max_log_scan_bytes: 16 * 1024 * 1024,
            controllers: BTreeMap::from([(
                "team-ci".into(),
                agent_access_cloudbees_ci::CloudbeesCiControllerConfig {
                    base_url: "https://ci.example.com/team-ci/".into(),
                    web_base_url: None,
                },
            )]),
            egress_proxy: None,
            allowed_upstream_hosts: vec!["https://ci.example.com/team-ci/**".into()],
        });
    config.credentials.service.insert(
        "cloudbees_ci".into(),
        CredentialConfig {
            kind: "basic_api_token".into(),
            username_ref: Some(synthetic_credential_ref()),
            token_ref: Some(synthetic_credential_ref()),
            provider: None,
            path: None,
            read_only: None,
            connection: None,
            profile: None,
        },
    );
    config.policy.resources.push(ResourceDefinition {
        id: "ci-payments".into(),
        browser_url: None,
        display_name: None,
        resource_type: CLOUDBEES_CI_JOB_RESOURCE.id().clone(),
        selector: ResourceSelector::Namespace {
            value: "team-ci/payments".into(),
        },
        allowed_execution_contexts: vec!["internal".into()],
        enabled: true,
    });
    config.policy.grants.push(PolicyGrantConfig {
        subjects: vec!["user:ci-user".into()],
        service: "cloudbees_ci".into(),
        actions: vec![
            "build.artifact.list".into(),
            "build.artifact.download".into(),
        ],
        resources: ResourceSelection {
            resource_ids: vec!["ci-payments".into()],
            resource_group_ids: vec![],
        },
        execution_contexts: Some(vec!["internal".into()]),
        credential_mode: "service".into(),
        priority: None,
    });
    let broker = TestBroker::start_config(&config).await;
    let app = broker.app();
    let internal = &[
        (CONTEXT_CALLER_HEADER, CONTEXT_CALLER_AUTH),
        (EXECUTION_CONTEXT_HEADER, "internal"),
        ("Authorization", "Bearer ci-discovery-token"),
    ];
    let external = &[
        (CONTEXT_CALLER_HEADER, CONTEXT_CALLER_AUTH),
        (EXECUTION_CONTEXT_HEADER, "external"),
        ("Authorization", "Bearer ci-discovery-token"),
    ];

    let response = governed_get(
        app.clone(),
        "/v1/spec/catalog",
        "ci-internal-catalog",
        internal,
    )
    .await;
    let status = response.status();
    let catalog = response_json(response).await;
    assert_eq!(status, StatusCode::OK, "{catalog}");
    assert!(catalog_has_action(
        &catalog,
        "cloudbees_ci",
        "build.artifact.list"
    ));
    assert!(catalog_has_action(
        &catalog,
        "cloudbees_ci",
        "build.artifact.download"
    ));
    assert!(!catalog_has_action(
        &catalog,
        "cloudbees_ci",
        "build.trigger"
    ));
    let external_catalog = response_json(
        governed_get(
            app.clone(),
            "/v1/spec/catalog",
            "ci-external-catalog",
            external,
        )
        .await,
    )
    .await;
    assert!(!catalog_has_service(&external_catalog, "cloudbees_ci"));

    let actions = response_json(
        governed_get(
            app.clone(),
            "/v1/services/cloudbees_ci/actions?resource=team-ci%2Fpayments%2Fbuild-api",
            "ci-actions",
            internal,
        )
        .await,
    )
    .await;
    assert_eq!(
        actions["actions"],
        json!(["build.artifact.download", "build.artifact.list"])
    );
    let outside = response_json(
        governed_get(
            app.clone(),
            "/v1/services/cloudbees_ci/actions?resource=team-ci%2Fother%2Fbuild-api",
            "ci-outside-actions",
            internal,
        )
        .await,
    )
    .await;
    assert_eq!(outside["actions"], json!([]));
    let hidden = governed_get(
        app,
        "/v1/services/cloudbees_ci/actions?resource=team-ci%2Fpayments%2Fbuild-api",
        "ci-hidden-actions",
        external,
    )
    .await;
    assert_eq!(hidden.status(), StatusCode::FORBIDDEN);
}

fn cloudbees_discovery_config() -> BrokerConfig {
    let mut config = fake_config("");
    config
        .providers
        .insert(agent_access_cloudbees_ci::CloudbeesCiProviderConfig {
            listing: Default::default(),
            max_log_scan_bytes: 16 * 1024 * 1024,
            controllers: ["team-ci", "other-ci"]
                .into_iter()
                .map(|alias| {
                    (
                        alias.to_string(),
                        agent_access_cloudbees_ci::CloudbeesCiControllerConfig {
                            base_url: format!("https://ci.example.com/{alias}/"),
                            web_base_url: None,
                        },
                    )
                })
                .collect(),
            egress_proxy: None,
            allowed_upstream_hosts: vec!["https://ci.example.com/**".into()],
        });
    config.credentials.service.insert(
        "cloudbees_ci".into(),
        CredentialConfig {
            kind: "basic_api_token".into(),
            username_ref: Some(synthetic_credential_ref()),
            token_ref: Some(synthetic_credential_ref()),
            provider: None,
            path: None,
            read_only: None,
            connection: None,
            profile: None,
        },
    );
    for (id, selector) in [
        ("ci-all", ResourceSelector::All),
        (
            "ci-other",
            ResourceSelector::Namespace {
                value: "other-ci".into(),
            },
        ),
        (
            "ci-build-api",
            ResourceSelector::Exact {
                value: "team-ci/payments/build-api".into(),
            },
        ),
    ] {
        config.policy.resources.push(ResourceDefinition {
            id: id.into(),
            browser_url: None,
            display_name: None,
            resource_type: CLOUDBEES_CI_JOB_RESOURCE.id().clone(),
            selector,
            allowed_execution_contexts: vec!["default".into()],
            enabled: true,
        });
    }
    config
        .policy
        .resource_groups
        .push(agent_access_core::ResourceGroupDefinition {
            id: "ci-visible".into(),
            name: "Visible CI".into(),
            included_resource_ids: vec!["ci-all".into()],
            excluded_resource_ids: vec!["ci-other".into()],
        });
    for (action, resources) in [
        (
            "build.view",
            ResourceSelection {
                resource_ids: vec![],
                resource_group_ids: vec!["ci-visible".into()],
            },
        ),
        (
            "job.view",
            ResourceSelection {
                resource_ids: vec!["ci-build-api".into()],
                resource_group_ids: vec![],
            },
        ),
    ] {
        config.policy.grants.push(PolicyGrantConfig {
            subjects: vec!["group:anonymous".into()],
            service: "cloudbees_ci".into(),
            actions: vec![action.into()],
            resources,
            execution_contexts: None,
            credential_mode: "service".into(),
            priority: None,
        });
    }
    config
}

#[tokio::test]
async fn service_summary_matches_the_compact_projection_and_rechecks_credentials() {
    let config = cloudbees_discovery_config();
    let broker = TestBroker::start_config(&config).await;
    let app = broker.app();
    let full = response_json(governed_get(app.clone(), "/v1/services", "ci-list", &[]).await).await;
    assert_eq!(full.as_array().unwrap().len(), 2);
    for (query, prefix, service) in [
        ("summary=true", None, None),
        ("summary=true&prefix=cloud", Some("cloud"), None),
        (
            "summary=true&service=cloudbees_ci",
            None,
            Some("cloudbees_ci"),
        ),
        (
            "service=fake&prefix=%66&summary=true",
            Some("f"),
            Some("fake"),
        ),
        (
            "prefix=F&summary=true&service=fake",
            Some("F"),
            Some("fake"),
        ),
        ("summary=true&service=missing", None, Some("missing")),
    ] {
        let mut expected =
            agent_access_core::mcp::project_service_list(full.clone(), prefix, false).unwrap();
        if let Some(name) = service {
            expected["services"]
                .as_array_mut()
                .unwrap()
                .retain(|row| row["service"] == name);
        }
        let response = governed_get(
            app.clone(),
            &format!("/v1/services?{query}"),
            "ci-summary",
            &[],
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response_json(response).await, expected, "{query}");
    }

    // A locally missing credential keeps the service visible for setup,
    // with no stale action names on the next request.
    let token = config.credentials.service["cloudbees_ci"]
        .token_ref
        .as_ref()
        .unwrap();
    std::fs::remove_file(token.strip_prefix("file:").unwrap()).unwrap();
    let response = governed_get(
        app,
        "/v1/services?summary=true&service=cloudbees_ci",
        "ci-setup",
        &[],
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = response_json(response).await;
    assert_eq!(body["services"][0]["availability"]["state"], "unavailable");
    assert_eq!(body["services"][0]["actions"], json!([]));
}

#[tokio::test]
async fn cloudbees_ci_discovery_reports_job_inputs_and_reachable_controllers() {
    let config = cloudbees_discovery_config();
    let broker = TestBroker::start_config(&config).await;
    let app = broker.app();
    let capabilities = response_json(
        governed_get(
            app.clone(),
            "/v1/services/cloudbees_ci",
            "ci-capabilities",
            &[],
        )
        .await,
    )
    .await;
    let response = governed_get(
        app,
        "/v1/services/cloudbees_ci/resource-access",
        "ci-coverage",
        &[],
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = response_json(response).await;
    // `all` is reported per reachable controller; the excluded controller is
    // never named, and the registered job carries its split inputs.
    assert_eq!(
        body,
        json!({
            "service": "cloudbees_ci",
            "executionContext": "default",
            "availability": capabilities["availability"],
            "coverageSemantics": "single_target",
            "access": [{
                "action": "build.view", "scope": "resource", "resourceType": "cloudbees_ci_job",
                "enforcement": "request",
                "coverage": [{
                    "selector": {"kind": "namespace", "value": "team-ci"},
                    "inputs": {"controller": "team-ci"},
                    "restricted": false
                }]
            }, {
                "action": "job.view", "scope": "resource", "resourceType": "cloudbees_ci_job",
                "enforcement": "request",
                "coverage": [{
                    "selector": {"kind": "exact", "value": "team-ci/payments/build-api"},
                    "inputs": {"controller": "team-ci", "job": "payments/build-api"},
                    "restricted": false
                }]
            }],
            "registeredResources": {
                "source": "broker_configuration",
                "items": [{
                    "id": "ci-build-api", "type": "cloudbees_ci_job", "value": "team-ci/payments/build-api",
                    "inputs": {"controller": "team-ci", "job": "payments/build-api"}
                }],
                "nextCursor": null
            }
        })
    );
}

#[tokio::test]
async fn prepared_discovery_responses_keep_lengths_and_caller_visibility() {
    for granted in [true, false] {
        let mut config = fake_config("");
        if !granted {
            config.policy.grants.clear();
        }
        let broker = TestBroker::start_config(&config).await;
        let snapshot = broker.state().current();
        let caller = agent_access_core::IdentityContext::anonymous();
        let context = agent_access_core::ExecutionContext::new("default").unwrap();
        let visible = snapshot
            .runtime
            .service_capabilities(&caller, &context, "fake")
            .await;
        assert_eq!(visible.is_some(), granted);
        let services = serde_json::to_value(visible.as_slice()).unwrap();
        for uri in [
            "/v1/services",
            "/v1/services?summary=true",
            "/v1/capabilities",
            "/v1/services/fake",
        ] {
            let response = governed_get(broker.app(), uri, "prepared-discovery", &[]).await;
            if uri == "/v1/services/fake" {
                assert_eq!(response.headers()["cache-control"], "no-store");
                if !granted {
                    assert_eq!(response.status(), StatusCode::FORBIDDEN);
                    let denied = response_json(response).await;
                    assert_eq!(denied["reasonCode"], "service_action_denied");
                    assert!(!denied.to_string().contains("echo"));
                    continue;
                }
            }
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()["content-type"], "application/json");
            let length = response.headers()["content-length"]
                .to_str()
                .unwrap()
                .parse::<usize>()
                .unwrap();
            let bytes = axum::body::to_bytes(response.into_body(), length)
                .await
                .unwrap();
            assert_eq!(bytes.len(), length);
            let body: Value = serde_json::from_slice(&bytes).unwrap();
            match uri {
                "/v1/services" => assert_eq!(body, services),
                "/v1/services?summary=true" => assert_eq!(
                    body,
                    agent_access_core::mcp::project_service_list(services.clone(), None, false)
                        .unwrap()
                ),
                "/v1/capabilities" => assert_eq!(
                    body,
                    json!({"identity": caller.summary(), "services": services})
                ),
                _ => {
                    let mut detail = services[0].clone();
                    detail["scopedMcpReady"] = json!(snapshot.runtime.scoped_mcp_ready("fake"));
                    assert_eq!(body, detail);
                }
            }
        }
    }
}

#[tokio::test]
async fn service_summary_filters_are_strict_and_require_normal_admission() {
    let broker = TestBroker::start_config(&fake_config("")).await;
    for query in [
        "summary=false",
        "summary=TRUE",
        "service=fake",
        "prefix=f",
        "summary=true&prefix=",
        "summary=true&service=",
        "summary=true&service=fake%2Fother",
        "summary=true&format=stdio-v1",
        "summary=true&visibility=all",
        "summary=true&summary=true",
        "summary=true&service=fake&service=fake",
        "summary=true&prefix=f&%70refix=f",
        "summary=true&&service=fake",
        "summary=true&prefix=%a",
        "summary=true&prefix=%FF",
    ] {
        let response = governed_get(
            broker.app(),
            &format!("/v1/services?{query}"),
            "invalid-summary",
            &[],
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{query}");
        assert_eq!(response_json(response).await["reasonCode"], "input_invalid");
    }
    let broker = TestBroker::start_config(&context_aware_fake_config("")).await;
    for query in ["summary=true", "summary=true&prefix="] {
        let response = governed_get(
            broker.app(),
            &format!("/v1/services?{query}"),
            "summary-context",
            &[],
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            response_json(response).await["reasonCode"],
            "execution_context_required"
        );
    }
}

#[tokio::test]
async fn discovery_routes_filter_resources_actions_and_publish_schemas() {
    let broker = TestBroker::start_config(&fake_config("")).await;
    let app = broker.app();
    let capabilities = response_json(
        governed_get(
            app.clone(),
            "/v1/services/fake",
            "discovery-capabilities",
            &[],
        )
        .await,
    )
    .await;
    let retired = governed_get(
        app.clone(),
        "/v1/services/fake/resources",
        "discovery-retired-route",
        &[],
    )
    .await;
    assert_eq!(retired.status(), StatusCode::NOT_FOUND);
    let resources = governed_get(
        app.clone(),
        "/v1/services/fake/resource-access",
        "discovery-resources",
        &[],
    )
    .await;
    assert_eq!(resources.status(), StatusCode::OK);
    assert_eq!(
        response_json(resources).await,
        json!({
            "service":"fake", "executionContext":"default", "availability":capabilities["availability"],
            "coverageSemantics":"single_target",
            "access":[{"action":"echo", "scope":"resource", "resourceType":"fake_project",
                "enforcement":"request",
                "coverage":[{"selector":{"kind":"exact","value":"TEST"},"restricted":false}]}],
            "registeredResources":{"source":"broker_configuration",
                "items":[{"id":"project-test", "type":"fake_project", "value":"TEST"}], "nextCursor":null}
        })
    );
    for (query, actions) in [
        ("", json!(["echo"])),
        ("?resource=TEST", json!(["echo"])),
        ("?resource=OTHER", json!([])),
        ("?prefix=z", json!([])),
    ] {
        let response = governed_get(
            app.clone(),
            &format!("/v1/services/fake/actions{query}"),
            "discovery-actions",
            &[],
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let value = response_json(response).await;
        assert_eq!(value["actions"], actions);
        assert_eq!(value.get("resource").is_some(), query.contains("resource="));
    }
    for path in [
        "/v1/services/fake/resource-access?limit=0",
        "/v1/services/fake/resource-access?limit=101",
        "/v1/services/fake/resource-access?limit=bogus",
        "/v1/services/fake/resource-access?prefix=",
        "/v1/services/fake/resource-access?cursor=invalid",
        "/v1/services/fake/resource-access?unknown=x",
        "/v1/services/fake/resource-access?prefix=T&prefix=T",
        "/v1/services/fake/resource-access?action=",
        "/v1/services/fake/resource-access?action=echo&action=echo",
        "/v1/services/fake/actions?resource=bad/path",
        "/v1/services/fake/actions?resource=",
        "/v1/services/fake/actions?prefix=",
        "/v1/services/fake/actions?resource=TEST&resource=TEST",
    ] {
        let response = governed_get(app.clone(), path, "discovery-invalid", &[]).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
        assert_eq!(response_json(response).await["reasonCode"], "input_invalid");
    }
    let fixture = spec_agent_fixture(&["fake"], false).await;
    let catalog_response = spec_get(
        fixture.app.clone(),
        "/v1/spec/catalog",
        "discovery-catalog",
        Some(&fixture.agent_token),
    )
    .await;
    assert_eq!(catalog_response.status(), StatusCode::OK);
    let catalog = response_json(catalog_response).await;
    assert!(!catalog_has_route(
        &catalog,
        "GET",
        "/v1/services/{service}/resources"
    ));
    for operation in ["resource-access", "actions"] {
        let route = format!("/v1/services/{{service}}/{operation}");
        assert!(catalog_has_route(&catalog, "GET", &route));
    }
    let openapi_response = spec_get(
        fixture.app,
        "/v1/spec/openapi.json",
        "discovery-openapi",
        Some(&fixture.agent_token),
    )
    .await;
    assert_eq!(openapi_response.status(), StatusCode::OK);
    let openapi = response_json(openapi_response).await;
    assert!(
        openapi["paths"]
            .get("/v1/services/{service}/resources")
            .is_none()
    );
    assert_eq!(
        openapi["paths"]["/v1/services/{service}/resource-access"]["get"]["responses"]["200"]["content"]
            ["application/json"]["schema"]["properties"]["registeredResources"]["properties"]["nextCursor"]
            ["type"],
        json!(["string", "null"])
    );
}

#[tokio::test]
async fn discovery_resource_type_must_name_a_type_the_service_uses() {
    let broker = TestBroker::start_config(&fake_config("")).await;
    let app = broker.app();
    for (path, key, expected) in [
        (
            "/v1/services/fake/resource-access?resourceType=fake_project",
            "registeredResources",
            json!({"source":"broker_configuration","items":[{"id":"project-test", "type":"fake_project", "value":"TEST"}],"nextCursor":null}),
        ),
        (
            "/v1/services/fake/actions?resource=TEST&resourceType=fake_project",
            "actions",
            json!(["echo"]),
        ),
    ] {
        let response = governed_get(app.clone(), path, "discovery-resource-type", &[]).await;
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        assert_eq!(response_json(response).await[key], expected, "{path}");
    }
    for (path, message) in [
        (
            "/v1/services/fake/resource-access?action=missing",
            "action is not available",
        ),
        (
            "/v1/services/fake/resource-access?action=missing&resourceType=jira_project",
            "action is not available",
        ),
        (
            "/v1/services/fake/resource-access?action=echo&resourceType=jira_project",
            "action does not use this resourceType",
        ),
        (
            "/v1/services/fake/resource-access?action=bad%2Faction",
            "action name is invalid",
        ),
        (
            "/v1/services/fake/resource-access?resourceType=jira_project",
            "resourceType is not used by this service",
        ),
        (
            "/v1/services/fake/actions?resource=TEST&resourceType=jira_project",
            "resourceType is not used by this service",
        ),
        (
            // Well-formed but unregistered types are equally unused.
            "/v1/services/fake/resource-access?resourceType=jira_issue",
            "resourceType is not used by this service",
        ),
        (
            "/v1/services/fake/resource-access?resourceType=Fake-Project",
            "resourceType is invalid",
        ),
        (
            "/v1/services/fake/actions?resourceType=fake_project",
            "resourceType requires resource",
        ),
    ] {
        let response =
            governed_get(app.clone(), path, "discovery-resource-type-invalid", &[]).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
        let body = response_json(response).await;
        assert_eq!(body["reasonCode"], "input_invalid", "{path}");
        assert_eq!(body["error"]["message"], message, "{path}");
    }
}

#[tokio::test]
async fn discovery_visibility_precedes_all_query_semantics() {
    let mut config = fake_config("");
    config.policy.grants.clear();
    let broker = TestBroker::start_config(&config).await;
    let app = broker.app();
    for service in ["fake", "missing"] {
        for tail in [
            "resource-access?limit=invalid&unknown=x",
            "resource-access?cursor=invalid",
            "actions?resource=bad/path",
            "actions?prefix=",
        ] {
            let response = governed_get(
                app.clone(),
                &format!("/v1/services/{service}/{tail}"),
                "discovery-hidden",
                &[],
            )
            .await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
            let body = response_json(response).await;
            assert_eq!(body["reasonCode"], "service_action_denied");
            assert_eq!(
                body["error"]["message"],
                "service is not visible for this identity"
            );
        }
    }
}

#[tokio::test]
async fn discovery_agent_caveats_filter_resources_without_catalog_gating() {
    let fixture = spec_agent_fixture(&["fake", "gitlab_git"], true).await;
    let resources = spec_get(
        fixture.app.clone(),
        "/v1/services/fake/resource-access",
        "discovery-token-resources",
        Some(&fixture.agent_token),
    )
    .await;
    assert_eq!(resources.status(), StatusCode::OK);
    assert_eq!(
        response_json(resources).await["registeredResources"]["items"][0]["value"],
        "TEST"
    );
    // A known gateway remains inspectable without advertising its service/actions.
    let gateway_access = spec_get(
        fixture.app.clone(),
        "/v1/services/gitlab_git/resource-access?action=repo.fetch",
        "discovery-gateway-access",
        Some(&fixture.agent_token),
    )
    .await;
    assert_eq!(gateway_access.status(), StatusCode::OK);
    assert_eq!(
        response_json(gateway_access).await["access"][0]["action"],
        "repo.fetch"
    );
    let denied_fixture = spec_agent_fixture(&["gitlab"], false).await;
    let hidden = spec_get(
        denied_fixture.app,
        "/v1/services/fake/actions?resource=invalid",
        "discovery-token-hidden",
        Some(&denied_fixture.agent_token),
    )
    .await;
    assert_eq!(hidden.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn gateway_agent_discovery_matches_missing_services_and_keeps_explicit_access() {
    let fixture = spec_agent_fixture(&["fake", "gitlab_git"], true).await;
    for route in [
        "/v1/services",
        "/v1/services?summary=true",
        "/v1/capabilities",
        "/v1/spec/catalog",
    ] {
        let response = spec_get(
            fixture.app.clone(),
            route,
            "gateway-discovery-list",
            Some(&fixture.agent_token),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK, "{route}");
        let body = response_json(response).await;
        let services = body
            .as_array()
            .or_else(|| body["services"].as_array())
            .unwrap();
        assert!(
            services.iter().any(|service| service["service"] == "fake"),
            "{body}"
        );
        assert!(
            services
                .iter()
                .all(|service| service["service"] != "gitlab_git"),
            "{body}"
        );
    }
    for service in ["gitlab_git", "missing"] {
        let summary = spec_get(
            fixture.app.clone(),
            &format!("/v1/services?summary=true&service={service}"),
            "gateway-summary",
            Some(&fixture.agent_token),
        )
        .await;
        assert_eq!(summary.status(), StatusCode::OK);
        assert_eq!(response_json(summary).await, json!({"services":[]}));
        for suffix in [
            "",
            "/actions",
            "/actions?resource=sip%2Fservice",
            "/actions?resourceType=invalid&type=unknown",
        ] {
            let route = format!("/v1/services/{service}{suffix}");
            let response = spec_get(
                fixture.app.clone(),
                &route,
                "gateway-discovery-hidden",
                Some(&fixture.agent_token),
            )
            .await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{route}");
            let body = response_json(response).await;
            assert_eq!(body["reasonCode"], "service_action_denied", "{body}");
            assert_eq!(
                body["error"]["message"], "service is not visible for this identity",
                "{body}"
            );
            assert!(body.get("actions").is_none());
            assert!(body.get("brokerHosts").is_none());
        }
    }
    // The descriptor and its scopes still enforce the same caller's token boundary.
    let response = spec_get(
        fixture.app.clone(),
        "/v1/services/gitlab_git/resource-access",
        "gateway-access-retained",
        Some(&fixture.agent_token),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let access = response_json(response).await;
    assert_eq!(access["access"][0]["action"], "repo.fetch");
    assert_eq!(access["access"][0]["resourceType"], "git_repository");
    let me = spec_get(
        fixture.app.clone(),
        "/v1/me",
        "gateway-allowance-retained",
        Some(&fixture.agent_token),
    )
    .await;
    assert_eq!(me.status(), StatusCode::OK);
    let me = response_json(me).await;
    assert!(
        me["serviceLimits"]
            .as_array()
            .unwrap()
            .iter()
            .any(|limit| limit["service"] == "gitlab_git"),
        "{me}"
    );
    let denied = spec_agent_fixture(&["fake"], true).await;
    let me = spec_get(
        denied.app.clone(),
        "/v1/me",
        "gateway-allowance-token-denied",
        Some(&denied.agent_token),
    )
    .await;
    assert_eq!(me.status(), StatusCode::OK);
    let me = response_json(me).await;
    assert!(
        me["serviceLimits"]
            .as_array()
            .unwrap()
            .iter()
            .all(|limit| limit["service"] != "gitlab_git"),
        "{me}"
    );
    let response = spec_get(
        denied.app,
        "/v1/services/gitlab_git/resource-access?cursor=invalid",
        "gateway-access-token-denied",
        Some(&denied.agent_token),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn discovery_http_context_and_admission_match_existing_service_discovery() {
    let broker = TestBroker::start_config(&context_aware_fake_config("")).await;
    let app = broker.app();
    for suffix in ["resource-access", "actions?resource=TEST"] {
        let route = format!("/v1/services/fake/{suffix}");
        let missing = governed_get(app.clone(), &route, "discovery-context-missing", &[]).await;
        assert_eq!(missing.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            response_json(missing).await["reasonCode"],
            "execution_context_required"
        );
        let internal = governed_get(
            app.clone(),
            &route,
            "discovery-context-internal",
            &[
                (CONTEXT_CALLER_HEADER, CONTEXT_CALLER_AUTH),
                (EXECUTION_CONTEXT_HEADER, "internal"),
            ],
        )
        .await;
        assert_eq!(internal.status(), StatusCode::OK);
        let external = governed_get(
            app.clone(),
            &route,
            "discovery-context-external",
            &[
                (CONTEXT_CALLER_HEADER, CONTEXT_CALLER_AUTH),
                (EXECUTION_CONTEXT_HEADER, "external"),
            ],
        )
        .await;
        assert_eq!(external.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            response_json(external).await["reasonCode"],
            "service_action_denied"
        );
    }
    let mut config = fake_config("");
    config.limits.auth_requests_per_principal_per_minute = 1;
    let broker = TestBroker::start_config(&config).await;
    let app = broker.app();
    let hidden = governed_get(
        app.clone(),
        "/v1/services/missing/resource-access?limit=bad",
        "discovery-rate-first",
        &[],
    )
    .await;
    assert_eq!(hidden.status(), StatusCode::FORBIDDEN);
    let limited = governed_get(
        app,
        "/v1/services/fake/actions",
        "discovery-rate-second",
        &[],
    )
    .await;
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(response_json(limited).await["reasonCode"], "rate_limited");
}

#[tokio::test]
async fn discovery_non_invoke_token_retains_service_visibility() {
    let fixture = spec_token_fixture(
        &[],
        false,
        agent_access_core::BrokerTokenClass::UserManage,
        false,
    )
    .await;
    let catalog = spec_get(
        fixture.app.clone(),
        "/v1/spec/catalog",
        "discovery-manage-catalog",
        Some(&fixture.agent_token),
    )
    .await;
    assert_eq!(catalog.status(), StatusCode::OK);
    assert!(
        response_json(catalog).await["services"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let summary = spec_get(
        fixture.app.clone(),
        "/v1/services?summary=true&service=fake",
        "discovery-manage-summary",
        Some(&fixture.agent_token),
    )
    .await;
    assert_eq!(summary.status(), StatusCode::OK);
    assert_eq!(
        response_json(summary).await["services"][0]["actions"],
        json!(["echo"])
    );
    let actions = spec_get(
        fixture.app.clone(),
        "/v1/services/fake/actions",
        "discovery-manage-actions",
        Some(&fixture.agent_token),
    )
    .await;
    assert_eq!(actions.status(), StatusCode::OK);
    assert_eq!(response_json(actions).await["actions"], json!(["echo"]));
    let resources = spec_get(
        fixture.app,
        "/v1/services/fake/resource-access",
        "discovery-manage-resources",
        Some(&fixture.agent_token),
    )
    .await;
    assert_eq!(resources.status(), StatusCode::OK);
    assert_eq!(
        response_json(resources).await["registeredResources"]["items"][0]["value"],
        "TEST"
    );
}

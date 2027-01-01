use super::*;

fn jira_config() -> BrokerConfig {
    let mut config = base_fake_config();
    config.identity = static_identity_config(
        "required",
        &write_temp_secret("synthetic-broker-token"),
        "agent-one",
        vec!["agents".into(), "other".into()],
    );
    configure_lookup_trace_jira(&mut config);
    configure_lookup_trace_service(&mut config, "synthetic-service-token");
    configure_lookup_trace_lookup(&mut config, "synthetic-lookup-token");
    config.policy.grants = vec![lookup_trace_grant(
        "service",
        None,
        &["project-ENG", "project-OPS"],
    )];
    config
}

async fn summary(runtime: &BrokerRuntime) -> DiscoveredService {
    runtime
        .service_capabilities(&agent_one_identity(), &default_execution_context(), "jira")
        .await
        .unwrap()
}

#[tokio::test]
async fn mcp_service_projection_and_access_share_one_credential_observation() {
    let config = jira_config();
    let path = config.credentials.service["jira"]
        .token_ref
        .as_ref()
        .unwrap()
        .strip_prefix("file:")
        .unwrap()
        .to_owned();
    let runtime = BrokerRuntime::new(config).await.unwrap();
    let identity = agent_one_identity();
    let context = default_execution_context();
    let selected = runtime.discovery_selection().unwrap();
    let (services, access) = selected
        .services_with_discovery(&identity, &context, None, "jira")
        .await;
    let access = access.unwrap();
    let jira = services
        .iter()
        .find(|s| s.descriptor.service == "jira")
        .unwrap();
    assert_eq!(jira.actions[0].action, "issue.view");
    fs::remove_file(path).unwrap();
    assert_eq!(
        access.actions(Some("ENG"), None, None).unwrap().actions,
        ["issue.view"]
    );
    let page = access
        .resource_access(&ResourceAccessQuery::default())
        .unwrap();
    assert_eq!(page.availability.state, AvailabilityState::Available);
    assert!(!page.access.is_empty());

    // No observation survives into another request.
    let next = runtime.discovery_selection().unwrap();
    let (services, access) = next
        .services_with_discovery(&identity, &context, Some("jira"), "jira")
        .await;
    assert!(services[0].actions.is_empty());
    let access = access.unwrap();
    assert!(
        access
            .actions(Some("ENG"), None, None)
            .unwrap()
            .actions
            .is_empty()
    );
    let page = access
        .resource_access(&ResourceAccessQuery::default())
        .unwrap();
    assert_eq!(page.availability.state, AvailabilityState::Unavailable);
    assert!(page.access.is_empty());
}

#[tokio::test]
async fn discovery_rechecks_shared_files_and_keeps_only_a_service_shell_when_missing() {
    let config = jira_config();
    let path = config.credentials.service["jira"]
        .token_ref
        .as_ref()
        .unwrap()
        .strip_prefix("file:")
        .unwrap()
        .to_owned();
    let runtime = BrokerRuntime::new(config).await.unwrap();
    assert_eq!(
        summary(&runtime).await.availability.state,
        AvailabilityState::Available
    );
    fs::remove_file(&path).unwrap();
    let service = summary(&runtime).await;
    assert_eq!(service.availability.state, AvailabilityState::Unavailable);
    assert_eq!(
        service.availability.requirements[0].credential_mode,
        "service"
    );
    assert_eq!(
        service.availability.requirements[0].resolution,
        "administrator"
    );
    assert!(service.actions.is_empty());
    assert!(service.resource_scopes.is_empty());
    let identity = agent_one_identity();
    let context = default_execution_context();
    let selection = runtime.discovery_selection().unwrap();
    let prepared = selection
        .services(&identity, &context, Some("jira"))
        .await
        .pop()
        .unwrap()
        .prepared()
        .unwrap();
    assert_eq!(
        serde_json::to_vec(&prepared).unwrap(),
        serde_json::to_vec(&service).unwrap()
    );
    assert!(prepared.actions.is_empty());
    let discovery = runtime
        .service_discovery(&identity, &context, "jira")
        .await
        .unwrap();
    assert!(
        discovery
            .actions(Some("ENG"), None, None)
            .unwrap()
            .actions
            .is_empty()
    );
    let resources = discovery
        .resource_access(&ResourceAccessQuery::default())
        .unwrap();
    assert!(resources.registered_resources.items.is_empty() && resources.access.is_empty());
    let catalog = runtime.api_services_for_identity(&identity, &context).await;
    assert_eq!(catalog.len(), 1);
    assert!(catalog[0].actions.is_empty());
    assert!(
        !runtime.policy_visible_services(&identity, &context)[0]
            .actions
            .is_empty()
    );
    for value in ["  ", "restored-synthetic-token"] {
        fs::write(&path, value).unwrap();
        assert_eq!(
            summary(&runtime).await.actions.is_empty(),
            value.trim().is_empty()
        );
    }
}

#[tokio::test]
async fn discovery_excludes_personal_grants_shadowed_by_service_grants() {
    let mut config = jira_config();
    configure_lookup_trace_per_user(&mut config, "personal-token");
    config.policy.grants[0].subjects = vec!["user:agent-one".into()];
    config
        .policy
        .grants
        .push(lookup_trace_grant("per_user", None, &["project-ENG"]));
    let runtime = BrokerRuntime::new(config).await.unwrap();
    let selection = runtime.discovery_selection().unwrap();
    let identity = agent_one_identity();
    let context = default_execution_context();
    assert!(selection.has_any_per_user_policy_for_service(&identity, "jira"));
    assert!(
        selection
            .personal_dependencies(&identity, &context, None, Utc::now())
            .await
            .unwrap()
            .is_empty()
    );
    let services = selection.services(&identity, &context, Some("jira")).await;
    assert!(services[0].personal_dependency().is_none());
    assert!(services[0].summary().get("personalCredential").is_none());
}

#[tokio::test]
async fn discovery_retains_usable_resource_regions_without_falling_back_from_personal_grants() {
    let mut config = jira_config();
    configure_lookup_trace_missing_per_user(&mut config, "other-users-token");
    let mut personal = lookup_trace_grant("per_user", None, &["project-ENG"]);
    personal.subjects = vec!["user:agent-one".into()];
    config.policy.grants.push(personal);
    let personal_store = config.credentials.per_user["jira"].path.clone().unwrap();
    let runtime = BrokerRuntime::new(config).await.unwrap();
    let service = summary(&runtime).await;
    assert_eq!(service.availability.state, AvailabilityState::Partial);
    assert_eq!(service.availability.requirements[0].resolution, "user");
    let identity = agent_one_identity();
    let context = default_execution_context();
    let selection = runtime.discovery_selection().unwrap();
    let facts = selection
        .personal_dependencies(&identity, &context, None, Utc::now())
        .await
        .unwrap();
    assert_eq!(facts.len(), 1);
    assert_eq!(facts[0].key, "local:jira");
    assert!(facts[0].generation.is_empty());
    assert!(service.personal_credential.is_none());
    // The same caller selects only the shared grant when the token
    // caveat removes the sole personal resource region.
    for (resource, expected) in [("project-OPS", 0), ("project-ENG", 1)] {
        let restricted = shell_token_identity(json!({
            "allowedServices": ["jira"],
            "readOnly": false,
            "allowedExecutionContexts": ["default"],
            "serviceRestrictions": {"jira": {
                "actions": ["issue.view"],
                "resources": {"resourceIds": [resource]}
            }}
        }));
        let selected = selection
            .personal_dependencies(&restricted, &context, None, Utc::now())
            .await
            .unwrap();
        assert_eq!(selected.len(), expected, "{resource}");
        let services = selection.services(&restricted, &context, None).await;
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].personal_dependency().is_some(), expected == 1);
    }
    assert!(
        selection
            .personal_dependencies(&identity, &context, Some("other"), Utc::now())
            .await
            .unwrap()
            .is_empty()
    );
    let view = runtime
        .service_discovery(&identity, &context, "jira")
        .await
        .unwrap();
    assert!(
        view.actions(Some("ENG"), None, None)
            .unwrap()
            .actions
            .is_empty()
    );
    assert_eq!(
        view.actions(Some("OPS"), None, None).unwrap().actions,
        ["issue.view"]
    );
    let description = view
        .resource_access(&ResourceAccessQuery::default())
        .unwrap();
    assert_eq!(
        description
            .registered_resources
            .items
            .iter()
            .map(|r| r.value.as_str())
            .collect::<Vec<_>>(),
        ["OPS"]
    );
    assert_eq!(
        description.access[0].coverage().unwrap(),
        &[ResourceCoverage {
            selector: ResourceSelector::Exact {
                value: "OPS".into()
            },
            inputs: None,
            restricted: false,
        }]
    );
    let serialized = serde_json::to_string(&description).unwrap();
    assert!(!serialized.contains("\"ENG\"") && !serialized.contains("project-ENG"));
    // Removing personal material must not change the policy-only setup preview.
    assert!(runtime.has_any_per_user_policy_for_service(&identity, "jira"));
    assert!(
        !runtime.visible_services_for_management(&identity)[0]
            .actions
            .is_empty()
    );
    let material = fs::read_to_string(&personal_store)
        .unwrap()
        .replace("other-agent", "agent-one");
    fs::write(personal_store, material).unwrap();
    assert_eq!(
        summary(&runtime).await.availability.state,
        AvailabilityState::Available
    );
    assert_eq!(
        runtime
            .service_discovery(&identity, &context, "jira")
            .await
            .unwrap()
            .actions(Some("ENG"), None, None)
            .unwrap()
            .actions,
        ["issue.view"]
    );
}

#[tokio::test]
async fn discovery_includes_pre_scope_lookup_dependency_for_personal_regions() {
    let mut config = jira_config();
    configure_lookup_trace_per_user(&mut config, "personal-token");
    let lookup_path = config.credentials.lookup["jira"]
        .token_ref
        .as_ref()
        .unwrap()
        .strip_prefix("file:")
        .unwrap()
        .to_owned();
    let mut personal = lookup_trace_grant("per_user", None, &["project-ENG"]);
    personal.subjects = vec!["user:agent-one".into()];
    config.policy.grants.push(personal);
    let runtime = BrokerRuntime::new(config).await.unwrap();
    fs::remove_file(lookup_path).unwrap();
    let service = summary(&runtime).await;
    assert!(service.actions.is_empty());
    assert_eq!(service.availability.requirements.len(), 1);
    assert_eq!(
        service.availability.requirements[0].credential_mode,
        "lookup"
    );
}

#[tokio::test]
async fn discovery_search_preserves_action_wide_winning_credential_mode() {
    let mut config = jira_config();
    configure_lookup_trace_missing_per_user(&mut config, "other-users-token");
    config.policy.grants[0].actions = vec!["search".into()];
    let mut personal = lookup_trace_grant("per_user", None, &["project-ENG"]);
    personal.actions = vec!["search".into()];
    personal.subjects = vec!["user:agent-one".into()];
    config.policy.grants.push(personal);
    let runtime = BrokerRuntime::new(config).await.unwrap();
    assert_eq!(
        summary(&runtime).await.availability.state,
        AvailabilityState::Unavailable
    );
    assert!(
        summary(&runtime).await.actions.is_empty(),
        "shared OPS grant must not revive a search selecting personal authority"
    );
}

#[tokio::test]
async fn discovery_filters_broad_coverage_and_invalidates_resource_cursors() {
    let mut config = jira_config();
    configure_lookup_trace_missing_per_user(&mut config, "other-users-token");
    config.policy.grants[0].resources = resource_selection(&["project-all"]);
    let mut personal = lookup_trace_grant("per_user", None, &["project-ENG"]);
    personal.subjects = vec!["user:agent-one".into()];
    config.policy.grants.push(personal);
    let path = config.credentials.service["jira"]
        .token_ref
        .as_ref()
        .unwrap()
        .strip_prefix("file:")
        .unwrap()
        .to_owned();
    let runtime = BrokerRuntime::new(config).await.unwrap();
    let identity = agent_one_identity();
    let context = default_execution_context();
    let page = runtime
        .service_discovery(&identity, &context, "jira")
        .await
        .unwrap()
        .resource_access(&ResourceAccessQuery {
            limit: Some(1),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(page.access[0].coverage().unwrap().len(), 1);
    assert!(page.access[0].coverage().unwrap()[0].restricted);
    assert_eq!(page.availability.state, AvailabilityState::Partial);
    assert_eq!(page.execution_context, context);
    assert_ne!(page.registered_resources.items[0].value, "ENG");
    assert!(page.registered_resources.next_cursor.is_some());
    fs::remove_file(path).unwrap();
    let unavailable = runtime
        .service_discovery(&identity, &context, "jira")
        .await
        .unwrap();
    let empty = unavailable
        .resource_access(&ResourceAccessQuery::default())
        .unwrap();
    assert!(empty.registered_resources.items.is_empty() && empty.access.is_empty());
    assert_eq!(empty.availability.state, AvailabilityState::Unavailable);
    assert!(
        unavailable
            .resource_access(&ResourceAccessQuery {
                limit: Some(1),
                cursor: page.registered_resources.next_cursor,
                ..Default::default()
            })
            .is_err()
    );
}

#[tokio::test]
async fn discovery_cursor_rejects_an_availability_only_change_from_real_local_credentials() {
    let mut config = jira_config();
    configure_lookup_trace_missing_per_user(&mut config, "other-users-token");
    config.policy.grants[0].resources = resource_selection(&["project-all"]);
    let mut personal = lookup_trace_grant("per_user", None, &["project-ENG"]);
    personal.subjects = vec!["user:agent-one".into()];
    config.policy.grants.push(personal);
    let store_path = config.credentials.per_user["jira"].path.clone().unwrap();
    let runtime = BrokerRuntime::new(config).await.unwrap();
    let identity = agent_one_identity();
    let context = default_execution_context();
    let query = ResourceAccessQuery {
        limit: Some(1),
        ..Default::default()
    };
    let before = runtime
        .service_discovery(&identity, &context, "jira")
        .await
        .unwrap()
        .resource_access(&query)
        .unwrap();
    let cursor = before
        .registered_resources
        .next_cursor
        .clone()
        .expect("multiple available registered projects");
    let generation = runtime.policy_generation();
    assert_eq!(
        before.availability.requirements[0].reason,
        "credential_not_provisioned"
    );

    // The same personal grant stays unavailable, but the current local check
    // now reports an invalid store. No policy or catalog publication occurs.
    fs::write(store_path, "invalid credential store JSON").unwrap();
    let discovery = runtime
        .service_discovery(&identity, &context, "jira")
        .await
        .unwrap();
    let after = discovery.resource_access(&query).unwrap();
    assert_eq!(
        after.availability.requirements[0].reason,
        "credential_invalid"
    );
    assert_eq!(after.availability.state, before.availability.state);
    assert_eq!(runtime.policy_generation(), generation);
    assert_eq!(after.access, before.access);
    assert_eq!(
        after.registered_resources.items,
        before.registered_resources.items
    );
    assert_eq!(after.live_listings, before.live_listings);
    assert_ne!(
        after.registered_resources.next_cursor,
        before.registered_resources.next_cursor
    );
    assert_eq!(
        discovery
            .resource_access(&ResourceAccessQuery {
                cursor: Some(cursor),
                ..query
            })
            .unwrap_err(),
        "resource cursor is invalid or stale; restart without the cursor"
    );
}

#[tokio::test]
async fn discovery_does_not_require_dummy_credentials_for_services_without_execution_credentials() {
    let mut config = base_fake_config();
    config.credentials.service.clear();
    let runtime = BrokerRuntime::new(config).await.unwrap();
    let service = runtime
        .service_capabilities(
            &IdentityContext::anonymous(),
            &default_execution_context(),
            "fake",
        )
        .await
        .unwrap();
    assert_eq!(service.availability.state, AvailabilityState::Available);
    assert_eq!(service.actions.len(), 1);
}

#[tokio::test]
async fn discovery_checks_managed_material_without_recording_use_and_fails_closed_on_store_error() {
    use crate::access::{CredentialState, Expiration};
    let mut config = jira_config();
    crate::postgresql::test_support::ManagedFixture::new()
        .await
        .configure(&mut config, false);
    config.credentials.connections.insert(
        "jira".into(),
        crate::ConnectionConfig {
            display_name: None,
            token_profiles: Some(vec!["atlassian-api-token".into()]),
            service_account_token_profiles: None,
            oauth: None,
        },
    );
    config.credentials.per_user.insert(
        "jira".into(),
        CredentialConfig {
            kind: "connection".into(),
            connection: Some("jira".into()),
            profile: None,
            provider: None,
            path: None,
            token_ref: None,
            username_ref: None,
            read_only: None,
        },
    );
    config.policy.grants[0].credential_mode = "per_user".into();
    let runtime = BrokerRuntime::new(config).await.unwrap();
    // The managed user's kind selects the connection's token.
    let summary = async |runtime: &BrokerRuntime| {
        let identity = IdentityContext {
            principal_kind: Some(crate::PrincipalKind::User),
            ..agent_one_identity()
        };
        let context = default_execution_context();
        let expected = runtime
            .service_capabilities(&identity, &context, "jira")
            .await
            .unwrap();
        let selection = runtime.discovery_selection().unwrap();
        let visible = selection.services(&identity, &context, Some("jira")).await;
        let fact = visible[0].personal_dependency().unwrap();
        assert_eq!(
            expected.personal_credential.as_ref(),
            Some(&fact.credential)
        );
        assert_eq!(
            visible[0].summary()["personalCredential"],
            json!(fact.credential)
        );
        let facts = selection
            .personal_dependencies(&identity, &context, Some("jira"), Utc::now())
            .await
            .unwrap();
        assert_eq!(facts.len(), 1);
        assert_eq!(facts[0].credential, fact.credential);
        assert_eq!(facts[0].invalid, fact.invalid);
        let prepared = visible[0].prepared().unwrap();
        let wire = serde_json::to_string(&prepared).unwrap();
        assert!(!wire.contains(&fact.key));
        assert!(fact.generation.is_empty() || !wire.contains(&fact.generation));
        assert!(!wire.contains("synthetic-personal-token"));
        let mut body = crate::JsonDocument::new();
        body.literal("{");
        prepared.clone().append_fields(&mut body).unwrap();
        body.literal("}");
        assert_eq!(
            body.into_chunks().flatten().collect::<Vec<_>>(),
            wire.as_bytes()
        );
        // The prepared view must match the owned projection even when the
        // credential is missing, disabled, expired or unreadable.
        assert_eq!(
            serde_json::to_vec(&prepared).unwrap(),
            serde_json::to_vec(&expected).unwrap()
        );
        (expected, fact.invalid)
    };
    let store = runtime.managed_store().unwrap();
    store
        .create_or_update_principal(
            crate::PrincipalWriteRequest {
                agent_token_issuance: crate::PrincipalAgentTokenIssuanceSetting::default(),
                role: crate::PrincipalRole::User,
                self_service_enabled: Some(false),
                principal_id: "agent-one".into(),
                kind: "user".into(),
                display_name: None,
                email: None,
                external_subject: None,
                created_by: "admin".into(),
            },
            &crate::ConfiguredExecutionContexts::from_config(None).unwrap(),
        )
        .await
        .unwrap();
    let (missing, invalid) = summary(&runtime).await;
    assert!(!invalid);
    assert!(missing.actions.is_empty());
    let missing = missing.personal_credential.as_ref().unwrap();
    assert_eq!(missing.state, CredentialState::SetupRequired);
    assert_eq!(missing.expiration, Expiration::NotApplicable);
    let request = crate::CredentialWriteRequest {
        owner_principal_id: "agent-one".into(),
        service: "jira".into(),
        name: "default".into(),
        profile: "atlassian-api-token".into(),
        credential_kind: "basic_api_token".into(),
        secret: json!({"username": "synthetic-user", "token": "synthetic-personal-token"}),
        metadata: json!({}),
        actor: "admin".into(),
    };
    store
        .upsert_user_credential(
            runtime.credential_key_ring().unwrap(),
            request.clone(),
            crate::CredentialManagementPurpose::Administrative,
        )
        .await
        .unwrap();
    let (good, invalid) = summary(&runtime).await;
    assert!(!invalid);
    assert_eq!(good.availability.state, AvailabilityState::Available);
    let good = good.personal_credential.as_ref().unwrap();
    assert_eq!(good.state, CredentialState::Available);
    assert_eq!(good.expiration, Expiration::Unknown);
    let conn =
        crate::postgresql::test_support::test_client(runtime.config.postgresql.as_ref().unwrap())
            .await;
    let last_used: Option<String> = conn
        .query_one("SELECT last_used_at FROM main.credentials", &[])
        .await
        .unwrap()
        .get(0);
    assert!(last_used.is_none());
    // Execution eligibility does not require self-service, and discovery must not either.
    conn.execute("UPDATE main.credentials SET status = 'disabled'", &[])
        .await
        .unwrap();
    let (disabled, _) = summary(&runtime).await;
    assert_eq!(
        disabled.personal_credential.as_ref().unwrap().state,
        CredentialState::SetupRequired
    );
    assert_eq!(disabled.availability.state, AvailabilityState::Unavailable);
    assert!(disabled.actions.is_empty());
    store
        .upsert_user_credential(
            runtime.credential_key_ring().unwrap(),
            crate::CredentialWriteRequest {
                metadata: json!({"expiresAt": "2000-01-01T00:00:00Z"}),
                ..request.clone()
            },
            crate::CredentialManagementPurpose::Administrative,
        )
        .await
        .unwrap();
    let (expired, invalid) = summary(&runtime).await;
    assert!(!invalid);
    assert!(expired.actions.is_empty());
    let expired = expired.personal_credential.as_ref().unwrap();
    assert_eq!(expired.state, CredentialState::Unavailable);
    assert_eq!(expired.expiration, Expiration::Expired);
    assert_eq!(expired.expires_at.as_deref(), Some("2000-01-01T00:00:00Z"));
    conn.execute(
        r#"UPDATE main.credentials SET metadata_json = '{"expiresAt":false}'"#,
        &[],
    )
    .await
    .unwrap();
    let (malformed, invalid) = summary(&runtime).await;
    assert!(invalid);
    assert!(malformed.actions.is_empty());
    let malformed = malformed.personal_credential.as_ref().unwrap();
    assert_eq!(malformed.state, CredentialState::Unavailable);
    assert_eq!(malformed.expiration, Expiration::Unknown);
    assert!(malformed.expires_at.is_none());
    store
        .upsert_user_credential(
            runtime.credential_key_ring().unwrap(),
            crate::CredentialWriteRequest {
                metadata: json!({"neverExpires": true}),
                ..request
            },
            crate::CredentialManagementPurpose::Administrative,
        )
        .await
        .unwrap();
    let (replacement, invalid) = summary(&runtime).await;
    assert!(!invalid);
    let replacement = replacement.personal_credential.as_ref().unwrap();
    assert_eq!(replacement.state, CredentialState::Available);
    assert_eq!(replacement.expiration, Expiration::Never);

    // A previously selected profile can be retained for cleanup. Its
    // metadata is private to the management view.
    conn.execute(
        "UPDATE main.credentials SET profile = 'retained-profile'",
        &[],
    )
    .await
    .unwrap();
    let (retained, invalid) = summary(&runtime).await;
    assert!(!invalid);
    let retained = retained.personal_credential.as_ref().unwrap();
    assert_eq!(retained.state, CredentialState::SetupRequired);
    assert_eq!(retained.expiration, Expiration::NotApplicable);
    conn.batch_execute("ALTER TABLE main.credentials RENAME TO missing_credentials")
        .await
        .unwrap();
    let (service, invalid) = summary(&runtime).await;
    assert!(!invalid);
    assert_eq!(
        service.personal_credential.as_ref().unwrap().state,
        CredentialState::Unknown
    );
    assert_eq!(service.availability.state, AvailabilityState::Unknown);
    assert_eq!(
        service.availability.requirements[0].resolution,
        "administrator"
    );
    assert_eq!(
        service.availability.requirements[0].reason,
        "operation_failed"
    );
    assert!(service.actions.is_empty());
}

/// The message of the input denial `identity` receives for a malformed
/// `jira.issue.view` call, which scope resolution rejects before policy and
/// before any upstream request.
async fn issue_view_denial(runtime: &BrokerRuntime, identity: IdentityContext) -> String {
    let response = runtime
        .invoke(
            governed(OperationContext {
                agent_request_id: "agent-input-denial".into(),
                broker_request_id: "broker-input-denial".into(),
                identity,
                service: "jira".into(),
                action: "issue.view".into(),
                source: SourceContext::unknown(),
            }),
            InvokeRequest::new(json!({"issue": 7})),
        )
        .await;
    assert_eq!(
        response.envelope.reason_code,
        Some(ReasonCode::InputInvalid.into())
    );
    response.envelope.reason.unwrap()
}

/// Scope resolution runs before policy, so a native input denial is
/// explained only when caller discovery lists the action: not under a token
/// whose resources miss every grant, nor once the winning grant's credential
/// is unusable.
#[tokio::test]
async fn native_input_denials_before_policy_follow_caller_discovery() {
    const PROVIDER: &str = "jira.issue.view inputs are invalid";
    let config = jira_config();
    let token = config.credentials.service["jira"]
        .token_ref
        .as_ref()
        .unwrap()
        .strip_prefix("file:")
        .unwrap()
        .to_owned();
    let runtime = BrokerRuntime::new(config).await.unwrap();
    let context = default_execution_context();
    let listed = async |identity: &IdentityContext| {
        runtime
            .api_services_for_identity(identity, &context)
            .await
            .iter()
            .any(|service| {
                service
                    .actions
                    .iter()
                    .any(|action| action.action == "issue.view")
            })
    };

    assert!(listed(&agent_one_identity()).await);
    assert_eq!(
        issue_view_denial(&runtime, agent_one_identity()).await,
        "jira.issue.view inputs are invalid: inputs.issue must be a string"
    );

    let restricted = shell_token_identity(json!({
        "allowedServices": ["jira"],
        "readOnly": false, "allowedExecutionContexts": ["default"],
        "serviceRestrictions": {"jira": {
            "actions": ["issue.view"],
            "resources": {"resourceIds": ["project-OTHER"]}
        }}
    }));
    assert!(!listed(&restricted).await);
    assert_eq!(issue_view_denial(&runtime, restricted).await, PROVIDER);

    fs::remove_file(&token).unwrap();
    assert!(!listed(&agent_one_identity()).await);
    assert_eq!(
        issue_view_denial(&runtime, agent_one_identity()).await,
        PROVIDER
    );
}

#[tokio::test]
async fn discovery_checks_confirmation_before_selection_and_keeps_admitted_bytes() {
    let mut config = managed_policy_fake_config().await;
    seed_managed_policy_grant(
        &config,
        ManagedPolicyGrantSeed {
            grant_id: "visible",
            grant_order: 0,
            subjects: vec!["group:anonymous"],
            service: "fake",
            actions: vec!["echo"],
            resources: json!({"resourceIds":["fake-project-TEST"]}),
            credential_mode: "service",
            priority: None,
            version: 1,
            generation: 7,
        },
    )
    .await;
    // The test owner already exists. Bind a new driver with an age limit
    // to that same owner, as in the live registration tests.
    let owner = configured_store(&config);
    let settings = config.postgresql.as_mut().unwrap();
    settings.policy_max_age = Some(Duration::from_secs(30));
    let driver = crate::postgresql::driver::Driver::new(settings);
    let store = Arc::new(crate::StorageScope::new(driver)).bind(owner.term().clone());
    let inputs = RuntimeInputs::from_process(&config, false, None, false, None).unwrap();
    let runtime = BrokerRuntime::new_with_audit_registry(
        config,
        Arc::new(AuditRuntimeRegistry::new()),
        Some(store),
        &inputs,
    )
    .await
    .unwrap();
    let caller = IdentityContext::anonymous();
    let context = default_execution_context();
    let assert_unavailable = || {
        assert_eq!(
            runtime.discovery_selection().err().unwrap().reason_code(),
            ReasonCode::ManagedStoreUnavailable
        );
        let admin = runtime.ungoverned_discovery_selection().unwrap();
        assert_eq!(admin.all_services().len(), 1);
        assert!(admin.policy_service_names(&caller, &context).is_empty());
    };
    runtime.publish_policy_versions();
    assert_unavailable();
    runtime
        .managed_store()
        .unwrap()
        .activate_request_snapshot()
        .await;
    // The read confirmed a pair. A matching grant generation alone
    // cannot authorize a different catalog even while that read is fresh.
    let mut mismatched = runtime.clone();
    Arc::make_mut(&mut mismatched.imported_catalog).revision += 1;
    assert_eq!(
        mismatched
            .discovery_selection()
            .err()
            .unwrap()
            .reason_code(),
        ReasonCode::ManagedStoreUnavailable
    );
    let admitted = runtime.discovery_selection().unwrap();
    assert_eq!(
        admitted.policy_service_names(&caller, &context),
        BTreeSet::from(["fake"])
    );
    let capability = admitted
        .services(&caller, &context, Some("fake"))
        .await
        .pop()
        .unwrap()
        .prepared()
        .unwrap();
    let bytes = serde_json::to_vec(&capability).unwrap();
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(31)).await;
    assert_unavailable();
    assert_eq!(serde_json::to_vec(&capability).unwrap(), bytes);
}

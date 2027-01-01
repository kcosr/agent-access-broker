fn context_registry(names: &[&str]) -> ConfiguredExecutionContexts {
    ConfiguredExecutionContexts::from_config(Some(&crate::ExecutionContextConfig {
        allowed_values: names.iter().map(|name| (*name).into()).collect(),
        default_context: names.first().map(|name| (*name).into()),
    }))
    .unwrap()
}

fn context_principal(
    mode: PrincipalAgentTokenIssuance,
    names: &[&str],
) -> PrincipalAgentTokenIssuanceSetting {
    PrincipalAgentTokenIssuanceSetting::new(mode, names.iter().map(|name| (*name).into()).collect())
        .unwrap()
}

fn context_group(mode: AgentTokenIssuanceMode, names: &[&str]) -> GroupAgentTokenIssuanceSetting {
    GroupAgentTokenIssuanceSetting::new(mode, names.iter().map(|name| (*name).into()).collect())
        .unwrap()
}

#[test]
fn issuance_context_settings_reject_noncanonical_contracts_and_sort_sets() {
    for value in [
        json!("read_only"),
        json!(null),
        json!({}),
        json!({"mode":"inherit"}),
        json!({"allowedExecutionContexts":[]}),
        json!({"mode":"inherit","allowedExecutionContexts":[],"extra":true}),
        json!({"mode":"inherit","allowedExecutionContexts":["internal"]}),
        json!({"mode":"disabled","allowedExecutionContexts":["internal"]}),
        json!({"mode":"read_only","allowedExecutionContexts":[]}),
        json!({"mode":"write_capable","allowedExecutionContexts":null}),
        json!({"mode":"write_capable","allowedExecutionContexts":["Internal"]}),
        json!({"mode":"write_capable","allowedExecutionContexts":["internal","internal"]}),
        json!({"mode":"write_capable","allowedExecutionContexts":[1]}),
    ] {
        assert!(
            serde_json::from_value::<PrincipalAgentTokenIssuanceSetting>(value.clone()).is_err(),
            "{value}"
        );
        assert!(
            serde_json::from_value::<GroupAgentTokenIssuanceSetting>(value.clone()).is_err(),
            "{value}"
        );
    }
    assert!(
        serde_json::from_value::<GroupAgentTokenIssuanceSetting>(
            json!({"mode":"inherit","allowedExecutionContexts":[]})
        )
        .is_err()
    );
    let setting: PrincipalAgentTokenIssuanceSetting = serde_json::from_value(
        json!({"mode":"write_capable","allowedExecutionContexts":["internal","external"]}),
    )
    .unwrap();
    assert_eq!(
        serde_json::to_value(&setting).unwrap(),
        json!({"mode":"write_capable","allowedExecutionContexts":["external","internal"]})
    );
    assert!(setting.validate(&context_registry(&["internal"])).is_err());
    assert!(
        PrincipalAgentTokenIssuanceSetting::new(
            PrincipalAgentTokenIssuance::ReadOnly,
            (0..65).map(|i| format!("ctx{i}")).collect()
        )
        .is_err()
    );
}

#[test]
fn issuance_context_resolution_keeps_per_context_winners_and_explicit_overrides() {
    let registry = context_registry(&["internal", "external", "future"]);
    let contributions = vec![
        (
            "internal-writers".into(),
            context_group(AgentTokenIssuanceMode::WriteCapable, &["internal"]),
        ),
        (
            "external-readers".into(),
            context_group(AgentTokenIssuanceMode::ReadOnly, &["external", "internal"]),
        ),
        (
            "a-writers".into(),
            context_group(AgentTokenIssuanceMode::WriteCapable, &["internal"]),
        ),
        (
            "a-writers".into(),
            context_group(AgentTokenIssuanceMode::WriteCapable, &["internal"]),
        ),
        ("disabled".into(), GroupAgentTokenIssuanceSetting::default()),
    ];
    let policy = agent_token_issuance::resolve_policy(
        &PrincipalAgentTokenIssuanceSetting::default(),
        contributions.clone(),
        &registry,
    );
    assert_eq!(
        serde_json::to_value(&policy).unwrap(),
        json!({"source":"groups","contexts":[
            {"executionContext":"internal","mode":"write_capable","groupIds":["a-writers","internal-writers"]},
            {"executionContext":"external","mode":"read_only","groupIds":["external-readers"]}
        ]})
    );
    let override_policy = agent_token_issuance::resolve_policy(
        &context_principal(PrincipalAgentTokenIssuance::ReadOnly, &["external"]),
        contributions.clone(),
        &registry,
    );
    assert_eq!(
        serde_json::to_value(override_policy).unwrap(),
        json!({"source":"user","contexts":[{"executionContext":"external","mode":"read_only","groupIds":[]}]})
    );
    let disabled = agent_token_issuance::resolve_policy(
        &context_principal(PrincipalAgentTokenIssuance::Disabled, &[]),
        contributions,
        &registry,
    );
    assert_eq!(
        serde_json::to_value(disabled).unwrap(),
        json!({"source":"user","contexts":[]})
    );
}

#[tokio::test]
async fn issuance_context_writes_validate_atomically_and_reordering_is_a_true_noop() {
    let (_temp, store) = identity_test_store().await;
    let registry = context_registry(&["internal", "external"]);
    let mut request = identity_user_request("alice");
    request.role = PrincipalRole::Admin;
    request.agent_token_issuance = context_principal(
        PrincipalAgentTokenIssuance::WriteCapable,
        &["internal", "external"],
    );
    let original = store
        .create_principal(request.clone(), &registry)
        .await
        .unwrap();
    let admin_token = access_token(&store, "alice", BrokerTokenClass::Admin)
        .await
        .unwrap();
    let mut group_request = issuance_group_request("writers", AgentTokenIssuanceMode::Disabled);
    group_request.agent_token_issuance =
        context_group(AgentTokenIssuanceMode::ReadOnly, &["internal", "external"]);
    let group = store.create_group(group_request, &registry).await.unwrap();
    reject_test_mutations(&store, "CREATE TRIGGER reject_principal_context_delete BEFORE DELETE ON principal_agent_token_issuance_contexts
         FOR EACH ROW EXECUTE FUNCTION main.reject_test_mutation();
         CREATE TRIGGER reject_group_context_delete BEFORE DELETE ON group_agent_token_issuance_contexts
         FOR EACH ROW EXECUTE FUNCTION main.reject_test_mutation();
         CREATE TRIGGER reject_principal_context_noop BEFORE UPDATE ON principals
         FOR EACH ROW EXECUTE FUNCTION main.reject_test_mutation();
         CREATE TRIGGER reject_group_context_noop BEFORE UPDATE ON groups
         FOR EACH ROW EXECUTE FUNCTION main.reject_test_mutation();").await;
    let mut policy = original.agent_token_issuance.clone();
    policy.allowed_execution_contexts.reverse();
    let mut patch = issuance_access_patch("alice", PrincipalAgentTokenIssuance::Disabled);
    patch.agent_token_issuance = Some(policy);
    let unchanged = store
        .patch_principal_access(patch, &registry)
        .await
        .unwrap();
    assert_eq!(unchanged.principal, original);
    let mut policy = group.agent_token_issuance.clone();
    policy.allowed_execution_contexts.reverse();
    let mut patch = issuance_group_patch("writers", AgentTokenIssuanceMode::Disabled);
    patch.agent_token_issuance = Some(policy);
    let unchanged = store
        .patch_group_with_effect(patch, &registry)
        .await
        .unwrap();
    assert_eq!(unchanged.group, group);
    assert!(unchanged.agent_token_issuance_change.is_none());
    // Registry validation precedes every write, including an otherwise valid role edit.
    let mut patch = issuance_access_patch("alice", PrincipalAgentTokenIssuance::Disabled);
    patch.role = Some(PrincipalRole::Auditor);
    patch.agent_token_issuance = Some(context_principal(
        PrincipalAgentTokenIssuance::ReadOnly,
        &["unknown"],
    ));
    assert!(matches!(
        store.patch_principal_access(patch, &registry).await,
        Err(ManagedStoreError::InputInvalid(_))
    ));
    assert_eq!(store.principal("alice").await.unwrap(), original);
    request.principal_id = "new-user".into();
    request.agent_token_issuance =
        context_principal(PrincipalAgentTokenIssuance::ReadOnly, &["unknown"]);
    assert!(
        store
            .create_or_update_principal(request, &registry)
            .await
            .is_err()
    );
    assert!(matches!(
        store.principal("new-user").await,
        Err(ManagedStoreError::PrincipalNotFound)
    ));
    store.pg_client().await.batch_execute("DROP TRIGGER reject_principal_context_delete ON principal_agent_token_issuance_contexts; DROP TRIGGER reject_group_context_delete ON group_agent_token_issuance_contexts;
         DROP TRIGGER reject_principal_context_noop ON principals; DROP TRIGGER reject_group_context_noop ON groups;").await.unwrap();
    let mut patch = issuance_access_patch("alice", PrincipalAgentTokenIssuance::Disabled);
    patch.agent_token_issuance = Some(context_principal(
        PrincipalAgentTokenIssuance::WriteCapable,
        &["external"],
    ));
    let changed = store
        .patch_principal_access(patch, &registry)
        .await
        .unwrap();
    assert_eq!(
        changed.previous_agent_token_issuance,
        original.agent_token_issuance
    );
    assert_eq!(
        changed
            .principal
            .agent_token_issuance
            .allowed_execution_contexts,
        ["external"]
    );
    assert_eq!(changed.principal.role, PrincipalRole::Admin);
    assert!(changed.revoked_admin_token_ids.is_empty());
    assert!(changed.removed_services.is_empty());
    assert!(
        store
            .broker_token(&admin_token.record.token_id)
            .await
            .unwrap()
            .revoked_at
            .is_none()
    );
    let mut patch = issuance_group_patch("writers", AgentTokenIssuanceMode::Disabled);
    patch.agent_token_issuance = Some(context_group(
        AgentTokenIssuanceMode::ReadOnly,
        &["internal"],
    ));
    let changed = store
        .patch_group_with_effect(patch, &registry)
        .await
        .unwrap();
    let change = changed.agent_token_issuance_change.unwrap();
    assert_eq!(change.previous, group.agent_token_issuance);
    assert_eq!(change.current.allowed_execution_contexts, ["internal"]);
    assert_eq!(change.current.mode, change.previous.mode);
}

#[tokio::test]
async fn issuance_context_transactions_reject_whole_requests_and_preserve_issued_tokens() {
    let (_temp, store) = identity_test_store().await;
    let registry = context_registry(&["internal", "external", "future"]);
    let environment =
        AgentTokenIssuanceEnvironment::new(AgentTokenIssuanceAuthority::Managed, registry.clone());
    store
        .create_principal(identity_user_request("alice"), &registry)
        .await
        .unwrap();
    for (id, mode, contexts) in [
        (
            "writers",
            AgentTokenIssuanceMode::WriteCapable,
            &["internal"][..],
        ),
        (
            "readers",
            AgentTokenIssuanceMode::ReadOnly,
            &["external"][..],
        ),
    ] {
        let mut request = issuance_group_request(id, AgentTokenIssuanceMode::Disabled);
        request.agent_token_issuance = context_group(mode, contexts);
        store.create_group(request, &registry).await.unwrap();
        store.add_group("alice", id, "admin").await.unwrap();
    }
    let hasher = broker_token_hasher_for_test(76);
    let issue = async |contexts: &[&str], read_only| {
        let mut request = issuance_request("alice", read_only);
        request.scopes["allowedExecutionContexts"] = json!(contexts);
        store
            .issue_self_agent_token(&hasher, request, &environment)
            .await
    };
    let internal = issue(&["internal"], false).await.unwrap();
    let mixed = issue(&["internal", "external"], true).await.unwrap();
    assert_eq!(
        mixed.issuance_policy.as_ref().unwrap(),
        &store
            .agent_token_issuance_policy("alice", &environment)
            .await
            .unwrap()
    );
    for (contexts, read_only, category) in [
        (
            &["external"][..],
            false,
            TokenIssuanceDenial::ReadOnlyRequired,
        ),
        (
            &["internal", "external"][..],
            false,
            TokenIssuanceDenial::ReadOnlyRequired,
        ),
        (
            &["external", "future"][..],
            false,
            TokenIssuanceDenial::ContextNotAllowed,
        ),
        (
            &["future"][..],
            true,
            TokenIssuanceDenial::ContextNotAllowed,
        ),
    ] {
        assert!(
            matches!(issue(contexts, read_only).await, Err(ManagedStoreError::TokenIssuanceDenied { category: actual }) if actual == category)
        );
    }
    assert_eq!(
        store
            .list_self_agent_tokens("alice", true, true)
            .await
            .unwrap()
            .len(),
        2
    );
    let saved = store.broker_token(&internal.record.token_id).await.unwrap();
    store
        .patch_principal_access(
            issuance_access_patch("alice", PrincipalAgentTokenIssuance::Disabled),
            &registry,
        )
        .await
        .unwrap();
    assert!(matches!(
        issue(&["future"], false).await,
        Err(ManagedStoreError::TokenIssuanceDenied {
            category: TokenIssuanceDenial::Disabled
        })
    ));
    assert_eq!(
        serde_json::to_value(store.broker_token(&internal.record.token_id).await.unwrap()).unwrap(),
        serde_json::to_value(saved).unwrap()
    );
    let mut admin_request = BrokerTokenIssueRequest {
        principal_id: "alice".into(),
        name: "admin-issued".into(),
        token_class: BrokerTokenClass::AgentInvoke,
        scopes: json!({"readOnly":false,"allowedExecutionContexts":["external"]}),
        expires_at: None,
        created_by: "admin".into(),
    };
    assert!(
        store
            .issue_broker_token(&hasher, admin_request.clone())
            .await
            .unwrap()
            .issuance_policy
            .is_none()
    );
    admin_request.name = "second-admin-issued".into();
    assert!(
        store
            .issue_broker_token(&hasher, admin_request)
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn issuance_context_retirement_always_checks_principals_but_only_active_authority_groups() {
    let (_temp, store) = identity_test_store().await;
    let registry = context_registry(&["principal-context", "group-context"]);
    let mut request = identity_user_request("alice");
    request.agent_token_issuance = context_principal(
        PrincipalAgentTokenIssuance::ReadOnly,
        &["principal-context"],
    );
    store.create_principal(request, &registry).await.unwrap();
    store.set_principal_enabled("alice", false).await.unwrap();
    let mut group_request = issuance_group_request("dormant", AgentTokenIssuanceMode::Disabled);
    group_request.agent_token_issuance =
        context_group(AgentTokenIssuanceMode::ReadOnly, &["group-context"]);
    store.create_group(group_request, &registry).await.unwrap();
    let mut patch = issuance_group_patch("dormant", AgentTokenIssuanceMode::Disabled);
    patch.agent_token_issuance = None;
    patch.status = Some("disabled".into());
    store.patch_group(patch, &registry).await.unwrap();
    let retained_principal = context_registry(&["principal-context"]);
    assert!(
        store
            .validate_agent_token_issuance_context_references(&AgentTokenIssuanceEnvironment::new(
                AgentTokenIssuanceAuthority::Toml,
                retained_principal.clone()
            ))
            .await
            .is_ok()
    );
    assert!(
        store
            .validate_agent_token_issuance_context_references(&AgentTokenIssuanceEnvironment::new(
                AgentTokenIssuanceAuthority::Managed,
                retained_principal
            ))
            .await
            .is_err()
    );
    for authority in [
        AgentTokenIssuanceAuthority::Toml,
        AgentTokenIssuanceAuthority::Managed,
    ] {
        assert!(
            store
                .validate_agent_token_issuance_context_references(
                    &AgentTokenIssuanceEnvironment::new(
                        authority,
                        context_registry(&["group-context"])
                    )
                )
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn issuance_context_current_schema_validation_uses_one_snapshot_during_policy_write() {
    let store = crate::postgresql::test_support::ManagedFixture::new()
        .await
        .store();
    let mut request = identity_user_request("alice");
    request.agent_token_issuance = test_principal_issuance(PrincipalAgentTokenIssuance::ReadOnly);
    store
        .create_principal(request, &test_execution_contexts())
        .await
        .unwrap();
    let tx = store.begin(Class::Integrity).await.unwrap();
    schema::admit(tx.raw()).await.unwrap();
    let before = principal_by_id_without_groups(&tx, "alice").await.unwrap();
    let writer = store.pg_client().await;
    writer
        .batch_execute(
            "BEGIN;
        DELETE FROM principal_agent_token_issuance_contexts WHERE principal_id='alice';
        UPDATE principals SET agent_token_issuance='disabled' WHERE principal_id='alice';
        COMMIT",
        )
        .await
        .unwrap();
    let during = principal_by_id_without_groups(&tx, "alice").await.unwrap();
    assert_eq!(before, during);
    verify_material_at(&tx, None).await.unwrap();
    tx.commit().await.unwrap();
    store.check_ready(None).await.unwrap();
    let fresh = store.begin(Class::Read).await.unwrap();
    assert_ne!(
        before,
        principal_by_id_without_groups(&fresh, "alice")
            .await
            .unwrap()
    );
    fresh.commit().await.unwrap();
}

#[tokio::test]
async fn issuance_context_stale_projection_conflicts_without_relabeling_writes_or_corruption() {
    for inherited in [false, true] {
        let (_temp, store) = identity_test_store().await;
        let previous_registry = test_execution_contexts();
        let registry = context_registry(&["default", "new-context"]);
        let previous_environment = AgentTokenIssuanceEnvironment::new(
            AgentTokenIssuanceAuthority::Managed,
            previous_registry.clone(),
        );
        let environment = AgentTokenIssuanceEnvironment::new(
            AgentTokenIssuanceAuthority::Managed,
            registry.clone(),
        );
        store
            .create_principal(identity_user_request("alice"), &previous_registry)
            .await
            .unwrap();
        if inherited {
            let mut request = issuance_group_request("issuers", AgentTokenIssuanceMode::Disabled);
            request.agent_token_issuance = context_group(
                AgentTokenIssuanceMode::ReadOnly,
                &["default", "new-context"],
            );
            // Submitted contexts remain a request error under the older registry.
            assert!(matches!(
                store
                    .create_group(request.clone(), &previous_registry)
                    .await,
                Err(ManagedStoreError::InputInvalid(_))
            ));
            store.create_group(request, &registry).await.unwrap();
            store.add_group("alice", "issuers", "admin").await.unwrap();
        } else {
            let mut patch = issuance_access_patch("alice", PrincipalAgentTokenIssuance::Disabled);
            patch.agent_token_issuance = Some(context_principal(
                PrincipalAgentTokenIssuance::ReadOnly,
                &["default", "new-context"],
            ));
            assert!(matches!(
                store
                    .patch_principal_access(patch.clone(), &previous_registry)
                    .await,
                Err(ManagedStoreError::InputInvalid(_))
            ));
            store
                .patch_principal_access(patch, &registry)
                .await
                .unwrap();
        }
        assert!(matches!(
            store
                .agent_token_issuance_policy("alice", &previous_environment)
                .await,
            Err(ManagedStoreError::VersionConflict)
        ));
        let fresh = store
            .agent_token_issuance_policy("alice", &environment)
            .await
            .unwrap();
        assert_eq!(
            fresh
                .contexts
                .iter()
                .map(|row| row.execution_context.as_str())
                .collect::<Vec<_>>(),
            ["default", "new-context"]
        );
        let hasher = broker_token_hasher_for_test(79);
        assert!(matches!(
            store
                .issue_self_agent_token(
                    &hasher,
                    issuance_request("alice", true),
                    &previous_environment
                )
                .await,
            Err(ManagedStoreError::VersionConflict)
        ));
        assert!(
            store
                .list_self_agent_tokens("alice", true, true)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            store
                .issue_self_agent_token(&hasher, issuance_request("alice", true), &environment)
                .await
                .is_ok()
        );
        // Malformed stored data is corruption, even when the snapshot is stale.
        let table = if inherited {
            "group_agent_token_issuance_contexts"
        } else {
            "principal_agent_token_issuance_contexts"
        };
        store.pg_client().await.execute(&format!("UPDATE {table} SET execution_context='Invalid' WHERE execution_context='new-context'"),&[]).await.unwrap();
        assert!(matches!(
            store
                .agent_token_issuance_policy("alice", &previous_environment)
                .await,
            Err(ManagedStoreError::SchemaInvalid(_))
        ));
    }
}

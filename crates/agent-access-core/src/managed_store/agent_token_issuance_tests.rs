fn issuance_access_patch(
    id: &str,
    setting: PrincipalAgentTokenIssuance,
) -> PrincipalAccessPatchRequest {
    PrincipalAccessPatchRequest {
        principal_id: id.into(),
        role: None,
        self_service_enabled: None,
        agent_token_issuance: Some(test_principal_issuance(setting)),
        actor: "admin".into(),
    }
}

fn issuance_group_request(id: &str, mode: AgentTokenIssuanceMode) -> GroupWriteRequest {
    GroupWriteRequest {
        group_id: id.into(),
        display_name: None,
        description: None,
        auto_enroll_new_microsoft_users: false,
        agent_token_issuance: test_group_issuance(mode),
        created_by: "admin".into(),
    }
}

fn issuance_group_patch(id: &str, mode: AgentTokenIssuanceMode) -> GroupPatchRequest {
    GroupPatchRequest {
        group_id: id.into(),
        display_name: None,
        description: None,
        status: None,
        auto_enroll_new_microsoft_users: None,
        agent_token_issuance: Some(test_group_issuance(mode)),
        updated_by: "policy-admin".into(),
    }
}

fn issuance_request(id: &str, read_only: bool) -> SelfAgentTokenIssueRequest {
    SelfAgentTokenIssueRequest {
        principal_id: id.into(),
        name: "agent".into(),
        scopes: json!({"allowedExecutionContexts": ["default"], "readOnly": read_only}),
        expires_at: None,
        created_by: id.into(),
    }
}

#[test]
fn agent_token_issuance_resolution_covers_all_modes_overrides_and_group_provenance() {
    use AgentTokenIssuanceMode::{Disabled, ReadOnly, WriteCapable};
    use AgentTokenIssuanceSource::{Default, Groups, User};
    for first in [Disabled, ReadOnly, WriteCapable] {
        for second in [Disabled, ReadOnly, WriteCapable] {
            let contributions = vec![
                ("z".into(), test_group_issuance(first)),
                ("a".into(), test_group_issuance(second)),
                ("z".into(), test_group_issuance(first)),
            ];
            let mode = first.max(second);
            let expected_ids = [("a", second), ("z", first)]
                .into_iter()
                .filter(|(_, value)| *value == mode && mode != Disabled)
                .map(|(id, _)| id.to_string())
                .collect::<Vec<_>>();
            for (setting, override_mode) in [
                (PrincipalAgentTokenIssuance::Inherit, None),
                (PrincipalAgentTokenIssuance::Disabled, Some(Disabled)),
                (PrincipalAgentTokenIssuance::ReadOnly, Some(ReadOnly)),
                (
                    PrincipalAgentTokenIssuance::WriteCapable,
                    Some(WriteCapable),
                ),
            ] {
                let resolved = agent_token_issuance::resolve_policy(
                    &test_principal_issuance(setting),
                    contributions.clone(),
                    &test_execution_contexts(),
                );
                let expected_mode = override_mode.unwrap_or(mode);
                assert_eq!(
                    resolved.contexts,
                    if expected_mode == Disabled {
                        vec![]
                    } else {
                        vec![AgentTokenIssuanceContextPolicy {
                            execution_context: "default".into(),
                            mode: expected_mode,
                            group_ids: if override_mode.is_some() {
                                vec![]
                            } else {
                                expected_ids.clone()
                            },
                        }]
                    }
                );
                assert_eq!(
                    resolved.source,
                    if override_mode.is_some() {
                        User
                    } else if mode == Disabled {
                        Default
                    } else {
                        Groups
                    }
                );
            }
        }
    }
    let empty = agent_token_issuance::resolve_policy(
        &PrincipalAgentTokenIssuanceSetting::default(),
        [],
        &test_execution_contexts(),
    );
    assert!(empty.contexts.is_empty());
    assert_eq!(empty.source, Default);
}

#[tokio::test]
async fn agent_token_issuance_settings_are_strict_and_default_to_no_permission() {
    for value in [
        json!(null),
        json!(true),
        json!(1),
        json!("readOnly"),
        json!("READ_ONLY"),
        json!("unknown"),
    ] {
        assert!(serde_json::from_value::<PrincipalAgentTokenIssuance>(value.clone()).is_err());
        assert!(serde_json::from_value::<AgentTokenIssuanceMode>(value).is_err());
    }
    assert!(serde_json::from_value::<AgentTokenIssuanceMode>(json!("inherit")).is_err());
    let body = json!({"principalId":"alice","kind":"user","createdBy":"admin"});
    let request: PrincipalWriteRequest = serde_json::from_value(body.clone()).unwrap();
    assert_eq!(
        request.agent_token_issuance,
        test_principal_issuance(PrincipalAgentTokenIssuance::Inherit)
    );
    let mut invalid = body;
    invalid["agentTokenIssuance"] = Value::Null;
    assert!(serde_json::from_value::<PrincipalWriteRequest>(invalid).is_err());
    let (_temp, store) = identity_test_store().await;
    let principal = store
        .create_principal(request, &test_execution_contexts())
        .await
        .unwrap();
    assert_eq!(
        principal.agent_token_issuance,
        test_principal_issuance(PrincipalAgentTokenIssuance::Inherit)
    );
    let group = store
        .create_group(
            issuance_group_request("default", AgentTokenIssuanceMode::Disabled),
            &test_execution_contexts(),
        )
        .await
        .unwrap();
    assert_eq!(
        serde_json::to_value(group).unwrap()["agentTokenIssuance"],
        json!({"mode":"disabled","allowedExecutionContexts":[]})
    );
    let conn = store.pg_client().await;
    for value in ["NULL", "'unknown'", "1", "'READ_ONLY'"] {
        assert!(
            conn.execute(
                &format!(
                    "UPDATE principals SET agent_token_issuance={value} WHERE principal_id='alice'"
                ),
                &[]
            )
            .await
            .is_err()
        );
        assert!(
            conn.execute(
                &format!("UPDATE groups SET agent_token_issuance={value} WHERE group_id='default'"),
                &[]
            )
            .await
            .is_err()
        );
    }
    assert!(
        conn.execute(
            "UPDATE groups SET agent_token_issuance='inherit' WHERE group_id='default'",
            &[]
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn agent_token_issuance_policy_writes_preserve_profile_role_memberships_and_noop_timestamps()
{
    let (_temp, store) = identity_test_store().await;
    let mut request = identity_user_request("alice");
    request.role = PrincipalRole::Admin;
    request.agent_token_issuance = test_principal_issuance(PrincipalAgentTokenIssuance::ReadOnly);
    let original = store
        .create_principal(request.clone(), &test_execution_contexts())
        .await
        .unwrap();
    let admin_token = access_token(&store, "alice", BrokerTokenClass::Admin)
        .await
        .unwrap();
    request.agent_token_issuance =
        test_principal_issuance(PrincipalAgentTokenIssuance::WriteCapable);
    assert_eq!(
        store
            .create_or_update_principal(request, &test_execution_contexts())
            .await
            .unwrap()
            .agent_token_issuance,
        test_principal_issuance(PrincipalAgentTokenIssuance::ReadOnly)
    );
    store
        .patch_principal(PrincipalPatchRequest {
            principal_id: "alice".into(),
            display_name: Some(Some("Updated".into())),
            email: None,
            status: None,
        })
        .await
        .unwrap();
    assert_eq!(
        store.principal("alice").await.unwrap().agent_token_issuance,
        original.agent_token_issuance
    );
    let changed = store
        .patch_principal_access(
            issuance_access_patch("alice", PrincipalAgentTokenIssuance::Disabled),
            &test_execution_contexts(),
        )
        .await
        .unwrap();
    assert_eq!(
        changed.previous_agent_token_issuance,
        test_principal_issuance(PrincipalAgentTokenIssuance::ReadOnly)
    );
    assert_eq!(changed.principal.role, PrincipalRole::Admin);
    assert!(changed.revoked_admin_token_ids.is_empty());
    assert!(changed.removed_services.is_empty());
    assert!(
        store
            .resolve_broker_token(&broker_token_hasher_for_test(9), &admin_token.token)
            .await
            .is_ok()
    );
    let manager = access_principal(
        &store,
        "manager",
        "user",
        PrincipalRole::ServicePolicyManager,
        None,
    )
    .await
    .unwrap();
    store
        .put_service_policy_management_assignment(ServicePolicyManagementAssignmentPutRequest {
            principal_id: manager.principal_id,
            service: "jira".into(),
            created_by: "admin".into(),
        })
        .await
        .unwrap();
    let manager_change = store
        .patch_principal_access(
            issuance_access_patch("manager", PrincipalAgentTokenIssuance::WriteCapable),
            &test_execution_contexts(),
        )
        .await
        .unwrap();
    assert!(manager_change.removed_services.is_empty());
    assert_eq!(
        store
            .effective_service_policy_management_services("manager")
            .await
            .unwrap(),
        ["jira"]
    );
    let mut group_request = issuance_group_request("readers", AgentTokenIssuanceMode::ReadOnly);
    group_request.auto_enroll_new_microsoft_users = true;
    let created = store
        .create_group_with_effect(group_request, &test_execution_contexts())
        .await
        .unwrap();
    assert_eq!(
        created.agent_token_issuance_change,
        Some(GroupAgentTokenIssuanceChange {
            previous: test_group_issuance(AgentTokenIssuanceMode::Disabled),
            current: test_group_issuance(AgentTokenIssuanceMode::ReadOnly)
        })
    );
    store.add_group("alice", "readers", "admin").await.unwrap();
    let changed_group = store
        .patch_group_with_effect(
            issuance_group_patch("readers", AgentTokenIssuanceMode::WriteCapable),
            &test_execution_contexts(),
        )
        .await
        .unwrap();
    assert!(changed_group.group.auto_enroll_new_microsoft_users);
    assert!(changed_group.auto_enrollment_change.is_none());
    assert_eq!(
        changed_group.agent_token_issuance_change,
        Some(GroupAgentTokenIssuanceChange {
            previous: test_group_issuance(AgentTokenIssuanceMode::ReadOnly),
            current: test_group_issuance(AgentTokenIssuanceMode::WriteCapable)
        })
    );
    assert_eq!(store.groups("alice").await.unwrap(), ["readers"]);
    reject_test_mutations(
        &store,
        "CREATE TRIGGER forbid_principal_policy_noop BEFORE UPDATE ON principals
         FOR EACH ROW WHEN (OLD.principal_id='alice') EXECUTE FUNCTION main.reject_test_mutation();
         CREATE TRIGGER forbid_group_policy_noop BEFORE UPDATE ON groups
         FOR EACH ROW WHEN (OLD.group_id='readers') EXECUTE FUNCTION main.reject_test_mutation();",
    )
    .await;
    let same = store
        .patch_principal_access(
            issuance_access_patch("alice", PrincipalAgentTokenIssuance::Disabled),
            &test_execution_contexts(),
        )
        .await
        .unwrap();
    assert_eq!(same.principal.updated_at, changed.principal.updated_at);
    let same_group = store
        .patch_group_with_effect(
            issuance_group_patch("readers", AgentTokenIssuanceMode::WriteCapable),
            &test_execution_contexts(),
        )
        .await
        .unwrap();
    assert_eq!(same_group.group, changed_group.group);
    assert!(same_group.agent_token_issuance_change.is_none());
}

#[tokio::test]
async fn agent_token_issuance_membership_is_active_deduplicated_and_managed_only() {
    let (_temp, store) = identity_test_store().await;
    let provider = enrollment_fixture(&store).await;
    store
        .patch_group(
            issuance_group_patch("mapped", AgentTokenIssuanceMode::WriteCapable),
            &test_execution_contexts(),
        )
        .await
        .unwrap();
    store
        .create_group(
            issuance_group_request("readers", AgentTokenIssuanceMode::ReadOnly),
            &test_execution_contexts(),
        )
        .await
        .unwrap();
    let now = normalized_now_string();
    enrollment_succeeded(
        store
            .complete_oidc_login(
                &broker_token_hasher_for_test(91),
                test_oidc_completion_request(
                    1,
                    provider.config_generation,
                    TEST_OIDC_USER,
                    "alice",
                    &[TEST_EXTERNAL_GROUP_A],
                    &now,
                ),
            )
            .await
            .unwrap(),
        true,
    );
    store.add_group("alice", "readers", "admin").await.unwrap();
    store.add_group("alice", "mapped", "admin").await.unwrap();
    let policy = store
        .agent_token_issuance_policy(
            "alice",
            &test_issuance_environment(AgentTokenIssuanceAuthority::Managed),
        )
        .await
        .unwrap();
    assert_eq!(
        policy
            .contexts
            .first()
            .map(|row| row.mode)
            .unwrap_or(AgentTokenIssuanceMode::Disabled),
        AgentTokenIssuanceMode::WriteCapable
    );
    assert_eq!(
        policy
            .contexts
            .iter()
            .flat_map(|row| row.group_ids.iter())
            .collect::<Vec<_>>(),
        ["mapped"]
    );
    assert_eq!(
        store
            .agent_token_issuance_policy(
                "alice",
                &test_issuance_environment(AgentTokenIssuanceAuthority::Toml)
            )
            .await
            .unwrap()
            .contexts
            .first()
            .map(|row| row.mode)
            .unwrap_or(AgentTokenIssuanceMode::Disabled),
        AgentTokenIssuanceMode::Disabled
    );
    let later = normalized_timestamp(
        DateTime::parse_from_rfc3339(&now)
            .unwrap()
            .with_timezone(&Utc)
            + Duration::seconds(3_601),
    );
    let at = async |timestamp: &str| {
        let tx = store.begin(Class::Snapshot).await.unwrap();
        let principal = principal_by_id_without_groups(&tx, "alice").await.unwrap();
        let policy = agent_token_issuance::policy_at_conn(
            false,
            &tx,
            &principal,
            &test_issuance_environment(AgentTokenIssuanceAuthority::Managed),
            timestamp,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        policy
    };
    assert_eq!(at(&later).await.contexts[0].group_ids, ["mapped"]); // Local contribution survives external expiry.
    store.remove_group("alice", "mapped").await.unwrap();
    assert_eq!(
        at(&now).await.contexts[0].mode,
        AgentTokenIssuanceMode::WriteCapable
    );
    assert_eq!(at(&later).await.contexts[0].group_ids, ["readers"]);
    let mut patch = issuance_group_patch("mapped", AgentTokenIssuanceMode::WriteCapable);
    patch.status = Some("disabled".into());
    store
        .patch_group(patch, &test_execution_contexts())
        .await
        .unwrap();
    assert_eq!(at(&now).await.contexts[0].group_ids, ["readers"]);
    for (setting, mode) in [
        (
            PrincipalAgentTokenIssuance::Disabled,
            AgentTokenIssuanceMode::Disabled,
        ),
        (
            PrincipalAgentTokenIssuance::WriteCapable,
            AgentTokenIssuanceMode::WriteCapable,
        ),
    ] {
        store
            .patch_principal_access(
                issuance_access_patch("alice", setting),
                &test_execution_contexts(),
            )
            .await
            .unwrap();
        for authority in [
            &test_issuance_environment(AgentTokenIssuanceAuthority::Managed),
            &test_issuance_environment(AgentTokenIssuanceAuthority::Toml),
        ] {
            let policy = store
                .agent_token_issuance_policy("alice", authority)
                .await
                .unwrap();
            assert_eq!(
                policy
                    .contexts
                    .first()
                    .map(|row| row.mode)
                    .unwrap_or(AgentTokenIssuanceMode::Disabled),
                mode
            );
            assert_eq!(policy.source, AgentTokenIssuanceSource::User);
            assert!(
                policy
                    .contexts
                    .iter()
                    .flat_map(|row| row.group_ids.iter())
                    .collect::<Vec<_>>()
                    .is_empty()
            );
        }
    }
}

#[tokio::test]
async fn agent_token_issuance_enforces_personal_modes_and_keeps_administrative_and_existing_tokens_independent()
 {
    let (_temp, store) = identity_test_store().await;
    create_alice(&store).await;
    let hasher = broker_token_hasher_for_test(92);
    for (setting, mode) in [
        (
            PrincipalAgentTokenIssuance::Inherit,
            AgentTokenIssuanceMode::Disabled,
        ),
        (
            PrincipalAgentTokenIssuance::Disabled,
            AgentTokenIssuanceMode::Disabled,
        ),
        (
            PrincipalAgentTokenIssuance::ReadOnly,
            AgentTokenIssuanceMode::ReadOnly,
        ),
        (
            PrincipalAgentTokenIssuance::WriteCapable,
            AgentTokenIssuanceMode::WriteCapable,
        ),
    ] {
        store
            .patch_principal_access(
                issuance_access_patch("alice", setting),
                &test_execution_contexts(),
            )
            .await
            .unwrap();
        for read_only in [true, false] {
            let result = store
                .issue_self_agent_token(
                    &hasher,
                    issuance_request("alice", read_only),
                    &test_issuance_environment(AgentTokenIssuanceAuthority::Managed),
                )
                .await;
            match (mode, read_only) {
                (AgentTokenIssuanceMode::Disabled, _) => assert!(matches!(
                    result,
                    Err(ManagedStoreError::TokenIssuanceDenied {
                        category: TokenIssuanceDenial::Disabled
                    })
                )),
                (AgentTokenIssuanceMode::ReadOnly, false) => assert!(matches!(
                    result,
                    Err(ManagedStoreError::TokenIssuanceDenied {
                        category: TokenIssuanceDenial::ReadOnlyRequired
                    })
                )),
                _ => {
                    let issued = result.unwrap();
                    assert_eq!(issued.record.scopes["readOnly"], read_only);
                    assert_eq!(
                        issued.issuance_policy.as_ref().unwrap().contexts[0].mode,
                        mode
                    );
                    assert!(
                        serde_json::to_value(&issued)
                            .unwrap()
                            .get("issuancePolicy")
                            .is_none()
                    );
                }
            }
        }
    }
    let issued = store
        .issue_self_agent_token(
            &hasher,
            issuance_request("alice", false),
            &test_issuance_environment(AgentTokenIssuanceAuthority::Managed),
        )
        .await
        .unwrap();
    store
        .patch_principal_access(
            issuance_access_patch("alice", PrincipalAgentTokenIssuance::Disabled),
            &test_execution_contexts(),
        )
        .await
        .unwrap();
    assert_eq!(
        issued.issuance_policy.unwrap().contexts[0].mode,
        AgentTokenIssuanceMode::WriteCapable
    );
    assert_eq!(
        store
            .resolve_broker_token(&hasher, &issued.token)
            .await
            .unwrap()
            .scopes["readOnly"],
        false
    );
    access_patch(&store, "alice", None, Some(false))
        .await
        .unwrap();
    // Equal creator and owner must not turn the admitted administrative route into personal issuance.
    let administrative = store
        .issue_broker_token(
            &hasher,
            BrokerTokenIssueRequest {
                principal_id: "alice".into(),
                name: "admin issued".into(),
                token_class: BrokerTokenClass::AgentInvoke,
                scopes: issuance_request("alice", false).scopes,
                expires_at: None,
                created_by: "alice".into(),
            },
        )
        .await
        .unwrap();
    assert!(administrative.issuance_policy.is_none());
    assert!(matches!(
        store
            .issue_self_agent_token(
                &hasher,
                issuance_request("alice", true),
                &test_issuance_environment(AgentTokenIssuanceAuthority::Managed)
            )
            .await,
        Err(ManagedStoreError::SelfServiceDisabled)
    ));
    store.set_principal_enabled("alice", false).await.unwrap();
    assert!(matches!(
        store
            .issue_self_agent_token(
                &hasher,
                issuance_request("alice", true),
                &test_issuance_environment(AgentTokenIssuanceAuthority::Managed)
            )
            .await,
        Err(ManagedStoreError::PrincipalDisabled)
    ));
    for kind in ["system", "service_account"] {
        access_principal(&store, kind, kind, PrincipalRole::User, None)
            .await
            .unwrap();
        store
            .patch_principal_access(
                issuance_access_patch(kind, PrincipalAgentTokenIssuance::WriteCapable),
                &test_execution_contexts(),
            )
            .await
            .unwrap();
        let result = store
            .issue_self_agent_token(
                &hasher,
                issuance_request(kind, true),
                &test_issuance_environment(AgentTokenIssuanceAuthority::Toml),
            )
            .await;
        if kind == "system" {
            assert_eq!(
                result.unwrap().issuance_policy.unwrap().source,
                AgentTokenIssuanceSource::User
            );
        } else {
            assert!(matches!(
                result,
                Err(ManagedStoreError::SelfServiceDisabled)
            ));
        }
    }
}

#[tokio::test]
async fn agent_token_issuance_waits_for_current_policy_and_membership_before_inserting() {
    for mutation in ["principal", "group", "membership"] {
        let (_temp, store) = identity_test_store().await;
        create_alice(&store).await;
        store
            .create_group(
                issuance_group_request("writers", AgentTokenIssuanceMode::WriteCapable),
                &test_execution_contexts(),
            )
            .await
            .unwrap();
        store.add_group("alice", "writers", "admin").await.unwrap();
        let other = store.for_reload();
        let tx = store.test_writer().await;
        match mutation {
            "principal" => tx.raw().batch_execute("UPDATE principals SET agent_token_issuance='disabled' WHERE principal_id='alice'; DELETE FROM principal_agent_token_issuance_contexts WHERE principal_id='alice'").await,
            "group" => tx.raw().batch_execute("UPDATE groups SET agent_token_issuance='disabled' WHERE group_id='writers'; DELETE FROM group_agent_token_issuance_contexts WHERE group_id='writers'").await,
            "membership" => tx.raw().batch_execute("DELETE FROM principal_groups WHERE principal_id='alice'").await,
            _ => unreachable!(),
        }
        .unwrap();
        let attempt = async {
            other
                .issue_self_agent_token(
                    &broker_token_hasher_for_test(93),
                    issuance_request("alice", false),
                    &test_issuance_environment(AgentTokenIssuanceAuthority::Managed),
                )
                .await
        };
        let (result, ()) = tokio::join!(attempt, commit_after_contender(tx));
        assert!(
            matches!(
                result,
                Err(ManagedStoreError::TokenIssuanceDenied {
                    category: TokenIssuanceDenial::Disabled
                })
            ),
            "{mutation}"
        );
        assert!(
            store
                .list_self_agent_tokens("alice", true, true)
                .await
                .unwrap()
                .is_empty()
        );
    }
}

#[tokio::test]
async fn agent_token_issuance_uses_post_wait_time_for_external_membership_expiry() {
    let (_temp, store) = identity_test_store().await;
    let provider = enrollment_fixture(&store).await;
    store
        .patch_group(
            issuance_group_patch("mapped", AgentTokenIssuanceMode::ReadOnly),
            &test_execution_contexts(),
        )
        .await
        .unwrap();
    enrollment_succeeded(
        store
            .complete_oidc_login(
                &broker_token_hasher_for_test(95),
                test_oidc_completion_request(
                    1,
                    provider.config_generation,
                    TEST_OIDC_USER,
                    "alice",
                    &[TEST_EXTERNAL_GROUP_A],
                    &normalized_now_string(),
                ),
            )
            .await
            .unwrap(),
        true,
    );
    assert_eq!(
        store
            .agent_token_issuance_policy(
                "alice",
                &test_issuance_environment(AgentTokenIssuanceAuthority::Managed)
            )
            .await
            .unwrap()
            .contexts
            .first()
            .map(|row| row.mode)
            .unwrap_or(AgentTokenIssuanceMode::Disabled),
        AgentTokenIssuanceMode::ReadOnly
    );
    let other = store.for_reload();
    let tx = store.test_writer().await;
    let attempt = async {
        other
            .issue_self_agent_token(
                &broker_token_hasher_for_test(95),
                issuance_request("alice", true),
                &test_issuance_environment(AgentTokenIssuanceAuthority::Managed),
            )
            .await
    };
    // Evidence uses whole UTC seconds. Start near the middle of a second so
    // the next boundary is inside PostgreSQL's one-second lock timeout.
    let offset = u64::from(Utc::now().timestamp_subsec_millis());
    tokio::time::sleep(StdDuration::from_millis((1500 - offset) % 1000)).await;
    let expire = async {
        wait_for_contender(&tx).await;
        // Choose an expiry strictly after the blocked request started. A
        // timestamp taken before the guard would still accept this evidence.
        let expires_at = normalized_timestamp(Utc::now() + Duration::seconds(1));
        for table in ["external_principal_groups", "oidc_membership_refresh_state"] {
            assert_eq!(
                tx.execute(
                    &format!("UPDATE {table} SET valid_until=$1"),
                    bind![expires_at]
                )
                .await
                .unwrap(),
                1
            );
        }
        tokio::time::timeout(StdDuration::from_secs(2), async {
            while normalized_now_string() < expires_at {
                tokio::time::sleep(StdDuration::from_millis(5)).await;
            }
        })
        .await
        .expect("clock did not advance to the evidence expiry");
        tx.commit().await.unwrap();
    };
    let (result, ()) = tokio::join!(attempt, expire);
    assert!(matches!(
        result,
        Err(ManagedStoreError::TokenIssuanceDenied {
            category: TokenIssuanceDenial::Disabled
        })
    ));
    assert!(
        store
            .list_self_agent_tokens("alice", true, true)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn agent_token_issuance_strict_boolean_and_management_class_rejection_are_transactional_inputs()
 {
    let (_temp, store) = identity_test_store().await;
    create_alice(&store).await;
    let hasher = broker_token_hasher_for_test(96);
    for value in [
        None,
        Some(Value::Null),
        Some(json!(0)),
        Some(json!("false")),
    ] {
        let mut request = issuance_request("alice", true);
        match value {
            None => {
                request.scopes.as_object_mut().unwrap().remove("readOnly");
            }
            Some(value) => {
                request.scopes["readOnly"] = value;
            }
        }
        assert!(matches!(
            store
                .issue_self_agent_token(
                    &hasher,
                    request,
                    &test_issuance_environment(AgentTokenIssuanceAuthority::Managed)
                )
                .await,
            Err(ManagedStoreError::InputInvalid(_))
        ));
    }
    for class in [BrokerTokenClass::Admin, BrokerTokenClass::UserManage] {
        assert!(matches!(
            store
                .issue_broker_token(
                    &hasher,
                    BrokerTokenIssueRequest {
                        principal_id: "alice".into(),
                        name: "invalid management token".into(),
                        token_class: class,
                        scopes: json!({"readOnly":false}),
                        expires_at: None,
                        created_by: "admin".into(),
                    }
                )
                .await,
            Err(ManagedStoreError::InputInvalid(_))
        ));
    }
    assert!(store.list_broker_tokens().await.unwrap().is_empty());
}

#[tokio::test]
async fn agent_token_issuance_preserves_created_at_precision_and_fractional_list_order() {
    let (_temp, store) = identity_test_store().await;
    create_alice(&store).await;
    store
        .patch_principal_access(
            PrincipalAccessPatchRequest {
                principal_id: "alice".into(),
                role: Some(PrincipalRole::Admin),
                self_service_enabled: None,
                agent_token_issuance: Some(test_principal_issuance(
                    PrincipalAgentTokenIssuance::WriteCapable,
                )),
                actor: "admin".into(),
            },
            &test_execution_contexts(),
        )
        .await
        .unwrap();
    let hasher = broker_token_hasher_for_test(97);
    let assert_created_at = async |record: &BrokerTokenRecord| {
        let created_at = DateTime::parse_from_rfc3339(&record.created_at)
            .unwrap()
            .with_timezone(&Utc);
        // Creation metadata keeps the pre-existing precise UTC representation;
        // the whole-second Z timestamp used for policy resolution is separate.
        assert!(
            record.created_at.ends_with("+00:00"),
            "{}",
            record.created_at
        );
        assert_eq!(record.created_at, created_at.to_rfc3339());
        assert_eq!(
            store
                .broker_token(&record.token_id)
                .await
                .unwrap()
                .created_at,
            record.created_at
        );
    };

    let personal = store
        .issue_self_agent_token(
            &hasher,
            issuance_request("alice", true),
            &test_issuance_environment(AgentTokenIssuanceAuthority::Managed),
        )
        .await
        .unwrap();
    assert_created_at(&personal.record).await;
    let mut agent_token_ids = vec![personal.record.token_id];
    for class in [
        BrokerTokenClass::AgentInvoke,
        BrokerTokenClass::UserManage,
        BrokerTokenClass::Admin,
    ] {
        let agent = class == BrokerTokenClass::AgentInvoke;
        let issued = store
            .issue_broker_token(
                &hasher,
                BrokerTokenIssueRequest {
                    principal_id: "alice".into(),
                    name: "administrative issuance".into(),
                    token_class: class,
                    scopes: if agent {
                        issuance_request("alice", false).scopes
                    } else {
                        json!({})
                    },
                    expires_at: None,
                    created_by: "admin".into(),
                },
            )
            .await
            .unwrap();
        assert_created_at(&issued.record).await;
        if agent {
            agent_token_ids.push(issued.record.token_id);
        }
    }

    // Make chronological and token-ID ordering disagree deterministically.
    // Both fixtures occupy the same second, so dropping fractional precision
    // would incorrectly order the earlier token first on the UUID tie-break.
    agent_token_ids.sort();
    let timestamps = [
        "2026-01-01T00:00:00.100000001+00:00",
        "2026-01-01T00:00:00.900000009+00:00",
    ];
    {
        let conn = store.pg_client().await;
        for (token_id, timestamp) in agent_token_ids.iter().zip(timestamps) {
            conn.execute(
                "UPDATE broker_tokens SET created_at=$2 WHERE token_id=$1",
                &[&token_id, &timestamp],
            )
            .await
            .unwrap();
        }
    }
    let expected_ids = agent_token_ids.into_iter().rev().collect::<Vec<_>>();
    for records in [
        store
            .list_self_agent_tokens("alice", false, false)
            .await
            .unwrap(),
        store
            .list_broker_tokens_for_principal("alice")
            .await
            .unwrap(),
        store.list_broker_tokens().await.unwrap(),
    ] {
        let agent_tokens = records
            .into_iter()
            .filter(|token| token.token_class == BrokerTokenClass::AgentInvoke)
            .collect::<Vec<_>>();
        assert_eq!(
            agent_tokens
                .iter()
                .map(|token| token.token_id.clone())
                .collect::<Vec<_>>(),
            expected_ids
        );
        assert_eq!(
            agent_tokens
                .iter()
                .map(|token| token.created_at.as_str())
                .collect::<Vec<_>>(),
            timestamps.into_iter().rev().collect::<Vec<_>>()
        );
    }
}

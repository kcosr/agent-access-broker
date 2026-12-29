async fn access_principal(
    store: &ManagedStore,
    id: &str,
    kind: &str,
    role: PrincipalRole,
    self_service_enabled: Option<bool>,
) -> Result<PrincipalRecord, ManagedStoreError> {
    store
        .create_principal(
            PrincipalWriteRequest {
                agent_token_issuance: test_principal_issuance(PrincipalAgentTokenIssuance::Inherit),
                principal_id: id.into(),
                kind: kind.into(),
                role,
                self_service_enabled,
                display_name: None,
                email: None,
                external_subject: None,
                created_by: "test".into(),
            },
            &test_execution_contexts(),
        )
        .await
}
async fn access_patch(
    store: &ManagedStore,
    id: &str,
    role: Option<PrincipalRole>,
    enabled: Option<bool>,
) -> Result<PrincipalAccessChange, ManagedStoreError> {
    store
        .patch_principal_access(
            PrincipalAccessPatchRequest {
                agent_token_issuance: None,
                principal_id: id.into(),
                role,
                self_service_enabled: enabled,
                actor: "test".into(),
            },
            &test_execution_contexts(),
        )
        .await
}
async fn access_token(
    store: &ManagedStore,
    id: &str,
    class: BrokerTokenClass,
) -> Result<IssuedBrokerToken, ManagedStoreError> {
    let scopes = if class == BrokerTokenClass::AgentInvoke {
        json!({"readOnly": false, "allowedExecutionContexts":["default"]})
    } else {
        json!({})
    };
    store
        .issue_broker_token(
            &broker_token_hasher_for_test(9),
            BrokerTokenIssueRequest {
                principal_id: id.into(),
                name: "test".into(),
                token_class: class,
                scopes,
                expires_at: None,
                created_by: "test".into(),
            },
        )
        .await
}
#[tokio::test]
async fn principal_access_roles_and_personal_permission_are_independent() {
    let store = crate::postgresql::test_support::ManagedFixture::new()
        .await
        .store();
    for role in [
        PrincipalRole::User,
        PrincipalRole::Auditor,
        PrincipalRole::ServicePolicyManager,
        PrincipalRole::Admin,
    ] {
        for enabled in [false, true] {
            let id = format!("{}-{enabled}", role.as_str());
            access_principal(&store, &id, "user", role, Some(enabled))
                .await
                .unwrap();
            if role == PrincipalRole::ServicePolicyManager {
                for service in ["jira", "confluence"] {
                    store
                        .put_service_policy_management_assignment(
                            ServicePolicyManagementAssignmentPutRequest {
                                service: service.into(),
                                principal_id: id.clone(),
                                created_by: "test".into(),
                            },
                        )
                        .await
                        .unwrap();
                }
            }
            let authority = store.management_authority(&id).await.unwrap();
            assert_eq!(authority.principal.role, role);
            assert_eq!(authority.principal.self_service_enabled, enabled);
            assert_eq!(
                matches!(authority.policy_read_scope, PolicyReadScope::Global),
                role.can_read_admin()
            );
            assert_eq!(
                matches!(authority.policy_write_scope, PolicyWriteScope::Global),
                role == PrincipalRole::Admin
            );
            assert_eq!(
                authority.policy_write_scope.authorizes_service("jira"),
                matches!(
                    role,
                    PrincipalRole::Admin | PrincipalRole::ServicePolicyManager
                )
            );
            assert_eq!(
                authority.policy_write_scope.authorizes_service("other"),
                role == PrincipalRole::Admin
            );
            let value = serde_json::to_value(&authority.principal).unwrap();
            assert_eq!(value["role"], role.as_str());
            assert_eq!(value["selfServiceEnabled"], enabled);
            assert!(value.get("roles").is_none());
            assert!(value.get("isAdmin").is_none());
        }
    }
    assert!(
        access_principal(
            &store,
            "system",
            "system",
            PrincipalRole::ServicePolicyManager,
            None
        )
        .await
        .unwrap()
        .self_service_enabled
    );
    assert!(
        !access_principal(
            &store,
            "service",
            "service_account",
            PrincipalRole::User,
            None
        )
        .await
        .unwrap()
        .self_service_enabled
    );
    for kind in ["system", "service_account"] {
        assert!(matches!(
            access_principal(
                &store,
                &format!("invalid-{kind}"),
                kind,
                PrincipalRole::Auditor,
                None
            )
            .await,
            Err(ManagedStoreError::InputInvalid(_))
        ));
    }
    assert!(matches!(
        access_patch(&store, "service", None, Some(true)).await,
        Err(ManagedStoreError::InputInvalid(_))
    ));
    access_patch(&store, "system", None, Some(false))
        .await
        .unwrap();
    assert!(
        access_token(&store, "system", BrokerTokenClass::UserManage)
            .await
            .is_ok()
    );
    assert!(
        access_token(&store, "system", BrokerTokenClass::Admin)
            .await
            .is_err()
    );
}
#[tokio::test]
async fn principal_access_role_changes_revoke_admin_tokens_and_remove_direct_scope_only_on_change()
{
    let store = crate::postgresql::test_support::ManagedFixture::new()
        .await
        .store();
    access_principal(&store, "root", "user", PrincipalRole::Admin, None)
        .await
        .unwrap();
    access_principal(&store, "alice", "user", PrincipalRole::Auditor, None)
        .await
        .unwrap();
    let token = access_token(&store, "alice", BrokerTokenClass::Admin)
        .await
        .unwrap();
    let personal = access_token(&store, "alice", BrokerTokenClass::UserManage)
        .await
        .unwrap();
    let agent = access_token(&store, "alice", BrokerTokenClass::AgentInvoke)
        .await
        .unwrap();
    for change in [
        access_patch(&store, "alice", Some(PrincipalRole::Auditor), None)
            .await
            .unwrap(),
        access_patch(&store, "alice", None, Some(false))
            .await
            .unwrap(),
    ] {
        assert!(change.revoked_admin_token_ids.is_empty());
        assert!(
            store
                .resolve_broker_token(&broker_token_hasher_for_test(9), &token.token)
                .await
                .is_ok()
        );
    }
    let promoted = access_patch(&store, "alice", Some(PrincipalRole::Admin), None)
        .await
        .unwrap();
    assert_eq!(
        promoted.revoked_admin_token_ids,
        vec![token.record.token_id]
    );
    assert!(matches!(
        store
            .resolve_broker_token(&broker_token_hasher_for_test(9), &token.token)
            .await,
        Err(ManagedStoreError::BrokerTokenRevoked)
    ));
    for token in [personal, agent] {
        assert!(
            store
                .resolve_broker_token(&broker_token_hasher_for_test(9), &token.token)
                .await
                .is_ok()
        );
    }
    access_patch(
        &store,
        "alice",
        Some(PrincipalRole::ServicePolicyManager),
        None,
    )
    .await
    .unwrap();
    for service in ["jira", "confluence"] {
        store
            .put_service_policy_management_assignment(ServicePolicyManagementAssignmentPutRequest {
                service: service.into(),
                principal_id: "alice".into(),
                created_by: "test".into(),
            })
            .await
            .unwrap();
    }
    store.set_principal_enabled("alice", false).await.unwrap();
    assert_eq!(
        store
            .service_policy_management_assignments(None)
            .await
            .unwrap()
            .len(),
        2
    );
    store.set_principal_enabled("alice", true).await.unwrap();
    assert!(
        access_patch(
            &store,
            "alice",
            Some(PrincipalRole::ServicePolicyManager),
            None
        )
        .await
        .unwrap()
        .removed_services
        .is_empty()
    );
    let changed = access_patch(&store, "alice", Some(PrincipalRole::Auditor), None)
        .await
        .unwrap();
    assert_eq!(changed.removed_services, vec!["confluence", "jira"]);
    access_patch(
        &store,
        "alice",
        Some(PrincipalRole::ServicePolicyManager),
        None,
    )
    .await
    .unwrap();
    assert!(
        store
            .management_authority("alice")
            .await
            .unwrap()
            .policy_write_scope
            .is_empty()
    );
    assert!(matches!(
        access_patch(&store, "root", Some(PrincipalRole::User), None).await,
        Err(ManagedStoreError::InputInvalid(_))
    ));
    assert!(matches!(
        store.set_principal_enabled("root", false).await,
        Err(ManagedStoreError::InputInvalid(_))
    ));
    access_patch(&store, "root", None, Some(false))
        .await
        .unwrap();
    assert_eq!(store.active_admin_principal_count().await.unwrap(), 1);
}
#[tokio::test]
async fn self_service_disablement_blocks_transactional_writes_without_changing_invocation_material()
{
    let store = crate::postgresql::test_support::ManagedFixture::new()
        .await
        .store();
    create_alice(&store).await;
    let ring = key_ring("k1");
    let credential = || CredentialWriteRequest {
        owner_principal_id: "alice".into(),
        service: "jira".into(),
        name: "default".into(),
        profile: "jira-cloud-api-token".into(),
        credential_kind: "basic_api_token".into(),
        secret: json!({"username":"alice@example.com","token":"synthetic"}),
        metadata: json!({}),
        actor: "alice".into(),
    };
    store
        .upsert_user_credential(&ring, credential(), CredentialManagementPurpose::Personal)
        .await
        .unwrap();
    let token = access_token(&store, "alice", BrokerTokenClass::AgentInvoke)
        .await
        .unwrap();
    store
        .pause_principal_agent_token(
            "alice",
            &token.record.token_id,
            "alice",
            AgentTokenManagementPurpose::Personal,
        )
        .await
        .unwrap();
    access_patch(&store, "alice", None, Some(false))
        .await
        .unwrap();
    let self_issue = || SelfAgentTokenIssueRequest {
        principal_id: "alice".into(),
        name: "self".into(),
        scopes: json!({"readOnly": false, "allowedExecutionContexts":["default"]}),
        expires_at: None,
        created_by: "alice".into(),
    };
    assert!(matches!(
        store
            .issue_self_agent_token(
                &broker_token_hasher_for_test(9),
                self_issue(),
                &test_issuance_environment(AgentTokenIssuanceAuthority::Managed)
            )
            .await,
        Err(ManagedStoreError::SelfServiceDisabled)
    ));
    assert!(matches!(
        store
            .resume_principal_agent_token(
                "alice",
                &token.record.token_id,
                "alice",
                AgentTokenManagementPurpose::Personal
            )
            .await,
        Err(ManagedStoreError::SelfServiceDisabled)
    ));
    assert!(matches!(
        store
            .upsert_user_credential(&ring, credential(), CredentialManagementPurpose::Personal)
            .await,
        Err(ManagedStoreError::SelfServiceDisabled)
    ));
    assert!(matches!(
        store
            .delete_user_credential(
                "alice",
                "jira",
                "default",
                CredentialManagementPurpose::Personal
            )
            .await,
        Err(ManagedStoreError::SelfServiceDisabled)
    ));
    store
        .upsert_user_credential(
            &ring,
            credential(),
            CredentialManagementPurpose::Administrative,
        )
        .await
        .unwrap();
    store
        .resume_broker_token_with_catalog(&token.record.token_id, "test", None)
        .await
        .unwrap();
    assert!(
        store
            .resolve_broker_token(&broker_token_hasher_for_test(9), &token.token)
            .await
            .is_ok()
    );
    assert!(
        store
            .resolve_user_credential(
                &ring,
                "alice",
                "jira",
                "default",
                &["jira-cloud-api-token".to_string()]
            )
            .await
            .is_ok()
    );
    create_alice(&store).await; // profile synchronization does not reset disabled self-service
    assert!(!store.principal("alice").await.unwrap().self_service_enabled);
}

#[tokio::test]
async fn principal_access_administrative_token_and_credential_cleanup_remain_available() {
    let store = crate::postgresql::test_support::ManagedFixture::new()
        .await
        .store();
    create_alice(&store).await;
    access_principal(&store, "bob", "user", PrincipalRole::User, Some(false))
        .await
        .unwrap();
    let ring = key_ring("k1");
    let request = |name: &str| CredentialWriteRequest {
        owner_principal_id: "alice".into(),
        service: "jira".into(),
        name: name.into(),
        profile: "jira-cloud-api-token".into(),
        credential_kind: "basic_api_token".into(),
        secret: json!({"username":"alice@example.com","token":"synthetic"}),
        metadata: json!({}),
        actor: "admin".into(),
    };
    store
        .upsert_user_credential(
            &ring,
            request("tuple"),
            CredentialManagementPurpose::Administrative,
        )
        .await
        .unwrap();
    let by_id = store
        .upsert_user_credential(
            &ring,
            request("id"),
            CredentialManagementPurpose::Administrative,
        )
        .await
        .unwrap();
    let token = access_token(&store, "alice", BrokerTokenClass::AgentInvoke)
        .await
        .unwrap();
    access_patch(&store, "alice", None, Some(false))
        .await
        .unwrap();
    assert!(matches!(
        store
            .pause_principal_agent_token(
                "alice",
                &token.record.token_id,
                "alice",
                AgentTokenManagementPurpose::Personal
            )
            .await,
        Err(ManagedStoreError::SelfServiceDisabled)
    ));
    store
        .pause_principal_agent_token(
            "alice",
            &token.record.token_id,
            "admin",
            AgentTokenManagementPurpose::Administrative,
        )
        .await
        .unwrap();
    assert!(matches!(
        store
            .resume_principal_agent_token(
                "alice",
                &token.record.token_id,
                "alice",
                AgentTokenManagementPurpose::Personal
            )
            .await,
        Err(ManagedStoreError::SelfServiceDisabled)
    ));
    assert!(
        store
            .broker_token(&token.record.token_id)
            .await
            .unwrap()
            .paused_at
            .is_some()
    );
    store
        .resume_principal_agent_token(
            "alice",
            &token.record.token_id,
            "admin",
            AgentTokenManagementPurpose::Administrative,
        )
        .await
        .unwrap();
    for purpose in [
        AgentTokenManagementPurpose::Personal,
        AgentTokenManagementPurpose::Administrative,
    ] {
        assert!(matches!(
            store
                .pause_principal_agent_token("bob", &token.record.token_id, "admin", purpose)
                .await,
            Err(ManagedStoreError::BrokerTokenNotFound)
        ));
    }
    let verification = store
        .resolve_user_credential_for_verification(
            &ring,
            "alice",
            "jira",
            "tuple",
            &["jira-cloud-api-token".to_string()],
            CredentialManagementPurpose::Administrative,
        )
        .await
        .unwrap();
    store.set_principal_enabled("alice", false).await.unwrap();
    assert!(matches!(
        store
            .mark_user_credential_verified_if_current(
                &verification.target,
                "local_verified",
                CredentialManagementPurpose::Personal
            )
            .await,
        Err(ManagedStoreError::PrincipalDisabled)
    ));
    let completed = store
        .mark_user_credential_verified_if_current(
            &verification.target,
            "local_verified",
            CredentialManagementPurpose::Administrative,
        )
        .await
        .unwrap();
    assert_eq!(
        completed.verification_status.as_deref(),
        Some("local_verified")
    );
    let failed = store
        .mark_user_credential_verification_failed_if_current(
            &verification.target,
            "upstream_unauthorized",
            CredentialManagementPurpose::Administrative,
        )
        .await
        .unwrap();
    assert_eq!(
        failed.last_verification_error_code.as_deref(),
        Some("upstream_unauthorized")
    );
    let stale = CredentialVerificationTarget {
        credential_id: verification.target.credential_id.clone(),
        material_version: Uuid::new_v4().to_string(),
    };
    assert!(matches!(
        store
            .mark_user_credential_verified_if_current(
                &stale,
                "local_verified",
                CredentialManagementPurpose::Administrative
            )
            .await,
        Err(ManagedStoreError::VersionConflict)
    ));
    store
        .pause_principal_agent_token(
            "alice",
            &token.record.token_id,
            "admin",
            AgentTokenManagementPurpose::Administrative,
        )
        .await
        .unwrap();
    store
        .resume_principal_agent_token(
            "alice",
            &token.record.token_id,
            "admin",
            AgentTokenManagementPurpose::Administrative,
        )
        .await
        .unwrap();
    assert!(matches!(
        store
            .upsert_user_credential(
                &ring,
                request("new"),
                CredentialManagementPurpose::Administrative
            )
            .await,
        Err(ManagedStoreError::PrincipalDisabled)
    ));
    assert!(matches!(
        store
            .resolve_user_credential_for_verification(
                &ring,
                "alice",
                "jira",
                "tuple",
                &["jira-cloud-api-token".to_string()],
                CredentialManagementPurpose::Administrative
            )
            .await,
        Err(ManagedStoreError::PrincipalDisabled)
    ));
    assert!(matches!(
        store
            .delete_user_credential(
                "alice",
                "jira",
                "tuple",
                CredentialManagementPurpose::Personal
            )
            .await,
        Err(ManagedStoreError::PrincipalDisabled)
    ));
    store
        .delete_user_credential(
            "alice",
            "jira",
            "tuple",
            CredentialManagementPurpose::Administrative,
        )
        .await
        .unwrap();
    store
        .delete_user_credential_by_id(
            &by_id.credential_id,
            CredentialManagementPurpose::Administrative,
        )
        .await
        .unwrap();
    assert!(
        store
            .list_credentials(Some("alice"))
            .await
            .unwrap()
            .is_empty()
    );
}

fn deferred_store(
    store: &ManagedStore,
    token: &BrokerTokenRecord,
    scope: PolicyWriteScope,
    browser_session: bool,
) -> ManagedStore {
    let mut writer = store.clone();
    writer.deferred_writer = Some(Arc::new(DeferredPolicyWriter {
        deadline: tokio::time::Instant::now() + std::time::Duration::from_secs(30),
        actor: Some(DeferredPolicyActor {
            principal: token.principal_id.clone(),
            token_id: token.token_id.clone(),
            token_class: token.token_class.clone(),
            browser_session,
            scope,
        }),
    }));
    writer
}

#[tokio::test]
async fn deferred_policy_writer_accepts_a_system_manager_and_rechecks_assignments_across_tasks() {
    let (_temp, store) = identity_test_store().await;
    access_principal(
        &store,
        "automation",
        "system",
        PrincipalRole::ServicePolicyManager,
        None,
    )
    .await
    .unwrap();
    store
        .put_service_policy_management_assignment(ServicePolicyManagementAssignmentPutRequest {
            service: "fake".into(),
            principal_id: "automation".into(),
            created_by: "test".into(),
        })
        .await
        .unwrap();
    let issued = access_token(&store, "automation", BrokerTokenClass::UserManage)
        .await
        .unwrap();
    let scope = store
        .management_authority("automation")
        .await
        .unwrap()
        .policy_write_scope;
    let writer = deferred_store(&store, &issued.record, scope, false);
    let create = |id: &str| {
        let mut request = policy_grant_create_request(id.into());
        request.created_by = "automation".into();
        let writer = writer.clone();
        tokio::spawn(async move {
            writer
                .create_policy_grant(request, |_, _, _, _| Ok(()))
                .await
        })
    };
    create("allowed").await.unwrap().unwrap();
    let p = store.policy_revision().await.unwrap().generation;
    assert!(
        store
            .delete_service_policy_management_assignment("fake", "automation")
            .await
            .unwrap()
    );
    assert!(matches!(
        create("removed").await.unwrap(),
        Err(ManagedStoreError::RightMissing)
    ));
    assert_eq!(store.policy_revision().await.unwrap().generation, p);
}

#[tokio::test]
async fn deferred_policy_writer_rechecks_cookie_login_and_password_with_a_live_token() {
    let (_temp, store) = identity_test_store().await;
    access_principal(&store, "alice", "user", PrincipalRole::Admin, None)
        .await
        .unwrap();
    let method = store
        .enable_local_password(
            &local_password_hasher_for_test(27),
            local_write("first-password"),
        )
        .await
        .unwrap()
        .method;
    let issued = store
        .issue_browser_session(
            &broker_token_hasher_for_test(71),
            BrowserSessionIssueRequest {
                principal_id: "alice".into(),
                login_method: "local_password".into(),
                login_method_id: Some(method.login_method_id),
                ttl_seconds: 3600,
                password_change_required: false,
                created_by: "alice".into(),
            },
        )
        .await
        .unwrap();
    let writer = deferred_store(&store, &issued.record, PolicyWriteScope::Global, true);
    let db = store.pg_client().await;
    let p = store.policy_revision().await.unwrap().generation;
    // Test-only changes isolate cookie-specific denials without revoking the token.
    for (deny, restore) in [
        (
            "UPDATE browser_sessions SET password_change_required=1",
            "UPDATE browser_sessions SET password_change_required=0",
        ),
        (
            "UPDATE principal_login_methods SET status='disabled'",
            "UPDATE principal_login_methods SET status='active'",
        ),
        (
            "UPDATE principal_login_methods SET must_change_password=1",
            "UPDATE principal_login_methods SET must_change_password=0",
        ),
    ] {
        db.batch_execute(deny).await.unwrap();
        assert!(matches!(
            writer.begin_publication(PublicationBasis::Policy).await,
            Err(ManagedStoreError::BrokerTokenRevoked)
        ));
        db.batch_execute(restore).await.unwrap();
        writer
            .begin_publication(PublicationBasis::Policy)
            .await
            .unwrap()
            .rollback()
            .await
            .unwrap();
    }
    assert_eq!(store.policy_revision().await.unwrap().generation, p);
}

#[tokio::test]
async fn deferred_policy_writer_expires_before_business_effects() {
    let (_temp, store) = identity_test_store().await;
    let p = store.policy_revision().await.unwrap().generation;
    let mut writer = store.clone();
    writer.deferred_writer = Some(Arc::new(DeferredPolicyWriter {
        deadline: tokio::time::Instant::now(),
        actor: None,
    }));
    assert!(matches!(
        writer.create_policy_grant(policy_grant_create_request("late".into()), |_, _, _, _| panic!("expired write reached validation")).await,
        Err(ManagedStoreError::Unavailable(error)) if error == "managed publication wait expired"
    ));
    assert_eq!(store.policy_revision().await.unwrap().generation, p);
}

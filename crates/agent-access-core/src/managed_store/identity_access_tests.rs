fn identity_user_request(id: &str) -> PrincipalWriteRequest {
    PrincipalWriteRequest {
        agent_token_issuance: test_principal_issuance(PrincipalAgentTokenIssuance::Inherit),
        role: PrincipalRole::User,
        self_service_enabled: None,
        principal_id: id.into(),
        kind: "user".into(),
        display_name: None,
        email: None,
        external_subject: None,
        created_by: "admin".into(),
    }
}

async fn identity_test_store() -> (TempDir, ManagedStore) {
    let temp = TempDir::new().unwrap();
    let store = crate::postgresql::test_support::ManagedFixture::new()
        .await
        .store();
    (temp, store)
}

fn identity_test_enabled(enabled: bool) -> UsernameBindingUpdate {
    UsernameBindingUpdate {
        enabled: Some(enabled),
        read_only: None,
    }
}

async fn identity_test_pause(
    store: &ManagedStore,
    principal: &str,
    paused: bool,
) -> IdentityAccessRecord {
    let version = store.identity_access(principal).await.unwrap().version;
    store
        .set_identity_access_paused(principal, paused, version, "admin")
        .await
        .unwrap()
}

#[tokio::test]
async fn identity_username_enrollment_is_exact_scoped_and_inventory_independent() {
    let (_temp, store) = identity_test_store().await;
    store
        .create_principal(identity_user_request("alice"), &test_execution_contexts())
        .await
        .unwrap();
    store
        .create_principal(identity_user_request("bob"), &test_execution_contexts())
        .await
        .unwrap();
    let gate = store.identity_access("alice").await.unwrap();
    assert!(!gate.paused);
    assert_eq!(gate.version, 1);
    assert_eq!(gate.updated_by, "admin");
    let inventory = store.identity_token_metadata("alice").await.unwrap();
    assert!(!inventory.configured);
    assert_eq!(inventory.revision, 1);
    for name in ["alice", "Alice", "1000", "anonymous"] {
        assert!(matches!(
            store.resolve_username_identity("linux", name).await,
            Err(ManagedStoreError::AttestedIdentityDenied)
        ));
    }
    let binding = store
        .create_username_binding("alice", "linux", "1000", false, "admin")
        .await
        .unwrap();
    store
        .create_username_binding("bob", "other-linux", "1000", false, "admin")
        .await
        .unwrap();
    let resolved = store
        .resolve_username_identity("linux", "1000")
        .await
        .unwrap();
    assert_eq!(resolved.principal.principal_id, "alice");
    assert_eq!(
        resolved.proof.binding_id(),
        Some(binding.binding_id.as_str())
    );
    assert_eq!(resolved.proof.namespace(), Some("linux"));
    assert!(resolved.proof.matches_username("linux", "1000"));
    assert!(!resolved.proof.matches_username("other-linux", "1000"));
    assert!(!resolved.proof.matches_fingerprint("1000"));
    assert!(resolved.proof.is_username());
    assert_eq!(
        store
            .resolve_username_identity("other-linux", "1000")
            .await
            .unwrap()
            .principal
            .principal_id,
        "bob"
    );
    for name in ["1000 ", " 1000", "1000,alice", "%31%30%30%30", "álîce"] {
        assert!(
            store
                .create_username_binding("alice", "linux", name, false, "admin")
                .await
                .is_err()
        );
        assert!(
            store
                .resolve_username_identity("linux", name)
                .await
                .is_err()
        );
    }
    assert!(
        store
            .create_username_binding("alice", "bad namespace", "alice", false, "admin")
            .await
            .is_err()
    );
    assert!(
        store
            .create_username_binding("alice", "linux", &"x".repeat(129), false, "admin")
            .await
            .is_err()
    );
    store
        .create_username_binding("alice", "linux", &"x".repeat(128), false, "admin")
        .await
        .unwrap();
    store
        .create_username_binding("alice", "linux", "Alice", false, "admin")
        .await
        .unwrap();
    assert!(
        store
            .resolve_username_identity("linux", "alice")
            .await
            .is_err()
    );
    assert_eq!(
        format!("{:?}", resolved.proof),
        "AttestedIdentityProof([redacted])"
    );
}

#[tokio::test]
async fn identity_binding_uniqueness_ownership_and_versions_are_atomic() {
    let (_temp, store) = identity_test_store().await;
    for principal in ["alice", "bob"] {
        store
            .create_principal(identity_user_request(principal), &test_execution_contexts())
            .await
            .unwrap();
    }
    let binding = store
        .create_username_binding("alice", "linux", "alice", false, "admin")
        .await
        .unwrap();
    assert_eq!(binding.version, 1);
    for principal in ["alice", "bob"] {
        assert!(matches!(
            store
                .create_username_binding(principal, "linux", "alice", false, "admin")
                .await,
            Err(ManagedStoreError::IdentityBindingConflict)
        ));
    }
    assert!(matches!(
        store
            .update_username_binding(
                "bob",
                &binding.binding_id,
                identity_test_enabled(false),
                1,
                "admin"
            )
            .await,
        Err(ManagedStoreError::IdentityBindingNotFound)
    ));
    assert!(matches!(
        store
            .delete_username_binding("bob", &binding.binding_id, 1)
            .await,
        Err(ManagedStoreError::IdentityBindingNotFound)
    ));
    let (_, same) = store
        .update_username_binding(
            "alice",
            &binding.binding_id,
            identity_test_enabled(true),
            1,
            "admin",
        )
        .await
        .unwrap();
    assert_eq!(same, binding);
    let (_, disabled) = store
        .update_username_binding(
            "alice",
            &binding.binding_id,
            identity_test_enabled(false),
            1,
            "admin",
        )
        .await
        .unwrap();
    assert_eq!(disabled.version, 2);
    assert!(!disabled.enabled);
    assert!(matches!(
        store
            .create_username_binding("bob", "linux", "alice", false, "admin")
            .await,
        Err(ManagedStoreError::IdentityBindingConflict)
    ));
    for result in [
        store
            .update_username_binding(
                "alice",
                &binding.binding_id,
                identity_test_enabled(true),
                1,
                "admin",
            )
            .await
            .map(|(_, after)| after),
        store
            .delete_username_binding("alice", &binding.binding_id, 1)
            .await,
    ] {
        assert!(matches!(
            result,
            Err(ManagedStoreError::IdentityVersionConflict)
        ));
    }
    assert_eq!(
        store.list_username_bindings("alice").await.unwrap(),
        vec![disabled.clone()]
    );
    assert_eq!(
        store
            .delete_username_binding("alice", &binding.binding_id, 2)
            .await
            .unwrap(),
        disabled
    );
    let replacement = store
        .create_username_binding("bob", "linux", "alice", false, "admin")
        .await
        .unwrap();
    assert_ne!(replacement.binding_id, binding.binding_id);
    assert_eq!(replacement.version, 1);
    assert_eq!(
        store
            .resolve_username_identity("linux", "alice")
            .await
            .unwrap()
            .principal
            .principal_id,
        "bob"
    );
}

#[tokio::test]
async fn identity_shared_pause_and_inventory_revision_have_separate_lifetimes() {
    let (_temp, store) = identity_test_store().await;
    let ring = key_ring("k1");
    store.configure_identity_token_encryption(Some(ring.clone()));
    store
        .create_principal(identity_user_request("alice"), &test_execution_contexts())
        .await
        .unwrap();
    store
        .create_username_binding("alice", "linux", "alice", false, "admin")
        .await
        .unwrap();
    let token = store.reveal_identity_token("alice", &ring).await.unwrap();
    let fingerprint = format!("sha256:{}", sha256_hex(token.as_bytes()));
    let username = store
        .resolve_username_identity("linux", "alice")
        .await
        .unwrap()
        .proof;
    let old_fingerprint = store
        .resolve_identity_fingerprint_with_proof(
            &fingerprint,
            &|_| None,
            &crate::AccessKeyTypes::default(),
        )
        .await
        .unwrap()
        .proof;
    assert!(!old_fingerprint.is_username());
    assert!(old_fingerprint.matches_fingerprint(&fingerprint));
    // Creation wrote the generated secret into the row the trigger made.
    assert_eq!(
        store
            .identity_token_metadata("alice")
            .await
            .unwrap()
            .revision,
        2
    );
    assert_eq!(
        store.remove_identity_token("alice").await.unwrap().revision,
        3
    );
    assert_eq!(
        store
            .revalidate_attested_identity(&username, &|_| None, &crate::AccessKeyTypes::default())
            .await
            .unwrap()
            .proof,
        username
    );
    assert!(
        store
            .revalidate_attested_identity(
                &old_fingerprint,
                &|_| None,
                &crate::AccessKeyTypes::default()
            )
            .await
            .is_err()
    );
    assert_eq!(
        store
            .set_identity_token("alice", &token, &ring)
            .await
            .unwrap()
            .revision,
        4
    );
    assert!(
        store
            .revalidate_attested_identity(
                &old_fingerprint,
                &|_| None,
                &crate::AccessKeyTypes::default()
            )
            .await
            .is_err(),
        "A-B-A inventory cannot restore proof"
    );
    assert!(
        store
            .revalidate_attested_identity(&username, &|_| None, &crate::AccessKeyTypes::default())
            .await
            .is_ok()
    );
    let new_fingerprint = store
        .resolve_identity_fingerprint_with_proof(
            &fingerprint,
            &|_| None,
            &crate::AccessKeyTypes::default(),
        )
        .await
        .unwrap()
        .proof;
    assert_ne!(
        old_fingerprint.session_binding(),
        new_fingerprint.session_binding()
    );
    let pause = identity_test_pause(&store, "alice", true).await;
    assert_eq!(pause.version, 2);
    assert!(
        store
            .resolve_username_identity("linux", "alice")
            .await
            .is_err()
    );
    assert!(
        store
            .resolve_identity_fingerprint(
                &fingerprint,
                &|_| None,
                &crate::AccessKeyTypes::default()
            )
            .await
            .is_err()
    );
    store.remove_identity_token("alice").await.unwrap();
    store
        .set_identity_token("alice", &token, &ring)
        .await
        .unwrap();
    assert!(store.identity_access("alice").await.unwrap().paused);
    identity_test_pause(&store, "alice", false).await;
    assert!(
        store
            .resolve_username_identity("linux", "alice")
            .await
            .is_ok()
    );
    assert!(
        store
            .resolve_identity_fingerprint(
                &fingerprint,
                &|_| None,
                &crate::AccessKeyTypes::default()
            )
            .await
            .is_ok()
    );
    assert_eq!(
        store
            .batch_proof_current(
                &[username, old_fingerprint, new_fingerprint],
                &|_| None,
                &crate::AccessKeyTypes::default()
            )
            .await
            .unwrap(),
        vec![false, false, false]
    );
    let metadata =
        serde_json::to_value(store.identity_token_metadata("alice").await.unwrap()).unwrap();
    assert!(metadata.get("paused").is_none());
    assert!(metadata.get("fingerprint").is_none());
}

#[tokio::test]
async fn identity_pause_does_not_pause_issued_broker_tokens_and_reverse() {
    let (_temp, store) = identity_test_store().await;
    store
        .create_principal(identity_user_request("alice"), &test_execution_contexts())
        .await
        .unwrap();
    store
        .create_username_binding("alice", "linux", "alice", false, "admin")
        .await
        .unwrap();
    let hasher = broker_token_hasher_for_test(51);
    let token = store
        .issue_broker_token(
            &hasher,
            BrokerTokenIssueRequest {
                principal_id: "alice".into(),
                name: "independent".into(),
                token_class: BrokerTokenClass::AgentInvoke,
                scopes: json!({"readOnly": false, "allowedExecutionContexts":["default"]}),
                expires_at: None,
                created_by: "admin".into(),
            },
        )
        .await
        .unwrap();
    identity_test_pause(&store, "alice", true).await;
    assert!(
        store
            .resolve_broker_token(&hasher, &token.token)
            .await
            .is_ok()
    );
    identity_test_pause(&store, "alice", false).await;
    store
        .pause_broker_token(&token.record.token_id, "admin")
        .await
        .unwrap();
    assert!(matches!(
        store.resolve_broker_token(&hasher, &token.token).await,
        Err(ManagedStoreError::BrokerTokenPaused)
    ));
    assert!(
        store
            .resolve_username_identity("linux", "alice")
            .await
            .is_ok()
    );
    store.set_principal_enabled("alice", false).await.unwrap();
    assert!(
        store
            .resolve_username_identity("linux", "alice")
            .await
            .is_err()
    );
    assert!(
        store
            .resolve_broker_token(&hasher, &token.token)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn identity_proofs_reject_every_status_aba_and_reassignment() {
    for transition in [
        "set",
        "patch",
        "upsert",
        "pause",
        "binding",
        "read-only",
        "recreate",
        "remap",
        "principal-reuse",
    ] {
        let (_temp, store) = identity_test_store().await;
        for principal in ["alice", "bob"] {
            store
                .create_principal(identity_user_request(principal), &test_execution_contexts())
                .await
                .unwrap();
        }
        let binding = store
            .create_username_binding("alice", "linux", "alice", false, "admin")
            .await
            .unwrap();
        let old = store
            .resolve_username_identity("linux", "alice")
            .await
            .unwrap()
            .proof;
        match transition {
            "set" => {
                store.set_principal_enabled("alice", false).await.unwrap();
                store.set_principal_enabled("alice", true).await.unwrap();
            }
            "patch" => {
                for status in ["disabled", "active"] {
                    store
                        .patch_principal(PrincipalPatchRequest {
                            principal_id: "alice".into(),
                            display_name: None,
                            email: None,
                            status: Some(status.into()),
                        })
                        .await
                        .unwrap();
                }
            }
            "upsert" => {
                store.set_principal_enabled("alice", false).await.unwrap();
                store
                    .create_or_update_principal(
                        identity_user_request("alice"),
                        &test_execution_contexts(),
                    )
                    .await
                    .unwrap();
            }
            "pause" => {
                identity_test_pause(&store, "alice", true).await;
                identity_test_pause(&store, "alice", false).await;
            }
            "binding" => {
                store
                    .update_username_binding(
                        "alice",
                        &binding.binding_id,
                        identity_test_enabled(false),
                        1,
                        "admin",
                    )
                    .await
                    .unwrap();
                store
                    .update_username_binding(
                        "alice",
                        &binding.binding_id,
                        identity_test_enabled(true),
                        2,
                        "admin",
                    )
                    .await
                    .unwrap();
            }
            "read-only" => {
                for (read_only, version) in [(true, 1), (false, 2)] {
                    store
                        .update_username_binding(
                            "alice",
                            &binding.binding_id,
                            UsernameBindingUpdate {
                                enabled: None,
                                read_only: Some(read_only),
                            },
                            version,
                            "admin",
                        )
                        .await
                        .unwrap();
                }
            }
            "recreate" => {
                store
                    .delete_username_binding("alice", &binding.binding_id, 1)
                    .await
                    .unwrap();
                store
                    .create_username_binding("alice", "linux", "alice", false, "admin")
                    .await
                    .unwrap();
            }
            "remap" => {
                store
                    .delete_username_binding("alice", &binding.binding_id, 1)
                    .await
                    .unwrap();
                let bob = store
                    .create_username_binding("bob", "linux", "alice", false, "admin")
                    .await
                    .unwrap();
                assert!(matches!(
                    store
                        .revalidate_attested_identity(
                            &old,
                            &|_| None,
                            &crate::AccessKeyTypes::default()
                        )
                        .await,
                    Err(ManagedStoreError::AttestedIdentityDenied)
                ));
                store
                    .delete_username_binding("bob", &bob.binding_id, 1)
                    .await
                    .unwrap();
                store
                    .create_username_binding("alice", "linux", "alice", false, "admin")
                    .await
                    .unwrap();
            }
            "principal-reuse" => {
                let incarnation = store.identity_access("alice").await.unwrap().incarnation;
                store
                    .pg_client()
                    .await
                    .execute("DELETE FROM principals WHERE principal_id='alice'", &[])
                    .await
                    .unwrap();
                store
                    .create_principal(identity_user_request("alice"), &test_execution_contexts())
                    .await
                    .unwrap();
                store
                    .create_username_binding("alice", "linux", "alice", false, "admin")
                    .await
                    .unwrap();
                assert_ne!(
                    store.identity_access("alice").await.unwrap().incarnation,
                    incarnation
                );
            }
            _ => unreachable!(),
        }
        assert!(
            matches!(
                store
                    .revalidate_attested_identity(
                        &old,
                        &|_| None,
                        &crate::AccessKeyTypes::default()
                    )
                    .await,
                Err(ManagedStoreError::AttestedIdentityDenied)
            ),
            "{transition}"
        );
        let new = store
            .resolve_username_identity("linux", "alice")
            .await
            .unwrap()
            .proof;
        assert_ne!(old, new, "{transition}");
        assert_ne!(old.session_binding(), new.session_binding(), "{transition}");
        assert_eq!(
            store
                .batch_proof_current(&[old, new], &|_| None, &crate::AccessKeyTypes::default())
                .await
                .unwrap(),
            vec![false, true],
            "{transition}"
        );
    }
}

#[tokio::test]
async fn identity_noop_and_profile_updates_preserve_proof_but_missing_gate_is_unavailable() {
    let (_temp, store) = identity_test_store().await;
    store
        .create_principal(identity_user_request("alice"), &test_execution_contexts())
        .await
        .unwrap();
    store
        .create_username_binding("alice", "linux", "alice", false, "admin")
        .await
        .unwrap();
    let proof = store
        .resolve_username_identity("linux", "alice")
        .await
        .unwrap()
        .proof;
    identity_test_pause(&store, "alice", false).await;
    store.set_principal_enabled("alice", true).await.unwrap();
    store
        .patch_principal(PrincipalPatchRequest {
            principal_id: "alice".into(),
            display_name: Some(Some("Alice Updated".into())),
            email: None,
            status: Some("active".into()),
        })
        .await
        .unwrap();
    store
        .create_or_update_principal(identity_user_request("alice"), &test_execution_contexts())
        .await
        .unwrap();
    assert!(
        store
            .revalidate_attested_identity(&proof, &|_| None, &crate::AccessKeyTypes::default())
            .await
            .is_ok()
    );
    assert!(matches!(
        store
            .set_identity_access_paused("alice", true, 0, "admin")
            .await,
        Err(ManagedStoreError::InputInvalid(_))
    ));
    identity_test_pause(&store, "alice", true).await;
    assert!(matches!(
        store
            .set_identity_access_paused("alice", false, 1, "admin")
            .await,
        Err(ManagedStoreError::IdentityVersionConflict)
    ));
    identity_test_pause(&store, "alice", false).await;
    let proof = store
        .resolve_username_identity("linux", "alice")
        .await
        .unwrap()
        .proof;
    store
        .pg_client()
        .await
        .execute(
            "DELETE FROM principal_identity_access WHERE principal_id='alice'",
            &[],
        )
        .await
        .unwrap();
    assert!(matches!(
        store.resolve_username_identity("linux", "alice").await,
        Err(ManagedStoreError::SchemaInvalid(_))
    ));
    assert!(matches!(
        store
            .revalidate_attested_identity(&proof, &|_| None, &crate::AccessKeyTypes::default())
            .await,
        Err(ManagedStoreError::SchemaInvalid(_))
    ));
    assert!(matches!(
        store
            .batch_proof_current(&[proof], &|_| None, &crate::AccessKeyTypes::default())
            .await,
        Err(ManagedStoreError::SchemaInvalid(_))
    ));
    assert!(store.check_ready(None).await.is_err());
    assert!(store.set_principal_enabled("alice", false).await.is_err());
    assert_eq!(
        store.principal("alice").await.unwrap().status,
        "active",
        "status mutation rolls back when gate is missing"
    );
}

#[tokio::test]
async fn identity_human_kind_and_creation_invariants_are_transactional() {
    let (_temp, store) = identity_test_store().await;
    store
        .create_principal(identity_user_request("alice"), &test_execution_contexts())
        .await
        .unwrap();
    for kind in ["system", "service_account"] {
        let mut request = identity_user_request(kind);
        request.kind = kind.into();
        request.self_service_enabled = Some(false);
        store
            .create_principal(request, &test_execution_contexts())
            .await
            .unwrap();
        assert!(store.identity_access(kind).await.is_err());
        assert!(
            store
                .create_username_binding(kind, "linux", kind, false, "admin")
                .await
                .is_err()
        );
        assert!(
            store
                .create_or_update_principal(identity_user_request(kind), &test_execution_contexts())
                .await
                .is_err()
        );
        assert_eq!(store.principal(kind).await.unwrap().kind, kind);
        let mut request = identity_user_request("alice");
        request.kind = kind.into();
        request.self_service_enabled = Some(false);
        assert!(
            store
                .create_or_update_principal(request, &test_execution_contexts())
                .await
                .is_err()
        );
        assert_eq!(store.principal("alice").await.unwrap().kind, "user");
    }
    store
        .pg_client()
        .await
        .batch_execute(
            "CREATE FUNCTION main.fail_gate() RETURNS trigger LANGUAGE plpgsql AS
        $$ BEGIN RAISE EXCEPTION 'test gate failure'; END $$;
        CREATE TRIGGER fail_identity_gate BEFORE INSERT ON principal_identity_access
        FOR EACH ROW WHEN (NEW.principal_id='rejected') EXECUTE FUNCTION main.fail_gate();",
        )
        .await
        .unwrap();
    assert!(
        store
            .create_principal(
                identity_user_request("rejected"),
                &test_execution_contexts()
            )
            .await
            .is_err()
    );
    assert!(matches!(
        store.principal("rejected").await,
        Err(ManagedStoreError::PrincipalNotFound)
    ));
    assert!(
        store
            .create_or_update_principal(
                identity_user_request("rejected"),
                &test_execution_contexts()
            )
            .await
            .is_err()
    );
    assert!(matches!(
        store.principal("rejected").await,
        Err(ManagedStoreError::PrincipalNotFound)
    ));
}

#[tokio::test]
async fn identity_revalidation_refreshes_membership_without_rebinding_identity() {
    let (_temp, store) = identity_test_store().await;
    store
        .create_principal(identity_user_request("alice"), &test_execution_contexts())
        .await
        .unwrap();
    store
        .create_username_binding("alice", "linux", "alice", false, "admin")
        .await
        .unwrap();
    let initial = store
        .resolve_username_identity("linux", "alice")
        .await
        .unwrap();
    assert!(initial.policy_groups.is_empty());
    create_test_group(&store, "engineering").await;
    store
        .add_group("alice", "engineering", "admin")
        .await
        .unwrap();
    let admitted = store
        .revalidate_attested_identity(&initial.proof, &|_| None, &crate::AccessKeyTypes::default())
        .await
        .unwrap();
    assert_eq!(admitted.proof, initial.proof);
    assert_eq!(admitted.principal.groups, vec!["engineering"]);
    assert_eq!(admitted.policy_groups, vec!["engineering"]);
    store.remove_group("alice", "engineering").await.unwrap();
    assert!(
        store
            .revalidate_attested_identity(
                &initial.proof,
                &|_| None,
                &crate::AccessKeyTypes::default()
            )
            .await
            .unwrap()
            .policy_groups
            .is_empty()
    );
}

#[tokio::test]
async fn identity_paused_gate_survives_oidc_profile_upsert_and_allows_browser_login() {
    let (_temp, store) = identity_test_store().await;
    let provider = reconcile_test_oidc_provider(&store, true, 3_600, "identity-gate-oidc").await;
    create_test_group(&store, "engineering").await;
    store
        .create_external_group_binding(ExternalGroupBindingCreateRequest {
            external_group_id: TEST_EXTERNAL_GROUP_A.into(),
            group_id: "engineering".into(),
            actor: "admin".into(),
        })
        .await
        .unwrap();
    let hasher = broker_token_hasher_for_test(61);
    let first = store
        .complete_oidc_login(
            &hasher,
            test_oidc_completion_request(
                1,
                provider.config_generation,
                TEST_OIDC_USER,
                "oidc-identity-user",
                &[TEST_EXTERNAL_GROUP_A],
                &normalized_now_string(),
            ),
        )
        .await
        .unwrap();
    assert!(matches!(
        first,
        OidcCompletionOutcome::Succeeded {
            jit_created: true,
            ..
        }
    ));
    let gate = identity_test_pause(&store, "oidc-identity-user", true).await;
    assert_eq!(gate.version, 2);
    let second = store
        .complete_oidc_login(
            &hasher,
            test_oidc_completion_request(
                2,
                provider.config_generation,
                TEST_OIDC_USER,
                "unused-new-user",
                &[TEST_EXTERNAL_GROUP_A],
                &normalized_now_string(),
            ),
        )
        .await
        .unwrap();
    let OidcCompletionOutcome::Succeeded {
        result,
        jit_created,
    } = second
    else {
        panic!("paused attested identity must not disable independent browser sign-in");
    };
    assert!(!jit_created);
    assert_eq!(result.principal.principal_id, "oidc-identity-user");
    assert_eq!(
        store.identity_access("oidc-identity-user").await.unwrap(),
        gate
    );
    assert!(
        store
            .resolve_browser_session(&hasher, &result.session.token)
            .await
            .is_ok()
    );
    assert!(matches!(
        store.principal("unused-new-user").await,
        Err(ManagedStoreError::PrincipalNotFound)
    ));
}

fn identity_test_read_only(read_only: bool) -> UsernameBindingUpdate {
    UsernameBindingUpdate {
        enabled: None,
        read_only: Some(read_only),
    }
}

fn identity_test_token_settings(
    enabled: Option<bool>,
    read_only: Option<bool>,
) -> IdentityTokenSettingsUpdate {
    IdentityTokenSettingsUpdate { enabled, read_only }
}

async fn identity_test_token_rows(conn: &tokio_postgres::Client) -> Vec<String> {
    conn.query(
        "SELECT principal_id FROM principal_identity_tokens ORDER BY principal_id",
        &[],
    )
    .await
    .unwrap()
    .into_iter()
    .map(|r| r.get(0))
    .collect()
}

fn identity_test_missing_row<T>(result: Result<T, ManagedStoreError>) -> bool {
    matches!(result, Err(ManagedStoreError::SchemaInvalid(ref message)) if message == "human identity token inventory is missing")
}

#[tokio::test]
async fn identity_latest_readiness_and_admission_reject_a_missing_token_row() {
    let (_temp, store) = identity_test_store().await;
    store
        .create_principal(identity_user_request("alice"), &test_execution_contexts())
        .await
        .unwrap();
    store.check_ready(None).await.unwrap();
    store
        .pg_client()
        .await
        .execute(
            "DELETE FROM principal_identity_tokens WHERE principal_id='alice'",
            &[],
        )
        .await
        .unwrap();
    assert!(identity_test_missing_row(store.check_ready(None).await));
    let conn = store.test_writer().await;
    identity_access::check_integrity(&conn).await.unwrap();
    assert!(identity_test_missing_row(
        identity_access::check_identity_token_rows(&conn).await
    ));
    conn.rollback().await.unwrap();
    assert!(identity_test_missing_row(
        store.for_reload().check_ready(None).await
    ));
}

/// Every operation needs the row; none of them recreates or repairs it.
#[tokio::test]
async fn identity_token_operations_fail_on_a_missing_row_without_recreating_it() {
    let (_temp, store) = identity_test_store().await;
    let ring = key_ring("k1");
    store
        .create_principal(identity_user_request("alice"), &test_execution_contexts())
        .await
        .unwrap();
    let rows =
        async |store: &ManagedStore| identity_test_token_rows(&store.pg_client().await).await;
    store
        .pg_client()
        .await
        .execute(
            "DELETE FROM principal_identity_tokens WHERE principal_id='alice'",
            &[],
        )
        .await
        .unwrap();
    let token = Uuid::new_v4().to_string();
    assert!(identity_test_missing_row(
        store.identity_token_metadata("alice").await
    ));
    assert!(identity_test_missing_row(
        store.set_identity_token("alice", &token, &ring).await
    ));
    assert!(identity_test_missing_row(
        store
            .set_identity_token("alice", &Uuid::new_v4().to_string(), &ring)
            .await
    ));
    assert!(identity_test_missing_row(
        store.remove_identity_token("alice").await
    ));
    for update in [
        identity_test_token_settings(Some(false), None),
        identity_test_token_settings(None, Some(true)),
        identity_test_token_settings(Some(true), Some(false)),
    ] {
        assert!(identity_test_missing_row(
            store
                .update_identity_token_settings("alice", update, 1)
                .await
        ));
    }
    assert!(matches!(
        store
            .resolve_identity_fingerprint_with_proof(
                &format!("sha256:{}", sha256_hex(token.as_bytes())),
                &|_| None,
                &crate::AccessKeyTypes::default()
            )
            .await,
        Err(ManagedStoreError::AttestedIdentityDenied)
    ));
    assert!(rows(&store).await.is_empty());

    // Initialization completes the trigger-created row and never inserts one.
    store
        .pg_client()
        .await
        .batch_execute("DROP TRIGGER principal_identity_tokens_on_user_create ON principals;")
        .await
        .unwrap();
    for configured_ring in [None, Some(ring.clone())] {
        store.configure_identity_token_encryption(configured_ring);
        assert!(identity_test_missing_row(
            store
                .create_principal(identity_user_request("bob"), &test_execution_contexts())
                .await
        ));
        assert!(identity_test_missing_row(
            store
                .create_or_update_principal(
                    identity_user_request("bob"),
                    &test_execution_contexts()
                )
                .await
        ));
        assert!(matches!(
            store.principal("bob").await,
            Err(ManagedStoreError::PrincipalNotFound)
        ));
        assert!(rows(&store).await.is_empty());
    }
}

/// Every human creation path gets its row in the creating transaction: a
/// not-configured one without a key ring, and with one the generated secret
/// written into it.
#[tokio::test]
async fn identity_token_rows_follow_every_human_creation_path() {
    for with_ring in [false, true] {
        let (_temp, store) = identity_test_store().await;
        let ring = key_ring("k1");
        if with_ring {
            store.configure_identity_token_encryption(Some(ring.clone()));
        }
        // Bootstrap admits only an empty store.
        store
            .bootstrap_initial_admin(
                &local_password_hasher_for_test(71),
                InitialAdminBootstrapRequest {
                    principal_id: "bootstrap".into(),
                    password: "initial-admin-password".into(),
                    min_password_length: 8,
                },
            )
            .await
            .unwrap();
        store
            .create_principal(identity_user_request("created"), &test_execution_contexts())
            .await
            .unwrap();
        store
            .create_or_update_principal(
                identity_user_request("upserted"),
                &test_execution_contexts(),
            )
            .await
            .unwrap();
        let provider =
            reconcile_test_oidc_provider(&store, true, 3_600, "identity-token-oidc").await;
        create_test_group(&store, "engineering").await;
        store
            .create_external_group_binding(ExternalGroupBindingCreateRequest {
                external_group_id: TEST_EXTERNAL_GROUP_A.into(),
                group_id: "engineering".into(),
                actor: "admin".into(),
            })
            .await
            .unwrap();
        assert!(matches!(
            store
                .complete_oidc_login(
                    &broker_token_hasher_for_test(72),
                    test_oidc_completion_request(
                        1,
                        provider.config_generation,
                        TEST_OIDC_USER,
                        "oidc-user",
                        &[TEST_EXTERNAL_GROUP_A],
                        &normalized_now_string(),
                    ),
                )
                .await
                .unwrap(),
            OidcCompletionOutcome::Succeeded {
                jit_created: true,
                ..
            }
        ));
        // A direct insert, as by any future path, gets its row from the trigger.
        store.pg_client().await.batch_execute("INSERT INTO principals(principal_id,kind,status,created_at,updated_at,created_by,role,self_service_enabled)
                 VALUES('direct','user','active','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z','admin','user',1);").await
            .unwrap();
        let mut robot = identity_user_request("robot");
        robot.kind = "service_account".into();
        robot.self_service_enabled = Some(false);
        store
            .create_principal(robot, &test_execution_contexts())
            .await
            .unwrap();
        let humans = ["bootstrap", "created", "direct", "oidc-user", "upserted"];
        assert_eq!(
            identity_test_token_rows(&store.pg_client().await).await,
            humans
        );
        for principal in humans {
            let metadata = store.identity_token_metadata(principal).await.unwrap();
            let generated = with_ring && principal != "direct";
            assert_eq!(metadata.configured, generated, "{principal}");
            assert!(metadata.enabled && !metadata.read_only, "{principal}");
            // Initialization writes the secret with the same checked update as
            // every secret write, so it advances the trigger's first revision.
            assert_eq!(
                metadata.revision,
                if generated { 2 } else { 1 },
                "{principal}"
            );
            if generated {
                let token = store.reveal_identity_token(principal, &ring).await.unwrap();
                assert_eq!(
                    store
                        .resolve_identity_fingerprint(
                            &format!("sha256:{}", sha256_hex(token.as_bytes())),
                            &|_| None,
                            &crate::AccessKeyTypes::default()
                        )
                        .await
                        .unwrap()
                        .0
                        .principal_id,
                    principal
                );
            }
        }
        assert!(store.identity_token_metadata("robot").await.is_err());
        let conn = store.pg_client().await;
        assert!(
            conn.execute(
                "INSERT INTO principal_identity_tokens(principal_id,revision,updated_at)
                 VALUES('robot',1,'2026-01-01T00:00:00Z')",
                &[]
            )
            .await
            .is_err()
        );
        assert!(
            conn.execute(
                "INSERT INTO principal_identity_tokens(principal_id,revision,updated_at)
                 VALUES('direct',1,'2026-01-01T00:00:00Z')",
                &[]
            )
            .await
            .is_err(),
            "one row per human"
        );
        identity_access::check_identity_token_rows(&store.test_writer().await)
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn identity_token_settings_survive_secret_writes_and_advance_one_revision() {
    let (_temp, store) = identity_test_store().await;
    let ring = key_ring("k1");
    store.configure_identity_token_encryption(Some(ring.clone()));
    store
        .create_principal(identity_user_request("alice"), &test_execution_contexts())
        .await
        .unwrap();
    let initial = store.identity_token_metadata("alice").await.unwrap();
    assert!(initial.configured && initial.enabled && !initial.read_only);
    for (update, revision) in [
        (IdentityTokenSettingsUpdate::default(), initial.revision),
        (identity_test_token_settings(Some(false), None), 0),
    ] {
        assert!(matches!(
            store
                .update_identity_token_settings("alice", update, revision)
                .await,
            Err(ManagedStoreError::InputInvalid(_))
        ));
    }
    assert!(matches!(
        store
            .update_identity_token_settings(
                "alice",
                identity_test_token_settings(None, Some(true)),
                initial.revision + 1
            )
            .await,
        Err(ManagedStoreError::IdentityVersionConflict)
    ));
    let mut robot = identity_user_request("robot");
    robot.kind = "service_account".into();
    robot.self_service_enabled = Some(false);
    store
        .create_principal(robot, &test_execution_contexts())
        .await
        .unwrap();
    assert!(
        store
            .update_identity_token_settings(
                "robot",
                identity_test_token_settings(Some(false), None),
                1
            )
            .await
            .is_err()
    );

    // A no-op writes nothing.
    assert_eq!(
        store
            .update_identity_token_settings(
                "alice",
                identity_test_token_settings(Some(true), Some(false)),
                initial.revision
            )
            .await
            .unwrap(),
        (initial.clone(), initial.clone())
    );
    assert_eq!(
        store.identity_token_metadata("alice").await.unwrap(),
        initial
    );

    let (before, read_only) = store
        .update_identity_token_settings(
            "alice",
            identity_test_token_settings(None, Some(true)),
            initial.revision,
        )
        .await
        .unwrap();
    assert_eq!(before, initial);
    assert!(read_only.enabled && read_only.read_only && read_only.configured);
    assert_eq!(read_only.revision, initial.revision + 1);
    let (before, disabled) = store
        .update_identity_token_settings(
            "alice",
            identity_test_token_settings(Some(false), None),
            read_only.revision,
        )
        .await
        .unwrap();
    assert_eq!(before, read_only);
    assert!(!disabled.enabled && disabled.read_only);
    assert_eq!(disabled.revision, read_only.revision + 1);
    let (before, both) = store
        .update_identity_token_settings(
            "alice",
            identity_test_token_settings(Some(true), Some(false)),
            disabled.revision,
        )
        .await
        .unwrap();
    assert_eq!(before, disabled);
    assert!(both.enabled && !both.read_only);
    assert_eq!(
        both.revision,
        disabled.revision + 1,
        "one revision per change"
    );
    let (_, settings) = store
        .update_identity_token_settings(
            "alice",
            identity_test_token_settings(Some(false), Some(true)),
            both.revision,
        )
        .await
        .unwrap();

    // Secret writes keep both settings and keep the revision monotonic, and
    // they work while the token is disabled.
    let mut revision = settings.revision;
    let replacement = Uuid::new_v4().to_string();
    for step in ["set", "generate", "remove", "remove", "set"] {
        let metadata = match step {
            "set" => store.set_identity_token("alice", &replacement, &ring).await,
            "generate" => {
                store
                    .set_identity_token("alice", &Uuid::new_v4().to_string(), &ring)
                    .await
            }
            _ => store.remove_identity_token("alice").await,
        }
        .unwrap();
        assert_eq!(metadata.configured, step != "remove", "{step}");
        assert!(!metadata.enabled && metadata.read_only, "{step}");
        assert_eq!(metadata.revision, revision + 1, "{step}");
        revision = metadata.revision;
    }
    assert_eq!(
        store.reveal_identity_token("alice", &ring).await.unwrap(),
        replacement
    );
    assert!(matches!(
        store
            .update_identity_token_settings(
                "alice",
                identity_test_token_settings(Some(true), None),
                settings.revision
            )
            .await,
        Err(ManagedStoreError::IdentityVersionConflict)
    ));
    let value =
        serde_json::to_value(store.identity_token_metadata("alice").await.unwrap()).unwrap();
    assert_eq!(
        value,
        json!({"principalId":"alice","configured":true,"enabled":false,"readOnly":true,
            "revision":revision,"updatedAt":value["updatedAt"]})
    );
    assert!(value["updatedAt"].is_string());
}

#[tokio::test]
async fn identity_binding_update_applies_settings_with_one_version() {
    let (_temp, store) = identity_test_store().await;
    store
        .create_principal(identity_user_request("alice"), &test_execution_contexts())
        .await
        .unwrap();
    let binding = store
        .create_username_binding("alice", "linux", "alice", false, "admin")
        .await
        .unwrap();
    assert!(binding.enabled && !binding.read_only);
    let reader = store
        .create_username_binding("alice", "linux", "reader", true, "admin")
        .await
        .unwrap();
    assert!(reader.enabled && reader.read_only);
    assert_eq!(reader.version, 1);
    let resolved = store
        .resolve_username_identity("linux", "reader")
        .await
        .unwrap();
    assert!(resolved.read_only() && resolved.proof.read_only());
    assert!(
        !store
            .resolve_username_identity("linux", "alice")
            .await
            .unwrap()
            .read_only()
    );

    assert!(matches!(
        store
            .update_username_binding(
                "alice",
                &binding.binding_id,
                UsernameBindingUpdate::default(),
                1,
                "admin"
            )
            .await,
        Err(ManagedStoreError::InputInvalid(_))
    ));
    assert!(matches!(
        store
            .update_username_binding(
                "alice",
                &binding.binding_id,
                identity_test_read_only(true),
                2,
                "admin"
            )
            .await,
        Err(ManagedStoreError::IdentityVersionConflict)
    ));
    let both = |enabled, read_only| UsernameBindingUpdate {
        enabled: Some(enabled),
        read_only: Some(read_only),
    };
    assert_eq!(
        store
            .update_username_binding("alice", &binding.binding_id, both(true, false), 1, "other")
            .await
            .unwrap(),
        (binding.clone(), binding.clone()),
        "a no-op writes nothing"
    );

    let (before, read_only) = store
        .update_username_binding(
            "alice",
            &binding.binding_id,
            identity_test_read_only(true),
            1,
            "second-admin",
        )
        .await
        .unwrap();
    assert_eq!(before, binding);
    assert!(read_only.enabled && read_only.read_only);
    assert_eq!(read_only.version, 2);
    assert_eq!(read_only.updated_by, "second-admin");
    let (before, disabled) = store
        .update_username_binding(
            "alice",
            &binding.binding_id,
            identity_test_enabled(false),
            2,
            "admin",
        )
        .await
        .unwrap();
    assert_eq!(before, read_only);
    assert!(!disabled.enabled && disabled.read_only);
    assert_eq!(disabled.version, 3);
    let (before, restored) = store
        .update_username_binding("alice", &binding.binding_id, both(true, false), 3, "admin")
        .await
        .unwrap();
    assert_eq!(before, disabled);
    assert!(restored.enabled && !restored.read_only);
    assert_eq!(restored.version, 4, "one version per change");
    assert_eq!(
        store.list_username_bindings("alice").await.unwrap(),
        vec![restored.clone(), reader]
    );
    let value = serde_json::to_value(&restored).unwrap();
    assert_eq!(value["readOnly"], false);
    assert!(value.get("read_only").is_none());
}

/// A setting change on one path ends that path's proofs, even when the value
/// is later restored, and leaves the other path's proofs current.
#[tokio::test]
async fn identity_path_settings_fence_only_their_own_path_proofs() {
    let (_temp, store) = identity_test_store().await;
    let ring = key_ring("k1");
    store.configure_identity_token_encryption(Some(ring.clone()));
    store
        .create_principal(identity_user_request("alice"), &test_execution_contexts())
        .await
        .unwrap();
    let binding = store
        .create_username_binding("alice", "linux", "alice", false, "admin")
        .await
        .unwrap();
    let token = store.reveal_identity_token("alice", &ring).await.unwrap();
    let fingerprint = format!("sha256:{}", sha256_hex(token.as_bytes()));
    let username = async || {
        store
            .resolve_username_identity("linux", "alice")
            .await
            .unwrap()
            .proof
    };
    let fingerprint_proof = async || {
        store
            .resolve_identity_fingerprint_with_proof(
                &fingerprint,
                &|_| None,
                &crate::AccessKeyTypes::default(),
            )
            .await
            .unwrap()
            .proof
    };
    let settings = async |enabled, read_only| {
        let revision = store
            .identity_token_metadata("alice")
            .await
            .unwrap()
            .revision;
        store
            .update_identity_token_settings(
                "alice",
                identity_test_token_settings(enabled, read_only),
                revision,
            )
            .await
            .unwrap()
            .1
    };
    let current = async |proofs: &[&AttestedIdentityProof]| {
        store
            .batch_proof_current(
                &proofs
                    .iter()
                    .map(|proof| (*proof).clone())
                    .collect::<Vec<_>>(),
                &|_| None,
                &crate::AccessKeyTypes::default(),
            )
            .await
            .unwrap()
    };

    // Token read-only, then back (A-B-A).
    let user = username().await;
    let full = fingerprint_proof().await;
    assert!(!full.read_only() && !user.read_only());
    settings(None, Some(true)).await;
    let read_only = fingerprint_proof().await;
    assert!(read_only.read_only());
    assert_ne!(read_only, full);
    assert_ne!(read_only.session_binding(), full.session_binding());
    assert!(matches!(
        store
            .revalidate_attested_identity(&full, &|_| None, &crate::AccessKeyTypes::default())
            .await,
        Err(ManagedStoreError::AttestedIdentityDenied)
    ));
    assert_eq!(
        store
            .revalidate_attested_identity(&user, &|_| None, &crate::AccessKeyTypes::default())
            .await
            .unwrap()
            .proof,
        user
    );
    settings(None, Some(false)).await;
    let restored = fingerprint_proof().await;
    assert!(!restored.read_only());
    assert_eq!(
        current(&[&full, &read_only, &restored, &user]).await,
        [false, false, true, true],
        "A-B-A token settings cannot restore a proof"
    );
    settings(Some(true), Some(false)).await;
    assert_eq!(
        current(&[&restored, &user]).await,
        [true, true],
        "a no-op ends nothing"
    );

    // A disabled token resolves like an unknown fingerprint and keeps its
    // secret; re-enabling restores resolution with the same secret.
    let disabled = settings(Some(false), None).await;
    assert!(!disabled.enabled && disabled.configured);
    assert!(matches!(
        store
            .resolve_identity_fingerprint_with_proof(
                &fingerprint,
                &|_| None,
                &crate::AccessKeyTypes::default()
            )
            .await,
        Err(ManagedStoreError::AttestedIdentityDenied)
    ));
    assert!(matches!(
        store
            .revalidate_attested_identity(&restored, &|_| None, &crate::AccessKeyTypes::default())
            .await,
        Err(ManagedStoreError::AttestedIdentityDenied)
    ));
    assert_eq!(current(&[&restored, &user]).await, [false, true]);
    assert_eq!(
        store.reveal_identity_token("alice", &ring).await.unwrap(),
        token
    );
    settings(Some(true), None).await;
    let reenabled = fingerprint_proof().await;
    assert!(reenabled.matches_fingerprint(&fingerprint));
    assert!(
        store
            .revalidate_attested_identity(&restored, &|_| None, &crate::AccessKeyTypes::default())
            .await
            .is_err()
    );
    assert_eq!(
        store
            .revalidate_attested_identity(&reenabled, &|_| None, &crate::AccessKeyTypes::default())
            .await
            .unwrap()
            .proof,
        reenabled
    );
    assert_eq!(
        current(&[&user]).await,
        [true],
        "token settings leave username proofs"
    );

    // Binding read-only, then back (A-B-A).
    let (_, read_only_binding) = store
        .update_username_binding(
            "alice",
            &binding.binding_id,
            identity_test_read_only(true),
            binding.version,
            "admin",
        )
        .await
        .unwrap();
    let read_only_user = store
        .resolve_username_identity("linux", "alice")
        .await
        .unwrap();
    assert!(read_only_user.read_only());
    assert_ne!(
        read_only_user.proof.session_binding(),
        user.session_binding()
    );
    assert!(matches!(
        store
            .revalidate_attested_identity(&user, &|_| None, &crate::AccessKeyTypes::default())
            .await,
        Err(ManagedStoreError::AttestedIdentityDenied)
    ));
    assert_eq!(
        store
            .revalidate_attested_identity(&reenabled, &|_| None, &crate::AccessKeyTypes::default())
            .await
            .unwrap()
            .proof,
        reenabled,
        "binding settings leave fingerprint proofs"
    );
    let (_, restored_binding) = store
        .update_username_binding(
            "alice",
            &binding.binding_id,
            identity_test_read_only(false),
            read_only_binding.version,
            "admin",
        )
        .await
        .unwrap();
    let restored_user = username().await;
    assert!(!restored_user.read_only());
    assert_eq!(
        current(&[&user, &read_only_user.proof, &restored_user, &reenabled]).await,
        [false, false, true, true],
        "A-B-A binding settings cannot restore a proof"
    );
    store
        .update_username_binding(
            "alice",
            &binding.binding_id,
            UsernameBindingUpdate {
                enabled: Some(true),
                read_only: Some(false),
            },
            restored_binding.version,
            "admin",
        )
        .await
        .unwrap();
    assert_eq!(
        current(&[&restored_user, &reenabled]).await,
        [true, true],
        "a no-op ends nothing"
    );
}

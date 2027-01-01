fn material_fence_request(token: &str) -> CredentialWriteRequest {
    CredentialWriteRequest {
        owner_principal_id: "alice".into(),
        service: "inventory".into(),
        name: "default".into(),
        profile: "token".into(),
        credential_kind: "bearer_token".into(),
        secret: json!({"token":token}),
        metadata: json!({}),
        actor: "admin".into(),
    }
}

async fn material_fence_fixture() -> (
    TempDir,
    ManagedStore,
    CredentialKeyRing,
    CredentialMetadata,
    CredentialMaterialFence,
) {
    let (temp, store) = identity_test_store().await;
    store
        .create_principal(identity_user_request("alice"), &test_execution_contexts())
        .await
        .unwrap();
    let ring = key_ring_with_keys("old", &[("old", 7), ("new", 8)]);
    let metadata = store
        .upsert_user_credential(
            &ring,
            material_fence_request("first"),
            CredentialManagementPurpose::Administrative,
        )
        .await
        .unwrap();
    let (_, fence) = store
        .resolve_user_credential_with_material_fence(
            &ring,
            "alice",
            "inventory",
            "default",
            &["token".into()],
            None,
        )
        .await
        .unwrap();
    (temp, store, ring, metadata, fence)
}

#[tokio::test]
async fn a_full_save_with_same_token_and_new_expiration_retires_the_old_selection() {
    use crate::access::Expiration;
    let (_temp, store, ring, old, fence) = material_fence_fixture().await;
    assert_eq!(old.expiration, Expiration::Unknown);
    let purpose = CredentialManagementPurpose::Administrative;
    store
        .mark_user_credential_verified_if_current(
            &CredentialVerificationTarget {
                credential_id: old.credential_id.clone(),
                material_version: old.material_version.clone(),
            },
            "local_verified",
            purpose,
        )
        .await
        .unwrap();
    let mut request = material_fence_request("first");
    request.metadata = json!({"neverExpires":true,"expiresAt":null});
    assert!(matches!(
        store
            .upsert_user_credential(&ring, request.clone(), purpose)
            .await,
        Err(ManagedStoreError::InputInvalid(_))
    ));
    store
        .validate_credential_material_fence(&fence)
        .await
        .unwrap();
    request.metadata = json!({"neverExpires":true});
    let replacement = store
        .upsert_user_credential(&ring, request, purpose)
        .await
        .unwrap();
    assert_eq!(replacement.expiration, Expiration::Never);
    assert_eq!(replacement.credential_id, old.credential_id);
    assert_ne!(replacement.material_version, old.material_version);
    assert_eq!(
        replacement.verification_status.as_deref(),
        Some("not_verified")
    );
    assert!(replacement.last_verified_at.is_none());
    assert!(matches!(
        fence.validate_current(),
        Err(ManagedStoreError::CredentialInvalid(_))
    ));
    let (_, fresh) = store
        .resolve_user_credential_with_material_fence(
            &ring,
            "alice",
            "inventory",
            "default",
            &["token".into()],
            None,
        )
        .await
        .unwrap();
    assert_eq!(fresh.expires_at, None);
    store
        .validate_credential_material_fence(&fresh)
        .await
        .unwrap();
}

#[tokio::test]
async fn malformed_legacy_dates_are_readable_but_block_selection_verification_and_dispatch() {
    use crate::access::Expiration;
    let (_temp, store, ring, old, fence) = material_fence_fixture().await;
    let profiles = ["token".to_owned()];
    for metadata in [
        json!({"expiresAt":true}),
        json!({"expiresAt":1}),
        json!({"expiresAt":"invalid"}),
    ] {
        store
            .pg_client()
            .await
            .execute(
                "UPDATE credentials SET metadata_json=$1 WHERE credential_id=$2",
                &[&metadata.to_string(), &old.credential_id],
            )
            .await
            .unwrap();
        store.check_ready(Some(&ring)).await.unwrap();
        let row = store.credential_by_id(&old.credential_id).await.unwrap();
        assert_eq!(row.metadata, metadata);
        assert_eq!(row.expiration, Expiration::Unknown);
        assert!(matches!(
            store.resolve_user_credential(&ring, "alice", "inventory", "default", &profiles).await,
            Err(ManagedStoreError::CredentialInvalid(message)) if message.contains("Replace")
        ));
        assert!(matches!(
            store
                .verify_user_credential(
                    &ring,
                    "alice",
                    "inventory",
                    "default",
                    &profiles,
                    CredentialManagementPurpose::Administrative
                )
                .await,
            Err(ManagedStoreError::CredentialInvalid(_))
        ));
        assert!(matches!(
            store.validate_credential_material_fence(&fence).await,
            Err(ManagedStoreError::CredentialInvalid(_))
        ));
    }
    store
        .upsert_user_credential(
            &ring,
            material_fence_request("first"),
            CredentialManagementPurpose::Administrative,
        )
        .await
        .unwrap();
    store
        .resolve_user_credential(&ring, "alice", "inventory", "default", &profiles)
        .await
        .unwrap();
}

#[tokio::test]
async fn material_fence_survives_rewrap_and_verification_but_same_term_rotation_retires_it() {
    let (_temp, store, ring, metadata, fence) = material_fence_fixture().await;
    let other = store.for_reload();
    assert!(Arc::ptr_eq(&store.binding, &other.binding));
    other
        .rewrap_credentials(&ring, "old", "new", "admin")
        .await
        .unwrap();
    other
        .mark_user_credential_verified_if_current(
            &CredentialVerificationTarget {
                credential_id: metadata.credential_id,
                material_version: metadata.material_version,
            },
            "local_verified",
            CredentialManagementPurpose::Administrative,
        )
        .await
        .unwrap();
    fence.validate_current().unwrap();
    store
        .validate_credential_material_fence(&fence)
        .await
        .unwrap();
    other
        .upsert_user_credential(
            &ring,
            material_fence_request("second"),
            CredentialManagementPurpose::Administrative,
        )
        .await
        .unwrap();
    assert!(matches!(
        fence.validate_current(),
        Err(ManagedStoreError::CredentialInvalid(_))
    ));
    let (_, replacement) = store
        .resolve_user_credential_with_material_fence(
            &ring,
            "alice",
            "inventory",
            "default",
            &["token".into()],
            None,
        )
        .await
        .unwrap();
    replacement.validate_current().unwrap();
    assert!(!Arc::ptr_eq(&fence.current, &replacement.current));
    // A later replacement with the original bytes cannot revive the old proof.
    other
        .upsert_user_credential(
            &ring,
            material_fence_request("first"),
            CredentialManagementPurpose::Administrative,
        )
        .await
        .unwrap();
    assert!(fence.validate_current().is_err());
    assert!(replacement.validate_current().is_err());
}

#[tokio::test]
async fn material_fence_all_personal_credential_delete_paths_retire_selected_material() {
    for path in ["tuple", "id", "connection", "retained"] {
        let (_temp, store, _ring, metadata, fence) = material_fence_fixture().await;
        let other = store.for_reload();
        match path {
            "tuple" => {
                other
                    .delete_user_credential(
                        "alice",
                        "inventory",
                        "default",
                        CredentialManagementPurpose::Administrative,
                    )
                    .await
            }
            "id" => {
                other
                    .delete_user_credential_by_id(
                        &metadata.credential_id,
                        CredentialManagementPurpose::Administrative,
                    )
                    .await
            }
            "connection" => {
                other
                    .delete_connection_credential(
                        "alice",
                        "inventory",
                        &["token".into()],
                        CredentialManagementPurpose::Administrative,
                    )
                    .await
            }
            "retained" => {
                other
                    .delete_retained_user_credential(
                        &metadata.credential_id,
                        "alice",
                        &BTreeSet::new(),
                        CredentialManagementPurpose::Administrative,
                    )
                    .await
            }
            _ => unreachable!(),
        }
        .unwrap();
        assert!(
            matches!(
                fence.validate_current(),
                Err(ManagedStoreError::CredentialInvalid(_))
            ),
            "{path}"
        );
    }
}

#[tokio::test]
async fn material_fence_failed_commit_restores_current_proof_and_original_material() {
    let (_temp, store, ring, metadata, fence) = material_fence_fixture().await;
    store.pg_client().await.batch_execute("CREATE FUNCTION main.fail_commit() RETURNS trigger LANGUAGE plpgsql AS
        $$ BEGIN RAISE EXCEPTION 'fixture rollback' USING ERRCODE='23503'; END $$;
        CREATE CONSTRAINT TRIGGER fail_material_commit AFTER UPDATE OF material_version ON credentials
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION main.fail_commit();").await.unwrap();
    let mut replacement = material_fence_request("replacement");
    replacement.metadata = json!({"expiresAt":"2000-01-01T00:00:00Z"});
    assert!(matches!(
        store
            .upsert_user_credential(
                &ring,
                replacement,
                CredentialManagementPurpose::Administrative
            )
            .await,
        Err(ManagedStoreError::StorageFailure)
    ));
    fence.validate_current().unwrap();
    store
        .validate_credential_material_fence(&fence)
        .await
        .unwrap();
    let persisted = store
        .credential_by_id(&metadata.credential_id)
        .await
        .unwrap();
    assert_eq!(persisted.material_version, metadata.material_version);
    assert_eq!(persisted.metadata, metadata.metadata);
    assert_eq!(persisted.expiration, metadata.expiration);
    store
        .pg_client()
        .await
        .batch_execute("DROP TRIGGER fail_material_commit ON credentials")
        .await
        .unwrap();
}

#[tokio::test]
async fn material_fence_final_check_enforces_expiry_without_locking_the_store() {
    let (_temp, store, _ring, _metadata, mut fence) = material_fence_fixture().await;
    let _locked = store.test_writer().await;
    fence.validate_current().unwrap();
    fence.expires_at = Some(Utc::now() - chrono::Duration::seconds(1));
    assert!(matches!(
        fence.validate_current(),
        Err(ManagedStoreError::CredentialExpired)
    ));
}

#[tokio::test]
async fn material_fence_cutoff_after_registration_prevents_command_spawn() {
    struct Control;
    impl crate::imports::CommandProcessControl for Control {
        fn request_kill(&self) {}
    }

    let (_temp, store, _ring, _metadata, mut fence) = material_fence_fixture().await;
    let cutoff = Utc::now() + chrono::Duration::minutes(5);
    fence.expires_at = Some(cutoff);
    let registry = crate::imports::CommandRegistry::new().with_store(Some(store));
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut live = registry
        .acquire("selected", 1, deadline)
        .await
        .unwrap()
        .authorize_launch(deadline)
        .await
        .unwrap()
        .bind_personal_material(Some(fence))
        .unwrap()
        .register(Arc::new(Control))
        .unwrap();
    assert!(live.can_spawn());
    assert_eq!(live.test_selected_material().expires_at, Some(cutoff));

    // The supervisor uses UTC. Move only the retained cutoff to now so
    // neither the process budget nor the ownership lease needs to elapse.
    live.test_selected_material().expires_at = Some(Utc::now());
    assert!(!live.can_spawn());
    live.test_selected_material().expires_at = Some(cutoff);
    assert!(live.can_spawn());
}

#[tokio::test]
async fn material_fence_weak_registry_drops_completed_material_versions() {
    let (_temp, store, ring, _metadata, fence) = material_fence_fixture().await;
    drop(fence);
    for index in 0..20 {
        store
            .upsert_user_credential(
                &ring,
                material_fence_request(&format!("token-{index}")),
                CredentialManagementPurpose::Administrative,
            )
            .await
            .unwrap();
        let (_, fence) = store
            .resolve_user_credential_with_material_fence(
                &ring,
                "alice",
                "inventory",
                "default",
                &["token".into()],
                None,
            )
            .await
            .unwrap();
        assert_eq!(store.binding.proofs.lock().unwrap().current.len(), 1);
        drop(fence);
    }
}

#[test]
fn material_fence_delayed_rollback_cannot_revive_an_unregistered_proof() {
    let mut registry = CredentialMaterialProofs::default();
    let first = registry.capture("credential", "version");
    let rollback = registry.prepare_commit("credential");
    // PostgreSQL released the transaction lock before the first writer
    // observed the failed commit. A new resolver has already registered.
    let replacement = registry.capture("credential", "version");
    rollback.restore_after_rollback();
    assert_eq!(first.load(Ordering::Acquire), MATERIAL_RETIRED);
    assert_eq!(replacement.load(Ordering::Acquire), MATERIAL_CURRENT);
    drop(registry.prepare_commit("credential"));
    assert_eq!(replacement.load(Ordering::Acquire), MATERIAL_RETIRED);
    assert_eq!(first.load(Ordering::Acquire), MATERIAL_RETIRED);
}

#[test]
fn material_fence_later_writer_cannot_skip_a_delayed_rollback() {
    let mut registry = CredentialMaterialProofs::default();
    let first = registry.capture("credential", "version");
    let rollback = registry.prepare_commit("credential");
    let next = registry.prepare_commit("credential");
    rollback.restore_after_rollback();
    drop(next);
    assert_eq!(first.load(Ordering::Acquire), MATERIAL_RETIRED);
}

#[tokio::test]
async fn material_fence_real_lost_commit_reply_retires_proofs_even_if_cancelled() {
    use crate::postgresql::driver::FaultRelay;
    for cancel in [true, false] {
        let (_temp, store, ring, metadata, fence) = material_fence_fixture().await;
        let relay = FaultRelay::for_config(&store.fixture().config()).await;
        let mut writer = store.clone();
        writer.scope = Arc::new(StorageScope::new(relay.driver.clone()));
        let fault = commit_fault::CommitFault::new(
            &store,
            "UPDATE OF material_version",
            "main.credentials",
        )
        .await;
        let rotation = writer.upsert_user_credential(
            &ring,
            material_fence_request("rotated"),
            CredentialManagementPurpose::Administrative,
        );
        if cancel {
            tokio::select! {
                _ = fault.intercept(&relay) => (),
                result = rotation => panic!("commit should still be waiting for reply {result:?}"),
            }
        } else {
            let (resolved, ()) = tokio::join!(rotation, fault.intercept(&relay));
            // A fresh connection found exactly the receipt written in
            // the lost transaction. No retry of the rotation is needed.
            let landed = resolved.unwrap();
            let persisted = store
                .credential_by_id(&metadata.credential_id)
                .await
                .unwrap();
            assert_eq!(persisted.material_version, landed.material_version);
        }
        assert_eq!(fence.current.load(Ordering::Acquire), MATERIAL_RETIRED);
        assert!(fence.validate_current().is_err());
        let (_, replacement) = store
            .resolve_user_credential_with_material_fence(
                &ring,
                "alice",
                "inventory",
                "default",
                &["token".into()],
                None,
            )
            .await
            .unwrap();
        assert_ne!(metadata.material_version, replacement.material_version);
        replacement.validate_current().unwrap();
        assert!(store.term().can_commit());
    }
}

#[tokio::test]
async fn unknown_policy_commit_or_cancellation_requires_fresh_activation() {
    use crate::postgresql::driver::FaultRelay;
    for cancel in [true, false] {
        let (_temp, store) = identity_test_store().await;
        let relay = FaultRelay::for_config(&store.fixture().config()).await;
        let mut writer = store.clone();
        writer.scope = Arc::new(StorageScope::new(relay.driver.clone()));
        let fault = commit_fault::CommitFault::new(&store, "INSERT", "main.policy_grants").await;
        let permit = store.term().admit().unwrap();
        let mutation = writer.create_policy_grant(
            policy_grant_create_request("new-grant".into()),
            |_, _, _, _| Ok(()),
        );
        if cancel {
            tokio::select! {
                _ = fault.intercept(&relay) => (),
                result = mutation => panic!("commit should still be waiting for reply {result:?}"),
            }
        } else {
            let (result, ()) = tokio::join!(mutation, async move {
                fault.intercept(&relay).await;
                // Break the subsequent readback as well as the COMMIT.
                drop(relay);
            });
            assert!(
                matches!(result, Err(ManagedStoreError::OutcomeUnknown)),
                "{result:?}"
            );
        }
        assert!(!permit.can_dispatch());
        assert!(!store.term().can_commit());
        assert!(store.term().admit().is_err());
        let count: i64 = store
            .pg_client()
            .await
            .query_one(
                "SELECT COUNT(*) FROM main.policy_grants WHERE grant_id='new-grant'",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(count, 1);
    }
}

#[tokio::test]
async fn ordered_readback_of_an_absent_policy_receipt_keeps_the_current_term() {
    use crate::postgresql::driver::FaultRelay;

    let (_temp, store) = identity_test_store().await;
    let relay = FaultRelay::for_config(&store.fixture().config()).await;
    let mut writer = store.clone();
    writer.scope = Arc::new(StorageScope::new(relay.driver.clone()));
    let fault = commit_fault::CommitFault::new(&store, "INSERT", "main.policy_grants")
        .await
        .reject()
        .await;
    let permit = store.term().admit().unwrap();
    let (result, ()) = tokio::join!(
        writer.create_policy_grant(
            policy_grant_create_request("rolled-back".into()),
            |_, _, _, _| Ok(()),
        ),
        fault.intercept(&relay),
    );
    assert!(
        matches!(result, Err(ManagedStoreError::Unavailable(_))),
        "{result:?}"
    );
    assert!(permit.can_dispatch());
    assert!(
        !store
            .pg_client()
            .await
            .query_one(
                "SELECT EXISTS (SELECT FROM main.policy_grants WHERE grant_id='rolled-back')",
                &[],
            )
            .await
            .unwrap()
            .get::<_, bool>(0)
    );
    // A new, deliberate command may reuse the ID. The prior call did not replay it.
    writer
        .create_policy_grant(
            policy_grant_create_request("rolled-back".into()),
            |_, _, _, _| Ok(()),
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn ordered_readback_of_a_rolled_back_rotation_restores_only_the_current_proof() {
    use crate::postgresql::driver::FaultRelay;

    let (_temp, store, ring, metadata, fence) = material_fence_fixture().await;
    let relay = FaultRelay::for_config(&store.fixture().config()).await;
    let mut writer = store.clone();
    writer.scope = Arc::new(StorageScope::new(relay.driver.clone()));
    let fault =
        commit_fault::CommitFault::new(&store, "UPDATE OF material_version", "main.credentials")
            .await
            .reject()
            .await;
    let (result, ()) = tokio::join!(
        writer.upsert_user_credential(
            &ring,
            material_fence_request("rolled-back"),
            CredentialManagementPurpose::Administrative,
        ),
        fault.intercept(&relay),
    );
    assert!(
        matches!(result, Err(ManagedStoreError::Unavailable(_))),
        "{result:?}"
    );
    fence.validate_current().unwrap();
    assert_eq!(
        store
            .credential_by_id(&metadata.credential_id)
            .await
            .unwrap()
            .material_version,
        metadata.material_version
    );
    writer
        .upsert_user_credential(
            &ring,
            material_fence_request("new-version"),
            CredentialManagementPurpose::Administrative,
        )
        .await
        .unwrap();
    assert!(fence.validate_current().is_err());
}

#[tokio::test]
async fn refused_policy_commit_leaves_original_generation_available() {
    let (_temp, store) = identity_test_store().await;
    store
        .pg_client()
        .await
        .batch_execute(
            "CREATE FUNCTION main.refuse_grant() RETURNS trigger LANGUAGE plpgsql AS
        $$ BEGIN RAISE EXCEPTION 'rollback control' USING ERRCODE='23503'; END $$;
        CREATE CONSTRAINT TRIGGER refuse_grant AFTER INSERT ON main.policy_grants
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION main.refuse_grant();",
        )
        .await
        .unwrap();
    let result = store
        .create_policy_grant(
            policy_grant_create_request("refused".into()),
            |_, _, _, _| Ok(()),
        )
        .await;
    assert!(matches!(result, Err(ManagedStoreError::StorageFailure)));
    assert!(store.term().admit().is_ok());
    assert_eq!(store.policy_revision().await.unwrap().generation, 0);
}

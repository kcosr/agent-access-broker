use super::*;

fn fingerprint(key: &str) -> String {
    format!("sha256:{}", sha256_hex(key.as_bytes()))
}

pub(super) async fn tools_key(
    store: &ManagedStore,
    connection: &ApplicationTokenMint,
) -> ApplicationAccessKeyMint {
    mint_key(
        store,
        Some(&key_registration()),
        connection.refresh_token.as_deref().unwrap(),
        true,
    )
    .await
    .unwrap()
}

pub(super) async fn lookup(
    store: &ManagedStore,
    key: &ApplicationAccessKeyMint,
) -> Result<ResolvedAttestedIdentity, ManagedStoreError> {
    store
        .resolve_identity_fingerprint_with_proof(
            &fingerprint(&key.issued.key),
            &registered(Some(key_registration())),
            &types(),
        )
        .await
}

#[tokio::test]
async fn forwarded_application_proofs_have_current_mint_limits_and_write_nothing() {
    let (store, connection) = key_fixture().await;
    let minted = tools_key(&store, &connection).await;
    let key_before = stored_key(&store, &minted).await;
    let access_before = only_access(&store, "alice").await;
    let client = store.pg_client().await;
    // Each managed write installs a fresh transaction receipt, including
    // updates that assign an unchanged value.
    let last_write = async || {
        client
            .query_one(
                "SELECT operation_id::text FROM main.broker_mutation WHERE singleton",
                &[],
            )
            .await
            .unwrap()
            .get::<_, String>(0)
    };
    let changes = last_write().await;
    let initial = lookup(&store, &minted).await.unwrap();
    assert_eq!(initial.principal.principal_id, "alice");
    assert_eq!(
        initial.application_key_scopes,
        Some(connection.record.scopes.clone())
    );
    assert_eq!(
        initial.proof.application_key(),
        Some((APP, minted.issued.record.key_id.as_str()))
    );
    assert!(
        initial
            .proof
            .matches_fingerprint(&fingerprint(&minted.issued.key))
    );
    assert!(!initial.proof.matches_fingerprint(&fingerprint("other")));
    assert_eq!(
        format!("{:?}", initial.proof),
        "AttestedIdentityProof([redacted])"
    );
    let after = store
        .revalidate_attested_identity(
            &initial.proof,
            &registered(Some(key_registration())),
            &types(),
        )
        .await
        .unwrap();
    assert_eq!(initial.proof, after.proof);
    assert_eq!(
        initial.proof.session_binding(),
        after.proof.session_binding()
    );
    assert_eq!(
        store
            .batch_proof_current(
                &[initial.proof],
                &registered(Some(key_registration())),
                &types()
            )
            .await
            .unwrap(),
        [true]
    );
    assert_eq!(last_write().await, changes);
    assert_eq!(stored_key(&store, &minted).await, key_before);
    assert_eq!(only_access(&store, "alice").await, access_before);
}

#[tokio::test]
async fn changed_registration_limits_or_access_version_reject_old_proofs_but_fresh_keys_work() {
    let (store, connection) = key_fixture().await;
    let minted = tools_key(&store, &connection).await;
    let original = lookup(&store, &minted).await.unwrap().proof;
    for limit in ["contexts", "services", "read_only"] {
        let mut current = key_registration();
        let terms = current.terms.as_mut().unwrap();
        match limit {
            "contexts" => terms.allowed_execution_contexts = vec!["internal".into()],
            "services" => terms.allowed_services = Some(vec!["git".into()]),
            "read_only" => terms.read_only = true,
            _ => unreachable!(),
        }
        let lookup = registered(Some(current));
        assert!(
            store
                .revalidate_attested_identity(&original, &lookup, &types())
                .await
                .is_err(),
            "{limit}"
        );
        let fresh = store
            .resolve_identity_fingerprint_with_proof(
                &fingerprint(&minted.issued.key),
                &lookup,
                &types(),
            )
            .await
            .unwrap();
        assert_ne!(original, fresh.proof, "{limit}");
        assert_ne!(original.session_binding(), fresh.proof.session_binding());
        assert_eq!(
            store
                .revalidate_attested_identity(&fresh.proof, &lookup, &types())
                .await
                .unwrap()
                .proof,
            fresh.proof
        );
    }
    set_settings(&store, &connection.access, None, Some(true)).await;
    assert!(
        store
            .revalidate_attested_identity(
                &original,
                &registered(Some(key_registration())),
                &types()
            )
            .await
            .is_err()
    );
    let read_only = lookup(&store, &minted).await.unwrap();
    assert!(read_only.read_only());
    assert_eq!(
        read_only.application_key_scopes.as_ref().unwrap()["readOnly"],
        true
    );
    set_settings(
        &store,
        &only_access(&store, "alice").await,
        None,
        Some(false),
    )
    .await;
    // Restoring the settings cannot restore a pinned access version.
    assert!(
        store
            .revalidate_attested_identity(
                &original,
                &registered(Some(key_registration())),
                &types()
            )
            .await
            .is_err()
    );
    assert!(
        store
            .revalidate_attested_identity(
                &read_only.proof,
                &registered(Some(key_registration())),
                &types()
            )
            .await
            .is_err()
    );
    assert!(lookup(&store, &minted).await.is_ok());
    assert!(stored_key(&store, &minted).await.revoked_at.is_none());
}

#[tokio::test]
async fn every_key_inactive_state_refuses_admission_and_revalidation() {
    for stopped_by in [
        "paused",
        "disabled",
        "missing_gate",
        "username",
        "no_username",
        "awaiting",
        "reserved",
        "eligibility",
        "revoked",
        "missing_access",
        "disabled_access",
        "disconnected",
        "no_registration",
        "no_connect",
        "no_types",
        "type_deadline",
        "groups",
    ] {
        let (store, connection) = key_fixture().await;
        let minted = key_at(&store, &connection, Utc::now() - Duration::minutes(2), true).await;
        let original = lookup(&store, &minted).await.unwrap().proof;
        let mut current = Some(key_registration());
        let mut configured = types();
        match stopped_by {
            "paused" => {
                let gate = store.identity_access("alice").await.unwrap();
                store
                    .set_identity_access_paused("alice", true, gate.version, "admin")
                    .await
                    .unwrap();
            }
            "disabled" => {
                store.set_principal_enabled("alice", false).await.unwrap();
            }
            "missing_gate" => {
                store
                    .pg_client()
                    .await
                    .execute(
                        "DELETE FROM principal_identity_access WHERE principal_id='alice'",
                        &[],
                    )
                    .await
                    .unwrap();
            }
            "username" => {
                store
                    .set_account_username("alice", "alice.changed", "admin")
                    .await
                    .unwrap()
                    .unwrap();
            }
            "no_username" => {
                store
                    .set_account_username_setting(
                        "alice",
                        &crate::AccountUsernameSetting::ManualNone,
                        "admin",
                    )
                    .await
                    .unwrap()
                    .unwrap();
            }
            "awaiting" => store.configure_account_usernames(AccountUsernamePolicy::for_test(
                &[],
                &[],
                &["alice"],
            )),
            "reserved" => store.configure_account_usernames(AccountUsernamePolicy::for_test(
                &[],
                &["alice"],
                &[],
            )),
            "eligibility" => {
                store
                    .set_principal_access_key_types_for_test("alice", &[], &[], &configured)
                    .await
            }
            "revoked" => {
                store
                    .revoke_application_token(&hasher(), APP, &minted.issued.key)
                    .await
                    .unwrap();
            }
            "missing_access" => {
                store
                    .pg_client()
                    .await
                    .execute(
                        "DELETE FROM application_access WHERE access_id=$1",
                        &[&connection.access.access_id],
                    )
                    .await
                    .unwrap();
            }
            "disabled_access" => {
                set_settings(&store, &connection.access, Some(false), None).await;
            }
            "disconnected" => {
                store
                    .disconnect_application_access("alice", &connection.access.access_id, "alice")
                    .await
                    .unwrap();
            }
            "no_registration" => current = None,
            "no_connect" => current.as_mut().unwrap().terms = None,
            "no_types" => current
                .as_mut()
                .unwrap()
                .terms
                .as_mut()
                .unwrap()
                .access_key_types
                .clear(),
            "type_deadline" => {
                // The maximum may end the last type without changing any proof version.
                // The new maximum is already shorter than the age of this key.
                configured =
                    AccessKeyTypes::for_test(configured.iter().cloned().map(|mut kind| {
                        kind.lifetime_options = vec!["1s".into()];
                        kind.default_lifetime = "1s".into();
                        kind
                    }));
            }
            "groups" => {
                for number in 0..257 {
                    let group = format!("group-{number}");
                    store
                        .create_group(
                            GroupWriteRequest {
                                group_id: group.clone(),
                                display_name: None,
                                description: None,
                                auto_enroll_new_microsoft_users: false,
                                agent_token_issuance: test_group_issuance(
                                    AgentTokenIssuanceMode::Disabled,
                                ),
                                created_by: "admin".into(),
                            },
                            &test_execution_contexts(),
                        )
                        .await
                        .unwrap();
                    store.add_group("alice", &group, "admin").await.unwrap();
                }
            }
            _ => unreachable!(),
        }
        let registered = registered(current.clone());
        assert!(
            store
                .resolve_identity_fingerprint_with_proof(
                    &fingerprint(&minted.issued.key),
                    &registered,
                    &configured
                )
                .await
                .is_err(),
            "{stopped_by}"
        );
        assert!(
            store
                .revalidate_attested_identity(&original, &registered, &configured)
                .await
                .is_err(),
            "{stopped_by}"
        );
        assert_eq!(
            store
                .batch_proof_current(&[original], &registered, &configured)
                .await
                .unwrap(),
            [false],
            "{stopped_by}"
        );
        assert!(
            !resolution(&store, current, &configured, &minted.issued.key, Utc::now())
                .await
                .is_active(),
            "{stopped_by}"
        );
        assert!(stored_key(&store, &minted).await.last_used_at.is_none());
    }
}

#[tokio::test]
async fn an_expired_key_refuses_an_unchanged_proof_and_pause_resume_requires_a_fresh_proof() {
    let (store, connection) = key_fixture().await;
    let mut current = key_registration();
    current.terms.as_mut().unwrap().access_token_ttl_seconds = 4;
    let minted = mint_key(
        &store,
        Some(&current),
        connection.refresh_token.as_deref().unwrap(),
        true,
    )
    .await
    .unwrap();
    let registered = registered(Some(current));
    let original = store
        .resolve_identity_fingerprint_with_proof(
            &fingerprint(&minted.issued.key),
            &registered,
            &types(),
        )
        .await
        .unwrap()
        .proof;
    let expires =
        DateTime::parse_from_rfc3339(minted.issued.record.expires_at.as_deref().unwrap()).unwrap();
    tokio::time::sleep(
        (expires.with_timezone(&Utc) - Utc::now())
            .to_std()
            .unwrap_or_default()
            + std::time::Duration::from_millis(1),
    )
    .await;
    assert!(
        store
            .revalidate_attested_identity(&original, &registered, &types())
            .await
            .is_err()
    );
    assert!(
        store
            .resolve_identity_fingerprint_with_proof(
                &fingerprint(&minted.issued.key),
                &registered,
                &types()
            )
            .await
            .is_err()
    );

    let minted = tools_key(&store, &connection).await;
    let original = lookup(&store, &minted).await.unwrap().proof;
    for paused in [true, false] {
        let gate = store.identity_access("alice").await.unwrap();
        store
            .set_identity_access_paused("alice", paused, gate.version, "admin")
            .await
            .unwrap();
        assert!(
            store
                .revalidate_attested_identity(&original, &registered, &types())
                .await
                .is_err()
        );
        assert_eq!(lookup(&store, &minted).await.is_ok(), !paused);
    }
    assert!(stored_key(&store, &minted).await.revoked_at.is_none());
}

#[tokio::test]
async fn only_stored_broker_tools_fingerprints_match_and_identity_tokens_always_take_precedence() {
    let (store, connection) = key_fixture().await;
    let plain = key(&store, &connection).await;
    assert!(lookup(&store, &plain).await.is_err());
    let minted = tools_key(&store, &connection).await;
    let original = lookup(&store, &minted).await.unwrap().proof;
    let hash = fingerprint(&minted.issued.key);
    assert!(matches!(
        store
            .resolve_identity_token_fingerprint(&hash)
            .await
            .unwrap(),
        IdentityTokenResolution::Unknown
    ));
    // Artificial collision verifies lookup order even though valid identity
    // inventory forbids the access-key prefix and the raw credentials cannot collide.
    let ring = CredentialKeyRing {
        active_key: "one".into(),
        keys: Arc::new(BTreeMap::from([("one".into(), [3; 32])])),
    };
    store
        .set_identity_token("bob", "synthetic-identity-token-0123456789", &ring)
        .await
        .unwrap();
    store
        .pg_client()
        .await
        .execute(
            "UPDATE principal_identity_tokens SET fingerprint=$1 WHERE principal_id='bob'",
            &[&hash],
        )
        .await
        .unwrap();
    let resolved = lookup(&store, &minted).await.unwrap();
    assert_eq!(resolved.principal.principal_id, "bob");
    assert!(resolved.proof.application_key().is_none());
    assert!(
        store
            .revalidate_attested_identity(
                &original,
                &registered(Some(key_registration())),
                &types()
            )
            .await
            .is_err()
    );
    let revision = store.identity_token_metadata("bob").await.unwrap().revision;
    store
        .update_identity_token_settings(
            "bob",
            IdentityTokenSettingsUpdate {
                enabled: Some(false),
                read_only: None,
            },
            revision,
        )
        .await
        .unwrap();
    // A matched but disabled identity token must not fall through to the key.
    assert!(lookup(&store, &minted).await.is_err());
}

use super::*;

fn fingerprint(key: &str) -> String {
    format!("sha256:{}", sha256_hex(key.as_bytes()))
}

pub(super) fn tools_key(
    store: &ManagedStore,
    connection: &ApplicationTokenMint,
) -> ApplicationAccessKeyMint {
    mint_key(
        store,
        Some(&key_registration()),
        connection.refresh_token.as_deref().unwrap(),
        true,
    )
    .unwrap()
}

pub(super) fn lookup(
    store: &ManagedStore,
    key: &ApplicationAccessKeyMint,
) -> Result<ResolvedAttestedIdentity, ManagedStoreError> {
    store.resolve_identity_fingerprint_with_proof(
        &fingerprint(&key.issued.key),
        &registered(Some(key_registration())),
        &types(),
    )
}

#[test]
fn forwarded_application_proofs_have_current_mint_limits_and_write_nothing() {
    let (_temp, store, connection) = key_fixture();
    let minted = tools_key(&store, &connection);
    let key_before = stored_key(&store, &minted);
    let access_before = only_access(&store, "alice");
    let changes = store.connection.lock().unwrap().total_changes();
    let initial = lookup(&store, &minted).unwrap();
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
            .unwrap(),
        [true]
    );
    assert_eq!(store.connection.lock().unwrap().total_changes(), changes);
    assert_eq!(stored_key(&store, &minted), key_before);
    assert_eq!(only_access(&store, "alice"), access_before);
}

#[test]
fn changed_registration_limits_or_access_version_reject_old_proofs_but_fresh_keys_work() {
    let (_temp, store, connection) = key_fixture();
    let minted = tools_key(&store, &connection);
    let original = lookup(&store, &minted).unwrap().proof;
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
                .is_err(),
            "{limit}"
        );
        let fresh = store
            .resolve_identity_fingerprint_with_proof(
                &fingerprint(&minted.issued.key),
                &lookup,
                &types(),
            )
            .unwrap();
        assert_ne!(original, fresh.proof, "{limit}");
        assert_ne!(original.session_binding(), fresh.proof.session_binding());
        assert_eq!(
            store
                .revalidate_attested_identity(&fresh.proof, &lookup, &types())
                .unwrap()
                .proof,
            fresh.proof
        );
    }
    set_settings(&store, &connection.access, None, Some(true));
    assert!(
        store
            .revalidate_attested_identity(
                &original,
                &registered(Some(key_registration())),
                &types()
            )
            .is_err()
    );
    let read_only = lookup(&store, &minted).unwrap();
    assert!(read_only.read_only());
    assert_eq!(
        read_only.application_key_scopes.as_ref().unwrap()["readOnly"],
        true
    );
    set_settings(&store, &only_access(&store, "alice"), None, Some(false));
    // Restoring the settings cannot restore a pinned access version.
    assert!(
        store
            .revalidate_attested_identity(
                &original,
                &registered(Some(key_registration())),
                &types()
            )
            .is_err()
    );
    assert!(
        store
            .revalidate_attested_identity(
                &read_only.proof,
                &registered(Some(key_registration())),
                &types()
            )
            .is_err()
    );
    assert!(lookup(&store, &minted).is_ok());
    assert!(stored_key(&store, &minted).revoked_at.is_none());
}

#[test]
fn every_key_inactive_state_refuses_admission_and_revalidation() {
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
        let (_temp, store, connection) = key_fixture();
        let minted = tools_key(&store, &connection);
        let original = lookup(&store, &minted).unwrap().proof;
        let mut current = Some(key_registration());
        let mut configured = types();
        match stopped_by {
            "paused" => {
                let gate = store.identity_access("alice").unwrap();
                store
                    .set_identity_access_paused("alice", true, gate.version, "admin")
                    .unwrap();
            }
            "disabled" => {
                store.set_principal_enabled("alice", false).unwrap();
            }
            "missing_gate" => {
                store
                    .connection
                    .lock()
                    .unwrap()
                    .execute(
                        "DELETE FROM principal_identity_access WHERE principal_id='alice'",
                        [],
                    )
                    .unwrap();
            }
            "username" => {
                store
                    .set_account_username("alice", "alice.changed", "admin")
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
                store.set_principal_access_key_types_for_test("alice", &[], &[], &configured)
            }
            "revoked" => {
                store
                    .revoke_application_token(&hasher(), APP, &minted.issued.key)
                    .unwrap();
            }
            "missing_access" => {
                store
                    .connection
                    .lock()
                    .unwrap()
                    .execute(
                        "DELETE FROM application_access WHERE access_id=?1",
                        [&connection.access.access_id],
                    )
                    .unwrap();
            }
            "disabled_access" => {
                set_settings(&store, &connection.access, Some(false), None);
            }
            "disconnected" => {
                store
                    .disconnect_application_access("alice", &connection.access.access_id, "alice")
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
                // Wait until the newly selected one-second maximum has elapsed.
                configured =
                    AccessKeyTypes::for_test(configured.iter().cloned().map(|mut kind| {
                        kind.lifetime_options = vec!["1s".into()];
                        kind.default_lifetime = "1s".into();
                        kind
                    }));
                let expiry = DateTime::parse_from_rfc3339(&minted.issued.record.created_at)
                    .unwrap()
                    + Duration::seconds(1);
                let delay = (expiry.with_timezone(&Utc) - Utc::now())
                    .to_std()
                    .unwrap_or_default();
                std::thread::sleep(delay + std::time::Duration::from_millis(1));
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
                        .unwrap();
                    store.add_group("alice", &group, "admin").unwrap();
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
                .is_err(),
            "{stopped_by}"
        );
        assert!(
            store
                .revalidate_attested_identity(&original, &registered, &configured)
                .is_err(),
            "{stopped_by}"
        );
        assert_eq!(
            store
                .batch_proof_current(&[original], &registered, &configured)
                .unwrap(),
            [false],
            "{stopped_by}"
        );
        assert!(
            !resolution(&store, current, &configured, &minted.issued.key, Utc::now()).is_active(),
            "{stopped_by}"
        );
        assert!(stored_key(&store, &minted).last_used_at.is_none());
    }
}

#[test]
fn an_expired_key_refuses_an_unchanged_proof_and_pause_resume_requires_a_fresh_proof() {
    let (_temp, store, connection) = key_fixture();
    let mut current = key_registration();
    current.terms.as_mut().unwrap().access_token_ttl_seconds = 4;
    let minted = mint_key(
        &store,
        Some(&current),
        connection.refresh_token.as_deref().unwrap(),
        true,
    )
    .unwrap();
    let registered = registered(Some(current));
    let original = store
        .resolve_identity_fingerprint_with_proof(
            &fingerprint(&minted.issued.key),
            &registered,
            &types(),
        )
        .unwrap()
        .proof;
    let expires =
        DateTime::parse_from_rfc3339(minted.issued.record.expires_at.as_deref().unwrap()).unwrap();
    std::thread::sleep(
        (expires.with_timezone(&Utc) - Utc::now())
            .to_std()
            .unwrap_or_default()
            + std::time::Duration::from_millis(1),
    );
    assert!(
        store
            .revalidate_attested_identity(&original, &registered, &types())
            .is_err()
    );
    assert!(
        store
            .resolve_identity_fingerprint_with_proof(
                &fingerprint(&minted.issued.key),
                &registered,
                &types()
            )
            .is_err()
    );

    let minted = tools_key(&store, &connection);
    let original = lookup(&store, &minted).unwrap().proof;
    for paused in [true, false] {
        let gate = store.identity_access("alice").unwrap();
        store
            .set_identity_access_paused("alice", paused, gate.version, "admin")
            .unwrap();
        assert!(
            store
                .revalidate_attested_identity(&original, &registered, &types())
                .is_err()
        );
        assert_eq!(lookup(&store, &minted).is_ok(), !paused);
    }
    assert!(stored_key(&store, &minted).revoked_at.is_none());
}

#[test]
fn only_stored_broker_tools_fingerprints_match_and_identity_tokens_always_take_precedence() {
    let (_temp, store, connection) = key_fixture();
    let plain = key(&store, &connection);
    assert!(lookup(&store, &plain).is_err());
    let minted = tools_key(&store, &connection);
    let original = lookup(&store, &minted).unwrap().proof;
    let hash = fingerprint(&minted.issued.key);
    assert!(matches!(
        store.resolve_identity_token_fingerprint(&hash).unwrap(),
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
        .unwrap();
    store
        .connection
        .lock()
        .unwrap()
        .execute(
            "UPDATE principal_identity_tokens SET fingerprint=?1 WHERE principal_id='bob'",
            [&hash],
        )
        .unwrap();
    let resolved = lookup(&store, &minted).unwrap();
    assert_eq!(resolved.principal.principal_id, "bob");
    assert!(resolved.proof.application_key().is_none());
    assert!(
        store
            .revalidate_attested_identity(
                &original,
                &registered(Some(key_registration())),
                &types()
            )
            .is_err()
    );
    let revision = store.identity_token_metadata("bob").unwrap().revision;
    store
        .update_identity_token_settings(
            "bob",
            IdentityTokenSettingsUpdate {
                enabled: Some(false),
                read_only: None,
            },
            revision,
        )
        .unwrap();
    // A matched but disabled identity token must not fall through to the key.
    assert!(lookup(&store, &minted).is_err());
}

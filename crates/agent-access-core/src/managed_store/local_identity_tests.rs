use super::*;
use crate::{AccountUsernamePolicy, AccountUsernameSetting};
const TOKEN: &str = "synthetic-identity-token-0123456789abcdef";
const PERSON: &str = "usr-alice";

fn fixture() -> (tempfile::TempDir, ManagedStore, CredentialKeyRing) {
    let dir = tempfile::TempDir::new().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }
    let ring = CredentialKeyRing {
        active_key: "one".into(),
        keys: Arc::new(BTreeMap::from([("one".into(), [1; 32])])),
    };
    let store = ManagedStore::open(
        &ManagedStoreConfig {
            kind: "sqlite".into(),
            path: dir.path().join("store.sqlite").display().to_string(),
            require_registered_principal_for_invocation: false,
            auto_migrate: true,
        },
        &test_execution_contexts(),
        ManagedStoreOpenMode::Startup,
    )
    .unwrap();
    store.configure_identity_token_encryption(Some(ring.clone()));
    store.configure_account_usernames(AccountUsernamePolicy::for_test(&["example.com"], &[], &[]));
    store
        .create_principal(
            PrincipalWriteRequest {
                principal_id: PERSON.into(),
                kind: "user".into(),
                display_name: None,
                email: Some("alice@example.com".into()),
                external_subject: None,
                created_by: "admin".into(),
                role: crate::PrincipalRole::User,
                self_service_enabled: Some(false),
                agent_token_issuance: test_principal_issuance(
                    PrincipalAgentTokenIssuance::Disabled,
                ),
            },
            &test_execution_contexts(),
        )
        .unwrap();
    store.set_identity_token(PERSON, TOKEN, &ring).unwrap();
    (dir, store, ring)
}

fn group(store: &ManagedStore, name: &str) {
    store
        .create_group(
            GroupWriteRequest {
                group_id: name.into(),
                display_name: None,
                description: None,
                auto_enroll_new_microsoft_users: false,
                agent_token_issuance: test_group_issuance(AgentTokenIssuanceMode::Disabled),
                created_by: "admin".into(),
            },
            &test_execution_contexts(),
        )
        .unwrap();
    store.add_group(PERSON, name, "admin").unwrap();
}

fn pause(store: &ManagedStore) {
    let version = store.identity_access(PERSON).unwrap().version;
    store
        .set_identity_access_paused(PERSON, true, version, "admin")
        .unwrap();
}

fn reason(
    store: &ManagedStore,
    ring: &CredentialKeyRing,
    name: &str,
) -> (&'static str, Option<String>) {
    match store.local_identity_token(name, ring).unwrap() {
        LocalIdentityToken::Refused {
            principal_id,
            reason,
        } => (reason, principal_id),
        LocalIdentityToken::Unavailable { principal_id, .. } => ("unavailable", Some(principal_id)),
        LocalIdentityToken::Found { .. } => panic!("expected refusal"),
    }
}

#[test]
fn local_human_lookup_matches_exact_bytes_and_ignores_tool_settings() {
    let (_dir, store, ring) = fixture();
    for name in ["Alice", " alice", "alice ", "unknown"] {
        assert_eq!(reason(&store, &ring, name), ("no_matching_account", None));
    }
    for enabled in [false, true] {
        for read_only in [false, true] {
            let revision = store.identity_token_metadata(PERSON).unwrap().revision;
            store
                .update_identity_token_settings(
                    PERSON,
                    IdentityTokenSettingsUpdate {
                        enabled: Some(enabled),
                        read_only: Some(read_only),
                    },
                    revision,
                )
                .unwrap();
            match store.local_identity_token("alice", &ring).unwrap() {
                LocalIdentityToken::Found {
                    principal_id,
                    token,
                } => {
                    assert_eq!(principal_id, PERSON);
                    assert_eq!(token.as_str(), TOKEN);
                }
                _ => panic!("tool settings changed local access"),
            }
        }
    }
    store
        .set_account_username(PERSON, "Alice", "admin")
        .unwrap()
        .unwrap();
    assert_eq!(reason(&store, &ring, "alice").0, "no_matching_account");
    assert!(matches!(
        store.local_identity_token("Alice", &ring).unwrap(),
        LocalIdentityToken::Found { .. }
    ));
}

#[test]
fn every_reachable_local_standing_refusal_precedes_token_availability() {
    for expected in [
        "principal_disabled",
        "identity_access_paused",
        "identity_access_missing",
        "account_username_awaiting_confirmation",
        "account_username_reserved",
        "group_limit_exceeded",
    ] {
        let (_dir, store, ring) = fixture();
        store.remove_identity_token(PERSON).unwrap();
        match expected {
            "principal_disabled" => {
                store.set_principal_enabled(PERSON, false).unwrap();
            }
            "identity_access_paused" => pause(&store),
            "identity_access_missing" => {
                store
                    .connection
                    .lock()
                    .unwrap()
                    .execute(
                        "DELETE FROM principal_identity_access WHERE principal_id = ?1",
                        [PERSON],
                    )
                    .unwrap();
            }
            "account_username_awaiting_confirmation" => store.configure_account_usernames(
                AccountUsernamePolicy::for_test(&["example.com"], &[], &["alice"]),
            ),
            "account_username_reserved" => store.configure_account_usernames(
                AccountUsernamePolicy::for_test(&["example.com"], &["alice"], &[]),
            ),
            "group_limit_exceeded" => {
                for n in 0..257 {
                    group(&store, &format!("group-{n}"));
                }
            }
            _ => unreachable!(),
        }
        assert_eq!(
            reason(&store, &ring, "alice"),
            (expected, Some(PERSON.into()))
        );
    }
}

#[test]
fn missing_token_and_missing_name_are_distinct_and_service_accounts_never_match() {
    let (_dir, store, ring) = fixture();
    store.remove_identity_token(PERSON).unwrap();
    assert_eq!(
        reason(&store, &ring, "alice"),
        ("identity_token_unavailable", Some(PERSON.into()))
    );
    store
        .set_account_username_setting(PERSON, &AccountUsernameSetting::ManualNone, "admin")
        .unwrap()
        .unwrap();
    assert_eq!(
        reason(&store, &ring, "alice"),
        ("no_matching_account", None)
    );
    store
        .create_principal(
            PrincipalWriteRequest {
                principal_id: "robot".into(),
                kind: "service_account".into(),
                display_name: None,
                email: None,
                external_subject: None,
                created_by: "admin".into(),
                role: crate::PrincipalRole::User,
                self_service_enabled: Some(false),
                agent_token_issuance: Default::default(),
            },
            &test_execution_contexts(),
        )
        .unwrap();
    assert_eq!(
        store
            .principal_account_username("robot")
            .unwrap()
            .name
            .unwrap()
            .account_username,
        "robot"
    );
    assert_eq!(
        reason(&store, &ring, "robot"),
        ("no_matching_account", None)
    );
}

#[test]
fn unavailable_decryption_retains_the_matched_principal_for_audit() {
    let (_dir, store, ring) = fixture();
    store
        .connection
        .lock()
        .unwrap()
        .execute(
            "UPDATE principal_identity_tokens SET ciphertext = X'00' WHERE principal_id = ?1",
            [PERSON],
        )
        .unwrap();
    assert_eq!(
        reason(&store, &ring, "alice"),
        ("unavailable", Some(PERSON.into()))
    );
    // The cause reaches the listener for its log.
    assert!(matches!(
        store.local_identity_token("alice", &ring).unwrap(),
        LocalIdentityToken::Unavailable {
            error: ManagedStoreError::CredentialDecryptFailed,
            ..
        }
    ));
}

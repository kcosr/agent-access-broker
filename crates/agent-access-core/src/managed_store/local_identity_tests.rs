use super::*;
use crate::{AccountUsernamePolicy, AccountUsernameSetting};
const TOKEN: &str = "synthetic-identity-token-0123456789abcdef";
const PERSON: &str = "usr-alice";

async fn fixture() -> (tempfile::TempDir, ManagedStore, CredentialKeyRing) {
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
    let store = crate::postgresql::test_support::ManagedFixture::new()
        .await
        .store();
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
        .await
        .unwrap();
    store
        .set_identity_token(PERSON, TOKEN, &ring)
        .await
        .unwrap();
    (dir, store, ring)
}

async fn group(store: &ManagedStore, name: &str) {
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
        .await
        .unwrap();
    store.add_group(PERSON, name, "admin").await.unwrap();
}

async fn pause(store: &ManagedStore) {
    let version = store.identity_access(PERSON).await.unwrap().version;
    store
        .set_identity_access_paused(PERSON, true, version, "admin")
        .await
        .unwrap();
}

async fn reason(
    store: &ManagedStore,
    ring: &CredentialKeyRing,
    name: &str,
) -> (&'static str, Option<String>) {
    match store.local_identity_token(name, ring).await.unwrap() {
        LocalIdentityToken::Refused {
            principal_id,
            reason,
        } => (reason, principal_id),
        LocalIdentityToken::Unavailable { principal_id, .. } => ("unavailable", Some(principal_id)),
        LocalIdentityToken::Found { .. } => panic!("expected refusal"),
    }
}

#[tokio::test]
async fn local_lookup_completes_the_same_snapshot_connection_on_success_and_refusal() {
    let (_dir, store, ring) = fixture().await;
    let pid = async || {
        let tx = store.driver().begin(Class::Snapshot).await.unwrap();
        let id: i32 = tx
            .query_typed_one("SELECT pg_backend_pid()", &[])
            .await
            .unwrap()
            .get(0);
        tx.rollback().await.unwrap();
        id
    };
    let original = pid().await;
    assert!(matches!(
        store.local_identity_token("alice", &ring).await.unwrap(),
        LocalIdentityToken::Found { .. }
    ));
    assert_eq!(pid().await, original);
    assert_eq!(
        reason(&store, &ring, "unknown").await.0,
        "no_matching_account"
    );
    assert_eq!(pid().await, original);
    store.remove_identity_token(PERSON).await.unwrap();
    assert_eq!(
        reason(&store, &ring, "alice").await.0,
        "identity_token_unavailable"
    );
    assert_eq!(pid().await, original);
    pause(&store).await;
    assert_eq!(
        reason(&store, &ring, "alice").await.0,
        "identity_access_paused"
    );
    assert_eq!(pid().await, original);
}

#[tokio::test]
async fn local_human_lookup_matches_exact_bytes_and_ignores_tool_settings() {
    let (_dir, store, ring) = fixture().await;
    for name in ["Alice", " alice", "alice ", "unknown"] {
        assert_eq!(
            reason(&store, &ring, name).await,
            ("no_matching_account", None)
        );
    }
    for enabled in [false, true] {
        for read_only in [false, true] {
            let revision = store
                .identity_token_metadata(PERSON)
                .await
                .unwrap()
                .revision;
            store
                .update_identity_token_settings(
                    PERSON,
                    IdentityTokenSettingsUpdate {
                        enabled: Some(enabled),
                        read_only: Some(read_only),
                    },
                    revision,
                )
                .await
                .unwrap();
            match store.local_identity_token("alice", &ring).await.unwrap() {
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
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        reason(&store, &ring, "alice").await.0,
        "no_matching_account"
    );
    assert!(matches!(
        store.local_identity_token("Alice", &ring).await.unwrap(),
        LocalIdentityToken::Found { .. }
    ));
}

#[tokio::test]
async fn every_reachable_local_standing_refusal_precedes_token_availability() {
    for expected in [
        "principal_disabled",
        "identity_access_paused",
        "identity_access_missing",
        "account_username_awaiting_confirmation",
        "account_username_reserved",
        "group_limit_exceeded",
    ] {
        let (_dir, store, ring) = fixture().await;
        store.remove_identity_token(PERSON).await.unwrap();
        match expected {
            "principal_disabled" => {
                store.set_principal_enabled(PERSON, false).await.unwrap();
            }
            "identity_access_paused" => pause(&store).await,
            "identity_access_missing" => {
                store
                    .pg_client()
                    .await
                    .execute(
                        "DELETE FROM principal_identity_access WHERE principal_id = $1",
                        &[&PERSON],
                    )
                    .await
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
                    group(&store, &format!("group-{n}")).await;
                }
            }
            _ => unreachable!(),
        }
        assert_eq!(
            reason(&store, &ring, "alice").await,
            (expected, Some(PERSON.into()))
        );
    }
}

#[tokio::test]
async fn missing_token_and_missing_name_are_distinct_and_service_accounts_never_match() {
    let (_dir, store, ring) = fixture().await;
    store.remove_identity_token(PERSON).await.unwrap();
    assert_eq!(
        reason(&store, &ring, "alice").await,
        ("identity_token_unavailable", Some(PERSON.into()))
    );
    store
        .set_account_username_setting(PERSON, &AccountUsernameSetting::ManualNone, "admin")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        reason(&store, &ring, "alice").await,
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
        .await
        .unwrap();
    assert_eq!(
        store
            .principal_account_username("robot")
            .await
            .unwrap()
            .name
            .unwrap()
            .account_username,
        "robot"
    );
    assert_eq!(
        reason(&store, &ring, "robot").await,
        ("no_matching_account", None)
    );
}

#[tokio::test]
async fn unavailable_decryption_retains_the_matched_principal_for_audit() {
    let (_dir, store, ring) = fixture().await;
    store.pg_client().await.execute("UPDATE principal_identity_tokens SET ciphertext = decode('00','hex') WHERE principal_id = $1",&[&PERSON]).await
        .unwrap();
    assert_eq!(
        reason(&store, &ring, "alice").await,
        ("unavailable", Some(PERSON.into()))
    );
    // The cause reaches the listener for its log.
    assert!(matches!(
        store.local_identity_token("alice", &ring).await.unwrap(),
        LocalIdentityToken::Unavailable {
            error: ManagedStoreError::CredentialDecryptFailed,
            ..
        }
    ));
}

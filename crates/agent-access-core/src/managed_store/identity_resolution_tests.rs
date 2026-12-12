use super::*;
use crate::{AccountUsernamePolicy, AccountUsernameSetting};
use serde_json::json;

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

fn active_fixture(store: &ManagedStore, name: &str) -> Value {
    let mut expected = shared(name);
    let incarnation = store
        .principal_account_username(PERSON)
        .unwrap()
        .name
        .unwrap()
        .incarnation;
    assert!(!incarnation.is_empty());
    expected["usernameIncarnation"] = json!(incarnation);
    expected
}

fn shared(name: &str) -> Value {
    serde_json::from_slice(
        &fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../tests/fixtures/access-key-resolution")
                .join(name),
        )
        .unwrap(),
    )
    .unwrap()
}

fn fingerprint() -> String {
    shared("request.identity-token.valid.json")["identityTokenFingerprint"]
        .as_str()
        .unwrap()
        .into()
}

fn answer(store: &ManagedStore) -> Value {
    serde_json::to_value(
        store
            .resolve_identity_token_fingerprint(&fingerprint())
            .unwrap(),
    )
    .unwrap()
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

#[test]
fn active_identity_token_answers_are_exactly_the_shared_forms() {
    let (_dir, store, _ring) = fixture();
    assert_eq!(
        fingerprint(),
        format!("sha256:{}", sha256_hex(TOKEN.as_bytes()))
    );
    assert_eq!(
        answer(&store),
        active_fixture(&store, "answer.identity-token.active.no-groups.json")
    );
    group(&store, "platform");
    assert_eq!(
        answer(&store),
        active_fixture(&store, "answer.identity-token.active.json")
    );
    assert!(!answer(&store).to_string().contains(PERSON));
    assert!(!answer(&store).to_string().contains(TOKEN));
}

#[test]
fn broker_tool_settings_do_not_change_identity_token_resolution() {
    let (_dir, store, _ring) = fixture();
    let before = answer(&store);
    for enabled in [false, true] {
        for read_only in [false, true] {
            let metadata = store.identity_token_metadata(PERSON).unwrap();
            store
                .update_identity_token_settings(
                    PERSON,
                    IdentityTokenSettingsUpdate {
                        enabled: Some(enabled),
                        read_only: Some(read_only),
                    },
                    metadata.revision,
                )
                .unwrap();
            assert_eq!(answer(&store), before);
            assert_eq!(
                store
                    .resolve_identity_fingerprint(
                        &fingerprint(),
                        &|_| None,
                        &crate::AccessKeyTypes::default()
                    )
                    .is_ok(),
                enabled
            );
        }
    }
}

#[test]
fn every_account_standing_refusal_matches_its_shared_inactive_form() {
    let index = shared("index.json");
    for entry in index["identityTokens"]["answers"]["endpointInactiveForms"]["storedIdentityToken"]
        .as_array()
        .unwrap()
    {
        let expected = shared(entry.as_str().unwrap());
        let (_dir, store, _ring) = fixture();
        match expected["reason"].as_str().unwrap() {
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
            "no_account_username" => {
                store
                    .set_account_username_setting(
                        PERSON,
                        &AccountUsernameSetting::ManualNone,
                        "admin",
                    )
                    .unwrap()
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
            other => panic!("untested account-standing reason: {other}"),
        }
        assert_eq!(answer(&store), expected, "{entry}");
        assert_eq!(
            store
                .access_key_account_problem(PERSON)
                .unwrap()
                .unwrap()
                .as_str(),
            expected["reason"]
        );
    }
}

#[test]
fn standing_precedence_and_current_owner_match_access_keys() {
    let (_dir, store, _ring) = fixture();
    pause(&store);
    store.configure_account_usernames(AccountUsernamePolicy::for_test(
        &["example.com"],
        &["alice"],
        &[],
    ));
    assert_eq!(
        answer(&store),
        json!({"active":false,"owner":null,"reason":"identity_access_paused"})
    );
    store.set_principal_enabled(PERSON, false).unwrap();
    assert_eq!(answer(&store)["reason"], "principal_disabled");
    assert_eq!(
        store
            .access_key_account_problem(PERSON)
            .unwrap()
            .unwrap()
            .as_str(),
        "principal_disabled"
    );
}

#[test]
fn username_and_incarnation_are_current_and_confirmation_is_required() {
    let (_dir, store, _ring) = fixture();
    store.configure_account_usernames(AccountUsernamePolicy::for_test(
        &["example.com"],
        &[],
        &["alice"],
    ));
    assert_eq!(
        answer(&store)["reason"],
        "account_username_awaiting_confirmation"
    );
    store
        .confirm_account_username(PERSON, "alice", "admin")
        .unwrap()
        .unwrap();
    let before = answer(&store);
    assert_eq!(before["active"], true);
    store
        .set_account_username(PERSON, "Alice", "admin")
        .unwrap()
        .unwrap();
    let after = answer(&store);
    assert_eq!(after["subject"]["id"], "Alice");
    assert_ne!(after["usernameIncarnation"], before["usernameIncarnation"]);
}

#[test]
fn groups_are_complete_bounded_and_current() {
    let (_dir, store, _ring) = fixture();
    for count in 1..=256 {
        group(&store, &format!("group-{count:03}"));
        if matches!(count, 64 | 65 | 255) {
            assert_eq!(answer(&store)["groups"].as_array().unwrap().len(), count);
        }
    }
    let active = answer(&store);
    assert_eq!(active["active"], true);
    assert_eq!(active["groups"].as_array().unwrap().len(), 256);
    assert!(serde_json::to_vec(&active).unwrap().len() < ACCESS_KEY_RESOLUTION_MAX_ANSWER_BYTES);
    group(&store, "one-too-many");
    assert_eq!(answer(&store)["reason"], "group_limit_exceeded");
    store
        .connection
        .lock()
        .unwrap()
        .execute(
            "UPDATE groups SET status = 'disabled' WHERE group_id = 'one-too-many'",
            [],
        )
        .unwrap();
    assert_eq!(answer(&store), active);
}

#[test]
fn removal_and_rotation_make_old_fingerprints_unknown() {
    let (_dir, store, ring) = fixture();
    store
        .set_identity_token(PERSON, "replacement-token-0123456789abcdef", &ring)
        .unwrap();
    assert_eq!(answer(&store), shared("answer.inactive.json"));
    store.set_identity_token(PERSON, TOKEN, &ring).unwrap();
    assert_eq!(answer(&store)["active"], true);
    store.remove_identity_token(PERSON).unwrap();
    assert_eq!(answer(&store), shared("answer.inactive.json"));
}

#[test]
fn malformed_and_unknown_fingerprints_never_change_the_store() {
    let (_dir, store, _ring) = fixture();
    let before = store.connection.lock().unwrap().total_changes();
    for value in [
        TOKEN.into(),
        "sha256:00".into(),
        format!("sha256:{}", "A".repeat(64)),
        format!("sha256:{}", "0".repeat(64)),
    ] {
        assert_eq!(
            store.resolve_identity_token_fingerprint(&value).unwrap(),
            IdentityTokenResolution::Unknown
        );
    }
    assert_eq!(store.connection.lock().unwrap().total_changes(), before);
    assert_eq!(answer(&store)["active"], true);
    assert_eq!(store.connection.lock().unwrap().total_changes(), before);
}

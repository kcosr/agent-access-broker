use super::*;
use crate::{AccountUsernamePolicy, AccountUsernameSetting};
use serde_json::json;

const TOKEN: &str = "synthetic-identity-token-0123456789abcdef";
const PERSON: &str = "usr-alice";

async fn fixture() -> (ManagedStore, CredentialKeyRing) {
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
    (store, ring)
}

async fn active_fixture(store: &ManagedStore, name: &str) -> Value {
    let mut expected = shared(name);
    let incarnation = store
        .principal_account_username(PERSON)
        .await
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

async fn answer(store: &ManagedStore) -> Value {
    serde_json::to_value(
        store
            .resolve_identity_token_fingerprint(&fingerprint())
            .await
            .unwrap(),
    )
    .unwrap()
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

#[tokio::test]
async fn active_identity_token_answers_are_exactly_the_shared_forms() {
    let (store, _ring) = fixture().await;
    assert_eq!(
        fingerprint(),
        format!("sha256:{}", sha256_hex(TOKEN.as_bytes()))
    );
    assert_eq!(
        answer(&store).await,
        active_fixture(&store, "answer.identity-token.active.no-groups.json").await
    );
    group(&store, "platform").await;
    assert_eq!(
        answer(&store).await,
        active_fixture(&store, "answer.identity-token.active.json").await
    );
    assert!(!answer(&store).await.to_string().contains(PERSON));
    assert!(!answer(&store).await.to_string().contains(TOKEN));
}

#[tokio::test]
async fn broker_tool_settings_do_not_change_identity_token_resolution() {
    let (store, _ring) = fixture().await;
    let before = answer(&store).await;
    for enabled in [false, true] {
        for read_only in [false, true] {
            let metadata = store.identity_token_metadata(PERSON).await.unwrap();
            store
                .update_identity_token_settings(
                    PERSON,
                    IdentityTokenSettingsUpdate {
                        enabled: Some(enabled),
                        read_only: Some(read_only),
                    },
                    metadata.revision,
                )
                .await
                .unwrap();
            assert_eq!(answer(&store).await, before);
            assert_eq!(
                store
                    .resolve_identity_fingerprint(
                        &fingerprint(),
                        &|_| None,
                        &crate::AccessKeyTypes::default()
                    )
                    .await
                    .is_ok(),
                enabled
            );
        }
    }
}

#[tokio::test]
async fn every_account_standing_refusal_matches_its_shared_inactive_form() {
    let index = shared("index.json");
    for entry in index["identityTokens"]["answers"]["endpointInactiveForms"]["storedIdentityToken"]
        .as_array()
        .unwrap()
    {
        let expected = shared(entry.as_str().unwrap());
        let (store, _ring) = fixture().await;
        match expected["reason"].as_str().unwrap() {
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
            "no_account_username" => {
                store
                    .set_account_username_setting(
                        PERSON,
                        &AccountUsernameSetting::ManualNone,
                        "admin",
                    )
                    .await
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
                    group(&store, &format!("group-{n}")).await;
                }
            }
            other => panic!("untested account-standing reason: {other}"),
        }
        assert_eq!(answer(&store).await, expected, "{entry}");
        assert_eq!(
            store
                .access_key_account_problem(PERSON)
                .await
                .unwrap()
                .unwrap()
                .as_str(),
            expected["reason"]
        );
    }
}

#[tokio::test]
async fn standing_precedence_and_current_owner_match_access_keys() {
    let (store, _ring) = fixture().await;
    pause(&store).await;
    store.configure_account_usernames(AccountUsernamePolicy::for_test(
        &["example.com"],
        &["alice"],
        &[],
    ));
    assert_eq!(
        answer(&store).await,
        json!({"active":false,"owner":null,"reason":"identity_access_paused"})
    );
    store.set_principal_enabled(PERSON, false).await.unwrap();
    assert_eq!(answer(&store).await["reason"], "principal_disabled");
    assert_eq!(
        store
            .access_key_account_problem(PERSON)
            .await
            .unwrap()
            .unwrap()
            .as_str(),
        "principal_disabled"
    );
}

#[tokio::test]
async fn username_and_incarnation_are_current_and_confirmation_is_required() {
    let (store, _ring) = fixture().await;
    store.configure_account_usernames(AccountUsernamePolicy::for_test(
        &["example.com"],
        &[],
        &["alice"],
    ));
    assert_eq!(
        answer(&store).await["reason"],
        "account_username_awaiting_confirmation"
    );
    store
        .confirm_account_username(PERSON, "alice", "admin")
        .await
        .unwrap()
        .unwrap();
    let before = answer(&store).await;
    assert_eq!(before["active"], true);
    store
        .set_account_username(PERSON, "Alice", "admin")
        .await
        .unwrap()
        .unwrap();
    let after = answer(&store).await;
    assert_eq!(after["subject"]["id"], "Alice");
    assert_ne!(after["usernameIncarnation"], before["usernameIncarnation"]);
}

#[tokio::test]
async fn groups_are_complete_bounded_and_current() {
    let (store, _ring) = fixture().await;
    for count in 1..=256 {
        group(&store, &format!("group-{count:03}")).await;
        if matches!(count, 64 | 65 | 255) {
            assert_eq!(
                answer(&store).await["groups"].as_array().unwrap().len(),
                count
            );
        }
    }
    let active = answer(&store).await;
    assert_eq!(active["active"], true);
    assert_eq!(active["groups"].as_array().unwrap().len(), 256);
    assert!(serde_json::to_vec(&active).unwrap().len() < ACCESS_KEY_RESOLUTION_MAX_ANSWER_BYTES);
    group(&store, "one-too-many").await;
    assert_eq!(answer(&store).await["reason"], "group_limit_exceeded");
    store
        .pg_client()
        .await
        .execute(
            "UPDATE groups SET status = 'disabled' WHERE group_id = 'one-too-many'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(answer(&store).await, active);
}

#[tokio::test]
async fn removal_and_rotation_make_old_fingerprints_unknown() {
    let (store, ring) = fixture().await;
    store
        .set_identity_token(PERSON, "replacement-token-0123456789abcdef", &ring)
        .await
        .unwrap();
    assert_eq!(answer(&store).await, shared("answer.inactive.json"));
    store
        .set_identity_token(PERSON, TOKEN, &ring)
        .await
        .unwrap();
    assert_eq!(answer(&store).await["active"], true);
    store.remove_identity_token(PERSON).await.unwrap();
    assert_eq!(answer(&store).await, shared("answer.inactive.json"));
}

#[tokio::test]
async fn malformed_and_unknown_fingerprints_never_change_the_store() {
    let (store, _ring) = fixture().await;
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
    let before = last_write().await;
    for value in [
        TOKEN.into(),
        "sha256:00".into(),
        format!("sha256:{}", "A".repeat(64)),
        format!("sha256:{}", "0".repeat(64)),
    ] {
        assert_eq!(
            store
                .resolve_identity_token_fingerprint(&value)
                .await
                .unwrap(),
            IdentityTokenResolution::Unknown
        );
    }
    assert_eq!(last_write().await, before);
    assert_eq!(answer(&store).await["active"], true);
    assert_eq!(last_write().await, before);
}

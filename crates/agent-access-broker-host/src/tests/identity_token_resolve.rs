//! The identity-token form shares the production route and its own admission.
use super::*;
use agent_access_core::{CredentialEncryptionConfig, CredentialEncryptionKeyConfig};
use base64::Engine;

const IDENTITY_TOKEN: &str = "synthetic-identity-token-0123456789abcdef";

async fn identity_resolver(limits: LimitsConfig) -> Resolver {
    let key = temp_path("identity-resolution-encryption-key");
    std::fs::write(
        &key,
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([9u8; 32]),
    )
    .unwrap();
    let resolver = resolver_configured(limits, |config| {
        config.credential_encryption = Some(CredentialEncryptionConfig {
            active_key: "test".into(),
            keys: vec![CredentialEncryptionKeyConfig {
                id: "test".into(),
                provider: "file".into(),
                path: Some(key.display().to_string()),
                env: None,
            }],
        });
        config
            .identity
            .trusted_callers
            .get_mut("proxy")
            .unwrap()
            .allow_identity_token_resolution = true;
        // An identity-only caller is useful for proving both capability directions.
        config
            .identity
            .trusted_callers
            .get_mut("other")
            .unwrap()
            .allow_identity_token_resolution = true;
    })
    .await;
    let runtime = resolver.fixture.state.current().runtime.clone();
    resolver
        .store
        .set_identity_token(
            "alice",
            IDENTITY_TOKEN,
            runtime.credential_key_ring().unwrap(),
        )
        .await
        .unwrap();
    resolver
}

fn request_body() -> Vec<u8> {
    fixture_bytes("request.identity-token.valid.json")
}

async fn assert_stored_inactive(resolver: &Resolver, reason: &str) {
    let id = format!("identity-stored-{reason}");
    let (status, bytes) = resolver.resolve_raw(&id, request_body()).await;
    assert_eq!(status, StatusCode::OK);
    let expected = fixture_json(&format!(
        "answer.identity-token.inactive.{}.json",
        reason.replace('_', "-")
    ));
    assert_eq!(serde_json::from_slice::<Value>(&bytes).unwrap(), expected);
    assert!(resolver.records(&id).is_empty());
}

fn identity_schema(answer: &Value, index: &Value) -> bool {
    let Some(object) = answer.as_object() else {
        return false;
    };
    match answer.get("active").and_then(Value::as_bool) {
        Some(true) => {
            let expected = ["active", "subject", "usernameIncarnation", "groups"];
            object.len() == expected.len()
                && expected.iter().all(|key| object.contains_key(*key))
                && answer["subject"]
                    .as_object()
                    .is_some_and(|subject| subject.len() == 2)
                && answer["subject"]["kind"] == "user"
                && is_subject_id(&answer["subject"]["id"], 256)
                && answer["usernameIncarnation"].as_str().is_some_and(|value| {
                    (1..=64).contains(&value.len())
                        && value
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
                })
                && answer["groups"].as_array().is_some_and(|groups| {
                    groups.len() <= index["limits"]["groups"].as_u64().unwrap() as usize
                        && groups.iter().all(|group| {
                            is_subject_id(group, 128)
                                && !group.as_str().unwrap().contains(['@', '+'])
                        })
                })
        }
        Some(false) if object.len() == 1 => true,
        Some(false) => {
            object.len() == 3
                && object.contains_key("owner")
                && index["identityTokens"]["inactiveReasons"]
                    .as_array()
                    .unwrap()
                    .contains(&answer["reason"])
                && (answer["owner"].is_null()
                    || (answer["owner"]
                        .as_object()
                        .is_some_and(|owner| owner.len() == 2)
                        && answer["owner"]["kind"] == "user"
                        && is_subject_id(&answer["owner"]["id"], 256)))
        }
        _ => false,
    }
}

#[tokio::test]
async fn shared_identity_token_fixtures_match_the_route() {
    let index = fixture_json("index.json");
    let cases = &index["identityTokens"];
    for name in cases["answers"]["callerAcceptsAsSubject"]
        .as_array()
        .unwrap()
        .iter()
        .chain(
            cases["answers"]["callerTreatsAsInactive"]
                .as_array()
                .unwrap(),
        )
    {
        assert!(
            identity_schema(&fixture_json(name.as_str().unwrap()), &index),
            "{name}"
        );
    }
    for case in cases["answers"]["callerTreatsAsUnavailable"]
        .as_array()
        .unwrap()
    {
        let name = case["file"].as_str().unwrap();
        assert!(!identity_schema(&fixture_json(name), &index), "{name}");
    }
    let resolver = identity_resolver(test_limits()).await;
    for (number, case) in cases["requests"]["endpointMustAnswer400"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        let id = format!("identity-fixture-invalid-{number}");
        let (status, bytes) = resolver
            .resolve_raw(&id, fixture_bytes(case["file"].as_str().unwrap()))
            .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{case}: {}",
            String::from_utf8_lossy(&bytes)
        );
        assert!(!String::from_utf8_lossy(&bytes).contains(IDENTITY_TOKEN));
        assert!(resolver.records(&id).is_empty());
    }
    let (status, bytes) = resolver
        .resolve_raw("identity-fixture-active", request_body())
        .await;
    assert_eq!(status, StatusCode::OK);
    let answer: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(identity_schema(&answer, &index));
    let mut expected = fixture_json("answer.identity-token.active.json");
    expected["usernameIncarnation"] = json!(
        resolver
            .store
            .principal_account_username("alice")
            .await
            .unwrap()
            .name
            .unwrap()
            .incarnation
    );
    assert_eq!(answer, expected);
    assert!(resolver.records("identity-fixture-active").is_empty());
    assert!(bytes.len() <= index["limits"]["answerBytes"].as_u64().unwrap() as usize);
}

#[tokio::test]
async fn capabilities_are_checked_for_the_selected_form_in_both_directions() {
    let resolver = identity_resolver(test_limits()).await;
    let (status, bytes) = resolver
        .send(resolve_request(
            "identity-only-caller",
            &[(CALLER_HEADER, OTHER_CALLER)],
            request_body(),
        ))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap()["active"],
        true
    );
    let (status, bytes) = resolver
        .send(resolve_request(
            "identity-only-key-denied",
            &[(CALLER_HEADER, OTHER_CALLER)],
            json!({"key": resolver.alice.key}).to_string(),
        ))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap()["reasonCode"],
        "broker_caller_access_key_resolution_denied"
    );

    // The original key-only fixture proves the converse without granting identity access.
    let key_only = super::resolver().await;
    let (status, bytes) = key_only
        .resolve_raw("key-only-identity-denied", request_body())
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap()["reasonCode"],
        "broker_caller_identity_token_resolution_denied"
    );
    for (request_id, headers) in [
        ("identity-no-caller", vec![]),
        (
            "identity-bad-caller",
            vec![(CALLER_HEADER, "Bearer unknown")],
        ),
    ] {
        let (status, _) = resolver
            .send(resolve_request(request_id, &headers, request_body()))
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(resolver.records(request_id).is_empty());
    }
    assert!(resolver.records("identity-only-key-denied").is_empty());
    assert!(key_only.records("key-only-identity-denied").is_empty());
}

#[tokio::test]
async fn stored_identity_tokens_ignore_the_unknown_rate_including_every_inactive_answer() {
    let mut limits = test_limits();
    limits.access_key_resolutions_per_caller_per_minute = 1;
    let resolver = identity_resolver(limits).await;
    let unknown =
        json!({"identityTokenFingerprint": format!("sha256:{}", "0".repeat(64))}).to_string();
    let (status, bytes) = resolver
        .resolve_raw("identity-unknown-first", unknown.clone())
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes, br#"{"active":false}"#);
    assert_eq!(
        resolver
            .resolve_raw("identity-unknown-second", unknown.clone())
            .await
            .0,
        StatusCode::TOO_MANY_REQUESTS
    );

    for n in 0..3 {
        let (status, bytes) = resolver
            .resolve_raw(&format!("identity-stored-active-{n}"), request_body())
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap()["active"],
            true
        );
    }
    let version = resolver
        .store
        .identity_access("alice")
        .await
        .unwrap()
        .version;
    resolver
        .store
        .set_identity_access_paused("alice", true, version, "admin")
        .await
        .unwrap();
    for n in 0..3 {
        let (status, bytes) = resolver
            .resolve_raw(&format!("identity-stored-paused-{n}"), request_body())
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap(),
            fixture_json("answer.identity-token.inactive.identity-access-paused.json")
        );
    }
    resolver
        .store
        .set_principal_enabled("alice", false)
        .await
        .unwrap();
    let (status, bytes) = resolver
        .resolve_raw("identity-stored-disabled", request_body())
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap(),
        fixture_json("answer.identity-token.inactive.principal-disabled.json")
    );
    resolver
        .store
        .set_principal_enabled("alice", true)
        .await
        .unwrap();
    let version = resolver
        .store
        .identity_access("alice")
        .await
        .unwrap()
        .version;
    resolver
        .store
        .set_identity_access_paused("alice", false, version, "admin")
        .await
        .unwrap();
    resolver
        .store
        .set_account_username_setting(
            "alice",
            &agent_access_core::AccountUsernameSetting::ManualNone,
            "admin",
        )
        .await
        .unwrap()
        .unwrap();
    assert_stored_inactive(&resolver, "no_account_username").await;
    resolver
        .store
        .set_account_username("alice", "alice", "admin")
        .await
        .unwrap()
        .unwrap();

    let mut policy_config = resolver.fixture.state.current().runtime.config().clone();
    policy_config.usernames.reserved_names = vec!["alice".into()];
    resolver.store.configure_account_usernames(
        agent_access_core::AccountUsernamePolicy::from_config(&policy_config).unwrap(),
    );
    assert_stored_inactive(&resolver, "account_username_reserved").await;
    policy_config.usernames.reserved_names.clear();
    policy_config.usernames.existing_usernames = vec!["alice".into()];
    resolver.store.configure_account_usernames(
        agent_access_core::AccountUsernamePolicy::from_config(&policy_config).unwrap(),
    );
    assert_stored_inactive(&resolver, "account_username_awaiting_confirmation").await;
    policy_config.usernames.existing_usernames.clear();
    resolver.store.configure_account_usernames(
        agent_access_core::AccountUsernamePolicy::from_config(&policy_config).unwrap(),
    );

    let contexts = agent_access_core::ConfiguredExecutionContexts::from_config(None).unwrap();
    // Alice already holds platform.
    for n in 0..256 {
        let group = format!("g{n:0127}");
        resolver
            .store
            .create_group(
                agent_access_core::GroupWriteRequest {
                    group_id: group.clone(),
                    display_name: None,
                    description: None,
                    auto_enroll_new_microsoft_users: false,
                    agent_token_issuance: Default::default(),
                    created_by: "admin".into(),
                },
                &contexts,
            )
            .await
            .unwrap();
        resolver
            .store
            .add_group("alice", &group, "admin")
            .await
            .unwrap();
    }
    assert_stored_inactive(&resolver, "group_limit_exceeded").await;
    resolver
        .store
        .remove_group("alice", "platform")
        .await
        .unwrap();
    let (status, bytes) = resolver
        .resolve_raw("identity-256-groups", request_body())
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(bytes.len() > 16 * 1024);
    let active = serde_json::from_slice::<Value>(&bytes).unwrap();
    assert_eq!(active["groups"].as_array().unwrap().len(), 256);
    let gate = resolver.store.identity_access("alice").await.unwrap();
    let db = resolver.fixture.database.store().pg_client().await;
    db.execute(
        "DELETE FROM principal_identity_access WHERE principal_id = $1",
        &[&"alice"],
    )
    .await
    .unwrap();
    assert_stored_inactive(&resolver, "identity_access_missing").await;
    db.execute(
        "INSERT INTO principal_identity_access
         (principal_id, incarnation, paused, version, updated_at, updated_by)
         VALUES ($1, $2, $3, $4, $5, $6)",
        &[
            &gate.principal_id,
            &gate.incarnation,
            &i64::from(gate.paused),
            &gate.version,
            &gate.updated_at,
            &gate.updated_by,
        ],
    )
    .await
    .unwrap();
    resolver.store.remove_identity_token("alice").await.unwrap();
    assert_eq!(
        resolver
            .resolve_raw("identity-removed-rate", request_body())
            .await
            .0,
        StatusCode::TOO_MANY_REQUESTS
    );
    resolver.next_rate_window();
    let (status, bytes) = resolver
        .resolve_raw("identity-removed-unknown", request_body())
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes, br#"{"active":false}"#);
}

#[tokio::test]
async fn broker_tools_settings_do_not_control_identity_lookup() {
    let resolver = identity_resolver(test_limits()).await;
    for enabled in [false, true] {
        for read_only in [false, true] {
            let metadata = resolver
                .store
                .identity_token_metadata("alice")
                .await
                .unwrap();
            resolver
                .store
                .update_identity_token_settings(
                    "alice",
                    agent_access_core::IdentityTokenSettingsUpdate {
                        enabled: Some(enabled),
                        read_only: Some(read_only),
                    },
                    metadata.revision,
                )
                .await
                .unwrap();
            let id = format!("identity-settings-{enabled}-{read_only}");
            let (status, bytes) = resolver.resolve_raw(&id, request_body()).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(
                serde_json::from_slice::<Value>(&bytes).unwrap()["active"],
                true
            );
            assert!(resolver.records(&id).is_empty());
        }
    }
}

#[tokio::test]
async fn identity_lookup_rejects_identity_headers_and_keeps_its_own_capacity() {
    let mut limits = test_limits();
    limits.max_concurrent_requests = 1;
    let resolver = identity_resolver(limits).await;
    let shared_permit = resolver.fixture.ingress.try_global_concurrency(1).unwrap();
    assert_eq!(
        resolver
            .resolve_raw("identity-shared-full", request_body())
            .await
            .0,
        StatusCode::OK
    );
    for (number, (name, value)) in [
        ("authorization", "Bearer unrelated"),
        ("cookie", "aab_session=unrelated"),
        ("x-aw-identity-token-sha256", "sha256:abc"),
        ("x-agent-access-user", "alice"),
        ("x-agent-access-context", "default"),
    ]
    .into_iter()
    .enumerate()
    {
        let id = format!("identity-header-{number}");
        let (status, _) = resolver
            .send(resolve_request(
                &id,
                &[(CALLER_HEADER, RESOLVER), (name, value)],
                request_body(),
            ))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{name}");
        assert!(resolver.records(&id).is_empty());
    }
    drop(shared_permit);
}

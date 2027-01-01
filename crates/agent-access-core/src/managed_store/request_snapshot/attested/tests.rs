use super::*;
use crate::{
    AccessKeyType, AccessKeyTypes, AccountUsernamePolicy, ApplicationAccessTerms,
    ApplicationAuthorizationParameters, ApplicationClientType, ApplicationRegistration,
    BrokerTokenHasher, CredentialKeyRing,
    managed_store::{
        ApplicationAccessUpdate, ApplicationGrant, ApplicationMint, ApplicationTokenTarget,
        GroupWriteRequest, IdentityTokenSettingsUpdate, PrincipalWriteRequest,
        UsernameBindingUpdate, sha256_hex,
    },
    postgresql::test_support::ManagedFixture,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::Duration;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

fn test_key_ring() -> CredentialKeyRing {
    CredentialKeyRing {
        active_key: "k1".into(),
        keys: Arc::new(BTreeMap::from([("k1".into(), [7_u8; 32])])),
    }
}

fn test_hasher() -> BrokerTokenHasher {
    BrokerTokenHasher {
        key: Arc::new([11_u8; 32]),
    }
}

fn fingerprint(raw: &str) -> String {
    format!("sha256:{}", sha256_hex(raw.as_bytes()))
}

async fn add_user(store: &ManagedStore, principal_id: &str, email: &str) {
    store
        .create_principal(
            PrincipalWriteRequest {
                principal_id: principal_id.into(),
                kind: "user".into(),
                display_name: Some(principal_id.into()),
                email: Some(email.into()),
                external_subject: Some(format!("ext-{principal_id}")),
                created_by: "admin".into(),
                role: crate::PrincipalRole::User,
                self_service_enabled: None,
                agent_token_issuance: Default::default(),
            },
            &crate::ConfiguredExecutionContexts::from_config(None).unwrap(),
        )
        .await
        .unwrap();
}

async fn add_group(store: &ManagedStore, group_id: &str) {
    store
        .create_group(
            GroupWriteRequest {
                agent_token_issuance: Default::default(),
                auto_enroll_new_microsoft_users: false,
                group_id: group_id.into(),
                display_name: None,
                description: None,
                created_by: "admin".into(),
            },
            &crate::ConfiguredExecutionContexts::from_config(None).unwrap(),
        )
        .await
        .unwrap();
}

fn app_types() -> AccessKeyTypes {
    AccessKeyTypes::for_test([
        AccessKeyType {
            id: "inference".into(),
            display_name: "Inference".into(),
            description: None,
            lifetime_options: vec!["1h".into()],
            default_lifetime: "1h".into(),
            self_service: true,
        },
        AccessKeyType {
            id: "short".into(),
            display_name: "Short".into(),
            description: None,
            lifetime_options: vec!["15m".into()],
            default_lifetime: "15m".into(),
            self_service: true,
        },
    ])
}

fn app_registration(
    client_type: ApplicationClientType,
    read_only: bool,
) -> ApplicationRegistration {
    ApplicationRegistration {
        application_id: "coding-assistant".into(),
        client_id: None,
        client_type,
        redirect_uris: Some(vec!["https://app.example.test/callback".into()]),
        terms: Some(ApplicationAccessTerms {
            application_id: "coding-assistant".into(),
            access_token_ttl_seconds: 1800,
            refresh_idle_ttl_seconds: 86400,
            read_only,
            allowed_execution_contexts: vec!["default".into()],
            allowed_services: Some(vec!["jira".into()]),
            access_key_types: vec!["inference".into(), "short".into()],
        }),
    }
}

#[tokio::test]
async fn username_binding_snapshot_hit_invalidation_rebind_and_missing_gate_fail_closed() {
    let store = ManagedFixture::new().await.store();
    add_user(&store, "alice", "alice@example.test").await;
    add_user(&store, "bob", "bob@example.test").await;
    add_group(&store, "eng").await;
    store.add_group("alice", "eng", "admin").await.unwrap();

    let alice_binding = store
        .create_username_binding("alice", "linux", "alice", false, "admin")
        .await
        .unwrap();
    let _bob_binding = store
        .create_username_binding("bob", "linux", "bob", false, "admin")
        .await
        .unwrap();

    store.refresh_request_snapshot().await.unwrap();
    let before = store.request_snapshot_metrics();

    // Warm snapshot hit: zero live username lookups, exact differential parity with live.
    let (resolved, admission) = store
        .resolve_username_identity_for_request("linux", "alice")
        .await
        .unwrap();
    assert!(admission.is_some());
    assert_eq!(resolved.principal_id, "alice");
    assert_eq!(resolved.external_subject.as_deref(), Some("ext-alice"));
    assert_eq!(resolved.groups, vec!["eng"]);
    assert_eq!(resolved.policy_groups, vec!["eng"]);
    assert!(!resolved.read_only());

    let after_hit = store.request_snapshot_metrics();
    assert_eq!(after_hit.identity_hits, before.identity_hits + 1);
    assert_eq!(
        after_hit.live_username_lookups,
        before.live_username_lookups
    );

    let live = AttestedRequestIdentity::from_resolved(
        store
            .resolve_username_identity("linux", "alice")
            .await
            .unwrap(),
    );
    assert_eq!(resolved, live);

    // Revalidation & dispatch recheck hit snapshot without live DB calls.
    let reval_before = store.request_snapshot_metrics();
    let (revalidated, reval_admission) = store
        .revalidate_attested_identity_for_request(
            &resolved.proof,
            &|_| None,
            &AccessKeyTypes::default(),
        )
        .await
        .unwrap();
    assert!(reval_admission.is_some());
    assert_eq!(revalidated, resolved);
    assert!(store.snapshot_attested_matches(
        &resolved.proof,
        &resolved,
        &|_| None,
        &AccessKeyTypes::default(),
    ));
    let rechecked = store
        .recheck_attested_identity(&resolved.proof, &|_| None, &AccessKeyTypes::default())
        .await
        .unwrap();
    assert_eq!(rechecked, resolved);
    let reval_after = store.request_snapshot_metrics();
    assert_eq!(
        reval_after.identity_recheck_hits,
        reval_before.identity_recheck_hits + 3
    );
    assert_eq!(
        reval_after.live_identity_revalidations,
        reval_before.live_identity_revalidations
    );

    // Narrow invalidation: disabling alice leaves bob on snapshot while alice immediately denies.
    let (_, disabled) = store
        .update_username_binding(
            "alice",
            &alice_binding.binding_id,
            UsernameBindingUpdate {
                enabled: Some(false),
                read_only: None,
            },
            alice_binding.version,
            "admin",
        )
        .await
        .unwrap();
    assert!(matches!(
        store
            .resolve_username_identity_for_request("linux", "alice")
            .await,
        Err(ManagedStoreError::AttestedIdentityDenied)
    ));
    assert!(matches!(
        store
            .recheck_attested_identity(&resolved.proof, &|_| None, &AccessKeyTypes::default())
            .await,
        Err(ManagedStoreError::AttestedIdentityDenied)
    ));
    let (_, bob_admission) = store
        .resolve_username_identity_for_request("linux", "bob")
        .await
        .unwrap();
    assert!(bob_admission.is_some());

    // Re-enable as read-only; refresh snapshot and verify old non-RO proof denies while fresh succeeds.
    let (_, ro_binding) = store
        .update_username_binding(
            "alice",
            &disabled.binding_id,
            UsernameBindingUpdate {
                enabled: Some(true),
                read_only: Some(true),
            },
            disabled.version,
            "admin",
        )
        .await
        .unwrap();
    store.refresh_request_snapshot().await.unwrap();
    let (ro_resolved, ro_admission) = store
        .resolve_username_identity_for_request("linux", "alice")
        .await
        .unwrap();
    assert!(ro_admission.is_some());
    assert!(ro_resolved.read_only());
    assert!(matches!(
        store
            .revalidate_attested_identity_for_request(
                &resolved.proof,
                &|_| None,
                &AccessKeyTypes::default(),
            )
            .await,
        Err(ManagedStoreError::AttestedIdentityDenied)
    ));

    // Delete alice's binding and immediately rebind the same username to bob WITHOUT snapshot refresh.
    store
        .delete_username_binding("alice", &ro_binding.binding_id, ro_binding.version)
        .await
        .unwrap();
    store
        .create_username_binding("bob", "linux", "alice", false, "admin")
        .await
        .unwrap();
    let (rebound, rebound_admission) = store
        .resolve_username_identity_for_request("linux", "alice")
        .await
        .unwrap();
    assert!(rebound_admission.is_none());
    assert_eq!(rebound.principal_id, "bob");

    // Gate pause/resume invalidates narrowly and bumps gate version (no old proof resurrection).
    store.refresh_request_snapshot().await.unwrap();
    let (bob_before, bob_admit) = store
        .resolve_username_identity_for_request("linux", "bob")
        .await
        .unwrap();
    assert!(bob_admit.is_some());
    let gate = store.identity_access("bob").await.unwrap();
    let paused = store
        .set_identity_access_paused("bob", true, gate.version, "admin")
        .await
        .unwrap();
    assert!(matches!(
        store
            .resolve_username_identity_for_request("linux", "bob")
            .await,
        Err(ManagedStoreError::AttestedIdentityDenied)
    ));
    let _resumed = store
        .set_identity_access_paused("bob", false, paused.version, "admin")
        .await
        .unwrap();
    assert!(matches!(
        store
            .recheck_attested_identity(&bob_before.proof, &|_| None, &AccessKeyTypes::default())
            .await,
        Err(ManagedStoreError::AttestedIdentityDenied)
    ));

    // Missing human identity access gate must fail closed with SchemaInvalid (never unpaused default).
    store
        .create_username_binding("alice", "linux", "corrupt", false, "admin")
        .await
        .unwrap();
    store
        .pg_client()
        .await
        .execute(
            "DELETE FROM main.principal_identity_access WHERE principal_id = 'alice'",
            &[],
        )
        .await
        .unwrap();
    store.refresh_request_snapshot().await.unwrap();
    assert!(matches!(
        store
            .resolve_username_identity_for_request("linux", "corrupt")
            .await,
        Err(ManagedStoreError::SchemaInvalid(_))
    ));
}

#[tokio::test]
async fn identity_token_snapshot_hit_rotation_disable_and_never_falls_back_to_app_key() {
    let store = ManagedFixture::new().await.store();
    let ring = test_key_ring();
    add_user(&store, "alice", "alice@example.test").await;
    add_user(&store, "bob", "bob@example.test").await;

    let alice_secret = "alice-identity-secret-material-0123456789";
    let bob_secret = "bob-identity-secret-material-012345678900";
    let alice_fp = fingerprint(alice_secret);
    let bob_fp = fingerprint(bob_secret);
    let alice_meta = store
        .set_identity_token("alice", alice_secret, &ring)
        .await
        .unwrap();
    let _bob_meta = store
        .set_identity_token("bob", bob_secret, &ring)
        .await
        .unwrap();

    store.refresh_request_snapshot().await.unwrap();
    let before = store.request_snapshot_metrics();

    let (resolved, admission) = store
        .resolve_identity_fingerprint_for_request(&alice_fp, &|_| None, &AccessKeyTypes::default())
        .await
        .unwrap();
    assert!(admission.is_some());
    assert_eq!(resolved.principal_id, "alice");
    assert!(!resolved.read_only());
    let after = store.request_snapshot_metrics();
    assert_eq!(after.identity_hits, before.identity_hits + 1);
    assert_eq!(
        after.live_forwarded_identity_lookups,
        before.live_forwarded_identity_lookups
    );

    let live = AttestedRequestIdentity::from_resolved(
        store
            .resolve_identity_fingerprint_with_proof(
                &alice_fp,
                &|_| None,
                &AccessKeyTypes::default(),
            )
            .await
            .unwrap(),
    );
    assert_eq!(resolved, live);

    // Flip alice to read-only: narrow invalidation keeps bob on snapshot, denies alice's old proof.
    let (_, ro_meta) = store
        .update_identity_token_settings(
            "alice",
            IdentityTokenSettingsUpdate {
                enabled: None,
                read_only: Some(true),
            },
            alice_meta.revision,
        )
        .await
        .unwrap();
    let (_, bob_admit) = store
        .resolve_identity_fingerprint_for_request(&bob_fp, &|_| None, &AccessKeyTypes::default())
        .await
        .unwrap();
    assert!(bob_admit.is_some());
    assert!(matches!(
        store
            .recheck_attested_identity(&resolved.proof, &|_| None, &AccessKeyTypes::default())
            .await,
        Err(ManagedStoreError::AttestedIdentityDenied)
    ));

    store.refresh_request_snapshot().await.unwrap();
    let (ro_resolved, ro_admit) = store
        .resolve_identity_fingerprint_for_request(&alice_fp, &|_| None, &AccessKeyTypes::default())
        .await
        .unwrap();
    assert!(ro_admit.is_some());
    assert!(ro_resolved.read_only());

    // Disable alice's identity token and plant a matching Broker-tools application key
    // fingerprint in access_keys: a disabled identity token MUST NEVER fall back to an app key.
    let (_, _disabled_meta) = store
        .update_identity_token_settings(
            "alice",
            IdentityTokenSettingsUpdate {
                enabled: Some(false),
                read_only: None,
            },
            ro_meta.revision,
        )
        .await
        .unwrap();
    let now = crate::managed_store::normalized_now_string();
    let future = crate::managed_store::normalized_timestamp(Utc::now() + Duration::hours(1));
    store
        .pg_client()
        .await
        .execute(
            "INSERT INTO main.application_access
               (access_id,principal_id,application_id,enabled,read_only,version,
                created_at,connected_at,updated_at,updated_by,last_used_at)
             VALUES ('acc-1','alice','coding-assistant',1,0,1,$1,$1,$1,'alice',NULL)",
            &[&now],
        )
        .await
        .unwrap();
    store
        .pg_client()
        .await
        .execute(
            "INSERT INTO main.application_grants
               (grant_id,access_id,rotates,client_id,resource,created_at,last_used_at,
                refresh_token_hash,refresh_handle_hash)
             VALUES ('grant-1','acc-1',0,NULL,NULL,$1,$1,'hash-refresh-1',NULL)",
            &[&now],
        )
        .await
        .unwrap();
    store
        .pg_client()
        .await
        .execute(
            "INSERT INTO main.account_usernames
               (account_username,principal_id,holder_kind,incarnation,origin,assigned_at,assigned_by)
             VALUES ('alice','alice','user','inc-1','administrator',$1,'admin')",
            &[&now],
        )
        .await
        .unwrap();
    store
        .pg_client()
        .await
        .execute(
            "INSERT INTO main.principal_access_key_types (principal_id,access_key_type,decision)
             VALUES ('alice','inference','allow')",
            &[],
        )
        .await
        .unwrap();
    store
        .pg_client()
        .await
        .execute(
            "INSERT INTO main.access_keys
               (key_id,key_hash,principal_id,name,origin,username_incarnation,created_at,created_by,
                expires_at,application_access_id,broker_tools_fingerprint,application_grant_id)
             VALUES ('ak_collision1','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','alice',
                     'coding-assistant','application','inc-1',$1,'alice',$2,'acc-1',$3,'grant-1')",
            &[&now, &future, &alice_fp],
        )
        .await
        .unwrap();
    store.refresh_request_snapshot().await.unwrap();
    let reg = app_registration(ApplicationClientType::Confidential, false);
    let types = app_types();
    assert!(matches!(
        store
            .resolve_identity_fingerprint_for_request(&alice_fp, &|_| Some(reg.clone()), &types)
            .await,
        Err(ManagedStoreError::AttestedIdentityDenied)
    ));

    // Rotate and remove bob's token: old fingerprint denies immediately.
    let bob_next = "bob-identity-secret-material-rotated-9999999";
    store
        .set_identity_token("bob", bob_next, &ring)
        .await
        .unwrap();
    assert!(matches!(
        store
            .resolve_identity_fingerprint_for_request(&bob_fp, &|_| None, &types)
            .await,
        Err(ManagedStoreError::AttestedIdentityDenied)
    ));
    let (bob_rotated, bob_rot_admit) = store
        .resolve_identity_fingerprint_for_request(&fingerprint(bob_next), &|_| None, &types)
        .await
        .unwrap();
    assert!(bob_rot_admit.is_none());
    assert_eq!(bob_rotated.principal_id, "bob");
    store.refresh_request_snapshot().await.unwrap();
    store.remove_identity_token("bob").await.unwrap();
    assert!(matches!(
        store
            .resolve_identity_fingerprint_for_request(&fingerprint(bob_next), &|_| None, &types)
            .await,
        Err(ManagedStoreError::AttestedIdentityDenied)
    ));
}

#[tokio::test]
async fn application_key_snapshot_standing_policy_non_local_exclusion_and_revocation() {
    let store = ManagedFixture::new().await.store();
    let hasher = test_hasher();
    let ring = test_key_ring();
    let types = app_types();
    let reg = app_registration(ApplicationClientType::Confidential, false);

    add_user(&store, "alice", "alice@example.test").await;
    add_user(&store, "bob", "bob@example.test").await;
    add_group(&store, "eng").await;
    store.add_group("alice", "eng", "admin").await.unwrap();
    store
        .set_group_access_key_types_for_test("eng", &["inference"], &types)
        .await;
    store
        .set_account_username("alice", "alice", "admin")
        .await
        .unwrap()
        .unwrap();
    let bob_secret = "bob-identity-token-kept-clean-during-alice-mint";
    let bob_fp = fingerprint(bob_secret);
    store
        .set_identity_token("bob", bob_secret, &ring)
        .await
        .unwrap();

    // Connect confidential application for alice.
    let verifier = "verifier-verifier-verifier-verifier-verifier-0123";
    let params = ApplicationAuthorizationParameters {
        redirect_uri: "https://app.example.test/callback".into(),
        code_challenge: URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())),
        resource: None,
        state: Some("state-1".into()),
    };
    let req_id = store
        .create_application_authorization_request(&hasher, &reg, &params)
        .await
        .unwrap();
    let decision = store
        .decide_application_authorization(&hasher, &req_id, "alice", &|_| Some(reg.clone()), true)
        .await
        .unwrap();
    let ApplicationMint::Broker(connected) = store
        .mint_application_token(
            &hasher,
            "coding-assistant",
            Some(&reg),
            &types,
            ApplicationGrant::AuthorizationCode {
                code: decision.code.as_deref().unwrap(),
                redirect_uri: Some("https://app.example.test/callback"),
                code_verifier: verifier,
            },
        )
        .await
        .unwrap()
        .unwrap()
    else {
        panic!("expected broker token");
    };
    let refresh_token = connected.refresh_token.as_deref().unwrap();

    // Warm snapshot before minting the application key.
    store.refresh_request_snapshot().await.unwrap();

    // Minting a Broker-tools application key must narrowly invalidate alice while keeping bob clean.
    let ApplicationMint::AccessKey(minted) = store
        .mint_application_token(
            &hasher,
            "coding-assistant",
            Some(&reg),
            &types,
            ApplicationGrant::RefreshToken {
                refresh_token,
                target: ApplicationTokenTarget::AccessKey { broker_tools: true },
            },
        )
        .await
        .unwrap()
        .unwrap()
    else {
        panic!("expected application key");
    };
    let key_fp = fingerprint(&minted.issued.key);
    let (_, bob_admit) = store
        .resolve_identity_fingerprint_for_request(&bob_fp, &|_| Some(reg.clone()), &types)
        .await
        .unwrap();
    assert!(bob_admit.is_some());

    // Refresh snapshot and verify zero-DB hit + exact differential match with live.
    store.refresh_request_snapshot().await.unwrap();
    let before = store.request_snapshot_metrics();
    let (resolved, admission) = store
        .resolve_identity_fingerprint_for_request(&key_fp, &|_| Some(reg.clone()), &types)
        .await
        .unwrap();
    assert!(admission.is_some());
    assert!(admission.as_ref().unwrap().expires.is_some());
    assert_eq!(resolved.principal_id, "alice");
    assert_eq!(
        resolved.proof.application_key(),
        Some(("coding-assistant", minted.issued.record.key_id.as_str()))
    );
    assert!(!resolved.read_only());
    let after = store.request_snapshot_metrics();
    assert_eq!(after.identity_hits, before.identity_hits + 1);
    assert_eq!(
        after.live_forwarded_identity_lookups,
        before.live_forwarded_identity_lookups
    );

    let live = AttestedRequestIdentity::from_resolved(
        store
            .resolve_identity_fingerprint_with_proof(&key_fp, &|_| Some(reg.clone()), &types)
            .await
            .unwrap(),
    );
    assert_eq!(resolved, live);
    assert!(store.snapshot_attested_matches(
        &resolved.proof,
        &resolved,
        &|_| Some(reg.clone()),
        &types,
    ));

    // Config changes take effect immediately without reloading snapshot:
    // 1) Switching registration to Public denies.
    let public_reg = app_registration(ApplicationClientType::Public, false);
    assert!(matches!(
        store
            .resolve_identity_fingerprint_for_request(
                &key_fp,
                &|_| Some(public_reg.clone()),
                &types
            )
            .await,
        Err(ManagedStoreError::AttestedIdentityDenied)
    ));
    // 2) Removing access key types config denies.
    assert!(matches!(
        store
            .resolve_identity_fingerprint_for_request(
                &key_fp,
                &|_| Some(reg.clone()),
                &AccessKeyTypes::default()
            )
            .await,
        Err(ManagedStoreError::AttestedIdentityDenied)
    ));
    // 3) Reserving alice's username via dynamic policy denies.
    store.configure_account_usernames(AccountUsernamePolicy::for_test(&[], &["alice"], &[]));
    assert!(matches!(
        store
            .resolve_identity_fingerprint_for_request(&key_fp, &|_| Some(reg.clone()), &types)
            .await,
        Err(ManagedStoreError::AttestedIdentityDenied)
    ));
    store.configure_account_usernames(AccountUsernamePolicy::default());

    // Non-local claim-based Microsoft Entra group (external_membership_ttl_s = NULL)
    // counts for policy_groups, NOT for key_groups / group_access_key_types!
    add_group(&store, "entra-only").await;
    store
        .set_group_access_key_types_for_test("entra-only", &["inference"], &types)
        .await;
    store.remove_group("alice", "eng").await.unwrap();
    let now = crate::managed_store::normalized_now_string();
    store
        .pg_client()
        .await
        .batch_execute(&format!(
            "INSERT INTO main.oidc_provider_state
               (provider_id,tenant_id,client_id,enabled,config_generation,config_fingerprint,
                external_membership_ttl_s,updated_at,directory_applied)
             VALUES ('microsoft','{}','{}',1,1,'fp',NULL,'{now}',0);
             INSERT INTO main.principal_login_methods
               (login_method_id,principal_id,method,status,external_provider,external_subject,
                created_at,updated_at,created_by,updated_by)
             VALUES ('ms-alice','alice','oidc','active','microsoft','sub-alice','{now}','{now}','admin','admin');
             INSERT INTO main.external_group_bindings
               (binding_id,external_group_id,group_id,status,created_at,created_by,updated_at,updated_by)
             VALUES ('bind-1','{}','entra-only','active','{now}','admin','{now}','admin');
             INSERT INTO main.oidc_membership_refresh_state
               (login_method_id,observed_at,evidence_at,valid_until,updated_at,groups_received)
             VALUES ('ms-alice','{now}','{now}',NULL,'{now}',1);
             INSERT INTO main.external_principal_groups
               (login_method_id,binding_id,observed_at,evidence_at,valid_until,updated_at,
                directory_confirmed,transition_until)
             VALUES ('ms-alice','bind-1','{now}','{now}',NULL,'{now}',0,NULL)",
            "a".repeat(36),
            "b".repeat(36),
            "c".repeat(36),
        ))
        .await
        .unwrap();
    store.refresh_request_snapshot().await.unwrap();
    assert!(matches!(
        store
            .resolve_identity_fingerprint_for_request(&key_fp, &|_| Some(reg.clone()), &types)
            .await,
        Err(ManagedStoreError::AttestedIdentityDenied)
    ));

    // Restore local group eng and verify flip to read_only + revocation narrowly invalidate alice.
    store.add_group("alice", "eng", "admin").await.unwrap();
    store.refresh_request_snapshot().await.unwrap();
    let (res_ok, admit_ok) = store
        .resolve_identity_fingerprint_for_request(&key_fp, &|_| Some(reg.clone()), &types)
        .await
        .unwrap();
    assert!(admit_ok.is_some());
    assert!(res_ok.policy_groups.contains(&"entra-only".to_string()));
    assert!(res_ok.policy_groups.contains(&"eng".to_string()));

    // Exceeding ACCESS_KEY_RESOLUTION_MAX_GROUPS (256) local groups must deny on snapshot too.
    store
        .pg_client()
        .await
        .batch_execute(&format!(
            "INSERT INTO main.groups (group_id,status,created_at,created_by,updated_at,updated_by)
             SELECT 'cap-g-' || i, 'active', '{now}', 'admin', '{now}', 'admin'
             FROM generate_series(1, 256) AS i;
             INSERT INTO main.principal_groups (principal_id,group_id,created_at,created_by)
             SELECT 'alice', 'cap-g-' || i, '{now}', 'admin'
             FROM generate_series(1, 256) AS i"
        ))
        .await
        .unwrap();
    store.refresh_request_snapshot().await.unwrap();
    assert!(matches!(
        store
            .resolve_identity_fingerprint_for_request(&key_fp, &|_| Some(reg.clone()), &types)
            .await,
        Err(ManagedStoreError::AttestedIdentityDenied)
    ));
    store
        .pg_client()
        .await
        .batch_execute(
            "DELETE FROM main.principal_groups WHERE group_id LIKE 'cap-g-%';
             DELETE FROM main.groups WHERE group_id LIKE 'cap-g-%'",
        )
        .await
        .unwrap();
    store.refresh_request_snapshot().await.unwrap();
    let (res_ok, admit_after_cap) = store
        .resolve_identity_fingerprint_for_request(&key_fp, &|_| Some(reg.clone()), &types)
        .await
        .unwrap();
    assert!(admit_after_cap.is_some());

    // Update application_access to read_only -> invalidates alice, keeps bob clean.
    store
        .update_application_access(
            "alice",
            &minted.access.access_id,
            ApplicationAccessUpdate {
                enabled: None,
                read_only: Some(true),
            },
            minted.access.version,
            "admin",
        )
        .await
        .unwrap();
    let (_, bob_still_clean) = store
        .resolve_identity_fingerprint_for_request(&bob_fp, &|_| Some(reg.clone()), &types)
        .await
        .unwrap();
    assert!(bob_still_clean.is_some());
    assert!(matches!(
        store
            .recheck_attested_identity(&res_ok.proof, &|_| Some(reg.clone()), &types)
            .await,
        Err(ManagedStoreError::AttestedIdentityDenied)
    ));

    // Mint a fresh key under the read_only access, refresh, then revoke via revoke_application_token.
    let ApplicationMint::AccessKey(ro_minted) = store
        .mint_application_token(
            &hasher,
            "coding-assistant",
            Some(&reg),
            &types,
            ApplicationGrant::RefreshToken {
                refresh_token,
                target: ApplicationTokenTarget::AccessKey { broker_tools: true },
            },
        )
        .await
        .unwrap()
        .unwrap()
    else {
        panic!("expected read-only application key");
    };
    let ro_key_fp = fingerprint(&ro_minted.issued.key);
    store.refresh_request_snapshot().await.unwrap();
    let (ro_resolved, ro_admit) = store
        .resolve_identity_fingerprint_for_request(&ro_key_fp, &|_| Some(reg.clone()), &types)
        .await
        .unwrap();
    let ro_admit = ro_admit.expect("read-only key snapshot admission");
    assert!(ro_resolved.read_only());

    // Minting a sibling Broker-tools key scopes invalidation to the new key ID,
    // leaving alice's existing Broker-tools key clean in memory.
    let ApplicationMint::AccessKey(sibling_minted) = store
        .mint_application_token(
            &hasher,
            "coding-assistant",
            Some(&reg),
            &types,
            ApplicationGrant::RefreshToken {
                refresh_token,
                target: ApplicationTokenTarget::AccessKey { broker_tools: true },
            },
        )
        .await
        .unwrap()
        .unwrap()
    else {
        panic!("expected sibling application key");
    };
    let sibling_fp = fingerprint(&sibling_minted.issued.key);
    let (_, ro_still_clean) = store
        .resolve_identity_fingerprint_for_request(&ro_key_fp, &|_| Some(reg.clone()), &types)
        .await
        .unwrap();
    assert!(ro_still_clean.is_some());
    store.refresh_request_snapshot().await.unwrap();
    let (_, sibling_admit) = store
        .resolve_identity_fingerprint_for_request(&sibling_fp, &|_| Some(reg.clone()), &types)
        .await
        .unwrap();
    assert!(sibling_admit.is_some());

    // Revoking ro_minted dirties only ro_minted's key ID: O(1) recheck, fresh
    // resolution, and batch_proof_current deny ro_minted while keeping both
    // alice's sibling key and bob clean in memory.
    let (ro_resolved2, ro_admit2) = store
        .resolve_identity_fingerprint_for_request(&ro_key_fp, &|_| Some(reg.clone()), &types)
        .await
        .unwrap();
    let ro_admit2 = ro_admit2.expect("fresh read-only key admission");
    let _ = ro_admit;
    store
        .revoke_application_token(&hasher, "coding-assistant", &ro_minted.issued.key)
        .await
        .unwrap();
    let (_, sibling_after_revoke) = store
        .resolve_identity_fingerprint_for_request(&sibling_fp, &|_| Some(reg.clone()), &types)
        .await
        .unwrap();
    assert!(sibling_after_revoke.is_some());
    let (_, bob_after_revoke) = store
        .resolve_identity_fingerprint_for_request(&bob_fp, &|_| Some(reg.clone()), &types)
        .await
        .unwrap();
    assert!(bob_after_revoke.is_some());
    assert!(matches!(
        store
            .recheck_admitted_attested_identity(
                ro_admit2.view_generation,
                &ro_resolved2.proof,
                &ro_resolved2,
                ro_admit2.expires,
                ro_admit2.membership_until,
                ro_admit2.username_policy.as_ref(),
                &|_| Some(reg.clone()),
                &types,
            )
            .await,
        Err(ManagedStoreError::AttestedIdentityDenied)
    ));
    assert!(matches!(
        store
            .resolve_identity_fingerprint_for_request(&ro_key_fp, &|_| Some(reg.clone()), &types)
            .await,
        Err(ManagedStoreError::AttestedIdentityDenied)
    ));
}

#[tokio::test]
async fn batch_proof_current_uses_snapshot_for_clean_proofs_and_falls_back_for_stale_or_corrupt() {
    let store = ManagedFixture::new().await.store();
    add_user(&store, "alice", "alice@example.test").await;
    add_user(&store, "bob", "bob@example.test").await;
    store
        .create_username_binding("alice", "linux", "alice", false, "admin")
        .await
        .unwrap();
    store
        .create_username_binding("bob", "linux", "bob", false, "admin")
        .await
        .unwrap();
    store.refresh_request_snapshot().await.unwrap();

    let (alice, alice_admit) = store
        .resolve_username_identity_for_request("linux", "alice")
        .await
        .unwrap();
    let (bob, bob_admit) = store
        .resolve_username_identity_for_request("linux", "bob")
        .await
        .unwrap();
    assert!(alice_admit.is_some());
    assert!(bob_admit.is_some());

    // Clean batch answers entirely from the request snapshot with zero live reads.
    let before = store.request_snapshot_metrics();
    let status = store
        .batch_proof_current(
            &[alice.proof.clone(), bob.proof.clone()],
            &|_| None,
            &AccessKeyTypes::default(),
        )
        .await
        .unwrap();
    assert_eq!(status, vec![true, true]);
    let after = store.request_snapshot_metrics();
    assert_eq!(
        after.identity_recheck_hits,
        before.identity_recheck_hits + 2
    );
    assert_eq!(
        after.live_identity_revalidations,
        before.live_identity_revalidations
    );

    // Pausing alice narrows invalidation to alice: because the batch contains a
    // dirty principal, batch_proof_current falls back atomically to a single
    // live snapshot for the whole batch without partial snapshot hits.
    let gate = store.identity_access("alice").await.unwrap();
    store
        .set_identity_access_paused("alice", true, gate.version, "admin")
        .await
        .unwrap();
    let before_mixed = store.request_snapshot_metrics();
    let mixed = store
        .batch_proof_current(
            &[alice.proof.clone(), alice.proof.clone(), bob.proof.clone()],
            &|_| None,
            &AccessKeyTypes::default(),
        )
        .await
        .unwrap();
    assert_eq!(mixed, vec![false, false, true]);
    let after_mixed = store.request_snapshot_metrics();
    assert_eq!(
        after_mixed.identity_recheck_hits,
        before_mixed.identity_recheck_hits
    );
    assert!(after_mixed.fallback_dirty_principal > before_mixed.fallback_dirty_principal);

    // A clean batch containing only bob still answers completely from memory.
    let before_bob = store.request_snapshot_metrics();
    let bob_only = store
        .batch_proof_current(
            &[bob.proof.clone(), bob.proof.clone()],
            &|_| None,
            &AccessKeyTypes::default(),
        )
        .await
        .unwrap();
    assert_eq!(bob_only, vec![true, true]);
    let after_bob = store.request_snapshot_metrics();
    assert_eq!(
        after_bob.identity_recheck_hits,
        before_bob.identity_recheck_hits + 2
    );

    // Missing gate corruption still surfaces SchemaInvalid rather than returning false.
    let client = store.pg_client().await;
    client
        .execute(
            "DELETE FROM main.principal_identity_access WHERE principal_id = 'bob'",
            &[],
        )
        .await
        .unwrap();
    store.refresh_request_snapshot().await.unwrap();
    assert!(matches!(
        store
            .batch_proof_current(&[bob.proof], &|_| None, &AccessKeyTypes::default())
            .await,
        Err(ManagedStoreError::SchemaInvalid(_))
    ));
}

#[tokio::test]
async fn recheck_admitted_attested_fast_path_reloads_and_policy_changes() {
    let store = ManagedFixture::new().await.store();
    store.configure_account_usernames(AccountUsernamePolicy::for_test(&["example.test"], &[], &[]));
    add_user(&store, "alice", "alice@example.test").await;
    let types = app_types();
    store
        .set_principal_access_key_types_for_test("alice", &["inference"], &[], &types)
        .await;

    let reg = app_registration(ApplicationClientType::Confidential, false);
    let hasher = test_hasher();
    let verifier = "v".repeat(48);
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let params = ApplicationAuthorizationParameters {
        redirect_uri: "https://app.example.test/callback".into(),
        code_challenge: challenge,
        state: Some("state-fast".into()),
        resource: None,
    };
    let request_id = store
        .create_application_authorization_request(&hasher, &reg, &params)
        .await
        .unwrap();
    let decision = store
        .decide_application_authorization(
            &hasher,
            &request_id,
            "alice",
            &|_| Some(reg.clone()),
            true,
        )
        .await
        .unwrap();
    let ApplicationMint::Broker(token_mint) = store
        .mint_application_token(
            &hasher,
            "coding-assistant",
            Some(&reg),
            &types,
            ApplicationGrant::AuthorizationCode {
                code: decision.code.as_deref().unwrap(),
                redirect_uri: Some("https://app.example.test/callback"),
                code_verifier: &verifier,
            },
        )
        .await
        .unwrap()
        .unwrap()
    else {
        panic!("expected broker token");
    };
    let ApplicationMint::AccessKey(minted) = store
        .mint_application_token(
            &hasher,
            "coding-assistant",
            Some(&reg),
            &types,
            ApplicationGrant::RefreshToken {
                refresh_token: token_mint.refresh_token.as_deref().unwrap(),
                target: ApplicationTokenTarget::AccessKey { broker_tools: true },
            },
        )
        .await
        .unwrap()
        .unwrap()
    else {
        panic!("expected application key");
    };
    let key_fp = fingerprint(&minted.issued.key);
    store.refresh_request_snapshot().await.unwrap();

    let (admitted, admission) = store
        .resolve_identity_fingerprint_for_request(&key_fp, &|_| Some(reg.clone()), &types)
        .await
        .unwrap();
    let admission = admission.expect("application key snapshot admission");
    assert!(admission.username_policy.is_some());

    // 1. Same generation O(1) fast recheck succeeds with zero live queries.
    let before = store.request_snapshot_metrics();
    assert!(
        store
            .recheck_admitted_attested_identity(
                admission.view_generation,
                &admitted.proof,
                &admitted,
                admission.expires,
                admission.membership_until,
                admission.username_policy.as_ref(),
                &|_| Some(reg.clone()),
                &types,
            )
            .await
            .unwrap()
    );
    let after_fast = store.request_snapshot_metrics();
    assert_eq!(
        after_fast.identity_recheck_hits,
        before.identity_recheck_hits + 1
    );
    assert_eq!(
        after_fast.live_identity_revalidations,
        before.live_identity_revalidations
    );

    // 2. Clean reload bumps view_generation: seamlessly runs full snapshot check
    //    on the new generation without incrementing fallback_view_changed or live reads.
    store.refresh_request_snapshot().await.unwrap();
    let before_reload = store.request_snapshot_metrics();
    assert!(
        store
            .recheck_admitted_attested_identity(
                admission.view_generation,
                &admitted.proof,
                &admitted,
                admission.expires,
                admission.membership_until,
                admission.username_policy.as_ref(),
                &|_| Some(reg.clone()),
                &types,
            )
            .await
            .unwrap()
    );
    let after_reload = store.request_snapshot_metrics();
    assert_eq!(
        after_reload.identity_recheck_hits,
        before_reload.identity_recheck_hits + 1
    );
    assert_eq!(
        after_reload.fallback_view_changed,
        before_reload.fallback_view_changed
    );
    assert_eq!(
        after_reload.live_identity_revalidations,
        before_reload.live_identity_revalidations
    );

    // 3. Re-admit on current view_generation, then mutate AccountUsernamePolicy
    //    to reserve `alice` WITHOUT reloading the snapshot: Arc::ptr_eq mismatch
    //    bypasses the O(1) fast path and immediately denies the application key.
    let (admitted2, admission2) = store
        .resolve_identity_fingerprint_for_request(&key_fp, &|_| Some(reg.clone()), &types)
        .await
        .unwrap();
    let admission2 = admission2.expect("fresh admission");
    store.configure_account_usernames(AccountUsernamePolicy::for_test(
        &["example.test"],
        &["alice"],
        &[],
    ));
    assert!(matches!(
        store
            .recheck_admitted_attested_identity(
                admission2.view_generation,
                &admitted2.proof,
                &admitted2,
                admission2.expires,
                admission2.membership_until,
                admission2.username_policy.as_ref(),
                &|_| Some(reg.clone()),
                &types,
            )
            .await,
        Err(ManagedStoreError::AttestedIdentityDenied)
    ));
}

#[tokio::test]
async fn batch_proof_current_set_based_fallback_handles_64_sessions_with_one_stale_proof() {
    let store = ManagedFixture::new().await.store();
    let mut usernames = Vec::with_capacity(64);
    for idx in 0..64 {
        let principal = format!("batch-user-{idx:02}");
        let email = format!("{principal}@example.test");
        let username = format!("user_{idx:02}");
        add_user(&store, &principal, &email).await;
        store
            .create_username_binding(&principal, "linux", &username, false, "admin")
            .await
            .unwrap();
        usernames.push((principal, username));
    }
    store.refresh_request_snapshot().await.unwrap();

    let mut proofs = Vec::with_capacity(64);
    for (_, username) in &usernames {
        let (resolved, admitted) = store
            .resolve_username_identity_for_request("linux", username)
            .await
            .unwrap();
        assert!(admitted.is_some());
        proofs.push(resolved.proof);
    }

    // 1. All 64 clean proofs answer in memory with 0 SQL queries.
    let before = store.request_snapshot_metrics();
    let (all_ok, queries) = store
        .batch_proof_current_with_query_count(&proofs, &|_| None, &AccessKeyTypes::default())
        .await
        .unwrap();
    assert_eq!(queries, 0);
    assert_eq!(all_ok, vec![true; 64]);
    let after = store.request_snapshot_metrics();
    assert_eq!(
        after.identity_recheck_hits,
        before.identity_recheck_hits + 64
    );
    assert_eq!(
        after.live_identity_revalidations,
        before.live_identity_revalidations
    );

    // 2. Make session 37 stale via gate pause -> dirty batch resolves all 64 in 1 SQL query.
    let stale_idx = 37;
    let stale_principal = &usernames[stale_idx].0;
    let gate = store.identity_access(stale_principal).await.unwrap();
    store
        .set_identity_access_paused(stale_principal, true, gate.version, "admin")
        .await
        .unwrap();
    let mut expected = vec![true; 64];
    expected[stale_idx] = false;

    let before_dirty = store.request_snapshot_metrics();
    let (dirty_res, dirty_queries) = store
        .batch_proof_current_with_query_count(&proofs, &|_| None, &AccessKeyTypes::default())
        .await
        .unwrap();
    assert_eq!(dirty_res, expected);
    assert_eq!(dirty_queries, 1);
    let after_dirty = store.request_snapshot_metrics();
    assert_eq!(
        after_dirty.live_identity_revalidations,
        before_dirty.live_identity_revalidations + 1
    );

    // 3. Reload cleanly so no principal is dirty, yet proof 37 is stale ->
    //    fallback still resolves all 64 proofs atomically in 1 SQL query.
    store.refresh_request_snapshot().await.unwrap();
    let (stale_res, stale_queries) = store
        .batch_proof_current_with_query_count(&proofs, &|_| None, &AccessKeyTypes::default())
        .await
        .unwrap();
    assert_eq!(stale_res, expected);
    assert_eq!(stale_queries, 1);
}

#[tokio::test]
async fn batch_proof_current_set_based_mixed_kinds_shadowing_and_corruption_parity() {
    let store = ManagedFixture::new().await.store();
    store.configure_account_usernames(AccountUsernamePolicy::for_test(&["example.test"], &[], &[]));
    let ring = test_key_ring();
    let types = app_types();
    let reg = app_registration(ApplicationClientType::Confidential, false);
    let hasher = test_hasher();

    for user in [
        "u-good",
        "u-stale",
        "u-disabled-no-gate",
        "fp-good",
        "fp-stale",
        "app-good",
        "app-revoked",
        "app-shadowed",
        "u-inactive-no-gate",
    ] {
        add_user(&store, user, &format!("{user}@example.test")).await;
    }

    // Username bindings.
    store
        .create_username_binding("u-good", "linux", "ugood", false, "admin")
        .await
        .unwrap();
    let stale_binding = store
        .create_username_binding("u-stale", "linux", "ustale", false, "admin")
        .await
        .unwrap();
    let disabled_binding = store
        .create_username_binding("u-disabled-no-gate", "linux", "udis", false, "admin")
        .await
        .unwrap();
    store
        .create_username_binding("u-inactive-no-gate", "linux", "uinact", false, "admin")
        .await
        .unwrap();

    // Identity tokens.
    let fp_good = "idtok-good-value-0123456789abcdef01234567";
    let fp_good_hash = fingerprint(fp_good);
    store
        .set_identity_token("fp-good", fp_good, &ring)
        .await
        .unwrap();
    let fp_stale = "idtok-stale-value-0123456789abcdef012345";
    let fp_stale_hash = fingerprint(fp_stale);
    store
        .set_identity_token("fp-stale", fp_stale, &ring)
        .await
        .unwrap();

    // Application keys.
    let mint_app_key = |principal: &'static str, state: &'static str| {
        let store = &store;
        let reg = &reg;
        let types = &types;
        let hasher = &hasher;
        async move {
            store
                .set_principal_access_key_types_for_test(principal, &["inference"], &[], types)
                .await;
            let verifier = "v".repeat(48);
            let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
            let req = store
                .create_application_authorization_request(
                    hasher,
                    reg,
                    &ApplicationAuthorizationParameters {
                        redirect_uri: "https://app.example.test/callback".into(),
                        code_challenge: challenge,
                        state: Some(state.into()),
                        resource: None,
                    },
                )
                .await
                .unwrap();
            let decision = store
                .decide_application_authorization(
                    hasher,
                    &req,
                    principal,
                    &|_| Some(reg.clone()),
                    true,
                )
                .await
                .unwrap();
            let ApplicationMint::Broker(tok) = store
                .mint_application_token(
                    hasher,
                    "coding-assistant",
                    Some(reg),
                    types,
                    ApplicationGrant::AuthorizationCode {
                        code: decision.code.as_deref().unwrap(),
                        redirect_uri: Some("https://app.example.test/callback"),
                        code_verifier: &verifier,
                    },
                )
                .await
                .unwrap()
                .unwrap()
            else {
                panic!("expected broker token");
            };
            let ApplicationMint::AccessKey(key) = store
                .mint_application_token(
                    hasher,
                    "coding-assistant",
                    Some(reg),
                    types,
                    ApplicationGrant::RefreshToken {
                        refresh_token: tok.refresh_token.as_deref().unwrap(),
                        target: ApplicationTokenTarget::AccessKey { broker_tools: true },
                    },
                )
                .await
                .unwrap()
                .unwrap()
            else {
                panic!("expected app key");
            };
            key
        }
    };
    let app_good_key = mint_app_key("app-good", "s1").await;
    let app_revoked_key = mint_app_key("app-revoked", "s2").await;
    let app_shadowed_key = mint_app_key("app-shadowed", "s3").await;

    let app_good_fp = fingerprint(&app_good_key.issued.key);
    let app_revoked_fp = fingerprint(&app_revoked_key.issued.key);
    let app_shadowed_fp = fingerprint(&app_shadowed_key.issued.key);

    store.refresh_request_snapshot().await.unwrap();

    // Admit all initial proofs while everything is valid.
    let p_u_good = store
        .resolve_username_identity_for_request("linux", "ugood")
        .await
        .unwrap()
        .0
        .proof;
    let p_u_stale = store
        .resolve_username_identity_for_request("linux", "ustale")
        .await
        .unwrap()
        .0
        .proof;
    let p_u_dis_no_gate = store
        .resolve_username_identity_for_request("linux", "udis")
        .await
        .unwrap()
        .0
        .proof;
    let p_u_inactive_no_gate = store
        .resolve_username_identity_for_request("linux", "uinact")
        .await
        .unwrap()
        .0
        .proof;
    let p_fp_good = store
        .resolve_identity_fingerprint_for_request(&fp_good_hash, &|_| Some(reg.clone()), &types)
        .await
        .unwrap()
        .0
        .proof;
    let p_fp_stale = store
        .resolve_identity_fingerprint_for_request(&fp_stale_hash, &|_| Some(reg.clone()), &types)
        .await
        .unwrap()
        .0
        .proof;
    let p_app_good = store
        .resolve_identity_fingerprint_for_request(&app_good_fp, &|_| Some(reg.clone()), &types)
        .await
        .unwrap()
        .0
        .proof;
    let p_app_revoked = store
        .resolve_identity_fingerprint_for_request(&app_revoked_fp, &|_| Some(reg.clone()), &types)
        .await
        .unwrap()
        .0
        .proof;
    let p_app_shadowed = store
        .resolve_identity_fingerprint_for_request(&app_shadowed_fp, &|_| Some(reg.clone()), &types)
        .await
        .unwrap()
        .0
        .proof;

    // Now mutate the stale / disabled / revoked / shadowed entries:
    // 1. Flip read_only on u-stale (version bump).
    store
        .update_username_binding(
            "u-stale",
            &stale_binding.binding_id,
            UsernameBindingUpdate {
                enabled: None,
                read_only: Some(true),
            },
            stale_binding.version,
            "admin",
        )
        .await
        .unwrap();
    // 2. Disable u-disabled-no-gate AND remove its gate: disabled binding must return false, NOT SchemaInvalid.
    store
        .update_username_binding(
            "u-disabled-no-gate",
            &disabled_binding.binding_id,
            UsernameBindingUpdate {
                enabled: Some(false),
                read_only: None,
            },
            disabled_binding.version,
            "admin",
        )
        .await
        .unwrap();
    let pg = store.pg_client().await;
    pg.execute(
        "DELETE FROM main.principal_identity_access WHERE principal_id = 'u-disabled-no-gate'",
        &[],
    )
    .await
    .unwrap();
    // 3. Rotate fp-stale.
    store
        .set_identity_token(
            "fp-stale",
            "idtok-stale-new-0123456789abcdef01234567",
            &ring,
        )
        .await
        .unwrap();
    // 4. Revoke app-revoked.
    store
        .revoke_application_token(&hasher, "coding-assistant", &app_revoked_key.issued.key)
        .await
        .unwrap();
    // 5. Shadow app-shadowed with a disabled identity token bearing the exact same fingerprint.
    let shadow_meta = store
        .set_identity_token(
            "app-shadowed",
            "idtok-shadow-seed-0123456789abcdef012345",
            &ring,
        )
        .await
        .unwrap();
    store
        .update_identity_token_settings(
            "app-shadowed",
            IdentityTokenSettingsUpdate {
                enabled: Some(false),
                read_only: None,
            },
            shadow_meta.revision,
        )
        .await
        .unwrap();
    pg.execute(
        "UPDATE main.principal_identity_tokens SET fingerprint = $1 WHERE principal_id = 'app-shadowed'",
        &[&app_shadowed_fp],
    )
    .await
    .unwrap();

    store.refresh_request_snapshot().await.unwrap();

    // Mixed batch with duplicates resolves in <= 5 constant SQL round trips.
    let batch = vec![
        p_u_good.clone(),
        p_u_stale,
        p_u_dis_no_gate,
        p_fp_good.clone(),
        p_fp_stale,
        p_app_good.clone(),
        p_app_revoked,
        p_app_shadowed,
        p_u_good,
        p_app_good,
    ];
    let (statuses, queries) = store
        .batch_proof_current_with_query_count(&batch, &|_| Some(reg.clone()), &types)
        .await
        .unwrap();
    assert_eq!(
        statuses,
        vec![
            true, false, false, true, false, true, false, false, true, true
        ]
    );
    assert!(
        queries <= 5,
        "expected <= 5 set-based queries for mixed batch, got {queries}"
    );

    // Corruption parity: an ENABLED binding for an INACTIVE human whose gate is
    // missing must still fail closed with SchemaInvalid (never Ok(false)).
    pg.batch_execute(
        "UPDATE main.principals SET status = 'disabled' WHERE principal_id = 'u-inactive-no-gate';
         DELETE FROM main.principal_identity_access WHERE principal_id = 'u-inactive-no-gate'",
    )
    .await
    .unwrap();
    store.refresh_request_snapshot().await.unwrap();
    assert!(matches!(
        store
            .batch_proof_current(
                &[p_fp_good, p_u_inactive_no_gate],
                &|_| Some(reg.clone()),
                &types,
            )
            .await,
        Err(ManagedStoreError::SchemaInvalid(_))
    ));
}

#[tokio::test]
async fn differential_live_vs_snapshot_matrix_matches_across_domains_and_incremental_reloads() {
    use crate::{
        BrokerTokenClass, BrokerTokenIssueRequest, CreateResourceRequest,
        CredentialManagementPurpose, CredentialWriteRequest, InvocationLimit,
        PreparedImportedCredentialContract, PrincipalAccessPatchRequest, PrincipalRole,
        PrincipalServiceLimitWriteRequest, ResourceSelector,
        imports::{
            ImportedActionDefinition, ImportedCredentialBinding, ImportedCredentialDelivery,
            ImportedCredentialMode, ImportedCredentialPurpose, ImportedCredentialRequirement,
            ImportedDiscoveryCredential, ImportedDiscoverySource, ImportedServiceDefinition,
        },
        managed_store::{
            CredentialLookup,
            imported_store::{
                ImportedActionStatus, ImportedActionWrite, ImportedSecretWriteRequest,
                ImportedServiceStatus, ImportedServiceUpdateRequest,
            },
            oauth::ReconciledRegistration,
        },
    };
    use agent_access_provider::{ResourceAttributes, ResourceType};

    let store = ManagedFixture::new().await.store();
    let ring = test_key_ring();
    let hasher = test_hasher();
    store.configure_identity_token_encryption(Some(ring.clone()));

    // Users & groups (active + disabled) plus admin actor for import secret writes.
    add_user(&store, "admin", "admin@example.test").await;
    store
        .patch_principal_access(
            PrincipalAccessPatchRequest {
                principal_id: "admin".into(),
                role: Some(PrincipalRole::Admin),
                self_service_enabled: None,
                agent_token_issuance: None,
                actor: "admin".into(),
            },
            &crate::ConfiguredExecutionContexts::from_config(None).unwrap(),
        )
        .await
        .unwrap();
    add_user(&store, "alice", "alice@example.test").await;
    add_user(&store, "bob", "bob@example.test").await;
    add_group(&store, "eng").await;
    add_group(&store, "retired").await;
    store.add_group("alice", "eng", "admin").await.unwrap();
    store.add_group("alice", "retired", "admin").await.unwrap();
    store
        .pg_client()
        .await
        .execute(
            "UPDATE main.groups SET status = 'disabled' WHERE group_id = 'retired'",
            &[],
        )
        .await
        .unwrap();

    // Direct broker token (non-UTC offset RFC3339 future expiry) + paused token.
    let future_offset = (Utc::now() + Duration::hours(2))
        .with_timezone(&chrono::FixedOffset::west_opt(5 * 3600).unwrap())
        .to_rfc3339();
    let issued_active = store
        .issue_broker_token(
            &hasher,
            BrokerTokenIssueRequest {
                principal_id: "alice".into(),
                name: "active".into(),
                token_class: BrokerTokenClass::AgentInvoke,
                scopes: serde_json::json!({"readOnly": false, "allowedExecutionContexts": ["default"]}),
                expires_at: Some(future_offset),
                created_by: "admin".into(),
            },
        )
        .await
        .unwrap();
    let active_hash = hasher.hash(&issued_active.token).unwrap();

    let issued_paused = store
        .issue_broker_token(
            &hasher,
            BrokerTokenIssueRequest {
                principal_id: "alice".into(),
                name: "paused".into(),
                token_class: BrokerTokenClass::AgentInvoke,
                scopes: serde_json::json!({"readOnly": false, "allowedExecutionContexts": ["default"]}),
                expires_at: None,
                created_by: "admin".into(),
            },
        )
        .await
        .unwrap();
    let paused_hash = hasher.hash(&issued_paused.token).unwrap();
    store
        .pause_broker_token(&issued_paused.record.token_id, "admin")
        .await
        .unwrap();

    // Username bindings (read-write + read-only).
    store
        .create_username_binding("alice", "linux", "alice", false, "admin")
        .await
        .unwrap();
    store
        .create_username_binding("bob", "linux", "bob-ro", true, "admin")
        .await
        .unwrap();

    // Identity token.
    let alice_id_secret = "diff-alice-id-token-0123456789abcdef";
    let alice_id_fp = fingerprint(alice_id_secret);
    store
        .set_identity_token("alice", alice_id_secret, &ring)
        .await
        .unwrap();

    // Broker-tools confidential application key with group-inherited + principal-denied types.
    let types = app_types();
    let reg = app_registration(ApplicationClientType::Confidential, false);
    store
        .set_account_username("alice", "alice", "admin")
        .await
        .unwrap()
        .unwrap();
    store
        .set_group_access_key_types_for_test("eng", &["inference", "short"], &types)
        .await;
    // Explicit principal deny overrides group inherit; leaves only `short` (15m cap).
    store
        .set_principal_access_key_types_for_test("alice", &[], &["inference"], &types)
        .await;
    let verifier = "diff-verifier-verifier-verifier-verifier-0123456";
    let params = ApplicationAuthorizationParameters {
        redirect_uri: "https://app.example.test/callback".into(),
        code_challenge: URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())),
        resource: None,
        state: Some("diff-state".into()),
    };
    let req_id = store
        .create_application_authorization_request(&hasher, &reg, &params)
        .await
        .unwrap();
    let decision = store
        .decide_application_authorization(&hasher, &req_id, "alice", &|_| Some(reg.clone()), true)
        .await
        .unwrap();
    let ApplicationMint::Broker(connected) = store
        .mint_application_token(
            &hasher,
            "coding-assistant",
            Some(&reg),
            &types,
            ApplicationGrant::AuthorizationCode {
                code: decision.code.as_deref().unwrap(),
                redirect_uri: Some("https://app.example.test/callback"),
                code_verifier: verifier,
            },
        )
        .await
        .unwrap()
        .unwrap()
    else {
        panic!("expected broker token");
    };
    let ApplicationMint::AccessKey(minted) = store
        .mint_application_token(
            &hasher,
            "coding-assistant",
            Some(&reg),
            &types,
            ApplicationGrant::RefreshToken {
                refresh_token: connected.refresh_token.as_deref().unwrap(),
                target: ApplicationTokenTarget::AccessKey { broker_tools: true },
            },
        )
        .await
        .unwrap()
        .unwrap()
    else {
        panic!("expected application key");
    };
    let app_key_fp = fingerprint(&minted.issued.key);

    // Personal credential, OAuth registration + slot, service limit.
    store
        .upsert_user_credential(
            &ring,
            CredentialWriteRequest {
                owner_principal_id: "alice".into(),
                service: "gitlab".into(),
                name: "default".into(),
                profile: "pat".into(),
                credential_kind: "bearer_token".into(),
                secret: serde_json::json!({"token": "pat-diff-secret"}),
                metadata: serde_json::json!({}),
                actor: "admin".into(),
            },
            CredentialManagementPurpose::Administrative,
        )
        .await
        .unwrap();
    store
        .upsert_principal_service_limit(PrincipalServiceLimitWriteRequest {
            principal_id: "alice".into(),
            service: "gitlab".into(),
            actor: "admin".into(),
            limit: InvocationLimit::new(42, 60).unwrap(),
        })
        .await
        .unwrap();
    store
        .oauth_reconcile(
            &ring,
            &BTreeMap::from([(
                "oauth-app".into(),
                ReconciledRegistration {
                    fingerprint: "fp-v1".into(),
                    credential_revision: "rev-1".into(),
                    revokes: false,
                },
            )]),
            None,
        )
        .await
        .unwrap();
    let slot = crate::oauth::SlotState {
        generation: "gen-1".into(),
        config_fingerprint: "fp-v1".into(),
        credential_revision: "rev-1".into(),
        flows: BTreeMap::new(),
        connection: None,
    };
    store
        .oauth_update(&ring, "alice", "oauth-app", "fp-v1", async |_, _| {
            Ok((Some(slot), ()))
        })
        .await
        .unwrap();

    // Enabled HTTP imported service with encrypted execution secret (imports domain).
    let import_draft = store
        .create_imported_service(
            ImportedServiceDefinition {
                service: "observability".into(),
                display_name: "Observability".into(),
                adapter_kind: "mcp_http".into(),
                endpoint: "https://tools.example/mcp".into(),
                connection_settings: BTreeMap::new(),
                execution_bindings: vec![ImportedCredentialBinding::token(
                    ImportedCredentialMode::Service,
                    ImportedCredentialDelivery::Bearer,
                )],
                discovery: ImportedDiscoveryCredential::Execution,
                transport_auth: false,
                invocation_limit: None,
            },
            "admin",
            |_| Ok(()),
        )
        .await
        .unwrap()
        .catalog;
    let import_contract = PreparedImportedCredentialContract::for_test(
        (*import_draft).clone(),
        "observability",
        ImportedCredentialPurpose::Execution,
        false,
    )
    .unwrap();
    let import_provisioned = store
        .write_imported_secret(
            ImportedSecretWriteRequest {
                service: "observability".into(),
                purpose: ImportedCredentialPurpose::Execution,
                expected_version: import_draft.services[0].version,
                expected_catalog_revision: import_draft.revision,
                token: "import-diff-exec-token".into(),
                username: None,
                actor: "admin".into(),
            },
            &ring,
            &import_contract,
            |_, _| Ok(()),
        )
        .await
        .unwrap()
        .catalog;
    let import_enabled = store
        .update_imported_service(
            ImportedServiceUpdateRequest {
                discovery_source: ImportedDiscoverySource::Remote,
                definition: import_provisioned.services[0].definition.clone(),
                status: ImportedServiceStatus::Enabled,
                actions: vec![ImportedActionWrite {
                    definition: ImportedActionDefinition {
                        download: false,
                        action: "query".into(),
                        source: serde_json::json!({"toolName": "upstream_query"}),
                        label: None,
                        description: "Query telemetry".into(),
                        input_schema: serde_json::json!({"type": "object"}),
                        output_schema: None,
                        annotations: serde_json::json!({"readOnlyHint": true}),
                        read_only: true,
                    },
                    status: ImportedActionStatus::Enabled,
                }],
                expected_version: import_provisioned.services[0].version,
                expected_catalog_revision: import_provisioned.revision,
                accepted_preview: None,
                actor: "admin".into(),
            },
            |_| Ok(()),
        )
        .await
        .unwrap()
        .catalog;
    let import_record = import_enabled.services[0].clone();
    let import_exec_version = import_record
        .slot_versions
        .get(&ImportedCredentialPurpose::Execution)
        .expect("execution slot version")
        .clone();
    let import_requirement = ImportedCredentialRequirement::token_header();

    // Enabled resource with encrypted private attributes (resources domain).
    let created_resource = store
        .create_resource(
            CreateResourceRequest {
                id: Some("release".into()),
                display_name: Some("Release Webhook".into()),
                browser_url: None,
                resource_type: ResourceType::from_static("test_destination"),
                selector: ResourceSelector::Exact {
                    value: "release".into(),
                },
                allowed_execution_contexts: vec!["default".into()],
                enabled: true,
                attributes: ResourceAttributes::from(BTreeMap::from([(
                    "webhookUrl".into(),
                    "https://hook.example.test/diff-secret".into(),
                )])),
                created_by: "admin".into(),
            },
            |_, _, _, _| Ok(()),
        )
        .await
        .unwrap();
    let resource_binding = created_resource.catalog.attribute_bindings[0].clone();

    // Initial full snapshot load, followed by an incremental single-domain edit to limits
    // so all seven domains (reloaded + reused) are verified side-by-side against live PG.
    store.refresh_request_snapshot().await.unwrap();
    store
        .upsert_principal_service_limit(PrincipalServiceLimitWriteRequest {
            principal_id: "alice".into(),
            service: "gitlab".into(),
            actor: "admin".into(),
            limit: InvocationLimit::new(77, 60).unwrap(),
        })
        .await
        .unwrap();
    store.refresh_request_snapshot().await.unwrap();

    // 1. Direct Broker token parity (snapshot vs live).
    let (snap_tok, snap_tok_ev) = super::super::identity::lookup(&store, &active_hash)
        .expect("clean active token must hit snapshot")
        .unwrap();
    let live_tok = store
        .resolve_broker_token(&hasher, &issued_active.token)
        .await
        .unwrap();
    assert_eq!(snap_tok, live_tok);
    assert_eq!(snap_tok.groups, vec!["eng", "retired"]);
    assert_eq!(snap_tok.policy_groups, vec!["eng"]);
    assert!(snap_tok_ev.cached_caveats.is_some());

    // Paused token denies identically (snapshot misses -> live returns BrokerTokenPaused).
    assert!(super::super::identity::lookup(&store, &paused_hash).is_none());
    assert!(matches!(
        store
            .resolve_broker_token(&hasher, &issued_paused.token)
            .await,
        Err(ManagedStoreError::BrokerTokenPaused)
    ));

    // 2. Username bindings parity (RW + RO).
    for (ns, user) in [("linux", "alice"), ("linux", "bob-ro")] {
        let (snap, admit) = store
            .resolve_username_identity_for_request(ns, user)
            .await
            .unwrap();
        assert!(admit.is_some());
        let live = AttestedRequestIdentity::from_resolved(
            store.resolve_username_identity(ns, user).await.unwrap(),
        );
        assert_eq!(snap, live);
    }

    // 3. Forwarded identity token parity.
    let (snap_id, id_admit) = store
        .resolve_identity_fingerprint_for_request(&alice_id_fp, &|_| Some(reg.clone()), &types)
        .await
        .unwrap();
    assert!(id_admit.is_some());
    let live_id = AttestedRequestIdentity::from_resolved(
        store
            .resolve_identity_fingerprint_with_proof(&alice_id_fp, &|_| Some(reg.clone()), &types)
            .await
            .unwrap(),
    );
    assert_eq!(snap_id, live_id);

    // 4. Forwarded Broker-tools application key parity (including 15m carried-type cap!).
    let (snap_app, app_admit) = store
        .resolve_identity_fingerprint_for_request(&app_key_fp, &|_| Some(reg.clone()), &types)
        .await
        .unwrap();
    let app_admit = app_admit.expect("app key must hit snapshot");
    let effective_exp = app_admit
        .expires
        .expect("short carried type must bound effective_expires");
    assert!(
        effective_exp <= Utc::now() + Duration::minutes(16),
        "expected 15m carried-type cap, got {effective_exp}"
    );
    let live_app = AttestedRequestIdentity::from_resolved(
        store
            .resolve_identity_fingerprint_with_proof(&app_key_fp, &|_| Some(reg.clone()), &types)
            .await
            .unwrap(),
    );
    assert_eq!(snap_app, live_app);

    // 5–9. Personal credential, service limit (updated via incremental reload), OAuth slot,
    //      imported HTTP execution secret, and encrypted resource attributes parity under
    //      a real admitted snapshot agent scope (all seven snapshot domains).
    let (live_cred, live_fence) = store
        .resolve_user_credential_with_material_fence(
            &ring,
            "alice",
            "gitlab",
            "default",
            &["pat".into()],
            None,
        )
        .await
        .unwrap();
    let live_limit = store
        .principal_service_limit("alice", "gitlab")
        .await
        .unwrap();
    let live_oauth = store
        .oauth_read(&ring, "alice", "oauth-app", "fp-v1")
        .await
        .unwrap()
        .expect("connected oauth slot");
    let live_oauth_stale = store
        .oauth_read(&ring, "alice", "oauth-app", "fp-wrong")
        .await;
    assert!(matches!(
        live_oauth_stale,
        Err(crate::oauth::OAuthError::Stale)
    ));
    let live_import_cred = store
        .resolve_imported_secret(
            "observability",
            ImportedCredentialPurpose::Execution,
            &import_exec_version,
            &ring,
            &import_requirement,
        )
        .await
        .unwrap();
    let live_import_stale = store
        .resolve_imported_secret(
            "observability",
            ImportedCredentialPurpose::Execution,
            "stale-version",
            &ring,
            &import_requirement,
        )
        .await;
    assert!(matches!(
        live_import_stale,
        Err(ManagedStoreError::VersionConflict)
    ));
    let live_resource_attrs = store
        .resolve_resource_attributes(&resource_binding, "default", &ring)
        .await
        .unwrap();
    assert_eq!(
        live_resource_attrs.get("webhookUrl"),
        Some("https://hook.example.test/diff-secret")
    );
    let mut stale_resource_binding = resource_binding.clone();
    stale_resource_binding
        .material_versions
        .insert("webhookUrl".into(), "stale-version".into());
    assert!(matches!(
        store
            .resolve_resource_attributes(&stale_resource_binding, "default", &ring)
            .await,
        Err(ManagedStoreError::VersionConflict)
    ));
    assert!(matches!(
        store
            .resolve_resource_attributes(&resource_binding, "external", &ring)
            .await,
        Err(ManagedStoreError::InputInvalid(_))
    ));

    store
        .term()
        .admit()
        .unwrap()
        .scope(async {
            let (admitted_tok, tok_admit) = store
                .resolve_broker_token_for_request(&hasher, &issued_active.token)
                .await
                .unwrap();
            store
                .test_snapshot_credential_selection(
                    &admitted_tok,
                    tok_admit.expect("active token must admit from snapshot"),
                    async {
                        let (snap_cred, snap_fence) = store
                            .snapshot_credential(
                                &ring,
                                &["pat".into()],
                                "alice",
                                "gitlab",
                                "default",
                                CredentialLookup::Execution(None),
                            )
                            .unwrap()
                            .expect("credential must hit snapshot");
                        assert_eq!(snap_cred.kind(), live_cred.kind());
                        assert_eq!(snap_cred.profile(), live_cred.profile());
                        assert_eq!(snap_fence.credential_id, live_fence.credential_id);
                        assert_eq!(snap_fence.material_version, live_fence.material_version);

                        let snap_limit = store
                            .snapshot_limit("alice", "gitlab")
                            .expect("limit must hit snapshot");
                        assert_eq!(snap_limit, live_limit);
                        assert_eq!(snap_limit.unwrap().requests, 77);

                        let (snap_oauth, _) = store
                            .snapshot_oauth(&ring, "alice", "oauth-app", "fp-v1")
                            .expect("oauth must hit snapshot")
                            .unwrap();
                        assert_eq!(snap_oauth.generation, live_oauth.generation);
                        assert_eq!(snap_oauth.config_fingerprint, live_oauth.config_fingerprint);
                        assert_eq!(
                            snap_oauth.credential_revision,
                            live_oauth.credential_revision
                        );

                        let snap_stale = store
                            .snapshot_oauth(&ring, "alice", "oauth-app", "fp-wrong")
                            .expect("stale registration must answer from snapshot");
                        assert!(matches!(snap_stale, Err(crate::oauth::OAuthError::Stale)));

                        // Imports domain parity (current check, execution slot, stale version).
                        let before_imports = store.request_snapshot_metrics().import_hits;
                        assert_eq!(store.snapshot_import_current(&import_record), Some(true));
                        let snap_import_cred = store
                            .resolve_imported_agent_slot(
                                "alice",
                                &import_record,
                                &ring,
                                &import_requirement,
                            )
                            .await
                            .unwrap();
                        assert_eq!(snap_import_cred, live_import_cred);
                        let mut stale_import = (**import_record).clone();
                        stale_import
                            .slot_versions
                            .insert(ImportedCredentialPurpose::Execution, "stale-version".into());
                        assert_eq!(store.snapshot_import_current(&stale_import), Some(false));
                        assert!(matches!(
                            store
                                .resolve_imported_agent_slot(
                                    "alice",
                                    &stale_import,
                                    &ring,
                                    &import_requirement,
                                )
                                .await,
                            Err(ManagedStoreError::VersionConflict)
                        ));
                        assert!(
                            store.request_snapshot_metrics().import_hits >= before_imports + 4,
                            "import checks and slot lookups must hit snapshot"
                        );

                        // Resources domain parity (decrypted attributes, stale version, wrong context).
                        let before_resources = store.request_snapshot_metrics().resource_hits;
                        let snap_resource_attrs = store
                            .snapshot_resource_attributes(
                                "alice",
                                &resource_binding,
                                "default",
                                &ring,
                            )
                            .expect("resource attributes must hit snapshot")
                            .unwrap();
                        assert_eq!(snap_resource_attrs, live_resource_attrs);
                        assert!(matches!(
                            store
                                .snapshot_resource_attributes(
                                    "alice",
                                    &stale_resource_binding,
                                    "default",
                                    &ring,
                                )
                                .expect("stale resource version must answer from snapshot"),
                            Err(ManagedStoreError::VersionConflict)
                        ));
                        assert!(matches!(
                            store
                                .snapshot_resource_attributes(
                                    "alice",
                                    &resource_binding,
                                    "external",
                                    &ring,
                                )
                                .expect("ineligible resource context must answer from snapshot"),
                            Err(ManagedStoreError::InputInvalid(_))
                        ));
                        assert_eq!(
                            store.request_snapshot_metrics().resource_hits,
                            before_resources + 3
                        );
                    },
                )
                .await;
        })
        .await;
}

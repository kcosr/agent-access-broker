use super::*;

// The fixture publishes only on demand. A memory admission after a write
// demonstrates that the unchanged projection survived the commit itself.
async fn local(store: &ManagedStore, token: &ApplicationTokenMint) {
    let (current, admission) = store
        .resolve_broker_token_for_request(&hasher(), &token.token)
        .await
        .unwrap();
    assert_eq!(current.token_id, token.record.token_id);
    assert!(admission.is_some());
}

async fn revoked(store: &ManagedStore, token: &ApplicationTokenMint) {
    assert!(matches!(
        store
            .resolve_broker_token_for_request(&hasher(), &token.token)
            .await,
        Err(ManagedStoreError::BrokerTokenRevoked)
    ));
}

#[tokio::test]
async fn confidential_exchange_mint_and_revocations_preserve_other_accounts() {
    let store = fixture().await;
    let other = connect(&store, "bob").await;
    store.refresh_request_snapshot().await.unwrap();
    let first = connect(&store, "alice").await;
    local(&store, &other).await;
    store.refresh_request_snapshot().await.unwrap();
    let next = refresh(
        &store,
        Some(&registration(false)),
        first.refresh_token.as_deref().unwrap(),
    )
    .await
    .unwrap();
    local(&store, &first).await;
    local(&store, &other).await;
    store.refresh_request_snapshot().await.unwrap();
    store
        .revoke_application_token(&hasher(), APP, &first.token)
        .await
        .unwrap();
    revoked(&store, &first).await;
    local(&store, &next).await;
    local(&store, &other).await;

    let replacement = connect(&store, "alice").await;
    assert_eq!(replacement.replaced_tokens, 1);
    revoked(&store, &next).await;
    local(&store, &other).await;
    store.refresh_request_snapshot().await.unwrap();
    store
        .revoke_application_token(
            &hasher(),
            APP,
            replacement.refresh_token.as_deref().unwrap(),
        )
        .await
        .unwrap();
    revoked(&store, &replacement).await;
    local(&store, &other).await;
}

fn installed() -> ApplicationRegistration {
    ApplicationRegistration {
        client_type: ApplicationClientType::Public,
        ..registration(false)
    }
}

async fn rotate(store: &ManagedStore, refresh_token: &str) -> ApplicationTokenMint {
    mint(
        store,
        Some(&installed()),
        ApplicationGrant::RotatingRefreshToken {
            refresh_token,
            resource_valid: true,
        },
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn installed_rotation_retry_and_revocations_scope_the_changed_tokens() {
    let store = fixture().await;
    let other = connect(&store, "bob").await;
    let public = installed();
    let decision = approve_as(&store, "alice", &public, &parameters()).await;
    let first = mint(
        &store,
        Some(&public),
        code_grant(decision.code.as_deref().unwrap()),
    )
    .await
    .unwrap();
    stage_retention(&store).await;
    let refresh = first.refresh_token.as_deref().unwrap();
    let next = rotate(&store, refresh).await;
    local(&store, &first).await;
    swept(&store, &other).await;
    store.refresh_request_snapshot().await.unwrap();
    let retry = rotate(&store, refresh).await;
    assert!(retry.refresh_retry);
    local(&store, &first).await;
    local(&store, &next).await;
    local(&store, &other).await;
    store.refresh_request_snapshot().await.unwrap();
    store
        .revoke_installed_application_token(&hasher(), &public, &first.token)
        .await
        .unwrap();
    revoked(&store, &first).await;
    local(&store, &next).await;
    local(&store, &other).await;
    store
        .revoke_installed_application_token(
            &hasher(),
            &public,
            next.refresh_token.as_deref().unwrap(),
        )
        .await
        .unwrap();
    revoked(&store, &next).await;
    revoked(&store, &retry).await;
    local(&store, &other).await;
}

#[tokio::test]
async fn rotating_eviction_and_refused_reuse_retire_previous_tokens() {
    let store = fixture().await;
    let other = connect(&store, "bob").await;
    let public = installed();
    let decision = approve_as(&store, "alice", &public, &parameters()).await;
    let first = mint(
        &store,
        Some(&public),
        code_grant(decision.code.as_deref().unwrap()),
    )
    .await
    .unwrap();
    // Bring this grant to the live-token cap. The real token is oldest.
    sql(
        &store,
        "INSERT INTO broker_tokens (
          token_id,token_hash,principal_id,name,token_class,scopes_json,
          created_at,expires_at,created_by,application_access_id,application_grant_id)
        SELECT 'token-'||i,'hash-'||i,principal_id,name,token_class,scopes_json,
          created_at,expires_at,created_by,application_access_id,application_grant_id
        FROM broker_tokens CROSS JOIN generate_series(1,15) g(i) WHERE principal_id='alice';
        UPDATE broker_tokens SET created_at='1990-01-01T00:00:00Z'
        WHERE principal_id='alice' AND token_id NOT LIKE 'token-%'",
    )
    .await;
    store.refresh_request_snapshot().await.unwrap();
    local(&store, &first).await;
    let old = first.refresh_token.as_deref().unwrap();
    let next = rotate(&store, old).await;
    assert!(next.ended_oldest_broker_token);
    revoked(&store, &first).await;
    local(&store, &other).await;

    sql(
        &store,
        "UPDATE application_grant_retired_tokens SET retired_at='1990-01-01T00:00:00Z'",
    )
    .await;
    store.refresh_request_snapshot().await.unwrap();
    local(&store, &next).await;
    let refused = mint(
        &store,
        Some(&public),
        ApplicationGrant::RotatingRefreshToken {
            refresh_token: old,
            resource_valid: true,
        },
    )
    .await
    .unwrap_err();
    assert_eq!(refused.refusal, ApplicationGrantRefusal::RefreshTokenReuse);
    revoked(&store, &next).await;
    local(&store, &other).await;
}

#[tokio::test]
async fn management_edits_keep_other_accounts_local() {
    let store = fixture().await;
    let other = connect(&store, "bob").await;
    let first = connect(&store, "alice").await;
    let access = &first.access.access_id;
    store.refresh_request_snapshot().await.unwrap();
    store
        .update_application_access(
            "alice",
            access,
            ApplicationAccessUpdate {
                enabled: None,
                read_only: Some(true),
            },
            first.access.version,
            "admin",
        )
        .await
        .unwrap();
    revoked(&store, &first).await;
    local(&store, &other).await;
    let next = refresh(
        &store,
        Some(&registration(false)),
        first.refresh_token.as_deref().unwrap(),
    )
    .await
    .unwrap();
    store.refresh_request_snapshot().await.unwrap();
    store
        .remove_application_grant("alice", access, &first.grant_id, "alice")
        .await
        .unwrap();
    revoked(&store, &next).await;
    local(&store, &other).await;
}

#[tokio::test]
async fn legacy_mixed_owner_links_cannot_hide_a_revocation() {
    let store = fixture().await;
    let first = connect(&store, "alice").await;
    // Legacy application links have no FK enforcing the same principal.
    sql(
        &store,
        "UPDATE broker_tokens SET principal_id='bob' WHERE principal_id='alice'",
    )
    .await;
    store.refresh_request_snapshot().await.unwrap();
    local(&store, &first).await;
    store
        .revoke_application_token(&hasher(), APP, first.refresh_token.as_deref().unwrap())
        .await
        .unwrap();
    assert!(store.with_request_view(|_| ()).is_none());
    revoked(&store, &first).await;
}

/// Expired and revoked history from another account can be swept by any
/// mint. Publish *after* staging history so it cannot count as local drift.
pub(super) async fn stage_retention(store: &ManagedStore) {
    sql(
        store,
        "INSERT INTO application_access VALUES
         ('orphan','bob','retired',1,0,1,'t','t','t','bob',NULL);
         INSERT INTO broker_tokens (
            token_id,token_hash,principal_id,name,token_class,scopes_json,created_at,
            expires_at,revoked_at,revoked_by,created_by,application_access_id)
         SELECT id,id,'bob',id,'agent_invoke','{}','1999-01-01T00:00:00Z',
            expiry,revocation,actor,'bob','orphan'
         FROM (VALUES
             ('expired','2000-01-01T00:00:00.123456789-03:30',NULL,NULL),
             ('revoked',NULL,'2000-01-01T00:00:00.123456789+05:45','bob')
         ) AS old(id,expiry,revocation,actor)",
    )
    .await;
    store.refresh_request_snapshot().await.unwrap();
}

pub(super) async fn swept(store: &ManagedStore, token: &ApplicationTokenMint) {
    let row = store
        .pg_client()
        .await
        .query_one(
            "SELECT NOT EXISTS (SELECT FROM broker_tokens WHERE token_id IN ('expired','revoked'))
                AND NOT EXISTS (SELECT FROM application_access WHERE access_id='orphan')",
            &[],
        )
        .await
        .unwrap();
    assert!(row.get::<_, bool>(0));
    local(store, token).await;
}

#[tokio::test]
async fn sweeping_another_accounts_history_keeps_live_tokens_local() {
    let store = fixture().await;
    let other = connect(&store, "bob").await;
    let first = connect(&store, "alice").await;
    stage_retention(&store).await;
    local(&store, &first).await;
    refresh(
        &store,
        Some(&registration(false)),
        first.refresh_token.as_deref().unwrap(),
    )
    .await
    .unwrap();
    swept(&store, &first).await;
    local(&store, &other).await;

    stage_retention(&store).await;
    let refused = refresh(&store, Some(&registration(false)), "unknown").await;
    assert_eq!(refusal(refused), ApplicationGrantRefusal::GrantInvalid);
    swept(&store, &other).await;
    local(&store, &first).await;
}

#[tokio::test]
async fn retention_preserves_even_a_cross_account_legacy_access_link() {
    let store = fixture().await;
    let other = connect(&store, "bob").await;
    sql(
        &store,
        "INSERT INTO application_access VALUES
          ('cross','alice','legacy',1,0,1,'t','t','t','alice',NULL);
         UPDATE broker_tokens SET application_access_id='cross' WHERE principal_id='bob'",
    )
    .await;
    stage_retention(&store).await;
    request(&store).await;
    swept(&store, &other).await;
    let (_, local) = store
        .resolve_broker_token_for_request(&hasher(), &other.token)
        .await
        .unwrap();
    assert_eq!(local.unwrap().application_id.as_deref(), Some("legacy"));
    let row = store
        .pg_client()
        .await
        .query_one(
            "SELECT application_id FROM application_access WHERE access_id='cross'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, &str>(0), "legacy");
}

#[tokio::test]
async fn legacy_mixed_owner_access_key_evicts_snapshot_on_disconnect() {
    let store = fixture().await;
    let first = connect(&store, "alice").await;
    let now = normalized_now_string();
    let future = normalized_timestamp(Utc::now() + Duration::hours(1));
    let key_fp = format!("sha256:{}", sha256_hex(b"mixed-owner-app-key"));
    sql(
        &store,
        &format!(
            "INSERT INTO access_keys
               (key_id,key_hash,principal_id,name,origin,username_incarnation,created_at,created_by,
                expires_at,application_access_id,broker_tools_fingerprint,application_grant_id)
             VALUES ('ak_mixed1','bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb','bob',
                     'app','application','inc-bob','{now}','bob','{future}','{}','{key_fp}','{}')",
            first.access.access_id, first.grant_id
        ),
    )
    .await;
    store.refresh_request_snapshot().await.unwrap();
    local(&store, &first).await;
    store
        .revoke_application_token(&hasher(), APP, first.refresh_token.as_deref().unwrap())
        .await
        .unwrap();
    assert!(store.with_request_view(|_| ()).is_none());
    revoked(&store, &first).await;
}

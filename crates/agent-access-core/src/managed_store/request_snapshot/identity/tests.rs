use super::*;
use crate::postgresql::{driver::Class, test_support::ManagedFixture};
use chrono::{Duration, FixedOffset, Timelike};

async fn project(
    store: &ManagedStore,
    budget: &mut Budget,
) -> Result<Identities, ManagedStoreError> {
    let tx = store.driver().begin(Class::Preload).await.unwrap();
    let identities = load(&tx, budget).await;
    // A refused stream seals its private reader. Preserve the visitor's
    // error exactly as the full snapshot loader does.
    let closed = tx.rollback().await;
    let complete = identities?;
    closed?;
    Ok(complete)
}

async fn fixture() -> ManagedStore {
    let store = ManagedFixture::new().await.store();
    store.pg_client().await.batch_execute(
        r#"INSERT INTO main.principals
              (principal_id,kind,status,external_subject,created_at,updated_at,created_by)
           SELECT id,'user',status,subject,'2026-01-01T00:00:00Z','2026-01-01T00:00:00Z','admin'
             FROM (VALUES ('local','active',NULL), ('empty','active',NULL),
                          ('disabled','disabled',NULL), ('external','active','subject'),
                          ('bound','active',NULL), ('old_binding','active',NULL)) a(id,status,subject);
           INSERT INTO main.principal_login_methods
              (login_method_id,principal_id,method,status,external_provider,external_subject,
               password_hash_phc,created_at,updated_at,created_by,updated_by)
           SELECT principal_id,principal_id,
                  CASE WHEN principal_id='local' THEN 'local_password' ELSE 'oidc' END,
                  CASE WHEN principal_id='old_binding' THEN 'disabled' ELSE 'active' END,
                  CASE WHEN principal_id<>'local' THEN 'microsoft' END,
                  CASE WHEN principal_id<>'local' THEN principal_id END,
                  CASE WHEN principal_id='local' THEN 'unused' END,
                  created_at,updated_at,'admin','admin'
             FROM main.principals WHERE principal_id IN ('local','old_binding','bound');
           INSERT INTO main.broker_tokens
              (token_id,token_hash,principal_id,name,token_class,scopes_json,created_at,created_by)
           SELECT gen_random_uuid()::text, principal_id, principal_id, 'test', 'agent_invoke',
                  '{"readOnly":true,"allowedExecutionContexts":["default"]}',created_at,'admin'
             FROM main.principals WHERE principal_id <> 'empty'"#,
    ).await.unwrap();
    store
}

#[tokio::test]
async fn loads_active_accounts_and_shares_one_membership_per_principal() {
    let store = fixture().await;
    store
        .pg_client()
        .await
        .batch_execute(
            "INSERT INTO main.groups (group_id,status,created_at,created_by,updated_at,updated_by)
         SELECT 'g'||n, CASE WHEN n%2=0 THEN 'active' ELSE 'disabled' END,
                '2026-01-01T00:00:00Z','admin','2026-01-01T00:00:00Z','admin'
           FROM generate_series(1,128) n;
         INSERT INTO main.principal_groups (principal_id,group_id,created_at,created_by)
         SELECT p.principal_id,g.group_id,p.created_at,'admin'
           FROM main.principals p CROSS JOIN main.groups g WHERE p.principal_id <> 'empty';
         INSERT INTO main.broker_tokens
              (token_id,token_hash,principal_id,name,token_class,scopes_json,created_at,created_by)
         SELECT gen_random_uuid()::text, 'copy'||n, principal_id, name, token_class, scopes_json,
                created_at, created_by
           FROM main.broker_tokens CROSS JOIN generate_series(1,63) n WHERE token_hash='local'",
        )
        .await
        .unwrap();
    let mut budget = Budget::default();
    let identities = project(&store, &mut budget).await.unwrap();
    assert_eq!(budget.rows, 5 + 4 * 128 + 67);
    assert!(identities.is_active("empty"));
    assert!(identities.is_active("local"));
    assert_eq!(identities.principals.len(), 5);
    assert_eq!(identities.by_hash.len(), 67);
    let local = &identities.principals["local"];
    assert_eq!(local.memberships.len(), 128);
    assert_eq!(local.memberships.iter().filter(|g| g.active).count(), 64);
    assert!(local.memberships.is_sorted_by(|a, b| a.group < b.group));
    assert_eq!(
        identities
            .by_hash
            .values()
            .filter(|token| Arc::ptr_eq(local, &token.principal))
            .count(),
        64
    );

    store.refresh_request_snapshot().await.unwrap();
    for hash in ["external", "bound", "old_binding"] {
        let (identity, timing) = store.recheck_broker_token(hash).await.unwrap();
        assert!(timing.is_some());
        assert_eq!(
            store.resolve_live_broker_token(hash).await.unwrap(),
            identity
        );
        assert_eq!(identity.principal_id, hash);
        assert_eq!(identity.policy_groups.len(), 64);
    }
    assert!(matches!(
        store.recheck_broker_token("disabled").await,
        Err(ManagedStoreError::PrincipalDisabled)
    ));
}

#[tokio::test]
async fn no_partial_identities_on_malformed_caveats_or_exhausted_budget() {
    let store = fixture().await;
    let mut budget = Budget {
        rows: 249_998,
        bytes: 0,
    };
    assert!(matches!(
        project(&store, &mut budget).await,
        Err(ManagedStoreError::Unavailable(_))
    ));
    let client = store.pg_client().await;
    for bad in [
        "{",
        r#"{"readOnly":false}"#,
        r#"{"allowedExecutionContexts":[]}"#,
    ] {
        client
            .execute(
                "UPDATE main.broker_tokens SET scopes_json=$1 WHERE token_hash='local'",
                &[&bad],
            )
            .await
            .unwrap();
        assert!(matches!(
            project(&store, &mut Budget::default()).await,
            Err(ManagedStoreError::SchemaInvalid(_))
        ));
    }
    client.execute(
        "UPDATE main.broker_tokens SET scopes_json=repeat(' ',2*1024*1024+1) WHERE token_hash='local'", &[],
    ).await.unwrap();
    assert!(matches!(
        project(&store, &mut Budget::default()).await,
        Err(ManagedStoreError::Unavailable(_))
    ));
    // Paused entries must not consume the scope budget.
    client
        .batch_execute("UPDATE main.broker_tokens SET paused_at=created_at,paused_by='admin'")
        .await
        .unwrap();
    assert!(
        project(&store, &mut Budget::default())
            .await
            .unwrap()
            .by_hash
            .is_empty()
    );
}

#[tokio::test]
async fn clean_hit_checks_original_offset_and_elapsed_expiry_after_loading() {
    let store = fixture().await;
    let deadline = (Utc::now() + Duration::seconds(90))
        .with_nanosecond(123456789)
        .unwrap();
    let stored = deadline
        .with_timezone(&FixedOffset::west_opt(23 * 3600 + 59 * 60).unwrap())
        .to_rfc3339();
    store
        .pg_client()
        .await
        .execute(
            "UPDATE main.broker_tokens SET expires_at=$1 WHERE token_hash='local'",
            &[&stored],
        )
        .await
        .unwrap();
    store.refresh_request_snapshot().await.unwrap();
    let (live, local) = store.recheck_broker_token("local").await.unwrap();
    assert!(local.is_some());
    assert_eq!(live.expires_at, Some(stored));
    // Model a corrected wall clock. Elapsed time sees expiry first.
    {
        let mut state = store.binding.requests.state.write().unwrap();
        let records = &mut state.view.as_mut().unwrap().records;
        Arc::get_mut(records).unwrap().origin = deadline - Duration::seconds(20);
    }
    let (_, checked_at) = store.recheck_broker_token("local").await.unwrap();
    assert!(checked_at.unwrap().read_at >= deadline - Duration::seconds(20));
    {
        let mut state = store.binding.requests.state.write().unwrap();
        let records = &mut state.view.as_mut().unwrap().records;
        Arc::get_mut(records).unwrap().origin = deadline;
    }
    assert!(matches!(
        store.recheck_broker_token("local").await,
        Err(ManagedStoreError::BrokerTokenExpired)
    ));
}

const MAPPED: &str = "80000000-1111-4111-8111-000000000001";
const FIRST: &str = "2099-01-01T00:00:00Z";
const SECOND: &str = "2099-01-02T00:00:00Z";
const THIRD: &str = "2099-01-03T00:00:00Z";
const FOURTH: &str = "2099-01-04T00:00:00Z";

fn instant(raw: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(raw).unwrap().to_utc()
}

fn advance_to(store: &ManagedStore, raw: &str) {
    // Advance the snapshot's elapsed-time floor without advancing the host
    // clock, simulating a backwards clock step before another dispatch.
    let mut state = store.binding.requests.state.write().unwrap();
    let records = &mut state.view.as_mut().unwrap().records;
    Arc::get_mut(records).unwrap().origin = instant(raw);
}

async fn microsoft() -> ManagedStore {
    let store = fixture().await;
    // Two independent group bindings can point at one Broker group. The
    // earlier deadline for one binding must not shorten the other's grant.
    store.pg_client().await.batch_execute(&format!(
        "INSERT INTO main.oidc_provider_state
            (provider_id,tenant_id,client_id,enabled,config_generation,config_fingerprint,
             external_membership_ttl_s,updated_at)
         VALUES ('microsoft', gen_random_uuid()::text, gen_random_uuid()::text,1,1,'test',3600,
                 '2026-01-01T00:00:00Z');
         INSERT INTO main.groups(group_id,status,created_at,created_by,updated_at,updated_by)
         SELECT name, status, '2026-01-01T00:00:00Z','admin','2026-01-01T00:00:00Z','admin'
         FROM (VALUES ('manual','active'), ('mapped','active'), ('multi','active'),
                      ('disabled','disabled')) entries(name,status);
         INSERT INTO main.principal_groups (principal_id,group_id,created_at,created_by)
         VALUES ('bound','manual','2026-01-01T00:00:00Z','admin');
         INSERT INTO main.external_group_bindings
            (binding_id,external_group_id,group_id,status,created_at,created_by,updated_at,updated_by)
         SELECT id, gen_random_uuid()::text, name, 'active', '2026-01-01T00:00:00Z','admin',
                '2026-01-01T00:00:00Z','admin' FROM (VALUES
                    ('{MAPPED}', 'mapped'), ('first','multi'), ('second','multi'),
                    ('inactive','disabled')) entries(id,name);
         INSERT INTO main.oidc_membership_refresh_state
            (login_method_id,observed_at,evidence_at,valid_until,updated_at,groups_received)
         SELECT login_method_id, created_at, created_at, '{THIRD}', created_at, 1
           FROM main.principal_login_methods WHERE method='oidc';
         INSERT INTO main.external_principal_groups
            (login_method_id,binding_id,observed_at,evidence_at,valid_until,updated_at)
         SELECT m.login_method_id, b.binding_id, m.created_at, m.created_at,
                CASE b.binding_id WHEN 'first' THEN '{FIRST}' WHEN 'second' THEN '{SECOND}'
                     ELSE '{FOURTH}' END, m.created_at
           FROM main.principal_login_methods m CROSS JOIN main.external_group_bindings b
          WHERE m.method='oidc';
         INSERT INTO main.oidc_membership_renewals
            (login_method_id,token_version,state,payload_version,key_id,nonce,ciphertext,
             recorded_at,observation_iat,updated_at)
         SELECT login_method_id, gen_random_uuid()::text, 'active',1,'excluded',
                decode(repeat('00',12),'hex'),decode(repeat('00',16),'hex'),created_at,1,created_at
           FROM main.principal_login_methods WHERE method='oidc'"
    )).await.unwrap();
    store.refresh_request_snapshot().await.unwrap();
    store
}

async fn parity(store: &ManagedStore, hash: &str) -> (BrokerTokenIdentity, SnapshotEvidence) {
    let (identity, timing) = lookup(store, hash).unwrap().unwrap();
    let live = store.resolve_live_broker_token(hash).await.unwrap();
    assert_eq!(identity, live);
    (identity, timing)
}

#[tokio::test]
async fn microsoft_groups_expire_per_contribution_without_a_poll() {
    let store = microsoft().await;
    let (original, timing) = parity(&store, "bound").await;
    assert_eq!(original.groups, ["disabled", "manual", "mapped", "multi"]);
    assert_eq!(original.policy_groups, ["manual", "mapped", "multi"]);
    assert_eq!(timing.membership_until, Some(instant(SECOND)));
    let hint = original.membership_renewal.as_ref().unwrap();
    assert_eq!(hint.login_method_id, "bound");
    assert_eq!(hint.valid_until.as_deref(), Some(THIRD));
    assert_eq!(hint.state.as_str(), "active");
    let (disabled, _) = parity(&store, "old_binding").await;
    assert!(disabled.groups.is_empty());
    assert!(disabled.membership_renewal.is_none());

    advance_to(&store, FIRST);
    assert!(store.snapshot_token_matches("bound", &original));
    advance_to(&store, SECOND);
    assert!(!store.snapshot_token_matches("bound", &original));
    let (next, timing) = lookup(&store, "bound").unwrap().unwrap();
    assert_eq!(next.policy_groups, ["manual", "mapped"]);
    assert_eq!(timing.membership_until, Some(instant(THIRD)));
    advance_to(&store, THIRD);
    let (expired, timing) = lookup(&store, "bound").unwrap().unwrap();
    assert_eq!(expired.groups, ["manual"]);
    assert_eq!(expired.policy_groups, ["manual"]);
    assert_eq!(timing.membership_until, None);
    // Keep the renewal hint when the last external grant expires. Admission
    // can still trigger a renewal and recheck without granting stale groups.
    assert_eq!(expired.membership_renewal, original.membership_renewal);
    // A recheck is still local. The host decides whether an attempt can
    // run now, and only its actual renewal interacts with PostgreSQL.
    let (current, timing) = store.recheck_broker_token("bound").await.unwrap();
    assert!(timing.is_some());
    assert_eq!(current, expired);
}

#[tokio::test]
async fn noncanonical_membership_deadline_keeps_only_that_account_live() {
    let store = microsoft().await;
    store
        .pg_client()
        .await
        .batch_execute(&format!(
            "UPDATE main.external_principal_groups SET valid_until='2098-12-31T23:00:00-05:00'
          WHERE login_method_id='bound' AND binding_id='{MAPPED}'"
        ))
        .await
        .unwrap();
    store.refresh_request_snapshot().await.unwrap();
    let (live, timing) = store.recheck_broker_token("bound").await.unwrap();
    assert!(timing.is_none());
    assert!(live.policy_groups.iter().any(|group| group == "mapped"));
    assert!(
        store
            .recheck_broker_token("local")
            .await
            .unwrap()
            .1
            .is_some()
    );
}

#[tokio::test]
async fn microsoft_no_deadline_needs_complete_evidence_and_both_null_deadlines() {
    let store = microsoft().await;
    let db = store.pg_client().await;
    db.batch_execute(
        "UPDATE main.oidc_provider_state SET external_membership_ttl_s=NULL;
         UPDATE main.oidc_membership_refresh_state SET valid_until=NULL;
         UPDATE main.external_principal_groups SET valid_until=NULL WHERE binding_id='first';
         DELETE FROM main.oidc_membership_renewals",
    )
    .await
    .unwrap();
    store.refresh_request_snapshot().await.unwrap();
    let (never, timing) = parity(&store, "bound").await;
    assert_eq!(never.groups, ["manual", "multi"]);
    assert!(never.membership_renewal.is_none());
    assert!(timing.membership_until.is_none());
    advance_to(&store, FOURTH);
    assert!(store.snapshot_token_matches("bound", &never));

    for edit in [
        "UPDATE main.oidc_membership_refresh_state SET groups_received=0",
        "DELETE FROM main.oidc_membership_refresh_state",
    ] {
        db.batch_execute(edit).await.unwrap();
        store.refresh_request_snapshot().await.unwrap();
        assert_eq!(parity(&store, "bound").await.0.groups, ["manual"]);
    }
}

#[tokio::test]
async fn directory_confirmation_requires_current_mode_and_transition_deadlines_still_apply() {
    let store = microsoft().await;
    store
        .pg_client()
        .await
        .batch_execute(&format!(
            "UPDATE main.oidc_provider_state SET directory_applied=1;
         UPDATE main.external_principal_groups SET directory_confirmed=1,valid_until=NULL
          WHERE binding_id='{MAPPED}';
         UPDATE main.external_principal_groups SET transition_until='{THIRD}'
          WHERE binding_id IN ('first','second');
         UPDATE main.external_principal_groups SET transition_until='{FIRST}'
          WHERE binding_id='inactive'"
        ))
        .await
        .unwrap();
    store.refresh_request_snapshot().await.unwrap();
    let directory = store.clone().with_microsoft_directory(true);
    let (off, _) = parity(&store, "bound").await;
    assert_eq!(off.policy_groups, ["manual", "multi"]);
    let (on, timing) = parity(&directory, "bound").await;
    assert_eq!(on.policy_groups, ["manual", "mapped", "multi"]);
    assert_eq!(timing.membership_until, Some(instant(FIRST)));
    advance_to(&directory, FIRST);
    let (remaining, timing) = lookup(&directory, "bound").unwrap().unwrap();
    assert_eq!(remaining.groups, ["manual", "mapped", "multi"]);
    assert_eq!(timing.membership_until, Some(instant(SECOND)));
    advance_to(&directory, FOURTH);
    let (remaining, timing) = lookup(&directory, "bound").unwrap().unwrap();
    assert_eq!(remaining.groups, ["manual", "mapped"]);
    assert_eq!(timing.membership_until, None);
}

#[tokio::test]
async fn binding_edits_invalidate_before_rebuild_and_reenable_cannot_restore_old_evidence() {
    let store = microsoft().await;
    let (initial, _) = parity(&store, "bound").await;
    for enabled in [false, true] {
        store
            .set_external_group_binding_enabled(MAPPED, enabled, "admin")
            .await
            .unwrap();
        assert!(!store.snapshot_token_matches("bound", &initial));
        let (live, timing) = store.recheck_broker_token("bound").await.unwrap();
        assert!(timing.is_none());
        assert_eq!(live.policy_groups, ["manual", "multi"]);
        store.refresh_request_snapshot().await.unwrap();
        assert_eq!(parity(&store, "bound").await.0, live);
    }
}

#[tokio::test]
async fn membership_renewal_schedule_updates_do_not_change_authority() {
    let store = microsoft().await;
    let (admitted, _) = parity(&store, "bound").await;
    let db = store.pg_client().await;
    for state in ["blocked", "retrying"] {
        db.batch_execute(&format!(
            "UPDATE main.oidc_membership_renewals SET state='{state}',
                 token_version=gen_random_uuid()::text, last_failure_code='unavailable',
                 last_failure_at='2026-01-01T00:00:00Z', next_attempt_after='{FIRST}'"
        ))
        .await
        .unwrap();
        store.refresh_request_snapshot().await.unwrap();
        let (identity, _) = parity(&store, "bound").await;
        let hint = identity.membership_renewal.unwrap();
        assert_eq!(hint.state.as_str(), state);
        assert_eq!(hint.next_attempt_after.as_deref(), Some(FIRST));
        assert!(store.snapshot_token_matches("bound", &admitted));
    }
    db.batch_execute("UPDATE main.oidc_membership_refresh_state SET groups_received=0")
        .await
        .unwrap();
    store.refresh_request_snapshot().await.unwrap();
    let (identity, _) = parity(&store, "bound").await;
    assert!(identity.membership_renewal.unwrap().valid_until.is_none());
    assert!(!store.snapshot_token_matches("bound", &admitted));
    let (current, timing) = store.recheck_broker_token("bound").await.unwrap();
    assert!(timing.is_some());
    assert_eq!(current.policy_groups, ["manual"]);
    for edit in [
        "UPDATE main.oidc_provider_state SET enabled=0",
        "UPDATE main.oidc_provider_state SET enabled=1;
         UPDATE main.principal_login_methods SET status='disabled' WHERE principal_id='bound'",
    ] {
        db.batch_execute(edit).await.unwrap();
        store.refresh_request_snapshot().await.unwrap();
        let (identity, _) = parity(&store, "bound").await;
        assert!(identity.membership_renewal.is_none());
        assert_eq!(identity.groups, ["manual"]);
    }
}

#[tokio::test]
async fn recheck_admitted_token_fast_path_cached_caveats_and_reload_fallback() {
    let store = microsoft().await;
    let (admitted, timing) = lookup(&store, "bound").unwrap().unwrap();
    let caveats = timing
        .cached_caveats
        .as_ref()
        .expect("normal token caches parsed caveats");
    assert!(caveats.caveats.read_only);
    let expires = admitted
        .expires_at
        .as_deref()
        .map(|raw| DateTime::parse_from_rfc3339(raw).unwrap().to_utc());

    // 1. Same-generation O(1) recheck succeeds with zero live queries.
    let before = store.request_snapshot_metrics();
    assert!(
        store
            .recheck_admitted_broker_token(
                timing.view_generation,
                "bound",
                &admitted,
                expires,
                timing.membership_until,
            )
            .await
            .unwrap()
    );
    let after_fast = store.request_snapshot_metrics();
    assert_eq!(
        after_fast.identity_recheck_hits,
        before.identity_recheck_hits + 1
    );
    assert_eq!(after_fast.live_token_lookups, before.live_token_lookups);

    // 2. Clean reload bumps view_generation: transitions smoothly to full snapshot
    //    lookup without incrementing fallback_view_changed or live lookups.
    store.refresh_request_snapshot().await.unwrap();
    let before_reload = store.request_snapshot_metrics();
    assert!(
        store
            .recheck_admitted_broker_token(
                timing.view_generation,
                "bound",
                &admitted,
                expires,
                timing.membership_until,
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
        after_reload.live_token_lookups,
        before_reload.live_token_lookups
    );

    // 3. Monotonic expiry on the same clean generation denies directly without live read.
    let (_, timing2) = lookup(&store, "bound").unwrap().unwrap();
    let past = Some(timing2.read_at - chrono::Duration::seconds(1));
    let before_exp = store.request_snapshot_metrics();
    assert!(matches!(
        store
            .recheck_admitted_broker_token(
                timing2.view_generation,
                "bound",
                &admitted,
                past,
                timing2.membership_until,
            )
            .await,
        Err(ManagedStoreError::BrokerTokenExpired)
    ));
    assert_eq!(
        store.request_snapshot_metrics().live_token_lookups,
        before_exp.live_token_lookups
    );

    // 4. Oversized (> 4096 bytes) scopes_json parses on demand without populating cached_caveats.
    let padding: Vec<String> = (0..300)
        .map(|i| format!("svc-{i:04}-padding-long"))
        .collect();
    let big_scopes = serde_json::json!({
        "readOnly": true,
        "allowedExecutionContexts": ["default"],
        "allowedServices": padding,
    })
    .to_string();
    assert!(big_scopes.len() > MAX_CACHED_SCOPES_BYTES);
    let db = store.pg_client().await;
    db.execute(
        "UPDATE main.broker_tokens SET scopes_json = $1 WHERE token_hash = 'bound'",
        &[&big_scopes],
    )
    .await
    .unwrap();
    store.refresh_request_snapshot().await.unwrap();
    let (_, big_timing) = lookup(&store, "bound").unwrap().unwrap();
    assert!(big_timing.cached_caveats.is_none());
}

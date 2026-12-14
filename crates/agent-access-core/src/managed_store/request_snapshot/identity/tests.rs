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
async fn loads_only_local_accounts_and_shares_one_membership_per_principal() {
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
    assert_eq!(budget.rows, 2 + 128 + 64);
    assert!(identities.is_local("empty"));
    assert!(identities.is_local("local"));
    assert_eq!(identities.principals.len(), 2);
    assert_eq!(identities.by_hash.len(), 64);
    let local = &identities.principals["local"];
    assert_eq!(local.groups.len(), 128);
    assert_eq!(local.policy_groups.len(), 64);
    assert!(local.groups.is_sorted());
    assert!(
        identities
            .by_hash
            .values()
            .all(|token| Arc::ptr_eq(local, &token.principal))
    );

    store.refresh_request_snapshot().await.unwrap();
    for hash in ["external", "bound", "old_binding"] {
        let (identity, local) = store.recheck_broker_token(hash).await.unwrap();
        assert!(local.is_none());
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
        "UPDATE main.broker_tokens SET scopes_json=repeat(' ',1048577) WHERE token_hash='local'", &[],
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
        let mut state = store.binding.requests.state.lock().unwrap();
        let records = &mut state.view.as_mut().unwrap().records;
        Arc::get_mut(records).unwrap().origin = deadline - Duration::seconds(20);
    }
    let (_, checked_at) = store.recheck_broker_token("local").await.unwrap();
    assert!(checked_at.unwrap() >= deadline - Duration::seconds(20));
    {
        let mut state = store.binding.requests.state.lock().unwrap();
        let records = &mut state.view.as_mut().unwrap().records;
        Arc::get_mut(records).unwrap().origin = deadline;
    }
    assert!(matches!(
        store.recheck_broker_token("local").await,
        Err(ManagedStoreError::BrokerTokenExpired)
    ));
}

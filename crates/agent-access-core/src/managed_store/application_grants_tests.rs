use super::*;

#[tokio::test]
async fn grant_projection_eviction_and_idle_purge_preserve_offset_and_nanosecond_order() {
    let store = fixture().await;
    let token = connect(&store, "alice").await;
    let tx = store.test_writer().await;
    let access_id = &token.access.access_id;
    // Grants 3 and 4 tie on both instants. Grant 2 was created one
    // nanosecond later. Grant 1 was used one nanosecond later.
    tx.execute(
        "INSERT INTO application_grants
            (grant_id,access_id,rotates,created_at,last_used_at,refresh_token_hash,refresh_handle_hash)
         SELECT 'grant-'||i, $1, 1,
           CASE i WHEN 1 THEN '2000-01-01T00:00:00.000000003Z'
                  WHEN 2 THEN '1999-12-31T20:30:00.000000002-03:30'
                  WHEN 3 THEN '2000-01-01T05:45:00.000000001+05:45'
                  WHEN 4 THEN '2000-01-01T00:00:00.000000001Z'
                  ELSE '2000-01-02T00:00:00Z' END,
           CASE i WHEN 1 THEN '2000-12-31T20:30:00.123456789-03:30'
                  WHEN 2 THEN '2001-01-01T00:00:00.123456788Z'
                  WHEN 3 THEN '2001-01-01T00:00:00.123456788+00:00'
                  WHEN 4 THEN '2001-01-01T05:45:00.123456788+05:45'
                  ELSE '2001-01-02T00:00:00Z' END,
           'hash-'||i, 'handle-'||i FROM generate_series(1,$2) AS g(i)",
        bind![access_id,APPLICATION_ACCESS_MAX_GRANTS-1]
    ).await.unwrap();
    let now = stored_instant("2001-01-01T01:00:00.123456788Z").unwrap();
    let ttls = BTreeMap::from([(APP.to_string(), 3600)]);
    let mut access = access_for_principal(&tx, "alice", access_id, now)
        .await
        .unwrap();
    project_access_grants(&tx, &mut access, now, &ttls)
        .await
        .unwrap();
    assert_eq!(
        access
            .grants
            .iter()
            .take(4)
            .map(|g| g.grant_id.as_str())
            .collect::<Vec<_>>(),
        ["grant-3", "grant-4", "grant-2", "grant-1"]
    );
    assert_eq!(
        access.grants[0].created_at,
        "2000-01-01T05:45:00.000000001+05:45"
    );
    let evicted = evict_application_grant(&tx, access_id, now)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(evicted.grant_id, "grant-3");
    purge_lapsed_grants(&tx, now, &ttls).await.unwrap();
    assert_eq!(
        count_table(&tx, "application_grants").await.unwrap(),
        APPLICATION_ACCESS_MAX_GRANTS as u64 - 1
    );
    purge_lapsed_grants(&tx, now + Duration::nanoseconds(1), &ttls)
        .await
        .unwrap();
    let remaining:Vec<String>=tx.fetch_one(
        "SELECT ARRAY(SELECT grant_id FROM application_grants WHERE grant_id IN ('grant-1','grant-2','grant-3','grant-4'))",
        bind![],|row|row.get(0)
    ).await.unwrap();
    assert_eq!(remaining, ["grant-1"]);
    tx.commit().await.unwrap();
}

async fn credential_grants(store: &ManagedStore, token_id: &str, key_id: &str) -> (String, String) {
    {
        let row = store
            .pg_client()
            .await
            .query_one(
                "SELECT
               (SELECT application_grant_id FROM broker_tokens WHERE token_id = $1),
               (SELECT application_grant_id FROM access_keys WHERE key_id = $2)",
                &[&token_id, &key_id],
            )
            .await
            .unwrap();
        (row.get(0), row.get(1))
    }
}

#[tokio::test]
async fn reapproval_replaces_the_grant_without_changing_its_credential_links() {
    let (store, first) = key_fixture().await;
    let first_key = key(&store, &first).await;
    let (old_grant, key_grant) = credential_grants(
        &store,
        &first.record.token_id,
        &first_key.issued.record.key_id,
    )
    .await;
    assert_eq!(old_grant, key_grant);
    {
        let conn = store.pg_client().await;
        for (table, id_column, id) in [
            ("broker_tokens", "token_id", &first.record.token_id),
            ("access_keys", "key_id", &first_key.issued.record.key_id),
        ] {
            for changed in [None, Some(Uuid::new_v4().to_string())] {
                let error = conn
                    .execute(
                        &format!(
                            "UPDATE {table} SET application_grant_id = $2 WHERE {id_column} = $1"
                        ),
                        &[&id, &changed],
                    )
                    .await
                    .unwrap_err();
                let db_error = error.as_db_error().unwrap();
                assert_eq!(db_error.code().code(), "23514");
                assert_eq!(
                    db_error.constraint().unwrap(),
                    format!("{table}_immutable_application_grant")
                );
            }
        }
    }
    let replacement = connect(&store, "alice").await;
    assert_eq!(replacement.access.access_id, first.access.access_id);
    assert_eq!(replacement.access.version, first.access.version);
    assert_eq!(replacement.replaced_tokens, 2);
    let replacement_key = key(&store, &replacement).await;
    let (new_grant, new_key_grant) = credential_grants(
        &store,
        &replacement.record.token_id,
        &replacement_key.issued.record.key_id,
    )
    .await;
    assert_eq!(new_grant, new_key_grant);
    assert_ne!(new_grant, old_grant);
    assert_eq!(
        credential_grants(
            &store,
            &first.record.token_id,
            &first_key.issued.record.key_id
        )
        .await,
        (old_grant.clone(), old_grant)
    );
    let old_refresh = first.refresh_token.as_deref().unwrap();
    assert_eq!(
        refusal(refresh(&store, Some(&key_registration()), old_refresh).await),
        ApplicationGrantRefusal::GrantInvalid
    );
    assert!(matches!(
        resolves(&store, &first.token).await,
        Err(ManagedStoreError::BrokerTokenRevoked)
    ));
    assert!(stored_key(&store, &first_key).await.revoked_at.is_some());
    let registration = key_registration();
    for token in [&first.token, &first_key.issued.key] {
        assert_eq!(
            status(&store, Some(&registration), token).await,
            ApplicationTokenStatus::Inactive
        );
    }
    for token in [&replacement.token, &replacement_key.issued.key] {
        assert!(matches!(
            status(&store, Some(&registration), token).await,
            ApplicationTokenStatus::Active { .. }
        ));
    }
    assert_eq!(
        store
            .pg_client()
            .await
            .query_one("SELECT COUNT(*) FROM main.application_grants", &[])
            .await
            .unwrap()
            .get::<_, i64>(0),
        1
    );
}

#[tokio::test]
async fn status_and_key_resolution_require_the_credentials_own_grant() {
    let (store, first) = key_fixture().await;
    let first_key = identity::tools_key(&store, &first).await;
    let registration = key_registration();
    for token in [&first.token, &first_key.issued.key] {
        assert!(matches!(
            status(&store, Some(&registration), token).await,
            ApplicationTokenStatus::Active { .. }
        ));
    }
    let resolve_key = async || {
        resolution(
            &store,
            Some(registration.clone()),
            &types(),
            &first_key.issued.key,
            Utc::now(),
        )
        .await
    };
    assert!(resolve_key().await.is_active());
    assert!(identity::lookup(&store, &first_key).await.is_ok());
    {
        // Simulate retained credential rows without revocation to exercise the
        // grant check separately from the normal transactional revocations.
        let conn = store.pg_client().await;
        conn.execute(
            "DELETE FROM application_grants WHERE access_id = $1",
            &[&first.access.access_id],
        )
        .await
        .unwrap();
        conn.execute(
            "INSERT INTO application_grants
             (grant_id, access_id, rotates, created_at, last_used_at, refresh_token_hash)
             VALUES ($1, $2, 0, $3, $3, $4)",
            &[
                &Uuid::new_v4().to_string(),
                &first.access.access_id,
                &first.access.connected_at,
                &hasher()
                    .hash(&generate_application_secret(REFRESH_TOKEN_PREFIX))
                    .unwrap(),
            ],
        )
        .await
        .unwrap();
    }
    assert!(only_access(&store, "alice").await.connected);
    assert!(
        resolves(&store, &first.token).await.is_ok(),
        "ordinary admission only checks the token"
    );
    assert_eq!(
        status(&store, Some(&registration), &first.token).await,
        ApplicationTokenStatus::Inactive
    );
    assert_eq!(
        reason(resolve_key().await),
        AccessKeyInactiveReason::Revoked
    );
    assert_eq!(
        status(&store, Some(&registration), &first_key.issued.key).await,
        ApplicationTokenStatus::Inactive
    );
    assert!(matches!(
        identity::lookup(&store, &first_key).await,
        Err(ManagedStoreError::AttestedIdentityDenied)
    ));
}

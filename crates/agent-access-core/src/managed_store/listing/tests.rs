use super::*;
use crate::postgresql::test_support::ManagedFixture;

async fn directory(store: &ManagedStore) -> (Vec<PrincipalRecord>, Vec<GroupRecord>) {
    query::BUSINESS_READS
        .scope(Default::default(), async {
            let principals = store.list_principals().await.unwrap();
            query::BUSINESS_READS.with(|trace| assert_eq!(trace.take().len(), 1));
            let groups = store.list_groups().await.unwrap();
            query::BUSINESS_READS.with(|trace| assert_eq!(trace.take().len(), 1));
            (principals, groups)
        })
        .await
}

async fn members(store: &ManagedStore, group_id: &str) -> Vec<GroupMemberRecord> {
    query::BUSINESS_READS
        .scope(Default::default(), async {
            let members = store.group_members(group_id).await.unwrap();
            // Two reads for the validated group, one for all member evidence.
            query::BUSINESS_READS.with(|trace| assert_eq!(trace.take().len(), 3));
            members
        })
        .await
}

fn issuance_environment() -> AgentTokenIssuanceEnvironment {
    let registry = ConfiguredExecutionContexts::from_config(Some(&crate::ExecutionContextConfig {
        allowed_values: vec!["a".into(), "z".into()],
        default_context: Some("a".into()),
    }))
    .unwrap();
    AgentTokenIssuanceEnvironment::new(AgentTokenIssuanceAuthority::Managed, registry)
}

async fn seed(store: &ManagedStore, count: usize) {
    store
        .pg_client()
        .await
        .batch_execute(&format!(
            "INSERT INTO principals
                (principal_id, kind, status, created_at, updated_at, created_by, agent_token_issuance)
             SELECT 'user-' || n, 'user', CASE WHEN n=2 THEN 'disabled' ELSE 'active' END,
                    '2020', '2020', 'tester', CASE WHEN n=1 THEN 'inherit' ELSE 'read_only' END
             FROM generate_series(1, {count}) n;
             INSERT INTO groups
                (group_id, status, created_at, updated_at, created_by, updated_by, agent_token_issuance)
             SELECT 'group-' || n, CASE WHEN n=1 THEN 'disabled' ELSE 'active' END,
                    '2020', '2020', 'tester', 'tester',
                    CASE WHEN n=1 THEN 'disabled' ELSE 'write_capable' END
             FROM generate_series(1, {count}) n;
             INSERT INTO principal_groups
             SELECT principal_id, 'group-1', '2020', 'tester' FROM principals;
             INSERT INTO principal_agent_token_issuance_contexts
             SELECT principal_id, context FROM principals CROSS JOIN (VALUES ('z'),('a')) c(context)
             WHERE principal_id <> 'user-1';
             INSERT INTO group_agent_token_issuance_contexts
             SELECT group_id, context FROM groups CROSS JOIN (VALUES ('z'),('a')) c(context)
             WHERE group_id <> 'group-1';
             INSERT INTO pending_microsoft_enrollments
                (enrollment_id, principal_id, tenant_id, match_email, revision,
                 created_at, updated_at, created_by, updated_by)
             SELECT '20000000-0000-4000-8000-' || lpad(substr(principal_id, 6), 12, '0'),
                    principal_id, '10000000-0000-4000-8000-000000000000', principal_id || '@example.com',
                    8, '2020-01-01T00:00:00Z', '2021-01-01T00:00:00Z', 'tester', 'editor'
             FROM principals WHERE principal_id <> 'user-1';"
        ))
        .await
        .unwrap();
}

#[tokio::test]
async fn directory_reads_are_bounded_and_preserve_sorted_children() {
    let store = ManagedFixture::new().await.store();
    assert_eq!(directory(&store).await, (Vec::new(), Vec::new()));
    seed(&store, 512).await;
    let (principals, groups) = directory(&store).await;
    assert_eq!((principals.len(), groups.len()), (512, 512));
    assert!(
        principals
            .windows(2)
            .all(|p| p[0].principal_id < p[1].principal_id)
    );
    assert!(groups.windows(2).all(|g| g[0].group_id < g[1].group_id));
    assert_eq!(groups[0].member_count, 512);
    assert_eq!(groups[1].member_count, 0);
    let all = members(&store, "group-1").await;
    assert!(
        all.iter()
            .map(|m| &m.principal_id)
            .eq(principals.iter().map(|p| &p.principal_id))
    );
    assert!(members(&store, "group-2").await.is_empty());
    assert!(principals[0].microsoft_enrollment.is_none());
    assert_eq!(
        principals[1]
            .microsoft_enrollment
            .as_ref()
            .unwrap()
            .revision,
        8
    );
    for index in [0, 1, 256, 511] {
        let p = &principals[index];
        assert_eq!(p, &store.principal(&p.principal_id).await.unwrap());
        let g = &groups[index];
        assert_eq!(g, &store.group(&g.group_id).await.unwrap());
    }
}

#[tokio::test]
async fn enrollment_validation_batches_owners_and_still_requires_the_right_tenant() {
    let store = ManagedFixture::new().await.store();
    seed(&store, 512).await;
    let pg = store.pg_client().await;
    pg.batch_execute(
        "INSERT INTO oidc_provider_state
            (provider_id, tenant_id, client_id, enabled, config_generation, config_fingerprint, updated_at)
         VALUES ('microsoft', '10000000-0000-4000-8000-000000000000',
                 '30000000-0000-4000-8000-000000000000', 1, 1, 'fixture', '2020-01-01T00:00:00Z');"
    ).await.unwrap();
    let tx = store.begin(Class::Snapshot).await.unwrap();
    let result = query::BUSINESS_READS
        .scope(Default::default(), async {
            let result = microsoft_enrollments::check_rows(&tx).await;
            query::BUSINESS_READS.with(|trace| assert_eq!(trace.take().len(), 2));
            result
        })
        .await;
    tx.finish(result).await.unwrap();
    pg.batch_execute(
        "UPDATE oidc_provider_state SET tenant_id='40000000-0000-4000-8000-000000000000'",
    )
    .await
    .unwrap();
    let tx = store.begin(Class::Snapshot).await.unwrap();
    let result = microsoft_enrollments::check_rows(&tx).await;
    assert!(matches!(
        tx.finish(result).await,
        Err(ManagedStoreError::SchemaInvalid(_))
    ));
}

#[tokio::test]
async fn inherited_policy_and_context_validation_batch_all_owners() {
    let store = ManagedFixture::new().await.store();
    seed(&store, 512).await;
    store
        .pg_client()
        .await
        .batch_execute(
            "INSERT INTO principal_groups
         SELECT 'user-1', group_id, '2020', 'tester' FROM groups WHERE group_id <> 'group-1';",
        )
        .await
        .unwrap();
    let principal = store.principal("user-1").await.unwrap();
    let tx = store.begin(Class::Snapshot).await.unwrap();
    let policy = query::BUSINESS_READS
        .scope(Default::default(), async {
            agent_token_issuance::validate_context_rows(&tx).await?;
            query::BUSINESS_READS.with(|trace| assert_eq!(trace.take().len(), 2));
            let policy = agent_token_issuance::policy_at_conn(
                false,
                &tx,
                &principal,
                &issuance_environment(),
                &normalized_now_string(),
            )
            .await;
            query::BUSINESS_READS.with(|trace| assert_eq!(trace.take().len(), 1));
            policy
        })
        .await;
    let policy = tx.finish(policy).await.unwrap();
    assert_eq!(policy.contexts.len(), 2);
    for context in policy.contexts {
        assert_eq!(context.mode, AgentTokenIssuanceMode::WriteCapable);
        assert_eq!(context.group_ids, principal.groups[1..]);
    }
}

#[tokio::test]
async fn lists_reject_invalid_stored_contexts_like_point_reads() {
    let store = ManagedFixture::new().await.store();
    seed(&store, 2).await;
    store
        .pg_client()
        .await
        .batch_execute(
            "DELETE FROM principal_agent_token_issuance_contexts;
         INSERT INTO group_agent_token_issuance_contexts VALUES ('group-1', 'a');",
        )
        .await
        .unwrap();
    let tx = store.begin(Class::Snapshot).await.unwrap();
    let validation = agent_token_issuance::validate_context_rows(&tx).await;
    for error in [
        tx.finish(validation).await.unwrap_err(),
        store.list_principals().await.unwrap_err(),
        store.principal("user-2").await.unwrap_err(),
        store.list_groups().await.unwrap_err(),
        store.group("group-1").await.unwrap_err(),
    ] {
        assert!(matches!(error, ManagedStoreError::SchemaInvalid(_)));
    }
}

#[tokio::test]
async fn list_and_lookup_validate_the_same_login_statuses_without_loading_credentials() {
    let store = ManagedFixture::new().await.store();
    seed(&store, 2).await;
    let pg = store.pg_client().await;
    pg.batch_execute(
        "INSERT INTO principal_login_methods
            (login_method_id, principal_id, method, status, password_hash_phc,
             created_at, updated_at, created_by, updated_by)
         VALUES ('local', 'user-2', 'local_password', 'disabled', 'unused',
                 '2020', '2020', 'tester', 'tester');",
    )
    .await
    .unwrap();
    let (principals, _) = directory(&store).await;
    assert_eq!(principals[1], store.principal("user-2").await.unwrap());
    assert_eq!(
        principals[1].sign_in_methods.local_password,
        SignInMethodStatus::Disabled
    );
    assert!(principals[1].microsoft_enrollment.is_some());
    pg.batch_execute("UPDATE principal_login_methods SET status='locked'")
        .await
        .unwrap();
    for error in [
        store.list_principals().await.unwrap_err(),
        store.principal("user-2").await.unwrap_err(),
    ] {
        assert!(matches!(error, ManagedStoreError::SchemaInvalid(_)));
    }
}

#[tokio::test]
async fn membership_matches_point_reads_through_directory_and_expiry_changes() {
    let mut store = ManagedFixture::new().await.store();
    seed(&store, 7).await;
    let pg = store.pg_client().await;
    pg.batch_execute(
        "DELETE FROM pending_microsoft_enrollments WHERE principal_id IN ('user-2','user-3');
         INSERT INTO principal_login_methods
            (login_method_id, principal_id, method, external_provider, external_subject, status,
             created_at, updated_at, created_by, updated_by)
         SELECT principal_id, principal_id, 'oidc', 'microsoft', principal_id,
                CASE WHEN principal_id='user-3' THEN 'disabled' ELSE 'active' END,
                '2020', '2020', 'tester', 'tester'
         FROM principals WHERE principal_id IN ('user-1', 'user-2', 'user-3');
         INSERT INTO oidc_provider_state
            (provider_id, tenant_id, client_id, enabled, config_generation, config_fingerprint,
             external_membership_ttl_s, updated_at)
         VALUES ('microsoft', repeat('t',36), repeat('c',36), 1, 1, 'fixture', 900, '2020');
         INSERT INTO oidc_membership_refresh_state
            (login_method_id, observed_at, evidence_at, valid_until, updated_at)
         SELECT login_method_id, '2020', '2020', '2999', '2020' FROM principal_login_methods;
         INSERT INTO external_group_bindings
            (binding_id, external_group_id, group_id, status, created_at, updated_at, created_by, updated_by)
         SELECT 'binding-' || n, lpad(n::text, 36, '0'), 'group-' || CASE WHEN n=8 THEN 2 ELSE n END,
                CASE WHEN n=7 THEN 'disabled' ELSE 'active' END, '2020', '2020', 'tester', 'tester'
         FROM generate_series(1,8) n;
         INSERT INTO external_principal_groups
            (login_method_id, binding_id, observed_at, evidence_at, valid_until, updated_at,
             directory_confirmed, transition_until)
         SELECT login_method_id, binding_id, '2020', '2020',
                CASE WHEN binding_id='binding-3' THEN '2021' ELSE '2999' END, '2020',
                CASE WHEN binding_id='binding-4' THEN 1 ELSE 0 END,
                CASE WHEN binding_id='binding-5' THEN '2999' WHEN binding_id='binding-6' THEN '2021' END
         FROM principal_login_methods CROSS JOIN external_group_bindings;
         UPDATE principal_groups SET created_at='2019' WHERE principal_id='user-1';"
    ).await.unwrap();

    for (applied, enabled, expected) in [
        (false, false, vec!["group-1", "group-2", "group-5"]),
        (true, false, vec!["group-1", "group-5"]),
        (true, true, vec!["group-1", "group-4", "group-5"]),
    ] {
        store.microsoft_directory = enabled;
        pg.execute(
            "UPDATE oidc_provider_state SET directory_applied=$1",
            &[&i64::from(applied)],
        )
        .await
        .unwrap();
        let (principals, groups) = directory(&store).await;
        assert_eq!(principals[0].groups, expected);
        assert_eq!(principals[1].groups, expected);
        assert_eq!(principals[2].groups, ["group-1"]);
        let issuance = store
            .agent_token_issuance_policy("user-1", &issuance_environment())
            .await
            .unwrap();
        assert_eq!(issuance.contexts.len(), 2);
        for context in issuance.contexts {
            assert_eq!(context.group_ids, expected[1..]);
        }
        for p in principals {
            assert_eq!(p, store.principal(&p.principal_id).await.unwrap());
        }
        for g in groups {
            assert_eq!(g, store.group(&g.group_id).await.unwrap());
            let members = members(&store, &g.group_id).await;
            assert_eq!(members.len() as u64, g.member_count);
            for member in members {
                let evidence = store
                    .effective_membership_at(&member.principal_id, &normalized_now_string())
                    .await
                    .unwrap();
                let detail = evidence
                    .details
                    .into_iter()
                    .find(|d| d.group_id == g.group_id)
                    .unwrap();
                if detail.source == "local_and_microsoft" && member.principal_id == "user-1" {
                    assert_eq!(member.created_at.as_deref(), Some("2019"));
                    assert_eq!(member.created_by.as_deref(), Some("oidc-microsoft"));
                }
                assert_eq!(member.membership, Some(detail));
            }
        }
    }
}

#[tokio::test]
async fn broker_token_resolution_reads_membership_once_and_keeps_policy_groups_distinct() {
    let (_temp, store) = identity_test_store().await;
    let hasher = broker_token_hasher_for_test(9);
    let provider = enrollment_fixture(&store).await;
    let login = enrollment_succeeded(
        store
            .complete_oidc_login(
                &hasher,
                test_oidc_completion_request(
                    1,
                    provider.config_generation,
                    TEST_OIDC_USER,
                    "alice",
                    &[TEST_EXTERNAL_GROUP_A],
                    &normalized_now_string(),
                ),
            )
            .await
            .unwrap(),
        true,
    );
    create_test_group(&store, "local").await;
    store.add_group("alice", "local", "admin").await.unwrap();
    let mut patch = enrollment_group_patch("local", None);
    patch.status = Some("disabled".into());
    store
        .patch_group(patch, &test_execution_contexts())
        .await
        .unwrap();

    let resolve = async || {
        store
            .resolve_broker_token(&hasher, &login.session.token)
            .await
            .unwrap()
    };
    let identity = query::BUSINESS_READS
        .scope(std::cell::RefCell::default(), async {
            let identity = resolve().await;
            // One locking read, then exactly one post-wait statement for
            // both group lists, the renewal hint and the guarded usage update.
            query::BUSINESS_READS.with(|trace| {
                let queries = trace.borrow();
                assert!(queries[0].ends_with("FOR UPDATE OF t"));
                assert_eq!(queries.len(), 2, "unexpected business reads: {queries:#?}");
                assert!(queries[1].contains("UPDATE broker_tokens"));
                assert!(queries[1].contains("lease_until>clock_timestamp()"));
            });
            identity
        })
        .await;
    assert_eq!(identity.groups, ["local", "mapped"]);
    assert_eq!(identity.policy_groups, ["mapped"]);

    // An agent token issued to this same Microsoft account is preloaded.
    // The browser session keeps using the live path.
    let agent = access_token(&store, "alice", BrokerTokenClass::AgentInvoke)
        .await
        .unwrap();
    store.refresh_request_snapshot().await.unwrap();
    let (result, reads) =
        count_token_reads(store.resolve_broker_token_for_request(&hasher, &agent.token)).await;
    let (from_view, admission) = result.unwrap();
    assert_eq!(reads, 0);
    assert!(admission.unwrap().membership_until.is_some());
    assert_eq!(from_view.groups, identity.groups);
    assert_eq!(from_view.policy_groups, identity.policy_groups);
    assert_eq!(from_view.membership_renewal, identity.membership_renewal);
    let (session, reads) =
        count_token_reads(store.resolve_broker_token_for_request(&hasher, &login.session.token))
            .await;
    assert!(session.unwrap().1.is_none());
    assert_eq!(reads, 2);

    // A new check must drop expired evidence from both lists.
    store
        .pg_client()
        .await
        .batch_execute(
            "UPDATE external_principal_groups SET observed_at='2000-01-01T00:00:00Z',
             evidence_at='2000-01-01T00:00:00Z', valid_until='2000-01-01T01:00:00Z'",
        )
        .await
        .unwrap();
    let identity = resolve().await;
    assert_eq!(identity.groups, ["local"]);
    assert!(identity.policy_groups.is_empty());
}

/// Wait for a real advisory-lock contender on this isolated cluster. Poll
/// through the blocker so the lock holder's PID cannot be reused.
pub(super) async fn wait_for_contender(tx: &Session) {
    tokio::time::timeout(StdDuration::from_secs(3), async {
        loop {
            let waiting = tx
                .fetch_one(
                    "SELECT EXISTS(SELECT 1 FROM pg_locks l
               WHERE l.locktype='advisory' AND NOT l.granted
                 AND pg_backend_pid()=ANY(pg_blocking_pids(l.pid)))",
                    bind![],
                    |row| row.get::<bool>(0),
                )
                .await
                .unwrap();
            if waiting {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("competing writer never reached the guard");
}

async fn commit_after_contender(tx: Session) {
    wait_for_contender(&tx).await;
    tx.commit().await.unwrap();
}

async fn resolve_behind_token_writer(
    change: &str,
) -> Result<BrokerTokenIdentity, ManagedStoreError> {
    let (_temp, store) = identity_test_store().await;
    create_alice(&store).await;
    create_test_group(&store, "local").await;
    store.add_group("alice", "local", "admin").await.unwrap();
    let issued = access_token(&store, "alice", BrokerTokenClass::AgentInvoke)
        .await
        .unwrap();

    // Simulate a second store during reload. Commit only once the resolver
    // reaches the write lock, without relying on a scheduling delay.
    let tx = store.test_writer().await;
    assert_eq!(tx.execute(change, bind![]).await.unwrap(), 1);
    let lookup = async {
        let result = store
            .resolve_broker_token(&broker_token_hasher_for_test(9), &issued.token)
            .await;
        let record = store.broker_token(&issued.record.token_id).await.unwrap();
        assert_eq!(record.last_used_at.is_some(), result.is_ok());
        result
    };
    tokio::join!(lookup, commit_after_contender(tx)).0
}

#[tokio::test]
async fn broker_token_resolution_sees_membership_removed_while_waiting_for_the_writer() {
    let identity =
        resolve_behind_token_writer("DELETE FROM principal_groups WHERE principal_id = 'alice'")
            .await
            .unwrap();
    assert!(identity.groups.is_empty());
    assert!(identity.policy_groups.is_empty());
}

#[tokio::test]
async fn broker_token_resolution_checks_revocation_and_expiry_after_waiting_for_the_writer() {
    assert!(matches!(
        resolve_behind_token_writer(
            "UPDATE broker_tokens SET revoked_at=created_at, revoked_by='alice'"
        )
        .await,
        Err(ManagedStoreError::BrokerTokenRevoked)
    ));
    assert!(matches!(
        resolve_behind_token_writer("UPDATE broker_tokens SET expires_at='2000-01-01T00:00:00Z'")
            .await,
        Err(ManagedStoreError::BrokerTokenExpired)
    ));
}

#[tokio::test]
async fn broker_token_resolution_does_not_record_use_when_the_renewal_read_fails() {
    let (_temp, store) = identity_test_store().await;
    create_alice(&store).await;
    let issued = access_token(&store, "alice", BrokerTokenClass::AgentInvoke)
        .await
        .unwrap();
    store
        .pg_client()
        .await
        .batch_execute("ALTER TABLE oidc_membership_renewals RENAME TO missing_renewals")
        .await
        .unwrap();
    assert!(matches!(
        store
            .resolve_broker_token(&broker_token_hasher_for_test(9), &issued.token)
            .await,
        Err(ManagedStoreError::StorageFailure)
    ));
    assert!(
        store
            .broker_token(&issued.record.token_id)
            .await
            .unwrap()
            .last_used_at
            .is_none()
    );
}

#[tokio::test]
async fn broker_token_resolution_requires_a_successful_commit() {
    let (_temp, store) = identity_test_store().await;
    create_alice(&store).await;
    let issued = access_token(&store, "alice", BrokerTokenClass::AgentInvoke)
        .await
        .unwrap();
    let resolve = async || {
        store
            .resolve_broker_token(&broker_token_hasher_for_test(9), &issued.token)
            .await
    };
    let last_use = async || {
        store
            .broker_token(&issued.record.token_id)
            .await
            .unwrap()
            .last_used_at
    };

    let client = store.pg_client().await;
    client
        .batch_execute(
            "CREATE FUNCTION main.reject_usage() RETURNS trigger LANGUAGE plpgsql AS
        $$BEGIN RAISE EXCEPTION 'test rejected use' USING ERRCODE='23514'; END$$;
        CREATE CONSTRAINT TRIGGER reject_at_commit AFTER UPDATE ON broker_tokens
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION main.reject_usage()",
        )
        .await
        .unwrap();
    assert!(matches!(
        resolve().await,
        Err(ManagedStoreError::StorageFailure)
    ));
    assert!(last_use().await.is_none());
    client
        .batch_execute("DROP TRIGGER reject_at_commit ON broker_tokens")
        .await
        .unwrap();
    resolve().await.unwrap();
    assert!(last_use().await.is_some());
}

#[tokio::test]
async fn broker_token_resolution_rejects_invalid_stored_principal_access() {
    let (_temp, store) = identity_test_store().await;
    access_principal(&store, "svc", "service_account", PrincipalRole::User, None)
        .await
        .unwrap();
    let issued = access_token(&store, "svc", BrokerTokenClass::AgentInvoke)
        .await
        .unwrap();
    let conn = store.pg_client().await;
    // Multi-column checks have server-generated names. Remove precisely the
    // kind/role and self-service checks for this corruption test.
    let checks=conn.query(
        "SELECT quote_ident(conname) FROM pg_constraint
         WHERE conrelid='main.principals'::regclass AND contype='c'
         AND (SELECT attnum FROM pg_attribute WHERE attrelid=conrelid AND attname='kind') = ANY(conkey)",
        &[]).await.unwrap();
    assert_eq!(checks.len(), 3);
    for check in checks {
        conn.batch_execute(&format!(
            "ALTER TABLE principals DROP CONSTRAINT {}",
            check.get::<_, String>(0)
        ))
        .await
        .unwrap();
    }
    for (kind, role, self_service) in [
        ("unknown", "user", 0),
        ("service_account", "unknown", 0),
        ("service_account", "admin", 0),
        ("service_account", "user", 1),
        ("system", "user", 2),
    ] {
        conn.execute("UPDATE principals SET kind=$1, role=$2, self_service_enabled=$3 WHERE principal_id='svc'",
            &[&kind,&role,&i64::from(self_service)]).await.unwrap();
        assert!(
            matches!(
                store
                    .resolve_broker_token(&broker_token_hasher_for_test(9), &issued.token)
                    .await,
                Err(ManagedStoreError::SchemaInvalid(_))
            ),
            "kind={kind}, role={role}, self_service_enabled={self_service}"
        );
    }
    assert!(
        store
            .broker_token(&issued.record.token_id)
            .await
            .unwrap()
            .last_used_at
            .is_none()
    );
}

#[tokio::test]
async fn broker_token_resolution_checks_current_account_access_before_reading_membership() {
    let (_temp, store) = identity_test_store().await;
    access_principal(&store, "alice", "user", PrincipalRole::Auditor, Some(false))
        .await
        .unwrap();
    let issued = access_token(&store, "alice", BrokerTokenClass::Admin)
        .await
        .unwrap();
    let resolve = async || {
        store
            .resolve_broker_token(&broker_token_hasher_for_test(9), &issued.token)
            .await
    };
    let identity = resolve().await.unwrap();
    assert_eq!(identity.role, PrincipalRole::Auditor);
    assert!(!identity.self_service_enabled);
    let last_use = async || {
        store
            .broker_token(&issued.record.token_id)
            .await
            .unwrap()
            .last_used_at
    };
    let original = last_use().await.unwrap();

    // Leave the token in place to exercise class checks independently of
    // administrative changes that would normally revoke it.
    let client = store.pg_client().await;
    client
        .batch_execute(
            "UPDATE principals SET role='user' WHERE principal_id='alice';
        ALTER TABLE principal_groups RENAME TO missing_groups",
        )
        .await
        .unwrap();
    assert!(matches!(
        resolve().await,
        Err(ManagedStoreError::BrokerTokenClassDenied)
    ));
    client
        .batch_execute("UPDATE principals SET status='disabled' WHERE principal_id='alice'")
        .await
        .unwrap();
    assert!(matches!(
        resolve().await,
        Err(ManagedStoreError::PrincipalDisabled)
    ));
    assert_eq!(last_use().await, Some(original));
}

async fn count_token_reads<T>(operation: impl Future<Output = T>) -> (T, usize) {
    query::BUSINESS_READS
        .scope(std::cell::RefCell::default(), async {
            let result = operation.await;
            let reads = query::BUSINESS_READS.with(|reads| reads.borrow().len());
            (result, reads)
        })
        .await
}

#[tokio::test]
async fn broker_token_request_snapshot_first_use_and_recheck_match_live_authority_without_reads() {
    let (_temp, store) = identity_test_store().await;
    access_principal(&store, "alice", "user", PrincipalRole::Auditor, Some(false))
        .await
        .unwrap();
    access_principal(&store, "job", "service_account", PrincipalRole::User, None)
        .await
        .unwrap();
    for group in ["third", "second", "first"] {
        create_test_group(&store, group).await;
        store.add_group("alice", group, "admin").await.unwrap();
    }
    let mut patch = enrollment_group_patch("second", None);
    patch.status = Some("disabled".into());
    store
        .patch_group(patch, &test_execution_contexts())
        .await
        .unwrap();
    let hasher = broker_token_hasher_for_test(9);
    let limited = store
        .issue_broker_token(
            &hasher,
            BrokerTokenIssueRequest {
                principal_id: "alice".into(),
                name: "limited".into(),
                token_class: BrokerTokenClass::AgentInvoke,
                scopes: json!({"readOnly":true,"allowedExecutionContexts":["default"],
                                "allowedServices":["jira"]}),
                expires_at: None,
                created_by: "admin".into(),
            },
        )
        .await
        .unwrap();
    let other = access_token(&store, "alice", BrokerTokenClass::AgentInvoke)
        .await
        .unwrap();
    let job = access_token(&store, "job", BrokerTokenClass::AgentInvoke)
        .await
        .unwrap();
    store.refresh_request_snapshot().await.unwrap();
    for issued in [&limited, &other, &job] {
        let (resolved, reads) =
            count_token_reads(store.resolve_broker_token_for_request(&hasher, &issued.token)).await;
        let (identity, hash) = resolved.unwrap();
        assert_eq!(reads, 0);
        let hash = hash.unwrap().hash;
        assert!(hash == issued.record.token_hash);
        assert_eq!(identity.scopes, issued.record.scopes);
        assert!(store.snapshot_token_matches(&hash, &identity));
        let mut changed = identity.clone();
        changed.policy_groups.push("unexpected".into());
        assert!(!store.snapshot_token_matches(&hash, &changed));
        let (checked, reads) = count_token_reads(store.recheck_broker_token(&hash)).await;
        assert_eq!(reads, 0);
        let (confirmed, checked_at) = checked.unwrap();
        assert_eq!(confirmed, identity);
        assert!(checked_at.is_some());
        let (live, reads) =
            count_token_reads(store.resolve_broker_token(&hasher, &issued.token)).await;
        assert_eq!(reads, 2);
        assert_eq!(live.unwrap(), identity);
        if identity.principal_id == "alice" {
            assert_eq!(identity.groups, ["first", "second", "third"]);
            assert_eq!(identity.policy_groups, ["first", "third"]);
            assert_eq!(identity.role, PrincipalRole::Auditor);
        }
    }

    store
        .pause_broker_token(&limited.record.token_id, "admin")
        .await
        .unwrap();
    let (paused, reads) =
        count_token_reads(store.recheck_broker_token(&limited.record.token_hash)).await;
    assert!(matches!(paused, Err(ManagedStoreError::BrokerTokenPaused)));
    assert_eq!(reads, 1);
    let (clean, reads) =
        count_token_reads(store.recheck_broker_token(&other.record.token_hash)).await;
    assert!(clean.unwrap().1.is_some());
    assert_eq!(reads, 0);
    store
        .resume_broker_token(&limited.record.token_id, "admin")
        .await
        .unwrap();
    let (_, proof) = store
        .resolve_broker_token_for_request(&hasher, &limited.token)
        .await
        .unwrap();
    assert!(
        proof.is_none(),
        "resume must wait for a fresh complete snapshot"
    );
    store.refresh_request_snapshot().await.unwrap();
    assert!(
        store
            .recheck_broker_token(&limited.record.token_hash)
            .await
            .unwrap()
            .1
            .is_some()
    );
    store
        .revoke_broker_token(&limited.record.token_id, "admin")
        .await
        .unwrap();
    assert!(matches!(
        store.recheck_broker_token(&limited.record.token_hash).await,
        Err(ManagedStoreError::BrokerTokenRevoked)
    ));
    store.remove_group("alice", "first").await.unwrap();
    let (changed, local) = store
        .recheck_broker_token(&other.record.token_hash)
        .await
        .unwrap();
    assert!(local.is_none());
    assert_eq!(changed.policy_groups, ["third"]);
}

#[tokio::test]
async fn broker_token_request_snapshot_misses_keep_live_checks_and_never_mint_proofs() {
    let (_temp, store) = identity_test_store().await;
    let hasher = broker_token_hasher_for_test(9);
    access_principal(&store, "alice", "user", PrincipalRole::Admin, None)
        .await
        .unwrap();
    let admin = access_token(&store, "alice", BrokerTokenClass::Admin)
        .await
        .unwrap();
    let management = access_token(&store, "alice", BrokerTokenClass::UserManage)
        .await
        .unwrap();
    let application = access_token(&store, "alice", BrokerTokenClass::AgentInvoke)
        .await
        .unwrap();
    let expired = access_token(&store, "alice", BrokerTokenClass::AgentInvoke)
        .await
        .unwrap();
    let reserved = access_token(&store, "alice", BrokerTokenClass::AgentInvoke)
        .await
        .unwrap();
    let client = store.pg_client().await;
    client
        .execute(
            "UPDATE main.broker_tokens SET application_access_id='app' WHERE token_id=$1",
            &[&application.record.token_id],
        )
        .await
        .unwrap();
    client
        .execute(
            "UPDATE main.broker_tokens SET expires_at='2000-01-01T00:00:00Z' WHERE token_id=$1",
            &[&expired.record.token_id],
        )
        .await
        .unwrap();
    let key = "aab_ak_reserved";
    client
        .execute(
            "UPDATE main.broker_tokens SET token_hash=$1 WHERE token_id=$2",
            &[&hasher.hash(key).unwrap(), &reserved.record.token_id],
        )
        .await
        .unwrap();
    store.refresh_request_snapshot().await.unwrap();
    let (resolved, reads) =
        count_token_reads(store.resolve_broker_token_for_request(&hasher, &application.token))
            .await;
    let (identity, proof) = resolved.unwrap();
    assert!(proof.is_some());
    assert_eq!(reads, 0);
    assert_eq!(identity.token_id, application.record.token_id);
    assert_eq!(identity.scopes, application.record.scopes);
    for token in [admin, management] {
        let (resolved, reads) =
            count_token_reads(store.resolve_broker_token_for_request(&hasher, &token.token)).await;
        let (identity, proof) = resolved.unwrap();
        assert_eq!(identity.token_id, token.record.token_id);
        assert!(proof.is_none());
        assert_eq!(reads, 2);
    }
    let (expired, reads) =
        count_token_reads(store.resolve_broker_token_for_request(&hasher, &expired.token)).await;
    assert!(matches!(
        expired,
        Err(ManagedStoreError::BrokerTokenExpired)
    ));
    assert_eq!(reads, 1);
    let (unknown, reads) =
        count_token_reads(store.resolve_broker_token_for_request(&hasher, "aab_unknown")).await;
    assert!(matches!(
        unknown,
        Err(ManagedStoreError::BrokerTokenNotFound)
    ));
    assert_eq!(reads, 1);
    let (reserved, reads) =
        count_token_reads(store.resolve_broker_token_for_request(&hasher, key)).await;
    assert!(matches!(
        reserved,
        Err(ManagedStoreError::BrokerTokenNotFound)
    ));
    assert_eq!(reads, 0);
}

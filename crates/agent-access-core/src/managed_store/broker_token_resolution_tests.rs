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

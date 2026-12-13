#[test]
fn broker_token_resolution_reads_membership_once_and_keeps_policy_groups_distinct() {
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    use std::cell::Cell;

    let (_temp, store) = identity_test_store();
    let hasher = broker_token_hasher_for_test(9);
    let provider = enrollment_fixture(&store);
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
            .unwrap(),
        true,
    );
    create_test_group(&store, "local");
    store.add_group("alice", "local", "admin").unwrap();
    let mut patch = enrollment_group_patch("local", None);
    patch.status = Some("disabled".into());
    store
        .patch_group(patch, &test_execution_contexts())
        .unwrap();

    // Count statements on this connection only. The token, principal, local and
    // Microsoft memberships, and renewal hint each need at most one read.
    thread_local! { static READS: Cell<usize> = const { Cell::new(0) }; }
    store
        .connection
        .lock()
        .unwrap()
        .trace_v2(
            TraceEventCodes::SQLITE_TRACE_STMT,
            Some(|event: TraceEvent<'_>| {
                if let TraceEvent::Stmt(_, sql) = event
                    && sql.trim_start().starts_with("SELECT")
                {
                    READS.set(READS.get() + 1);
                }
            }),
        )
        .unwrap();
    let resolve = || {
        store
            .resolve_broker_token(&hasher, &login.session.token)
            .unwrap()
    };
    let identity = resolve();
    store
        .connection
        .lock()
        .unwrap()
        .trace_v2(TraceEventCodes::empty(), None::<fn(TraceEvent<'_>)>)
        .unwrap();
    assert_eq!(identity.groups, ["local", "mapped"]);
    assert_eq!(identity.policy_groups, ["mapped"]);
    let reads = READS.get();
    assert!(
        (1..=5).contains(&reads),
        "expected at most five reads, got {reads}"
    );

    // A new check must drop expired evidence from both lists.
    store
        .connection
        .lock()
        .unwrap()
        .execute_batch(
            "UPDATE external_principal_groups SET observed_at='2000-01-01T00:00:00Z',
             evidence_at='2000-01-01T00:00:00Z', valid_until='2000-01-01T01:00:00Z'",
        )
        .unwrap();
    let identity = resolve();
    assert_eq!(identity.groups, ["local"]);
    assert!(identity.policy_groups.is_empty());
}

fn resolve_behind_token_writer(change: &str) -> Result<BrokerTokenIdentity, ManagedStoreError> {
    use std::cell::RefCell;
    use std::sync::mpsc::{Receiver, Sender, channel};

    let (_temp, store) = identity_test_store();
    create_alice(&store);
    create_test_group(&store, "local");
    store.add_group("alice", "local", "admin").unwrap();
    let issued = access_token(&store, "alice", BrokerTokenClass::AgentInvoke).unwrap();

    // Simulate a second store during reload. Commit only once the resolver
    // reaches the write lock, without relying on a scheduling delay.
    let mut writer = Connection::open(store.path()).unwrap();
    let tx = writer.transaction().unwrap();
    assert_eq!(tx.execute(change, []).unwrap(), 1);
    let (blocked, ready) = channel();
    let (resume, released) = channel();
    let lookup = thread::spawn(move || {
        thread_local! {
            static WAIT: RefCell<Option<(Sender<()>, Receiver<()>)>> = const { RefCell::new(None) };
        }
        WAIT.with(|slot| *slot.borrow_mut() = Some((blocked, released)));
        store
            .connection
            .lock()
            .unwrap()
            .busy_handler(Some(|_| {
                WAIT.with(|slot| {
                    let Some((blocked, released)) = slot.borrow_mut().take() else {
                        return false;
                    };
                    blocked.send(()).is_ok() && released.recv().is_ok()
                })
            }))
            .unwrap();
        let result = store.resolve_broker_token(&broker_token_hasher_for_test(9), &issued.token);
        let record = store.broker_token(&issued.record.token_id).unwrap();
        assert_eq!(record.last_used_at.is_some(), result.is_ok());
        result
    });
    ready.recv_timeout(StdDuration::from_secs(10)).unwrap();
    tx.commit().unwrap();
    resume.send(()).unwrap();
    lookup.join().unwrap()
}

#[test]
fn broker_token_resolution_sees_membership_removed_while_waiting_for_the_writer() {
    let identity =
        resolve_behind_token_writer("DELETE FROM principal_groups WHERE principal_id = 'alice'")
            .unwrap();
    assert!(identity.groups.is_empty());
    assert!(identity.policy_groups.is_empty());
}

#[test]
fn broker_token_resolution_checks_revocation_and_expiry_after_waiting_for_the_writer() {
    assert!(matches!(
        resolve_behind_token_writer(
            "UPDATE broker_tokens SET revoked_at=created_at, revoked_by='alice'"
        ),
        Err(ManagedStoreError::BrokerTokenRevoked)
    ));
    assert!(matches!(
        resolve_behind_token_writer("UPDATE broker_tokens SET expires_at='2000-01-01T00:00:00Z'"),
        Err(ManagedStoreError::BrokerTokenExpired)
    ));
}

#[test]
fn broker_token_resolution_does_not_record_use_when_the_renewal_read_fails() {
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};

    let (_temp, store) = identity_test_store();
    create_alice(&store);
    let issued = access_token(&store, "alice", BrokerTokenClass::AgentInvoke).unwrap();
    store
        .connection
        .lock()
        .unwrap()
        .authorizer(Some(|ctx: AuthContext<'_>| match ctx.action {
            AuthAction::Read {
                table_name: "oidc_membership_renewals",
                ..
            } => Authorization::Deny,
            _ => Authorization::Allow,
        }))
        .unwrap();
    assert!(matches!(
        store.resolve_broker_token(&broker_token_hasher_for_test(9), &issued.token),
        Err(ManagedStoreError::Unavailable(_))
    ));
    assert!(
        store
            .broker_token(&issued.record.token_id)
            .unwrap()
            .last_used_at
            .is_none()
    );
}

#[test]
fn broker_token_resolution_requires_a_successful_commit() {
    let (_temp, store) = identity_test_store();
    create_alice(&store);
    let issued = access_token(&store, "alice", BrokerTokenClass::AgentInvoke).unwrap();
    let resolve = || store.resolve_broker_token(&broker_token_hasher_for_test(9), &issued.token);
    let last_use = || {
        store
            .broker_token(&issued.record.token_id)
            .unwrap()
            .last_used_at
    };

    store
        .connection
        .lock()
        .unwrap()
        .commit_hook(Some(|| true))
        .unwrap();
    assert!(matches!(resolve(), Err(ManagedStoreError::Unavailable(_))));
    assert!(last_use().is_none());

    store
        .connection
        .lock()
        .unwrap()
        .commit_hook(None::<fn() -> bool>)
        .unwrap();
    resolve().unwrap();
    assert!(last_use().is_some());
}

#[test]
fn broker_token_resolution_rejects_invalid_stored_principal_access() {
    let (_temp, store) = identity_test_store();
    access_principal(&store, "svc", "service_account", PrincipalRole::User, None).unwrap();
    let issued = access_token(&store, "svc", BrokerTokenClass::AgentInvoke).unwrap();
    for (kind, role, self_service) in [
        ("unknown", "user", 0),
        ("service_account", "unknown", 0),
        ("service_account", "admin", 0),
        ("service_account", "user", 1),
        ("system", "user", 2),
    ] {
        {
            let conn = store.connection.lock().unwrap();
            conn.pragma_update(None, "ignore_check_constraints", true)
                .unwrap();
            conn.execute(
                "UPDATE principals SET kind=?1, role=?2, self_service_enabled=?3 WHERE principal_id='svc'",
                params![kind, role, self_service],
            )
            .unwrap();
            conn.pragma_update(None, "ignore_check_constraints", false)
                .unwrap();
        }
        assert!(
            matches!(
                store.resolve_broker_token(&broker_token_hasher_for_test(9), &issued.token),
                Err(ManagedStoreError::SchemaInvalid(_))
            ),
            "kind={kind}, role={role}, self_service_enabled={self_service}"
        );
    }
    assert!(
        store
            .broker_token(&issued.record.token_id)
            .unwrap()
            .last_used_at
            .is_none()
    );
}

#[test]
fn broker_token_resolution_checks_current_account_access_before_reading_membership() {
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};

    let (_temp, store) = identity_test_store();
    access_principal(&store, "alice", "user", PrincipalRole::Auditor, Some(false)).unwrap();
    let issued = access_token(&store, "alice", BrokerTokenClass::Admin).unwrap();
    let resolve = || store.resolve_broker_token(&broker_token_hasher_for_test(9), &issued.token);
    let identity = resolve().unwrap();
    assert_eq!(identity.role, PrincipalRole::Auditor);
    assert!(!identity.self_service_enabled);
    let last_use = || {
        store
            .broker_token(&issued.record.token_id)
            .unwrap()
            .last_used_at
    };
    let original = last_use().unwrap();

    // Leave the token in place to exercise class checks independently of
    // administrative changes that would normally revoke it.
    {
        let mut conn = store.connection.lock().unwrap();
        conn.execute(
            "UPDATE principals SET role='user' WHERE principal_id='alice'",
            [],
        )
        .unwrap();
        conn.authorizer(Some(|ctx: AuthContext<'_>| match ctx.action {
            AuthAction::Read {
                table_name: "principal_groups",
                ..
            } => Authorization::Deny,
            _ => Authorization::Allow,
        }))
        .unwrap();
    }
    assert!(matches!(
        resolve(),
        Err(ManagedStoreError::BrokerTokenClassDenied)
    ));
    store
        .connection
        .lock()
        .unwrap()
        .execute(
            "UPDATE principals SET status='disabled' WHERE principal_id='alice'",
            [],
        )
        .unwrap();
    assert!(matches!(
        resolve(),
        Err(ManagedStoreError::PrincipalDisabled)
    ));
    assert_eq!(last_use(), Some(original));
}

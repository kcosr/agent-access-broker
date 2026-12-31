//! Exercise OAuth under an actual projected agent admission. Management
//! reads and all refresh or rejection operations still need a live store.
use super::*;
use crate::{BrokerTokenClass, BrokerTokenHasher, BrokerTokenIssueRequest, BrokerTokensConfig};

async fn as_agent(store: &ManagedStore, work: impl Future<Output = ()>) {
    let key = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(key.path(), URL_SAFE_NO_PAD.encode([9u8; 32])).unwrap();
    let hasher = BrokerTokenHasher::load(&BrokerTokensConfig {
        hash_key_ref: format!("file:{}", key.path().display()),
        ..Default::default()
    })
    .unwrap();
    let scopes = serde_json::json!({"readOnly": false, "allowedExecutionContexts": ["default"]});
    let token = store
        .issue_broker_token(
            &hasher,
            BrokerTokenIssueRequest {
                principal_id: "user".into(),
                name: "oauth-snapshot".into(),
                token_class: BrokerTokenClass::AgentInvoke,
                scopes,
                expires_at: None,
                created_by: "admin".into(),
            },
        )
        .await
        .unwrap();
    store.activate_request_snapshot().await;
    store
        .term()
        .admit()
        .unwrap()
        .scope(async {
            let (identity, admission) = store
                .resolve_broker_token_for_request(&hasher, &token.token)
                .await
                .unwrap();
            store
                .test_snapshot_credential_selection(
                    &identity,
                    admission.expect("agent projection"),
                    work,
                )
                .await;
        })
        .await;
}

#[tokio::test]
async fn microsoft_linked_grant_is_bound_to_owner_service_and_presented_version_during_a_cut() {
    let (_dir, store, _ring, manager, server) = fixture().await;
    connected(&manager, &server).await;
    // A Broker account with a Microsoft login method can use an existing
    // upstream OAuth grant independently of how the agent token was issued.
    test_sql(
        &store,
        "INSERT INTO principal_login_methods
        (login_method_id,principal_id,method,status,external_provider,external_subject,
         created_at,updated_at,created_by,updated_by)
        VALUES ('entra','user','oidc','active','microsoft','subject',
                '2026-01-01T00:00:00Z','2026-01-01T00:00:00Z','admin','admin')",
    )
    .await;
    let requests = server.received_requests().await.unwrap().len();
    as_agent(&store, async {
        let _control = store.disconnect_for_test().await;
        let binding = binding();
        manager.check_credential("user", &binding).await.unwrap();
        let lease = manager.acquire("user", &binding).await.unwrap();
        let version = lease.access_version();
        manager.validate_lease(&lease).await.unwrap();
        let credential =
            ManagedOAuthLease::from_selected(manager.clone(), "oauth_stub".into(), lease.clone())
                .await
                .unwrap();
        credential.revalidate().await.unwrap();
        let guard = manager
            .check_dispatch_access("user", "oauth_stub", &binding, &credential, version)
            .await
            .unwrap();
        guard.check().unwrap();
        assert_eq!(guard.expires_at(), lease.expires_at());
        for (service, presented) in [("other", version), ("oauth_stub", "another-version")] {
            assert!(
                manager
                    .check_dispatch_access("user", service, &binding, &credential, presented)
                    .await
                    .is_err()
            );
        }

        assert_eq!(
            manager.check_credential("admin", &binding).await,
            Err(OAuthError::Storage)
        );
        assert!(matches!(
            manager.status("user", "stub").await,
            Err(OAuthError::Storage)
        ));
        // Two separate leases may be in flight with the same access. An
        // upstream rejection on either invalidates both before any I/O.
        let held =
            ManagedOAuthLease::from_selected(manager.clone(), "oauth_stub".into(), lease.clone())
                .await
                .unwrap();
        let rejection = held.mark_rejected(version);
        tokio::pin!(rejection);
        assert!(futures_util::poll!(&mut rejection).is_pending());
        // Suppress proof on both leases immediately, even while durable
        // rejection is unconfirmed and the snapshot still has this version.
        assert!(!held.access().has_verified_scope("records.read"));
        assert!(!credential.access().has_verified_scope("records.read"));
        let (settling, marker) = manager.candidate(lease.clone()).unwrap();
        assert!(marker.rejected());
        assert!(settling.verified_scopes.is_empty());
        assert!(guard.check().is_err());
        assert!(rejection.await.is_err());
        assert!(credential.revalidate().await.is_err());
        assert!(
            manager
                .check_dispatch_access("user", "oauth_stub", &binding, &held, version)
                .await
                .is_err()
        );
        assert!(held.recover_after_unauthorized().await.is_err());
    })
    .await;
    // No agent admission remains, even for the owner of the loaded grant.
    assert_eq!(
        manager.check_credential("user", &binding()).await,
        Err(OAuthError::Storage)
    );
    assert_eq!(server.received_requests().await.unwrap().len(), requests);
}

#[tokio::test]
async fn expired_access_needs_live_refresh_even_with_a_loaded_refresh_token() {
    let (_dir, store, _ring, manager, server) = fixture().await;
    connected(&manager, &server).await;
    expire(&manager).await;
    let requests = server.received_requests().await.unwrap().len();
    as_agent(&store, async {
        let _control = store.disconnect_for_test().await;
        // Discovery reports a refreshable grant, but cannot start a refresh.
        manager.check_credential("user", &binding()).await.unwrap();
        assert_eq!(
            manager.acquire("user", &binding()).await.unwrap_err(),
            OAuthError::Storage
        );
    })
    .await;
    assert_eq!(server.received_requests().await.unwrap().len(), requests);
}

#[tokio::test]
async fn rejecting_the_selected_version_invalidates_the_slot_before_a_rebuild() {
    let (_dir, store, ring, manager, server) = fixture().await;
    connected(&manager, &server).await;
    as_agent(&store, async {
        let fingerprint = &manager.registration("stub").unwrap().fingerprint;
        let slot = || store.snapshot_oauth(&ring, "user", "stub", fingerprint);
        assert!(matches!(slot(), Some(Ok(_))));
        let lease = manager.acquire("user", &binding()).await.unwrap();
        let credential =
            ManagedOAuthLease::from_selected(manager.clone(), "oauth_stub".into(), lease.clone())
                .await
                .unwrap();
        credential
            .mark_rejected(lease.access_version())
            .await
            .unwrap();
        assert!(store.snapshot_agent_matches("user"));
        assert!(slot().is_none());
        assert_eq!(manager.validate_lease(&lease).await, Err(OAuthError::Stale));
        assert!(
            manager
                .check_dispatch_access(
                    "user",
                    "oauth_stub",
                    &binding(),
                    &credential,
                    lease.access_version()
                )
                .await
                .is_err()
        );

        manager.disconnect("user", "stub").await.unwrap();
        store.activate_request_snapshot().await;
        let _control = store.disconnect_for_test().await;
        assert_eq!(manager.validate_lease(&lease).await, Err(OAuthError::Stale));
        assert_eq!(
            manager.check_credential("user", &binding()).await,
            Err(OAuthError::ReconnectRequired)
        );
    })
    .await;
}

#[tokio::test]
async fn retiring_a_connection_invalidates_a_send_that_already_checked_its_grant() {
    let (_dir, store, _ring, manager, server) = fixture().await;
    connected(&manager, &server).await;
    as_agent(&store, async {
        let lease = manager.acquire("user", &binding()).await.unwrap();
        let credential =
            ManagedOAuthLease::from_selected(manager.clone(), "oauth_stub".into(), lease.clone())
                .await
                .unwrap();
        let guard = manager
            .check_dispatch_access(
                "user",
                "oauth_stub",
                &binding(),
                &credential,
                lease.access_version(),
            )
            .await
            .unwrap();
        // Pause the local writer inside COMMIT. Its old value is still
        // visible to a repeatable-read query, but the projection has been
        // invalidated already. A fresh dispatch must order itself behind it.
        let db = store.pg_client().await;
        db.batch_execute(
            "CREATE FUNCTION main.pause_disconnect() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN PERFORM pg_advisory_xact_lock(1094795856, 923); RETURN NULL; END; $$;
             CREATE CONSTRAINT TRIGGER pause_disconnect AFTER INSERT OR UPDATE ON main.oauth_slots
             DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION main.pause_disconnect();
             SELECT pg_advisory_lock(1094795856, 923)",
        )
        .await
        .unwrap();
        let blocked = async |id: i32| {
            while !db
                .query_one(
                    "SELECT EXISTS (SELECT FROM pg_locks WHERE locktype = 'advisory'
                 AND classid = 1094795856 AND objid::integer = $1 AND NOT granted)",
                    &[&id],
                )
                .await
                .unwrap()
                .get::<_, bool>(0)
            {
                tokio::task::yield_now().await;
            }
        };
        let disconnect = manager.disconnect("user", "stub");
        tokio::pin!(disconnect);
        tokio::select! {
            _ = &mut disconnect => panic!("disconnect did not wait in COMMIT"),
            _ = blocked(923) => {}
        }
        assert!(guard.check().is_err());
        let binding = binding();
        let next = manager.check_dispatch_access(
            "user",
            "oauth_stub",
            &binding,
            &credential,
            lease.access_version(),
        );
        tokio::pin!(next);
        tokio::select! {
            _ = &mut next => panic!("the live dispatch check did not wait for the writer"),
            _ = blocked(1) => {}
        }
        db.batch_execute("SELECT pg_advisory_unlock(1094795856, 923)")
            .await
            .unwrap();
        disconnect.await.unwrap();
        assert!(next.await.is_err());
    })
    .await;
}

#[tokio::test]
async fn a_refresh_authorizes_only_the_new_presentation_even_before_the_next_snapshot() {
    let (_dir, store, _ring, manager, server) = fixture().await;
    connected(&manager, &server).await;
    successive_refreshes(&server).await;
    as_agent(&store, async {
        let binding = binding();
        let credential = ManagedOAuthLease::acquire(
            manager.clone(),
            "oauth_stub".into(),
            "user".into(),
            binding.clone(),
        )
        .await
        .unwrap();
        let before = credential.access();
        let check = async |version: &str| {
            manager
                .check_dispatch_access("user", "oauth_stub", &binding, &credential, version)
                .await
        };
        let held = check(before.version()).await.unwrap();
        assert!(before.has_verified_scope("records.read"));
        credential.mark_rejected(before.version()).await.unwrap();
        assert!(!credential.access().has_verified_scope("records.read"));
        let after = credential.recover_after_unauthorized().await.unwrap();
        assert_ne!(before.version(), after.version());
        assert!(after.has_verified_scope("records.read"));
        assert!(!after.has_verified_scope("offline_access"));
        assert!(held.check().is_err());
        assert!(check(before.version()).await.is_err());
        let renewed = check(after.version()).await.unwrap();
        // An out-of-order 401 for the earlier request cannot invalidate it.
        credential.mark_rejected(before.version()).await.unwrap();
        assert_eq!(credential.access(), after);
        renewed.check().unwrap();
    })
    .await;
}

#[tokio::test]
async fn a_fresh_acquisition_settles_a_failed_401_after_the_database_returns() {
    let (_dir, store, _ring, manager, server) = fixture().await;
    connected(&manager, &server).await;
    successive_refreshes(&server).await;
    let old = manager.acquire("user", &binding()).await.unwrap();
    as_agent(&store, async {
        let binding = binding();
        let db = store.disconnect_for_test().await;
        {
            let credential = ManagedOAuthLease::acquire(
                manager.clone(),
                "oauth_stub".into(),
                "user".into(),
                binding.clone(),
            )
            .await
            .unwrap();
            let access = credential.access();
            let guard = manager
                .check_dispatch_access(
                    "user",
                    "oauth_stub",
                    &binding,
                    &credential,
                    access.version(),
                )
                .await
                .unwrap();
            assert!(credential.mark_rejected(access.version()).await.is_err());
            assert!(guard.check().is_err());
        }
        // No guard or delegated credential still owns the rejected version.
        assert_eq!(
            manager.acquire("user", &binding).await.unwrap_err(),
            OAuthError::CommitUnknown
        );
        db.batch_execute("ALTER DATABASE broker_test CONNECTION LIMIT -1")
            .await
            .unwrap();
        // Force a fresh live lookup and release any otherwise idle markers.
        let _other = store
            .oauth_access_version("other", "stub", "other-version")
            .unwrap();
        assert_eq!(
            manager.status("user", "stub").await.unwrap().status,
            OAuthConnectionStatus::Ready
        );
        store.activate_request_snapshot().await;
        assert_eq!(
            manager.ensure_not_rejected(&old),
            Err(OAuthError::CommitUnknown)
        );
        assert!(server.received_requests().await.unwrap().is_empty());
        let next =
            futures_util::future::join_all((0..6).map(|_| manager.acquire("user", &binding)))
                .await
                .into_iter()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
        assert!(
            next.iter()
                .all(|lease| lease.access_version() == next[0].access_version())
        );
        assert_ne!(old.access_version(), next[0].access_version());
        assert_eq!(manager.validate_lease(&old).await, Err(OAuthError::Stale));
    })
    .await;
    let fresh = manager.acquire("user", &binding()).await.unwrap();
    assert_ne!(fresh.access_version(), old.access_version());
    assert_eq!(
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.url.path() == "/oauth/token")
            .count(),
        1
    );
}

#[tokio::test]
async fn late_401_from_a_deactivated_manager_can_be_settled_only_under_the_original_consent() {
    for mode in ["refresh", "cancel", "access_only", "replacement"] {
        let (_dir, store, ring, original, server) = fixture().await;
        connected(&original, &server).await;
        if mode == "access_only" {
            original
                .update("user", "stub", |_, slot| {
                    let mut slot = slot.unwrap();
                    slot.connection.as_mut().unwrap().family.refresh_token = None;
                    Ok((slot, ()))
                })
                .await
                .unwrap();
        }
        let selected = original.acquire("user", &binding()).await.unwrap();
        let credential = ManagedOAuthLease::from_selected(
            original.clone(),
            "oauth_stub".into(),
            selected.clone(),
        )
        .await
        .unwrap();
        let manager = stub_manager(store.clone(), ring, original.config().clone()).unwrap();
        manager.activate().await.unwrap();
        original.deactivate();
        successive_refreshes(&server).await;
        let err = credential
            .mark_rejected(selected.access_version())
            .await
            .unwrap_err();
        assert_eq!(err.message, OAuthError::Stale.code());
        assert_eq!(
            manager.ensure_not_rejected(&selected),
            Err(OAuthError::CommitUnknown)
        );
        assert!(credential.recover_after_unauthorized().await.is_err());
        assert!(server.received_requests().await.unwrap().is_empty());

        if mode == "replacement" {
            manager.disconnect("user", "stub").await.unwrap();
            server.reset().await;
            connected(&manager, &server).await;
            server.reset().await;
            // Settlement racing fresh consent cannot alter the replacement.
            assert_eq!(
                manager.join_rejection(&selected, true).await,
                Err(OAuthError::Stale)
            );
            // A stale reply proved the generation ended. A subsequent
            // caller sees the same refusal without queuing another write.
            let block = store
                .driver()
                .begin(crate::postgresql::driver::Class::Exclusive)
                .await
                .unwrap();
            for fresh in [true, false] {
                let wait = manager.join_rejection(&selected, fresh);
                tokio::pin!(wait);
                assert_eq!(
                    futures_util::poll!(&mut wait),
                    std::task::Poll::Ready(Err(OAuthError::Stale)),
                );
            }
            block.rollback().await.unwrap();
            let next = manager.acquire("user", &binding()).await.unwrap();
            assert_ne!(selected.connection_id(), next.connection_id());
            assert!(server.received_requests().await.unwrap().is_empty());
            continue;
        }
        if mode == "access_only" {
            assert_eq!(
                manager.acquire("user", &binding()).await.unwrap_err(),
                OAuthError::ReconnectRequired
            );
            assert!(server.received_requests().await.unwrap().is_empty());
            continue;
        }
        if mode == "cancel" {
            use crate::postgresql::driver::Class;
            let block = store.driver().begin(Class::Exclusive).await.unwrap();
            {
                let wait = manager.join_rejection(&selected, true);
                tokio::pin!(wait);
                assert!(futures_util::poll!(&mut wait).is_pending());
            }
            block.rollback().await.unwrap();
            tokio::time::timeout(std::time::Duration::from_secs(5), store.term().drained())
                .await
                .unwrap();
            // The owner can complete the write, never an implicit request or refresh.
            assert_eq!(
                manager.validate_lease(&selected).await,
                Err(OAuthError::Stale)
            );
            assert!(server.received_requests().await.unwrap().is_empty());
        }
        let next = manager.acquire("user", &binding()).await.unwrap();
        assert_eq!(selected.connection_id(), next.connection_id());
        assert_ne!(selected.access_version(), next.access_version());
        assert!(credential.recover_after_unauthorized().await.is_err());
        assert_eq!(
            server
                .received_requests()
                .await
                .unwrap()
                .iter()
                .filter(|r| r.url.path() == "/oauth/token")
                .count(),
            1
        );
    }
}

#[tokio::test]
async fn a_fresh_waiter_can_settle_after_the_original_write_fails_and_peers_follow_it() {
    use crate::postgresql::driver::Class;
    let (_dir, store, _ring, manager, server) = fixture().await;
    connected(&manager, &server).await;
    successive_refreshes(&server).await;
    let selected = manager.acquire("user", &binding()).await.unwrap();
    let credential =
        ManagedOAuthLease::from_selected(manager.clone(), "oauth_stub".into(), selected.clone())
            .await
            .unwrap();
    let version = store
        .oauth_access_version("user", "stub", selected.access_version())
        .unwrap();
    let original = version.reject(selected.expires_at()).unwrap();
    let block = store.driver().begin(Class::Exclusive).await.unwrap();
    let fresh = manager.join_rejection(&selected, true);
    tokio::pin!(fresh);
    // The acquisition began while the original writer still owned the
    // result. Failure gives just this fresh request a chance to settle.
    assert!(futures_util::poll!(&mut fresh).is_pending());
    original.send_replace(Some(Err(OAuthError::Storage)));
    assert!(futures_util::poll!(&mut fresh).is_pending());
    let peer = manager.join_rejection(&selected, false);
    tokio::pin!(peer);
    assert!(futures_util::poll!(&mut peer).is_pending());
    assert!(server.received_requests().await.unwrap().is_empty());
    block.rollback().await.unwrap();
    assert_eq!(fresh.await, Ok(true));
    assert_eq!(peer.await, Ok(true));
    assert_eq!(manager.join_rejection(&selected, false).await, Ok(true));
    credential.revalidate().await.unwrap();
    assert_ne!(credential.access().version(), selected.access_version());
    assert_eq!(
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.url.path() == "/oauth/token")
            .count(),
        1
    );
}

#[tokio::test]
async fn peer_rejection_after_the_validation_read_joins_refresh_but_own_rejection_cannot() {
    use agent_access_provider::DelegatedLease;
    let (_dir, _store, _ring, manager, server) = fixture().await;
    connected(&manager, &server).await;
    successive_refreshes(&server).await;
    let selected = manager.acquire("user", &binding()).await.unwrap();
    let borrower =
        || ManagedOAuthLease::new(manager.clone(), "oauth_stub".into(), selected.clone()).unwrap();
    let first = borrower();
    let peer = borrower();
    let validated = manager.validate_lease(&selected).await;
    assert_eq!(validated, Ok(()));
    first
        .mark_rejected(selected.access_version())
        .await
        .unwrap();
    assert!(
        first
            .finish_validation(&selected, 0, validated.clone())
            .await
            .is_err()
    );
    assert!(server.received_requests().await.unwrap().is_empty());
    peer.finish_validation(&selected, 0, validated)
        .await
        .unwrap();
    let next = peer.access();
    assert_ne!(next.version(), selected.access_version());
    assert_eq!(first.recover_after_unauthorized().await.unwrap(), next);
    assert_eq!(
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.url.path() == "/oauth/token")
            .count(),
        1
    );
}

#[tokio::test]
async fn concurrent_401s_selection_and_revalidation_join_one_rejection_and_one_refresh() {
    use crate::postgresql::driver::Class;

    let (_dir, store, _ring, manager, server) = fixture().await;
    connected(&manager, &server).await;
    successive_refreshes(&server).await;
    as_agent(&store, async {
        let selected = manager.acquire("user", &binding()).await.unwrap();
        let mut sent = Vec::new();
        for _ in 0..6 {
            sent.push(
                ManagedOAuthLease::from_selected(
                    manager.clone(),
                    "oauth_stub".into(),
                    selected.clone(),
                )
                .await
                .unwrap(),
            );
        }
        let waiting = ManagedOAuthLease::from_selected(
            manager.clone(),
            "oauth_stub".into(),
            selected.clone(),
        )
        .await
        .unwrap();
        let binding = binding();
        let version = selected.access_version();
        let guard = manager
            .check_dispatch_access("user", "oauth_stub", &binding, &waiting, version)
            .await
            .unwrap();
        let block = store.driver().begin(Class::Exclusive).await.unwrap();
        let recoveries = futures_util::future::join_all(sent.iter().map(|credential| async move {
            credential.mark_rejected(version).await.unwrap();
            credential.recover_after_unauthorized().await.unwrap()
        }));
        let revalidate = waiting.revalidate();
        let acquire = manager.acquire("user", &binding);
        tokio::pin!(recoveries, revalidate, acquire);
        assert!(futures_util::poll!(&mut recoveries).is_pending());
        assert!(guard.check().is_err());
        assert!(futures_util::poll!(&mut revalidate).is_pending());
        assert!(futures_util::poll!(&mut acquire).is_pending());
        tokio::task::yield_now().await;
        assert!(futures_util::poll!(&mut acquire).is_pending());
        assert!(server.received_requests().await.unwrap().is_empty());
        block.rollback().await.unwrap();

        let (recovered, acquired, revalidated) = tokio::join!(recoveries, acquire, revalidate);
        revalidated.unwrap();
        let next = waiting.access();
        assert_ne!(next.version(), version);
        assert_eq!(acquired.unwrap().access_version(), next.version());
        assert!(recovered.into_iter().all(|access| access == next));
        assert!(guard.check().is_err());
        let requests = server.received_requests().await.unwrap();
        assert_eq!(
            requests
                .iter()
                .filter(|req| req.url.path() == "/oauth/token")
                .count(),
            1
        );
    })
    .await;
}

#[tokio::test]
async fn late_rejection_releases_the_marker_only_when_the_slot_generation_ended() {
    for (change, ended, expected) in [
        ("disconnect", true, OAuthError::Stale),
        ("replacement", true, OAuthError::Stale),
        ("disable", true, OAuthError::Principal),
        ("inactive_manager", false, OAuthError::Stale),
        ("unavailable_principal", false, OAuthError::Principal),
        ("different_registration", false, OAuthError::Stale),
    ] {
        let (_dir, store, _ring, manager, server) = fixture().await;
        connected(&manager, &server).await;
        let lease = manager.acquire("user", &binding()).await.unwrap();
        let credential =
            ManagedOAuthLease::from_selected(manager.clone(), "oauth_stub".into(), lease.clone())
                .await
                .unwrap();
        match change {
            "disconnect" => {
                manager.disconnect("user", "stub").await.unwrap();
            }
            "replacement" => {
                manager.disconnect("user", "stub").await.unwrap();
                connected(&manager, &server).await;
            }
            "disable" => {
                store.set_principal_enabled("user", false).await.unwrap();
            }
            "inactive_manager" => manager.deactivate(),
            // Simulate a refusal without removing the old slot. Status or
            // configuration alone is insufficient evidence of retirement.
            "unavailable_principal" => {
                test_sql(
                    &store,
                    "UPDATE principals SET status='disabled' WHERE principal_id='user'",
                )
                .await
            }
            "different_registration" => test_sql(
                &store,
                "UPDATE oauth_registrations SET fingerprint='other' WHERE registration_id='stub'",
            )
            .await,
            _ => unreachable!(),
        }
        let error = credential
            .mark_rejected(lease.access_version())
            .await
            .unwrap_err();
        assert_eq!(error.message, expected.code(), "{change}");
        let status = manager.ensure_not_rejected(&lease);
        if ended {
            assert_eq!(status, Err(OAuthError::Stale), "{change}");
        } else {
            assert_eq!(status, Err(OAuthError::CommitUnknown), "{change}");
        }
        drop(credential);
        let _other = store
            .oauth_access_version("other", "stub", "other-version")
            .unwrap();
        assert_eq!(
            manager.ensure_not_rejected(&lease).is_ok(),
            ended,
            "{change}"
        );
    }
}

#[tokio::test]
async fn warm_metadata_cache_eliminates_repeat_decrypts_and_rejects_wrong_ring() {
    let (_dir, store, ring, manager, server) = fixture().await;
    connected(&manager, &server).await;
    let fingerprint = manager.registration("stub").unwrap().fingerprint.clone();
    as_agent(&store, async {
        let _control = store.disconnect_for_test().await;
        let binding = binding();
        assert_eq!(store.snapshot_oauth_decrypt_count(), 0);

        // Acquire decrypts once to return the bearer and caches non-secret metadata.
        let lease = manager.acquire("user", &binding).await.unwrap();
        assert_eq!(store.snapshot_oauth_decrypt_count(), 1);

        // Validation, dispatch, and discovery checks all reuse non-secret metadata (0 decrypts).
        manager.validate_lease(&lease).await.unwrap();
        let mut wrong_account = lease.clone();
        wrong_account.connection.subject = Some("changed-account".into());
        assert_eq!(
            manager.validate_lease(&wrong_account).await,
            Err(OAuthError::Stale)
        );
        assert_eq!(store.snapshot_oauth_decrypt_count(), 1);
        let credential =
            ManagedOAuthLease::from_selected(manager.clone(), "oauth_stub".into(), lease.clone())
                .await
                .unwrap();
        let access = credential
            .clone()
            .revalidated_access_for("workspace-one", "records-api")
            .await
            .unwrap();
        assert_eq!(access.subject_id(), Some("alice"));
        assert_eq!(access.version(), lease.access_version());
        assert!(access.has_verified_scope("records.read"));
        assert!(!access.has_verified_scope("offline_access"));
        let guard = manager
            .check_dispatch_access(
                "user",
                "oauth_stub",
                &binding,
                &credential,
                lease.access_version(),
            )
            .await
            .unwrap();
        guard.check().unwrap();
        manager.check_credential("user", &binding).await.unwrap();
        assert_eq!(store.snapshot_oauth_decrypt_count(), 1);

        // A different key ring with the same key ID but wrong key bytes must
        // NEVER receive cached metadata and must fail decryption cleanly.
        let wrong_key = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(wrong_key.path(), URL_SAFE_NO_PAD.encode([0xA5_u8; 32])).unwrap();
        let wrong_ring = crate::CredentialKeyRing::load(&crate::CredentialEncryptionConfig {
            active_key: ring.active_key_id().to_owned(),
            keys: vec![crate::CredentialEncryptionKeyConfig {
                id: ring.active_key_id().to_owned(),
                provider: "file".into(),
                env: None,
                path: Some(wrong_key.path().display().to_string()),
            }],
        })
        .unwrap();
        assert!(matches!(
            store.snapshot_oauth_metadata(&wrong_ring, "user", "stub", &fingerprint),
            Some(Err(OAuthError::StorageInvalid))
        ));
        assert_eq!(store.snapshot_oauth_decrypt_count(), 2);

        // The original valid ring still hits cached metadata without decrypting again.
        assert!(matches!(
            store.snapshot_oauth_metadata(&ring, "user", "stub", &fingerprint),
            Some(Ok(_))
        ));
        assert_eq!(store.snapshot_oauth_decrypt_count(), 2);

        // A warm acquire also checks the account pin on the decrypted slot.
        assert!(matches!(
            manager.reacquire_pinned(&wrong_account, false).await,
            Err(OAuthError::Stale)
        ));
    })
    .await;
}

#[tokio::test]
async fn warm_acquire_bypasses_refresh_mutex_while_preserving_concurrent_rejection_join() {
    let (_dir, store, _ring, manager, server) = fixture().await;
    connected(&manager, &server).await;
    as_agent(&store, async {
        let binding = binding();
        // Hold the per-connection refresh mutex; a clean warm snapshot acquire
        // must complete immediately without blocking on it or spawning a task.
        let lock = manager.lock("user", "stub");
        let held = lock.lock_owned().await;
        let lease = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            manager.acquire("user", &binding),
        )
        .await
        .expect("warm snapshot acquire must not block on refresh mutex")
        .unwrap();
        assert_eq!(lease.verified_scopes.as_ref(), &["records.read"]);
        drop(held);

        // Concurrent rejection still marks the version and forces join + refresh.
        let credential =
            ManagedOAuthLease::from_selected(manager.clone(), "oauth_stub".into(), lease.clone())
                .await
                .unwrap();
        credential
            .mark_rejected(lease.access_version())
            .await
            .unwrap();
        let next = manager.acquire("user", &binding).await.unwrap();
        assert_ne!(next.access_version(), lease.access_version());
    })
    .await;
}

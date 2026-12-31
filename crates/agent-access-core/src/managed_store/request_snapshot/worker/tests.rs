use super::*;
use crate::postgresql::test_support::ManagedFixture;

async fn store() -> ManagedStore {
    let store = ManagedFixture::new().await.store();
    store.pg_client().await.batch_execute(
        "INSERT INTO main.principals (principal_id,kind,status,created_at,updated_at,created_by)
         VALUES ('alice','user','active','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z','admin')"
    ).await.unwrap();
    store
}

async fn stage(store: &ManagedStore) -> Arc<Records> {
    let local = store.term().local();
    store.scope.stage_request_snapshots(Some(local.clone()));
    assert!(store.scope.stage_once(local.clone()).await.unwrap());
    assert!(!store.scope.stage_once(local).await.unwrap());
    store
        .scope
        .standby
        .candidate
        .lock()
        .unwrap()
        .clone()
        .unwrap()
}

async fn change_limit(store: &ManagedStore, service: &str) {
    store
        .upsert_principal_service_limit(PrincipalServiceLimitWriteRequest {
            principal_id: "alice".into(),
            service: service.into(),
            actor: "admin".into(),
            limit: crate::InvocationLimit::new(4, 12).unwrap(),
        })
        .await
        .unwrap();
}

fn published(store: &ManagedStore) -> Option<Arc<Records>> {
    store.with_request_view(|v| v.records.clone())
}

#[tokio::test]
async fn unchanged_standby_is_adopted_once_and_late_loads_cannot_cross_the_claim() {
    let store = store().await;
    let candidate = stage(&store).await;
    assert!(published(&store).is_none());
    store.activate_request_snapshot().await;
    assert!(Arc::ptr_eq(&published(&store).unwrap(), &candidate));
    assert!(store.scope.standby.target.borrow().is_none());
    // Finish an already obsolete standby pass, with the same settings.
    store.scope.stage_once(store.term().local()).await.unwrap();
    assert!(store.scope.standby.candidate.lock().unwrap().is_none());
    store.check_snapshot().await.unwrap();
    assert!(Arc::ptr_eq(&published(&store).unwrap(), &candidate));
}

#[tokio::test]
async fn matching_counter_with_a_new_tag_rejects_staged_rows_and_reloads_the_serving_view() {
    let store = store().await;
    let candidate = stage(&store).await;
    let db = store.pg_client().await;
    let replace = "UPDATE main.request_snapshot_revision SET tag=pg_catalog.gen_random_uuid()";
    db.batch_execute(replace).await.unwrap();
    store.activate_request_snapshot().await;
    assert!(published(&store).is_none());
    store.check_snapshot().await.unwrap();
    let current = published(&store).unwrap();
    assert_eq!(current.revision.number, candidate.revision.number);
    assert_ne!(current.revision.tag, candidate.revision.tag);
    db.batch_execute(replace).await.unwrap();
    store.check_snapshot().await.unwrap();
    assert_ne!(published(&store).unwrap().revision, current.revision);
}

#[test]
fn jitter_and_failure_backoff_respect_short_and_long_intervals() {
    for (interval, age, bound) in [
        (240, 300, 30),
        (3600, 5400, 450),
        (299, 300, 0),
        (30, 33, 1),
    ] {
        assert_eq!(
            refresh_jitter(Span::from_secs(interval), Span::from_secs(age)),
            bound
        );
    }
    for failures in [0, 2, u32::MAX] {
        assert_eq!(
            failure_delay(Span::from_secs(1200), failures),
            Span::from_secs(30)
        );
    }
}

#[test]
fn routine_standby_spacing_yields_to_data_and_schema_deadlines() {
    let s = Span::from_secs;
    assert_eq!(standby_delay(s(5), s(2), s(240), s(240), true), s(28));
    assert_eq!(standby_delay(s(20), s(2), s(10), s(240), true), s(8));
    assert_eq!(standby_delay(s(5), s(2), s(240), s(8), true), s(8));
    assert_eq!(
        standby_delay(s(20), s(10), s(10), s(240), false),
        Span::ZERO
    );
    assert_eq!(
        standby_delay(s(20), s(11), s(10), s(240), true),
        REBUILD_MIN_SPACING
    );
    assert_eq!(failure_delay(s(1), 0), s(1));
    assert_eq!(failure_delay(s(1), 5), RETRY_MAX);
}

#[tokio::test]
async fn adoption_after_pool_change_can_use_full_schema_evidence_past_its_recheck_time() {
    tokio::time::pause();
    let due = Elapsed::now();
    tokio::time::advance(Span::from_secs(271)).await;
    tokio::time::resume();
    let store = store().await;
    drop(stage(&store).await);
    let candidate = {
        let mut staged = store.scope.standby.candidate.lock().unwrap();
        let records = Arc::get_mut(staged.as_mut().unwrap()).unwrap();
        records.loaded_at = due;
        records.age = due;
        staged.as_ref().unwrap().clone()
    };
    store.driver().invalidate_pools_for_test();
    store.activate_request_snapshot().await;
    assert!(Arc::ptr_eq(&published(&store).unwrap(), &candidate));
    assert_ne!(candidate.pool_epoch, store.driver().pool_epoch());
    // The next pass must perform a fresh schema check on the new pool.
    assert_eq!(
        store.check_snapshot_inner().await.unwrap(),
        RefreshOutcome::Published
    );
    let updated = published(&store).unwrap();
    assert!(updated.catalog_verified);
    assert_eq!(updated.pool_epoch, store.driver().pool_epoch());
}

#[tokio::test]
async fn long_lived_views_keep_their_data_deadline_through_adoption_and_schema_checks() {
    // Keep the real lease clock independent of the simulated ages.
    tokio::time::pause();
    let expired = Elapsed::now();
    tokio::time::advance(Span::from_secs(5400 - 1200)).await;
    let twenty_minutes_ago = Elapsed::now();
    tokio::time::advance(Span::from_secs(1200)).await;
    tokio::time::resume();
    let fixture = ManagedFixture::new().await;
    let mut config = fixture.config();
    config.request_snapshot_poll_interval = Span::from_secs(1200);
    config.request_snapshot_refresh_interval = Span::from_secs(3600);
    config.request_snapshot_max_age = Span::from_secs(5400);
    config.policy_max_age = Some(Span::from_secs(2700));
    let store =
        Arc::new(StorageScope::new(Driver::new(&config))).bind(fixture.store().term().clone());
    let candidate = stage(&store).await;
    assert!((3600..=4050).contains(&candidate.refresh_at.as_secs()));
    assert_eq!(candidate.max_age, config.request_snapshot_max_age);
    assert_eq!(store.driver().policy_max_age(), config.policy_max_age);
    let refresh_at = candidate.refresh_at;
    drop(candidate);
    let stale = {
        let mut candidate = store.scope.standby.candidate.lock().unwrap();
        let records = Arc::get_mut(candidate.as_mut().unwrap()).unwrap();
        records.loaded_at = twenty_minutes_ago;
        records.age = twenty_minutes_ago;
        candidate.as_ref().unwrap().clone()
    };
    assert!(store.adopt(stale).await.is_err());
    assert!(store.scope.stage_once(store.term().local()).await.unwrap());
    let candidate = store
        .scope
        .standby
        .candidate
        .lock()
        .unwrap()
        .clone()
        .unwrap();
    assert_eq!(candidate.age, twenty_minutes_ago);
    assert_eq!(candidate.reloaded_domains, loader::DomainMask::NONE);
    assert_eq!(candidate.refresh_at, refresh_at);
    store.activate_request_snapshot().await;
    assert!(Arc::ptr_eq(&published(&store).unwrap(), &candidate));
    drop(candidate);

    {
        let mut state = store.binding.requests.state.write().unwrap();
        state.last_catalog_verified.as_mut().unwrap().verified_at = twenty_minutes_ago;
    }
    assert_eq!(
        store.check_snapshot_inner().await.unwrap(),
        RefreshOutcome::Published
    );
    let view = published(&store).unwrap();
    assert_eq!(view.reloaded_domains, loader::DomainMask::NONE);
    assert_eq!(view.age, twenty_minutes_ago);
    assert_eq!(view.refresh_at, refresh_at);
    assert_eq!(view.max_age, config.request_snapshot_max_age);
    assert!(view.catalog_verified);
    drop(view);
    assert_eq!(
        store.check_snapshot_inner().await.unwrap(),
        RefreshOutcome::Clean
    );
    {
        let mut state = store.binding.requests.state.write().unwrap();
        let records = Arc::get_mut(&mut state.view.as_mut().unwrap().records).unwrap();
        records.age = expired;
    }
    assert!(published(&store).is_none());
    assert_eq!(
        store.check_snapshot_inner().await.unwrap(),
        RefreshOutcome::Published
    );
    let fresh = published(&store).unwrap();
    assert!(!fresh.incremental);
    assert!(fresh.age.elapsed() < fresh.refresh_at);
}

#[tokio::test]
async fn expiry_is_measured_from_loading_even_if_the_same_revision_is_polled() {
    tokio::time::pause();
    let old = Elapsed::now();
    tokio::time::advance(Span::from_secs(300)).await;
    tokio::time::resume();
    let store = store().await;
    let mut stale = Records::load(store.driver(), store.term().local(), true, None, |_| false)
        .await
        .unwrap();
    Arc::get_mut(&mut stale).unwrap().age = old;
    assert!(store.adopt(stale).await.is_err());
    store.refresh_request_snapshot().await.unwrap();
    let revision = published(&store).unwrap().revision;
    {
        let mut state = store.binding.requests.state.write().unwrap();
        let view = state.view.as_mut().unwrap();
        Arc::get_mut(&mut view.records).unwrap().age = old;
    }
    assert!(published(&store).is_none());
    store.check_snapshot().await.unwrap();
    assert_eq!(published(&store).unwrap().revision, revision);
}

#[tokio::test]
async fn edits_during_loading_invalidate_only_the_known_key_and_forbid_old_publication() {
    let store = store().await;
    store.refresh_request_snapshot().await.unwrap();
    let permit = store.term().admit().unwrap();
    let epoch = store.publication_epoch().unwrap();
    let pre_write = published(&store).unwrap();
    change_limit(&store, "gitlab").await;
    let key = ("alice".into(), "gitlab".into());
    assert_eq!(
        store.with_request_view(|v| v.dirty_limits.contains(&key)),
        Some(true)
    );
    assert!(store.publish_snapshot(pre_write, epoch, &permit).is_err());
    store.check_snapshot().await.unwrap();
    let loaded = published(&store).unwrap();
    assert_eq!(loaded.limits[&key].requests, 4);

    let epoch = store.publication_epoch().unwrap();
    let preparing = store.binding.requests.preparing();
    assert!(store.publication_epoch().is_err());
    drop(preparing);
    assert!(store.publish_snapshot(loaded, epoch, &permit).is_err());

    // A narrow change must not hide an unexplained advance between polls,
    // even when the narrow statement is a no-op.
    store
        .pg_client()
        .await
        .batch_execute("UPDATE main.principals SET status='disabled' WHERE principal_id='alice'")
        .await
        .unwrap();
    store
        .delete_principal_service_limit("alice", "gitlab")
        .await
        .unwrap();
    assert!(published(&store).is_none());
    store.check_snapshot().await.unwrap();
    assert!(!published(&store).unwrap().identities.is_active("alice"));
}

#[tokio::test]
async fn cancelled_commit_holds_publication_until_an_ordered_receipt_read() {
    let store = store().await;
    store.refresh_request_snapshot().await.unwrap();
    let permit = store.term().admit().unwrap();
    let epoch = store.publication_epoch().unwrap();
    let pre_write = published(&store).unwrap();
    let observer = store.pg_client().await;
    observer.batch_execute(
        "CREATE FUNCTION main.hold_snapshot_commit() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN PERFORM pg_advisory_xact_lock(1094795856, 916); RETURN NULL; END; $$;
         CREATE CONSTRAINT TRIGGER hold_snapshot_commit AFTER INSERT ON main.principal_service_limits
         DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION main.hold_snapshot_commit();
         SELECT pg_advisory_lock(1094795856, 916)"
    ).await.unwrap();
    {
        let change = change_limit(&store, "gitlab");
        tokio::pin!(change);
        tokio::select! {
            _=&mut change=>panic!("commit was not held"),
            _=sleep(Span::from_secs(6))=>panic!("writer failed to enter COMMIT"),
            _=async {
                while !observer.query_one("SELECT EXISTS(SELECT FROM pg_locks WHERE locktype='advisory' AND classid=1094795856 AND objid=916 AND NOT granted)",&[]).await.unwrap().get::<_,bool>(0) {
                    sleep(Span::from_millis(5)).await;
                }
            }=>{}
        }
    }
    timeout(Span::from_secs(1), store.binding.requests.wake.notified())
        .await
        .expect("cancelled writer woke receipt recovery");
    assert!(store.publication_epoch().is_err());
    assert!(
        store
            .publish_snapshot(pre_write.clone(), epoch, &permit)
            .is_err()
    );
    assert_eq!(
        loader::poll(store.driver()).await.unwrap(),
        pre_write.revision
    );
    observer
        .batch_execute(
            "SELECT pg_advisory_unlock(1094795856, 916);
        DROP TRIGGER hold_snapshot_commit ON main.principal_service_limits;
        DROP FUNCTION main.hold_snapshot_commit()",
        )
        .await
        .unwrap();
    store.check_snapshot().await.unwrap();
    assert!(store.publish_snapshot(pre_write, epoch, &permit).is_err());
    assert_eq!(published(&store).unwrap().limits.len(), 1);
}

#[tokio::test]
async fn an_earlier_poll_cannot_mask_drift_or_discard_a_newer_publication() {
    let store = store().await;
    store.refresh_request_snapshot().await.unwrap();
    let cache = &store.binding.requests;
    let expected = published(&store).unwrap().revision;
    let different = Revision {
        number: expected.number + 1,
        tag: Uuid::new_v4(),
        ..expected
    };
    let id = Uuid::new_v4();
    cache.committing(id, different, Change::Token("other".to_owned()));
    assert!(!cache.observe_poll(expected, different));
    cache.settle(id, false);
    assert!(cache.observe_poll(expected, different));
    assert!(published(&store).is_none());
    change_limit(&store, "gitlab").await;
    store.refresh_request_snapshot().await.unwrap();
    assert!(!cache.observe_poll(expected, different));
    assert!(published(&store).is_some());
}

#[tokio::test]
async fn poll_between_narrow_writes_keeps_clean_keys_and_rebuilds_the_dirty_view() {
    let store = store().await;
    store.refresh_request_snapshot().await.unwrap();
    let cache = &store.binding.requests;
    let before = published(&store).unwrap();
    change_limit(&store, "gitlab").await;
    let sampled = loader::poll(store.driver()).await.unwrap();
    // A second admin upsert would resample updated_at. Exercise an exact
    // no-op even when this test crosses a wall-clock second.
    let affected = store
        .pg_client()
        .await
        .execute(
            "UPDATE main.principal_service_limits SET requests = requests
              WHERE principal_id = 'alice' AND service = 'gitlab'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(affected, 1);
    assert_eq!(loader::poll(store.driver()).await.unwrap(), sampled);
    change_limit(&store, "jira").await;
    let latest = loader::poll(store.driver()).await.unwrap();
    assert!(before.revision.number < sampled.number && sampled.number < latest.number);
    assert!(!cache.observe_poll(before.revision, sampled));
    assert!(Arc::ptr_eq(&before, &published(&store).unwrap()));
    store.check_snapshot().await.unwrap();
    let rebuilt = published(&store).unwrap();
    assert_eq!(rebuilt.revision, latest);
    for service in ["gitlab", "jira"] {
        assert_eq!(
            rebuilt.limits[&("alice".into(), service.into())].requests,
            4
        );
    }
}

#[tokio::test]
async fn concurrent_preparation_cannot_hide_a_replaced_tag_at_the_same_revision() {
    let store = store().await;
    store.refresh_request_snapshot().await.unwrap();
    let cache = &store.binding.requests;
    let expected = published(&store).unwrap().revision;
    let preparing = cache.preparing();
    store
        .pg_client()
        .await
        .batch_execute("UPDATE main.request_snapshot_revision SET tag=gen_random_uuid()")
        .await
        .unwrap();
    let observed = loader::poll(store.driver()).await.unwrap();
    assert_eq!(expected.number, observed.number);
    assert_ne!(expected.tag, observed.tag);
    assert!(cache.observe_poll(expected, observed));
    assert!(published(&store).is_none());
    drop(preparing);
    store.refresh_request_snapshot().await.unwrap();
    assert_eq!(published(&store).unwrap().revision, observed);
}

#[tokio::test]
async fn only_unexplained_revisions_fence_unrelated_delegated_sends() {
    let store = store().await;
    let db = store.pg_client().await;
    let change = "UPDATE main.request_snapshot_revision
                     SET revision = revision + 1, tag = gen_random_uuid()";
    let access = store
        .oauth_access_version("alice", "registration", "version")
        .unwrap();

    // An operation could already have selected its access on a live miss.
    let before = access.revision_for_test();
    store.refresh_request_snapshot().await.unwrap();
    assert_ne!(access.revision_for_test(), before);

    let before = access.revision_for_test();
    change_limit(&store, "jira").await;
    store.check_snapshot().await.unwrap();
    store.refresh_request_snapshot().await.unwrap();
    assert_eq!(access.revision_for_test(), before);

    // A catalog or resource change evicts the request view without
    // withdrawing unaffected delegated access. Every global step counts.
    db.batch_execute(
        "UPDATE main.request_snapshot_revision SET
        revision=revision+2, tag=gen_random_uuid(), imports_revision=imports_revision+1,
        resources_revision=resources_revision+1",
    )
    .await
    .unwrap();
    store.check_snapshot().await.unwrap();
    store.refresh_request_snapshot().await.unwrap();
    assert_eq!(access.revision_for_test(), before);

    // The poll, an ordered writer, or a full load can each be the first
    // observer. A dispatch checked before the change must stop in every case.
    db.batch_execute(change).await.unwrap();
    store.check_snapshot().await.unwrap();
    assert_ne!(access.revision_for_test(), before);
    let before = access.revision_for_test();
    db.batch_execute(change).await.unwrap();
    change_limit(&store, "gitlab").await;
    assert_ne!(access.revision_for_test(), before);
    let before = access.revision_for_test();
    store.check_snapshot().await.unwrap();
    assert_eq!(access.revision_for_test(), before);
    db.batch_execute(change).await.unwrap();
    store.refresh_request_snapshot().await.unwrap();
    assert_ne!(access.revision_for_test(), before);
}

#[tokio::test(flavor = "current_thread")]
async fn snapshot_metrics_track_hits_fallbacks_discards_and_live_identity_mix() {
    let store = store().await;
    let hasher = BrokerTokenHasher {
        key: Arc::new([41; 32]),
    };
    let issued = store
        .issue_broker_token(
            &hasher,
            BrokerTokenIssueRequest {
                principal_id: "alice".into(),
                name: "metrics-agent".into(),
                token_class: BrokerTokenClass::AgentInvoke,
                scopes: serde_json::json!({
                    "readOnly": true,
                    "allowedExecutionContexts": ["default"]
                }),
                expires_at: None,
                created_by: "admin".into(),
            },
        )
        .await
        .unwrap();

    // Cold view miss + live token lookup before publication.
    let (_, admission) = store
        .resolve_broker_token_for_request(&hasher, &issued.token)
        .await
        .unwrap();
    assert!(admission.is_none());
    let cold = store.request_snapshot_metrics();
    assert_eq!(cold.fallback_no_view, 1);
    assert_eq!(cold.live_token_lookups, 1);
    assert_eq!(cold.identity_hits, 0);

    // Standby adoption and owner refresh counters.
    let _staged = stage(&store).await;
    let standby = store.scope.standby.metrics.snapshot();
    assert_eq!(standby.attempts, 1);
    assert_eq!(standby.succeeded, 1);
    assert_eq!(standby.failed, 0);
    store.activate_request_snapshot().await;
    let adopted = store.request_snapshot_metrics();
    assert_eq!(adopted.reload_adopted, 1);
    assert_eq!(adopted.reload_attempts, 0);

    // Warm snapshot hit, internal recheck separation, and unknown hash fallback.
    let (resolved_identity, admission) = store
        .resolve_broker_token_for_request(&hasher, &issued.token)
        .await
        .unwrap();
    let admission = admission.expect("warm token admission");
    assert!(store.snapshot_token_matches(&admission.hash, &resolved_identity));
    let (rechecked, _) = store.recheck_broker_token(&admission.hash).await.unwrap();
    assert_eq!(rechecked, resolved_identity);
    assert!(
        store
            .resolve_broker_token_for_request(&hasher, "aab_unknown_metrics_token")
            .await
            .is_err()
    );
    let warm = store.request_snapshot_metrics();
    assert_eq!(warm.identity_hits, 1);
    assert_eq!(warm.identity_recheck_hits, 2);
    assert_eq!(warm.fallback_unknown_hash, 1);
    assert_eq!(warm.live_token_lookups, 2);

    // Dirty token fallback + dirty high water + epoch-change discard.
    let permit = store.term().admit().unwrap();
    let epoch = store.publication_epoch().unwrap();
    let pre_write = published(&store).unwrap();
    store
        .pause_broker_token(&issued.record.token_id, "admin")
        .await
        .unwrap();
    assert!(
        store
            .resolve_broker_token_for_request(&hasher, &issued.token)
            .await
            .is_err()
    );
    assert!(
        store
            .publish_snapshot(pre_write.clone(), epoch, &permit)
            .is_err()
    );
    assert!(store.adopt(pre_write).await.is_err());
    let after_pause = store.request_snapshot_metrics();
    assert_eq!(after_pause.fallback_dirty_token, 1);
    assert_eq!(after_pause.dirty_keys_high_water, 1);
    assert_eq!(after_pause.reload_discarded_epoch, 1);
    assert_eq!(after_pause.reload_adopt_discarded, 1);
    assert_eq!(after_pause.dirty_lookups(), 1);

    // Successful owner refresh increments reload_attempts and reload_published.
    store.refresh_request_snapshot().await.unwrap();
    let refreshed = store.request_snapshot_metrics();
    assert_eq!(refreshed.reload_attempts, 1);
    assert_eq!(refreshed.reload_published, 1);
    assert_eq!(refreshed.reload_cancelled, 0);

    // On this current-thread runtime the PostgreSQL connection task cannot
    // deliver the reply during the first poll. Drop the refresh while pending.
    let mut refresh = Box::pin(store.refresh_request_snapshot());
    assert!(futures_util::poll!(&mut refresh).is_pending());
    let in_flight = store.request_snapshot_metrics();
    assert_eq!(in_flight.reload_attempts, 2);
    assert_eq!(in_flight.reload_cancelled, 0);
    drop(refresh);
    let after_cancel = store.request_snapshot_metrics();
    assert_eq!(after_cancel.reload_cancelled, 1);
    assert_eq!(
        after_cancel.reload_attempts,
        after_cancel.reload_published
            + after_cancel.reload_discarded_epoch
            + after_cancel.reload_discarded_other
            + after_cancel.reload_failed
            + after_cancel.reload_cancelled
            - 1 // direct publish_snapshot test call above bypassed refresh_request_snapshot
    );

    // Live attested identity-source counters increment on username/fingerprint/access-key
    // (including ordered) and browser-session paths.
    let _ = store.resolve_username_identity("local", "alice").await;
    let _ = store
        .resolve_identity_fingerprint_with_proof(
            "sha256:0000000000000000000000000000000000000000000000000000000000000000",
            &|_| None,
            &crate::AccessKeyTypes::default(),
        )
        .await;
    let _ = store
        .resolve_identity_token_fingerprint(
            "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        )
        .await;
    let _ = store
        .resolve_access_key(
            &hasher,
            &crate::AccessKeyTypes::default(),
            &|_| None,
            "aab_ak_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        )
        .await;
    let _ = store
        .resolve_access_key_ordered(
            &hasher,
            &crate::AccessKeyTypes::default(),
            &|_| None,
            "aab_ak_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        )
        .await;
    let _ = store
        .resolve_browser_session(&hasher, "aab_unknown_browser_session")
        .await;
    let mix = store.request_snapshot_metrics();
    assert_eq!(mix.live_username_lookups, 1);
    assert_eq!(mix.live_forwarded_identity_lookups, 2);
    assert_eq!(mix.live_access_key_resolutions, 2);
    assert_eq!(mix.live_browser_session_lookups, 1);
}

#[tokio::test]
async fn carry_forward_publishes_forward_progress_and_keeps_post_load_edits_dirty() {
    let store = store().await;
    store.refresh_request_snapshot().await.unwrap();
    let v0 = published(&store).unwrap();
    assert!(v0.catalog_verified);

    // First narrow edit advances DB revision past v0; reload begins after it.
    change_limit(&store, "gitlab").await;
    let permit = store.term().admit().unwrap();
    let local = store.term().local();
    let TokenAcquisition::Ready(token, full_catalog, base) =
        store.publication_token(&permit, &local)
    else {
        panic!("expected ready publication token");
    };
    assert!(!full_catalog, "verified owner view should use fast header");
    let mid_records = Records::load(store.driver(), local, false, base, |_| true)
        .await
        .unwrap();
    assert!(!mid_records.catalog_verified);
    assert!(mid_records.revision.number > v0.revision.number);

    // A second narrow edit commits while mid_records was in flight.
    change_limit(&store, "jira").await;
    let jira_key = ("alice".to_owned(), "jira".to_owned());
    let gitlab_key = ("alice".to_owned(), "gitlab".to_owned());

    // Publishing mid_records makes strict forward progress (v0 -> mid_records),
    // cleans gitlab, and carries jira forward as dirty until a subsequent load.
    let PublishOutcome::Published {
        carried_dirty: carried,
        previous_dirty_keys,
        previous_oldest_dirty_ms,
        carried_oldest_dirty_ms,
    } = store.publish_snapshot_with_kind(mid_records.clone(), token, &permit, false)
    else {
        panic!("expected carry-forward publication");
    };
    assert_eq!(carried, 1);
    assert_eq!(previous_dirty_keys, 2);
    assert!(previous_oldest_dirty_ms.is_some());
    assert!(carried_oldest_dirty_ms.is_some());
    let view = published(&store).unwrap();
    assert!(Arc::ptr_eq(&view, &mid_records));
    assert_eq!(
        store.with_request_view(|v| (
            v.dirty_limits.contains(&gitlab_key),
            v.dirty_limits.contains(&jira_key),
            v.first_dirty_at.is_some(),
        )),
        Some((false, true, true))
    );

    // Follow-up check_snapshot cleans jira without a redundant poll.
    store.check_snapshot().await.unwrap();
    let final_view = published(&store).unwrap();
    assert!(final_view.revision.number > mid_records.revision.number);
    assert_eq!(store.with_request_view(|v| v.dirty_count()), Some(0));
    assert_eq!(final_view.limits[&gitlab_key].requests, 4);
    assert_eq!(final_view.limits[&jira_key].requests, 4);
    assert!(store.request_snapshot_metrics().reload_fast_header >= 1);
}

#[tokio::test]
async fn application_retention_advances_latest_without_reloading_or_evicting_view() {
    let store = store().await;
    store.refresh_request_snapshot().await.unwrap();
    let before = published(&store).unwrap();
    let before_attempts = store.request_snapshot_metrics().reload_attempts;

    // Simulate a retention sweep advancing main.request_snapshot_revision under
    // Change::ApplicationRetention.
    let next = Revision {
        number: before.revision.number + 1,
        tag: Uuid::new_v4(),
        ..before.revision
    };
    let id = Uuid::new_v4();
    store
        .pg_client()
        .await
        .execute(
            "UPDATE main.request_snapshot_revision SET revision = $1, tag = $2 WHERE singleton",
            &[&next.number, &next.tag],
        )
        .await
        .unwrap();
    store
        .binding
        .requests
        .committing(id, next, Change::ApplicationRetention);
    store.binding.requests.settle(id, true);

    // check_snapshot polls the matching revision and keeps the exact same view.
    store.check_snapshot().await.unwrap();
    assert!(Arc::ptr_eq(&published(&store).unwrap(), &before));
    assert_eq!(
        store.request_snapshot_metrics().reload_attempts,
        before_attempts
    );
}

#[tokio::test]
async fn standby_skips_reloads_within_minimum_interval_even_after_revision_advance() {
    let store = store().await;
    let local = store.term().local();
    store.scope.stage_request_snapshots(Some(local.clone()));
    assert!(store.scope.stage_once(local.clone()).await.unwrap());
    let first = store
        .scope
        .standby
        .candidate
        .lock()
        .unwrap()
        .clone()
        .unwrap();

    // Advance revision while standby candidate is fresh (< STANDBY_MIN_RELOAD_INTERVAL).
    change_limit(&store, "gitlab").await;
    assert!(!store.scope.stage_once(local.clone()).await.unwrap());
    let still = store
        .scope
        .standby
        .candidate
        .lock()
        .unwrap()
        .clone()
        .unwrap();
    assert!(Arc::ptr_eq(&first, &still));
    let first_revision = first.revision;
    drop(still);
    drop(first);

    // Once candidate age crosses STANDBY_MIN_RELOAD_INTERVAL, standby reloads.
    tokio::time::pause();
    let aged = Elapsed::now();
    tokio::time::advance(STANDBY_MIN_RELOAD_INTERVAL + Span::from_secs(1)).await;
    tokio::time::resume();
    {
        let mut candidate = store.scope.standby.candidate.lock().unwrap();
        let records = candidate.as_mut().unwrap();
        Arc::get_mut(records).unwrap().age = aged;
    }
    assert!(store.scope.stage_once(local).await.unwrap());
    let reloaded = store
        .scope
        .standby
        .candidate
        .lock()
        .unwrap()
        .clone()
        .unwrap();
    assert!(reloaded.revision.number > first_revision.number);
}

#[tokio::test]
async fn fast_header_admission_rejects_tampered_ledger_and_falls_back_to_full_catalog_after_refresh()
 {
    tokio::time::pause();
    let old = Elapsed::now();
    tokio::time::advance(Span::from_secs(300)).await;
    tokio::time::resume();
    let store = store().await;
    store.refresh_request_snapshot().await.unwrap();
    let permit = store.term().admit().unwrap();
    let local = store.term().local();
    assert!(matches!(
        store.publication_token(&permit, &local),
        TokenAcquisition::Ready(_, false, Some(_))
    ));

    // A fast reload near the catalog deadline must not postpone periodic
    // full-catalog verification: aging last_catalog_verified past its own
    // deadline forces a full-catalog reload even while view.age is fresh.
    change_limit(&store, "gitlab").await;
    assert_eq!(
        store.check_snapshot_inner().await.unwrap(),
        RefreshOutcome::Published
    );
    let fast_view = published(&store).unwrap();
    assert!(!fast_view.catalog_verified);

    {
        let mut state = store.binding.requests.state.write().unwrap();
        let verified = state.last_catalog_verified.as_mut().unwrap();
        verified.verified_at = old;
    }
    assert!(matches!(
        store.publication_token(&permit, &local),
        TokenAcquisition::Ready(_, true, Some(_))
    ));
    assert_eq!(
        store.check_snapshot_inner().await.unwrap(),
        RefreshOutcome::Published
    );
    let reverified = published(&store).unwrap();
    assert!(reverified.catalog_verified);
    assert!(reverified.incremental);
    assert_eq!(reverified.reloaded_domains, loader::DomainMask::NONE);
    assert_eq!(reverified.age, fast_view.age);
    assert_eq!(reverified.refresh_at, fast_view.refresh_at);
    assert!(Arc::ptr_eq(&reverified.identities, &fast_view.identities));
    assert_eq!(
        store
            .binding
            .requests
            .state
            .read()
            .unwrap()
            .last_catalog_verified
            .unwrap()
            .verified_at,
        reverified.loaded_at
    );

    // Pool invalidation expires cached catalog verification and forces a fresh
    // full-catalog reload even on a clean, recently verified view.
    assert!(matches!(
        store.publication_token(&permit, &local),
        TokenAcquisition::Ready(_, false, Some(_))
    ));
    let before_epoch = store.driver().pool_epoch();
    store.driver().invalidate_pools_for_test();
    assert_ne!(store.driver().pool_epoch(), before_epoch);
    assert!(matches!(
        store.publication_token(&permit, &local),
        TokenAcquisition::Ready(_, true, None)
    ));
    assert_eq!(
        store.check_snapshot_inner().await.unwrap(),
        RefreshOutcome::Published
    );
    let after_reconnect = published(&store).unwrap();
    assert!(after_reconnect.catalog_verified);
    assert_eq!(after_reconnect.pool_epoch, store.driver().pool_epoch());
    assert!(matches!(
        store.publication_token(&permit, &local),
        TokenAcquisition::Ready(_, false, Some(_))
    ));

    // Corrupting the migration ledger checksum causes fast header admission to fail closed.
    let db = store.pg_client().await;
    let orig: String = db
        .query_one(
            "SELECT checksum FROM main.schema_migrations WHERE version = $1",
            &[&crate::postgresql::schema::VERSION],
        )
        .await
        .unwrap()
        .get(0);
    let tampered = "0".repeat(64);
    db.execute(
        "UPDATE main.schema_migrations SET checksum = $1 WHERE version = $2",
        &[&tampered, &crate::postgresql::schema::VERSION],
    )
    .await
    .unwrap();
    assert!(
        Records::load(store.driver(), store.term().local(), false, None, |_| false)
            .await
            .is_err()
    );
    db.execute(
        "UPDATE main.schema_migrations SET checksum = $1 WHERE version = $2",
        &[&orig, &crate::postgresql::schema::VERSION],
    )
    .await
    .unwrap();
    assert!(
        Records::load(store.driver(), store.term().local(), false, None, |_| false)
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn failed_mandatory_reload_still_evicts_view_and_fences_oauth_on_header_drift() {
    let store = store().await;
    store
        .pg_client()
        .await
        .batch_execute(
            "INSERT INTO main.principals (principal_id,kind,status,created_at,updated_at,created_by)
             VALUES ('bob','user','active','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z','admin')",
        )
        .await
        .unwrap();
    let hasher = BrokerTokenHasher {
        key: Arc::new([53; 32]),
    };
    let issued = store
        .issue_broker_token(
            &hasher,
            BrokerTokenIssueRequest {
                principal_id: "alice".into(),
                name: "drift-failure-agent".into(),
                token_class: BrokerTokenClass::AgentInvoke,
                scopes: serde_json::json!({
                    "readOnly": true,
                    "allowedExecutionContexts": ["default"]
                }),
                expires_at: None,
                created_by: "admin".into(),
            },
        )
        .await
        .unwrap();
    let bob_issued = store
        .issue_broker_token(
            &hasher,
            BrokerTokenIssueRequest {
                principal_id: "bob".into(),
                name: "bob-corrupt-target".into(),
                token_class: BrokerTokenClass::AgentInvoke,
                scopes: serde_json::json!({
                    "readOnly": true,
                    "allowedExecutionContexts": ["default"]
                }),
                expires_at: None,
                created_by: "admin".into(),
            },
        )
        .await
        .unwrap();
    store.refresh_request_snapshot().await.unwrap();
    let access = store
        .oauth_access_version("alice", "registration", "version")
        .unwrap();
    let oauth_before = access.revision_for_test();

    // Narrow local write leaves a dirty view so check_snapshot_inner skips
    // loader::poll and goes directly into a mandatory rebuild.
    change_limit(&store, "gitlab").await;
    assert!(
        store
            .resolve_broker_token_for_request(&hasher, &issued.token)
            .await
            .unwrap()
            .1
            .is_some(),
        "clean token on narrow-dirty view should still resolve via snapshot"
    );

    // Externally disable alice (advancing revision) and corrupt active bob's
    // token scopes JSON so Records::load reads the new header and then fails
    // while streaming active identities.
    let db = store.pg_client().await;
    db.execute(
        "UPDATE main.principals SET status = 'disabled' WHERE principal_id = 'alice'",
        &[],
    )
    .await
    .unwrap();
    db.execute(
        "UPDATE main.broker_tokens SET scopes_json = '{' WHERE token_id = $1",
        &[&bob_issued.record.token_id],
    )
    .await
    .unwrap();

    assert!(
        store.check_snapshot_inner().await.is_err(),
        "corrupted projection row must fail the rebuild"
    );
    assert!(
        published(&store).is_none(),
        "observed unexplained header revision must evict cached view even when loading fails"
    );
    assert_ne!(
        access.revision_for_test(),
        oauth_before,
        "observed unexplained header revision must fence OAuth dispatch proofs even when loading fails"
    );
    assert!(
        store
            .resolve_broker_token_for_request(&hasher, &issued.token)
            .await
            .is_err(),
        "externally disabled principal must not retain cached authority after failed rebuild"
    );

    // Once the projection row is repaired, recovery publishes the disabled state.
    db.execute(
        "UPDATE main.broker_tokens SET scopes_json = $1 WHERE token_id = $2",
        &[
            &r#"{"readOnly":true,"allowedExecutionContexts":["default"]}"#,
            &bob_issued.record.token_id,
        ],
    )
    .await
    .unwrap();
    assert_eq!(
        store.check_snapshot_inner().await.unwrap(),
        RefreshOutcome::Published
    );
    assert!(!published(&store).unwrap().identities.is_active("alice"));
}

#[tokio::test]
async fn pending_local_commit_revision_does_not_spuriously_evict_view_on_discard() {
    let store = store().await;
    store.refresh_request_snapshot().await.unwrap();
    let v0 = published(&store).unwrap();
    let permit = store.term().admit().unwrap();
    let local = store.term().local();
    let TokenAcquisition::Ready(token, _, _) = store.publication_token(&permit, &local) else {
        panic!("expected ready token");
    };
    let access = store
        .oauth_access_version("alice", "registration", "version")
        .unwrap();
    let oauth_before = access.revision_for_test();

    // Simulate PostgreSQL exposing our own narrow commit before local settle().
    let db = store.pg_client().await;
    let pending_rev = Revision {
        number: v0.revision.number + 1,
        tag: Uuid::new_v4(),
        ..v0.revision
    };
    db.execute(
        "UPDATE main.request_snapshot_revision SET revision = $1, tag = $2 WHERE singleton",
        &[&pending_rev.number, &pending_rev.tag],
    )
    .await
    .unwrap();
    let pending_id = Uuid::new_v4();
    store.binding.requests.committing(
        pending_id,
        pending_rev,
        Change::Limit("alice".into(), "gitlab".into()),
    );

    let loaded = Records::load(store.driver(), store.term().local(), false, None, |_| false)
        .await
        .unwrap();
    assert_eq!(loaded.revision, pending_rev);

    // Publication discards with PendingCommit, but must preserve the live view
    // and OAuth proofs because pending_rev is our own pending commit.
    let outcome = store.publish_snapshot_with_kind(loaded, token, &permit, false);
    assert_eq!(
        outcome,
        PublishOutcome::Discarded(metrics::DiscardReason::PendingCommit)
    );
    assert!(Arc::ptr_eq(&published(&store).unwrap(), &v0));
    assert_eq!(access.revision_for_test(), oauth_before);
    assert_eq!(
        store.request_snapshot_metrics().view_evictions_change_all,
        0
    );

    // An external revision beyond the pending commit MUST still evict and fence.
    let external_rev = Revision {
        number: pending_rev.number + 1,
        tag: Uuid::new_v4(),
        ..pending_rev
    };
    db.execute(
        "UPDATE main.request_snapshot_revision SET revision = $1, tag = $2 WHERE singleton",
        &[&external_rev.number, &external_rev.tag],
    )
    .await
    .unwrap();
    let external_loaded =
        Records::load(store.driver(), store.term().local(), false, None, |_| false)
            .await
            .unwrap();
    let outcome = store.publish_snapshot_with_kind(external_loaded, token, &permit, false);
    assert_eq!(
        outcome,
        PublishOutcome::Discarded(metrics::DiscardReason::PendingCommit)
    );
    assert!(published(&store).is_none());
    assert_ne!(access.revision_for_test(), oauth_before);
    // Settling the earlier pending commit must not regress state.latest behind external_rev.
    store.binding.requests.settle(pending_id, true);
    assert_eq!(
        store.binding.requests.state.read().unwrap().latest,
        Some(external_rev)
    );
}

#[tokio::test]
async fn publication_conflicts_return_conflict_outcome_without_storage_failure_backoff() {
    let store = store().await;
    store.refresh_request_snapshot().await.unwrap();

    // Active material preparation returns Conflict(Deferred), not Err.
    let preparing = store.binding.requests.preparing();
    assert_eq!(
        store.refresh_request_snapshot_inner().await.unwrap(),
        RefreshOutcome::Conflict(ConflictKind::Deferred)
    );
    drop(preparing);

    // Conflict retry delays stay bounded by min_spacing (never 5s-60s failure backoff).
    let min_spacing = REBUILD_MIN_SPACING;
    assert_eq!(
        conflict_retry_delay(min_spacing, 0, ConflictKind::Deferred),
        Some(Span::from_millis(40))
    );
    assert_eq!(
        conflict_retry_delay(min_spacing, 1, ConflictKind::Deferred),
        Some(Span::from_millis(80))
    );
    assert_eq!(
        conflict_retry_delay(
            min_spacing,
            MAX_CONFLICT_RETRIES - 1,
            ConflictKind::Discarded
        ),
        Some(min_spacing)
    );
    assert_eq!(
        conflict_retry_delay(min_spacing, MAX_CONFLICT_RETRIES, ConflictKind::Deferred),
        Some(min_spacing)
    );
    assert_eq!(
        conflict_retry_delay(min_spacing, MAX_CONFLICT_RETRIES, ConflictKind::Discarded),
        None
    );
    assert!(failure_delay(Span::from_secs(5), 0) >= Span::from_secs(5));
}

#[tokio::test]
async fn observe_header_does_not_advance_token_across_concurrent_narrow_invalidation() {
    let store = store().await;
    let hasher = BrokerTokenHasher {
        key: Arc::new([61; 32]),
    };
    let issued = store
        .issue_broker_token(
            &hasher,
            BrokerTokenIssueRequest {
                principal_id: "alice".into(),
                name: "concurrent-pause-race".into(),
                token_class: BrokerTokenClass::AgentInvoke,
                scopes: serde_json::json!({
                    "readOnly": true,
                    "allowedExecutionContexts": ["default"]
                }),
                expires_at: None,
                created_by: "admin".into(),
            },
        )
        .await
        .unwrap();
    store.refresh_request_snapshot().await.unwrap();
    let permit = store.term().admit().unwrap();
    let local = store.term().local();
    let TokenAcquisition::Ready(token, _, _) = store.publication_token(&permit, &local) else {
        panic!("expected ready token");
    };
    let start_rev = published(&store).unwrap().revision;

    // External unexplained drift advances PG to start_rev + 1; the in-flight
    // reload captures that pre-pause snapshot.
    let db = store.pg_client().await;
    let unexplained_rev = Revision {
        number: start_rev.number + 1,
        tag: Uuid::new_v4(),
        ..start_rev
    };
    db.execute(
        "UPDATE main.request_snapshot_revision SET revision = $1, tag = $2 WHERE singleton",
        &[&unexplained_rev.number, &unexplained_rev.tag],
    )
    .await
    .unwrap();
    let pre_pause_records =
        Records::load(store.driver(), store.term().local(), true, None, |_| false)
            .await
            .unwrap();
    assert_eq!(pre_pause_records.revision, unexplained_rev);

    // Before observe_header runs, a local narrow invalidation commits at start_rev + 2
    // without bumping hard_epoch (simulating a narrow write advancing epoch and narrow_seq).
    let local_pause_rev = Revision {
        number: start_rev.number + 2,
        tag: Uuid::new_v4(),
        ..start_rev
    };
    let pause_id = Uuid::new_v4();
    store.binding.requests.committing(
        pause_id,
        local_pause_rev,
        Change::Token(issued.record.token_id.clone()),
    );
    store.binding.requests.settle(pause_id, true);

    // observe_header must evict the view and bump hard_epoch, preserve state.latest
    // at local_pause_rev, and refuse to advance token so pre_pause_records cannot
    // publish as clean.
    let obs = store
        .binding
        .requests
        .observe_header(unexplained_rev, token);
    assert!(obs.updated_token.is_none());
    assert!(!obs.allow_incremental);
    assert!(published(&store).is_none());
    assert_eq!(
        store.binding.requests.state.read().unwrap().latest,
        Some(local_pause_rev)
    );
    assert_eq!(
        store.publish_snapshot_with_kind(pre_pause_records, token, &permit, false),
        PublishOutcome::Discarded(metrics::DiscardReason::EpochChanged)
    );
    assert!(published(&store).is_none());
}

#[tokio::test]
async fn lower_database_revision_evicts_and_recovers_on_both_failed_and_successful_reloads() {
    let store = store().await;
    store
        .pg_client()
        .await
        .batch_execute(
            "INSERT INTO main.principals (principal_id,kind,status,created_at,updated_at,created_by)
             VALUES ('bob','user','active','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z','admin')",
        )
        .await
        .unwrap();
    let hasher = BrokerTokenHasher {
        key: Arc::new([59; 32]),
    };
    let alice_issued = store
        .issue_broker_token(
            &hasher,
            BrokerTokenIssueRequest {
                principal_id: "alice".into(),
                name: "lower-rev-alice".into(),
                token_class: BrokerTokenClass::AgentInvoke,
                scopes: serde_json::json!({
                    "readOnly": true,
                    "allowedExecutionContexts": ["default"]
                }),
                expires_at: None,
                created_by: "admin".into(),
            },
        )
        .await
        .unwrap();
    let bob_issued = store
        .issue_broker_token(
            &hasher,
            BrokerTokenIssueRequest {
                principal_id: "bob".into(),
                name: "lower-rev-bob".into(),
                token_class: BrokerTokenClass::AgentInvoke,
                scopes: serde_json::json!({
                    "readOnly": true,
                    "allowedExecutionContexts": ["default"]
                }),
                expires_at: None,
                created_by: "admin".into(),
            },
        )
        .await
        .unwrap();

    // Advance revision several steps so we can regress it to a strictly lower counter.
    change_limit(&store, "gitlab").await;
    change_limit(&store, "jira").await;
    store.refresh_request_snapshot().await.unwrap();
    let initial_rev = published(&store).unwrap().revision;
    assert!(initial_rev.number >= 3);

    // Part 1: Narrow-dirty view skips poll; DB regresses to a lower revision while
    // projection streaming fails. Must evict view and fence OAuth immediately.
    change_limit(&store, "confluence").await;
    let access = store
        .oauth_access_version("alice", "registration", "version")
        .unwrap();
    let oauth_before = access.revision_for_test();
    let lower_failed_rev = Revision {
        oauth: initial_rev.oauth + 1, // principal disable below
        number: initial_rev.number - 1,
        tag: Uuid::new_v4(),
        ..initial_rev
    };
    let db = store.pg_client().await;
    db.execute(
        "UPDATE main.principals SET status = 'disabled' WHERE principal_id = 'alice'",
        &[],
    )
    .await
    .unwrap();
    db.execute(
        "UPDATE main.broker_tokens SET scopes_json = '{' WHERE token_id = $1",
        &[&bob_issued.record.token_id],
    )
    .await
    .unwrap();
    db.execute(
        "UPDATE main.request_snapshot_revision SET revision = $1, tag = $2 WHERE singleton",
        &[&lower_failed_rev.number, &lower_failed_rev.tag],
    )
    .await
    .unwrap();

    assert!(store.check_snapshot_inner().await.is_err());
    assert!(
        published(&store).is_none(),
        "lower header revision must evict cached view even when projection load fails"
    );
    assert_ne!(
        access.revision_for_test(),
        oauth_before,
        "lower header revision must fence OAuth even when projection load fails"
    );
    assert!(
        store
            .resolve_broker_token_for_request(&hasher, &alice_issued.token)
            .await
            .is_err()
    );
    assert_eq!(
        store.binding.requests.state.read().unwrap().latest,
        Some(lower_failed_rev)
    );

    // Repair bob's row and re-enable alice to recover into a fresh view.
    db.execute(
        "UPDATE main.broker_tokens SET scopes_json = $1 WHERE token_id = $2",
        &[
            &r#"{"readOnly":true,"allowedExecutionContexts":["default"]}"#,
            &bob_issued.record.token_id,
        ],
    )
    .await
    .unwrap();
    db.execute(
        "UPDATE main.principals SET status = 'active' WHERE principal_id = 'alice'",
        &[],
    )
    .await
    .unwrap();
    assert_eq!(
        store.check_snapshot_inner().await.unwrap(),
        RefreshOutcome::Published
    );

    // Part 2: Narrow-dirty view + pool invalidation skips poll; DB regresses to a
    // strictly lower revision and projection streaming succeeds. Must fence OAuth
    // and publish the lower revision cleanly on the first pass (no StaleRevision loop).
    change_limit(&store, "gitlab").await;
    let before_success_rev = store.binding.requests.state.read().unwrap().latest.unwrap();
    let lower_ok_rev = Revision {
        oauth: before_success_rev.oauth + 1, // principal disable below
        number: before_success_rev.number - 2,
        tag: Uuid::new_v4(),
        ..before_success_rev
    };
    let oauth_before_ok = access.revision_for_test();
    db.execute(
        "UPDATE main.principals SET status = 'disabled' WHERE principal_id = 'alice'",
        &[],
    )
    .await
    .unwrap();
    db.execute(
        "UPDATE main.request_snapshot_revision SET revision = $1, tag = $2 WHERE singleton",
        &[&lower_ok_rev.number, &lower_ok_rev.tag],
    )
    .await
    .unwrap();
    store.driver().invalidate_pools_for_test();

    let discards_before = store.request_snapshot_metrics().reload_discarded_other;
    assert_eq!(
        store.check_snapshot_inner().await.unwrap(),
        RefreshOutcome::Published
    );
    assert_eq!(
        store.request_snapshot_metrics().reload_discarded_other,
        discards_before
    );
    assert_ne!(access.revision_for_test(), oauth_before_ok);
    let recovered = published(&store).unwrap();
    assert_eq!(recovered.revision, lower_ok_rev);
    assert!(!recovered.identities.is_active("alice"));
    assert!(recovered.catalog_verified);
}

#[tokio::test]
async fn fast_reload_discards_if_pool_invalidates_or_catalog_expires_mid_load() {
    tokio::time::pause();
    let old = Elapsed::now();
    tokio::time::advance(Span::from_secs(300)).await;
    tokio::time::resume();
    let store = store().await;
    store.refresh_request_snapshot().await.unwrap();
    let v0 = published(&store).unwrap();

    // Begin a fast-header load after a narrow edit.
    change_limit(&store, "gitlab").await;
    let permit = store.term().admit().unwrap();
    let local = store.term().local();
    let TokenAcquisition::Ready(token, full_catalog, _) = store.publication_token(&permit, &local)
    else {
        panic!("expected ready token");
    };
    assert!(!full_catalog);
    let fast_records = Records::load(store.driver(), local, false, None, |_| false)
        .await
        .unwrap();
    assert!(!fast_records.catalog_verified);

    // Case 1: Catalog verification deadline expires while the fast load is in flight.
    {
        let mut state = store.binding.requests.state.write().unwrap();
        let saved = state.last_catalog_verified.as_mut().unwrap();
        saved.verified_at = old;
    }
    assert_eq!(
        store.publish_snapshot_with_kind(fast_records.clone(), token, &permit, false),
        PublishOutcome::Discarded(metrics::DiscardReason::CatalogStale)
    );
    assert!(Arc::ptr_eq(&published(&store).unwrap(), &v0));

    // Restore fresh verification timestamp, then invalidate the pool mid-load.
    {
        let mut state = store.binding.requests.state.write().unwrap();
        let saved = state.last_catalog_verified.as_mut().unwrap();
        saved.verified_at = Elapsed::now();
    }
    store.driver().invalidate_pools_for_test();
    assert_eq!(
        store.publish_snapshot_with_kind(fast_records, token, &permit, false),
        PublishOutcome::Discarded(metrics::DiscardReason::CatalogStale)
    );
    assert!(Arc::ptr_eq(&published(&store).unwrap(), &v0));

    // Next check runs a full-catalog reload bound to the new pool epoch.
    assert_eq!(
        store.check_snapshot_inner().await.unwrap(),
        RefreshOutcome::Published
    );
    let refreshed = published(&store).unwrap();
    assert!(refreshed.catalog_verified);
    assert_eq!(refreshed.pool_epoch, store.driver().pool_epoch());
}

#[tokio::test]
async fn unsettled_retention_commit_wakes_worker_and_resolves_without_rebuilding() {
    let store = store().await;
    store.refresh_request_snapshot().await.unwrap();
    let v0 = published(&store).unwrap();
    let before_attempts = store.request_snapshot_metrics().reload_attempts;

    // A normal settled ApplicationRetention commit must not wake the worker.
    let wake_check = store.binding.requests.wake.notified();
    let tx = store
        .begin(Class::Exclusive)
        .await
        .unwrap()
        .changing(Change::ApplicationRetention);
    tx.execute(
        "UPDATE main.request_snapshot_revision SET revision = revision + 1, tag = gen_random_uuid() WHERE singleton",
        &[],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert!(
        timeout(Span::from_millis(50), wake_check).await.is_err(),
        "settled retention commit should not wake the snapshot worker"
    );

    // Hold a retention COMMIT on a deferred constraint trigger, then cancel the
    // future so the commit outcome is unknown and pending remains set.
    let observer = store.pg_client().await;
    observer
        .batch_execute(
            "CREATE FUNCTION main.hold_retention_commit() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN PERFORM pg_advisory_xact_lock(1094795856, 917); RETURN NULL; END; $$;
             CREATE CONSTRAINT TRIGGER hold_retention_commit AFTER UPDATE ON main.request_snapshot_revision
             DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION main.hold_retention_commit();
             SELECT pg_advisory_lock(1094795856, 917)",
        )
        .await
        .unwrap();
    {
        let retention = async {
            let tx = store
                .begin(Class::Exclusive)
                .await
                .unwrap()
                .changing(Change::ApplicationRetention);
            tx.execute(
                "UPDATE main.request_snapshot_revision SET revision = revision + 1, tag = gen_random_uuid() WHERE singleton",
                &[],
            )
            .await
            .unwrap();
            let _ = tx.commit().await;
        };
        tokio::pin!(retention);
        tokio::select! {
            _ = &mut retention => panic!("retention commit was not held"),
            _ = sleep(Span::from_secs(6)) => panic!("retention writer failed to enter COMMIT"),
            _ = async {
                while !observer
                    .query_one(
                        "SELECT EXISTS(SELECT FROM pg_locks WHERE locktype='advisory' AND classid=1094795856 AND objid=917 AND NOT granted)",
                        &[],
                    )
                    .await
                    .unwrap()
                    .get::<_, bool>(0)
                {
                    sleep(Span::from_millis(5)).await;
                }
            } => {}
        }
    }
    timeout(Span::from_secs(1), store.binding.requests.wake.notified())
        .await
        .expect("cancelled retention commit must wake receipt recovery");

    observer
        .batch_execute(
            "SELECT pg_advisory_unlock(1094795856, 917);
             DROP TRIGGER hold_retention_commit ON main.request_snapshot_revision;
             DROP FUNCTION main.hold_retention_commit()",
        )
        .await
        .unwrap();

    // Resolving the pending retention receipt clears pending and keeps v0 with zero rebuilds.
    assert_eq!(
        store.check_snapshot_inner().await.unwrap(),
        RefreshOutcome::Clean
    );
    assert!(
        store
            .binding
            .requests
            .state
            .read()
            .unwrap()
            .pending
            .is_none()
    );
    assert!(Arc::ptr_eq(&published(&store).unwrap(), &v0));
    assert_eq!(
        store.request_snapshot_metrics().reload_attempts,
        before_attempts
    );
}

#[tokio::test]
async fn incremental_reloads_reuse_unchanged_domains_and_preserve_full_read_lifetime() {
    use super::super::loader::DomainMask;
    use crate::{
        CredentialManagementPurpose, CredentialWriteRequest,
        managed_store::{PrincipalWriteRequest, oauth::ReconciledRegistration},
    };

    let store = store().await;
    let hasher = BrokerTokenHasher {
        key: Arc::new([71; 32]),
    };
    let ring = CredentialKeyRing {
        active_key: "k1".into(),
        keys: Arc::new(BTreeMap::from([("k1".into(), [9_u8; 32])])),
    };

    // Seed baseline data across domains.
    store
        .create_principal(
            PrincipalWriteRequest {
                principal_id: "bob".into(),
                kind: "user".into(),
                display_name: None,
                email: None,
                external_subject: None,
                created_by: "admin".into(),
                role: crate::PrincipalRole::User,
                self_service_enabled: None,
                agent_token_issuance: Default::default(),
            },
            &crate::ConfiguredExecutionContexts::from_config(None).unwrap(),
        )
        .await
        .unwrap();
    let tok_id = store
        .issue_broker_token(
            &hasher,
            crate::BrokerTokenIssueRequest {
                principal_id: "alice".into(),
                name: "inc-tok".into(),
                token_class: crate::BrokerTokenClass::AgentInvoke,
                scopes: serde_json::json!({"readOnly": false, "allowedExecutionContexts": ["default"]}),
                expires_at: None,
                created_by: "admin".into(),
            },
        )
        .await
        .unwrap()
        .record
        .token_id;
    change_limit(&store, "gitlab").await;
    store
        .create_username_binding("alice", "linux", "alice", false, "admin")
        .await
        .unwrap();
    store
        .upsert_user_credential(
            &ring,
            CredentialWriteRequest {
                owner_principal_id: "alice".into(),
                service: "gitlab".into(),
                name: "default".into(),
                profile: "pat".into(),
                credential_kind: "bearer_token".into(),
                secret: serde_json::json!({"token": "secret-v1"}),
                metadata: serde_json::json!({}),
                actor: "admin".into(),
            },
            CredentialManagementPurpose::Administrative,
        )
        .await
        .unwrap();
    store
        .oauth_reconcile(
            &ring,
            &BTreeMap::from([(
                "reg-1".into(),
                ReconciledRegistration {
                    fingerprint: "fp-1".into(),
                    credential_revision: "rev-1".into(),
                    revokes: false,
                },
            )]),
            None,
        )
        .await
        .unwrap();

    // Initial load must be a full catalog + all-domains load.
    store.refresh_request_snapshot().await.unwrap();
    let base = published(&store).unwrap();
    assert!(base.catalog_verified);
    assert!(!base.incremental);
    assert_eq!(base.reloaded_domains, DomainMask::ALL);
    let base_age = base.age;
    let base_origin = base.origin;
    let base_refresh_at = base.refresh_at;

    // 1. Token edit -> reloads ONLY identities; all other 6 domain Arcs stay ptr_eq.
    store.pause_broker_token(&tok_id, "admin").await.unwrap();
    store.refresh_request_snapshot().await.unwrap();
    let after_tok = published(&store).unwrap();
    assert!(!after_tok.catalog_verified);
    assert!(after_tok.incremental);
    assert_eq!(after_tok.reloaded_domains, DomainMask::IDENTITIES);
    assert_eq!(after_tok.age, base_age);
    assert_eq!(after_tok.origin, base_origin);
    assert_eq!(after_tok.refresh_at, base_refresh_at);
    assert!(!Arc::ptr_eq(&after_tok.identities, &base.identities));
    assert!(Arc::ptr_eq(&after_tok.attested, &base.attested));
    assert!(Arc::ptr_eq(&after_tok.oauth, &base.oauth));
    assert!(Arc::ptr_eq(&after_tok.imports, &base.imports));
    assert!(Arc::ptr_eq(&after_tok.resources, &base.resources));
    assert!(Arc::ptr_eq(&after_tok.credentials, &base.credentials));
    assert!(Arc::ptr_eq(&after_tok.limits, &base.limits));

    // 2. Service limit edit -> reloads ONLY limits; verifies active principal against reused identities.
    store
        .upsert_principal_service_limit(PrincipalServiceLimitWriteRequest {
            principal_id: "alice".into(),
            service: "gitlab".into(),
            actor: "admin".into(),
            limit: crate::InvocationLimit::new(19, 60).unwrap(),
        })
        .await
        .unwrap();
    store.refresh_request_snapshot().await.unwrap();
    let after_limit = published(&store).unwrap();
    assert!(after_limit.incremental);
    assert_eq!(after_limit.reloaded_domains, DomainMask::LIMITS);
    assert_eq!(
        after_limit.limits[&("alice".into(), "gitlab".into())].requests,
        19
    );
    assert!(Arc::ptr_eq(&after_limit.identities, &after_tok.identities));
    assert!(Arc::ptr_eq(&after_limit.attested, &after_tok.attested));
    assert!(Arc::ptr_eq(&after_limit.oauth, &after_tok.oauth));
    assert!(Arc::ptr_eq(&after_limit.imports, &after_tok.imports));
    assert!(Arc::ptr_eq(&after_limit.resources, &after_tok.resources));
    assert!(Arc::ptr_eq(
        &after_limit.credentials,
        &after_tok.credentials
    ));
    assert!(!Arc::ptr_eq(&after_limit.limits, &after_tok.limits));

    // 3. Username binding edit -> reloads ONLY attested.
    store
        .create_username_binding("bob", "linux", "bob", true, "admin")
        .await
        .unwrap();
    store.refresh_request_snapshot().await.unwrap();
    let after_attested = published(&store).unwrap();
    assert!(after_attested.incremental);
    assert_eq!(after_attested.reloaded_domains, DomainMask::ATTESTED);
    assert!(Arc::ptr_eq(
        &after_attested.identities,
        &after_limit.identities
    ));
    assert!(!Arc::ptr_eq(
        &after_attested.attested,
        &after_limit.attested
    ));
    assert!(Arc::ptr_eq(&after_attested.oauth, &after_limit.oauth));
    assert!(Arc::ptr_eq(&after_attested.imports, &after_limit.imports));
    assert!(Arc::ptr_eq(
        &after_attested.resources,
        &after_limit.resources
    ));
    assert!(Arc::ptr_eq(
        &after_attested.credentials,
        &after_limit.credentials
    ));
    assert!(Arc::ptr_eq(&after_attested.limits, &after_limit.limits));

    // 4. Credential write -> reloads ONLY credentials and refreshes material proofs.
    store
        .upsert_user_credential(
            &ring,
            CredentialWriteRequest {
                owner_principal_id: "bob".into(),
                service: "gitlab".into(),
                name: "default".into(),
                profile: "pat".into(),
                credential_kind: "bearer_token".into(),
                secret: serde_json::json!({"token": "bob-secret-v1"}),
                metadata: serde_json::json!({}),
                actor: "admin".into(),
            },
            CredentialManagementPurpose::Administrative,
        )
        .await
        .unwrap();
    store.refresh_request_snapshot().await.unwrap();
    let after_cred = published(&store).unwrap();
    assert!(after_cred.incremental);
    assert_eq!(after_cred.reloaded_domains, DomainMask::CREDENTIALS);
    assert!(after_cred.credentials.contains_key(&(
        "bob".into(),
        "gitlab".into(),
        "default".into()
    )));
    assert!(Arc::ptr_eq(
        &after_cred.identities,
        &after_attested.identities
    ));
    assert!(Arc::ptr_eq(&after_cred.attested, &after_attested.attested));
    assert!(Arc::ptr_eq(&after_cred.oauth, &after_attested.oauth));
    assert!(Arc::ptr_eq(&after_cred.imports, &after_attested.imports));
    assert!(Arc::ptr_eq(
        &after_cred.resources,
        &after_attested.resources
    ));
    assert!(!Arc::ptr_eq(
        &after_cred.credentials,
        &after_attested.credentials
    ));
    assert!(Arc::ptr_eq(&after_cred.limits, &after_attested.limits));

    // 5. OAuth slot edit -> reloads ONLY oauth.
    let slot = crate::oauth::SlotState {
        generation: "gen-1".into(),
        config_fingerprint: "fp-1".into(),
        credential_revision: "rev-1".into(),
        flows: BTreeMap::new(),
        connection: None,
    };
    store
        .oauth_update(&ring, "alice", "reg-1", "fp-1", async |_, _| {
            Ok((Some(slot), ()))
        })
        .await
        .unwrap();
    store.refresh_request_snapshot().await.unwrap();
    let after_oauth = published(&store).unwrap();
    assert!(after_oauth.incremental);
    assert_eq!(after_oauth.reloaded_domains, DomainMask::OAUTH);
    assert!(Arc::ptr_eq(&after_oauth.identities, &after_cred.identities));
    assert!(Arc::ptr_eq(&after_oauth.attested, &after_cred.attested));
    assert!(!Arc::ptr_eq(&after_oauth.oauth, &after_cred.oauth));
    assert!(Arc::ptr_eq(&after_oauth.imports, &after_cred.imports));
    assert!(Arc::ptr_eq(&after_oauth.resources, &after_cred.resources));
    assert!(Arc::ptr_eq(
        &after_oauth.credentials,
        &after_cred.credentials
    ));
    assert!(Arc::ptr_eq(&after_oauth.limits, &after_cred.limits));

    // Budget must remain identical to a fresh full load of the exact same DB state.
    let fresh_full = Records::load(store.driver(), store.term().local(), true, None, |_| false)
        .await
        .unwrap();
    assert_eq!(after_oauth.budget, fresh_full.budget);
    assert_eq!(after_oauth.age, base_age);
    assert!(store.request_snapshot_metrics().reload_incremental >= 5);
}

#[tokio::test]
async fn cross_domain_edits_reload_all_dependent_domains_and_guard_anomalies() {
    use super::super::loader::DomainMask;
    use crate::managed_store::{GroupWriteRequest, PrincipalWriteRequest};

    let store = store().await;
    store
        .create_principal(
            PrincipalWriteRequest {
                principal_id: "carol".into(),
                kind: "user".into(),
                display_name: None,
                email: None,
                external_subject: None,
                created_by: "admin".into(),
                role: crate::PrincipalRole::User,
                self_service_enabled: None,
                agent_token_issuance: Default::default(),
            },
            &crate::ConfiguredExecutionContexts::from_config(None).unwrap(),
        )
        .await
        .unwrap();
    store.refresh_request_snapshot().await.unwrap();
    let v0 = published(&store).unwrap();

    // 1. create_group uses Change::All (view evicted) -> full reload.
    store
        .create_group(
            GroupWriteRequest {
                agent_token_issuance: Default::default(),
                auto_enroll_new_microsoft_users: false,
                group_id: "team".into(),
                display_name: None,
                description: None,
                created_by: "admin".into(),
            },
            &crate::ConfiguredExecutionContexts::from_config(None).unwrap(),
        )
        .await
        .unwrap();
    store.refresh_request_snapshot().await.unwrap();
    let v1 = published(&store).unwrap();
    assert!(!v1.incremental);
    assert_eq!(v1.reloaded_domains, DomainMask::ALL);

    // 2. A guarded Change::Principal edit on main.principals (e.g. Microsoft login
    //    binding) keeps state.view alive and incrementally reloads all 5 dependent
    //    domains (identities, attested, oauth, credentials, limits) while reusing
    //    imports and resources.
    {
        let tx = store
            .begin(Class::Exclusive)
            .await
            .unwrap()
            .changing(Change::Principal("carol".into()));
        tx.execute(
            "UPDATE main.principals SET role = 'admin' WHERE principal_id = 'carol'",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    store.refresh_request_snapshot().await.unwrap();
    let v2 = published(&store).unwrap();
    assert!(v2.incremental);
    assert_eq!(
        v2.reloaded_domains.to_string(),
        "identities,attested,oauth,credentials,limits"
    );
    assert!(v2.identities.is_active("carol"));
    assert!(!Arc::ptr_eq(&v2.identities, &v1.identities));
    assert!(!Arc::ptr_eq(&v2.attested, &v1.attested));
    assert!(!Arc::ptr_eq(&v2.oauth, &v1.oauth));
    assert!(!Arc::ptr_eq(&v2.credentials, &v1.credentials));
    assert!(!Arc::ptr_eq(&v2.limits, &v1.limits));
    assert!(Arc::ptr_eq(&v2.imports, &v1.imports));
    assert!(Arc::ptr_eq(&v2.resources, &v1.resources));

    // 2b. A guarded Change::Principal edit on main.application_access reloads
    //     identities + attested while reusing the other 5 domains.
    {
        let tx = store
            .begin(Class::Exclusive)
            .await
            .unwrap()
            .changing(Change::Principal("carol".into()));
        tx.execute(
            "INSERT INTO main.application_access
               (access_id,principal_id,application_id,enabled,read_only,version,
                created_at,connected_at,updated_at,updated_by)
             VALUES ('acc-cross','carol','app-x',1,0,1,'t','t','t','admin')",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    store.refresh_request_snapshot().await.unwrap();
    let v2b = published(&store).unwrap();
    assert!(v2b.incremental);
    assert_eq!(v2b.reloaded_domains.to_string(), "identities,attested");
    assert!(!Arc::ptr_eq(&v2b.identities, &v2.identities));
    assert!(!Arc::ptr_eq(&v2b.attested, &v2.attested));
    assert!(Arc::ptr_eq(&v2b.oauth, &v2.oauth));
    assert!(Arc::ptr_eq(&v2b.imports, &v2.imports));
    assert!(Arc::ptr_eq(&v2b.resources, &v2.resources));
    assert!(Arc::ptr_eq(&v2b.credentials, &v2.credentials));
    assert!(Arc::ptr_eq(&v2b.limits, &v2.limits));

    // 3. Direct SQL bump of revision/tag WITHOUT updating domain counters -> unexplained drift
    //    forces a complete all-domains reload (never trusts unchanged domain counters).
    let db = store.pg_client().await;
    db.execute(
        "UPDATE main.request_snapshot_revision SET revision = revision + 1, tag = gen_random_uuid() WHERE singleton",
        &[],
    )
    .await
    .unwrap();
    assert_eq!(
        store.check_snapshot_inner().await.unwrap(),
        RefreshOutcome::Published
    );
    let v3 = published(&store).unwrap();
    assert!(!v3.incremental);
    assert_eq!(v3.reloaded_domains, DomainMask::ALL);
    assert_ne!(v3.age, v0.age);

    // 4. Synthetic domain-counter regression in DB: Records::load detects non-monotonic
    //    domain counters and falls back to a full reload even when allow_incremental is true.
    change_limit(&store, "gitlab").await;
    store.refresh_request_snapshot().await.unwrap();
    let v4 = published(&store).unwrap();
    assert!(v4.domains.limits > 0);
    db.execute(
        "UPDATE main.request_snapshot_revision SET limits_revision = 0 WHERE singleton",
        &[],
    )
    .await
    .unwrap();
    let regressed = Records::load(
        store.driver(),
        store.term().local(),
        false,
        Some(v4.clone()),
        |_| true,
    )
    .await
    .unwrap();
    assert!(!regressed.incremental);
    assert_eq!(regressed.reloaded_domains, DomainMask::ALL);
}

#[tokio::test]
async fn rolled_back_narrow_write_republishes_with_zero_reloaded_domains() {
    use super::super::loader::DomainMask;

    let store = store().await;
    store.refresh_request_snapshot().await.unwrap();
    let v0 = published(&store).unwrap();
    assert!(!v0.incremental);

    // Record a narrow write that rolls back in PostgreSQL: DB revision and domain
    // counters remain equal to v0, so recovery republishes a clean view with zero
    // projection queries and reuses all 7 immutable domain Arcs.
    let tx_id = Uuid::new_v4();
    let rolled_back_rev = Revision {
        number: v0.revision.number + 1,
        tag: Uuid::new_v4(),
        ..v0.revision
    };
    store.binding.requests.committing(
        tx_id,
        rolled_back_rev,
        Change::Limit("alice".into(), "gitlab".into()),
    );
    store.binding.requests.settle(tx_id, false);
    store.refresh_request_snapshot().await.unwrap();

    let v1 = published(&store).unwrap();
    assert!(v1.incremental);
    assert_eq!(v1.reloaded_domains, DomainMask::NONE);
    assert_eq!(v1.revision, v0.revision);
    assert!(Arc::ptr_eq(&v1.identities, &v0.identities));
    assert!(Arc::ptr_eq(&v1.attested, &v0.attested));
    assert!(Arc::ptr_eq(&v1.oauth, &v0.oauth));
    assert!(Arc::ptr_eq(&v1.imports, &v0.imports));
    assert!(Arc::ptr_eq(&v1.resources, &v0.resources));
    assert!(Arc::ptr_eq(&v1.credentials, &v0.credentials));
    assert!(Arc::ptr_eq(&v1.limits, &v0.limits));
    assert_eq!(
        store
            .binding
            .requests
            .state
            .read()
            .unwrap()
            .view
            .as_ref()
            .unwrap()
            .dirty_count(),
        0
    );
}

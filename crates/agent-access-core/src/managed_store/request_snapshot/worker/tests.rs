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

#[tokio::test]
async fn expiry_is_measured_from_loading_even_if_the_same_revision_is_polled() {
    tokio::time::pause();
    let old = Elapsed::now();
    tokio::time::advance(LIFETIME).await;
    tokio::time::resume();
    let store = store().await;
    let mut stale = Records::load(store.driver(), store.term().local())
        .await
        .unwrap();
    Arc::get_mut(&mut stale).unwrap().age = old;
    assert!(store.adopt(stale).await.is_err());
    store.refresh_request_snapshot().await.unwrap();
    let revision = published(&store).unwrap().revision;
    {
        let mut state = store.binding.requests.state.lock().unwrap();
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

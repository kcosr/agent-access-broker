use super::*;
use crate::postgresql::test_support::ManagedFixture;

const VERSIONS: PolicyVersions = PolicyVersions {
    generation: 0,
    catalog: 0,
};

async fn managed(enforce: bool) -> ManagedStore {
    let fixture = ManagedFixture::new().await;
    let mut config = fixture.config();
    config.max_data_connections = 1;
    config.request_snapshot_poll_interval = Span::from_secs(2);
    config.policy_max_age = enforce.then(|| Span::from_secs(30));
    let store =
        Arc::new(StorageScope::new(Driver::new(&config))).bind(fixture.store().term().clone());
    store.binding.policy.state.lock().unwrap().publish(VERSIONS);
    store
}

fn sample(store: &ManagedStore, versions: PolicyVersions, at: Elapsed) {
    store.observe_policy(
        versions,
        at,
        store.term().observed_admission(),
        store.driver().pool_epoch(),
    );
}

#[tokio::test]
async fn expiry_uses_read_start_and_only_matching_fresh_evidence_can_reopen() {
    let store = managed(true).await;
    let policy = &store.binding.policy;
    let allowed = || policy.state.lock().unwrap().allows(&store, VERSIONS);
    assert!(!allowed());
    tokio::time::pause();
    let started = Elapsed::now();
    tokio::time::advance(Span::from_secs(3)).await;
    sample(&store, VERSIONS, started);
    assert!(allowed());
    tokio::time::advance(Span::from_secs(27)).await;
    assert!(!allowed());
    assert_eq!(policy.state.lock().unwrap().status(&store).0, "expired");
    sample(&store, VERSIONS, started);
    assert!(!allowed());
    sample(&store, VERSIONS, Elapsed::now());
    assert!(allowed());
    let old_pool = store.driver().pool_epoch();
    store.driver().invalidate_pools_for_test();
    assert!(allowed());
    tokio::time::advance(Span::from_secs(20)).await;
    store.observe_policy(
        VERSIONS,
        Elapsed::now(),
        store.term().observed_admission(),
        old_pool,
    );
    tokio::time::advance(Span::from_secs(10)).await;
    assert!(!allowed());
    sample(&store, VERSIONS, Elapsed::now());
    assert!(allowed());
}

#[tokio::test]
async fn forward_drift_and_local_winner_neither_interrupt_nor_extend_the_deadline() {
    let store = managed(true).await;
    let policy = &store.binding.policy;
    tokio::time::pause();
    let version = |generation| PolicyVersions {
        generation,
        catalog: 9,
    };
    policy.state.lock().unwrap().publish(version(13));
    let first = Elapsed::now();
    sample(&store, version(13), first);
    tokio::time::advance(Span::from_secs(10)).await;
    let overlapping = Elapsed::now();
    tokio::time::advance(Span::from_secs(1)).await;
    sample(&store, version(14), Elapsed::now());
    {
        let mut state = policy.state.lock().unwrap();
        assert!(state.pending());
        assert!(state.allows(&store, version(13)));
        state.publish(version(15));
        assert!(state.allows(&store, version(15)));
        assert!(!state.pending());
    }
    sample(&store, version(14), overlapping);
    store.driver().invalidate_pools_for_test();
    tokio::time::advance(Span::from_secs(19)).await;
    let state = policy.state.lock().unwrap();
    assert!(!state.pending());
    assert_eq!(state.confirmed.unwrap().at, first);
    assert!(!state.allows(&store, version(15)));
}

#[tokio::test]
async fn a_late_match_cannot_erase_a_newer_observation_or_hide_a_regression() {
    let store = managed(true).await;
    tokio::time::pause();
    let first = Elapsed::now();
    sample(&store, VERSIONS, first);
    tokio::time::advance(Span::from_secs(1)).await;
    let overlapping = Elapsed::now();
    tokio::time::advance(Span::from_secs(1)).await;
    let ahead = PolicyVersions {
        generation: 15,
        catalog: 9,
    };
    sample(&store, ahead, Elapsed::now());
    sample(&store, VERSIONS, overlapping);
    {
        let mut state = store.binding.policy.state.lock().unwrap();
        assert!(state.pending());
        assert!(state.recheck.is_none());
        assert_eq!(state.confirmed.unwrap().at, first);
        assert!(state.allows(&store, VERSIONS));
        state.publish(PolicyVersions {
            generation: 13,
            catalog: 9,
        });
        assert_eq!(state.high.unwrap().0, ahead);
    }
    sample(
        &store,
        PolicyVersions {
            generation: 14,
            catalog: 9,
        },
        Elapsed::now(),
    );
    sample(&store, ahead, Elapsed::now());
    let state = store.binding.policy.state.lock().unwrap();
    assert_eq!(state.high.unwrap().0, ahead);
    assert!(state.recheck.is_some());
}

#[tokio::test]
async fn observation_only_does_not_interrupt_decisions_on_timeout() {
    let store = managed(false).await;
    sample(&store, VERSIONS, Elapsed::now());
    tokio::time::pause();
    tokio::time::advance(Span::from_secs(600)).await;
    let state = store.binding.policy.state.lock().unwrap();
    assert_eq!(state.status(&store).0, "delayed");
    assert!(state.allows(&store, VERSIONS));
}

#[tokio::test]
async fn fallback_confirms_with_preload_busy_and_recovers_after_data_saturation() {
    let store = managed(true).await;
    let held = store.driver().begin(Class::Preload).await.unwrap();
    let data = store.driver().begin(Class::Read).await.unwrap();
    let publication = PublicationLock::new(());
    assert!(!store.recheck_policy(Span::from_secs(2)).await);
    assert!(
        !store
            .binding
            .policy
            .state
            .lock()
            .unwrap()
            .allows(&store, VERSIONS)
    );
    data.rollback().await.unwrap();
    // Simulate missing observations from the regular worker. Both the
    // initial check and another due check must reach the primary.
    // A routine confirmation does not wait for an unrelated publisher.
    let _busy = publication.lock().await;
    let watch = store.confirm_policy();
    let check = async {
        let first = Elapsed::now();
        loop {
            if store
                .binding
                .policy
                .state
                .lock()
                .unwrap()
                .confirmed
                .is_some_and(|s| {
                    s.at > first
                        && first.elapsed().saturating_sub(s.at.elapsed()) >= Span::from_secs(3)
                })
            {
                break;
            }
            tokio::time::sleep(Span::from_millis(20)).await;
        }
    };
    tokio::select! {
        _ = watch => panic!("monitor stopped"),
        result = tokio::time::timeout(Span::from_secs(10),check) => result.unwrap(),
    }
    assert!(
        store
            .binding
            .policy
            .state
            .lock()
            .unwrap()
            .allows(&store, VERSIONS)
    );
    assert!(store.term().serving());
    held.rollback().await.unwrap();
}

#[tokio::test]
async fn valid_header_confirms_policy_even_when_request_data_exceeds_the_row_limit() {
    let store = managed(true).await;
    let tx = store.driver().begin(Class::Exclusive).await.unwrap();
    tx.batch_execute(
        "INSERT INTO main.principals(principal_id,kind,status,created_at,updated_at,created_by)
         VALUES ('alice','user','active','t','t','admin');
         INSERT INTO main.broker_tokens
           (token_id,token_hash,principal_id,name,token_class,scopes_json,created_at,created_by)
         VALUES ('agent','h','alice','name','agent_invoke',repeat(' ',2097152)||'{}','t','admin')",
    )
    .await
    .unwrap();
    tx.commit_if(|| true).await.unwrap();
    let policy = &store.binding.policy;
    let allowed = || policy.state.lock().unwrap().allows(&store, VERSIONS);
    assert!(!allowed());
    assert!(matches!(
        store.refresh_request_snapshot().await,
        Err(ManagedStoreError::Unavailable(reason)) if reason == "request snapshot size limit"
    ));
    assert!(allowed());
    assert!(store.with_request_view(|_| ()).is_none());
}

#[tokio::test]
async fn the_fallback_reconciles_request_data_before_confirming_policy() {
    let store = managed(true).await;
    store.refresh_request_snapshot().await.unwrap();
    assert!(store.with_request_view(|_| ()).is_some());
    let held = store.driver().begin(Class::Preload).await.unwrap();
    let tx = store.driver().begin(Class::Exclusive).await.unwrap();
    tx.batch_execute(
        "INSERT INTO main.principals(principal_id,kind,status,created_at,updated_at,created_by)
         VALUES ('alice','user','active','t','t','admin')",
    )
    .await
    .unwrap();
    tx.commit_if(|| true).await.unwrap();
    assert!(store.recheck_policy(Span::from_secs(5)).await);
    assert!(store.with_request_view(|_| ()).is_none());
    assert!(
        store
            .binding
            .policy
            .state
            .lock()
            .unwrap()
            .allows(&store, VERSIONS)
    );
    held.rollback().await.unwrap();
}

#[tokio::test]
async fn crossed_publications_order_one_new_read_without_blocking_or_inventing_history() {
    let store = managed(true).await;
    for (old, hint) in [((14, 9), (13, 10)), ((13, 10), (14, 9))] {
        let mut state = State::default();
        let pair = |(generation, catalog)| PolicyVersions {
            generation,
            catalog,
        };
        let delayed = Elapsed::now();
        state.publish(pair(old));
        state.confirm(Sample::start(&store));
        assert!(state.note(pair(hint), delayed));
        assert_eq!(state.high.unwrap().0, pair(old));
        assert!(state.recheck.is_none());
        assert!(state.pending());
        assert!(state.allows(&store, pair(old)));
    }
}

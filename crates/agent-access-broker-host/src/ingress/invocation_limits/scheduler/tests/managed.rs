//! Managed edits are serialized with charging, without the lifecycle epoch.
use super::*;
use std::sync::atomic::AtomicBool;

fn configured(rate: InvocationLimit) -> Arc<InvocationLimiter> {
    Arc::new(InvocationLimiter::for_runtime(limits(Some(rate), None)))
}

fn edit(limiter: &InvocationLimiter, rate: InvocationLimit) {
    limiter.publish_managed(limits(Some(rate), None), &["jira".into()], || true);
}

fn default_request(limiter: &InvocationLimiter, wait: u64) -> InvocationAdmissionRequest {
    let mut req = request(limiter, limit(1, 10), wait);
    req.resolve_limit = Arc::new(|| Box::pin(async { Ok(PrincipalSetting::ServiceDefault) }));
    req
}

async fn forecast(limiter: &Arc<InvocationLimiter>) -> InvocationObservationValues {
    limiter
        .observe(
            0,
            "alice",
            "jira",
            Duration::from_secs(20),
            default_request(limiter, 20).resolve_limit,
        )
        .await
        .unwrap()
        .invocations
}

#[tokio::test(start_paused = true)]
async fn changed_default_releases_only_eligible_fifo_heads_without_new_store_reads() {
    let rate = limit(1, 10);
    let limiter = configured(rate);
    let reads = Arc::new(AtomicUsize::new(0));
    let enqueue = || {
        let reads = reads.clone();
        let mut req = default_request(&limiter, 20);
        req.resolve_limit = Arc::new(move || {
            reads.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(PrincipalSetting::ServiceDefault) })
        });
        spawn(&limiter, req)
    };
    let bob = || {
        let mut req = request(&limiter, rate, 10);
        req.principal = "bob".into();
        req
    };
    limiter.admit(default_request(&limiter, 0)).await.unwrap();
    limiter.admit(bob()).await.unwrap();
    let first = enqueue();
    queued(&limiter, 1).await;
    let second = enqueue();
    queued(&limiter, 2).await;
    let overridden = spawn(&limiter, bob());
    queued(&limiter, 3).await;
    let start = Instant::now();
    edit(&limiter, limit(2, 10));
    assert!(first.await.unwrap().unwrap().waited);
    assert_eq!(start.elapsed(), Duration::ZERO);
    assert!(!second.is_finished());
    assert!(!overridden.is_finished());
    let observed = forecast(&limiter).await;
    assert_eq!(observed.requests, 2);
    assert_eq!(observed.counted_requests, 2);
    assert_eq!(observed.queued_requests, 1);
    edit(&limiter, limit(3, 10));
    assert!(second.await.unwrap().unwrap().waited);
    assert_eq!(start.elapsed(), Duration::ZERO);
    assert_eq!(reads.load(Ordering::SeqCst), 2);
    assert_eq!(limiter.runtime_epoch(|| true).unwrap(), 0);
    assert!(!overridden.is_finished());
    tokio::time::advance(Duration::from_secs(10)).await;
    assert!(overridden.await.unwrap().unwrap().waited);
}

#[tokio::test(start_paused = true)]
async fn managed_edits_preserve_the_shared_cap_and_original_rate_deadline() {
    let cap = limit(1, 10);
    let limiter = Arc::new(InvocationLimiter::for_runtime(limits(Some(cap), Some(cap))));
    limiter.admit(default_request(&limiter, 0)).await.unwrap();
    let waiting = spawn(&limiter, default_request(&limiter, 10));
    queued(&limiter, 1).await;
    tokio::time::advance(Duration::from_secs(6)).await;
    edit(&limiter, limit(5, 10));
    let observed = forecast(&limiter).await;
    assert_eq!(observed.available_immediately, 0);
    assert_eq!(observed.queued_requests, 1);
    assert_eq!(
        limiter.state.lock().unwrap().aggregate_windows["jira"].total,
        1
    );
    tokio::time::advance(Duration::from_secs(4)).await;
    assert_eq!(waiting.await.unwrap().unwrap().waited_milliseconds, 10_000);
}

#[tokio::test(start_paused = true)]
async fn lower_count_reforecasts_only_the_infeasible_tail_at_its_original_deadline() {
    let limiter = configured(limit(2, 10));
    for _ in 0..2 {
        limiter.admit(default_request(&limiter, 0)).await.unwrap();
    }
    let first = spawn(&limiter, default_request(&limiter, 15));
    queued(&limiter, 1).await;
    let second = spawn(&limiter, default_request(&limiter, 15));
    queued(&limiter, 2).await;
    tokio::time::advance(Duration::from_secs(6)).await;
    edit(&limiter, limit(1, 10));
    let Err(InvocationAdmissionError::RateLimited(rejected)) = second.await.unwrap() else {
        panic!("only the first ticket can be admitted by 15 seconds")
    };
    assert_eq!(rejected.waited_milliseconds, 6_000);
    assert_eq!(rejected.remaining_wait_milliseconds, 9_000);
    assert!(rejected.was_queued);
    assert_eq!(forecast(&limiter).await.counted_requests, 2);
    tokio::time::advance(Duration::from_secs(4)).await;
    assert_eq!(first.await.unwrap().unwrap().waited_milliseconds, 10_000);
}

#[tokio::test(start_paused = true)]
async fn window_reset_occurs_only_at_charge_even_if_the_default_reverts() {
    let original = limit(1, 10);
    let replacement = limit(2, 60);
    let limiter = configured(original);
    limiter.admit(default_request(&limiter, 0)).await.unwrap();
    edit(&limiter, replacement);
    assert_eq!(forecast(&limiter).await.counted_requests, 0);
    edit(&limiter, original);
    assert_eq!(forecast(&limiter).await.counted_requests, 1);
    assert!(matches!(
        limiter.admit(default_request(&limiter, 0)).await,
        Err(InvocationAdmissionError::RateLimited(_))
    ));
    edit(&limiter, replacement);
    limiter.admit(default_request(&limiter, 0)).await.unwrap();
    assert_eq!(forecast(&limiter).await.counted_requests, 1);
    edit(&limiter, original);
    assert_eq!(forecast(&limiter).await.counted_requests, 0);
    limiter.admit(default_request(&limiter, 0)).await.unwrap();
    assert_eq!(forecast(&limiter).await.counted_requests, 1);
}

#[tokio::test(start_paused = true)]
async fn action_retirement_removes_only_that_ticket_without_a_charge() {
    let limiter = configured(limit(1, 10));
    limiter.admit(default_request(&limiter, 0)).await.unwrap();
    let current = Arc::new(AtomicBool::new(true));
    let mut waiting = default_request(&limiter, 20);
    waiting.check_selection = {
        let current = current.clone();
        Arc::new(move || {
            current
                .load(Ordering::Acquire)
                .then_some(())
                .ok_or_else(|| {
                    ProviderError::deny(
                        ReasonCode::ServiceActionDenied,
                        "policy denied command action",
                    )
                })
        })
    };
    let retired = spawn(&limiter, waiting);
    queued(&limiter, 1).await;
    let retained = spawn(&limiter, default_request(&limiter, 20));
    queued(&limiter, 2).await;
    limiter.publish_managed(limits(Some(limit(2, 10)), None), &["jira".into()], || {
        current.store(false, Ordering::Release);
        true
    });
    let Err(InvocationAdmissionError::Resolution {
        error,
        waited: true,
        ..
    }) = retired.await.unwrap()
    else {
        panic!("retired action must be refused before charging")
    };
    assert_eq!(error.reason_code(), ReasonCode::ServiceActionDenied);
    assert_eq!(error.message, "policy denied command action");
    assert!(retained.await.unwrap().unwrap().waited);
    assert_eq!(forecast(&limiter).await.counted_requests, 2);
}

#[tokio::test(start_paused = true)]
async fn a_queued_override_read_recovers_without_retrying_admission() {
    exercise_override_recovery(false).await;
}

#[tokio::test(start_paused = true)]
async fn another_override_write_wakes_a_backing_off_read() {
    exercise_override_recovery(true).await;
}

async fn exercise_override_recovery(wake: bool) {
    let limiter = configured(limit(1, 10));
    limiter.admit(default_request(&limiter, 0)).await.unwrap();
    let reads = Arc::new(AtomicUsize::new(0));
    let failed = Arc::new(Notify::new());
    let mut waiting = default_request(&limiter, 10);
    waiting.resolve_limit = {
        let reads = reads.clone();
        let failed = failed.clone();
        Arc::new(move || {
            let attempt = reads.fetch_add(1, Ordering::SeqCst);
            let failed = failed.clone();
            Box::pin(async move {
                match attempt {
                    0 => Ok(PrincipalSetting::ServiceDefault),
                    1 => {
                        failed.notify_one();
                        Err(ProviderError::error(
                            ReasonCode::ManagedStoreUnavailable,
                            "transient settings error",
                        ))
                    }
                    2 => Ok(PrincipalSetting::Override(limit(2, 10))),
                    _ => panic!("unexpected additional read"),
                }
            })
        })
    };
    let ticket = spawn(&limiter, waiting);
    queued(&limiter, 1).await;
    limiter.begin_update("alice", "jira").finish(true);
    failed.notified().await;
    queued(&limiter, 1).await;
    assert!(!ticket.is_finished());
    if wake {
        limiter.begin_update("alice", "jira").finish(true);
    } else {
        tokio::time::advance(Duration::from_secs(1)).await;
    }
    let grant = ticket.await.unwrap().unwrap();
    assert!(grant.waited);
    assert_eq!(grant.waited_milliseconds, if wake { 0 } else { 1_000 });
    assert_eq!(reads.load(Ordering::SeqCst), 3);
    assert_eq!(
        limiter.state_for_test(),
        [("alice".into(), "jira".into(), 2)]
    );
}

#[tokio::test(start_paused = true)]
async fn late_default_reads_cannot_reset_new_window_history_or_charge_under_an_old_limit() {
    let original = limit(5, 10);
    let replacement = limit(1, 30);
    let limiter = configured(original);
    let captured = limits(Some(original), None);
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let mut req = default_request(&limiter, 0);
    req.resolve_limit = {
        let started = started.clone();
        let release = release.clone();
        Arc::new(move || {
            let release = release.clone();
            let old = captured.effective("jira", None);
            started.notify_one();
            Box::pin(async move {
                release.notified().await;
                Ok(old.into())
            })
        })
    };
    let read = spawn(&limiter, req);
    started.notified().await;
    edit(&limiter, replacement);
    limiter.admit(default_request(&limiter, 0)).await.unwrap();
    release.notify_one();
    let Err(InvocationAdmissionError::RateLimited(rejection)) = read.await.unwrap() else {
        panic!("the new rate must apply even to a read that began before it changed");
    };
    assert_eq!(rejection.retry_after_seconds, 30);
    let observed = forecast(&limiter).await;
    assert_eq!(observed.requests, 1);
    assert_eq!(observed.window_seconds, 30);
    assert_eq!(observed.counted_requests, 1);
}

#[tokio::test(start_paused = true)]
async fn equal_valued_override_is_distinct_from_a_default_and_survives_its_replacement() {
    let original = limit(1, 10);
    let limiter = configured(original);
    limiter.admit(default_request(&limiter, 0)).await.unwrap();
    let mut req = default_request(&limiter, 10);
    let same = limits(Some(original), None);
    req.resolve_limit = Arc::new(move || {
        let effective = same.effective("jira", Some(original));
        Box::pin(async move { Ok(effective.into()) })
    });
    let waiting = spawn(&limiter, req);
    queued(&limiter, 1).await;
    {
        let state = limiter.state.lock().unwrap();
        let settings = &state.scheduler.settings[&("alice".into(), "jira".into())];
        assert_eq!(settings.revision, 1);
        assert_eq!(
            settings.cached,
            Some((0, PrincipalSetting::Override(original)))
        );
    }
    edit(&limiter, limit(5, 10));
    assert_eq!(waiting.await.unwrap().unwrap().waited_milliseconds, 10_000);
}

#[tokio::test(start_paused = true)]
async fn removing_a_service_limit_restores_the_global_default_and_config_replaces_it() {
    let limiter = configured(limit(1, 10));
    let global = limits(None, None);
    let fallback = global.service_limit("jira");
    limiter.publish_managed(global, &["jira".into()], || true);
    let observed = forecast(&limiter).await;
    assert_eq!(observed.requests, fallback.requests());
    assert_eq!(observed.window_seconds, fallback.window_seconds());
    limiter.publish_configured(limits(Some(limit(2, 30)), None), |epoch| {
        assert_eq!(epoch, 1)
    });
    let observed = limiter
        .observe(
            1,
            "alice",
            "jira",
            Duration::ZERO,
            default_request(&limiter, 0).resolve_limit,
        )
        .await
        .unwrap()
        .invocations;
    assert_eq!(observed.requests, 2);
    assert_eq!(observed.window_seconds, 30);
}

#[tokio::test(start_paused = true)]
async fn healthy_write_still_pending_at_the_rate_deadline_reports_a_rate_refusal() {
    let limiter = configured(limit(1, 10));
    limiter.admit(default_request(&limiter, 0)).await.unwrap();
    let pending = spawn(&limiter, default_request(&limiter, 10));
    queued(&limiter, 1).await;
    let write = limiter.begin_update("alice", "jira");
    tokio::time::advance(Duration::from_secs(10)).await;
    let Err(InvocationAdmissionError::RateLimited(rejection)) = pending.await.unwrap() else {
        panic!("a healthy write fence does not establish a store failure")
    };
    assert_eq!(rejection.waited_milliseconds, 10_000);
    assert_eq!(rejection.deadline_kind, InvocationDeadlineKind::RateWait);
    assert_eq!(limiter.state_for_test()[0].2, 1);
    write.finish(true);
}

use std::sync::Arc;

use tokio::time::{advance, timeout};
use tokio_util::sync::CancellationToken;

use super::*;
use crate::postgresql::{
    deployment::DeploymentApproval,
    driver::{Class, Driver},
    test_support::Database,
};

mod rollback;

pub(super) fn term() -> Arc<Term> {
    let active = Confirmation {
        id: TermId {
            holder_id: Uuid::new_v4(),
            generation: 1,
        },
        started: Elapsed::now(),
        remaining: LEASE,
    };
    Term::new(
        active,
        Arc::new(LocalDeployment::fixture()),
        CancellationToken::new(),
    )
}

fn renewal(term: &Term) -> Confirmation {
    Confirmation {
        id: term.id(),
        started: Elapsed::now(),
        remaining: LEASE,
    }
}

fn publish(term: &Term) {
    term.publish(term.admission_generation()).unwrap();
}

#[tokio::test(start_paused = true)]
async fn startup_is_exclusive_and_recovery_never_resurrects_old_permissions() {
    let site = term();
    assert!(site.admit().is_err());
    let startup = site.startup().unwrap();
    startup
        .scope(async {
            assert!(site.admit().unwrap().can_commit());
            assert!(startup.start_transfer().is_err());
            assert!(
                tokio::spawn({
                    let term = site.clone();
                    async move { term.admit().is_err() }
                })
                .await
                .unwrap()
            );
        })
        .await;
    publish(&site);
    assert!(!startup.can_commit());
    let permit = site.admit().unwrap();
    let in_flight = permit.start_transfer().unwrap();
    assert!(in_flight.can_dispatch());
    assert!(in_flight.belongs_to(&permit.clone()));
    assert!(!in_flight.belongs_to(&site.admit().unwrap()));
    advance(Duration::from_secs(15)).await;
    site.reconfirm();
    assert!(!permit.can_dispatch());
    assert!(!permit.can_commit());
    assert!(in_flight.can_continue());
    assert!(!in_flight.can_dispatch());
    assert!(site.admit().is_err());
    site.confirmed_renewal(site.admission_generation(), renewal(&site))
        .unwrap();
    assert!(!site.serving());
    publish(&site);
    assert!(site.serving());
    assert!(!permit.can_commit());
    permit
        .scope(async {
            assert!(site.admit().is_err());
            assert!(term().admit().is_err());
        })
        .await;
    assert!(site.admit().unwrap().can_dispatch());
    advance(Duration::from_secs(11)).await;
    assert!(in_flight.can_continue());
    let late = renewal(&site);
    let generation = site.admission_generation();
    advance(Duration::from_secs(14)).await;
    assert!(site.confirmed_renewal(generation, late).is_err());
    assert!(!site.serving());
    in_flight.cancelled().await;
    site.confirmed_renewal(site.admission_generation(), renewal(&site))
        .unwrap();
    publish(&site);
    assert!(site.serving());
    assert!(!in_flight.can_continue());
}

#[tokio::test(start_paused = true)]
async fn reserve_stops_admission_and_new_sends_until_a_timely_renewal() {
    let site = term();
    publish(&site);
    let permit = site.admit().unwrap();
    let transfer = permit.start_transfer().unwrap();
    let generation = site.admission_generation();
    advance(Duration::from_millis(21_999)).await;
    assert!(site.accepts_work());
    assert!(permit.can_dispatch());
    advance(Duration::from_millis(1)).await;
    assert!(site.serving());
    assert!(!site.accepts_work());
    assert!(site.admit().is_err());
    assert!(!permit.can_dispatch());
    assert!(permit.start_transfer().is_err());
    assert!(!transfer.can_dispatch());
    assert!(transfer.can_continue());
    assert!(permit.can_commit());

    let next = renewal(&site);
    advance(Duration::from_millis(2_999)).await;
    site.confirmed_renewal(generation, next).unwrap();
    assert_eq!(site.admission_generation(), generation);
    assert!(permit.can_dispatch());
    assert!(site.admit().is_ok());
    assert!(transfer.can_continue());

    // The next deadline runs from before the exchange, not its reply.
    advance(Duration::from_millis(19_001)).await;
    assert!(!site.accepts_work());
    let late = renewal(&site);
    advance(Duration::from_secs(3)).await;
    assert!(site.confirmed_renewal(generation, late).is_err());
    assert!(!permit.can_commit());
    assert!(!transfer.can_continue());
    assert_ne!(site.admission_generation(), generation);
    assert!(site.admit().is_err());
}

#[tokio::test(start_paused = true)]
async fn blocked_stream_is_interrupted_at_cutoff_without_polling_the_gate() {
    let site = term();
    publish(&site);
    let transfer = site.admit().unwrap().start_transfer().unwrap();
    let start = Instant::now();
    transfer.cancelled().await;
    assert_eq!(start.elapsed(), LEASE - MARGIN);
    assert!(!transfer.can_continue());
}

#[tokio::test(start_paused = true)]
async fn sealed_drain_tracks_detached_children_and_sticky_stop() {
    let site = term();
    publish(&site);
    let admitted = site.admit().unwrap();
    let transfer = admitted.start_transfer().unwrap();
    let child = admitted.clone();
    assert_eq!(site.outstanding(), 1);
    site.drain();
    assert!(site.admit().is_err());
    assert!(admitted.can_commit());
    assert!(!admitted.can_dispatch());
    drop(admitted);
    assert!(
        timeout(Duration::from_secs(1), site.drained())
            .await
            .is_err()
    );
    drop(child);
    assert!(
        timeout(Duration::from_secs(1), site.drained())
            .await
            .is_err()
    );
    assert!(transfer.can_continue());
    site.retire();
    assert!(!transfer.can_continue());
    drop(transfer);
    site.drained().await;
    assert!(
        site.confirmed_renewal(site.admission_generation(), renewal(&site))
            .is_err()
    );
    let cancelled = Term::new(renewal(&site), Arc::new(LocalDeployment::fixture()), {
        let stop = CancellationToken::new();
        stop.cancel();
        stop
    });
    assert!(cancelled.startup().is_err());
    assert!(cancelled.publish(cancelled.admission_generation()).is_err());
}

async fn database() -> (Database, Driver, LocalDeployment) {
    let db = Database::new().await;
    let driver = Driver::new(db.config());
    let local = LocalDeployment::fixture();
    let approval = DeploymentApproval::initial(&local).unwrap();
    schema::initialize(&driver, &approval).await.unwrap();
    (db, driver, local)
}

async fn mutate(driver: &Driver, sql: &str) {
    let tx = driver.begin(Class::Control).await.unwrap();
    tx.batch_execute(sql).await.unwrap();
    tx.commit().await.unwrap();
}

async fn compete(driver: &Driver, candidate: Uuid) -> Option<TermId> {
    let tx = driver.begin(Class::Control).await.unwrap();
    let id = claim(&tx, candidate, "node").await.unwrap();
    tx.commit().await.unwrap();
    id
}

#[tokio::test]
async fn three_contenders_expiry_reacquisition_stale_release_and_generation_exhaustion() {
    let (db, a, _) = database().await;
    let b = Driver::new(db.config());
    let c = Driver::new(db.config());
    let (one, two, three) = tokio::join!(
        compete(&a, Uuid::new_v4()),
        compete(&b, Uuid::new_v4()),
        compete(&c, Uuid::new_v4())
    );
    let owners: Vec<_> = [one, two, three].into_iter().flatten().collect();
    assert_eq!(owners.len(), 1);
    let initial = owners[0];
    assert_eq!(initial.generation, 1);

    // A concurrent usage transaction cannot block renewal by itself.
    let usage = a.begin(Class::Usage).await.unwrap();
    check(&usage, initial).await.unwrap();
    let tick = b.begin(Class::Renewal).await.unwrap();
    renew(&tick, initial).await.unwrap();
    tick.commit().await.unwrap();
    usage.rollback().await.unwrap();

    let read = c.begin(Class::ControlRead).await.unwrap();
    let old = sql::observe(&read, initial.holder_id).await.unwrap();
    read.commit().await.unwrap();
    mutate(
        &a,
        "UPDATE main.broker_ownership SET lease_until=clock_timestamp()",
    )
    .await;
    let tick = b.begin(Class::Renewal).await.unwrap();
    assert!(matches!(
        renew(&tick, initial).await,
        Err(OwnershipError::Replaced)
    ));
    tick.rollback().await.unwrap();
    let next = compete(&a, initial.holder_id).await.unwrap();
    assert_eq!(next.generation, 2);
    let tx = c.begin(Class::Control).await.unwrap();
    assert!(surrender(&tx, initial).await.is_err());
    assert!(check(&tx, initial).await.is_err());
    check(&tx, next).await.unwrap();
    surrender(&tx, next).await.unwrap();
    assert!(
        sql::acquire(&tx, old.proposed(Uuid::new_v4()).unwrap(), "node", &old)
            .await
            .unwrap()
            .is_none()
    );
    tx.commit().await.unwrap();

    mutate(
        &a,
        "UPDATE main.broker_ownership SET generation=9223372036854775807",
    )
    .await;
    let tx = a.begin(Class::Control).await.unwrap();
    assert!(matches!(
        claim(&tx, Uuid::new_v4(), "node").await,
        Err(OwnershipError::Invalid)
    ));
    tx.rollback().await.unwrap();
    mutate(&a, "DELETE FROM main.broker_ownership").await;
    let tx = a.begin(Class::Control).await.unwrap();
    assert!(matches!(
        claim(&tx, Uuid::new_v4(), "node").await,
        Err(OwnershipError::Invalid)
    ));
    tx.rollback().await.unwrap();
}

#[tokio::test]
async fn service_stop_releases_immediately_and_a_restart_gets_a_fresh_identity() {
    let (_db, driver, local) = database().await;
    let owner = TestOwner::start(driver.clone(), local.clone())
        .await
        .unwrap();
    let first = owner.term();
    let permit = first.admit().unwrap();
    let tx = driver.begin(Class::Exclusive).await.unwrap();
    permit.check(&tx).await.unwrap();
    tx.commit_if(|| permit.can_commit()).await.unwrap();
    drop(permit);
    owner.shutdown().await.unwrap();
    assert!(!first.serving());
    let replacement = TestOwner::start(driver, local).await.unwrap();
    assert_ne!(first.id().holder_id, replacement.term().id().holder_id);
    assert_eq!(
        replacement.term().id().generation,
        first.id().generation + 1
    );
    replacement.shutdown().await.unwrap();
}

#[tokio::test]
async fn reload_rejects_stale_revisions_and_reconciles_a_durable_pending_target() {
    let (_db, driver, local) = database().await;
    let owner = TestOwner::start(driver.clone(), local.clone())
        .await
        .unwrap();
    let first = owner.term();
    first.validate_reload(&driver, &local).await.unwrap();
    assert!(
        first
            .validate_reload(
                &driver,
                &LocalDeployment {
                    settings_digest: [2; 32],
                    ..local.clone()
                }
            )
            .await
            .is_err()
    );
    first
        .apply_reload(
            &driver,
            Arc::new(local.clone()),
            async { Ok::<_, ()>(()) },
            |_| Ok(()),
        )
        .await
        .unwrap();
    assert_eq!(first.local().configuration_revision, 1);
    let stale = first
        .apply_reload(
            &driver,
            Arc::new(LocalDeployment {
                settings_digest: [2; 32],
                ..local.clone()
            }),
            async { panic!("stale target must not reconcile") },
            |_: ()| Ok::<(), ()>(()),
        )
        .await;
    assert!(matches!(stale, Err(ReloadError::Refused(_))));
    assert!(first.serving());
    assert!(first.interrupted_reload().is_none());

    let previous = first.admit().unwrap();
    let transferred = previous.start_transfer().unwrap();
    let mut second = local.clone();
    second.configuration_revision += 1;
    second.settings_digest = [2; 32];
    let check_pending = async {
        assert!(!first.serving());
        assert!(!previous.can_commit());
        let permit = first.admit().unwrap();
        assert!(!permit.can_dispatch());
        let tx = driver.begin(Class::Exclusive).await.unwrap();
        permit.check(&tx).await.unwrap();
        let approval = DeploymentApproval::read(&tx).await.unwrap();
        assert!(approval.pending);
        assert!(approval.admits(&second));
        tx.commit_if(|| permit.can_commit()).await.unwrap();
        Ok::<_, ()>("ready")
    };
    let new_background = first
        .apply_reload(&driver, Arc::new(second.clone()), check_pending, |value| {
            assert_eq!(value, "ready");
            assert!(!first.serving());
            Ok(())
        })
        .await
        .unwrap()
        .unwrap();
    assert!(new_background.can_dispatch());
    assert!(!previous.can_dispatch());
    drop(new_background);
    assert!(first.serving());
    assert!(!previous.can_commit());
    assert!(transferred.can_continue());
    drop(transferred);
    let status = serde_json::to_value(first.status(&driver).await.unwrap()).unwrap();
    assert_eq!(status["role"], "serving");
    assert_eq!(status["approvedConfigurationRevision"], 2);
    assert_eq!(status["appliedConfigurationRevision"], 2);
    assert_eq!(status["reconciliation"], "complete");
    assert!(
        !status
            .to_string()
            .contains(&first.id().holder_id.to_string())
    );
    drop(previous);

    let mut third = second.clone();
    third.configuration_revision += 1;
    third.settings_digest = [3; 32];
    let failure = first
        .apply_reload(
            &driver,
            Arc::new(third.clone()),
            async { Err::<(), _>("failed to reconcile") },
            |_| panic!("no publication"),
        )
        .await;
    assert!(matches!(failure, Err(ReloadError::Reconciliation(_))));
    assert!(!first.serving());
    owner.shutdown().await.unwrap();
    let interrupted = first.interrupted_reload().unwrap();
    assert_eq!(interrupted.as_ref(), &third);
    assert!(
        Term::reload_was_approved(&driver, &interrupted)
            .await
            .unwrap()
    );
    assert!(!Term::reload_was_approved(&driver, &second).await.unwrap());
    let tx = driver.begin(Class::ControlRead).await.unwrap();
    let pending = DeploymentApproval::read(&tx).await.unwrap();
    assert!(pending.pending && pending.admits(&third) && !pending.admits(&second));
    tx.commit().await.unwrap();
    let fresh = TestOwner::start(driver.clone(), third.clone())
        .await
        .unwrap();
    assert!(fresh.term().serving());
    let tx = driver.begin(Class::ControlRead).await.unwrap();
    let applied = DeploymentApproval::read(&tx).await.unwrap();
    assert!(!applied.pending && applied.admits(&third));
    tx.commit().await.unwrap();
    fresh.shutdown().await.unwrap();
}

#[tokio::test]
async fn row_wait_must_not_revive_a_lease_that_expired_while_waiting() {
    let (db, driver, _) = database().await;
    let peer = Driver::new(db.config());
    let id = compete(&driver, Uuid::new_v4()).await.unwrap();
    let blocker = driver.begin(Class::Renewal).await.unwrap();
    sql::lock_slot(&blocker).await.unwrap();
    blocker
        .execute_typed(
            "UPDATE main.broker_ownership
        SET lease_until=clock_timestamp() + interval '150 milliseconds'",
            &[],
        )
        .await
        .unwrap();
    let tx = peer.begin(Class::Renewal).await.unwrap();
    let (res, _) = tokio::join!(renew(&tx, id), async {
        tokio::time::sleep(Duration::from_millis(275)).await;
        blocker.commit().await.unwrap();
    });
    assert!(matches!(res, Err(OwnershipError::Replaced)));
    tx.rollback().await.unwrap();
}

#[tokio::test]
async fn same_term_reconnect_invalidates_pending_work_while_preserving_an_inflight_transfer() {
    let (mut db, driver, local) = database().await;
    let owner = TestOwner::start(driver, local).await.unwrap();
    let active = owner.term();
    let original = active.admit().unwrap();
    let transfer = original.start_transfer().unwrap();
    db.stop();
    active.reconfirm();
    assert!(active.admit().is_err());
    assert!(transfer.can_continue());
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(!active.serving());
    db.start();
    timeout(Duration::from_secs(12), async {
        while !active.serving() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(owner.term().id(), active.id());
    assert!(transfer.can_continue());
    assert!(!original.can_commit());
    assert!(active.admit().unwrap().can_dispatch());
    drop(transfer);
    drop(original);
    owner.shutdown().await.unwrap();
}

#[tokio::test]
async fn route_observations_are_advisory_repeated_fresh_and_approval_bound() {
    let (db, a, local) = database().await;
    let b = Driver::new(db.config());
    let c = Driver::new(db.config());
    let mine = Uuid::new_v4();
    let spare = Uuid::new_v4();
    let term = compete(&a, mine).await.unwrap();
    let route = RouteObserver::default();
    let approval = DeploymentApproval::initial(&local).unwrap();
    let poll = b.begin(Class::ControlRead).await.unwrap();
    let observed = sql::observe(&poll, spare).await.unwrap();
    poll.commit().await.unwrap();
    route.offer(&b, spare, &observed, &approval).await.unwrap();
    route.confirmed();
    route.confirmed();
    route.offer(&b, spare, &observed, &approval).await.unwrap();
    assert!(offer::candidate(&a, term).await.unwrap().is_none());
    for _ in 0..2 {
        tokio::time::sleep(Duration::from_millis(1050)).await;
        route.confirmed();
    }
    // Neither publishing nor consulting may take the ownership guard or
    // wait on a locked lease row.
    let busy = a.begin(Class::Control).await.unwrap();
    sql::lock_slot(&busy).await.unwrap();
    route.offer(&b, spare, &observed, &approval).await.unwrap();
    let proposed = offer::candidate(&c, term).await.unwrap().unwrap();
    assert_eq!(proposed.candidate_id, spare);
    assert_eq!(proposed.observed_at, observed.sampled);
    busy.rollback().await.unwrap();
    mutate(
        &a,
        "UPDATE main.deployment_approval SET admission_revision=admission_revision+1",
    )
    .await;
    assert!(offer::candidate(&c, term).await.unwrap().is_none());
    let mut approval = approval;
    approval.admission_revision += 1;
    let poll = b.begin(Class::ControlRead).await.unwrap();
    let current = sql::observe(&poll, spare).await.unwrap();
    poll.commit().await.unwrap();
    route.offer(&b, spare, &current, &approval).await.unwrap();
    assert!(offer::candidate(&c, term).await.unwrap().is_none());
    tokio::time::sleep(Duration::from_millis(1050)).await;
    route.confirmed();
    route.offer(&b, spare, &current, &approval).await.unwrap();
    let fresh = offer::candidate(&c, term).await.unwrap().unwrap();
    let tx = a.begin(Class::Control).await.unwrap();
    sql::release(&tx, term, Some(&fresh)).await.unwrap();
    tx.commit().await.unwrap();
    assert!(compete(&c, Uuid::new_v4()).await.is_none());
    assert!(compete(&a, mine).await.is_none());
    let winner = compete(&b, spare).await.unwrap();
    assert_eq!(winner.generation, term.generation + 1);
    assert!(offer::candidate(&b, winner).await.unwrap().is_none());
}

struct Recorder {
    local: Arc<LocalDeployment>,
    active: tokio::sync::mpsc::UnboundedSender<Arc<Term>>,
    stalled_retirement: bool,
}

#[async_trait::async_trait]
impl Lifecycle for Recorder {
    async fn preflight(&self) -> Result<Arc<LocalDeployment>> {
        Ok(self.local.clone())
    }

    async fn activate(&self, term: Arc<Term>) -> Result<()> {
        assert!(!term.serving());
        assert!(term.admit()?.can_commit());
        assert!(!term.admit()?.can_dispatch());
        Ok(())
    }

    async fn recover(&self, term: Arc<Term>) -> Result<()> {
        assert!(!term.serving());
        Ok(())
    }

    fn publish(&self, term: &Arc<Term>) -> Result<()> {
        assert!(!term.serving());
        Ok(())
    }

    fn started(&self, term: &Arc<Term>) -> Result<()> {
        self.active
            .send(term.clone())
            .map_err(|_| OwnershipError::Closed)
    }

    async fn retire(&self, term: Arc<Term>) -> Result<()> {
        assert!(!term.serving());
        if self.stalled_retirement {
            std::future::pending().await
        } else {
            Ok(())
        }
    }
}

async fn next_active(rx: &mut tokio::sync::mpsc::UnboundedReceiver<Arc<Term>>) -> Arc<Term> {
    timeout(Duration::from_secs(12), rx.recv())
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn one_process_automatically_reacquires_only_after_retiring_its_old_work() {
    let (_db, driver, local) = database().await;
    let (active, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let host = Recorder {
        local: Arc::new(local),
        active,
        stalled_retirement: false,
    };
    let stop = CancellationToken::new();
    let supervisor = Supervisor::new(
        driver.clone(),
        "single".into(),
        stop.clone(),
        Duration::from_secs(5),
    )
    .unwrap();
    let task = tokio::spawn(async move { supervisor.run(&host).await });
    let first = next_active(&mut rx).await;
    let work = first.admit().unwrap();
    let transfer = work.start_transfer().unwrap();
    mutate(
        &driver,
        "UPDATE main.broker_ownership SET lease_until = clock_timestamp()",
    )
    .await;
    first.reconfirm();
    timeout(Duration::from_secs(3), transfer.cancelled())
        .await
        .unwrap();
    assert!(!first.serving());
    assert!(!work.can_commit());
    drop(transfer);
    assert_eq!(first.outstanding(), 1);
    assert!(rx.try_recv().is_err());
    drop(work);
    let next = next_active(&mut rx).await;
    assert!(!first.serving() && next.serving());
    assert_eq!(next.id().holder_id, first.id().holder_id);
    assert_eq!(next.id().generation, first.id().generation + 1);
    stop.cancel();
    assert!(next.admit().is_err());
    task.await.unwrap().unwrap();
    assert!(compete(&driver, Uuid::new_v4()).await.is_some());
}

#[tokio::test]
async fn single_owner_rechecks_a_local_failure_after_one_standby_poll() {
    let (_db, driver, local) = database().await;
    let (active, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let host = Recorder {
        local: Arc::new(local),
        active,
        stalled_retirement: false,
    };
    let stop = CancellationToken::new();
    let supervisor = Supervisor::new(
        driver,
        "single".into(),
        stop.clone(),
        Duration::from_secs(5),
    )
    .unwrap();
    let task = tokio::spawn(async move { supervisor.run(&host).await });
    let first = next_active(&mut rx).await;
    let since = Instant::now();
    first.withdraw();
    let second = next_active(&mut rx).await;
    assert!(since.elapsed() >= Duration::from_millis(5500));
    assert_eq!(second.id().generation, first.id().generation + 1);
    assert!(!first.serving() && second.serving());
    stop.cancel();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn incomplete_drain_never_releases_early_or_blocks_expiry_takeover() {
    let (_db, driver, local) = database().await;
    let (active, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let host = Recorder {
        local: Arc::new(local),
        active,
        stalled_retirement: true,
    };
    let stop = CancellationToken::new();
    let supervisor = Supervisor::new(
        driver.clone(),
        "stalled".into(),
        stop.clone(),
        Duration::from_millis(100),
    )
    .unwrap();
    let task = tokio::spawn(async move { supervisor.run(&host).await });
    let initial = next_active(&mut rx).await;
    stop.cancel();
    assert!(matches!(
        task.await.unwrap(),
        Err(OwnershipError::IncompleteDrain)
    ));
    assert!(!initial.serving());
    let spare = Uuid::new_v4();
    assert!(compete(&driver, spare).await.is_none());
    mutate(
        &driver,
        "UPDATE main.broker_ownership SET lease_until = clock_timestamp()",
    )
    .await;
    assert_eq!(
        compete(&driver, spare).await.unwrap().generation,
        initial.id().generation + 1
    );
}

#[tokio::test]
async fn uncertain_claim_survives_reconnect_and_requires_the_exact_ordered_readback() {
    let (mut db, driver, local) = database().await;
    let owner_id = Uuid::new_v4();
    let control = control::Control {
        driver: Driver::new(db.config()),
        process_id: owner_id,
        node_id: "one".into(),
        route: None,
        stop: CancellationToken::new(),
    };
    // Model a lost reply by retaining only the proposal, independently of
    // the database. A failed first readback cannot lose its identity.
    let committed = compete(&driver, owner_id).await.unwrap();
    let mut proposed = Some(TermId {
        holder_id: owner_id,
        generation: 1,
    });
    db.stop();
    assert!(control.elect(&local, &mut proposed).await.is_err());
    assert_eq!(proposed, Some(committed));
    db.start();
    let acquired = control.elect(&local, &mut proposed).await.unwrap().unwrap();
    assert_eq!(acquired.id, committed);
    assert!(proposed.is_none());
    let mut other = Some(TermId {
        holder_id: owner_id,
        generation: 2,
    });
    assert!(matches!(
        control.elect(&local, &mut other).await,
        Err(OwnershipError::Replaced)
    ));
    assert!(other.is_none());
}

#[tokio::test]
async fn standby_polls_without_guard_but_must_pass_approval_under_the_guard() {
    let (db, primary, local) = database().await;
    let control = control::Control {
        driver: Driver::new(db.config()),
        process_id: Uuid::new_v4(),
        node_id: "standby".into(),
        route: None,
        stop: CancellationToken::new(),
    };
    let id = compete(&primary, Uuid::new_v4()).await.unwrap();
    let tx = primary.begin(Class::Control).await.unwrap();
    sql::lock_slot(&tx).await.unwrap();
    assert!(control.elect(&local, &mut None).await.unwrap().is_none());
    surrender(&tx, id).await.unwrap();
    tx.execute_typed(
        "UPDATE main.deployment_approval SET configuration_revision=2",
        &[],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert!(matches!(
        control.elect(&local, &mut None).await,
        Err(OwnershipError::Ineligible)
    ));
    let corrected = LocalDeployment {
        configuration_revision: 2,
        ..local
    };
    assert!(
        control
            .elect(&corrected, &mut None)
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn a_lost_renewal_reply_rechecks_the_same_term_before_resetting_admission() {
    use crate::managed_store::commit_fault::CommitFault;
    use crate::postgresql::{driver::FaultRelay, test_support::test_client};

    let (db, _, local) = database().await;
    let route = FaultRelay::control(&db).await;
    let site = control::Control {
        driver: route.driver.clone(),
        process_id: Uuid::new_v4(),
        node_id: "single".into(),
        route: None,
        stop: CancellationToken::new(),
    };
    let claimed = site.elect(&local, &mut None).await.unwrap().unwrap();
    let term = Term::new(claimed, Arc::new(local), site.stop.clone());
    publish(&term);
    let permission = term.admit().unwrap();
    let transfer = permission.start_transfer().unwrap();
    let first = term.confirmed();
    let epoch = site.driver.pool_epoch();
    let fault = CommitFault::install(
        test_client(db.config()).await,
        "UPDATE",
        "main.broker_ownership",
    )
    .await;
    let (result, ()) = tokio::join!(site.renew(&term, false, false), async {
        fault.intercept(&route).await;
        // The server has committed, but this side has no reply yet.
        assert_eq!(term.confirmed(), first);
        assert!(permission.can_dispatch());
    });
    result.unwrap();
    assert_ne!(site.driver.pool_epoch(), epoch);
    assert!(term.confirmed() > first);
    assert!(permission.can_commit());
    assert!(transfer.can_continue());

    let tx = site.driver.begin(Class::ControlRead).await.unwrap();
    assert_eq!(
        sql::observe(&tx, site.process_id).await.unwrap().owner(),
        Some(term.id())
    );
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn confirmed_lock_timeout_does_not_revoke_a_still_live_permission() {
    let (db, writer, local) = database().await;
    let control = control::Control {
        driver: Driver::new(db.config()),
        process_id: Uuid::new_v4(),
        node_id: "primary".into(),
        route: None,
        stop: CancellationToken::new(),
    };
    let claimed = control.elect(&local, &mut None).await.unwrap().unwrap();
    let term = Term::new(claimed, Arc::new(local), control.stop.clone());
    publish(&term);
    let original = term.admit().unwrap();
    let first_confirmation = term.confirmed();
    let blocker = writer.begin(Class::Control).await.unwrap();
    let (renewed, ()) = tokio::join!(control.renew(&term, false, false), async {
        // Keep the blocker busy longer than the one-second SQL lock
        // timeout, with ample time left before the local cutoff.
        blocker
            .query_typed_one("SELECT pg_sleep(1.45)", &[])
            .await
            .unwrap();
        assert_eq!(term.confirmed(), first_confirmation);
        assert!(original.can_dispatch());
        blocker.commit().await.unwrap();
    });
    renewed.unwrap();
    assert!(term.confirmed() > first_confirmation);
    assert!(original.can_dispatch());
}

#[tokio::test]
async fn contention_retries_stop_at_the_cutoff_and_cannot_extend_local_time() {
    let (db, writer, local) = database().await;
    let control = control::Control {
        driver: Driver::new(db.config()),
        process_id: Uuid::new_v4(),
        node_id: "primary".into(),
        route: None,
        stop: CancellationToken::new(),
    };
    let mut claim = control.elect(&local, &mut None).await.unwrap().unwrap();
    claim.remaining = Duration::from_millis(8_500);
    let term = Term::new(claim, Arc::new(local), control.stop.clone());
    publish(&term);
    let cutoff = term.cutoff();
    let permit = term.admit().unwrap();
    let transfer = permit.start_transfer().unwrap();
    let blocker = writer.begin(Class::Control).await.unwrap();
    let (renewed, ()) = tokio::join!(control.renew(&term, false, false), async {
        blocker
            .query_typed_one("SELECT pg_sleep(4)", &[])
            .await
            .unwrap();
        blocker.commit().await.unwrap();
    });
    assert!(renewed.is_err());
    assert_eq!(term.cutoff(), cutoff);
    assert!(Instant::now() >= cutoff);
    assert!(!term.serving());
    assert!(!transfer.can_continue());
}

#[tokio::test]
async fn a_broken_connection_during_activation_reload_or_drain_retries_the_same_term() {
    let (mut db, driver, local) = database().await;
    let control = control::Control {
        driver,
        process_id: Uuid::new_v4(),
        node_id: "primary".into(),
        route: None,
        stop: CancellationToken::new(),
    };
    let claim = control.elect(&local, &mut None).await.unwrap().unwrap();
    let term = Term::new(claim, Arc::new(local), control.stop.clone());
    for phase in [
        gate::Phase::Activating,
        gate::Phase::Reloading,
        gate::Phase::Draining,
    ] {
        let permitted = match phase {
            gate::Phase::Activating => Some(term.startup().unwrap()),
            gate::Phase::Reloading => Some(term.begin_reload(term.local()).unwrap()),
            _ => {
                term.drain();
                None
            }
        };
        let generation = term.admission_generation();
        let before = term.confirmed();
        db.stop();
        let (result, ()) = tokio::join!(
            control.renew(&term, false, phase == gate::Phase::Activating),
            async {
                tokio::time::sleep(Duration::from_millis(250)).await;
                assert_eq!(term.confirmed(), before);
                assert_eq!(term.phase(), phase);
                assert!(term.admit().is_err());
                db.start();
            }
        );
        result.unwrap();
        assert_eq!(term.phase(), phase);
        assert_eq!(term.admission_generation(), generation);
        assert!(term.confirmed() > before);
        if let Some(permit) = permitted {
            assert!(permit.can_commit());
            assert!(!permit.can_dispatch());
            if phase == gate::Phase::Activating {
                publish(&term);
            } else {
                assert!(term.end_reload(generation, true));
            }
        }
    }
}

#[tokio::test]
async fn a_temporary_read_only_primary_preserves_a_live_lease_without_extending_it() {
    use std::io::Write;

    let (mut db, driver, local) = database().await;
    let mut settings = std::fs::OpenOptions::new()
        .append(true)
        .open(
            db.config()
                .ca_file
                .as_ref()
                .unwrap()
                .parent()
                .unwrap()
                .join("data/postgresql.conf"),
        )
        .unwrap();
    let control = control::Control {
        driver,
        process_id: Uuid::new_v4(),
        node_id: "primary".into(),
        route: None,
        stop: CancellationToken::new(),
    };
    let claim = control.elect(&local, &mut None).await.unwrap().unwrap();
    let term = Term::new(claim, Arc::new(local), control.stop.clone());
    publish(&term);
    let permit = term.admit().unwrap();
    let before = term.confirmed();
    let cutoff = term.cutoff();
    db.stop();
    writeln!(settings, "\ndefault_transaction_read_only=on").unwrap();
    db.start();
    let failure = control.driver.probe().await.unwrap_err();
    assert!(failure.is_transient_contact_failure());
    let (renewal, ()) = tokio::join!(control.renew(&term, false, false), async {
        // More than one retry interval. A read-only endpoint cannot
        // replenish the lease or authorize new database work.
        tokio::time::sleep(Duration::from_millis(1_500)).await;
        assert!(permit.check_data_ready(&control.driver).await.is_err());
        assert!(permit.can_dispatch());
        assert_eq!(term.confirmed(), before);
        assert_eq!(term.cutoff(), cutoff);
        db.stop();
        writeln!(settings, "default_transaction_read_only=off").unwrap();
        db.start();
    });
    renewal.unwrap();
    assert!(permit.can_dispatch());
    assert!(term.confirmed() > before);
    assert_eq!(term.admission_generation(), permit.generation());
    permit.check_data_ready(&control.driver).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn neither_a_partial_reload_nor_a_withdrawn_snapshot_can_revive_on_reconnect() {
    for reload in [true, false] {
        for expire in [true, false] {
            let site = term();
            publish(&site);
            let transfer = site.admit().unwrap().start_transfer().unwrap();
            let change = if reload {
                let target = Arc::new(LocalDeployment {
                    configuration_revision: 2,
                    ..(*site.local()).clone()
                });
                let change = site.begin_reload(target).unwrap();
                site.target_committed(&change).unwrap();
                Some(change)
            } else {
                site.withdraw();
                None
            };
            if expire {
                advance(LEASE).await;
                assert!(!transfer.can_continue());
            } else {
                site.reconfirm();
                assert!(transfer.can_continue());
            }
            assert!(
                site.confirmed_renewal(site.admission_generation(), renewal(&site))
                    .is_err()
            );
            if let Some(change) = change {
                assert!(!site.end_reload(change.generation(), true));
            }
            assert!(site.admit().is_err());
            assert!(site.startup().is_err());
        }
    }
}

#[tokio::test]
async fn ordered_reload_observing_expiry_cannot_reopen_the_previous_runtime() {
    let (_db, driver, local) = database().await;
    let owner = TestOwner::start(driver.clone(), local.clone())
        .await
        .unwrap();
    let current = owner.term();
    let in_flight = current.admit().unwrap().start_transfer().unwrap();
    mutate(
        &driver,
        "UPDATE main.broker_ownership SET lease_until = clock_timestamp()",
    )
    .await;
    let result = current
        .apply_reload(
            &driver,
            Arc::new(local),
            async { panic!("no reconciliation after replacement") },
            |_: ()| Ok::<_, ()>(()),
        )
        .await;
    assert!(matches!(
        result,
        Err(ReloadError::Refused(OwnershipError::Replaced))
    ));
    assert!(!current.serving());
    assert!(!in_flight.can_continue());
    drop(in_flight);
    owner.shutdown().await.unwrap();
}

#[tokio::test]
async fn drain_interrupts_a_stalled_transfer_before_waiting_for_its_finalizer() {
    let (_db, driver, local) = database().await;
    let (active, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let host = Recorder {
        local: Arc::new(local),
        active,
        stalled_retirement: false,
    };
    let stop = CancellationToken::new();
    let supervisor = Supervisor::new(
        driver.clone(),
        "stopping".into(),
        stop.clone(),
        Duration::from_secs(2),
    )
    .unwrap();
    let task = tokio::spawn(async move { supervisor.run(&host).await });
    let original = next_active(&mut rx).await;
    let authority = original.admit().unwrap();
    let live = authority.start_transfer().unwrap();
    stop.cancel();
    timeout(Duration::from_secs(3), live.cancelled())
        .await
        .unwrap();
    assert!(!live.can_continue());
    assert!(!task.is_finished());
    assert!(authority.can_commit());
    drop(live);
    assert!(compete(&driver, Uuid::new_v4()).await.is_none());
    drop(authority);
    task.await.unwrap().unwrap();
    let next = compete(&driver, Uuid::new_v4()).await.unwrap();
    assert_eq!(next.generation, original.id().generation + 1);
}

#[tokio::test]
async fn lost_control_commit_reply_reconciles_the_original_claim_without_incrementing_again() {
    use crate::postgresql::driver::{FaultRelay, Outcome};

    let (db, observer, local) = database().await;
    let route = FaultRelay::control(&db).await;
    let site = control::Control {
        driver: route.driver.clone(),
        process_id: Uuid::new_v4(),
        node_id: "site".into(),
        route: None,
        stop: CancellationToken::new(),
    };
    let tx = site
        .driver
        .begin_until(Class::Control, Instant::now() + Duration::from_secs(2))
        .await
        .unwrap();
    schema::admit(&tx).await.unwrap();
    approval(&tx, &local, true).await.unwrap();
    let proposed = claim(&tx, site.process_id, &site.node_id)
        .await
        .unwrap()
        .unwrap();
    route.lose_commit_reply();
    let (result, ()) = tokio::join!(tx.commit(), route.observed());
    assert_eq!(result.unwrap_err().outcome(), Outcome::Unknown);
    let tx = observer.begin(Class::ControlRead).await.unwrap();
    assert_eq!(
        sql::observe(&tx, site.process_id).await.unwrap().owner(),
        Some(proposed)
    );
    tx.commit().await.unwrap();
    let mut pending = Some(proposed);
    let active = site.elect(&local, &mut pending).await.unwrap().unwrap();
    assert!(pending.is_none());
    assert_eq!(active.id, proposed);
    let tx = observer.begin(Class::ControlRead).await.unwrap();
    assert_eq!(
        sql::observe(&tx, site.process_id).await.unwrap().owner(),
        Some(proposed)
    );
    tx.commit().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn shutdown_during_reconfirmation_still_interrupts_stalled_transfers() {
    let site = term();
    publish(&site);
    let transfer = site.admit().unwrap().start_transfer().unwrap();
    site.reconfirm();
    site.drain();
    assert!(transfer.can_continue());
    assert_eq!(site.phase(), gate::Phase::UnconfirmedDrain);
    assert!(
        site.confirmed_renewal(site.admission_generation(), renewal(&site))
            .is_err()
    );
    site.interrupt_draining_transfers();
    timeout(Duration::from_secs(1), transfer.cancelled())
        .await
        .unwrap();
    assert!(!transfer.can_continue());
}

#[tokio::test]
async fn supervisor_cancellation_closes_detached_work_and_leaves_the_lease_for_expiry() {
    let (_db, driver, local) = database().await;
    let (active, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let host = Recorder {
        local: Arc::new(local),
        active,
        stalled_retirement: false,
    };
    let supervisor = Supervisor::new(
        driver.clone(),
        "interrupted".into(),
        CancellationToken::new(),
        Duration::from_secs(2),
    )
    .unwrap();
    let task = tokio::spawn(async move { supervisor.run(&host).await });
    let current = next_active(&mut rx).await;
    let permission = current.admit().unwrap();
    let transfer = permission.start_transfer().unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert!(current.admit().is_err());
    assert!(!permission.can_commit());
    assert!(!transfer.can_continue());
    assert!(compete(&driver, Uuid::new_v4()).await.is_none());
}

#[tokio::test]
async fn only_an_ordered_observation_can_end_a_transfer_on_database_expiry() {
    for class in [Class::Read, Class::Usage, Class::Exclusive] {
        let (_db, driver, local) = database().await;
        let owner = TestOwner::start(driver.clone(), local).await.unwrap();
        let current = owner.term();
        let permission = current.admit().unwrap();
        let live = permission.start_transfer().unwrap();
        mutate(
            &driver,
            "UPDATE main.broker_ownership SET lease_until = clock_timestamp()",
        )
        .await;
        let tx = driver.begin(class).await.unwrap();
        assert!(matches!(
            permission.check(&tx).await,
            Err(OwnershipError::Replaced)
        ));
        tx.rollback().await.unwrap();
        assert!(!current.serving());
        assert!(!permission.can_dispatch());
        assert_eq!(live.can_continue(), class != Class::Exclusive);
        drop((permission, live));
        owner.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn poisoned_policy_cannot_reconfirm_and_requires_fresh_activation_after_discard() {
    let (_db, driver, local) = database().await;
    let (active, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let host = Recorder {
        local: Arc::new(local),
        active,
        stalled_retirement: false,
    };
    let stop = CancellationToken::new();
    let supervisor = Supervisor::new(
        driver.clone(),
        "poisoned".into(),
        stop.clone(),
        Duration::from_secs(5),
    )
    .unwrap();
    let task = tokio::spawn(async move { supervisor.run(&host).await });
    let old = next_active(&mut rx).await;
    let prior = old.admit().unwrap();
    let transfer = prior.start_transfer().unwrap();
    old.poison();
    old.poison();
    old.reconfirm();
    assert!(!prior.can_dispatch());
    assert!(!prior.can_commit());
    assert!(!transfer.can_continue());
    assert!(old.admit().is_err());
    assert!(old.startup().is_err());
    assert!(
        old.confirmed_renewal(old.admission_generation(), renewal(&old))
            .is_err()
    );

    // Quiescence and ownership surrender must wait for the last owner.
    drop(transfer);
    assert!(compete(&driver, Uuid::new_v4()).await.is_none());
    drop(prior);
    let rebuilt = next_active(&mut rx).await;
    assert_eq!(rebuilt.id().holder_id, old.id().holder_id);
    assert_eq!(rebuilt.id().generation, old.id().generation + 1);
    assert!(rebuilt.admit().unwrap().can_dispatch());
    assert!(!old.serving());
    stop.cancel();
    task.await.unwrap().unwrap();
}

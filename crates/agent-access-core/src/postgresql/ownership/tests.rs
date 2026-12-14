use std::sync::Arc;

use tokio::time::{advance, timeout};
use tokio_util::sync::CancellationToken;

use super::*;
use crate::postgresql::{
    deployment::DeploymentApproval,
    driver::{Class, Driver},
    test_support::Database,
};

fn term() -> Arc<Term> {
    let active = Confirmation {
        id: TermId {
            holder_id: Uuid::new_v4(),
            generation: 1,
        },
        started: Instant::now(),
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
        started: Instant::now(),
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
    advance(Duration::from_secs(15)).await;
    site.reconfirm();
    assert!(!permit.can_dispatch());
    assert!(!permit.can_commit());
    assert!(in_flight.can_continue());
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
    let tx = driver.begin(Class::Exclusive).await.unwrap();
    first.check(&tx).await.unwrap();
    tx.commit_if(|| first.can_commit()).await.unwrap();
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
    let stale = first
        .apply_reload(
            &driver,
            Arc::new(local.clone()),
            async { panic!("stale target must not reconcile") },
            |_: ()| Ok::<(), ()>(()),
        )
        .await;
    assert!(matches!(stale, Err(ReloadError::Refused(_))));
    assert!(first.serving());

    let previous = first.admit().unwrap();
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
    first
        .apply_reload(&driver, Arc::new(second.clone()), check_pending, |value| {
            assert_eq!(value, "ready");
            assert!(!first.serving());
            Ok(())
        })
        .await
        .unwrap();
    assert!(first.serving());
    assert!(!previous.can_commit());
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

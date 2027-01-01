//! A single service lifetime with any number of independent activations.
//! The host retains its listeners, signal task and path locks throughout.

use std::{future::Future, sync::Arc, time::Duration};

use async_trait::async_trait;
use rand::Rng;
use tokio::time::{Instant, sleep, timeout};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::{
    LocalDeployment, OwnershipError, RENEW_AFTER, Result, RouteObserver, Term, WATCHDOG,
    control::Control, gate::Phase, offer,
};
use crate::postgresql::driver::Driver;

// Allow provisioning-size startup reconciliation to span several leases.
// This is the integrity transaction ceiling, separate from readiness age.
const ACTIVATION: Duration = Duration::from_secs(600);
const RETRY_INITIAL: Duration = Duration::from_millis(100);
const RETRY_MAX: Duration = Duration::from_secs(5);
const POLL_MAX_MILLIS: u64 = 5500;

/// A lifecycle callback must never await external work inside a database
/// transaction. Activation is scoped to a startup Permit. Only the published
/// runtime may start workers. Retirement must join every owner through audit,
/// including tasks left by a failed or interrupted activation.
#[async_trait]
pub trait Lifecycle: Send + Sync {
    /// Read-only local prerequisites, including staged deployment identity.
    async fn preflight(&self) -> Result<Arc<LocalDeployment>>;

    /// Prepare a fresh runtime and reconcile its current approved settings.
    async fn activate(&self, term: Arc<Term>) -> Result<()>;

    /// Revalidate a live runtime after a control reconnect. Do not start
    /// workers, discard sessions, or repeat new-process orphan recovery.
    async fn recover(&self, term: Arc<Term>) -> Result<()>;

    /// Install a fully prepared runtime behind the still-closed gate.
    fn publish(&self, term: &Arc<Term>) -> Result<()>;

    /// Start one set of workers after opening admission. Never run on
    /// same-term recovery.
    fn started(&self, _term: &Arc<Term>) -> Result<()> {
        Ok(())
    }

    /// Unpublish before waiting for handlers, workers and cleanup.
    async fn retire(&self, term: Arc<Term>) -> Result<()>;
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum End {
    Stop,
    Handoff,
    Rebuild,
    Displaced,
    LocalFailure,
}

pub struct Supervisor {
    control: Control,
    drain_budget: Duration,
}

// Cancelling the supervisor (including the absolute service-stop deadline)
// cannot leave a capability alive on a detached owner or response body.
// Never issue a database surrender from this path.
struct RetireOnDrop(Arc<Term>);

impl Drop for RetireOnDrop {
    fn drop(&mut self) {
        self.0.retire();
    }
}

impl Supervisor {
    pub fn new(
        driver: Driver,
        node_id: String,
        stop: CancellationToken,
        drain_budget: Duration,
    ) -> Result<Self> {
        if !crate::is_valid_node_id(&node_id) || drain_budget.is_zero() {
            return Err(OwnershipError::Invalid);
        }
        Ok(Self {
            control: Control {
                driver,
                node_id,
                process_id: Uuid::new_v4(),
                stop,
                route: None,
            },
            drain_budget,
        })
    }

    pub fn with_route_observer(mut self, route: Arc<RouteObserver>) -> Self {
        self.control.route = Some(route);
        self
    }

    /// Once a stop is requested this process can never resume election.
    pub async fn run(self, host: &dyn Lifecycle) -> Result<()> {
        let stop = &self.control.stop;
        let mut retry = RETRY_INITIAL;
        let mut pending = None;
        while !stop.is_cancelled() {
            let candidate = tokio::select! {
                biased;
                _ = stop.cancelled() => break,
                result = timeout(ACTIVATION, host.preflight()) =>
                    result.unwrap_or(Err(OwnershipError::Closed)),
            };
            // Do not cancel an in-flight claim on stop. A confirmed result
            // must be retired without opening admission.
            let attempt = match candidate {
                Ok(local) => self
                    .control
                    .elect(&local, &mut pending)
                    .await
                    .map(|result| result.map(|lease| Term::new(lease, local, stop.clone()))),
                Err(error) => Err(error),
            };
            let delay = match attempt {
                Ok(None) => {
                    retry = RETRY_INITIAL;
                    poll_delay()
                }
                Ok(Some(term)) => {
                    retry = RETRY_INITIAL;
                    let _retirement = RetireOnDrop(term.clone());
                    let end = watch_cutoff(&term, async {
                        let end = self.own(host, term.clone()).await;
                        self.retire(host, term.clone(), end).await?;
                        Ok(end)
                    })
                    .await?;
                    if let Some(route) = &self.control.route {
                        route.reset(end == End::Handoff);
                    }
                    if end == End::LocalFailure {
                        // Let another candidate poll once after a local
                        // failure, then try again even on a single host.
                        Duration::from_millis(POLL_MAX_MILLIS + 500)
                    } else {
                        poll_delay()
                    }
                }
                Err(error) => {
                    tracing::warn!(event = "broker_ownership_ineligible",
                        node = %self.control.node_id, %error);
                    if matches!(error, OwnershipError::Driver(_)) {
                        retry_delay(&mut retry)
                    } else {
                        poll_delay()
                    }
                }
            };
            tokio::select! {
                _ = stop.cancelled() => break,
                _ = sleep(delay) => {}
            }
        }
        Ok(())
    }

    async fn own(&self, host: &dyn Lifecycle, term: Arc<Term>) -> End {
        let stop = &self.control.stop;
        if stop.is_cancelled() {
            return End::Stop;
        }
        let activated = Instant::now();
        if let Err(error) = self.activate(host, &term, false).await {
            return self.activation_failure(&term, error);
        }
        let mut retry = RETRY_INITIAL;
        loop {
            let reconnect = match term.phase() {
                Phase::Serving | Phase::Reloading => {
                    tokio::select! {
                        biased;
                        _ = stop.cancelled() => return End::Stop,
                        _ = term.changed() => continue,
                        _ = renewal_due(&term) => {}
                    }
                    false
                }
                Phase::Suspended | Phase::Reconfirming => true,
                Phase::Draining | Phase::UnconfirmedDrain => return End::LocalFailure,
                Phase::Discarding => return End::Rebuild,
                Phase::Retired => return End::Displaced,
                Phase::Activating => return End::LocalFailure,
            };
            if stop.is_cancelled() {
                return End::Stop;
            }

            let admission = term.admission_generation();
            match self.control.renew(&term, reconnect, false).await {
                Ok(()) => {
                    retry = RETRY_INITIAL;
                    if reconnect {
                        if let Err(error) = self.activate(host, &term, true).await {
                            return self.activation_failure(&term, error);
                        }
                    } else if self.handoff(&term, activated).await {
                        return End::Handoff;
                    }
                    tracing::info!(event = "broker_ownership_confirmed",
                        node = %self.control.node_id, generation = term.id().generation,
                        revision = term.local().configuration_revision, owners = term.outstanding());
                }
                // A concurrent reload invalidates a pre-reload callback.
                // Keep the old cutoff and immediately retry under the new
                // generation. Never infer this from a transport error.
                Err(OwnershipError::Closed)
                    if term.admission_generation() != admission
                        && matches!(term.phase(), Phase::Reloading | Phase::Serving) =>
                {
                    continue;
                }
                Err(error) if lost(&error) => {
                    term.retire();
                    tracing::warn!(event = "broker_ownership_lost", %error,
                        generation = term.id().generation);
                    return End::Displaced;
                }
                Err(error) => {
                    term.reconfirm();
                    tracing::warn!(event = "broker_renewal_failed", %error,
                        generation = term.id().generation);
                    tokio::select! {
                        _ = stop.cancelled() => return End::Stop,
                        _ = sleep(retry_delay(&mut retry)) => {}
                    }
                }
            }
        }
    }

    fn activation_failure(&self, term: &Term, error: OwnershipError) -> End {
        tracing::warn!(event = "broker_activation_failed", %error,
            generation = term.id().generation);
        if self.control.stop.is_cancelled() {
            End::Stop
        } else if term.phase() == Phase::Discarding {
            End::Rebuild
        } else if lost(&error) {
            term.retire();
            End::Displaced
        } else {
            End::LocalFailure
        }
    }

    async fn activate(&self, host: &dyn Lifecycle, term: &Arc<Term>, recover: bool) -> Result<()> {
        let permit = term.startup()?;
        let startup = permit.scope(async {
            if recover {
                host.recover(term.clone()).await
            } else {
                host.activate(term.clone()).await
            }
        });
        tokio::select! {
            biased;
            _ = self.control.stop.cancelled() => return Err(OwnershipError::Closed),
            result = timeout(ACTIVATION, self.maintain(term, startup, true)) =>
                result.map_err(|_| OwnershipError::Closed)??,
        }
        // Admission may have changed during an expensive startup. A final
        // ordered check must reject a still-pending approval.
        if !recover {
            loop {
                let result = term.complete_pending(&self.control.driver, &permit).await;
                if !super::control::busy(&result)
                    || !permit.can_commit()
                    || Instant::now() + Duration::from_secs(3) >= term.cutoff()
                {
                    result?;
                    break;
                }
                sleep(Duration::from_millis(100)).await;
            }
        }
        self.control.renew(term, false, false).await?;
        if !permit.can_commit() {
            return Err(OwnershipError::Closed);
        }
        if !recover {
            host.publish(term)?;
        }
        term.publish(permit.generation())?;
        if !recover {
            host.started(term)?;
        }
        tracing::info!(event = "broker_ownership_serving",
            node = %self.control.node_id, generation = term.id().generation, recover);
        Ok(())
    }

    async fn handoff(&self, term: &Term, activated: Instant) -> bool {
        let Some(route) = &self.control.route else {
            return false;
        };
        route.absent(activated)
            && matches!(
                offer::candidate(&self.control.driver, term.id()).await,
                Ok(Some(_))
            )
            && term.serving()
            && route.absent(activated)
    }

    async fn retire(&self, host: &dyn Lifecycle, term: Arc<Term>, end: End) -> Result<()> {
        term.drain();
        tracing::info!(
            event = "broker_ownership_retiring",
            ?end,
            generation = term.id().generation,
            owners = term.outstanding()
        );
        let drain = async {
            host.retire(term.clone()).await?;
            term.drained().await;
            Ok(())
        };
        // Leave time to close streams, finish their terminal audits and join
        // the owners. A timed-out or incomplete join still forbids release.
        let reserve = (self.drain_budget / 2).min(Duration::from_secs(2));
        let grace = self.drain_budget - reserve;
        let bounded = async {
            tokio::pin!(drain);
            tokio::select! {
                result = &mut drain => result,
                _ = sleep(grace) => {
                    term.interrupt_draining_transfers();
                    drain.await
                }
            }
        };
        let result = timeout(self.drain_budget, self.maintain(&term, bounded, false)).await;
        let clean = matches!(result, Ok(Ok(())));
        // After a poisoned runtime has been discarded, the exclusive
        // release guard orders us after any orphaned managed transaction.
        // Any replacement must win a new term and reconstruct from storage.
        let release = clean && matches!(term.phase(), Phase::Draining | Phase::Discarding);
        term.retire();
        if !clean {
            tracing::error!(
                event = "broker_ownership_drain_incomplete",
                generation = term.id().generation,
                owners = term.outstanding()
            );
            return Err(OwnershipError::IncompleteDrain);
        }
        if release {
            let offer = if end == End::Handoff && !self.control.stop.is_cancelled() {
                offer::candidate(&self.control.driver, term.id())
                    .await
                    .ok()
                    .flatten()
            } else {
                None
            };
            if let Err(error) = self.control.release(&term, offer).await {
                tracing::warn!(event = "broker_ownership_release_unconfirmed", %error,
                    generation = term.id().generation);
            }
        }
        Ok(())
    }

    // Poll the callback while waiting on a renewal. In particular, an
    // exclusive startup transaction must be able to finish while a shared
    // renewal waits for it. No mutex or database guard spans host callbacks.
    async fn maintain(
        &self,
        term: &Term,
        work: impl Future<Output = Result<()>>,
        startup: bool,
    ) -> Result<()> {
        tokio::pin!(work);
        loop {
            if !startup && term.phase() != Phase::Draining {
                return work.await;
            }
            tokio::select! {
                result = &mut work => return result,
                _ = renewal_due(term) => {}
            }
            let renewal = self.control.renew(term, false, startup);
            tokio::pin!(renewal);
            let (renewed, done) = tokio::select! {
                result = &mut work => (renewal.await, Some(result)),
                result = &mut renewal => (result, None),
            };
            if let Err(error) = renewed {
                if lost(&error) {
                    term.retire();
                } else {
                    term.reconfirm();
                }
                if startup {
                    return Err(error);
                }
            }
            if let Some(result) = done {
                return result;
            }
        }
    }
}

async fn renewal_due(term: &Term) {
    loop {
        let until = RENEW_AFTER.saturating_sub(term.confirmation_age());
        if until.is_zero() {
            return;
        }
        sleep(until.min(WATCHDOG)).await;
    }
}

// Keep checking even when every socket is idle, a renewal is blocked, or
// a lifecycle callback is waiting for I/O. The synchronous checks in Term
// also run on first use after a stopped executor resumes.
async fn watch_cutoff<T>(term: &Term, work: impl Future<Output = Result<T>>) -> Result<T> {
    tokio::pin!(work);
    loop {
        tokio::select! {
            outcome = &mut work => return outcome,
            _ = sleep(WATCHDOG) => { term.phase(); }
        }
    }
}

fn lost(error: &OwnershipError) -> bool {
    matches!(
        error,
        OwnershipError::Replaced | OwnershipError::Ineligible | OwnershipError::Invalid
    )
}

fn poll_delay() -> Duration {
    Duration::from_millis(rand::thread_rng().gen_range(4500..=POLL_MAX_MILLIS))
}

fn retry_delay(retry: &mut Duration) -> Duration {
    let delay = retry
        .mul_f64(rand::thread_rng().gen_range(0.8..=1.2))
        .min(RETRY_MAX);
    *retry = retry.saturating_mul(2).min(RETRY_MAX);
    delay
}

#[cfg(test)]
#[tokio::test(start_paused = true)]
async fn idle_supervisor_wakes_for_renewal_and_suspends_stalled_work() {
    let term = super::tests::term();
    term.publish(term.admission_generation()).unwrap();
    let start = Instant::now();
    renewal_due(&term).await;
    assert_eq!(start.elapsed(), Duration::from_secs(5));
    // Nothing in this future polls the gate or the transfer for expiry.
    // The watchdog alone must wake it.
    timeout(
        Duration::from_secs(21),
        watch_cutoff(&term, async {
            term.changed().await;
            Ok(())
        }),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(start.elapsed(), Duration::from_secs(25));
    assert_eq!(term.phase(), Phase::Suspended);
}

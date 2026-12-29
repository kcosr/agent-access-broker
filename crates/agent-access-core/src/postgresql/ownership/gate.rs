//! Admission and sends stop before the lease cutoff. Already dispatched
//! transfers may finish during this reserve. Suspension invalidates queued
//! work even if reconnection later confirms the same holder.
use std::{
    fmt,
    future::Future,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

use tokio::{sync::Notify, time::Instant};
use tokio_util::sync::CancellationToken;

use super::{
    Confirmation, LocalDeployment, OwnershipError, RESERVE, Result, TermId, Transaction, WATCHDOG,
};
use crate::postgresql::driver::{Class, Driver, UsageLookup};
use crate::postgresql::schema::PolicyVersions;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Phase {
    Activating,
    Serving,
    Reloading,
    Reconfirming,
    Suspended,
    Draining,
    UnconfirmedDrain,
    Discarding,
    Retired,
}

struct Gate {
    local: Arc<LocalDeployment>,
    staged: Option<Arc<LocalDeployment>>,
    phase: Phase,
    confirmation: Confirmation,
    reserved: bool,
    admission: u64,
    transfers: CancellationToken,
    registered: usize,
}

impl Gate {
    fn close(&mut self, phase: Phase) {
        self.admission = self
            .admission
            .checked_add(1)
            .expect("admission counter overflow");
        self.phase = phase;
        if matches!(phase, Phase::Suspended | Phase::Discarding | Phase::Retired) {
            self.transfers.cancel();
        }
    }
}

/// Process-local authority. Each successful new claim gets a new Arc, even
/// if the process has held this same deployment before.
pub struct Term {
    id: TermId,
    stop: CancellationToken,
    state: Mutex<Gate>,
    changed: Notify,
    republished: Notify,
    empty: Notify,
}

impl fmt::Debug for Term {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Term")
            .field("generation", &self.id.generation)
            .finish_non_exhaustive()
    }
}

impl Term {
    pub(super) fn new(
        active: Confirmation,
        local: Arc<LocalDeployment>,
        stop: CancellationToken,
    ) -> Arc<Self> {
        Arc::new(Self {
            id: active.id,
            stop,
            state: Mutex::new(Gate {
                local,
                staged: None,
                phase: Phase::Activating,
                confirmation: active,
                reserved: false,
                admission: 1,
                transfers: CancellationToken::new(),
                registered: 0,
            }),
            changed: Notify::new(),
            republished: Notify::new(),
            empty: Notify::new(),
        })
    }

    // Verify time synchronously on every capability use. A stopped executor
    // cannot create extra admission time by delaying the watchdog task.
    fn gate(&self) -> MutexGuard<'_, Gate> {
        let mut gate = self.state.lock().unwrap();
        let left = gate.confirmation.left();
        // Once reached, only another confirmed renewal may leave the
        // reserve, even if the wall clock is corrected backwards.
        gate.reserved |= left <= RESERVE;
        if left.is_zero() && !matches!(gate.phase, Phase::Suspended | Phase::Retired) {
            // A drain or a partially published target is final for this
            // runtime. Same-term recovery must never revive the old snapshot.
            let next = match gate.phase {
                Phase::Reloading
                | Phase::Draining
                | Phase::UnconfirmedDrain
                | Phase::Discarding => Phase::Retired,
                _ => Phase::Suspended,
            };
            gate.close(next);
            self.changed.notify_one();
        }
        gate
    }

    pub fn id(&self) -> TermId {
        self.id
    }

    pub fn local(&self) -> Arc<LocalDeployment> {
        self.gate().local.clone()
    }

    /// Read the admission for a diagnostic without driving lease transitions.
    pub(crate) fn observed_admission(&self) -> u64 {
        self.state.lock().expect("ownership gate").admission
    }

    pub fn admission_generation(&self) -> u64 {
        self.gate().admission
    }

    pub fn serving(&self) -> bool {
        self.gate().phase == Phase::Serving && !self.stop.is_cancelled()
    }

    /// The serving owner still renews during the transfer reserve, but
    /// neither advertises readiness nor starts new work.
    pub fn accepts_work(&self) -> bool {
        let gate = self.gate();
        gate.phase == Phase::Serving && !gate.reserved && !self.stop.is_cancelled()
    }

    pub fn outstanding(&self) -> usize {
        self.gate().registered
    }

    /// A persistent local prerequisite failed. Stop new work, then let
    /// the supervisor retire this runtime and yield the lease.
    pub fn withdraw(&self) {
        self.drain();
        self.changed.notify_one();
    }

    /// The published policy or catalog can no longer be reconciled with a
    /// possible database commit. Invalidate every capability, including any
    /// outstanding dispatch or commit. Even a confirmed renewal cannot make
    /// this runtime safe again. Only a fresh activation may serve.
    pub fn poison(&self) {
        let mut gate = self.gate();
        if !matches!(gate.phase, Phase::Retired | Phase::Discarding) {
            gate.close(Phase::Discarding);
            self.changed.notify_one();
        }
    }

    /// An existing request inherits the capability captured at admission.
    /// This prevents a resumed async task from taking a newer permission.
    pub fn admit(self: &Arc<Self>) -> Result<Permit> {
        if let Some(permit) = Permit::current() {
            return if Arc::ptr_eq(self, permit.term()) && permit.can_commit() {
                Ok(permit)
            } else {
                Err(OwnershipError::Closed)
            };
        }
        self.register(false)
    }

    fn register(self: &Arc<Self>, startup: bool) -> Result<Permit> {
        let mut gate = self.gate();
        let expected = if startup {
            Phase::Activating
        } else {
            Phase::Serving
        };
        if gate.phase != expected || self.stop.is_cancelled() || (!startup && gate.reserved) {
            return Err(OwnershipError::Closed);
        }
        gate.registered += 1;
        Ok(Permit(Arc::new(Registration {
            term: self.clone(),
            generation: gate.admission,
            request_agent: Mutex::default(),
            startup,
        })))
    }

    pub(super) fn startup(self: &Arc<Self>) -> Result<Permit> {
        self.register(true)
    }

    pub(super) fn after_reload(self: &Arc<Self>, generation: u64) -> Option<Permit> {
        self.register(false)
            .ok()
            .filter(|permit| permit.generation() == generation)
    }

    pub(super) fn begin_reload(self: &Arc<Self>, target: Arc<LocalDeployment>) -> Result<Permit> {
        let caller = self.admit()?;
        let mut gate = self.gate();
        if gate.phase != Phase::Serving
            || gate.admission != caller.generation()
            || gate.reserved
            || self.stop.is_cancelled()
        {
            return Err(OwnershipError::Closed);
        }
        gate.close(Phase::Reloading);
        gate.staged = Some(target);
        gate.registered += 1;
        Ok(Permit(Arc::new(Registration {
            term: self.clone(),
            generation: gate.admission,
            request_agent: Mutex::default(),
            startup: true,
        })))
    }

    pub(super) fn target_committed(&self, permit: &Permit) -> Result<()> {
        let mut gate = self.gate();
        if gate.phase != Phase::Reloading || gate.admission != permit.generation() {
            return Err(OwnershipError::Closed);
        }
        let target = gate.staged.clone().ok_or(OwnershipError::Invalid)?;
        // Existing transfers retain their original term and access checks.
        // A settings revision alone is not an ownership displacement.
        gate.local = target;
        Ok(())
    }

    /// Only an ordered rollback or a fully committed, synchronously
    /// published target may reopen after reload.
    pub(super) fn end_reload(&self, generation: u64, resume: bool) -> bool {
        let mut gate = self.gate();
        if gate.phase != Phase::Reloading || gate.admission != generation {
            return false;
        }
        if resume {
            gate.staged = None;
        }
        let resume = resume && !self.stop.is_cancelled();
        gate.phase = if resume {
            Phase::Serving
        } else {
            Phase::Draining
        };
        if resume {
            self.republished.notify_one();
        }
        self.changed.notify_one();
        resume
    }

    /// An interrupted change might already be durable. Keep its exact
    /// identity until a fresh, ordered read can settle it after retirement.
    pub fn interrupted_reload(&self) -> Option<Arc<LocalDeployment>> {
        let gate = self.gate();
        if matches!(
            gate.phase,
            Phase::Draining | Phase::UnconfirmedDrain | Phase::Discarding | Phase::Retired
        ) {
            gate.staged.clone()
        } else {
            None
        }
    }

    pub(super) fn eligible(&self, approved: &super::DeploymentApproval, pending: bool) -> bool {
        let gate = self.gate();
        if gate.phase == Phase::Reloading {
            approved.admits(&gate.local)
                || gate
                    .staged
                    .as_deref()
                    .is_some_and(|candidate| approved.admits(candidate))
        } else {
            (pending || !approved.pending) && approved.admits(&gate.local)
        }
    }

    pub(super) fn publish(&self, generation: u64) -> Result<()> {
        let mut gate = self.gate();
        if gate.phase != Phase::Activating
            || gate.admission != generation
            || self.stop.is_cancelled()
        {
            return Err(OwnershipError::Closed);
        }
        gate.phase = Phase::Serving;
        self.republished.notify_one();
        Ok(())
    }

    /// For checks with no intervening wait. Async work must keep a Permit.
    pub fn can_commit(&self) -> bool {
        match Permit::current() {
            Some(permit) => std::ptr::eq(self, permit.term().as_ref()) && permit.can_commit(),
            None => self.serving(),
        }
    }

    /// Indicates a known failure of authority, e.g. an unavailable control
    /// connection. A normal business rejection does not close admissions.
    pub fn reconfirm(&self) {
        let mut gate = self.gate();
        if matches!(gate.phase, Phase::Reloading | Phase::Draining) {
            gate.close(Phase::UnconfirmedDrain);
            self.changed.notify_one();
        } else if matches!(gate.phase, Phase::Activating | Phase::Serving) {
            gate.close(Phase::Reconfirming);
            self.changed.notify_one();
        }
    }

    pub(super) fn phase(&self) -> Phase {
        self.gate().phase
    }

    /// Start of the last positively acknowledged claim or renewal. A
    /// confirmation that began before a data failure cannot disambiguate it.
    pub fn confirmed(&self) -> Instant {
        self.gate().confirmation.started.monotonic
    }

    pub(super) fn confirmation_age(&self) -> Duration {
        self.gate().confirmation.started.elapsed()
    }

    pub(super) fn cutoff(&self) -> Instant {
        self.gate().confirmation.deadline()
    }

    // The snapshot worker is the only receiver. Do not consume a
    // notification intended for the ownership supervisor.
    pub(crate) async fn republished(&self) {
        self.republished.notified().await;
    }

    pub(super) async fn changed(&self) {
        self.changed.notified().await;
    }

    /// Reject a callback that crossed a suspension, even when it confirms
    /// a live database lease. A new ordered renewal can reconcile it.
    pub(super) fn confirmed_renewal(&self, admission: u64, renewal: Confirmation) -> Result<()> {
        let mut gate = self.gate();
        if self.id != renewal.id
            || gate.admission != admission
            || matches!(
                gate.phase,
                Phase::UnconfirmedDrain | Phase::Discarding | Phase::Retired
            )
            || renewal.left().is_zero()
        {
            return Err(OwnershipError::Closed);
        }
        if gate.phase == Phase::Suspended {
            gate.transfers = CancellationToken::new();
        }
        if matches!(gate.phase, Phase::Reconfirming | Phase::Suspended) {
            gate.phase = Phase::Activating;
        }
        gate.reserved = false;
        gate.confirmation = renewal;
        Ok(())
    }

    /// Seal new registration under the same mutex as the zero check.
    /// Existing request scopes may finish their own managed transactions.
    pub(super) fn drain(&self) {
        let mut gate = self.gate();
        gate.phase = match gate.phase {
            Phase::Activating | Phase::Serving | Phase::Reloading => Phase::Draining,
            // Keep the grace deadline for already-started transfers even
            // when a stop races an interrupted renewal. No early release.
            Phase::Suspended | Phase::Reconfirming => Phase::UnconfirmedDrain,
            phase => phase,
        };
    }

    /// Give network transfers a finite grace period within the overall
    /// shutdown budget. Cancellation does not release any registrations.
    pub(super) fn interrupt_draining_transfers(&self) {
        let gate = self.gate();
        if matches!(gate.phase, Phase::Draining | Phase::UnconfirmedDrain) {
            gate.transfers.cancel();
        }
    }

    pub(super) fn retire(&self) {
        let mut gate = self.gate();
        if gate.phase != Phase::Retired {
            gate.close(Phase::Retired);
            self.changed.notify_one();
        }
    }

    /// Wait only after the supervisor has sealed new registrations.
    pub async fn drained(&self) {
        loop {
            let wake = self.empty.notified();
            if self.outstanding() == 0 {
                return;
            }
            wake.await;
        }
    }
}

struct Registration {
    // Only the authentication result belongs to the request. Authorizing a
    // send also requires the exact operation and its selected credential.
    request_agent: Mutex<Option<Arc<crate::runtime::dispatch::RequestAgent>>>,
    term: Arc<Term>,
    generation: u64,
    startup: bool,
}

impl Drop for Registration {
    fn drop(&mut self) {
        let mut gate = self.term.gate();
        gate.registered -= 1;
        if gate.registered == 0 {
            self.term.empty.notify_one();
        }
    }
}

tokio::task_local! {
    static CURRENT: Permit;
}

/// Clones share one registration. The final clone releases it, including
/// after cancellation, detached completion or a streamed response.
#[derive(Clone)]
pub struct Permit(Arc<Registration>);

impl Permit {
    pub(crate) fn request_agent(&self) -> Option<Arc<crate::runtime::dispatch::RequestAgent>> {
        self.0
            .request_agent
            .lock()
            .expect("request identity")
            .clone()
    }

    pub(crate) fn set_request_agent(
        &self,
        agent: Option<Arc<crate::runtime::dispatch::RequestAgent>>,
    ) {
        *self.0.request_agent.lock().expect("request identity") = agent;
    }

    pub fn current() -> Option<Self> {
        CURRENT.try_with(Clone::clone).ok()
    }

    /// Capture before spawn. The future retains the original registration
    /// even if its waiter goes away or the service begins draining.
    pub fn inherit<F: Future>(future: F) -> impl Future<Output = F::Output> {
        let permit = Self::current();
        async move {
            match permit {
                Some(permit) => permit.scope(future).await,
                None => future.await,
            }
        }
    }

    pub fn scope<F: Future>(&self, future: F) -> impl Future<Output = F::Output> + use<F> {
        CURRENT.scope(self.clone(), future)
    }

    /// Keep the captured identity while polling or dropping a body after
    /// its handler future has finished. This grants no new admission.
    pub fn sync_scope<T>(&self, work: impl FnOnce() -> T) -> T {
        CURRENT.sync_scope(self.clone(), work)
    }

    pub fn term(&self) -> &Arc<Term> {
        &self.0.term
    }

    pub fn generation(&self) -> u64 {
        self.0.generation
    }

    pub fn can_commit(&self) -> bool {
        let gate = self.term().gate();
        gate.admission == self.generation()
            && if self.0.startup {
                matches!(gate.phase, Phase::Activating | Phase::Reloading)
                    && !self.term().stop.is_cancelled()
            } else {
                matches!(gate.phase, Phase::Serving | Phase::Draining)
            }
    }

    pub(crate) async fn check(&self, tx: &Transaction) -> Result<()> {
        self.checked_approval(tx, self.0.startup).await.map(drop)
    }

    /// Read the initial request, policy and catalog revisions in the same statement that
    /// checks ownership under the exclusive guard, before any edits.
    pub(crate) async fn checked_writer(
        &self,
        tx: &Transaction,
    ) -> Result<(i64, uuid::Uuid, PolicyVersions)> {
        if !self.can_commit() || tx.class() != Class::Exclusive {
            return Err(OwnershipError::Closed);
        }
        let id = self.term().id();
        let row = tx.authority_snapshot(id.holder_id, id.generation).await?;
        let revision = row.as_ref().and_then(|r| {
            Some((
                r.try_get("revision").ok()?,
                r.try_get("tag").ok()?,
                PolicyVersions::decode(r).ok()?,
            ))
        });
        self.validate_approval(tx.class(), row, self.0.startup)?;
        revision.ok_or(OwnershipError::Invalid)
    }

    pub(super) async fn checked_approval(
        &self,
        tx: &Transaction,
        allow_pending: bool,
    ) -> Result<super::DeploymentApproval> {
        if !self.can_commit() {
            return Err(OwnershipError::Closed);
        }
        let id = self.term().id();
        let row = tx.authority_snapshot(id.holder_id, id.generation).await?;
        self.validate_approval(tx.class(), row, allow_pending)
    }

    /// The caller must roll the already guarded transaction back on error.
    /// Do not release even a missing-row result before checking authority.
    pub(crate) async fn checked_usage(
        &self,
        tx: &Transaction,
        lookup: UsageLookup<'_>,
    ) -> Result<Option<tokio_postgres::Row>> {
        if !self.can_commit() {
            return Err(OwnershipError::Closed);
        }
        let id = self.term().id();
        let pair = tx
            .usage_snapshot(id.holder_id, id.generation, lookup)
            .await?;
        self.validate_approval(tx.class(), pair.authority, self.0.startup)?;
        Ok(pair.lookup?)
    }

    pub(crate) async fn service_limit(
        &self,
        driver: &Driver,
        principal: &str,
        service: &str,
    ) -> Result<Option<tokio_postgres::Row>> {
        if !self.can_commit() {
            return Err(OwnershipError::Closed);
        }
        let id = self.term().id();
        let pair = driver
            .service_limit_snapshot(id.holder_id, id.generation, principal, service)
            .await?;
        self.validate_approval(Class::Snapshot, pair.authority, self.0.startup)?;
        Ok(pair.lookup?)
    }

    fn validate_approval(
        &self,
        class: Class,
        row: Option<tokio_postgres::Row>,
        allow_pending: bool,
    ) -> Result<super::DeploymentApproval> {
        let term = self.term();
        let result = self.snapshot_approval(row, allow_pending && self.0.startup);
        let ordered = matches!(class, Class::Control | Class::Exclusive | Class::Offline);
        let replaced = matches!(result, Err(OwnershipError::Replaced));
        let incompatible = matches!(result, Err(OwnershipError::Ineligible));
        if ordered && (replaced || (incompatible && self.can_commit())) {
            // Expiry under this guard orders against renewals. Rollback
            // cannot revive the term, even after an admission change.
            term.retire();
        } else if (replaced || incompatible) && self.can_commit() {
            // An unlocked read may predate a renewal or approval change.
            term.reconfirm();
        }
        let approved = result?;
        self.can_commit()
            .then_some(approved)
            .ok_or(OwnershipError::Closed)
    }

    pub fn can_dispatch(&self) -> bool {
        let gate = self.term().gate();
        !self.0.startup
            && !gate.reserved
            && gate.phase == Phase::Serving
            && !self.term().stop.is_cancelled()
            && gate.admission == self.generation()
    }

    /// Call immediately at the dispatch boundary, after the last guarded
    /// authority check. Retries and redirects each need a fresh check.
    pub fn start_transfer(&self) -> Result<Transfer> {
        let gate = self.term().gate();
        if self.0.startup
            || gate.reserved
            || gate.phase != Phase::Serving
            || self.term().stop.is_cancelled()
            || gate.admission != self.generation()
        {
            return Err(OwnershipError::Closed);
        }
        Ok(Transfer {
            registration: self.0.clone(),
            interrupted: gate.transfers.clone(),
        })
    }
}

/// A single in-flight effect. It cannot start another effect or authorize
/// managed work. A suspended transfer never revives, even on the same term.
#[derive(Clone)]
pub struct Transfer {
    registration: Arc<Registration>,
    interrupted: CancellationToken,
}

impl Transfer {
    /// Last synchronous check immediately before the initial effect, after
    /// the final asynchronous permission check. Never reuse this for retries.
    pub fn can_dispatch(&self) -> bool {
        Permit(self.registration.clone()).can_dispatch() && !self.interrupted.is_cancelled()
    }

    /// A response may inherit a provider transfer only from this exact
    /// admitted request, even when another request has the same term.
    pub fn belongs_to(&self, permit: &Permit) -> bool {
        Arc::ptr_eq(&self.registration, &permit.0)
    }

    pub fn can_continue(&self) -> bool {
        let gate = self.registration.term.gate();
        !matches!(gate.phase, Phase::Suspended | Phase::Retired) && !self.interrupted.is_cancelled()
    }

    /// Also bound a stalled I/O wait. Renewal may move the deadline while
    /// asleep. Always consult the current cutoff before producing a chunk.
    pub async fn cancelled(&self) {
        loop {
            let deadline = self.registration.term.cutoff();
            tokio::select! {
                _ = self.interrupted.cancelled() => return,
                _ = tokio::time::sleep_until(deadline.min(Instant::now() + WATCHDOG)) => {}
            }
        }
    }
}

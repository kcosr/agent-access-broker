//! Local admission and cancellation. A missed renewal invalidates queued
//! work, even if reconnection later confirms the same holder. A transfer
//! already dispatched has its own, shorter-lived right to finish.
use std::{
    fmt,
    future::Future,
    sync::{Arc, Mutex, MutexGuard},
};

use tokio::{sync::Notify, time::Instant};
use tokio_util::sync::CancellationToken;

use super::{
    Confirmation, LocalDeployment, OwnershipError, Result, TermId, Transaction, approval, check,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Phase {
    Activating,
    Serving,
    Reloading,
    Reconfirming,
    Suspended,
    Draining,
    Retired,
}

struct Gate {
    local: Arc<LocalDeployment>,
    staged: Option<Arc<LocalDeployment>>,
    phase: Phase,
    deadline: Instant,
    confirmed: Instant,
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
        if matches!(phase, Phase::Suspended | Phase::Retired) {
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
                deadline: active.deadline(),
                confirmed: active.started,
                admission: 1,
                transfers: CancellationToken::new(),
                registered: 0,
            }),
            changed: Notify::new(),
            empty: Notify::new(),
        })
    }

    // Verify time synchronously on every capability use. A stopped executor
    // cannot create extra admission time by delaying the watchdog task.
    fn gate(&self) -> MutexGuard<'_, Gate> {
        let mut gate = self.state.lock().unwrap();
        if Instant::now() >= gate.deadline
            && !matches!(gate.phase, Phase::Suspended | Phase::Retired)
        {
            gate.close(Phase::Suspended);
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

    pub fn admission_generation(&self) -> u64 {
        self.gate().admission
    }

    pub fn serving(&self) -> bool {
        self.gate().phase == Phase::Serving && !self.stop.is_cancelled()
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
        if gate.phase != expected || self.stop.is_cancelled() {
            return Err(OwnershipError::Closed);
        }
        gate.registered += 1;
        Ok(Permit(Arc::new(Registration {
            term: self.clone(),
            generation: gate.admission,
            startup,
        })))
    }

    pub(super) fn startup(self: &Arc<Self>) -> Result<Permit> {
        self.register(true)
    }

    pub(super) fn begin_reload(self: &Arc<Self>, target: Arc<LocalDeployment>) -> Result<Permit> {
        let caller = self.admit()?;
        let mut gate = self.gate();
        if gate.phase != Phase::Serving
            || gate.admission != caller.generation()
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
            startup: true,
        })))
    }

    pub(super) fn target_committed(&self, permit: &Permit) -> Result<()> {
        let mut gate = self.gate();
        if gate.phase != Phase::Reloading || gate.admission != permit.generation() {
            return Err(OwnershipError::Closed);
        }
        gate.local = gate.staged.clone().ok_or(OwnershipError::Invalid)?;
        gate.transfers.cancel();
        gate.transfers = CancellationToken::new();
        Ok(())
    }

    /// Only an ordered rollback or a fully committed, synchronously
    /// published target may reopen after reload.
    pub(super) fn end_reload(&self, generation: u64, resume: bool) -> bool {
        let mut gate = self.gate();
        if gate.phase != Phase::Reloading || gate.admission != generation {
            return false;
        }
        gate.staged = None;
        let resume = resume && !self.stop.is_cancelled();
        gate.phase = if resume {
            Phase::Serving
        } else {
            Phase::Draining
        };
        self.changed.notify_one();
        resume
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
        Ok(())
    }

    /// For checks with no intervening wait. Async work must keep a Permit.
    pub fn can_commit(&self) -> bool {
        match Permit::current() {
            Some(permit) => std::ptr::eq(self, permit.term().as_ref()) && permit.can_commit(),
            None => self.serving(),
        }
    }

    pub(crate) async fn check(self: &Arc<Self>, tx: &Transaction) -> Result<()> {
        self.admit()?.check(tx).await
    }

    /// Indicates a known failure of authority, e.g. an unavailable control
    /// connection. A normal business rejection does not close admissions.
    pub fn reconfirm(&self) {
        let mut gate = self.gate();
        if gate.phase == Phase::Reloading {
            gate.close(Phase::Draining);
            self.changed.notify_one();
        } else if matches!(
            gate.phase,
            Phase::Activating | Phase::Serving | Phase::Draining
        ) {
            gate.close(Phase::Reconfirming);
            self.changed.notify_one();
        }
    }

    pub(super) fn phase(&self) -> Phase {
        self.gate().phase
    }

    pub(super) fn confirmed(&self) -> Instant {
        self.gate().confirmed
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
            || gate.phase == Phase::Retired
            || renewal.deadline() <= Instant::now()
        {
            return Err(OwnershipError::Closed);
        }
        if gate.phase == Phase::Suspended {
            gate.transfers = CancellationToken::new();
        }
        if matches!(gate.phase, Phase::Reconfirming | Phase::Suspended) {
            gate.phase = Phase::Activating;
        }
        gate.deadline = renewal.deadline();
        gate.confirmed = renewal.started;
        Ok(())
    }

    /// Seal new registration under the same mutex as the zero check.
    /// Existing request scopes may finish their own managed transactions.
    pub(super) fn drain(&self) {
        let mut gate = self.gate();
        if matches!(
            gate.phase,
            Phase::Activating | Phase::Serving | Phase::Reloading
        ) {
            gate.phase = Phase::Draining;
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
        if !self.can_commit() {
            return Err(OwnershipError::Closed);
        }
        let term = self.term();
        let result = async {
            approval(tx, &term.local(), self.0.startup).await?;
            check(tx, term.id()).await
        }
        .await;
        if matches!(
            result,
            Err(OwnershipError::Replaced | OwnershipError::Ineligible)
        ) && self.can_commit()
        {
            // A read snapshot is not a final expiry decision. Order it
            // against the in-flight renewal before retiring this term.
            term.reconfirm();
        }
        result?;
        self.can_commit()
            .then_some(())
            .ok_or(OwnershipError::Closed)
    }

    pub fn can_dispatch(&self) -> bool {
        let gate = self.term().gate();
        !self.0.startup
            && gate.phase == Phase::Serving
            && !self.term().stop.is_cancelled()
            && gate.admission == self.generation()
    }

    /// Call immediately at the dispatch boundary, after the last guarded
    /// authority check. Retries and redirects each need a fresh check.
    pub fn start_transfer(&self) -> Result<Transfer> {
        let gate = self.term().gate();
        if self.0.startup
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
    pub fn can_continue(&self) -> bool {
        let gate = self.registration.term.gate();
        !matches!(gate.phase, Phase::Suspended | Phase::Retired) && !self.interrupted.is_cancelled()
    }

    /// Also bound a stalled I/O wait. Renewal may move the deadline while
    /// asleep. Always consult the current cutoff before producing a chunk.
    pub async fn cancelled(&self) {
        loop {
            let deadline = self.registration.term.gate().deadline;
            tokio::select! {
                _ = self.interrupted.cancelled() => return,
                _ = tokio::time::sleep_until(deadline) => {}
            }
        }
    }
}

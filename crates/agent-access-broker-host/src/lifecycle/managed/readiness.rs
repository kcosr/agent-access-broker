//! Probes never launch a material scan. Keep physical connection checks,
//! whole-store evidence and lightweight checks on independent schedules.

use std::{
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use agent_access_core::postgresql::ownership::{OwnershipError, Permit};
use tokio::time::{Instant, sleep, timeout, timeout_at};

use super::{Published, RoleResult};
use crate::state::RuntimeSnapshot;

const LIGHT_TTL: Duration = Duration::from_secs(1);
const CONTACT_TARGET: Duration = Duration::from_secs(5);
const CONTACT_TTL: Duration = Duration::from_secs(20);
const SWEEP_INTERVAL: Duration = Duration::from_secs(60);
// Match the driver's dedicated Class::Integrity reader. A slow but valid
// pass gets its entire budget. Age runs from completion, so another pass
// may finish on that same budget without an artificial readiness gap.
const SWEEP_BUDGET: Duration = Duration::from_secs(600);
const SWEEP_TTL: Duration = Duration::from_secs(675);
const TICK: Duration = Duration::from_millis(250);

#[derive(Default)]
pub(super) struct Checks {
    invalidations: AtomicU64,
    approval_changes: AtomicUsize,
    integrity: Mutex<Option<Evidence>>,
    contact: Mutex<Option<Evidence>>,
    cheap: tokio::sync::Mutex<Option<Evidence>>,
    sweep: tokio::sync::Mutex<()>,
}

impl Checks {
    pub fn invalidate(&self) {
        self.invalidations.fetch_add(1, Ordering::AcqRel);
        self.integrity.lock().unwrap().take();
        self.contact.lock().unwrap().take();
    }

    /// Seal before an approved-build change can commit. A sweep started
    /// under the old admission must not clear this seal, even on ambiguity.
    pub(super) fn changing_approval(&self) -> ApprovalChange<'_> {
        self.approval_changes.fetch_add(1, Ordering::AcqRel);
        self.invalidate();
        ApprovalChange(self)
    }

    fn sealed(&self) -> bool {
        self.approval_changes.load(Ordering::Acquire) != 0
    }
}

pub(super) struct ApprovalChange<'a>(&'a Checks);

impl Drop for ApprovalChange<'_> {
    fn drop(&mut self) {
        self.0.invalidate();
        self.0.approval_changes.fetch_sub(1, Ordering::AcqRel);
    }
}

struct Evidence {
    at: Instant,
    snapshot: Weak<RuntimeSnapshot>,
    admission: u64,
    invalidations: u64,
    integrity: u64,
    pool_epoch: u64,
}

impl Evidence {
    fn start(site: &Published, snapshot: &Arc<RuntimeSnapshot>) -> Self {
        let store = snapshot.runtime.managed_store().expect("managed runtime");
        Self {
            at: Instant::now(),
            snapshot: Arc::downgrade(snapshot),
            admission: site.term.admission_generation(),
            invalidations: site.checks.invalidations.load(Ordering::Acquire),
            integrity: store.integrity_generation(),
            pool_epoch: store.driver().pool_epoch(),
        }
    }

    fn same_publication(&self, site: &Published, snapshot: &Arc<RuntimeSnapshot>) -> bool {
        !site.checks.sealed()
            && self.snapshot.ptr_eq(&Arc::downgrade(snapshot))
            && self.admission == site.term.admission_generation()
            && self.invalidations == site.checks.invalidations.load(Ordering::Acquire)
    }

    fn current(&self, site: &Published, age: Duration, light: bool) -> bool {
        let snapshot = site.state.current();
        self.at.elapsed() < age
            && self.same_publication(site, &snapshot)
            && snapshot.runtime.managed_store().is_some_and(|store| {
                // A broken socket evicts the cheap checkout result. It
                // cannot by itself change the material a scan validated.
                store.integrity_generation() == self.integrity
                    && (!light || store.driver().pool_epoch() == self.pool_epoch)
            })
    }
}

impl Published {
    fn fresh(&self, observations: &Mutex<Option<Evidence>>, age: Duration) -> bool {
        observations
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|item| item.current(self, age, false))
    }

    fn eligible(&self) -> bool {
        self.term.serving()
            && self.fresh(&self.checks.contact, CONTACT_TTL)
            && self.fresh(&self.checks.integrity, SWEEP_TTL)
    }

    pub(super) async fn ready(&self) -> bool {
        if !self.eligible() {
            return false;
        }
        let deadline = Instant::now() + LIGHT_TTL;
        let Ok(mut cheap) = timeout_at(deadline, self.checks.cheap.lock()).await else {
            return false;
        };
        if !self.eligible() {
            return false;
        }
        if cheap
            .as_ref()
            .is_some_and(|s| s.current(self, LIGHT_TTL, true))
        {
            return true;
        }
        let snapshot = self.state.current();
        let item = Evidence::start(self, &snapshot);
        if !matches!(
            timeout_at(deadline, snapshot.runtime.readiness()).await,
            Ok(Ok(()))
        ) || !item.current(self, LIGHT_TTL, true)
            || !self.eligible()
        {
            return false;
        }
        *cheap = Some(item);
        true
    }

    async fn contact(&self) -> RoleResult<bool> {
        let permit = Permit::current().ok_or(OwnershipError::Closed)?;
        let snapshot = self.state.current();
        let item = Evidence::start(self, &snapshot);
        let store = snapshot
            .runtime
            .managed_store()
            .ok_or(OwnershipError::Invalid)?;
        let result = timeout(CONTACT_TARGET, async {
            store.driver().probe().await?;
            snapshot
                .runtime
                .readiness()
                .await
                .map_err(|_| OwnershipError::Closed)
        })
        .await
        .unwrap_or(Err(OwnershipError::Closed));
        if !permit.can_commit() || !item.same_publication(self, &self.state.current()) {
            return Ok(false);
        }
        result?;
        if !item.current(self, CONTACT_TTL, false) {
            return Ok(false);
        }
        *self.checks.contact.lock().unwrap() = Some(item);
        Ok(true)
    }

    async fn scan(&self) -> RoleResult<bool> {
        let permit = Permit::current().ok_or(OwnershipError::Closed)?;
        let _one = self.checks.sweep.lock().await;
        if !permit.can_commit() || self.checks.sealed() {
            return Ok(false);
        }
        let snapshot = self.state.current();
        let mut item = Evidence::start(self, &snapshot);
        let scan = timeout(SWEEP_BUDGET, snapshot.runtime.managed_integrity());
        tokio::pin!(scan);
        let result = loop {
            tokio::select! {
                result = &mut scan => break result,
                _ = sleep(TICK) => {
                    // Do not let a discarded pass hold the dedicated reader
                    // through the next activation or a changed key set.
                    if !permit.can_commit() || !item.current(self, SWEEP_BUDGET, false) {
                        return Ok(false);
                    }
                }
            }
        };
        if !permit.can_commit() || !item.same_publication(self, &self.state.current()) {
            return Ok(false);
        }
        if !matches!(result, Ok(Ok(()))) {
            return Err(OwnershipError::Closed);
        }
        if !item.current(self, SWEEP_BUDGET, false) {
            return Ok(false);
        }
        item.at = Instant::now();
        *self.checks.integrity.lock().unwrap() = Some(item);
        Ok(true)
    }

    pub(super) async fn verify(&self) -> RoleResult<()> {
        if self.scan().await?
            && self.contact().await?
            && self.fresh(&self.checks.integrity, SWEEP_TTL)
        {
            Ok(())
        } else {
            Err(OwnershipError::Closed)
        }
    }

    pub(super) async fn monitor(&self) {
        tokio::select! {
            () = self.watch(true) => {},
            () = self.watch(false) => {},
        }
        self.term.withdraw();
    }

    async fn watch(&self, material: bool) {
        let (observations, interval) = if material {
            (&self.checks.integrity, SWEEP_INTERVAL)
        } else {
            (&self.checks.contact, CONTACT_TARGET)
        };
        let mut failures = 0;
        loop {
            sleep(TICK).await;
            if !self.term.serving() || self.checks.sealed() {
                failures = 0;
                continue;
            }
            if self.fresh(observations, interval) {
                continue;
            }
            let Ok(permit) = self.term.admit() else {
                continue;
            };
            let result = if material {
                permit.scope(self.scan()).await
            } else {
                permit.scope(self.contact()).await
            };
            if result.is_ok() || !permit.can_dispatch() {
                failures = 0;
                continue;
            }
            failures += 1;
            tracing::warn!(event = "broker_readiness_check_failed", material, failures);
            // The managed store invalidates a known material failure
            // immediately. A brief transport fault can use existing proof.
            // Never allow a probe failure to extend the ownership deadline.
            if failures >= 2 {
                observations.lock().unwrap().take();
            }
            if failures >= 4 {
                tracing::warn!(
                    event = "broker_activation_prerequisite_unavailable",
                    material
                );
                return;
            }
            sleep(CONTACT_TARGET).await;
        }
    }
}

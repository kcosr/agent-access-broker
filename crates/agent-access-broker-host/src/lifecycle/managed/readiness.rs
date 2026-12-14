//! Probes never launch a material scan. Keep physical connection checks,
//! whole-store evidence and lightweight checks on independent schedules.

use std::{
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use agent_access_core::postgresql::{
    deployment::{DeploymentApproval, ReleaseApproval},
    driver::Driver,
    ownership::{OwnershipError, Permit},
};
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
    contact: Mutex<Contact>,
    cheap: tokio::sync::Mutex<Option<Evidence>>,
    sweep: tokio::sync::Mutex<()>,
}

#[derive(Default)]
struct Contact {
    latest: Option<Evidence>,
    // A hard failure requires a successful fresh login before another
    // capacity or TCP dial failure can rely on pooled checks.
    probe: PhysicalProbe,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum PhysicalProbe {
    #[default]
    Unverified,
    Verified,
    AtCapacity,
    DialUnavailable,
}

struct ApprovalChange<'a>(Option<&'a Checks>);

impl Drop for ApprovalChange<'_> {
    fn drop(&mut self) {
        if let Some(checks) = self.0 {
            // Do not accept a pre-change contact or a stale in-flight
            // completion after a failed, cancelled or ambiguous approval.
            checks.invalidations.fetch_add(1, Ordering::AcqRel);
            *checks.contact.lock().unwrap() = Contact::default();
        }
    }
}

struct Evidence {
    at: Instant,
    configuration: Weak<crate::state::ReadinessCache>,
    admission: u64,
    invalidations: u64,
    integrity: u64,
    driver: Driver,
    pool_epoch: u64,
}

impl Evidence {
    fn start(site: &Published, snapshot: &Arc<RuntimeSnapshot>) -> Self {
        let store = snapshot.runtime.managed_store().expect("managed runtime");
        Self {
            at: Instant::now(),
            configuration: Arc::downgrade(&snapshot.readiness_cache),
            admission: site.term.admission_generation(),
            invalidations: site.checks.invalidations.load(Ordering::Acquire),
            integrity: store.integrity_generation(),
            driver: store.driver().clone(),
            pool_epoch: store.driver().pool_epoch(),
        }
    }

    fn same_publication(&self, site: &Published, snapshot: &Arc<RuntimeSnapshot>) -> bool {
        self.configuration
            .ptr_eq(&Arc::downgrade(&snapshot.readiness_cache))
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
    pub(super) async fn approve_release(
        &self,
        driver: &Driver,
        request: &ReleaseApproval,
    ) -> RoleResult<DeploymentApproval> {
        // A qualified release can change only the admitted build list. Both
        // outcomes keep this build, the measured settings and keys approved.
        // A failed or ambiguous attempt still requires a new authority check.
        let mut change = ApprovalChange(Some(&self.checks));
        let approved = self.term.apply_release(driver, request).await?;
        change.0 = None;
        Ok(approved)
    }

    fn fresh_integrity(&self, age: Duration) -> bool {
        self.state
            .current()
            .verified_material_at()
            .is_some_and(|at| at.elapsed() < age)
    }

    fn fresh_contact(&self, age: Duration) -> bool {
        // Published belongs to a single term, and reload::same_storage
        // requires the same endpoint, login and TLS configuration. Preserve
        // only contact with that driver. The new configuration still needs
        // its own full scan and a new lightweight dependency check.
        let snapshot = self.state.current();
        self.checks
            .contact
            .lock()
            .unwrap()
            .latest
            .as_ref()
            .is_some_and(|item| {
                item.at.elapsed() < age
                    && item.invalidations == self.checks.invalidations.load(Ordering::Acquire)
                    && snapshot
                        .runtime
                        .managed_store()
                        .is_some_and(|store| item.driver.shares_pools_with(store.driver()))
            })
    }

    fn eligible(&self) -> bool {
        self.term.serving() && self.fresh_contact(CONTACT_TTL) && self.fresh_integrity(SWEEP_TTL)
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
            let probe = match store.driver().probe().await {
                Ok(()) => PhysicalProbe::Verified,
                Err(error) if error.is_connection_limit() || error.is_probe_dial_failure() => {
                    // The same driver must already have proved a fresh login
                    // in this term. Still require live data-lane authority
                    // and dependency checks below, within the same budget.
                    let previous = self.checks.contact.lock().unwrap();
                    if previous.probe == PhysicalProbe::Unverified
                        || !previous
                            .latest
                            .as_ref()
                            .is_some_and(|contact| contact.driver.shares_pools_with(store.driver()))
                    {
                        return Err(error.into());
                    }
                    if error.is_connection_limit() {
                        PhysicalProbe::AtCapacity
                    } else {
                        PhysicalProbe::DialUnavailable
                    }
                }
                Err(error) => return Err(error.into()),
            };
            snapshot
                .runtime
                .readiness()
                .await
                .map_err(|_| OwnershipError::Closed)?;
            Ok(probe)
        })
        .await
        .unwrap_or(Err(OwnershipError::Closed));
        let mut contact = self.checks.contact.lock().unwrap();
        if !permit.can_commit() || !item.same_publication(self, &self.state.current()) {
            return Ok(false);
        }
        let probe = result.inspect_err(|_| contact.probe = PhysicalProbe::Unverified)?;
        if !item.current(self, CONTACT_TTL, false) {
            return Ok(false);
        }
        if contact.probe != probe {
            match probe {
                PhysicalProbe::AtCapacity => {
                    tracing::warn!(event = "broker_postgresql_connection_limit")
                }
                PhysicalProbe::DialUnavailable => {
                    tracing::warn!(event = "broker_postgresql_probe_dial_unavailable")
                }
                _ => {}
            }
        }
        contact.probe = probe;
        contact.latest = Some(item);
        Ok(true)
    }

    async fn scan(&self) -> RoleResult<bool> {
        let permit = Permit::current().ok_or(OwnershipError::Closed)?;
        let _one = self.checks.sweep.lock().await;
        if !permit.can_commit() {
            return Ok(false);
        }
        let snapshot = self.state.current();
        let item = Evidence::start(self, &snapshot);
        let scan = timeout(SWEEP_BUDGET, snapshot.verify_managed_integrity());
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
        Ok(item.current(self, SWEEP_BUDGET, false))
    }

    pub(super) async fn verify(&self) -> RoleResult<()> {
        // A new term starts empty. Same-term recovery can reuse a valid
        // scan without changing its timestamp or reviving any old permits.
        if (self.fresh_integrity(SWEEP_TTL) || self.scan().await?)
            && self.contact().await?
            && self.fresh_integrity(SWEEP_TTL)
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
        let mut failures = 0;
        loop {
            sleep(TICK).await;
            if !self.term.serving() {
                failures = 0;
                continue;
            }
            let fresh = if material {
                self.fresh_integrity(SWEEP_INTERVAL)
            } else {
                self.fresh_contact(CONTACT_TARGET)
            };
            if fresh {
                failures = 0;
                continue;
            }
            let Ok(permit) = self.term.admit() else {
                continue;
            };
            // A failing callback must never clear a replacement configuration's
            // just-published proof, even if publication races this loop.
            let checked = self.state.current();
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
                if material {
                    checked.clear_verified_material();
                } else {
                    let mut contact = self.checks.contact.lock().unwrap();
                    if permit.can_dispatch() {
                        *contact = Contact::default();
                    }
                }
            }
            if failures >= 4 {
                tracing::warn!(
                    event = "broker_activation_prerequisite_unavailable",
                    material
                );
                return;
            }
            drop(permit);
            drop(checked);
            sleep(CONTACT_TARGET).await;
        }
    }
}

#[cfg(test)]
mod tests;

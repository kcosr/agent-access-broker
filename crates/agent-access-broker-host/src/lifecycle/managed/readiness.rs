//! Probes never launch a material scan. Keep physical connection checks,
//! whole-store evidence and lightweight checks on independent schedules.

use std::{
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use agent_access_core::{
    ManagedStoreError,
    postgresql::{
        deployment::{DeploymentApproval, ReleaseApproval},
        driver::Driver,
        ownership::{Elapsed, OwnershipError, Permit},
    },
};
use tokio::time::{Instant, sleep, timeout, timeout_at};

use super::{Published, RoleResult};
use crate::state::RuntimeSnapshot;

const LIGHT_TTL: Duration = Duration::from_secs(1);
const CONTACT_TARGET: Duration = Duration::from_secs(5);
const CONTACT_TTL: Duration = Duration::from_secs(20);
// Only during a possible shared outage, and only while the same lease
// still admits new requests. The last successful check is never restamped.
const MAX_CONTACT_GRACE: Duration = Duration::from_secs(25);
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
    interrupted: bool,
    // A failed dependency check cannot renew contact, but tells us
    // nothing about the outcome of the separate physical login.
    verified_driver: Option<Driver>,
    last_success: Option<PhysicalProbe>,
}

impl Contact {
    fn verified(&self, driver: &Driver) -> bool {
        self.verified_driver
            .as_ref()
            .is_some_and(|previous| previous.shares_pools_with(driver))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PhysicalProbe {
    Verified,
    AtCapacity,
    DialUnavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Failure {
    // This may affect both data and ownership connections.
    Contact,
    // Local audit, spool and credential failures never qualify for grace.
    Local,
    // Positive evidence of an incompatible login, schema or material.
    Invalid,
}

type CheckResult = Result<bool, Failure>;

#[derive(Default)]
struct Streak {
    first_interruption: Option<Instant>,
    failures: u8,
}

impl Streak {
    /// A pre-interruption renewal might still be in flight. Require both
    /// its successor's acknowledgement and a failure of a check that began
    /// later before attributing a shared outage to this process alone.
    fn failed(&mut self, cause: Failure, renewal_at_start: Instant, evidence: bool) -> bool {
        if cause == Failure::Contact && evidence {
            let first = self.first_interruption.get_or_insert_with(Instant::now);
            if renewal_at_start <= *first {
                self.failures = 0;
                return true;
            }
        } else {
            self.first_interruption = None;
        }
        self.failures += 1;
        false
    }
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
    at: Elapsed,
    configuration: Weak<crate::state::ReadinessCache>,
    admission: u64,
    invalidations: u64,
    integrity: u64,
    driver: Driver,
}

impl Evidence {
    fn start(site: &Published, snapshot: &Arc<RuntimeSnapshot>) -> Self {
        let store = snapshot.runtime.managed_store().expect("managed runtime");
        Self {
            at: Elapsed::now(),
            configuration: Arc::downgrade(&snapshot.readiness_cache),
            admission: site.term.admission_generation(),
            invalidations: site.checks.invalidations.load(Ordering::Acquire),
            integrity: store.integrity_generation(),
            driver: store.driver().clone(),
        }
    }

    fn same_publication(&self, site: &Published, snapshot: &Arc<RuntimeSnapshot>) -> bool {
        self.configuration
            .ptr_eq(&Arc::downgrade(&snapshot.readiness_cache))
            && self.admission == site.term.admission_generation()
            && self.invalidations == site.checks.invalidations.load(Ordering::Acquire)
    }

    fn current(&self, site: &Published, age: Duration) -> bool {
        let snapshot = site.state.current();
        self.at.elapsed() < age
            && self.same_publication(site, &snapshot)
            && snapshot.runtime.managed_store().is_some_and(|store| {
                // A socket replacement cannot change local dependencies
                // or the material a completed scan verified.
                store.integrity_generation() == self.integrity
                    && self.driver.shares_pools_with(store.driver())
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

    fn fresh_contact(&self, age: Duration, allow_grace: bool) -> bool {
        // Published belongs to a single term, and reload::same_storage
        // requires the same endpoint, login and TLS configuration. Preserve
        // only contact with that driver. The new configuration still needs
        // its own full scan and a new lightweight dependency check.
        let snapshot = self.state.current();
        let contact = self.checks.contact.lock().unwrap();
        contact.latest.as_ref().is_some_and(|item| {
            let limit = if allow_grace
                && contact.interrupted
                && item.admission == self.term.admission_generation()
            {
                age + MAX_CONTACT_GRACE
            } else {
                age
            };
            item.at.elapsed() < limit
                && item.invalidations == self.checks.invalidations.load(Ordering::Acquire)
                && snapshot
                    .runtime
                    .managed_store()
                    .is_some_and(|store| item.driver.shares_pools_with(store.driver()))
        })
    }

    fn eligible(&self) -> bool {
        self.term.accepts_work()
            && self.fresh_contact(CONTACT_TTL, true)
            && self.fresh_integrity(SWEEP_TTL)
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
        if cheap.as_ref().is_some_and(|s| s.current(self, LIGHT_TTL)) {
            return true;
        }
        let snapshot = self.state.current();
        let item = Evidence::start(self, &snapshot);
        if !matches!(
            timeout_at(deadline, snapshot.runtime.active_readiness()).await,
            Ok(Ok(()))
        ) || !item.current(self, LIGHT_TTL)
            || !self.eligible()
        {
            return false;
        }
        *cheap = Some(item);
        true
    }

    async fn contact(&self) -> CheckResult {
        let permit = Permit::current().ok_or(Failure::Invalid)?;
        let snapshot = self.state.current();
        let item = Evidence::start(self, &snapshot);
        let store = snapshot.runtime.managed_store().ok_or(Failure::Invalid)?;
        let deadline = Instant::now() + CONTACT_TARGET;
        let fresh = timeout_at(deadline, store.driver().probe()).await;
        let probe = {
            let mut contact = self.checks.contact.lock().unwrap();
            if !permit.can_commit() || !item.same_publication(self, &self.state.current()) {
                return Ok(false);
            }
            match fresh {
                Ok(Ok(())) => {
                    contact.verified_driver = Some(store.driver().clone());
                    PhysicalProbe::Verified
                }
                Ok(Err(error)) if error.is_connection_limit() || error.is_probe_dial_failure() => {
                    if !contact.verified(store.driver()) {
                        return Err(Failure::Contact);
                    }
                    if error.is_connection_limit() {
                        PhysicalProbe::AtCapacity
                    } else {
                        PhysicalProbe::DialUnavailable
                    }
                }
                Ok(Err(error)) => {
                    contact.verified_driver = None;
                    return Err(if error.is_transient_contact_failure() {
                        Failure::Contact
                    } else {
                        Failure::Invalid
                    });
                }
                Err(_) => {
                    contact.verified_driver = None;
                    return Err(Failure::Contact);
                }
            }
        };
        // The original deadline includes both the dial and the live
        // data-lane authority and dependency checks.
        let result = async {
            timeout_at(deadline, snapshot.runtime.active_readiness())
                .await
                .map_err(|_| Failure::Local)?
                .map_err(|_| Failure::Local)?;
            timeout_at(deadline, permit.check_data_ready(store.driver()))
                .await
                .map_err(|_| Failure::Contact)?
                .map_err(|error| match error {
                    OwnershipError::Driver(error) if error.is_transient_contact_failure() => {
                        Failure::Contact
                    }
                    _ => Failure::Invalid,
                })
        }
        .await;
        let mut contact = self.checks.contact.lock().unwrap();
        if !permit.can_commit() || !item.same_publication(self, &self.state.current()) {
            return Ok(false);
        }
        result?;
        if !contact.verified(store.driver()) {
            return Err(Failure::Invalid);
        }
        if !item.current(self, CONTACT_TTL) {
            return Ok(false);
        }
        if contact.last_success != Some(probe) {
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
        contact.last_success = Some(probe);
        if contact.interrupted {
            tracing::info!(event = "broker_postgresql_contact_recovered");
        }
        contact.interrupted = false;
        contact.latest = Some(item);
        Ok(true)
    }

    async fn scan(&self) -> CheckResult {
        let permit = Permit::current().ok_or(Failure::Invalid)?;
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
                    if !permit.can_commit() || !item.current(self, SWEEP_BUDGET) {
                        return Ok(false);
                    }
                }
            }
        };
        if !permit.can_commit() || !item.same_publication(self, &self.state.current()) {
            return Ok(false);
        }
        match result {
            Ok(Ok(())) => Ok(item.current(self, SWEEP_BUDGET)),
            Err(_)
            | Ok(Err(ManagedStoreError::Unavailable(_) | ManagedStoreError::OutcomeUnknown)) => {
                Err(Failure::Contact)
            }
            Ok(Err(_)) => Err(Failure::Invalid),
        }
    }

    pub(super) async fn verify(&self) -> RoleResult<()> {
        // A new term starts empty. Same-term recovery can reuse a valid
        // scan without changing its timestamp or reviving any old permits.
        if (self.fresh_integrity(SWEEP_TTL) || matches!(self.scan().await, Ok(true)))
            && matches!(self.contact().await, Ok(true))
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
        let mut streak = Streak::default();
        loop {
            sleep(TICK).await;
            if !self.term.serving() {
                streak = Streak::default();
                continue;
            }
            let fresh = if material {
                self.fresh_integrity(SWEEP_INTERVAL)
            } else {
                self.fresh_contact(CONTACT_TARGET, false)
            };
            if fresh {
                streak = Streak::default();
                continue;
            }
            let Ok(permit) = self.term.admit() else {
                continue;
            };
            // A failing callback must never clear a replacement configuration's
            // just-published proof, even if publication races this loop.
            let checked = self.state.current();
            let attempt = Evidence::start(self, &checked);
            let renewal_at_start = self.term.confirmed();
            let result = if material {
                permit.scope(self.scan()).await
            } else {
                permit.scope(self.contact()).await
            };
            let Err(cause) = result else {
                streak = Streak::default();
                continue;
            };
            if !permit.can_dispatch() || !attempt.same_publication(self, &self.state.current()) {
                streak = Streak::default();
                continue;
            }
            let hold = streak.failed(cause, renewal_at_start, self.fresh_integrity(SWEEP_TTL));
            let failures = streak.failures;
            tracing::warn!(
                event = "broker_readiness_check_failed",
                material,
                failures,
                ?cause,
                hold
            );
            // The managed store invalidates a known material failure
            // immediately. A brief transport fault can use existing proof.
            // Never allow a probe failure to extend the ownership deadline.
            let withdraw = cause == Failure::Invalid || failures >= 2;
            if material {
                if withdraw {
                    checked.clear_verified_material();
                }
            } else {
                let mut contact = self.checks.contact.lock().unwrap();
                if permit.can_dispatch() && attempt.same_publication(self, &self.state.current()) {
                    contact.interrupted = hold
                        && (contact.interrupted
                            || contact
                                .latest
                                .as_ref()
                                .is_some_and(|item| item.at.elapsed() < CONTACT_TTL));
                    if withdraw {
                        contact.latest = None;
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

//! Evidence for the installed, database-backed policy and import catalog.
//! Request data and policy share a read, but have independent lifetimes.
use super::*;
use crate::BrokerRuntime;
use crate::postgresql::{ownership::Elapsed, schema::PolicyVersions};
use std::time::Duration as Span;
use tokio::sync::{Mutex as PublicationLock, Notify};

mod refresh;
pub use refresh::CatalogEvidence;

#[derive(Default)]
pub(super) struct Confirmation {
    state: Mutex<State>,
    changed: Notify,
    refresh: Notify,
    installed: Notify,
}

#[derive(Clone, Copy)]
struct Sample {
    at: Elapsed,
    admission: u64,
    pool: u64,
}

impl Sample {
    fn start(store: &ManagedStore) -> Self {
        Self {
            admission: store.term().admission_generation(),
            pool: store.driver().pool_epoch(),
            at: Elapsed::now(),
        }
    }

    fn current(self, store: &ManagedStore) -> bool {
        self.admission == store.term().observed_admission()
            && self.pool == store.driver().pool_epoch()
    }
}

#[derive(Default)]
struct State {
    // Installed synchronously by the host under its publication fence.
    published: Option<(PolicyVersions, Elapsed)>,
    confirmed: Option<Sample>,
    // An actual observed pair and the time it became known. A read
    // overlapping that observation cannot establish a history regression.
    high: Option<(PolicyVersions, Elapsed)>,
    recheck: Option<Elapsed>,
    requested: bool,
    invalid: Option<PolicyVersions>,
}

fn covers(new: PolicyVersions, old: PolicyVersions) -> bool {
    new.generation >= old.generation && new.catalog >= old.catalog
}

impl State {
    fn note(&mut self, versions: PolicyVersions, start: Elapsed) -> bool {
        if let Some((prior, completed)) = self.high {
            if prior == versions {
                return false;
            }
            if !covers(versions, prior) {
                if start >= completed {
                    return self.recheck.replace(Elapsed::now()).is_none();
                }
                // Crossed samples that overlap a publication are only a
                // reason to read again. Never synthesize a hybrid target.
                if !covers(prior, versions) && !self.requested {
                    self.requested = true;
                    return true;
                }
                return false;
            }
        }
        self.high = Some((versions, Elapsed::now()));
        true
    }

    fn pending(&self) -> bool {
        self.published.is_some_and(|(installed, _)| {
            self.requested
                || self.recheck.is_some()
                || self.invalid.is_some()
                || self.high.is_some_and(|(v, _)| v != installed)
        })
    }

    fn publish(&mut self, versions: PolicyVersions) {
        if self
            .published
            .is_some_and(|(installed, _)| installed == versions)
        {
            return;
        }
        self.published = Some((versions, Elapsed::now()));
        // An intervening local commit can incorporate a pending generation.
        // An intermediate observer install can also trail a newer observation.
        if self.high.is_none_or(|(prior, _)| covers(versions, prior)) {
            self.high = Some((versions, Elapsed::now()));
        }
        if self.invalid.is_some_and(|bad| covers(versions, bad)) {
            self.invalid = None;
        }
    }

    fn confirm(&mut self, sample: Sample) {
        if self.confirmed.is_none_or(|prior| sample.at > prior.at) {
            self.confirmed = Some(sample);
        }
    }

    fn age(&self) -> Option<Span> {
        // A completed primary observation belongs to this term. A later
        // connection reset or readmission cannot make it older or younger.
        self.confirmed.map(|s| s.at.elapsed())
    }

    fn allows(&self, store: &ManagedStore, versions: PolicyVersions) -> bool {
        // The live context is sampled under this same mutex. Even with
        // no age limit a different *installed* pair is never its evidence.
        self.invalid.is_none()
            && self
                .published
                .is_none_or(|(installed, _)| installed == versions)
            && store.driver().policy_max_age().is_none_or(|max| {
                self.published.is_some() && self.age().is_some_and(|age| age < max)
            })
    }

    fn status(&self, store: &ManagedStore) -> (&'static str, Option<Span>, bool) {
        let age = self.age();
        let state = match age {
            Some(age)
                if store
                    .driver()
                    .policy_max_age()
                    .is_some_and(|max| age >= max) =>
            {
                "expired"
            }
            _ if self.pending() => "delayed",
            None => "pending",
            Some(age) if age >= check_due(store) => "delayed",
            Some(_) => "confirmed",
        };
        let available = self.invalid.is_none()
            && store
                .driver()
                .policy_max_age()
                .is_none_or(|max| age.is_some_and(|age| age < max));
        (state, age, available)
    }
}

// Give the normal check time to finish. Never let a full preload occupy
// the only observation path for the entire remaining confirmation budget.
fn check_due(store: &ManagedStore) -> Span {
    let poll = store.driver().request_snapshot_poll_interval();
    poll + (poll / 2).min(Span::from_secs(5))
}

impl ManagedStore {
    pub(crate) fn with_current_policy<T>(
        &self,
        capture: impl FnOnce() -> (PolicyVersions, T),
    ) -> Option<T> {
        let state = self.binding.policy.state.lock().unwrap();
        let (versions, context) = capture();
        state.allows(self, versions).then_some(context)
    }
}

impl BrokerRuntime {
    /// Bind an activated or replacement runtime to the term's observations.
    /// Local edits keep at most the prior deadline. Only a database read
    /// can extend it.
    pub fn publish_policy_versions(&self) {
        self.with_policy_publication(|| {});
    }

    /// Install an in-place edit and its versions under the same local lock.
    /// A request capturing the new ArcSwap value can only check it after its
    /// generation was installed. No database work occurs under this lock.
    pub fn with_policy_publication<T>(&self, install: impl FnOnce() -> T) -> T {
        let Some(store) = self.managed_store() else {
            return install();
        };
        let policy = &store.binding.policy;
        let mut state = policy.state.lock().unwrap();
        let previous = install();
        if self.config().policy.authority != "managed" {
            *state = State::default();
        } else {
            let versions = PolicyVersions {
                generation: self.policy_generation(),
                catalog: self.import_catalog_revision(),
            };
            state.publish(versions);
        }
        drop(state);
        policy.changed.notify_one();
        policy.installed.notify_waiters();
        previous
    }

    /// Check only for a new policy decision. A transfer already authorized
    /// retains the Broker's existing independent dispatch safeguards.
    pub fn policy_available(&self) -> bool {
        self.require_policy().is_ok()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn block_policy_for_test(&self) {
        // Preclaimed host fixtures have no supervisor. Drive the real
        // refusal path without depending on a background timer.
        let store = self.managed_store().unwrap();
        let mut state = store.binding.policy.state.lock().unwrap();
        state.invalid = Some(PolicyVersions {
            generation: self.policy_generation(),
            catalog: self.import_catalog_revision(),
        });
    }

    pub fn policy_confirmation_status(&self) -> Value {
        let Some(store) = self.managed_store() else {
            return Value::Null;
        };
        if self.config().policy.authority != "managed" {
            return Value::Null;
        }
        let (state, age, available) = {
            let policy = store.binding.policy.state.lock().unwrap();
            let (state, age, available) = policy.status(store);
            if policy.published.is_some_and(|(expected, _)| {
                expected.generation != self.policy_generation()
                    || expected.catalog != self.import_catalog_revision()
            }) {
                ("delayed", age, false)
            } else {
                (state, age, available)
            }
        };
        serde_json::json!({
            "state": state,
            "available": available,
            "ageMs": age.map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
            "maxAgeMs": store.driver().policy_max_age().map(|d| d.as_millis()),
        })
    }
}

impl ManagedStore {
    #[cfg(test)]
    pub(super) fn install_test_versions(&self, generation: u64, catalog: u64) {
        self.binding
            .policy
            .state
            .lock()
            .unwrap()
            .publish(PolicyVersions {
                generation,
                catalog,
            });
    }

    pub(super) fn installed_policy_versions(&self) -> Option<PolicyVersions> {
        self.binding
            .policy
            .state
            .lock()
            .unwrap()
            .published
            .map(|(pair, _)| pair)
    }

    pub(super) fn observe_policy(
        &self,
        versions: PolicyVersions,
        at: Elapsed,
        admission: u64,
        pool: u64,
    ) {
        let policy = &self.binding.policy;
        let mut state = policy.state.lock().unwrap();
        let Some((expected, published)) = state.published else {
            return;
        };
        let read = Sample {
            at,
            admission,
            pool,
        };
        if !read.current(self) {
            return;
        }
        let changed = state.note(versions, at);
        if expected == versions && at >= published && !state.pending() {
            state.confirm(read);
            policy.changed.notify_one();
        } else if changed {
            policy.refresh.notify_one();
            policy.changed.notify_one();
        }
    }

    /// One supervisor per term. Keep the age fallback responsive even while
    /// the checked read or CPU-bound preparation is outstanding.
    pub async fn monitor_policy(
        &self,
        publication: &PublicationLock<()>,
        current: impl Fn() -> BrokerRuntime,
        install_catalog: impl Fn(BrokerRuntime, CatalogEvidence<'_>) -> bool,
    ) {
        tokio::select! {
            _ = self.confirm_policy() => {},
            _ = self.refresh_policy(publication, current, install_catalog) => {},
        }
    }

    async fn confirm_policy(&self) {
        let policy = &self.binding.policy;
        let max_age = self.driver().policy_max_age();
        let due = check_due(self);
        let mut previous = ("pending", true);
        let mut failures = 0u32;
        loop {
            let changed = policy.changed.notified();
            let (status, age, available, installed) = {
                let state = policy.state.lock().unwrap();
                let (status, age, available) = state.status(self);
                (status, age, available, state.published.is_some())
            };
            if !installed {
                changed.await;
                continue;
            }
            if (status, available) != previous || (age.is_none() && failures == 1 && available) {
                if !available || matches!(status, "expired" | "delayed" | "pending") {
                    tracing::warn!(
                        event = "broker_policy_confirmation",
                        state = status,
                        available
                    );
                } else if previous != ("pending", true) || failures > 0 {
                    tracing::info!(
                        event = "broker_policy_confirmation",
                        state = status,
                        available
                    );
                }
                previous = (status, available);
            }
            if !self.term().serving() {
                tokio::time::sleep(Span::from_millis(250)).await;
                continue;
            }
            if let Some(wait) = age.and_then(|age| due.checked_sub(age))
                && !wait.is_zero()
            {
                failures = 0;
                let _ = tokio::time::timeout(wait, changed).await;
                continue;
            }
            let remaining = max_age
                .zip(age)
                .and_then(|(max, age)| max.checked_sub(age))
                .filter(|d| !d.is_zero());
            let budget = remaining
                .map_or(Span::from_secs(5), |d| d / 3)
                .min(Span::from_secs(5));
            if self.recheck_policy(budget).await {
                failures = 0;
                continue;
            }
            failures = (failures + 1).min(5);
            let mut retry = Span::from_secs((1 << failures).min(if !available { 2 } else { 30 }));
            if let Some(left) = remaining {
                retry = retry.min((left / 3).max(Span::from_millis(100)));
            }
            let _ = tokio::time::timeout(retry, changed).await;
        }
    }

    // This check uses the existing fallback exchange on the data pool.
    // A mismatch schedules the observer; it never renews the prior deadline.
    async fn recheck_policy(&self, budget: Span) -> bool {
        let read = Sample::start(self);
        let expected = self.binding.requests.expected_revision();
        let Ok(Ok(row)) =
            tokio::time::timeout(budget, self.driver().try_policy_check(budget)).await
        else {
            return false;
        };
        let (Ok(revision), Ok(versions)) = (
            request_snapshot::Revision::decode(&row),
            PolicyVersions::decode(&row),
        ) else {
            return false;
        };
        if !read.current(self) {
            return false;
        }
        self.binding.requests.reconcile_revision(expected, revision);
        self.observe_policy(versions, read.at, read.admission, read.pool);
        let state = self.binding.policy.state.lock().unwrap();
        state.confirmed.is_some_and(|s| s.at >= read.at)
    }
}

#[cfg(test)]
mod tests;

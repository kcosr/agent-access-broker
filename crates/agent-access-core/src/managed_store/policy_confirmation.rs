//! Evidence for the installed, database-backed policy and import catalog.
//! Request data and policy share a read, but have independent lifetimes.
use super::*;
use crate::BrokerRuntime;
use crate::postgresql::{ownership::Elapsed, schema::PolicyVersions};
use std::time::Duration as Span;
use tokio::sync::{Mutex as PublicationLock, Notify};

#[derive(Default)]
pub(super) struct Confirmation {
    state: Mutex<State>,
    changed: Notify,
}

#[derive(Clone, Copy)]
struct Sample {
    at: Elapsed,
    admission: u64,
    pool: u64,
}

impl Sample {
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
    mismatch: Option<(Sample, PolicyVersions)>,
    blocked: bool,
}

impl State {
    fn publish(&mut self, versions: PolicyVersions) {
        if self
            .published
            .is_some_and(|(installed, _)| installed == versions)
        {
            return;
        }
        self.published = Some((versions, Elapsed::now()));
        // Only this exact pair explains an observation in the interval
        // between commit and publication. A grant edit cannot explain
        // catalog drift, and publication alone never clears a refusal.
        if self.mismatch.is_some_and(|(_, seen)| seen == versions) {
            self.mismatch = None;
        }
    }

    fn age(&self) -> Option<Span> {
        // A completed primary observation belongs to this term. A later
        // connection reset or readmission cannot make it older or younger.
        self.confirmed.map(|s| s.at.elapsed())
    }

    fn allows(&self, store: &ManagedStore, versions: PolicyVersions) -> bool {
        // Without a configured deadline keep the existing captured-policy
        // semantics. An unresolved database disagreement blocks either mode.
        !self.blocked
            && store.driver().policy_max_age().is_none_or(|max| {
                self.published
                    .is_some_and(|(installed, _)| installed == versions)
                    && self.age().is_some_and(|age| age < max)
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
            _ if self.blocked => "delayed",
            None => "pending",
            Some(age) if age >= check_due(store) => "delayed",
            Some(_) => "confirmed",
        };
        let available = !self.blocked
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
    pub(crate) fn with_policy_publication(&self, install: impl FnOnce()) {
        let Some(store) = self.managed_store() else {
            return install();
        };
        let policy = &store.binding.policy;
        let mut state = policy.state.lock().unwrap();
        install();
        if self.config().policy.authority != "managed" {
            *state = State::default();
        } else {
            let versions = PolicyVersions {
                generation: self.policy_generation(),
                catalog: self.import_catalog_revision(),
            };
            state.publish(versions);
        }
        policy.changed.notify_one();
    }

    /// Check only for a new policy decision. A transfer already authorized
    /// retains the Broker's existing independent dispatch safeguards.
    pub fn policy_available(&self) -> bool {
        self.policy_version_available(self.policy_generation())
    }

    pub(crate) fn policy_version_available(&self, generation: u64) -> bool {
        let Some(store) = self.managed_store() else {
            return true;
        };
        if self.config().policy.authority != "managed" {
            return true;
        }
        let state = store.binding.policy.state.lock().unwrap();
        // A waiting request can hold an older snapshot of the same runtime.
        // Its decision cannot borrow the replacement's confirmation.
        if store.driver().policy_max_age().is_some() && generation != self.policy_generation() {
            return false;
        }
        state.allows(
            store,
            PolicyVersions {
                generation,
                catalog: self.import_catalog_revision(),
            },
        )
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn block_policy_for_test(&self) {
        // Preclaimed host fixtures have no supervisor. Drive the real
        // refusal path without depending on a background timer.
        let store = self.managed_store().unwrap();
        store.binding.policy.state.lock().unwrap().blocked = true;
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
            if store.driver().policy_max_age().is_some()
                && policy.published.is_some_and(|(expected, _)| {
                    expected.generation != self.policy_generation()
                        || expected.catalog != self.import_catalog_revision()
                })
            {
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
        if at < published
            || !read.current(self)
            || state.confirmed.is_some_and(|s| at <= s.at)
            || state.mismatch.is_some_and(|(s, _)| at <= s.at)
        {
            return;
        }
        if expected == versions {
            state.confirmed = Some(read);
            state.mismatch = None;
            state.blocked = false;
        } else {
            // This may be the commit-to-publication gap. Wait for the
            // publisher before taking any action on this observation.
            state.mismatch = Some((read, versions));
        }
        policy.changed.notify_one();
    }

    /// A single task per term. Ordinarily it only consumes local wakeups
    /// from the request worker. Never take the mutation lock across I/O.
    pub async fn monitor_policy(&self, publication: &PublicationLock<()>) {
        let policy = &self.binding.policy;
        let max_age = self.driver().policy_max_age();
        let due = check_due(self);
        let mut previous = ("pending", true);
        let mut failures = 0u32;
        loop {
            let changed = policy.changed.notified();
            let (status, age, available, suspect, installed) = {
                let state = policy.state.lock().unwrap();
                let (status, age, available) = state.status(self);
                (
                    status,
                    age,
                    available,
                    state.mismatch.is_some() || state.blocked,
                    state.published.is_some(),
                )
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
            if !suspect
                && let Some(wait) = age.and_then(|age| due.checked_sub(age))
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
            if self.recheck_policy(publication, budget).await {
                failures = 0;
                continue;
            }
            failures = (failures + 1).min(5);
            let mut retry =
                Span::from_secs((1 << failures).min(if suspect || !available { 2 } else { 30 }));
            if let Some(left) = remaining {
                retry = retry.min((left / 3).max(Span::from_millis(100)));
            }
            let _ = tokio::time::timeout(retry, changed).await;
        }
    }

    async fn recheck_policy(&self, publication: &PublicationLock<()>, budget: Span) -> bool {
        // Include contention with a publisher in the same deadline. Routine
        // confirmations never acquire its lock, even if preload is stalled.
        tokio::time::timeout(budget, self.check_policy(publication, budget))
            .await
            .unwrap_or(false)
    }

    async fn check_policy(&self, publication: &PublicationLock<()>, budget: Span) -> bool {
        let policy = &self.binding.policy;
        let suspect = {
            let state = policy.state.lock().unwrap();
            state.mismatch.is_some() || state.blocked
        };
        if suspect {
            let _guard = publication.lock().await;
            let mut state = policy.state.lock().unwrap();
            if state.mismatch.is_none() && !state.blocked {
                return true;
            }
            state.blocked = true;
        }
        let admission = self.term().admission_generation();
        let pool = self.driver().pool_epoch();
        let at = Elapsed::now();
        let Ok(versions) = self
            .driver()
            .try_policy_check(budget)
            .await
            .and_then(|row| PolicyVersions::decode(&row))
        else {
            return false;
        };
        self.observe_policy(versions, at, admission, pool);
        if !suspect {
            return true;
        }
        let _guard = publication.lock().await;
        let inconsistent = {
            let state = policy.state.lock().unwrap();
            state
                .published
                .is_some_and(|(_, published)| at >= published)
                && state
                    .mismatch
                    .is_some_and(|(s, _)| s.at == at && s.current(self))
        };
        if inconsistent {
            tracing::error!(event = "broker_policy_version_mismatch");
            self.term().poison();
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::postgresql::test_support::ManagedFixture;

    const VERSIONS: PolicyVersions = PolicyVersions {
        generation: 0,
        catalog: 0,
    };

    async fn managed(enforce: bool) -> ManagedStore {
        let fixture = ManagedFixture::new().await;
        let mut config = fixture.config();
        config.max_data_connections = 1;
        config.request_snapshot_poll_interval = Span::from_secs(2);
        config.policy_max_age = enforce.then(|| Span::from_secs(30));
        let store =
            Arc::new(StorageScope::new(Driver::new(&config))).bind(fixture.store().term().clone());
        store.binding.policy.state.lock().unwrap().published = Some((VERSIONS, Elapsed::now()));
        store
    }

    fn sample(store: &ManagedStore, versions: PolicyVersions, at: Elapsed) {
        store.observe_policy(
            versions,
            at,
            store.term().observed_admission(),
            store.driver().pool_epoch(),
        );
    }

    #[tokio::test]
    async fn expiry_uses_read_start_and_only_matching_fresh_evidence_can_reopen() {
        let store = managed(true).await;
        let policy = &store.binding.policy;
        let allowed = || policy.state.lock().unwrap().allows(&store, VERSIONS);
        assert!(!allowed());
        tokio::time::pause();
        let started = Elapsed::now();
        tokio::time::advance(Span::from_secs(3)).await;
        sample(&store, VERSIONS, started);
        assert!(allowed());
        tokio::time::advance(Span::from_secs(27)).await;
        assert!(!allowed());
        assert_eq!(policy.state.lock().unwrap().status(&store).0, "expired");
        let changed = PolicyVersions {
            generation: 1,
            ..VERSIONS
        };
        sample(&store, changed, Elapsed::now());
        sample(&store, VERSIONS, started);
        assert!(!allowed());
        sample(&store, VERSIONS, Elapsed::now());
        assert!(allowed());
        let old_pool = store.driver().pool_epoch();
        store.driver().invalidate_pools_for_test();
        assert!(allowed());
        tokio::time::advance(Span::from_secs(20)).await;
        store.observe_policy(
            VERSIONS,
            Elapsed::now(),
            store.term().observed_admission(),
            old_pool,
        );
        tokio::time::advance(Span::from_secs(10)).await;
        assert!(!allowed());
        sample(&store, VERSIONS, Elapsed::now());
        assert!(allowed());
    }

    #[tokio::test]
    async fn unresolved_drift_stays_closed_across_resets_and_publications() {
        let store = managed(false).await;
        let policy = &store.binding.policy;
        let changed = PolicyVersions {
            generation: 1,
            ..VERSIONS
        };
        sample(&store, VERSIONS, Elapsed::now());
        sample(&store, changed, Elapsed::now());
        let publication = PublicationLock::new(());
        let data = store.driver().begin(Class::Read).await.unwrap();
        assert!(!store.recheck_policy(&publication, Span::from_secs(1)).await);
        data.rollback().await.unwrap();
        store.driver().invalidate_pools_for_test();
        {
            let mut state = policy.state.lock().unwrap();
            state.publish(VERSIONS);
            assert!(state.mismatch.is_some());
            assert!(!state.status(&store).2);
            state.publish(changed);
            assert!(!state.allows(&store, changed));
        }
        sample(&store, changed, Elapsed::now());
        let state = policy.state.lock().unwrap();
        assert!(state.allows(&store, changed));
        assert!(state.allows(&store, VERSIONS));
    }

    #[tokio::test]
    async fn publication_must_explain_both_versions_of_pending_drift() {
        let store = managed(true).await;
        let changed = PolicyVersions {
            generation: 1,
            ..VERSIONS
        };
        let drift = PolicyVersions {
            catalog: 1,
            ..changed
        };
        sample(&store, VERSIONS, Elapsed::now());
        sample(&store, drift, Elapsed::now());
        {
            let mut state = store.binding.policy.state.lock().unwrap();
            state.publish(changed);
            assert_eq!(state.mismatch.unwrap().1, drift);
        }
        sample(&store, changed, Elapsed::now());
        let state = store.binding.policy.state.lock().unwrap();
        assert!(state.mismatch.is_none());
        assert!(state.allows(&store, changed));
        assert!(!state.allows(&store, VERSIONS));
        assert!(!state.allows(
            &store,
            PolicyVersions {
                catalog: 1,
                ..changed
            }
        ));
    }

    #[tokio::test]
    async fn observation_only_does_not_interrupt_decisions_on_timeout() {
        let store = managed(false).await;
        sample(&store, VERSIONS, Elapsed::now());
        tokio::time::pause();
        tokio::time::advance(Span::from_secs(600)).await;
        let state = store.binding.policy.state.lock().unwrap();
        assert_eq!(state.status(&store).0, "delayed");
        assert!(state.allows(&store, VERSIONS));
    }

    #[tokio::test]
    async fn fallback_confirms_with_preload_busy_and_recovers_after_data_saturation() {
        let store = managed(true).await;
        let held = store.driver().begin(Class::Preload).await.unwrap();
        let data = store.driver().begin(Class::Read).await.unwrap();
        let publication = PublicationLock::new(());
        assert!(!store.recheck_policy(&publication, Span::from_secs(2)).await);
        assert!(
            !store
                .binding
                .policy
                .state
                .lock()
                .unwrap()
                .allows(&store, VERSIONS)
        );
        data.rollback().await.unwrap();
        // Simulate missing observations from the regular worker. Both the
        // initial check and another due check must reach the primary.
        // A routine confirmation does not wait for an unrelated publisher.
        let _busy = publication.lock().await;
        let watch = store.monitor_policy(&publication);
        let check = async {
            let first = Elapsed::now();
            loop {
                if store
                    .binding
                    .policy
                    .state
                    .lock()
                    .unwrap()
                    .confirmed
                    .is_some_and(|s| {
                        s.at > first
                            && first.elapsed().saturating_sub(s.at.elapsed()) >= Span::from_secs(3)
                    })
                {
                    break;
                }
                tokio::time::sleep(Span::from_millis(20)).await;
            }
        };
        tokio::select! {
            _ = watch => panic!("monitor stopped"),
            result = tokio::time::timeout(Span::from_secs(10),check) => result.unwrap(),
        }
        assert!(
            store
                .binding
                .policy
                .state
                .lock()
                .unwrap()
                .allows(&store, VERSIONS)
        );
        assert!(store.term().serving());
        held.rollback().await.unwrap();
    }

    #[tokio::test]
    async fn valid_header_confirms_policy_even_when_request_data_exceeds_the_row_limit() {
        let store = managed(true).await;
        let tx = store.driver().begin(Class::Exclusive).await.unwrap();
        tx.batch_execute(
            "INSERT INTO main.principals(principal_id,kind,status,created_at,updated_at,created_by)
             VALUES ('alice','user','active','t','t','admin');
             INSERT INTO main.broker_tokens
               (token_id,token_hash,principal_id,name,token_class,scopes_json,created_at,created_by)
             VALUES ('agent','h','alice','name','agent_invoke',repeat(' ',2097152)||'{}','t','admin')",
        )
        .await
        .unwrap();
        tx.commit_if(|| true).await.unwrap();
        let policy = &store.binding.policy;
        let allowed = || policy.state.lock().unwrap().allows(&store, VERSIONS);
        assert!(!allowed());
        assert!(matches!(
            store.refresh_request_snapshot().await,
            Err(ManagedStoreError::Unavailable(reason)) if reason == "request snapshot size limit"
        ));
        assert!(allowed());
        assert!(store.with_request_view(|_| ()).is_none());
    }

    #[tokio::test]
    async fn late_read_cannot_reverse_publication_and_real_catalog_drift_retires_the_owner() {
        let store = managed(false).await;
        let policy = &store.binding.policy;
        store.refresh_request_snapshot().await.unwrap();
        let initial = policy.state.lock().unwrap().confirmed.unwrap();
        let prior = Elapsed::now();
        let changed = PolicyVersions {
            catalog: 1,
            ..VERSIONS
        };
        policy.state.lock().unwrap().published = Some((changed, Elapsed::now()));
        sample(&store, VERSIONS, prior);
        {
            let state = policy.state.lock().unwrap();
            assert!(state.mismatch.is_none());
            assert_eq!(state.confirmed.unwrap().at, initial.at);
        }
        sample(&store, VERSIONS, Elapsed::now());
        let publication = PublicationLock::new(());
        assert!(store.recheck_policy(&publication, Span::from_secs(5)).await);
        assert!(!store.term().serving());
    }
}

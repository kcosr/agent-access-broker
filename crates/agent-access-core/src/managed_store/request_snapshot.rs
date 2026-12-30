//! A complete read model of agent identities and their encrypted execution data. The standby copy has no authority and no proofs.
//! Only publication into a specific binding makes it usable.
use super::*;
use crate::postgresql::{deployment::LocalDeployment, driver::Transaction, ownership::Elapsed};
use std::{collections::VecDeque, sync::RwLock, time::Duration as Span};
use tokio::sync::Notify;

pub(super) mod attested;
mod credentials;
pub(super) mod identity;
mod imports;
mod loader;
mod metrics;
mod oauth;
mod status;
pub(super) mod touches;
mod worker;

pub(super) use loader::Budget;
pub(super) use loader::Records;
#[cfg(test)]
pub(crate) use metrics::SnapshotMetricsSnapshot;
pub(super) use worker::Standby;

// Keep the randomized full read strictly before the hard deadline.
fn refresh_jitter(interval: Span, age: Span) -> u64 {
    (interval / 8)
        .min(age.saturating_sub(interval) / 2)
        .as_secs()
}

pub(super) fn warn_timing_margins(driver: &Driver) {
    let poll = driver.request_snapshot_poll_interval();
    let refresh = driver.request_snapshot_refresh_interval();
    let age = driver.request_snapshot_max_age();
    let headroom = age
        .saturating_sub(refresh)
        .saturating_sub(Span::from_secs(refresh_jitter(refresh, age)));
    if refresh < poll {
        tracing::warn!(
            event = "broker_request_snapshot_frequent_refresh",
            "full reads are scheduled more frequently than revision polls"
        );
    }
    if headroom < Span::from_secs(30) {
        tracing::warn!(
            event = "broker_request_snapshot_tight_refresh",
            "slow full reads may cause temporary live lookups"
        );
    }
    if let Some(limit) = driver.policy_max_age()
        && limit.saturating_sub(poll.saturating_mul(2)) < poll.min(Span::from_secs(30))
    {
        tracing::warn!(
            event = "broker_policy_tight_confirmation",
            "little time to retry failed policy checks before refusing new decisions"
        );
    }
}

pub(super) use schema::RequestRevision as Revision;
impl Revision {
    /// Each import or resource trigger advances exactly one of these two
    /// disjoint counters and the global revision by one. Account for every
    /// step. Unknown revisions, retags, rollbacks and OAuth changes still
    /// invalidate previously checked delegated presentations.
    fn only_imports_or_resources(self, previous: Option<Self>) -> bool {
        let Some(old) = previous else {
            return false;
        };
        self.number > old.number
            && self.tag != old.tag
            && self.oauth == old.oauth
            && self.imports >= old.imports
            && self.resources >= old.resources
            && (self.imports - old.imports).checked_add(self.resources - old.resources)
                == Some(self.number - old.number)
    }

    pub(super) async fn read(
        tx: &Transaction,
    ) -> Result<(Self, schema::PolicyVersions), DriverError> {
        let row = tx
            .query_typed_one(crate::postgresql::driver::REVISION_SQL, &[])
            .await?;
        Ok((Self::decode(&row)?, schema::PolicyVersions::decode(&row)?))
    }
}

/// Narrow scopes are only for statements whose entire effect is known.
/// Every other change invalidates the complete view.
#[derive(Clone, Default)]
pub(super) enum Change {
    #[default]
    All,
    /// Only expired or revoked tokens and access records with no live
    /// token were removed. Account for the revision without evicting data.
    ApplicationRetention,
    Token(String),
    ApplicationKey(String),
    Limit(String, String),
    Principal(String),
    OAuth(String, String),
    Material(String),
}

pub(super) struct View {
    records: Arc<Records>,
    proofs: BTreeMap<String, Arc<AtomicU8>>,
    admission: u64,
    generation: u64,
    first_dirty_at: Option<Elapsed>,
    dirty_tokens: BTreeSet<String>,
    dirty_application_keys: BTreeSet<String>,
    dirty_principals: BTreeSet<String>,
    dirty_oauth: BTreeSet<(String, String)>,
    dirty_material: BTreeSet<String>,
    dirty_limits: BTreeSet<(String, String)>,
}

impl std::ops::Deref for View {
    type Target = Records;

    fn deref(&self) -> &Records {
        &self.records
    }
}

impl View {
    fn now(&self) -> DateTime<Utc> {
        Utc::now().max(self.origin + Duration::from_std(self.age.elapsed()).unwrap_or_default())
    }

    fn dirty_count(&self) -> usize {
        self.dirty_tokens.len()
            + self.dirty_application_keys.len()
            + self.dirty_principals.len()
            + self.dirty_oauth.len()
            + self.dirty_material.len()
            + self.dirty_limits.len()
    }

    fn invalidate(&mut self, change: Change, at: Elapsed, metrics: &metrics::Metrics) -> bool {
        if matches!(change, Change::All) {
            metrics.view_evicted_change_all();
            return false;
        }
        // Cap retained keys even under a continuous stream of edits.
        if self.dirty_count() >= 1024 {
            metrics.view_evicted_dirty_cap();
            return false;
        }
        let added = match change {
            Change::All => unreachable!(),
            Change::ApplicationRetention => false,
            Change::Principal(id) => self.dirty_principals.insert(id),
            Change::OAuth(owner, registration) => self.dirty_oauth.insert((owner, registration)),
            Change::Token(id) => self.dirty_tokens.insert(id),
            Change::ApplicationKey(id) => self.dirty_application_keys.insert(id),
            Change::Limit(owner, service) => self.dirty_limits.insert((owner, service)),
            Change::Material(id) => self.dirty_material.insert(id),
        };
        if added {
            self.first_dirty_at = Some(match self.first_dirty_at {
                Some(existing) if existing <= at => existing,
                _ => at,
            });
            metrics.observe_dirty_keys(self.dirty_count());
        }
        true
    }
}

const MAX_NARROW_JOURNAL: usize = 1024;

pub(super) struct NarrowEntry {
    pub(super) seq: u64,
    pub(super) id: Uuid,
    pub(super) revision: Revision,
    pub(super) change: Change,
    pub(super) applied: Option<bool>,
    pub(super) at: Elapsed,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct PublicationToken {
    pub(super) epoch: u64,
    pub(super) hard_epoch: u64,
    pub(super) narrow_seq: u64,
    pub(super) start_latest: Option<Revision>,
}

#[derive(Clone, Copy)]
pub(super) struct CatalogVerification {
    pub(super) admission: u64,
    pub(super) pool_epoch: u64,
    pub(super) verified_at: Elapsed,
    pub(super) refresh_after: Span,
}

impl CatalogVerification {
    pub(super) fn is_fresh(self, admission: u64, pool_epoch: u64) -> bool {
        self.admission == admission
            && self.pool_epoch == pool_epoch
            && self.verified_at.elapsed() < self.refresh_after
    }

    pub(super) fn remaining(self, admission: u64, pool_epoch: u64) -> Span {
        if self.admission != admission || self.pool_epoch != pool_epoch {
            return Span::ZERO;
        }
        self.refresh_after
            .saturating_sub(self.verified_at.elapsed())
    }
}

#[derive(Default)]
struct State {
    epoch: u64,
    hard_epoch: u64,
    narrow_seq: u64,
    narrow_journal: VecDeque<NarrowEntry>,
    /// `(id, revision, affects_view)` for the single in-flight guarded commit.
    pending: Option<(Uuid, Revision, bool)>,
    preparing_material: usize,
    latest: Option<Revision>,
    last_catalog_verified: Option<CatalogVerification>,
    view: Option<View>,
}

impl State {
    fn catalog_fresh(&self, admission: u64, pool_epoch: u64) -> bool {
        self.last_catalog_verified
            .is_some_and(|verified| verified.is_fresh(admission, pool_epoch))
    }

    fn view_current(&self, admission: u64, pool_epoch: u64) -> bool {
        self.catalog_fresh(admission, pool_epoch)
            && self.view.as_ref().is_some_and(|v| {
                v.generation == self.epoch
                    && v.admission == admission
                    && v.age.elapsed() < v.refresh_at
            })
    }

    fn bump_hard_epoch(&mut self) {
        self.hard_epoch += 1;
        self.narrow_journal.clear();
    }

    fn record_narrow(&mut self, id: Uuid, revision: Revision, change: Change, at: Elapsed) {
        if self.narrow_journal.len() >= MAX_NARROW_JOURNAL {
            // Bounded memory: fall back to hard discard if an unpruned journal saturates.
            self.bump_hard_epoch();
            return;
        }
        self.narrow_seq += 1;
        self.narrow_journal.push_back(NarrowEntry {
            seq: self.narrow_seq,
            id,
            revision,
            change,
            applied: None,
            at,
        });
    }

    fn prune_journal_through(&mut self, seq: u64) {
        while self
            .narrow_journal
            .front()
            .is_some_and(|entry| entry.seq <= seq && entry.applied.is_some())
        {
            self.narrow_journal.pop_front();
        }
    }
}

#[derive(Default)]
pub(super) struct Cache {
    oauth_dispatch: oauth::AccessRegistry,
    state: RwLock<State>,
    wake: Notify,
    metrics: metrics::Metrics,
}

impl Cache {
    fn fence_unknown_oauth(&self, latest: Option<Revision>, observed: Revision) {
        if !observed.only_imports_or_resources(latest) {
            self.oauth_dispatch.changing(&Change::All);
        }
    }

    // A narrow edit cannot explain a change already visible to the writer.
    // A pre-commit loader that overlaps this observation must start over.
    pub(super) fn observe_writer(&self, revision: Revision) {
        let mut state = self.state.write().expect("request snapshot");
        if state.latest.is_some_and(|expected| expected != revision) {
            self.fence_unknown_oauth(state.latest, revision);
            state.epoch += 1;
            state.bump_hard_epoch();
            state.latest = Some(revision);
            let previous = state.view.take();
            if previous.is_some() {
                self.metrics.view_evicted_change_all();
            }
            drop(state);
            self.wake.notify_one();
            drop(previous);
        }
    }

    // Called under the exclusive database guard after every business
    // statement, before COMMIT is submitted. The receipt survives cancellation.
    pub(super) fn committing(&self, id: Uuid, revision: Revision, change: Change) {
        let mut state = self.state.write().expect("request snapshot");
        if state.latest == Some(revision) {
            return;
        }
        let now = Elapsed::now();
        let affects_view = !matches!(change, Change::ApplicationRetention);
        if matches!(change, Change::All) {
            self.fence_unknown_oauth(state.latest, revision);
        } else {
            self.oauth_dispatch.changing(&change);
        }
        state.pending = Some((id, revision, affects_view));
        if !affects_view {
            // Retention sweeps remove only expired/revoked records outside the
            // active projection. Account for the revision without bumping epoch
            // or scheduling a rebuild.
            state.record_narrow(id, revision, Change::ApplicationRetention, now);
            return;
        }
        state.epoch += 1;
        if matches!(change, Change::All | Change::Material(_)) {
            state.bump_hard_epoch();
        } else {
            state.record_narrow(id, revision, change.clone(), now);
        }
        // A cancelled commit may never reach settle. Wake the worker so
        // it can order receipt recovery behind the writer in that case.
        self.wake.notify_one();
        if let Some(view) = &mut state.view
            && !view.invalidate(change, now, &self.metrics)
        {
            state.bump_hard_epoch();
            let previous = state.view.take();
            drop(state);
            drop(previous);
        }
    }

    pub(super) fn settle(&self, id: Uuid, applied: bool) {
        let mut state = self.state.write().expect("request snapshot");
        if let Some((pending, revision, affects_view)) = state.pending
            && id == pending
        {
            state.pending = None;
            if let Some(entry) = state.narrow_journal.iter_mut().rev().find(|e| e.id == id) {
                entry.applied = Some(applied);
            }
            if applied
                && state
                    .latest
                    .is_none_or(|latest| revision.number > latest.number)
            {
                state.latest = Some(revision);
            }
            if affects_view {
                state.epoch += 1;
                // On proven rollback we rebuild too. Never resurrect a proof
                // whose retirement may already have been observed by a caller.
                self.wake.notify_one();
            }
        }
    }

    /// Wake the snapshot worker to resolve an unsettled pending commit receipt
    /// (for example after an unknown or cancelled retention commit) without
    /// bumping the snapshot epoch or scheduling an unnecessary rebuild.
    pub(super) fn wake_for_pending(&self) {
        self.wake.notify_one();
    }

    // No loader can insert a proof in the gap between prepare_commit
    // and the point where the receipt takes responsibility for the change.
    pub(super) fn preparing_with_proofs(
        self: &Arc<Self>,
        proofs: Arc<Mutex<CredentialMaterialProofs>>,
    ) -> impl Drop + use<> {
        struct Preparing {
            cache: Arc<Cache>,
            proofs: Option<Arc<Mutex<CredentialMaterialProofs>>>,
        }
        impl Drop for Preparing {
            fn drop(&mut self) {
                {
                    let mut state = self.cache.state.write().expect("request snapshot");
                    state.preparing_material -= 1;
                    state.epoch += 1;
                    state.bump_hard_epoch();
                }
                if let Some(proofs) = &self.proofs {
                    proofs.lock().expect("credential proofs").end_preparing();
                }
                self.cache.wake.notify_one();
            }
        }
        proofs.lock().expect("credential proofs").begin_preparing();
        {
            let mut state = self.state.write().expect("request snapshot");
            state.epoch += 1;
            state.bump_hard_epoch();
            state.preparing_material += 1;
        }
        Preparing {
            cache: self.clone(),
            proofs: Some(proofs),
        }
    }

    #[cfg(test)]
    pub(super) fn preparing(self: &Arc<Self>) -> impl Drop + use<> {
        struct Preparing(Arc<Cache>);
        impl Drop for Preparing {
            fn drop(&mut self) {
                let mut state = self.0.state.write().expect("request snapshot");
                state.preparing_material -= 1;
                state.epoch += 1;
                state.bump_hard_epoch();
                drop(state);
                self.0.wake.notify_one();
            }
        }
        let mut state = self.state.write().expect("request snapshot");
        state.epoch += 1;
        state.bump_hard_epoch();
        state.preparing_material += 1;
        Preparing(self.clone())
    }
}

impl ManagedStore {
    #[cfg(test)]
    pub(crate) fn request_snapshot_metrics(&self) -> SnapshotMetricsSnapshot {
        self.binding.requests.metrics.snapshot()
    }

    pub(super) fn record_live_token_lookup(&self) {
        self.binding.requests.metrics.live_token_lookup();
    }

    pub(super) fn record_live_browser_session_lookup(&self) {
        self.binding.requests.metrics.live_browser_session_lookup();
    }

    pub(super) fn record_live_forwarded_identity_lookup(&self) {
        self.binding
            .requests
            .metrics
            .live_forwarded_identity_lookup();
    }

    pub(super) fn record_live_username_lookup(&self) {
        self.binding.requests.metrics.live_username_lookup();
    }

    pub(super) fn record_live_identity_revalidation(&self) {
        self.binding.requests.metrics.live_identity_revalidation();
    }

    pub(super) fn record_live_access_key_resolution(&self) {
        self.binding.requests.metrics.live_access_key_resolution();
    }

    pub(super) fn record_snapshot_resource_hit(&self) {
        self.binding.requests.metrics.resource_hit();
    }

    pub(super) fn record_snapshot_missing_resource(&self) {
        self.binding.requests.metrics.fallback_missing_resource();
    }

    pub(crate) fn record_snapshot_not_eligible(&self) {
        self.binding.requests.metrics.fallback_not_eligible();
    }

    /// A reader copies just the records used by this operation. Never hold
    /// the snapshot mutex across decryption, a provider call or an await.
    pub(super) fn with_request_view<R>(&self, select: impl FnOnce(&View) -> R) -> Option<R> {
        let cache = &self.binding.requests;
        let Ok(permit) = self.term().admit() else {
            cache.metrics.fallback_no_view();
            return None;
        };
        if !permit.can_dispatch() {
            cache.metrics.fallback_no_view();
            return None;
        }
        let state = cache.state.read().expect("request snapshot");
        let Some(view) = state.view.as_ref() else {
            cache.metrics.fallback_no_view();
            return None;
        };
        if view.admission != permit.generation() || view.age.elapsed() >= view.max_age {
            cache.metrics.fallback_no_view();
            return None;
        }
        let value = select(view);
        drop(state);
        if permit.can_dispatch() {
            Some(value)
        } else {
            cache.metrics.fallback_no_view();
            None
        }
    }

    pub(super) fn snapshot_limit(
        &self,
        principal: &str,
        service: &str,
    ) -> Option<Option<PrincipalServiceLimitRecord>> {
        if !self.snapshot_principal(principal) {
            self.binding.requests.metrics.fallback_not_eligible();
            return None;
        }
        let key = (principal.to_owned(), service.to_owned());
        self.with_request_view(|view| {
            if view.dirty_principals.contains(principal) {
                self.binding.requests.metrics.fallback_dirty_principal();
                return None;
            }
            if view.dirty_limits.contains(&key) {
                self.binding.requests.metrics.fallback_dirty_limit();
                return None;
            }
            if !view.identities.is_active(principal) {
                self.binding.requests.metrics.fallback_view_changed();
                return None;
            }
            self.binding.requests.metrics.limit_hit();
            Some(view.limits.get(&key).cloned())
        })
        .flatten()
    }
}

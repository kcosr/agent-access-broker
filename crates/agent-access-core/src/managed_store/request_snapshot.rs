//! A complete read model of agent identities and their encrypted execution data. The standby copy has no authority and no proofs.
//! Only publication into a specific binding makes it usable.
use super::*;
use crate::postgresql::{
    deployment::{DeploymentApproval, LocalDeployment},
    driver::Transaction,
    ownership::Elapsed,
};
use std::time::Duration as Span;
use tokio::sync::Notify;

mod credentials;
pub(super) mod identity;
mod imports;
mod loader;
mod oauth;
pub(super) mod touches;
mod worker;

pub(super) use loader::Budget;
pub(super) use loader::Records;
pub(super) use worker::Standby;

// These are ceilings on input, independent of the number of accounts.
// Keep the original read time even across promotion or matching polls.
const LIFETIME: Span = Span::from_secs(300);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Revision {
    pub(super) number: i64,
    pub(super) tag: Uuid,
}
impl Revision {
    pub(super) fn decode(row: &tokio_postgres::Row) -> Result<Self, DriverError> {
        Ok(Self {
            number: row.try_get(0).map_err(|_| DriverError::failed())?,
            tag: row.try_get(1).map_err(|_| DriverError::failed())?,
        })
    }
    async fn read(tx: &Transaction) -> Result<Self, DriverError> {
        Self::decode(
            &tx.query_typed_one(
                "SELECT revision,tag FROM main.request_snapshot_revision
             WHERE singleton AND NOT pg_catalog.pg_is_in_recovery()",
                &[],
            )
            .await?,
        )
    }
}

/// Narrow scopes are only for statements whose entire effect is known.
/// Every other change invalidates the complete view.
#[derive(Default)]
pub(super) enum Change {
    #[default]
    All,
    /// Only expired or revoked tokens and access records with no live
    /// token were removed. Account for the revision without evicting data.
    ApplicationRetention,
    Token(String),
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
    dirty_tokens: BTreeSet<String>,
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

    fn token_clean(&self, hash: &str) -> bool {
        self.identities
            .token_id(hash)
            .is_some_and(|id| !self.dirty_tokens.contains(id))
    }

    fn invalidate(&mut self, change: Change) -> bool {
        // Cap retained keys even under a continuous stream of edits.
        if self.dirty_tokens.len()
            + self.dirty_principals.len()
            + self.dirty_oauth.len()
            + self.dirty_material.len()
            + self.dirty_limits.len()
            >= 1024
        {
            return false;
        }
        match change {
            Change::All => return false,
            Change::ApplicationRetention => {}
            Change::Principal(id) => {
                self.dirty_principals.insert(id);
            }
            Change::OAuth(owner, registration) => {
                self.dirty_oauth.insert((owner, registration));
            }
            Change::Token(id) => {
                self.dirty_tokens.insert(id);
            }
            Change::Limit(owner, service) => {
                self.dirty_limits.insert((owner, service));
            }
            Change::Material(id) => {
                self.dirty_material.insert(id);
            }
        }
        true
    }
}

#[derive(Default)]
struct State {
    epoch: u64,
    pending: Option<(Uuid, Revision)>,
    preparing_material: usize,
    latest: Option<Revision>,
    view: Option<View>,
}

#[derive(Default)]
pub(super) struct Cache {
    oauth_dispatch: oauth::AccessRegistry,
    state: Mutex<State>,
    wake: Notify,
    fallbacks: AtomicU64,
}

use std::sync::atomic::AtomicU64;

impl Cache {
    // A narrow edit cannot explain a change already visible to the writer.
    // A pre-commit loader that overlaps this observation must start over.
    pub(super) fn observe_writer(&self, revision: Revision) {
        let mut state = self.state.lock().expect("request snapshot");
        if state.latest.is_some_and(|expected| expected != revision) {
            self.oauth_dispatch.changing(&Change::All);
            state.epoch += 1;
            state.latest = Some(revision);
            let previous = state.view.take();
            drop(state);
            self.wake.notify_one();
            drop(previous);
        }
    }

    // Called under the exclusive database guard after every business
    // statement, before COMMIT is submitted. The receipt survives cancellation.
    pub(super) fn committing(&self, id: Uuid, revision: Revision, change: Change) {
        let mut state = self.state.lock().expect("request snapshot");
        if state.latest == Some(revision) {
            return;
        }
        state.epoch += 1;
        self.oauth_dispatch.changing(&change);
        state.pending = Some((id, revision));
        // A cancelled commit may never reach settle. Wake the worker so
        // it can order receipt recovery behind the writer in that case.
        self.wake.notify_one();
        if let Some(view) = &mut state.view
            && !view.invalidate(change)
        {
            let previous = state.view.take();
            drop(state);
            drop(previous);
        }
    }

    pub(super) fn settle(&self, id: Uuid, applied: bool) {
        let mut state = self.state.lock().expect("request snapshot");
        if let Some((pending, revision)) = state.pending
            && id == pending
        {
            state.epoch += 1;
            state.pending = None;
            if applied {
                state.latest = Some(revision);
            }
            // On proven rollback we rebuild too. Never resurrect a proof
            // whose retirement may already have been observed by a caller.
            self.wake.notify_one();
        }
    }

    // No loader can insert a proof in the gap between prepare_commit
    // and the point where the receipt takes responsibility for the change.
    pub(super) fn preparing(self: &Arc<Self>) -> impl Drop + use<> {
        struct Preparing(Arc<Cache>);
        impl Drop for Preparing {
            fn drop(&mut self) {
                let mut state = self.0.state.lock().expect("request snapshot");
                state.preparing_material -= 1;
                state.epoch += 1;
                self.0.wake.notify_one();
            }
        }
        let mut state = self.state.lock().expect("request snapshot");
        state.epoch += 1;
        state.preparing_material += 1;
        Preparing(self.clone())
    }
}

impl ManagedStore {
    /// A reader copies just the records used by this operation. Never hold
    /// the snapshot mutex across decryption, a provider call or an await.
    pub(super) fn with_request_view<R>(&self, select: impl FnOnce(&View) -> R) -> Option<R> {
        let permit = self.term().admit().ok()?;
        if !permit.can_dispatch() {
            return None;
        }
        let cache = &self.binding.requests;
        let state = cache.state.lock().expect("request snapshot");
        let view = state.view.as_ref()?;
        if view.admission != permit.generation() || view.age.elapsed() >= LIFETIME {
            return None;
        }
        let value = select(view);
        drop(state);
        permit.can_dispatch().then_some(value)
    }

    pub(super) fn snapshot_limit(
        &self,
        principal: &str,
        service: &str,
    ) -> Option<Option<PrincipalServiceLimitRecord>> {
        if !self.snapshot_principal(principal) {
            return None;
        }
        let key = (principal.to_owned(), service.to_owned());
        self.with_request_view(|view| {
            if view.dirty_principals.contains(principal) || view.dirty_limits.contains(&key) {
                self.binding
                    .requests
                    .fallbacks
                    .fetch_add(1, Ordering::Relaxed);
                return None;
            }
            if !view.identities.is_active(principal) {
                return None;
            }
            Some(view.limits.get(&key).cloned())
        })
        .flatten()
    }
}

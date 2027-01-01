//! One checked replacement at a time. The primary read never holds the
//! publication lock. Finish the transaction before validation and never
//! pass a lease permit into a CPU worker.
use super::*;
use crate::runtime::{CatalogBuildError, PolicySnapshot};
use tokio::task::JoinSet;

#[derive(Clone, Copy)]
struct Ticket {
    installed: (PolicyVersions, Elapsed),
    floor: PolicyVersions,
    sample: Sample,
    recheck: Option<Elapsed>,
    invalid: Option<PolicyVersions>,
}

enum Payload {
    Match,
    Regression,
    Catalog(Box<BrokerRuntime>),
    Invalid(&'static str, Option<String>),
    Policy(Arc<PolicySnapshot>),
}

struct Candidate {
    versions: PolicyVersions,
    payload: Payload,
}

enum Outcome {
    Continue,
    Failed(&'static str),
    Invalid,
    Retire,
}

impl ManagedStore {
    /// A dependent writer that has rolled back *before* effects can yield
    /// to the observer. The caller releases all guards first, preserves its
    /// deadline and rechecks its row and authority under the writer guard.
    pub async fn await_policy_catch_up(
        &self,
        generation: u64,
        catalog: u64,
    ) -> Result<(), ManagedStoreError> {
        let required = PolicyVersions {
            generation,
            catalog,
        };
        let policy = &self.binding.policy;
        loop {
            let change = policy.installed.notified();
            tokio::pin!(change);
            change.as_mut().enable();
            if !self.term().accepts_work() {
                return Err(ManagedStoreError::StaleOwner);
            }
            {
                let mut state = policy.state.lock().unwrap();
                let Some((installed, _)) = state.published else {
                    return Err(ManagedStoreError::VersionConflict);
                };
                if covers(installed, required) {
                    return Ok(());
                }
                if state.invalid.is_some_and(|bad| covers(bad, required)) {
                    return Err(ManagedStoreError::PolicyAuthorityUnavailable(
                        "invalid managed policy".into(),
                    ));
                }
                // The writer row may be from a local commit-to-publication
                // gap. It is only a wake, never confirmation or a floor.
                // If a check already observed this change the observer
                // will cover it. Waiting for that same target must not set
                // another wake during an otherwise successful build.
                if !state.high.is_some_and(|(seen, _)| covers(seen, required))
                    && state.requested.replace(Elapsed::now()).is_none()
                {
                    policy.refresh.notify_one();
                }
            }
            // A retired observer cannot signal another publication.
            let _ = tokio::time::timeout(Span::from_millis(250), change).await;
        }
    }

    pub(super) async fn refresh_policy(
        &self,
        publication: &PublicationLock<()>,
        current: impl Fn() -> BrokerRuntime,
        install_catalog: impl Fn(BrokerRuntime, CatalogEvidence<'_>) -> bool,
    ) {
        let policy = &self.binding.policy;
        let mut retry = Span::from_millis(100);
        let mut rejected = None;
        loop {
            if !policy.state.lock().unwrap().pending() {
                policy.refresh.notified().await;
                continue;
            }
            if !self.term().accepts_work() {
                tokio::time::sleep(Span::from_millis(250)).await;
                continue;
            }
            let (base, ticket) = {
                let _guard = publication.lock().await;
                let base = current();
                let state = policy.state.lock().unwrap();
                if !state.pending() {
                    continue;
                }
                let installed = state.published.unwrap();
                let ticket = Ticket {
                    installed,
                    floor: state.high.map_or(installed.0, |(v, _)| v),
                    sample: Sample::start(self),
                    recheck: state.recheck,
                    invalid: state.invalid,
                };
                (base, ticket)
            };

            // Dropping the set aborts the outstanding async task on shutdown.
            // The worker can never publish, even if cancelled during a build.
            let local = self.term().local();
            let mut worker = JoinSet::new();
            let store = self.clone();
            let runtime = base.clone();
            worker.spawn(async move { store.prepare_refresh(runtime, ticket).await });
            let result = worker.join_next().await;
            let outcome = if let Some(Ok(Ok(candidate))) = result {
                let _guard = publication.lock().await;
                if !base.same_policy_publisher(&current()) || self.term().local() != local {
                    rejected = None;
                    continue;
                }
                self.finish_refresh(&base, ticket, candidate, &mut rejected, &install_catalog)
            } else {
                Outcome::Failed(match result {
                    Some(Ok(Err(error))) => error.reason_code().as_str(),
                    Some(Err(error)) if error.is_panic() => "worker_panicked",
                    _ => "worker_cancelled",
                })
            };
            match outcome {
                Outcome::Continue => {
                    retry = Span::from_millis(100);
                    continue;
                }
                Outcome::Retire => {
                    tracing::error!(event = "broker_policy_version_mismatch");
                    self.term().poison();
                    policy.installed.notify_waiters();
                    return;
                }
                Outcome::Invalid => retry = Span::from_secs(30),
                Outcome::Failed(reason) => {
                    tracing::warn!(
                        event = "broker_policy_refresh_failed",
                        reason,
                        generation = ticket.installed.0.generation,
                        catalog = ticket.installed.0.catalog,
                        retry_ms = retry.as_millis() as u64,
                    );
                }
            }
            let _ = tokio::time::timeout(retry, policy.refresh.notified()).await;
            retry = (retry * 2).min(Span::from_secs(2));
        }
    }

    async fn prepare_refresh(
        &self,
        base: BrokerRuntime,
        ticket: Ticket,
    ) -> Result<Candidate, ManagedStoreError> {
        let cache = &self.binding.requests;
        let expected = cache.expected_revision();
        let tx = self.begin(Class::Preload).await?;
        let (revision, versions) = match request_snapshot::Revision::read(tx.raw()).await {
            Ok(row) => row,
            Err(error) => return tx.finish(Err(error.into())).await,
        };
        if !ticket.sample.current(self) {
            return tx.finish(Err(ManagedStoreError::StaleOwner)).await;
        }
        cache.reconcile_revision(expected, revision);
        let early = if !covers(versions, ticket.floor) || !covers(versions, ticket.installed.0) {
            Some(Payload::Regression)
        } else if versions == ticket.installed.0 && ticket.invalid.is_none() {
            Some(Payload::Match)
        } else {
            None
        };
        if let Some(payload) = early {
            return tx.finish(Ok(Candidate { versions, payload })).await;
        }
        let result = async {
            let graph = resources::policy_state(&tx).await?;
            let subjects = policy_subject_catalog(&tx).await?;
            let inputs = if versions.catalog != ticket.installed.0.catalog {
                Some(CatalogInputs::read(&tx).await?)
            } else {
                None
            };
            Ok((graph, subjects, inputs))
        }
        .await;
        let (graph, subjects, inputs) = match tx.finish(result).await {
            Ok(input) => input,
            Err(
                ManagedStoreError::InputInvalid(_)
                | ManagedStoreError::PolicyValidationFailed(_)
                | ManagedStoreError::PolicyValidationIssues(_)
                | ManagedStoreError::SchemaInvalid(_),
            ) => {
                return Ok(Candidate {
                    versions,
                    payload: Payload::Invalid("managed_records", None),
                });
            }
            Err(error) => return Err(error),
        };
        let stop = tokio_util::sync::CancellationToken::new();
        let _on_abort = stop.clone().drop_guard();
        let store = self.clone();
        let payload = tokio::task::spawn_blocking(move || {
            if graph.revision.generation != versions.generation {
                return Ok(Payload::Invalid("policy_revision", None));
            }
            if let Some(inputs) = inputs {
                if inputs.catalog.revision != versions.catalog {
                    return Ok(Payload::Invalid("catalog_revision", None));
                }
                let cancelled = || {
                    stop.is_cancelled()
                        || !store.term().accepts_work()
                        || !ticket.sample.current(&store)
                };
                return match base.prepare_catalog_refresh(inputs, graph, subjects, cancelled) {
                    Ok(runtime) => Ok(Payload::Catalog(Box::new(runtime))),
                    Err(CatalogBuildError::Invalid(info)) => {
                        Ok(Payload::Invalid(info.reason, info.service))
                    }
                    Err(CatalogBuildError::Failed(error)) => Err(error),
                };
            }
            // This validator only checks the graph against immutable inputs.
            Ok(match base.prepare_policy_refresh(graph, &subjects) {
                Ok(policy) => Payload::Policy(policy),
                Err(_) => Payload::Invalid("policy_validation", None),
            })
        })
        .await
        .map_err(|error| {
            if error.is_panic() {
                tracing::error!(
                    event = "broker_policy_refresh_validation_panicked",
                    generation = versions.generation,
                    catalog = versions.catalog
                );
            }
            ManagedStoreError::StorageFailure
        })??;
        Ok(Candidate { versions, payload })
    }

    fn finish_refresh(
        &self,
        base: &BrokerRuntime,
        ticket: Ticket,
        candidate: Candidate,
        rejected: &mut Option<(PolicyVersions, Option<u64>)>,
        install_catalog: &impl Fn(BrokerRuntime, CatalogEvidence<'_>) -> bool,
    ) -> Outcome {
        let policy = &self.binding.policy;
        let mut state = policy.state.lock().unwrap();
        let read = ticket.sample;
        if !ticket.current(self, &state) {
            *rejected = None;
            return Outcome::Continue;
        }
        let versions = candidate.versions;
        if matches!(candidate.payload, Payload::Regression) {
            if ticket.recheck.is_some() {
                return Outcome::Retire;
            }
            state.recheck = Some(Elapsed::now());
            return Outcome::Continue;
        }
        // A catalog install rechecks the ticket under the scheduler lock.
        // Leave observations and outstanding wakes intact until that point.
        if !matches!(candidate.payload, Payload::Catalog(_)) {
            ticket.record(&mut state, versions);
        }
        let prior = match candidate.payload {
            Payload::Regression => unreachable!(),
            Payload::Catalog(runtime) => {
                // Preserve host -> scheduler -> confirmation lock order.
                // The callback rechecks the ticket at the actual pointer swap.
                drop(state);
                let evidence = CatalogEvidence {
                    store: self,
                    ticket,
                    versions,
                };
                *rejected = None;
                if install_catalog(*runtime, evidence) {
                    return Outcome::Continue;
                }
                let state = policy.state.lock().unwrap();
                return if ticket.current(self, &state) {
                    Outcome::Failed(if ticket.fresh(self) {
                        "publication_refused"
                    } else {
                        "candidate_expired"
                    })
                } else {
                    // A newer publication or confirmation superseded this read.
                    Outcome::Continue
                };
            }
            Payload::Invalid(reason, service) => {
                // One stale or transiently incomplete graph is not evidence
                // against the incumbent. Confirm on a second checked read.
                let key = (versions, base.config_generation());
                if state.high.is_some_and(|(v, _)| v != versions)
                    || rejected.replace(key) != Some(key)
                {
                    return Outcome::Continue;
                }
                if state.invalid != Some(versions) {
                    state.invalid = Some(versions);
                    tracing::error!(
                        event = "broker_policy_refresh_invalid",
                        reason,
                        service = service.as_deref(),
                        generation = versions.generation,
                        catalog = versions.catalog,
                    );
                    policy.installed.notify_waiters();
                    policy.changed.notify_one();
                }
                return Outcome::Invalid;
            }
            Payload::Match => {
                if !state.pending() {
                    state.confirm(read);
                }
                None
            }
            Payload::Policy(snapshot) => {
                if !ticket.fresh(self) {
                    return Outcome::Failed("candidate_expired");
                }
                // A later completed observation may already be ahead of
                // this read. Install this coherent intermediate generation
                // and leave the newer target pending.
                let prior = base.swap_managed_policy(snapshot);
                state.publish(versions);
                state.invalid = None;
                state.confirm(read);
                Some(prior)
            }
        };
        *rejected = None;
        drop(state);
        if prior.is_some() {
            tracing::info!(
                event = "broker_policy_refresh_installed",
                generation = versions.generation,
                catalog = versions.catalog,
            );
        }
        policy.changed.notify_one();
        policy.installed.notify_waiters();
        Outcome::Continue
    }
}

impl Ticket {
    fn record(self, state: &mut State, versions: PolicyVersions) {
        if self.recheck == state.recheck {
            state.recheck = None;
        }
        // A writer or crossed sample may have requested another pass
        // while the checked read was in flight.
        if state.requested.is_some_and(|at| at <= self.sample.at) {
            state.requested = None;
        }
        state.note(versions, self.sample.at);
    }

    fn current(&self, store: &ManagedStore, state: &State) -> bool {
        state.published == Some(self.installed)
            && store.term().accepts_work()
            && self.sample.current(store)
            && state.confirmed.is_none_or(|s| s.at <= self.sample.at)
    }

    fn fresh(&self, store: &ManagedStore) -> bool {
        store
            .driver()
            .policy_max_age()
            .is_none_or(|max| self.sample.at.elapsed() < max)
    }
}

/// Evidence for this exact candidate. The observer owns the host publication
/// lock. The host takes its scheduler lock, then calls this once to install
/// the matching settings and active runtime in the same decision boundary.
pub struct CatalogEvidence<'a> {
    store: &'a ManagedStore,
    ticket: Ticket,
    versions: PolicyVersions,
}

impl CatalogEvidence<'_> {
    pub fn try_publish(self, runtime: &BrokerRuntime, swap: impl FnOnce()) -> bool {
        let policy = &self.store.binding.policy;
        let mut state = policy.state.lock().unwrap();
        if !self.ticket.current(self.store, &state)
            || !self.ticket.fresh(self.store)
            || runtime.policy_generation() != self.versions.generation
            || runtime.import_catalog_revision() != self.versions.catalog
            || !runtime
                .managed_store()
                .is_some_and(|other| Arc::ptr_eq(&other.binding, &self.store.binding))
        {
            return false;
        }
        // A panic after either publication pointer escaped makes the
        // in-memory state uncertain, even without a local database write.
        struct Publishing<'a>(Option<&'a Term>);
        impl Drop for Publishing<'_> {
            fn drop(&mut self) {
                if let Some(term) = self.0 {
                    term.poison();
                }
            }
        }
        self.ticket.record(&mut state, self.versions);
        let mut pending = Publishing(Some(self.store.term()));
        swap();
        state.publish(self.versions);
        state.invalid = None;
        state.confirm(self.ticket.sample);
        pending.0 = None;
        drop(state);
        tracing::info!(
            event = "broker_policy_refresh_installed",
            generation = self.versions.generation,
            catalog = self.versions.catalog,
        );
        policy.changed.notify_one();
        policy.installed.notify_waiters();
        true
    }
}

//! One checked replacement at a time. The primary read never holds the
//! publication lock. Finish the transaction before validation and never
//! pass a lease permit into a CPU worker.
use super::*;
use crate::runtime::PolicySnapshot;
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
    CatalogChanged,
    Invalid,
    Policy(Arc<PolicySnapshot>),
}

struct Candidate {
    versions: PolicyVersions,
    payload: Payload,
}

enum Outcome {
    Continue,
    Failed,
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
                self.finish_refresh(&base, ticket, candidate, &mut rejected)
            } else {
                Outcome::Failed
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
                Outcome::Failed => {
                    tracing::warn!(
                        event = "broker_policy_refresh_failed",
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
        } else if versions.catalog != ticket.installed.0.catalog {
            // Until catalog assembly is supported, keep the existing
            // reactivation path on confirmed external catalog changes.
            Some(Payload::CatalogChanged)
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
            Ok((graph, subjects))
        }
        .await;
        let (graph, subjects) = match tx.finish(result).await {
            Ok(input) => input,
            Err(
                ManagedStoreError::InputInvalid(_)
                | ManagedStoreError::PolicyValidationFailed(_)
                | ManagedStoreError::PolicyValidationIssues(_)
                | ManagedStoreError::SchemaInvalid(_),
            ) => {
                return Ok(Candidate {
                    versions,
                    payload: Payload::Invalid,
                });
            }
            Err(error) => return Err(error),
        };
        let payload = tokio::task::spawn_blocking(move || {
            if graph.revision.generation != versions.generation {
                return Payload::Invalid;
            }
            match base.prepare_policy_refresh(graph, &subjects) {
                Ok(policy) => Payload::Policy(policy),
                Err(_) => Payload::Invalid,
            }
        })
        .await
        .map_err(|_| ManagedStoreError::StorageFailure)?;
        Ok(Candidate { versions, payload })
    }

    fn finish_refresh(
        &self,
        base: &BrokerRuntime,
        ticket: Ticket,
        candidate: Candidate,
        rejected: &mut Option<(PolicyVersions, Option<u64>)>,
    ) -> Outcome {
        let policy = &self.binding.policy;
        let mut state = policy.state.lock().unwrap();
        let read = ticket.sample;
        if state.published != Some(ticket.installed)
            || !self.term().accepts_work()
            || !read.current(self)
        {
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
        if ticket.recheck == state.recheck {
            state.recheck = None;
        }
        // A writer or crossed sample may have requested another pass
        // while the checked read was in flight.
        if state.requested.is_some_and(|at| at <= read.at) {
            state.requested = None;
        }
        state.note(versions, read.at);
        let prior = match candidate.payload {
            Payload::Regression => unreachable!(),
            Payload::CatalogChanged => {
                return if ticket.floor.catalog > ticket.installed.0.catalog {
                    Outcome::Retire
                } else {
                    Outcome::Continue
                };
            }
            Payload::Invalid => {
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
                if self
                    .driver()
                    .policy_max_age()
                    .is_some_and(|max| read.at.elapsed() >= max)
                {
                    return Outcome::Failed;
                }
                if state.confirmed.is_some_and(|s| s.at > read.at) {
                    return Outcome::Continue;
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

//! The standby loader belongs to the process. Execution authority, proof
//! registration and reporting jobs belong to exactly one serving term.
use super::*;
use tokio::{
    sync::watch,
    time::{sleep, timeout},
};

type Result<T> = std::result::Result<T, ManagedStoreError>;
const RETRY_MAX: Span = Span::from_secs(30);

#[derive(Default)]
pub(in crate::managed_store) struct Standby {
    target: watch::Sender<Option<Arc<LocalDeployment>>>,
    candidate: Mutex<Option<Arc<Records>>>,
}

fn initial_delay(interval: Span) -> Span {
    Span::from_millis(rand::random::<u64>() % interval.as_millis().max(1) as u64)
}

fn failure_delay(interval: Span, failures: u32) -> Span {
    interval.max(Span::from_secs(1 << failures.min(5)).min(RETRY_MAX))
}

impl StorageScope {
    /// The last successful local preflight determines eligibility for
    /// staging, never for serving. A changed target cancels the old reader.
    pub fn stage_request_snapshots(&self, local: Option<Arc<LocalDeployment>>) {
        self.standby.target.send_if_modified(|current| {
            if *current == local {
                return false;
            }
            *current = local;
            self.standby.candidate.lock().unwrap().take();
            true
        });
    }

    /// Run alongside the process listener. A slow or failed standby read
    /// cannot block an election, even for a one-minute poll interval.
    pub async fn preload_request_snapshots(&self) {
        let mut target = self.standby.target.subscribe();
        let interval = self.driver.request_snapshot_poll_interval();
        let mut failures = 0;
        let mut delay = Span::ZERO;
        loop {
            let local = target.borrow_and_update().clone();
            let Some(local) = local else {
                let _ = target.changed().await;
                delay = Span::ZERO;
                failures = 0;
                continue;
            };
            let result = tokio::select! {
                biased;
                _ = target.changed() => {
                    delay = Span::ZERO;
                    failures = 0;
                    continue;
                }
                result = async {
                    if !delay.is_zero() { sleep(delay).await; }
                    self.stage_once(local.clone()).await
                } => result,
            };
            match result {
                Ok(rebuilt) => {
                    failures = 0;
                    delay = if rebuilt && delay.is_zero() {
                        initial_delay(interval)
                    } else {
                        interval
                    };
                    if let Some(view) = self.standby.candidate.lock().unwrap().as_ref() {
                        delay = delay.min(view.refresh_at.saturating_sub(view.age.elapsed()));
                    }
                }
                Err(_) => {
                    if failures == 0 {
                        tracing::warn!(event = "broker_standby_snapshot_unavailable");
                    }
                    delay = failure_delay(interval, failures);
                    failures = failures.saturating_add(1);
                }
            }
        }
    }

    async fn stage_once(&self, local: Arc<LocalDeployment>) -> Result<bool> {
        let staged = self.standby.candidate.lock().unwrap().clone();
        if let Some(staged) = staged
            && staged.deployment == local
            && staged.age.elapsed() < staged.refresh_at
            && loader::poll(&self.driver).await? == staged.revision
        {
            return Ok(false);
        }
        let records = Records::load(&self.driver, local.clone()).await?;
        // The sender also holds the watch lock while changing candidate.
        // A pre-claim loader cannot cross promotion by finishing late.
        let target = self.standby.target.borrow();
        if target.as_ref().is_some_and(|t| Arc::ptr_eq(t, &local)) {
            report("standby", &records);
            *self.standby.candidate.lock().unwrap() = Some(records);
        }
        Ok(true)
    }
}

fn report(role: &str, records: &Records) {
    tracing::info!(
        event = "broker_request_snapshot_loaded",
        role,
        revision = records.revision.number,
        rows = records.budget.rows,
        bytes = records.budget.bytes,
        duration_ms = records.age.elapsed().as_millis() as u64
    );
}

impl ManagedStore {
    /// Called after startup reconciliation, under the startup permit.
    /// Validate a complete standby view against a fresh read on the data
    /// pool. Never wait for an unfinished standby load.
    pub async fn activate_request_snapshot(&self) {
        let mut staged = None;
        self.scope.standby.target.send_modify(|target| {
            *target = None;
            staged = self.scope.standby.candidate.lock().unwrap().take();
        });
        // Full loading is optional for readiness. Give a standalone
        // process a short opportunity to start warm too.
        let activated = timeout(Span::from_secs(1), async {
            if let Some(candidate) = staged {
                self.adopt(candidate).await
            } else {
                self.refresh_request_snapshot().await
            }
        })
        .await;
        if !matches!(activated, Ok(Ok(()))) {
            tracing::info!(event = "broker_request_snapshot_deferred");
        }
    }

    async fn adopt(&self, records: Arc<Records>) -> Result<()> {
        let permit = self.term().admit()?;
        let epoch = self.publication_epoch()?;
        if records.deployment != self.term().local() || records.age.elapsed() >= LIFETIME {
            return Err(ManagedStoreError::StaleOwner);
        }
        let tx = self.begin(Class::Snapshot).await?;
        let revision = Revision::read(tx.raw()).await;
        tx.rollback().await?;
        if revision? != records.revision {
            return Err(ManagedStoreError::StaleOwner);
        }
        self.publish_snapshot(records.clone(), epoch, &permit)?;
        tracing::info!(
            event = "broker_request_snapshot_adopted",
            revision = records.revision.number,
            age_ms = records.age.elapsed().as_millis() as u64
        );
        Ok(())
    }

    fn publication_epoch(&self) -> Result<u64> {
        let state = self
            .binding
            .requests
            .state
            .lock()
            .expect("request snapshot");
        if state.pending.is_some() || state.preparing_material != 0 {
            return Err(ManagedStoreError::Unavailable(
                "snapshot publication deferred".into(),
            ));
        }
        Ok(state.epoch)
    }

    pub(in crate::managed_store) async fn refresh_request_snapshot(&self) -> Result<()> {
        let permit = self.term().admit()?;
        let epoch = self.publication_epoch()?;
        let records = Records::load(self.driver(), self.term().local()).await?;
        self.publish_snapshot(records.clone(), epoch, &permit)?;
        report("owner", &records);
        Ok(())
    }

    fn publish_snapshot(
        &self,
        records: Arc<Records>,
        epoch: u64,
        permit: &crate::postgresql::ownership::Permit,
    ) -> Result<()> {
        let mut state = self
            .binding
            .requests
            .state
            .lock()
            .expect("request snapshot");
        if state.epoch != epoch
            || state.pending.is_some()
            || state.preparing_material != 0
            || !permit.can_commit()
            || self.term().local() != records.deployment
            || records.age.elapsed() >= LIFETIME
            || state
                .latest
                .is_some_and(|r| r.number >= records.revision.number && r != records.revision)
        {
            return Err(ManagedStoreError::StaleOwner);
        }
        let proofs = self
            .binding
            .proofs
            .lock()
            .expect("credential proofs")
            .register_view(&records);
        state.epoch += 1;
        state.latest = Some(records.revision);
        let previous = state.view.replace(View {
            generation: epoch,
            records,
            proofs,
            admission: permit.generation(),
            dirty_tokens: Default::default(),
            dirty_material: Default::default(),
            dirty_limits: Default::default(),
        });
        drop(state);
        drop(previous);
        Ok(())
    }

    /// Host-owned task. Dropping this future also cancels any pending
    /// low-priority stamp write. No work migrates to another binding.
    pub async fn maintain_request_snapshots(&self) {
        tokio::select! {
            _=self.binding.touches.run(self) => (),
            _=self.watch_snapshots() => (),
        }
    }

    async fn watch_snapshots(&self) {
        let interval = self.driver().request_snapshot_poll_interval();
        let cache = &self.binding.requests;
        let mut failures = 0u32;
        let mut delay = Span::ZERO;
        let mut last_success: Option<Elapsed> = None;
        tracing::info!(
            event = "broker_request_snapshot_worker",
            interval_seconds = interval.as_secs()
        );
        loop {
            let requested = if delay.is_zero() {
                false
            } else {
                tokio::select! {
                    _=self.term().republished() => false,
                    _=cache.wake.notified() => {
                        // Combine short bursts, including consecutive rewrap pages.
                        sleep(Span::from_millis(40)).await;
                        true
                    }
                    _=sleep(delay)=>false,
                }
            };
            if !self.term().serving() {
                delay = Span::from_millis(250);
                continue;
            }
            let result = self.check_snapshot(requested).await;
            match result {
                Ok(()) => {
                    last_success = Some(Elapsed::now());
                    let state = cache.state.lock().expect("request snapshot");
                    let age = state
                        .view
                        .as_ref()
                        .map(|v| v.age.elapsed())
                        .unwrap_or_default();
                    let until_full = state
                        .view
                        .as_ref()
                        .map(|v| v.refresh_at.saturating_sub(age))
                        .unwrap_or(interval);
                    delay = if delay.is_zero() {
                        initial_delay(interval)
                    } else {
                        interval
                    };
                    delay = delay.min(until_full);
                    if failures > 0 {
                        tracing::info!(event = "broker_request_snapshot_recovered", failures);
                    }
                    tracing::debug!(
                        event = "broker_request_snapshot_checked",
                        age_ms = age.as_millis() as u64,
                        revision_lag = ?state.view.as_ref().zip(state.latest).map(|(v,r)| r.number.saturating_sub(v.revision.number)),
                        dirty_lookups = cache.fallbacks.load(Ordering::Relaxed),
                        dropped_usage = self.binding.touches.dropped()
                    );
                    failures = 0;
                }
                Err(_) => {
                    delay = failure_delay(interval, failures);
                    failures = failures.saturating_add(1);
                    if failures.is_power_of_two() {
                        let age = cache
                            .state
                            .lock()
                            .expect("request snapshot")
                            .view
                            .as_ref()
                            .map(|view| view.age.elapsed().as_secs());
                        tracing::warn!(event="broker_request_snapshot_unavailable",failures,
                            last_success_seconds=?last_success.map(|at| at.elapsed().as_secs()),
                            last_full_read_seconds=?age);
                    }
                }
            }
        }
    }

    async fn check_snapshot(&self, requested: bool) -> Result<()> {
        let cache = &self.binding.requests;
        let (pending, epoch, expected, refresh) = {
            let state = cache.state.lock().expect("request snapshot");
            let current = state.view.as_ref().filter(|v| {
                v.admission == self.term().admission_generation()
                    && v.age.elapsed() < v.refresh_at
                    && v.dirty_tokens.is_empty()
                    && v.dirty_material.is_empty()
                    && v.dirty_limits.is_empty()
            });
            (
                state.pending.is_some(),
                state.epoch,
                state.latest,
                current.is_none() || requested,
            )
        };
        if pending {
            // Resolve a canceled or uncertain commit even in the absence of
            // a subsequent business write. Acquiring the guard orders us
            // after the last possible commit of the previous transaction.
            self.begin(Class::Exclusive).await?.rollback().await?;
        } else if let Some(expected) = expected {
            let observed = loader::poll(self.driver()).await?;
            if observed == expected {
                if !refresh {
                    return Ok(());
                }
                return self.refresh_request_snapshot().await;
            }
            if !cache.observe_poll(epoch, expected, observed) {
                return Ok(());
            }
        }
        self.refresh_request_snapshot().await
    }
}

impl Cache {
    // A narrow or rolled-back mutation may have advanced the local
    // epoch without accounting for the revision observed during this
    // poll. Only preserve a concurrent publication or a known change.
    fn observe_poll(&self, epoch: u64, expected: Revision, observed: Revision) -> bool {
        let mut state = self.state.lock().expect("request snapshot");
        if state.latest == Some(observed)
            || state
                .pending
                .is_some_and(|(_, revision)| revision == observed)
        {
            return false;
        }
        if state.epoch != epoch {
            if state.latest != Some(expected)
                && state.view.as_ref().is_none_or(|v| v.revision != expected)
            {
                return false;
            }
        } else {
            state.latest = Some(observed);
        }
        state.epoch += 1;
        let previous = state.view.take();
        drop(state);
        drop(previous);
        tracing::info!(
            event = "broker_request_snapshot_changed",
            previous = expected.number,
            observed = observed.number
        );
        true
    }
}

#[cfg(test)]
mod tests;

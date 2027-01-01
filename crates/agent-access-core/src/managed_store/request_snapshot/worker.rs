//! The standby loader belongs to the process. Execution authority, proof
//! registration and reporting jobs belong to exactly one serving term.
use super::*;
use tokio::{
    sync::watch,
    time::{sleep, timeout},
};

type Result<T> = std::result::Result<T, ManagedStoreError>;
const RETRY_MAX: Span = Span::from_secs(30);
const REBUILD_MIN_SPACING: Span = Span::from_millis(500);
const URGENT_DIRTY_KEYS: usize = 16;
const STANDBY_MIN_RELOAD_INTERVAL: Span = Span::from_secs(30);
// A fully checked candidate remains eligible during the normal 240–270s
// recheck window. The fresh promotion revision and tag must still match.
const CATALOG_MAX_AGE: Span = Span::from_secs(300);
const MAX_CONFLICT_RETRIES: u32 = 4;

#[derive(Default)]
pub(in crate::managed_store) struct Standby {
    target: watch::Sender<Option<Arc<LocalDeployment>>>,
    candidate: Mutex<Option<Arc<Records>>>,
    metrics: metrics::StandbyMetrics,
}

fn initial_delay(interval: Span) -> Span {
    Span::from_millis(rand::random::<u64>() % interval.as_millis().max(1) as u64)
}

fn standby_delay(
    cadence: Span,
    age: Span,
    refresh_at: Span,
    until_catalog: Span,
    rebuilt: bool,
) -> Span {
    // Space routine polls, but never push a scheduled data or schema refresh
    // out to the standby minimum. Failures use their own backoff.
    let delay = cadence
        .max(STANDBY_MIN_RELOAD_INTERVAL.saturating_sub(age))
        .min(refresh_at.saturating_sub(age))
        .min(until_catalog);
    // A slow load can finish past its next refresh time. Avoid continuous
    // full loads when that happens. A poll alone can yield to a due load.
    if rebuilt && delay.is_zero() {
        REBUILD_MIN_SPACING
    } else {
        delay
    }
}

fn failure_delay(interval: Span, failures: u32) -> Span {
    interval
        .max(Span::from_secs(1 << failures.min(5)))
        .min(RETRY_MAX)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConflictKind {
    Deferred,
    Discarded,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RefreshOutcome {
    Clean,
    Published,
    Conflict(ConflictKind),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PublishOutcome {
    Published {
        carried_dirty: usize,
        previous_dirty_keys: usize,
        previous_oldest_dirty_ms: Option<u64>,
        carried_oldest_dirty_ms: Option<u64>,
    },
    Discarded(metrics::DiscardReason),
}

enum TokenAcquisition {
    Ready(PublicationToken, bool, Option<Arc<Records>>),
    Deferred,
}

struct HeaderObservation {
    updated_token: Option<PublicationToken>,
    allow_incremental: bool,
}

fn conflict_retry_delay(min_spacing: Span, attempts: u32, kind: ConflictKind) -> Option<Span> {
    match kind {
        ConflictKind::Deferred => Some(conflict_delay(min_spacing, attempts, kind)),
        ConflictKind::Discarded => {
            (attempts < MAX_CONFLICT_RETRIES).then(|| conflict_delay(min_spacing, attempts, kind))
        }
    }
}

fn conflict_delay(min_spacing: Span, conflicts: u32, kind: ConflictKind) -> Span {
    match kind {
        ConflictKind::Deferred => {
            let step = Span::from_millis(40).saturating_mul(1u32 << conflicts.min(4));
            step.min(min_spacing)
        }
        ConflictKind::Discarded => min_spacing,
    }
}

struct StandbyAttempt<'a> {
    metrics: &'a metrics::StandbyMetrics,
    settled: bool,
}

impl<'a> StandbyAttempt<'a> {
    fn start(metrics: &'a metrics::StandbyMetrics) -> Self {
        metrics.attempt();
        Self {
            metrics,
            settled: false,
        }
    }

    fn succeeded(mut self) {
        self.settled = true;
        self.metrics.succeeded();
    }

    fn failed(mut self) {
        self.settled = true;
        self.metrics.failed();
    }
}

impl Drop for StandbyAttempt<'_> {
    fn drop(&mut self) {
        if !self.settled {
            self.metrics.cancelled();
        }
    }
}

struct OwnerAttempt<'a> {
    metrics: &'a metrics::Metrics,
    settled: bool,
}

impl<'a> OwnerAttempt<'a> {
    fn start(metrics: &'a metrics::Metrics) -> Self {
        metrics.reload_attempt();
        Self {
            metrics,
            settled: false,
        }
    }

    fn settle(&mut self) {
        self.settled = true;
    }
}

impl Drop for OwnerAttempt<'_> {
    fn drop(&mut self) {
        if !self.settled {
            self.metrics.reload_cancelled();
        }
    }
}

struct PublishPlan {
    unexplained: bool,
    advance_latest: bool,
    carried: Vec<(Change, Elapsed)>,
    prune_seq: Option<u64>,
}

fn is_unexplained_revision(state: &State, observed: Revision, token: PublicationToken) -> bool {
    let Some(latest) = state.latest else {
        return false;
    };
    if observed == latest {
        return false;
    }
    if state
        .pending
        .is_some_and(|(_, revision, _)| revision == observed)
    {
        return false;
    }
    if token.start_latest == Some(observed) {
        return false;
    }
    if state.narrow_journal.iter().any(|entry| {
        entry.seq > token.narrow_seq && entry.revision == observed && entry.applied == Some(true)
    }) {
        return false;
    }
    // If a concurrent hard-epoch change (e.g. Change::Material or journal
    // saturation) cleared narrow_journal while this load was in flight, an
    // intermediate revision strictly between token.start_latest and latest may
    // belong to a local write whose journal entry was cleared. Anything below
    // or retagged at token.start_latest, or at/above latest, is always unexplained.
    if state.hard_epoch != token.hard_epoch
        && token
            .start_latest
            .is_some_and(|start| observed.number > start.number)
        && observed.number < latest.number
    {
        return false;
    }
    true
}

fn check_publish_plan(
    state: &State,
    records: &Records,
    token: PublicationToken,
    permit: &crate::postgresql::ownership::Permit,
    local: &Arc<LocalDeployment>,
    pool_epoch: u64,
    is_adoption: bool,
) -> std::result::Result<PublishPlan, metrics::DiscardReason> {
    if state.pending.is_some() {
        return Err(metrics::DiscardReason::PendingCommit);
    }
    if state.preparing_material != 0 {
        return Err(metrics::DiscardReason::PreparingMaterial);
    }
    if !permit.can_commit() {
        return Err(metrics::DiscardReason::NotCommittable);
    }
    if *local != records.deployment {
        return Err(metrics::DiscardReason::DeploymentChanged);
    }
    if records.age.elapsed() >= records.max_age {
        return Err(metrics::DiscardReason::Expired);
    }
    let schema_current = if records.catalog_verified {
        records.loaded_at.elapsed() < CATALOG_MAX_AGE
    } else {
        records.pool_epoch == pool_epoch && state.catalog_fresh(permit.generation(), pool_epoch)
    };
    if !schema_current {
        return Err(metrics::DiscardReason::CatalogStale);
    }
    if state.hard_epoch != token.hard_epoch {
        return Err(metrics::DiscardReason::EpochChanged);
    }

    let matched_seq = if Some(records.revision) == token.start_latest {
        Some(token.narrow_seq)
    } else {
        state
            .narrow_journal
            .iter()
            .rfind(|e| {
                e.seq > token.narrow_seq
                    && e.revision == records.revision
                    && e.applied == Some(true)
            })
            .map(|e| e.seq)
    };
    let ahead_of_latest = state.latest.is_none_or(|latest| {
        records.revision.number > latest.number
            || (records.revision.number == latest.number && records.revision.tag != latest.tag)
    });

    if state.epoch == token.epoch {
        if state.latest == Some(records.revision) {
            return Ok(PublishPlan {
                unexplained: token.start_latest.is_none(),
                advance_latest: false,
                carried: Vec::new(),
                prune_seq: matched_seq,
            });
        }
        if ahead_of_latest {
            return Ok(PublishPlan {
                unexplained: true,
                advance_latest: true,
                carried: Vec::new(),
                prune_seq: Some(state.narrow_seq),
            });
        }
        // Only ApplicationRetention can advance state.latest without bumping epoch.
        if let Some(mseq) = matched_seq
            && state
                .narrow_journal
                .iter()
                .filter(|e| e.seq > mseq)
                .all(|e| matches!(e.change, Change::ApplicationRetention))
        {
            return Ok(PublishPlan {
                unexplained: false,
                advance_latest: false,
                carried: Vec::new(),
                prune_seq: Some(mseq),
            });
        }
        return Err(metrics::DiscardReason::StaleRevision);
    }

    // Intervening narrow edits occurred during loading.
    if is_adoption {
        return Err(metrics::DiscardReason::EpochChanged);
    }
    // Require strict forward progress over any currently published view so an
    // older load can never replace an equal or newer view.
    let forward_progress = state.view.as_ref().is_none_or(|v| {
        records.revision.number > v.revision.number
            || (records.revision.number == v.revision.number
                && records.revision.tag != v.revision.tag)
    });
    if !forward_progress {
        return Err(metrics::DiscardReason::EpochChanged);
    }
    if let Some(mseq) = matched_seq {
        let mut carried = Vec::new();
        for entry in &state.narrow_journal {
            let needs_carry =
                entry.seq > mseq || (entry.seq > token.narrow_seq && entry.applied == Some(false));
            if !needs_carry || matches!(entry.change, Change::ApplicationRetention) {
                continue;
            }
            if matches!(entry.change, Change::All | Change::Material(_)) {
                return Err(metrics::DiscardReason::EpochChanged);
            }
            carried.push((entry.change.clone(), entry.at));
            if carried.len() >= 1024 {
                return Err(metrics::DiscardReason::EpochChanged);
            }
        }
        return Ok(PublishPlan {
            unexplained: token.start_latest.is_none(),
            advance_latest: false,
            carried,
            prune_seq: Some(mseq),
        });
    }
    if ahead_of_latest {
        return Ok(PublishPlan {
            unexplained: true,
            advance_latest: true,
            carried: Vec::new(),
            prune_seq: Some(state.narrow_seq),
        });
    }
    Err(metrics::DiscardReason::EpochChanged)
}

impl StorageScope {
    /// The last successful local preflight determines eligibility for
    /// staging, never for serving. A changed target cancels the old reader.
    pub fn stage_request_snapshots(&self, local: Option<Arc<LocalDeployment>>) {
        let mut previous = None;
        self.standby.target.send_if_modified(|current| {
            if *current == local {
                return false;
            }
            *current = local;
            previous = self.standby.candidate.lock().unwrap().take();
            true
        });
        drop(previous);
    }

    /// Run alongside the process listener. A slow or failed standby read
    /// cannot block an election, even for long poll intervals.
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
                        let until_catalog = view
                            .catalog_refresh_at
                            .saturating_sub(view.loaded_at.elapsed());
                        delay = standby_delay(
                            delay,
                            view.age.elapsed(),
                            view.refresh_at,
                            until_catalog,
                            rebuilt,
                        );
                    }
                }
                Err(_) => {
                    if failures == 0 {
                        let stats = self.standby.metrics.snapshot();
                        tracing::warn!(
                            event = "broker_standby_snapshot_unavailable",
                            attempts = stats.attempts,
                            succeeded = stats.succeeded,
                            failed = stats.failed,
                            cancelled = stats.cancelled,
                            poll_failed = stats.poll_failed
                        );
                    }
                    delay = failure_delay(interval, failures);
                    failures = failures.saturating_add(1);
                }
            }
        }
    }

    async fn stage_once(&self, local: Arc<LocalDeployment>) -> Result<bool> {
        let staged = self
            .standby
            .candidate
            .lock()
            .unwrap()
            .clone()
            .filter(|view| {
                view.deployment == local
                    && view.pool_epoch == self.driver.pool_epoch()
                    && view.age.elapsed() < view.refresh_at
            });
        if let Some(staged) = &staged
            && staged.loaded_at.elapsed() < staged.catalog_refresh_at
        {
            if staged.age.elapsed() < STANDBY_MIN_RELOAD_INTERVAL {
                return Ok(false);
            }
            match loader::poll(&self.driver).await {
                Ok(revision) if revision == staged.revision => return Ok(false),
                Ok(_) => {}
                Err(error) => {
                    self.standby.metrics.poll_failed();
                    return Err(error);
                }
            }
        }
        let attempt = StandbyAttempt::start(&self.standby.metrics);
        // Standbys have no journal of local writes. Only a schema recheck
        // with the identical request revision and tag may reuse staged data.
        let expected = staged.as_ref().map(|view| view.revision);
        let records = match Records::load(&self.driver, local.clone(), true, staged, |header| {
            Some(header.revision) == expected
        })
        .await
        {
            Ok(records) => {
                if records.age.elapsed() >= records.max_age
                    || records.loaded_at.elapsed() >= CATALOG_MAX_AGE
                {
                    attempt.failed();
                    return Err(ManagedStoreError::Unavailable(
                        "standby snapshot expired during loading".into(),
                    ));
                }
                attempt.succeeded();
                records
            }
            Err(error) => {
                attempt.failed();
                return Err(error);
            }
        };
        // The sender also holds the watch lock while changing candidate.
        // A pre-claim loader cannot cross promotion by finishing late.
        let target = self.standby.target.borrow();
        if target.as_ref().is_some_and(|t| Arc::ptr_eq(t, &local)) {
            report_standby(&records, self.standby.metrics.snapshot());
            let previous = self.standby.candidate.lock().unwrap().replace(records);
            drop(target);
            drop(previous);
        }
        Ok(true)
    }
}

fn report_standby(records: &Records, stats: metrics::StandbyMetricsSnapshot) {
    tracing::info!(
        event = "broker_request_snapshot_loaded",
        role = "standby",
        revision = records.revision.number,
        incremental = records.incremental,
        reloaded_domains = %records.reloaded_domains,
        rows = records.budget.rows,
        bytes = records.budget.bytes,
        duration_ms = records.load_duration.as_millis() as u64,
        attempts = stats.attempts,
        succeeded = stats.succeeded,
        failed = stats.failed,
        cancelled = stats.cancelled,
        poll_failed = stats.poll_failed
    );
}

fn report_owner(
    records: &Records,
    stats: metrics::SnapshotMetricsSnapshot,
    carried_dirty: usize,
    previous_dirty_keys: usize,
    previous_oldest_dirty_ms: Option<u64>,
    carried_oldest_dirty_ms: Option<u64>,
) {
    tracing::info!(
        event = "broker_request_snapshot_loaded",
        role = "owner",
        revision = records.revision.number,
        rows = records.budget.rows,
        bytes = records.budget.bytes,
        duration_ms = records.load_duration.as_millis() as u64,
        full_catalog = records.catalog_verified,
        incremental = records.incremental,
        reloaded_domains = %records.reloaded_domains,
        carried_dirty,
        previous_dirty_keys,
        previous_oldest_dirty_ms,
        carried_oldest_dirty_ms,
        attempts = stats.reload_attempts,
        published = stats.reload_published,
        published_carried = stats.reload_published_carried,
        fast_header = stats.reload_fast_header,
        reload_incremental = stats.reload_incremental,
        adopted = stats.reload_adopted,
        adopt_discarded = stats.reload_adopt_discarded,
        discarded_epoch = stats.reload_discarded_epoch,
        discarded_other = stats.reload_discarded_other,
        failed = stats.reload_failed,
        cancelled = stats.reload_cancelled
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
        let local = self.term().local();
        let TokenAcquisition::Ready(token, _, _) = self.publication_token(&permit, &local) else {
            return Err(ManagedStoreError::Unavailable(
                "snapshot publication deferred".into(),
            ));
        };
        if records.deployment != local
            || records.age.elapsed() >= records.max_age
            || !records.catalog_verified
            || records.loaded_at.elapsed() >= CATALOG_MAX_AGE
        {
            self.binding.requests.metrics.reload_adopt_discarded();
            return Err(ManagedStoreError::StaleOwner);
        }
        let epoch = self.driver().pool_epoch();
        let started = Elapsed::now();
        let expected = self.binding.requests.expected_revision();
        let tx = self.begin(Class::Snapshot).await?;
        let revision = Revision::read(tx.raw()).await;
        tx.rollback().await?;
        let (observed, versions) = revision?;
        self.binding.requests.reconcile_revision(expected, observed);
        self.observe_policy(versions, started, permit.generation(), epoch);
        if observed != records.revision {
            self.binding.requests.metrics.reload_adopt_discarded();
            return Err(ManagedStoreError::StaleOwner);
        }
        if !matches!(
            self.publish_snapshot_with_kind(records.clone(), token, &permit, true),
            PublishOutcome::Published { .. }
        ) {
            return Err(ManagedStoreError::StaleOwner);
        }
        self.binding.requests.metrics.reload_adopted();
        tracing::info!(
            event = "broker_request_snapshot_adopted",
            revision = records.revision.number,
            age_ms = records.age.elapsed().as_millis() as u64
        );
        Ok(())
    }

    fn publication_token(
        &self,
        permit: &crate::postgresql::ownership::Permit,
        local: &Arc<LocalDeployment>,
    ) -> TokenAcquisition {
        let pool_epoch = self.driver().pool_epoch();
        let state = self
            .binding
            .requests
            .state
            .read()
            .expect("request snapshot");
        if state.pending.is_some() || state.preparing_material != 0 {
            return TokenAcquisition::Deferred;
        }
        let current = state.view.as_ref().filter(|view| {
            view.admission == permit.generation()
                && view.records.deployment == *local
                && view.records.pool_epoch == pool_epoch
        });
        // Schema verification and a complete data replacement have separate
        // clocks. A periodic schema check may reuse unchanged domains.
        let full_catalog =
            current.is_none() || !state.catalog_fresh(permit.generation(), pool_epoch);
        let base = current
            .filter(|view| view.age.elapsed() < view.refresh_at)
            .map(|view| view.records.clone());
        TokenAcquisition::Ready(
            PublicationToken {
                epoch: state.epoch,
                hard_epoch: state.hard_epoch,
                narrow_seq: state.narrow_seq,
                start_latest: state.latest,
            },
            full_catalog,
            base,
        )
    }

    #[cfg(test)]
    fn publication_epoch(&self) -> Result<PublicationToken> {
        let permit = self.term().admit()?;
        let local = self.term().local();
        match self.publication_token(&permit, &local) {
            TokenAcquisition::Ready(token, _, _) => Ok(token),
            TokenAcquisition::Deferred => Err(ManagedStoreError::Unavailable(
                "snapshot publication deferred".into(),
            )),
        }
    }

    pub(in crate::managed_store) async fn refresh_request_snapshot(&self) -> Result<()> {
        match self.refresh_request_snapshot_inner().await? {
            RefreshOutcome::Published | RefreshOutcome::Clean => Ok(()),
            RefreshOutcome::Conflict(ConflictKind::Deferred) => Err(
                ManagedStoreError::Unavailable("snapshot publication deferred".into()),
            ),
            RefreshOutcome::Conflict(ConflictKind::Discarded) => Err(ManagedStoreError::StaleOwner),
        }
    }

    async fn refresh_request_snapshot_inner(&self) -> Result<RefreshOutcome> {
        let permit = self.term().admit()?;
        let local = self.term().local();
        let (mut token, full_catalog, base) = match self.publication_token(&permit, &local) {
            TokenAcquisition::Ready(token, full_catalog, base) => (token, full_catalog, base),
            TokenAcquisition::Deferred => {
                return Ok(RefreshOutcome::Conflict(ConflictKind::Deferred));
            }
        };
        let metrics = &self.binding.requests.metrics;
        let mut attempt = OwnerAttempt::start(metrics);
        if !full_catalog {
            metrics.reload_fast_header();
        }
        let records = match Records::load(self.driver(), local, full_catalog, base, |header| {
            let obs = self.binding.requests.observe_header(header.revision, token);
            // The validated primary header stands on its own even when the
            // following request data exceeds a projection limit.
            self.observe_policy(
                header.policy_versions,
                header.started,
                permit.generation(),
                header.pool_epoch,
            );
            if let Some(updated) = obs.updated_token {
                token = updated;
            }
            obs.allow_incremental
        })
        .await
        {
            Ok(records) => records,
            Err(error) => {
                attempt.settle();
                metrics.reload_failed();
                return Err(error);
            }
        };
        attempt.settle();
        match self.publish_snapshot_with_kind(records.clone(), token, &permit, false) {
            PublishOutcome::Published {
                carried_dirty,
                previous_dirty_keys,
                previous_oldest_dirty_ms,
                carried_oldest_dirty_ms,
            } => {
                metrics.reload_published();
                if records.incremental {
                    metrics.reload_incremental();
                }
                if carried_dirty > 0 {
                    metrics.reload_published_carried();
                }
                report_owner(
                    &records,
                    metrics.snapshot(),
                    carried_dirty,
                    previous_dirty_keys,
                    previous_oldest_dirty_ms,
                    carried_oldest_dirty_ms,
                );
                Ok(RefreshOutcome::Published)
            }
            PublishOutcome::Discarded(reason) => match reason {
                metrics::DiscardReason::NotCommittable
                | metrics::DiscardReason::DeploymentChanged => Err(ManagedStoreError::StaleOwner),
                _ => Ok(RefreshOutcome::Conflict(ConflictKind::Discarded)),
            },
        }
    }

    #[cfg(test)]
    fn publish_snapshot(
        &self,
        records: Arc<Records>,
        token: PublicationToken,
        permit: &crate::postgresql::ownership::Permit,
    ) -> Result<()> {
        match self.publish_snapshot_with_kind(records, token, permit, false) {
            PublishOutcome::Published { .. } => Ok(()),
            PublishOutcome::Discarded(_) => Err(ManagedStoreError::StaleOwner),
        }
    }

    fn publish_snapshot_with_kind(
        &self,
        records: Arc<Records>,
        token: PublicationToken,
        permit: &crate::postgresql::ownership::Permit,
        is_adoption: bool,
    ) -> PublishOutcome {
        let local = self.term().local();
        let pool_epoch = self.driver().pool_epoch();
        // Fast pre-check under a read lock so obvious discards skip proof work.
        let precheck = {
            let state = self
                .binding
                .requests
                .state
                .read()
                .expect("request snapshot");
            check_publish_plan(
                &state,
                &records,
                token,
                permit,
                &local,
                pool_epoch,
                is_adoption,
            )
            .err()
        };
        let proofs = if precheck.is_none() {
            self.binding
                .proofs
                .lock()
                .expect("credential proofs")
                .try_register_view(&records)
        } else {
            None
        };

        let mut state = self
            .binding
            .requests
            .state
            .write()
            .expect("request snapshot");
        let pool_epoch = self.driver().pool_epoch();
        let plan = match check_publish_plan(
            &state,
            &records,
            token,
            permit,
            &local,
            pool_epoch,
            is_adoption,
        ) {
            Ok(plan) => match proofs {
                Some(proofs) => Ok((plan, proofs)),
                None => Err(metrics::DiscardReason::PreparingMaterial),
            },
            Err(reason) => Err(reason),
        };
        let (plan, proofs) = match plan {
            Ok(ready) => ready,
            Err(reason) => {
                // Even if this reload is discarded, never hide an unexplained
                // external revision divergence (advance, retag, or regression)
                // that Records::load observed.
                let unexplained = is_unexplained_revision(&state, records.revision, token);
                let evicted = if unexplained {
                    let can_adopt_lower = state.pending.is_none()
                        && state.preparing_material == 0
                        && state.epoch == token.epoch
                        && state.narrow_seq == token.narrow_seq
                        && state.hard_epoch == token.hard_epoch;
                    self.binding
                        .requests
                        .fence_unknown_oauth(state.latest, records.revision);
                    if can_adopt_lower
                        || state.latest.is_none_or(|latest| {
                            records.revision.number > latest.number
                                || (records.revision.number == latest.number
                                    && records.revision.tag != latest.tag)
                        })
                    {
                        state.latest = Some(records.revision);
                    }
                    state.epoch += 1;
                    state.bump_hard_epoch();
                    let prev = state.view.take();
                    if prev.is_some() {
                        self.binding.requests.metrics.view_evicted_change_all();
                    }
                    prev
                } else {
                    None
                };
                let metrics = &self.binding.requests.metrics;
                if is_adoption {
                    metrics.reload_adopt_discarded();
                } else {
                    metrics.reload_discarded(reason);
                }
                let dirty_keys = state.view.as_ref().map_or(0, View::dirty_count);
                let oldest_dirty_ms = state
                    .view
                    .as_ref()
                    .and_then(|v| v.first_dirty_at)
                    .map(|at| at.elapsed().as_millis() as u64);
                let stats = metrics.snapshot();
                drop(state);
                drop(evicted);
                tracing::info!(
                    event = "broker_request_snapshot_discarded",
                    adoption = is_adoption,
                    reason = reason.as_str(),
                    revision = records.revision.number,
                    load_ms = records.load_duration.as_millis() as u64,
                    incremental = records.incremental,
                    reloaded_domains = %records.reloaded_domains,
                    dirty_keys,
                    oldest_dirty_ms,
                    discarded_epoch = stats.reload_discarded_epoch,
                    discarded_other = stats.reload_discarded_other,
                    adopt_discarded = stats.reload_adopt_discarded
                );
                return PublishOutcome::Discarded(reason);
            }
        };

        let mut next_view = View {
            generation: 0,
            records: records.clone(),
            proofs,
            admission: permit.generation(),
            first_dirty_at: None,
            dirty_tokens: Default::default(),
            dirty_application_keys: Default::default(),
            dirty_material: Default::default(),
            dirty_limits: Default::default(),
            dirty_oauth: Default::default(),
            dirty_principals: Default::default(),
        };
        for (change, at) in plan.carried {
            if !next_view.invalidate(change, at, &self.binding.requests.metrics) {
                let metrics = &self.binding.requests.metrics;
                metrics.reload_discarded(metrics::DiscardReason::EpochChanged);
                drop(state);
                return PublishOutcome::Discarded(metrics::DiscardReason::EpochChanged);
            }
        }

        // A first publication or an unexplained revision can supersede
        // access checked on the live path before the snapshot was ready.
        // Known local edits already invalidated their specific bindings.
        if plan.unexplained {
            self.binding
                .requests
                .fence_unknown_oauth(state.latest, records.revision);
        }
        if plan.advance_latest || state.latest.is_none() {
            state.latest = Some(records.revision);
        }
        if records.catalog_verified {
            state.last_catalog_verified = Some(CatalogVerification {
                admission: permit.generation(),
                pool_epoch: records.pool_epoch,
                verified_at: records.loaded_at,
                refresh_after: records.catalog_refresh_at,
            });
        }

        let previous_dirty_keys = state.view.as_ref().map_or(0, View::dirty_count);
        let previous_oldest_dirty_ms = state
            .view
            .as_ref()
            .and_then(|v| v.first_dirty_at)
            .map(|at| at.elapsed().as_millis() as u64);
        let carried_dirty = next_view.dirty_count();
        let carried_oldest_dirty_ms = next_view
            .first_dirty_at
            .map(|at| at.elapsed().as_millis() as u64);
        if carried_dirty == 0 {
            state.epoch += 1;
            next_view.generation = state.epoch;
        } else {
            // Leave generation != state.epoch so the worker knows carried-forward
            // dirty keys remain and schedules a follow-up rebuild once spacing elapses.
            next_view.generation = state.epoch;
            state.epoch += 1;
        }
        if let Some(prune_seq) = plan.prune_seq {
            state.prune_journal_through(prune_seq);
        }
        let previous = state.view.replace(next_view);
        drop(state);
        drop(previous);
        PublishOutcome::Published {
            carried_dirty,
            previous_dirty_keys,
            previous_oldest_dirty_ms,
            carried_oldest_dirty_ms,
        }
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
        let min_spacing = interval.min(REBUILD_MIN_SPACING);
        let cache = &self.binding.requests;
        let mut failures = 0u32;
        let mut deferrals = 0u32;
        let mut discards = 0u32;
        let mut conflict_wait = false;
        let mut delay = Span::ZERO;
        let mut last_success: Option<Elapsed> = None;
        let mut last_rebuild: Option<Elapsed> = None;
        tracing::info!(
            event = "broker_request_snapshot_worker",
            interval_seconds = interval.as_secs()
        );
        loop {
            if !delay.is_zero() {
                if failures > 0 || conflict_wait {
                    // Never allow local write notifications to cancel storage-failure
                    // backoff or bypass bounded conflict retry spacing.
                    tokio::select! {
                        _=self.term().republished() => (),
                        _=sleep(delay) => (),
                    }
                } else {
                    tokio::select! {
                        _=self.term().republished() => (),
                        _=cache.wake.notified() => {
                            // Combine short bursts, including consecutive rewrap pages.
                            sleep(Span::from_millis(40)).await;
                            let current_admission = self.term().admission_generation();
                            let pool_epoch = self.driver().pool_epoch();
                            let urgent = {
                                let state = cache.state.read().expect("request snapshot");
                                state.pending.is_some()
                                    || !state.catalog_fresh(current_admission, pool_epoch)
                                    || state.view.as_ref().is_none_or(|v| {
                                        v.admission != current_admission
                                            || v.dirty_count() >= URGENT_DIRTY_KEYS
                                            || v.age.elapsed() >= v.refresh_at
                                    })
                            };
                            if !urgent
                                && let Some(at) = last_rebuild
                                && let Some(wait) = min_spacing.checked_sub(at.elapsed())
                                && !wait.is_zero()
                            {
                                tokio::select! {
                                    _=self.term().republished() => (),
                                    _=sleep(wait) => (),
                                }
                            }
                        }
                        _=sleep(delay) => (),
                    }
                }
            }
            if !self.term().serving() {
                delay = Span::from_millis(250);
                conflict_wait = false;
                continue;
            }
            let result = self.check_snapshot_inner().await;
            match result {
                Ok(outcome @ (RefreshOutcome::Clean | RefreshOutcome::Published)) => {
                    let first_success = last_success.is_none();
                    let now = Elapsed::now();
                    last_success = Some(now);
                    if outcome == RefreshOutcome::Published {
                        last_rebuild = Some(now);
                    }
                    deferrals = 0;
                    discards = 0;
                    conflict_wait = false;
                    let current_admission = self.term().admission_generation();
                    let pool_epoch = self.driver().pool_epoch();
                    let (age, revision_lag, dirty_keys, oldest_dirty_ms) = {
                        let state = cache.state.read().expect("request snapshot");
                        let age = state
                            .view
                            .as_ref()
                            .map(|v| v.age.elapsed())
                            .unwrap_or_default();
                        let until_view = state
                            .view
                            .as_ref()
                            .map(|v| v.refresh_at.saturating_sub(age))
                            .unwrap_or(interval);
                        let until_catalog = state
                            .last_catalog_verified
                            .map(|v| v.remaining(current_admission, pool_epoch))
                            .unwrap_or(Span::ZERO);
                        let until_full = until_view.min(until_catalog);
                        let dirty_keys = state.view.as_ref().map_or(0, View::dirty_count);
                        delay = if first_success {
                            initial_delay(interval)
                        } else {
                            interval
                        };
                        delay = delay.min(until_full);
                        if outcome == RefreshOutcome::Published && delay.is_zero() {
                            // A successful full load may already have consumed
                            // its refresh interval. Avoid back-to-back loads.
                            delay = min_spacing;
                            conflict_wait = true;
                        }
                        if dirty_keys > 0 {
                            delay = delay.min(min_spacing);
                        }
                        let revision_lag = state
                            .view
                            .as_ref()
                            .zip(state.latest)
                            .map(|(v, r)| r.number.saturating_sub(v.revision.number));
                        let oldest_dirty_ms = state
                            .view
                            .as_ref()
                            .and_then(|v| v.first_dirty_at)
                            .map(|at| at.elapsed().as_millis() as u64);
                        (age, revision_lag, dirty_keys, oldest_dirty_ms)
                    };
                    if failures > 0 {
                        tracing::info!(event = "broker_request_snapshot_recovered", failures);
                    }
                    let stats = cache.metrics.snapshot();
                    tracing::debug!(
                        event = "broker_request_snapshot_checked",
                        age_ms = age.as_millis() as u64,
                        revision_lag = ?revision_lag,
                        dirty_lookups = stats.dirty_lookups(),
                        dropped_usage = self.binding.touches.dropped(),
                        dirty_keys,
                        dirty_keys_high_water = stats.dirty_keys_high_water,
                        oldest_dirty_ms,
                        identity_hits = stats.identity_hits,
                        identity_recheck_hits = stats.identity_recheck_hits,
                        credential_hits = stats.credential_hits,
                        oauth_hits = stats.oauth_hits,
                        limit_hits = stats.limit_hits,
                        import_hits = stats.import_hits,
                        resource_hits = stats.resource_hits,
                        fallback_no_view = stats.fallback_no_view,
                        fallback_unknown_hash = stats.fallback_unknown_hash,
                        fallback_dirty_token = stats.fallback_dirty_token,
                        fallback_dirty_principal = stats.fallback_dirty_principal,
                        fallback_dirty_oauth = stats.fallback_dirty_oauth,
                        fallback_dirty_material = stats.fallback_dirty_material,
                        fallback_dirty_limit = stats.fallback_dirty_limit,
                        fallback_view_changed = stats.fallback_view_changed,
                        fallback_not_eligible = stats.fallback_not_eligible,
                        fallback_missing_resource = stats.fallback_missing_resource,
                        live_token_lookups = stats.live_token_lookups,
                        live_browser_session_lookups = stats.live_browser_session_lookups,
                        live_forwarded_identity_lookups = stats.live_forwarded_identity_lookups,
                        live_username_lookups = stats.live_username_lookups,
                        live_identity_revalidations = stats.live_identity_revalidations,
                        live_access_key_resolutions = stats.live_access_key_resolutions,
                        reload_attempts = stats.reload_attempts,
                        reload_published = stats.reload_published,
                        reload_published_carried = stats.reload_published_carried,
                        reload_fast_header = stats.reload_fast_header,
                        reload_incremental = stats.reload_incremental,
                        reload_adopted = stats.reload_adopted,
                        reload_adopt_discarded = stats.reload_adopt_discarded,
                        reload_discarded_epoch = stats.reload_discarded_epoch,
                        reload_discarded_other = stats.reload_discarded_other,
                        reload_failed = stats.reload_failed,
                        reload_cancelled = stats.reload_cancelled,
                        view_evictions_dirty_cap = stats.view_evictions_dirty_cap,
                        view_evictions_change_all = stats.view_evictions_change_all
                    );
                    failures = 0;
                }
                Ok(RefreshOutcome::Conflict(ConflictKind::Deferred)) => {
                    delay = conflict_delay(min_spacing, deferrals, ConflictKind::Deferred);
                    deferrals = deferrals.saturating_add(1);
                    conflict_wait = true;
                }
                Ok(RefreshOutcome::Conflict(ConflictKind::Discarded))
                    if let Some(wait) =
                        conflict_retry_delay(min_spacing, discards, ConflictKind::Discarded) =>
                {
                    delay = wait;
                    discards = discards.saturating_add(1);
                    conflict_wait = true;
                }
                Ok(RefreshOutcome::Conflict(ConflictKind::Discarded)) | Err(_) => {
                    conflict_wait = false;
                    delay = failure_delay(interval, failures);
                    failures = failures.saturating_add(1);
                    if failures.is_power_of_two() {
                        let (age, dirty_keys, oldest_dirty_ms) = {
                            let state = cache.state.read().expect("request snapshot");
                            let age = state.view.as_ref().map(|view| view.age.elapsed().as_secs());
                            let dirty_keys = state.view.as_ref().map_or(0, View::dirty_count);
                            let oldest_dirty_ms = state
                                .view
                                .as_ref()
                                .and_then(|v| v.first_dirty_at)
                                .map(|at| at.elapsed().as_millis() as u64);
                            (age, dirty_keys, oldest_dirty_ms)
                        };
                        let stats = cache.metrics.snapshot();
                        tracing::warn!(
                            event = "broker_request_snapshot_unavailable",
                            failures,
                            last_success_seconds = ?last_success.map(|at| at.elapsed().as_secs()),
                            last_full_read_seconds = ?age,
                            dirty_keys,
                            dirty_keys_high_water = stats.dirty_keys_high_water,
                            oldest_dirty_ms,
                            dirty_lookups = stats.dirty_lookups(),
                            reload_discarded_epoch = stats.reload_discarded_epoch,
                            reload_failed = stats.reload_failed,
                            reload_cancelled = stats.reload_cancelled
                        );
                    }
                }
            }
        }
    }

    #[cfg(test)]
    async fn check_snapshot(&self) -> Result<()> {
        self.check_snapshot_inner().await.map(|_| ())
    }

    async fn check_snapshot_inner(&self) -> Result<RefreshOutcome> {
        let cache = &self.binding.requests;
        let current_admission = self.term().admission_generation();
        let pool_epoch = self.driver().pool_epoch();
        let (needs_rebuild, pending, expected) = {
            let state = cache.state.read().expect("request snapshot");
            let current = state.view_current(current_admission, pool_epoch);
            (
                !current,
                state.pending.is_some(),
                state.latest.filter(|_| state.pending.is_none()),
            )
        };
        // A write that leaves the revision unchanged creates no cache
        // invalidation. Recover its receipt too if its caller has stopped.
        // Observe the receipt only after releasing the cache lock.
        if pending || self.binding.pending.needs_recovery() {
            // Resolve a canceled or uncertain commit even in the absence of
            // a subsequent business write. Acquiring the guard orders us
            // after the last possible commit of the previous transaction.
            self.begin(Class::Exclusive).await?.rollback().await?;
            let now_current = {
                let state = cache.state.read().expect("request snapshot");
                state.pending.is_none()
                    && state.view_current(
                        self.term().admission_generation(),
                        self.driver().pool_epoch(),
                    )
            };
            if now_current {
                return Ok(RefreshOutcome::Clean);
            }
            return self.refresh_request_snapshot_inner().await;
        }
        if !needs_rebuild {
            if let Some(expected) = expected {
                let started = Elapsed::now();
                let row = self.driver().poll_request_snapshot_revision().await?;
                let observed = Revision::decode(&row)?;
                if observed != expected {
                    cache.observe_poll(expected, observed);
                }
                self.observe_policy(
                    schema::PolicyVersions::decode(&row)?,
                    started,
                    current_admission,
                    pool_epoch,
                );
            }
            // Re-evaluate *after* the poll. A concurrent local edit, reload,
            // pool invalidation, catalog deadline or drift observation can
            // require a rebuild now.
            let (still_current, now_pending) = {
                let state = cache.state.read().expect("request snapshot");
                let current = state.view_current(
                    self.term().admission_generation(),
                    self.driver().pool_epoch(),
                );
                (current, state.pending.is_some())
            };
            if still_current {
                return Ok(RefreshOutcome::Clean);
            }
            if now_pending {
                self.begin(Class::Exclusive).await?.rollback().await?;
                let now_current = {
                    let state = cache.state.read().expect("request snapshot");
                    state.pending.is_none()
                        && state.view_current(
                            self.term().admission_generation(),
                            self.driver().pool_epoch(),
                        )
                };
                if now_current {
                    return Ok(RefreshOutcome::Clean);
                }
            }
        }
        self.refresh_request_snapshot_inner().await
    }
}

impl Cache {
    /// Process the header revision read at the start of an owner snapshot load
    /// before row streaming begins, so a subsequent projection failure or
    /// cancellation can never conceal observed external drift.
    ///
    /// Returns an updated `PublicationToken` when the current load remains
    /// otherwise eligible so a successful load can publish cleanly without a
    /// spurious self-discard.
    fn observe_header(&self, observed: Revision, token: PublicationToken) -> HeaderObservation {
        let mut state = self.state.write().expect("request snapshot");
        let Some(latest) = state.latest else {
            return HeaderObservation {
                updated_token: None,
                allow_incremental: false,
            };
        };
        if !is_unexplained_revision(&state, observed, token) {
            return HeaderObservation {
                updated_token: None,
                allow_incremental: state.hard_epoch == token.hard_epoch,
            };
        }
        let can_advance_token = state.pending.is_none()
            && state.preparing_material == 0
            && state.epoch == token.epoch
            && state.narrow_seq == token.narrow_seq
            && state.hard_epoch == token.hard_epoch;
        self.fence_unknown_oauth(state.latest, observed);
        if can_advance_token
            || observed.number > latest.number
            || (observed.number == latest.number && observed.tag != latest.tag)
        {
            state.latest = Some(observed);
        }
        state.epoch += 1;
        state.bump_hard_epoch();
        let previous = state.view.take();
        if previous.is_some() {
            self.metrics.view_evicted_change_all();
        }
        let updated = can_advance_token.then_some(PublicationToken {
            epoch: state.epoch,
            hard_epoch: state.hard_epoch,
            narrow_seq: state.narrow_seq,
            start_latest: state.latest,
        });
        drop(state);
        drop(previous);
        tracing::info!(
            event = "broker_request_snapshot_changed",
            previous = latest.number,
            observed = observed.number
        );
        HeaderObservation {
            updated_token: updated,
            allow_incremental: false,
        }
    }

    pub(in crate::managed_store) fn expected_revision(&self) -> Option<Revision> {
        self.state.read().expect("request snapshot").latest
    }

    // A policy read can beat a delayed preload. Evict unexplained older data
    // before giving this read any credit, while respecting the local journal.
    pub(in crate::managed_store) fn reconcile_revision(
        &self,
        expected: Option<Revision>,
        observed: Revision,
    ) {
        if let Some(previous) = expected.or_else(|| self.expected_revision())
            && previous != observed
            && (expected.is_some() || previous.number <= observed.number)
            && self.observe_poll(previous, observed)
        {
            self.wake.notify_one();
        }
    }

    // A poll can sample an intermediate revision while ordered local
    // commits advance latest again. Each writer already checked the
    // preceding revision and invalidated the affected keys. Conversely,
    // an epoch change alone (e.g. a rollback) cannot explain drift.
    fn observe_poll(&self, expected: Revision, observed: Revision) -> bool {
        let mut state = self.state.write().expect("request snapshot");
        if state.latest.is_some_and(|latest| {
            latest == observed || (latest != expected && latest.number >= observed.number)
        }) || state
            .pending
            .is_some_and(|(_, revision, _)| revision == observed)
        {
            return false;
        }
        self.fence_unknown_oauth(state.latest, observed);
        state.latest = Some(observed);
        state.epoch += 1;
        state.bump_hard_epoch();
        let previous = state.view.take();
        if previous.is_some() {
            self.metrics.view_evicted_change_all();
        }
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

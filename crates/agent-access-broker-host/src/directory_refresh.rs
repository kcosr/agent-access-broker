//! The directory timer refreshes Microsoft-linked accounts on the serving generation.
use crate::microsoft_directory::Endpoint;
use crate::state::{MicrosoftOidcProviderRuntime, ReloadableState, RuntimeSnapshot};
use agent_access_core::microsoft_oidc::directory::{DirectoryError, User};
use agent_access_core::{
    AuditRecord, ManagedStore, ManagedStoreError, MappingRead, MicrosoftDirectoryAccount,
    MicrosoftDirectoryAccountChange, SourceContext, new_broker_request_id,
};
use agent_access_provider::{Decision, ResourceScopes};
use chrono::{SecondsFormat, Utc};
use futures_util::{StreamExt, stream};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{
    Arc, Mutex, Weak,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;
use tokio::{sync::Notify, task::JoinHandle, time::Instant};
use tokio_util::sync::CancellationToken;
use tracing::{Instrument, instrument::WithSubscriber};

#[derive(Default)]
pub(crate) struct DirectoryWorker {
    task: Mutex<Option<JoinHandle<()>>>,
    stop: CancellationToken,
    wake: Arc<Notify>,
    restart: AtomicBool,
    #[cfg(test)]
    pub(crate) pass_finished: Notify,
    #[cfg(test)]
    calendar: Mutex<Option<(Instant, Option<Duration>)>>,
    #[cfg(test)]
    waiting: Notify,
    sequence: Mutex<(u64, i64)>,
}

fn provider(snapshot: &RuntimeSnapshot) -> Option<&Arc<MicrosoftOidcProviderRuntime>> {
    if snapshot
        .runtime
        .managed_store()?
        .microsoft_directory_enabled()
    {
        snapshot.microsoft_oidc.as_ref()
    } else {
        None
    }
}

impl DirectoryWorker {
    fn now(&self) -> Instant {
        #[cfg(test)]
        if let Some((now, _)) = *self.calendar.lock().unwrap() {
            return now;
        }
        Instant::now()
    }

    // Control only this timer. Advancing Tokio's clock by an hour would
    // also expire the real PostgreSQL owner's lease and pending network I/O.
    #[cfg(test)]
    pub(crate) fn pause_timer(&self) {
        *self.calendar.lock().unwrap() = Some((Instant::now(), None));
    }

    #[cfg(test)]
    pub(crate) async fn advance_timer(&self, expected_delay: Duration, advance: Duration) {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let waiting = self.waiting.notified();
                {
                    let mut calendar = self.calendar.lock().unwrap();
                    let (now, pending) = calendar.as_mut().expect("directory timer not paused");
                    if let Some(delay) = pending.take() {
                        assert_eq!(delay, expected_delay);
                        *now += advance;
                        self.wake.notify_one();
                        return;
                    }
                }
                waiting.await;
            }
        })
        .await
        .expect("directory timer did not wait for its next pass");
    }

    // Seed from the database before issuing the generation's first ticket.
    pub(crate) async fn next_sequence(
        &self,
        store: &ManagedStore,
        generation: u64,
    ) -> Result<i64, ManagedStoreError> {
        // Never suspend with the process cursor locked. Another refresh
        // may finish seeding this generation while storage is being read.
        let needs_seed = self.sequence.lock().unwrap().0 != generation;
        let floor = if needs_seed {
            Some(store.directory_sequence_max().await?)
        } else {
            None
        };
        let mut cursor = self.sequence.lock().unwrap();
        if generation < cursor.0 {
            return Err(ManagedStoreError::VersionConflict);
        }
        if let Some(floor) = floor {
            cursor.1 = cursor.1.max(floor);
            cursor.0 = generation;
        }
        cursor.1 = cursor.1.checked_add(1).ok_or_else(|| {
            ManagedStoreError::Unavailable("Microsoft directory sequence exhausted".into())
        })?;
        Ok(cursor.1)
    }

    pub(crate) fn start(&self, state: &Arc<ReloadableState>) {
        *self.task.lock().unwrap() = Some(tokio::spawn(
            run(Arc::downgrade(state), self.wake.clone(), self.stop.clone())
                .with_current_subscriber(),
        ));
    }
    pub(crate) fn reloaded(&self, old: &RuntimeSnapshot, new: &RuntimeSnapshot) {
        if provider(old).map(|p| p.provider_generation())
            != provider(new).map(|p| p.provider_generation())
        {
            self.restart.store(true, Ordering::Release);
        }
        self.wake.notify_one();
    }
    pub(crate) fn stop(&self) {
        self.stop.cancel();
    }
    pub(crate) async fn shutdown(&self, timeout: Duration) -> bool {
        self.stop();
        let Some(mut task) = self.task.lock().unwrap().take() else {
            return true;
        };
        match tokio::time::timeout(timeout, &mut task).await {
            Ok(result) => result.is_ok(),
            Err(_) => {
                task.abort();
                false
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RefreshOutcome {
    Normal,
    MicrosoftUnavailable,
    SnapshotChanged,
}

async fn run(state: Weak<ReloadableState>, wake: Arc<Notify>, stop: CancellationToken) {
    let mut last = None;
    loop {
        let Some(active) = state.upgrade() else {
            return;
        };
        let snapshot = active.current();
        if active
            .directory_refresh
            .restart
            .swap(false, Ordering::AcqRel)
        {
            last = None;
        }
        let idle = if let Some(p) = provider(&snapshot) {
            let interval = Duration::from_secs(p.config().directory_refresh_interval_seconds());
            let now = active.directory_refresh.now();
            let due = last.map_or(now, |(at, outcome)| {
                if outcome == RefreshOutcome::MicrosoftUnavailable {
                    at + interval.min(Duration::from_secs(300))
                } else {
                    at + interval
                }
            });
            if due <= now {
                let outcome = tokio::select! {
                    () = stop.cancelled() => return,
                    outcome = snapshot.worker_pass(refresh_accounts(&active, snapshot.clone())) => outcome.unwrap_or(RefreshOutcome::SnapshotChanged),
                };
                last = match outcome {
                    RefreshOutcome::SnapshotChanged
                        if !Arc::ptr_eq(&active.current(), &snapshot) =>
                    {
                        None
                    }
                    RefreshOutcome::MicrosoftUnavailable => {
                        Some((active.directory_refresh.now(), outcome))
                    }
                    _ => Some((now, outcome)),
                };
                #[cfg(test)]
                active.directory_refresh.pass_finished.notify_one();
                continue;
            }
            #[cfg(test)]
            if let Some((clock, pending)) =
                active.directory_refresh.calendar.lock().unwrap().as_mut()
                && *clock == now
            {
                *pending = Some(due - now);
                active.directory_refresh.waiting.notify_one();
            }
            due - now
        } else {
            last = None;
            Duration::from_secs(60)
        };
        drop(snapshot);
        drop(active);
        tokio::select! {
            () = stop.cancelled() => return,
            () = wake.notified() => {},
            () = tokio::time::sleep(idle) => {}
        }
    }
}

pub(crate) struct MappingPass {
    reads: Vec<MappingRead>,
    token_failed: bool,
}

impl MappingPass {
    pub(crate) fn audit_target(&self, group: &str) -> serde_json::Value {
        let failures = self.reads.iter().filter_map(|read| {
            read.result
                .as_ref()
                .err()
                .map(|error| json!({"bindingId":read.binding_id,"code":error.reason().as_str()}))
        });
        json!({"group":group,"mappingsRead":self.reads.len(),"mappingsFailed":failures.clone().count(),
               "failures":failures.take(10).collect::<Vec<_>>()})
    }
}

/// Sample each start under the sign-in mutation fence, then release it before Graph I/O.
pub(crate) async fn read_mappings(
    state: &Arc<ReloadableState>,
    snapshot: &Arc<RuntimeSnapshot>,
    group: Option<String>,
    only_binding: Option<String>,
) -> Result<MappingPass, ManagedStoreError> {
    let provider = provider(snapshot).ok_or(ManagedStoreError::OidcProviderUnavailable)?;
    // An interactive group refresh reports every active mapping it was asked to
    // read. Only the tenant-wide timer stops on an application-token failure.
    let timer = group.is_none();
    let mappings = snapshot
        .managed_store_call(move |store| async move {
            if let Some(id) = group.as_ref() {
                store.group(id).await?;
            }
            store.directory_mappings(group.as_deref(), true).await
        })
        .await?;
    let mut reads = Vec::new();
    let mut token_failed = false;
    for mapping in mappings
        .into_iter()
        .filter(|m| only_binding.as_ref().is_none_or(|id| id == &m.binding_id))
    {
        let serving = state.clone();
        let clock = provider.clock_arc();
        let generation = snapshot.generation;
        let binding_id = mapping.binding_id.clone();
        let ticket = state
            .token_store_call_from_snapshot(snapshot.clone(), move |runtime| async move {
                let store = runtime
                    .managed_store()
                    .ok_or(ManagedStoreError::VersionConflict)?;
                match store.external_group_binding(&binding_id).await {
                    Ok(binding) if binding.status == "active" => (),
                    Ok(_) | Err(ManagedStoreError::ExternalGroupBindingNotFound) => {
                        return Ok(None);
                    }
                    Err(error) => return Err(error),
                }
                Ok(Some((
                    serving
                        .directory_refresh
                        .next_sequence(store, generation)
                        .await?,
                    clock.now().to_rfc3339_opts(SecondsFormat::Secs, true),
                )))
            })
            .await?;
        let Some((sequence, started)) = ticket else {
            continue;
        };
        let result = match provider.group_members(&mapping.external_group_id).await {
            Ok((group, users)) => Ok((group.name(), users)),
            Err(error) => {
                token_failed |= error.endpoint == Endpoint::Token;
                tracing::warn!(event="microsoft_directory_refresh_failed",bindingId=%mapping.binding_id,
                    reasonCode=error.kind.reason().as_str(),httpStatus=error.status,"Could not refresh Microsoft group");
                Err(error.kind)
            }
        };
        reads.push(MappingRead {
            binding_id: mapping.binding_id,
            sequence,
            started,
            result,
        });
        if timer && token_failed {
            break;
        }
    }
    Ok(MappingPass {
        reads,
        token_failed,
    })
}

impl MappingPass {
    /// Preserve every contradictory observation, including duplicates across pages of one list.
    fn disputes(&self) -> BTreeMap<String, Option<bool>> {
        let mut enabled = BTreeMap::new();
        let mut disputed = BTreeMap::new();
        for user in self
            .reads
            .iter()
            .filter_map(|r| r.result.as_ref().ok())
            .flat_map(|(_, users)| users)
        {
            if enabled
                .insert(&user.id, user.account_enabled)
                .is_some_and(|previous| previous != user.account_enabled)
            {
                disputed.insert(user.id.clone(), None);
            }
        }
        disputed
    }
}

#[derive(Default)]
enum ListedAccount {
    #[default]
    Missing,
    Profile(User),
    ConflictingProfile {
        disabled: bool,
    },
}

// Only the timer needs profiles. Ignore superseded lists, and always use a
// direct read for blocked accounts and contradictory enabled states.
fn listed_accounts(
    accepted: Vec<Vec<User>>,
    accounts: &[MicrosoftDirectoryAccount],
    disputed: &BTreeSet<String>,
) -> BTreeMap<String, ListedAccount> {
    if accepted.is_empty() {
        return BTreeMap::new();
    }
    let mut covered: BTreeMap<_, _> = accounts
        .iter()
        .filter(|a| !a.blocked && !disputed.contains(&a.object_id))
        .map(|a| (a.object_id.clone(), ListedAccount::Missing))
        .collect();
    for user in accepted.into_iter().flatten() {
        if let Some(entry) = covered.get_mut(&user.id) {
            match entry {
                ListedAccount::Missing => *entry = ListedAccount::Profile(user),
                ListedAccount::Profile(prior) if *prior != user => {
                    *entry = ListedAccount::ConflictingProfile {
                        disabled: !user.account_enabled,
                    };
                }
                _ => {}
            }
        }
    }
    covered
}

/// The same owner holds the commit and the audit if its HTTP or timer waiter goes away.
pub(crate) async fn apply_mappings(
    state: &Arc<ReloadableState>,
    snapshot: &Arc<RuntimeSnapshot>,
    pass: MappingPass,
    actor: String,
) -> Result<(), ManagedStoreError> {
    let disputed = pass.disputes();
    let result = commit_mappings(state, snapshot, pass, disputed, actor)
        .await
        .map(drop);
    state
        .current()
        .warn_if_no_active_administrator("refresh")
        .await;
    result
}
async fn commit_mappings(
    state: &Arc<ReloadableState>,
    snapshot: &Arc<RuntimeSnapshot>,
    pass: MappingPass,
    disputed: BTreeMap<String, Option<bool>>,
    actor: String,
) -> Result<Vec<Vec<User>>, ManagedStoreError> {
    let provider = provider(snapshot).ok_or(ManagedStoreError::OidcProviderUnavailable)?;
    let generation = provider.provider_generation();
    let clock = provider.clock_arc();
    let state = state.clone();
    let snapshot = snapshot.clone();
    let lease = state.application_owners.register();
    crate::state::spawn_with_permit(
        async move {
            let _lease = lease;
            let (applied, reads) = state
                .token_store_call_from_snapshot(snapshot.clone(), move |runtime| async move {
                    let applied = runtime
                        .managed_store()
                        .ok_or(ManagedStoreError::VersionConflict)?
                        .apply_mapping_results(
                            generation,
                            &pass.reads,
                            &disputed,
                            &clock.now().to_rfc3339_opts(SecondsFormat::Secs, true),
                        )
                        .await?;
                    Ok((applied, pass.reads))
                })
                .await?;
            let mut reads: BTreeMap<_, _> = reads
                .into_iter()
                .map(|r| (r.binding_id, r.result))
                .collect();
            let mut accepted = Vec::new();
            for (binding, change) in applied {
                if let Some(change) = change {
                    audit_directory(
                        &snapshot,
                        &actor,
                        "microsoft_directory.members_updated",
                        json!(change),
                        new_broker_request_id(),
                    )
                    .await;
                }
                if let Some(Ok((_, users))) = reads.remove(&binding) {
                    accepted.push(users);
                }
            }
            Ok(accepted)
        }
        .in_current_span()
        .with_current_subscriber(),
    )
    .await
    .map_err(|error| ManagedStoreError::Unavailable(error.to_string()))?
}

pub(crate) async fn refresh_accounts(
    state: &Arc<ReloadableState>,
    snapshot: Arc<RuntimeSnapshot>,
) -> RefreshOutcome {
    let outcome = refresh_accounts_inner(state, &snapshot).await;
    if outcome != RefreshOutcome::SnapshotChanged {
        state
            .current()
            .warn_if_no_active_administrator("refresh")
            .await;
    }
    outcome
}

async fn refresh_accounts_inner(
    state: &Arc<ReloadableState>,
    snapshot: &Arc<RuntimeSnapshot>,
) -> RefreshOutcome {
    let Some(provider) = provider(snapshot) else {
        return RefreshOutcome::Normal;
    };
    let generation = provider.provider_generation();
    let clock = provider.clock_arc();
    let (start, accounts) = match state
        .token_store_call_from_snapshot(snapshot.clone(), move |runtime| async move {
            let start = clock.now().to_rfc3339_opts(SecondsFormat::Secs, true);
            let accounts = runtime
                .managed_store()
                .ok_or(ManagedStoreError::VersionConflict)?
                .microsoft_directory_accounts(generation, &start)
                .await?;
            Ok((start, accounts))
        })
        .await
    {
        Ok(pass) => pass,
        Err(ManagedStoreError::OidcProviderUnavailable | ManagedStoreError::VersionConflict) => {
            return RefreshOutcome::SnapshotChanged;
        }
        Err(error) => {
            tracing::warn!(
                event = "microsoft_directory_refresh_failed",
                reasonCode = error.reason_code().as_str(),
                "Could not list Microsoft accounts"
            );
            return RefreshOutcome::Normal;
        }
    };
    let pass = match read_mappings(state, snapshot, None, None).await {
        Ok(pass) => pass,
        Err(ManagedStoreError::VersionConflict | ManagedStoreError::OidcProviderUnavailable) => {
            return RefreshOutcome::SnapshotChanged;
        }
        Err(error) => {
            tracing::warn!(
                event = "microsoft_directory_refresh_failed",
                reasonCode = error.reason_code().as_str(),
                "Could not read mappings"
            );
            return RefreshOutcome::Normal;
        }
    };
    let no_mappings = pass.reads.is_empty();
    let any_mapping_succeeded = pass.reads.iter().any(|read| read.result.is_ok());
    let all_mappings_unavailable = !no_mappings
        && pass
            .reads
            .iter()
            .all(|read| matches!(read.result, Err(DirectoryError::Unavailable)));
    let outcome = |token_failed| {
        if !any_mapping_succeeded && (token_failed || all_mappings_unavailable) {
            RefreshOutcome::MicrosoftUnavailable
        } else {
            RefreshOutcome::Normal
        }
    };
    let mut token_failed = pass.token_failed;
    let mut account_read_refused = false;
    let mut disputed = pass.disputes();
    let mut decisions = BTreeMap::new();
    for account in &accounts {
        if token_failed || account_read_refused {
            break;
        }
        if let Some(enabled) = disputed.get_mut(&account.object_id) {
            let answer = provider.directory_user(&account.object_id).await;
            match &answer {
                Ok(user) => *enabled = Some(user.account_enabled),
                Err(failure)
                    if failure.kind == DirectoryError::NotFound
                        && failure.endpoint == Endpoint::Graph =>
                {
                    *enabled = Some(false)
                }
                Err(failure) => {
                    token_failed = failure.endpoint == Endpoint::Token;
                    account_read_refused = failure.graph_access_refused();
                }
            }
            decisions.insert(account.object_id.clone(), answer);
        }
    }
    let disputed_ids: BTreeSet<_> = disputed.keys().cloned().collect();
    let accepted = match commit_mappings(
        state,
        snapshot,
        pass,
        disputed,
        "system:microsoft-directory".into(),
    )
    .await
    {
        Ok(accepted) => accepted,
        Err(ManagedStoreError::VersionConflict | ManagedStoreError::OidcProviderUnavailable) => {
            return RefreshOutcome::SnapshotChanged;
        }
        Err(error) => {
            tracing::warn!(
                event = "microsoft_directory_refresh_failed",
                reasonCode = error.reason_code().as_str(),
                "Could not apply mappings"
            );
            return outcome(token_failed);
        }
    };
    let mut covered = listed_accounts(accepted, &accounts, &disputed_ids);
    // Check just before starting each request, including futures already buffered.
    // Completed member lists and by-ID answers can still be applied after a refusal.
    let allow_by_id = AtomicBool::new(!token_failed && !account_read_refused);
    let reads = stream::iter(accounts)
        .map(|account| {
            let listed = covered.remove(&account.object_id).unwrap_or_default();
            let decision = decisions.remove(&account.object_id);
            let disputed = disputed_ids.contains(&account.object_id);
            let allow_by_id = &allow_by_id;
            async move {
                let lookup = match decision {
                    None if !matches!(listed, ListedAccount::Profile(_))
                        && !disputed
                        && allow_by_id.load(Ordering::Relaxed) =>
                    {
                        provider
                            .buffered_directory_user(&account.object_id, allow_by_id)
                            .await
                    }
                    other => other,
                };
                (account, listed, lookup)
            }
        })
        .buffer_unordered(4);
    tokio::pin!(reads);
    let mut account_answered = false;
    let mut account_unavailable = false;
    while let Some((account, listed, lookup)) = reads.next().await {
        if !Arc::ptr_eq(&state.current(), snapshot) {
            return RefreshOutcome::SnapshotChanged;
        }
        let (user, by_id) = match lookup {
            Some(Ok(user)) => (Some(user), true),
            Some(Err(failure))
                if failure.kind == DirectoryError::NotFound
                    && failure.endpoint == Endpoint::Graph =>
            {
                (None, true)
            }
            other => {
                if let Some(Err(failure)) = other {
                    tracing::warn!(event="microsoft_directory_account_read_failed",principalId=%account.principal_id,
                        reasonCode=failure.kind.reason().as_str(),httpStatus=failure.status,"Could not read Microsoft account");
                    account_unavailable |= failure.kind == DirectoryError::Unavailable;
                    token_failed |= failure.endpoint == Endpoint::Token;
                    if token_failed || failure.graph_access_refused() {
                        allow_by_id.store(false, Ordering::Relaxed);
                    }
                }
                match listed {
                    ListedAccount::Profile(user) => (Some(user), false),
                    // All accepted lists agree on the disable. Leave disputed
                    // profile fields untouched until an individual read succeeds.
                    ListedAccount::ConflictingProfile { disabled: true } => (None, false),
                    _ => continue,
                }
            }
        };
        account_answered = true;
        if !account.changed(user.as_ref()) {
            continue;
        }
        if state.application_owners.is_shutting_down() {
            return RefreshOutcome::Normal;
        }
        let lease = state.application_owners.register();
        let state = state.clone();
        let snapshot = snapshot.clone();
        let start = start.clone();
        let principal_id = account.principal_id.clone();
        let owner = crate::state::spawn_with_permit(
            async move {
                let _lease = lease;
                apply_and_audit(&state, &snapshot, generation, account, user, start, by_id).await
            }
            .in_current_span()
            .with_current_subscriber(),
        );
        match owner.await {
            Ok(Ok(())) => (),
            Ok(Err(
                ManagedStoreError::VersionConflict | ManagedStoreError::OidcProviderUnavailable,
            )) => return RefreshOutcome::SnapshotChanged,
            Ok(Err(error)) => tracing::warn!(
                event = "microsoft_directory_refresh_failed",
                principalId=%principal_id, reasonCode = error.reason_code().as_str(),
                "Could not apply account changes"
            ),
            Err(error) => tracing::error!(%error, "Microsoft directory account owner failed"),
        }
    }
    if no_mappings {
        if account_unavailable && !account_answered {
            RefreshOutcome::MicrosoftUnavailable
        } else {
            RefreshOutcome::Normal
        }
    } else {
        outcome(token_failed)
    }
}

async fn apply_and_audit(
    state: &Arc<ReloadableState>,
    snapshot: &Arc<RuntimeSnapshot>,
    generation: u64,
    account: MicrosoftDirectoryAccount,
    user: Option<User>,
    start: String,
    by_id: bool,
) -> Result<(), ManagedStoreError> {
    let principal_id = account.principal_id.clone();
    let change = state
        .token_store_call_from_snapshot(snapshot.clone(), move |runtime| async move {
            runtime
                .managed_store()
                .ok_or(ManagedStoreError::VersionConflict)?
                .apply_microsoft_directory_account(
                    generation,
                    &account,
                    user.as_ref(),
                    &start,
                    by_id,
                )
                .await
        })
        .await?;
    if let Some(change) = change {
        audit_change(snapshot, &principal_id, change).await;
    }
    Ok(())
}

async fn audit_change(
    snapshot: &RuntimeSnapshot,
    id: &str,
    change: MicrosoftDirectoryAccountChange,
) {
    let request_id = new_broker_request_id();
    let mut details = json!(change);
    details["principalId"] = json!(id);
    if change.no_active_administrator {
        details["recovery"] = json!("Management bootstrap");
        tracing::warn!(event="microsoft_directory_no_active_administrator", principalId=id,
            brokerRequestId=%request_id, "Microsoft blocked the last active administrator. See Management bootstrap in the operator guide.");
    }
    audit_directory(
        snapshot,
        "system:microsoft-directory",
        "microsoft_directory.account_updated",
        details,
        request_id,
    )
    .await;
}

async fn audit_directory(
    snapshot: &RuntimeSnapshot,
    actor: &str,
    action: &str,
    details: serde_json::Value,
    request_id: String,
) {
    let record = AuditRecord {
        timestamp: Utc::now().to_rfc3339(),
        agent_request_id: request_id.clone(),
        broker_request_id: request_id.clone(),
        config_generation: Some(snapshot.generation),
        policy_generation: Some(snapshot.runtime.policy_generation()),
        principal: actor.into(),
        principal_subject: None,
        groups: vec![],
        caller_id: None,
        service: "broker".into(),
        action: action.into(),
        resource_scopes: ResourceScopes::new(),
        required_actions: vec![],
        matched_grant: None,
        search_authorization: None,
        credential_mode: Some(None),
        credential_connection: None,
        decision: Decision::Allow,
        reason_code: None,
        upstream_status: None,
        upstream_duration_ms: None,
        object_ids: None,
        identity_source: None,
        execution_context: None,
        audit_inputs: vec![],
        source: SourceContext {
            listener: "microsoft_directory".into(),
            remote: "process".into(),
            proxy_chain: vec![],
            agent_request_id_generated: Some(true),
        },
        provider_audit: Some(json!({"microsoftDirectory":details})),
    };
    if let Err(error) = snapshot.runtime.append_audit_record(&record).await {
        tracing::error!(event="microsoft_directory_audit_failed", action, brokerRequestId=%request_id,
            change=%details, %error, "Microsoft directory account change committed and the audit write failed");
    }
}

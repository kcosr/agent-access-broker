//! The directory timer refreshes Microsoft-linked accounts on the serving generation.
use crate::microsoft_directory::Endpoint;
use crate::state::{MicrosoftOidcProviderRuntime, ReloadableState, RuntimeSnapshot};
use agent_access_core::microsoft_oidc::directory::{DirectoryError, User};
use agent_access_core::{
    AuditRecord, ManagedStoreError, MicrosoftDirectoryAccount, MicrosoftDirectoryAccountChange,
    SourceContext, new_broker_request_id,
};
use agent_access_provider::{Decision, ResourceScopes};
use chrono::{SecondsFormat, Utc};
use futures_util::{StreamExt, stream};
use serde_json::json;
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
        if tokio::time::timeout(timeout, &mut task).await.is_err() {
            task.abort();
            return false;
        }
        true
    }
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
            let now = Instant::now();
            let due = last.map_or(now, |start: Instant| start + interval);
            if due <= now {
                last = Some(now);
                tokio::select! {
                    () = stop.cancelled() => return,
                    completed = refresh_accounts(&active, snapshot.clone()) => {
                        if !completed && !Arc::ptr_eq(&active.current(), &snapshot) { last = None; }
                    }
                }
                continue;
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

// False asks the timer to repeat on a superseding snapshot.
pub(crate) async fn refresh_accounts(
    state: &Arc<ReloadableState>,
    snapshot: Arc<RuntimeSnapshot>,
) -> bool {
    let Some(provider) = provider(&snapshot) else {
        return true;
    };
    let generation = provider.provider_generation();
    let clock = provider.clock_arc();
    let (start, accounts) = match state
        .token_store_call_from_snapshot(snapshot.clone(), move |runtime| {
            let start = clock.now().to_rfc3339_opts(SecondsFormat::Secs, true);
            let accounts = runtime
                .managed_store()
                .ok_or(ManagedStoreError::VersionConflict)?
                .microsoft_directory_accounts(generation, &start)?;
            Ok((start, accounts))
        })
        .await
    {
        Ok(pass) => pass,
        Err(ManagedStoreError::OidcProviderUnavailable | ManagedStoreError::VersionConflict) => {
            return false;
        }
        Err(error) => {
            tracing::warn!(
                event = "microsoft_directory_refresh_failed",
                reasonCode = error.reason_code().as_str(),
                "Could not list Microsoft accounts"
            );
            return true;
        }
    };
    let reads = stream::iter(accounts)
        .map(|account| async move {
            let result = provider.directory_user(&account.object_id).await;
            (account, result)
        })
        .buffer_unordered(4);
    tokio::pin!(reads);
    while let Some((account, read)) = reads.next().await {
        if !Arc::ptr_eq(&state.current(), &snapshot) {
            return false;
        }
        let user = match read {
            Ok(user) => Some(user),
            Err(failure)
                if failure.kind == DirectoryError::NotFound
                    && failure.endpoint == Endpoint::Graph =>
            {
                None
            }
            Err(failure) => {
                tracing::warn!(event="microsoft_directory_account_read_failed",principalId=%account.principal_id,
                    reasonCode=failure.kind.reason().as_str(),httpStatus=failure.status,"Could not read Microsoft account");
                if failure.endpoint == Endpoint::Token {
                    break;
                }
                continue;
            }
        };
        if !account.changed(user.as_ref()) {
            continue;
        }
        if state.application_owners.is_shutting_down() {
            return true;
        }
        let lease = state.application_owners.register();
        let state = state.clone();
        let snapshot = snapshot.clone();
        let start = start.clone();
        let principal_id = account.principal_id.clone();
        let owner = tokio::spawn(
            async move {
                let _lease = lease;
                apply_and_audit(&state, &snapshot, generation, account, user, start).await
            }
            .in_current_span()
            .with_current_subscriber(),
        );
        match owner.await {
            Ok(Ok(())) => (),
            Ok(Err(
                ManagedStoreError::VersionConflict | ManagedStoreError::OidcProviderUnavailable,
            )) => return false,
            Ok(Err(error)) => tracing::warn!(
                event = "microsoft_directory_refresh_failed",
                principalId=%principal_id, reasonCode = error.reason_code().as_str(),
                "Could not apply account changes"
            ),
            Err(error) => tracing::error!(%error, "Microsoft directory account owner failed"),
        }
    }
    true
}

async fn apply_and_audit(
    state: &Arc<ReloadableState>,
    snapshot: &Arc<RuntimeSnapshot>,
    generation: u64,
    account: MicrosoftDirectoryAccount,
    user: Option<User>,
    start: String,
) -> Result<(), ManagedStoreError> {
    let principal_id = account.principal_id.clone();
    let change = state
        .token_store_call_from_snapshot(snapshot.clone(), move |runtime| {
            runtime
                .managed_store()
                .ok_or(ManagedStoreError::VersionConflict)?
                .apply_microsoft_directory_account(generation, &account, user.as_ref(), &start)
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
    let record = AuditRecord {
        timestamp: Utc::now().to_rfc3339(),
        agent_request_id: request_id.clone(),
        broker_request_id: request_id.clone(),
        config_generation: Some(snapshot.generation),
        policy_generation: Some(snapshot.runtime.policy_generation()),
        principal: "system:microsoft-directory".into(),
        principal_subject: None,
        groups: vec![],
        caller_id: None,
        service: "broker".into(),
        action: "microsoft_directory.account_updated".into(),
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
        tracing::error!(event="microsoft_directory_account_audit_failed", brokerRequestId=%request_id,
            change=%details, %error, "Microsoft directory account change committed and the audit write failed");
    }
}

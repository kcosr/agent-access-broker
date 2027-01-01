//! An OAuth connection's access lent to one invocation as a delegated
//! credential.
use super::{OAuthBinding, OAuthError, OAuthLease, OAuthManager};
use crate::postgresql::ownership::Elapsed;
use agent_access_provider::host::{HostPort, delegated_credential, port_failure};
use agent_access_provider::{
    DelegatedAccess, DelegatedBindingId, DelegatedCredential, DelegatedLease, ProviderError,
    ReasonCode, UpstreamRetryAfter, upstream_retry_hint,
};
use async_trait::async_trait;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::{Instant, timeout_at};

type RejectionResult = Option<Result<(), OAuthError>>;

struct Rejection {
    // Preserve the outcome for the request that saw the 401 and all of
    // its peers. Only a new acquisition can initiate another write.
    original: watch::Receiver<RejectionResult>,
    settlement: Mutex<Option<watch::Receiver<RejectionResult>>>,
}

impl Rejection {
    /// Wait for the original write even when a fresh acquisition arrived
    /// before its outcome. Preserve its own reply for the original waiter.
    /// Confirmed retirement can also be a refusal (e.g. disconnected).
    async fn settlement(
        &self,
        version: &AccessVersion,
        fresh: bool,
    ) -> (
        Option<watch::Sender<RejectionResult>>,
        watch::Receiver<RejectionResult>,
    ) {
        let mut original = self.original.clone();
        // Sender cancellation also ends an attempt without proving success.
        let _ = original.wait_for(Option::is_some).await;

        let mut current = self.settlement.lock().expect("OAuth rejection");
        let latest = current.as_ref().unwrap_or(&original);
        // Sample retirement after observing completion. Registration of a
        // new attempt and selection of the existing one are one decision.
        let pending = latest.borrow().is_none() && latest.has_changed().is_ok();
        if pending || !fresh || !version.unconfirmed_at(super::now()) {
            return (None, latest.clone());
        }
        let (tx, rx) = watch::channel(None);
        *current = Some(rx.clone());
        (Some(tx), rx)
    }

    async fn wait(mut rx: watch::Receiver<RejectionResult>) -> Result<(), OAuthError> {
        let result = rx
            .wait_for(Option::is_some)
            .await
            .map_err(|_| OAuthError::CommitUnknown)?
            .clone();
        result.ok_or(OAuthError::CommitUnknown)?
    }
}

/// Shared by every invocation holding the same access version in this
/// term. A reported 401 closes it immediately, even before its database
/// write starts. Slot changes invalidate earlier checks across an await.
#[derive(Default)]
pub(crate) struct AccessVersion {
    rejection: OnceLock<Rejection>,
    unconfirmed_until: AtomicI64,
    revision: AtomicU64,
}

impl AccessVersion {
    #[cfg(test)]
    pub(crate) fn revision_for_test(&self) -> u64 {
        self.revision.load(Ordering::Acquire)
    }

    pub(crate) fn unconfirmed_at(&self, now: i64) -> bool {
        self.unconfirmed_until.load(Ordering::Acquire) > now
    }

    pub(super) fn rejected(&self) -> bool {
        self.rejection.get().is_some()
    }

    /// One durable rejection per version. A concurrent invoker may join the
    /// write before refreshing. A sender dropped without a result is never
    /// treated as success.
    pub(crate) fn reject(&self, expires_at: i64) -> Option<watch::Sender<RejectionResult>> {
        let mut writer = None;
        self.rejection.get_or_init(|| {
            let (tx, rx) = watch::channel(None);
            self.unconfirmed_until.store(expires_at, Ordering::Release);
            writer = Some(tx);
            Rejection {
                original: rx,
                settlement: Mutex::default(),
            }
        });
        writer
    }

    async fn rejection_result(&self) -> Result<(), OAuthError> {
        let rejection = self.rejection.get().expect("rejected access");
        Rejection::wait(rejection.original.clone()).await
    }

    pub(crate) fn changing(&self) {
        self.revision.fetch_add(1, Ordering::AcqRel);
    }
}

/// One physical presentation. Retain no bearer or refresh material.
#[derive(Clone)]
pub(crate) struct DispatchAccess {
    current: Arc<AccessVersion>,
    revision: u64,
    service: String,
    expires_at: i64,
    age: Elapsed,
    remaining: Duration,
}

impl DispatchAccess {
    pub(crate) fn check(&self) -> Result<(), ProviderError> {
        if self.current.rejected()
            || self.current.revision.load(Ordering::Acquire) != self.revision
            || self.age.elapsed() >= self.remaining
        {
            return Err(oauth_provider_error(&self.service, OAuthError::Stale));
        }
        OAuthManager::check_access_time(&self.service, self.expires_at())
    }

    pub(crate) fn expires_at(&self) -> i64 {
        self.expires_at
    }
}

/// Holds the manager of the runtime generation that acquired it, so a lease
/// taken before a reload is judged by the configuration it was issued under.
pub(crate) struct ManagedOAuthLease {
    manager: OAuthManager,
    /// The invoked service, named when its connection's refresh is throttled.
    service: String,
    state: Arc<Mutex<LeaseState>>,
    /// Fixed at acquisition; replacement access must belong to it.
    binding: DelegatedBindingId,
    recovered: AtomicBool,
}

struct LeaseState {
    version: Arc<AccessVersion>,
    current: OAuthLease,
    /// A pending or unconfirmed rejection prevents revalidation or recovery
    /// through another clone. Never infer success from a dropped waiter.
    rejection: Option<OAuthError>,
    revision: u64,
}

impl ManagedOAuthLease {
    /// Acquires the owner's access to `service` through `binding`,
    /// refreshing it when due.
    pub(crate) async fn acquire(
        manager: OAuthManager,
        service: String,
        owner: String,
        binding: OAuthBinding,
    ) -> Result<DelegatedCredential, ProviderError> {
        let lease = manager
            .acquire(&owner, &binding)
            .await
            .map_err(|error| oauth_provider_error(&service, error))?;
        Self::from_selected(manager, service, lease).await
    }

    /// A concurrent 401 can retire the version between selection and this
    /// final check. Join its refresh once under the original connection pin,
    /// just as a lease already lent to the invocation would do.
    pub(super) async fn from_selected(
        manager: OAuthManager,
        service: String,
        lease: OAuthLease,
    ) -> Result<DelegatedCredential, ProviderError> {
        let selected = Arc::new(Self::new(manager, service, lease)?);
        selected.revalidate().await?;
        Ok(delegated_credential(selected))
    }

    pub(super) fn new(
        manager: OAuthManager,
        service: String,
        lease: OAuthLease,
    ) -> Result<Self, ProviderError> {
        let version = manager
            .version(&lease)
            .map_err(|error| oauth_provider_error(&service, error))?;
        Ok(Self {
            manager,
            binding: delegated_binding_identity(&service, &lease),
            service,
            state: Arc::new(Mutex::new(LeaseState {
                version,
                current: lease,
                rejection: None,
                revision: 0,
            })),
            recovered: AtomicBool::new(false),
        })
    }

    fn snapshot(&self) -> Result<(OAuthLease, u64), ProviderError> {
        let state = self.state.lock().expect("OAuth lease");
        if let Some(error) = &state.rejection {
            return Err(self.error(error.clone()));
        }
        Ok((state.current.clone(), state.revision))
    }

    /// Check again after any asynchronous validation. A 401 may have
    /// invalidated this version while the database read was in progress.
    fn unchanged(
        &self,
        revision: u64,
    ) -> Result<std::sync::MutexGuard<'_, LeaseState>, ProviderError> {
        let state = self.state.lock().expect("OAuth lease");
        if let Some(error) = &state.rejection {
            return Err(self.error(error.clone()));
        }
        if state.revision != revision {
            return Err(self.error(OAuthError::Stale));
        }
        Ok(state)
    }

    fn install(&self, revision: u64, lease: OAuthLease) -> Result<(), ProviderError> {
        let mut state = self.unchanged(revision)?;
        if delegated_binding_identity(&self.service, &lease) != self.binding
            || state.current.connection.subject != lease.connection.subject
        {
            return Err(self.error(OAuthError::Stale));
        }
        let version = self
            .manager
            .version(&lease)
            .map_err(|error| self.error(error))?;
        if version.rejected() {
            return Err(self.error(OAuthError::Stale));
        }
        state.version = version;
        state.current = lease;
        state.revision += 1;
        Ok(())
    }

    pub(super) async fn finish_validation(
        &self,
        current: &OAuthLease,
        revision: u64,
        validation: Result<(), OAuthError>,
    ) -> Result<(), ProviderError> {
        // A peer can mark the shared access after our read returned Ok.
        // Check this lease's own rejection and revision under the same lock.
        let peer = self.unchanged(revision)?.version.rejected();
        match validation {
            Ok(()) if !peer => return Ok(()),
            Ok(()) | Err(OAuthError::Stale) => {}
            Err(error) => return Err(self.error(error)),
        }
        if peer {
            self.manager
                .join_rejection(current, false)
                .await
                .map_err(|error| self.error(error))?;
            drop(self.unchanged(revision)?);
        }
        let next = self
            .manager
            .reacquire_pinned(current, false)
            .await
            .map_err(|error| self.error(error))?;
        self.manager
            .validate_lease(&next)
            .await
            .map_err(|error| self.error(error))?;
        self.install(revision, next)
    }

    fn error(&self, error: OAuthError) -> ProviderError {
        oauth_provider_error(&self.service, error)
    }
}

/// Domain-separated SHA-256 over the length-delimited binding fields of a
/// lease: service, owner, registration, permission profile, configuration
/// fingerprint, slot generation and connection. Token contents, access
/// version and expiry, refresh material and the account subject are excluded,
/// so routine refresh keeps the identity while new consent, replacement and
/// reconnecting change it.
pub(crate) fn delegated_binding_identity(service: &str, lease: &OAuthLease) -> DelegatedBindingId {
    delegated_binding_identity_parts(
        service,
        &lease.owner,
        &lease.binding,
        &lease.config_fingerprint,
        &lease.connection.generation,
        &lease.connection.id,
    )
}

fn delegated_binding_identity_parts(
    service: &str,
    owner: &str,
    binding: &OAuthBinding,
    config_fingerprint: &str,
    generation: &str,
    connection_id: &str,
) -> DelegatedBindingId {
    const DOMAIN: &[u8] = b"agent-access-broker/delegated-binding/v1";
    let mut digest = Sha256::new();
    for field in [
        DOMAIN,
        service.as_bytes(),
        owner.as_bytes(),
        binding.registration.as_bytes(),
        binding.permission_profile.as_bytes(),
        config_fingerprint.as_bytes(),
        generation.as_bytes(),
        connection_id.as_bytes(),
    ] {
        digest.update((field.len() as u64).to_be_bytes());
        digest.update(field);
    }
    agent_access_provider::host::delegated_binding_id(digest.finalize().into())
}

#[async_trait]
impl DelegatedLease for ManagedOAuthLease {
    fn binding_identity(&self) -> DelegatedBindingId {
        self.binding
    }

    async fn mark_rejected(&self, version: &str) -> Result<(), ProviderError> {
        let (lease, rejected, writer) = {
            let mut state = self.state.lock().expect("OAuth lease");
            if state.current.access_version() != version {
                return Ok(());
            }
            if let Some(error) = &state.rejection {
                return Err(self.error(error.clone()));
            }
            state.revision += 1;
            state.current.verified_scopes = Arc::default();
            let writer = state.version.reject(state.current.expires_at());
            state.rejection = Some(OAuthError::CommitUnknown);
            (state.current.clone(), state.version.clone(), writer)
        };
        // Register before the first await. The host deadline bounds this
        // caller's wait. The owner has its own bounded storage budget and
        // keeps the same admission until it records the exact outcome.
        let deadline = Instant::now() + Duration::from_secs(10);
        let wait = agent_access_provider::current_provider_finalization()
            .and_then(|context| context.deadline())
            .map_or(deadline, |host| deadline.min(host));
        let manager = self.manager.clone();
        let state = self.state.clone();
        let task = self
            .manager
            .own(async move {
                let result = if let Some(writer) = writer {
                    let result = manager.record_rejection(&lease, &rejected, deadline).await;
                    writer.send_replace(Some(result.clone()));
                    result
                } else {
                    rejected.rejection_result().await
                };
                let mut state = state.lock().expect("OAuth lease");
                state.rejection = result.as_ref().err().cloned();
                result
            })
            .map_err(|error| {
                self.state.lock().expect("OAuth lease").rejection = Some(error.clone());
                self.error(error)
            })?;
        timeout_at(wait, task)
            .await
            .map_err(|_| self.error(OAuthError::CommitUnknown))?
            .map_err(|_| self.error(OAuthError::CommitUnknown))?
            .map_err(|error| self.error(error))
    }

    fn access(&self) -> DelegatedAccess {
        let lease = {
            let state = self.state.lock().expect("OAuth lease");
            let mut lease = state.current.clone();
            // A peer can reject the shared version without changing this lease.
            if state.rejection.is_some() || state.version.rejected() {
                lease.verified_scopes = Arc::default();
            }
            lease
        };
        let access = DelegatedAccess::new(
            lease.token,
            lease.target,
            lease.audience,
            lease.access_version,
            lease.expires_at,
        )
        .with_verified_scopes(lease.verified_scopes);
        match lease.connection.subject {
            Some(subject) => access.with_subject_id(subject),
            None => access,
        }
    }

    /// A stale lease (expired, superseded, or its connection changed) is
    /// acquired once more; the manager decides whether the connection can
    /// still issue access.
    async fn revalidate(&self) -> Result<(), ProviderError> {
        let (current, revision) = self.snapshot()?;
        let validation = self.manager.validate_lease(&current).await;
        self.finish_validation(&current, revision, validation).await
    }

    async fn recover_after_unauthorized(&self) -> Result<DelegatedAccess, ProviderError> {
        let (rejected, revision) = self.snapshot()?;
        if self.recovered.swap(true, Ordering::SeqCst) {
            return Err(port_failure(
                HostPort::DelegatedLease,
                ProviderError::deny(
                    ReasonCode::CredentialInvalid,
                    "delegated credential was already recovered for this invocation",
                ),
            ));
        }
        let lease = self
            .manager
            .reacquire_pinned(&rejected, true)
            .await
            .map_err(|error| self.error(error))?;
        self.manager
            .validate_lease(&lease)
            .await
            .map_err(|error| self.error(error))?;
        self.install(revision, lease)?;
        Ok(self.access())
    }
}

impl OAuthManager {
    pub(super) fn version(&self, lease: &OAuthLease) -> Result<Arc<AccessVersion>, OAuthError> {
        self.inner.store.oauth_access_version(
            &lease.owner,
            &lease.binding.registration,
            &lease.access_version,
        )
    }

    pub(super) fn ensure_not_rejected(&self, lease: &OAuthLease) -> Result<(), OAuthError> {
        self.ensure_version_not_rejected(
            &lease.owner,
            &lease.binding.registration,
            &lease.access_version,
        )
    }

    pub(super) fn ensure_version_not_rejected(
        &self,
        owner: &str,
        registration: &str,
        access_version: &str,
    ) -> Result<(), OAuthError> {
        let version = self
            .inner
            .store
            .oauth_access_version(owner, registration, access_version)?;
        if version.rejected() {
            if version.unconfirmed_at(super::now()) {
                return Err(OAuthError::CommitUnknown);
            }
            return Err(OAuthError::Stale);
        }
        Ok(())
    }

    /// Wait only while selecting or revalidating access, when the caller
    /// can still build a new presentation. A sealed request always fails
    /// immediately on a rejected version.
    pub(super) async fn join_rejection(
        &self,
        lease: &OAuthLease,
        fresh: bool,
    ) -> Result<bool, OAuthError> {
        let version = self.version(lease)?;
        let Some(rejection) = version.rejection.get() else {
            return Ok(false);
        };
        let (writer, rx) = rejection.settlement(&version, fresh).await;
        if let Some(writer) = writer {
            // The owner settles only this rejection. The caller must
            // still be present to request a refresh after confirmation.
            let manager = self.clone();
            let lease = lease.clone();
            let rejected = version.clone();
            let deadline = Instant::now() + Duration::from_secs(10);
            drop(
                self.own(async move {
                    let result = manager.record_rejection(&lease, &rejected, deadline).await;
                    writer.send_replace(Some(result));
                    Ok(())
                })
                .map_err(|_| OAuthError::CommitUnknown)?,
            );
        }
        let result = Rejection::wait(rx).await;
        if version.unconfirmed_at(super::now()) {
            return Err(OAuthError::CommitUnknown);
        }
        result.map(|()| true)
    }

    /// Check the version attached when this physical request was built.
    /// Unlike provider revalidation this may never refresh or follow a
    /// successor: even a same-account refresh leaves old headers stale.
    pub(crate) async fn check_dispatch_access(
        &self,
        owner: &str,
        service: &str,
        binding: &OAuthBinding,
        credential: &DelegatedCredential,
        presented: &str,
    ) -> Result<DispatchAccess, ProviderError> {
        let check = async {
            self.active()?;
            let (_, profile) = self.profile(binding)?;
            let access = credential.access();
            if access.version() != presented || access.expires_at() <= super::now() {
                return Err(OAuthError::Stale);
            }
            drop(access);
            let current =
                self.inner
                    .store
                    .oauth_access_version(owner, &binding.registration, presented)?;
            let revision = current.revision.load(Ordering::Acquire);
            let (slot, observed_at) = self
                .read_metadata_for_access(owner, binding, super::AccessRead::Dispatch)
                .await?;
            let age = Elapsed::now();
            self.active()?;
            let connection = slot.connection.as_ref().ok_or(OAuthError::Stale)?;
            let entry = connection
                .access
                .get(&binding.permission_profile)
                .ok_or(OAuthError::Stale)?;
            let held = credential.access();
            if held.version() != presented
                || entry.version != presented
                || held.expires_at() != entry.expires_at
                || held.target() != profile.target
                || held.audience() != profile.audience
                || credential.binding_identity()
                    != delegated_binding_identity_parts(
                        service,
                        owner,
                        binding,
                        &slot.config_fingerprint,
                        &slot.generation,
                        &connection.id,
                    )
            {
                return Err(OAuthError::Stale);
            }
            self.validate_selected_metadata(
                owner,
                binding,
                &slot.generation,
                &slot.config_fingerprint,
                &connection.id,
                held.subject_id(),
                &entry.version,
                entry.expires_at,
                &slot,
                observed_at.timestamp().max(super::now()),
            )?;
            let expiry =
                chrono::DateTime::from_timestamp(entry.expires_at, 0).ok_or(OAuthError::Stale)?;
            let remaining = (expiry - observed_at)
                .to_std()
                .map_err(|_| OAuthError::Stale)?;
            Ok(DispatchAccess {
                current,
                revision,
                service: service.to_owned(),
                expires_at: entry.expires_at,
                age,
                remaining,
            })
        };
        let access = check
            .await
            .map_err(|error| oauth_provider_error(service, error))?;
        access.check()?;
        Ok(access)
    }

    /// Streams already have the exact expiration from the validated
    /// presentation. Checking it must not copy a bearer for each chunk.
    pub(crate) fn check_access_time(service: &str, expires_at: i64) -> Result<(), ProviderError> {
        if expires_at <= super::now() {
            return Err(oauth_provider_error(service, OAuthError::Stale));
        }
        Ok(())
    }

    async fn record_rejection(
        &self,
        lease: &OAuthLease,
        rejected: &AccessVersion,
        deadline: Instant,
    ) -> Result<(), OAuthError> {
        let result = timeout_at(deadline, self.mark_access_rejected(lease))
            .await
            .unwrap_or(Err(OAuthError::CommitUnknown));
        // A late 401 can arrive after disconnect, replacement or
        // principal disablement. Stale can also mean this manager
        // was retired while the grant survived. Only forget an
        // unconfirmed marker on proof that the generation ended.
        // Keep the original refusal even if that read fails.
        let retired = match result {
            Ok(()) => true,
            Err(OAuthError::Stale | OAuthError::Principal) if self.active().is_ok() => {
                let ended = self.inner.store.oauth_generation_ended(
                    &lease.owner,
                    &lease.binding.registration,
                    &lease.connection.generation,
                );
                matches!(timeout_at(deadline, ended).await, Ok(Ok(true)))
            }
            _ => false,
        };
        if retired {
            // In-flight holders still retain their rejection marker.
            rejected.unconfirmed_until.store(0, Ordering::Release);
        }
        result
    }

    /// A late 401 must not revoke a newer connection, family, or access entry.
    pub(super) async fn mark_access_rejected(&self, lease: &OAuthLease) -> Result<(), OAuthError> {
        self.active()?;
        let registration = &lease.binding.registration;
        let r = self.registration(registration)?;
        self.inner
            .store
            .oauth_update(
                &self.inner.ring,
                &lease.owner,
                registration,
                &r.fingerprint,
                async |_, current| {
                    let mut slot = current.ok_or(OAuthError::Stale)?;
                    let connection = slot.connection.as_mut().ok_or(OAuthError::Stale)?;
                    if slot.config_fingerprint != lease.config_fingerprint
                        || !lease.connection.matches(&slot.generation, connection)
                    {
                        return Err(OAuthError::Stale);
                    }
                    let entries = &mut connection.family.access;
                    if entries
                        .get(&lease.binding.permission_profile)
                        .is_none_or(|entry| entry.version != lease.access_version)
                    {
                        // Another caller already retired this entry. Do not
                        // rewrite a newer grant, even with identical contents.
                        return Ok((None, ()));
                    }
                    entries.remove(&lease.binding.permission_profile);
                    if connection.family.refresh_token.is_none() && entries.is_empty() {
                        connection.status = super::OAuthConnectionStatus::ReconnectRequired;
                    }
                    Ok((Some(slot), ()))
                },
            )
            .await
    }
}

/// The delegated-lease port's failure for `error`: providers pass it on with
/// its decision and reason unchanged.
fn oauth_provider_error(service: &str, error: OAuthError) -> ProviderError {
    port_failure(HostPort::DelegatedLease, oauth_failure(service, error))
}

fn oauth_failure(service: &str, error: OAuthError) -> ProviderError {
    match error {
        OAuthError::Storage => {
            ProviderError::error(ReasonCode::ManagedStoreUnavailable, error.code())
        }
        OAuthError::CommitUnknown => {
            ProviderError::error(ReasonCode::ManagedStoreOutcomeUnknown, error.code())
        }
        OAuthError::StorageInvalid => {
            ProviderError::error(ReasonCode::OperationFailed, error.code())
        }
        OAuthError::BeforeSend | OAuthError::Provider => {
            ProviderError::error(ReasonCode::UpstreamConnectionFailed, error.code())
        }
        OAuthError::RequestRejected | OAuthError::InvalidResponse => {
            ProviderError::error(ReasonCode::UpstreamProtocolFailed, error.code())
        }
        // Only the authorization server throttling refresh is a rate limit.
        OAuthError::RetryLater(seconds) => {
            oauth_refresh_rate_limited(service, Some(UpstreamRetryAfter::after_seconds(seconds)))
        }
        OAuthError::Throttled => oauth_refresh_rate_limited(service, None),
        // A cooldown after any other failure reports that failure's class,
        // with the time refresh resumes.
        OAuthError::RefreshPaused { seconds, failure } => oauth_refresh_paused(
            service,
            UpstreamRetryAfter::after_seconds(seconds),
            *failure,
        ),
        OAuthError::RefreshBusy => {
            ProviderError::error(ReasonCode::ConcurrencyLimited, error.code())
        }
        OAuthError::ConsentPending => {
            ProviderError::deny(ReasonCode::VersionConflict, error.code())
        }
        _ => ProviderError::deny(ReasonCode::CredentialInvalid, error.code()),
    }
}

fn oauth_refresh_paused(
    service: &str,
    retry_after: UpstreamRetryAfter,
    failure: OAuthError,
) -> ProviderError {
    let code = failure.code();
    let mut error = oauth_provider_error(service, failure);
    error.message = format!(
        "{service} OAuth token refresh is paused after a failed attempt ({code}). {}",
        upstream_retry_hint(Some(&retry_after))
    );
    error.with_result(json!({
        "retryAfterSeconds": retry_after.seconds(),
        "retryAt": retry_after.retry_at(),
    }))
}

fn oauth_refresh_rate_limited(
    service: &str,
    retry_after: Option<UpstreamRetryAfter>,
) -> ProviderError {
    ProviderError::error(
        ReasonCode::UpstreamRateLimited,
        format!(
            "{service} OAuth token refresh is rate limited. {}",
            upstream_retry_hint(retry_after.as_ref())
        ),
    )
    .with_upstream_rate_limit(service, retry_after)
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_access_provider::Decision;

    /// Lease failures pass through providers as the port's own, fixed
    /// outcome, within the port's allowlist.
    fn assert_delegated_lease_failure(error: &ProviderError) {
        let reason = error.reason_code();
        assert_eq!(
            reason.host_port(),
            Some(HostPort::DelegatedLease),
            "{error:?}"
        );
        assert_eq!(reason.fixed_decision(), Some(error.decision()), "{error:?}");
        assert!(
            HostPort::DelegatedLease.permits(&error.decision(), reason.standard().unwrap()),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn a_dropped_rejection_writer_never_signals_success_or_reopens_the_version() {
        let access = AccessVersion::default();
        let expiry = super::super::now() + 600;
        let writer = access.reject(expiry).unwrap();
        let waiter = access.rejection_result();
        tokio::pin!(waiter);
        assert!(futures_util::poll!(&mut waiter).is_pending());
        assert!(access.reject(expiry).is_none());
        drop(writer);
        assert_eq!(waiter.await, Err(OAuthError::CommitUnknown));
        assert_eq!(
            access.rejection_result().await,
            Err(OAuthError::CommitUnknown)
        );
        assert!(access.unconfirmed_at(expiry - 1));
        assert!(access.rejected());
    }

    #[test]
    fn storage_failures_never_report_a_rejected_credential() {
        for (failure, expected, status) in [
            (
                OAuthError::Storage,
                ReasonCode::ManagedStoreUnavailable,
                503,
            ),
            (
                OAuthError::CommitUnknown,
                ReasonCode::ManagedStoreOutcomeUnknown,
                503,
            ),
            (OAuthError::StorageInvalid, ReasonCode::OperationFailed, 500),
        ] {
            let code = failure.code();
            let error = oauth_provider_error("service", failure);
            assert_eq!(error.decision(), Decision::Error);
            assert_eq!(error.reason_code(), expected);
            assert_eq!(error.reason_code().http_status(), status);
            assert_eq!(error.message, code);
            assert_delegated_lease_failure(&error);
        }
    }

    #[test]
    fn refresh_busy_stays_a_host_concurrency_limit() {
        let busy = oauth_provider_error("gmail", OAuthError::RefreshBusy);
        assert_eq!(busy.decision(), Decision::Error);
        assert_eq!(busy.reason_code(), ReasonCode::ConcurrencyLimited);
        assert_eq!(busy.reason_code().http_status(), 429);
        assert!(!ReasonCode::ConcurrencyLimited.is_provider_emittable());
        assert_delegated_lease_failure(&busy);
    }

    #[test]
    fn oauth_recovery_states_have_distinct_invocation_errors() {
        for (error, decision, reason) in [
            (
                OAuthError::BeforeSend,
                Decision::Error,
                ReasonCode::UpstreamConnectionFailed,
            ),
            (
                OAuthError::RequestRejected,
                Decision::Error,
                ReasonCode::UpstreamProtocolFailed,
            ),
            (
                OAuthError::RefreshBusy,
                Decision::Error,
                ReasonCode::ConcurrencyLimited,
            ),
            (
                OAuthError::ConsentPending,
                Decision::Deny,
                ReasonCode::VersionConflict,
            ),
            (
                OAuthError::ReconnectRequired,
                Decision::Deny,
                ReasonCode::CredentialInvalid,
            ),
            (
                OAuthError::RefreshUncertain,
                Decision::Deny,
                ReasonCode::CredentialInvalid,
            ),
        ] {
            let code = error.code();
            let mapped = oauth_provider_error("gmail", error);
            assert_eq!(mapped.decision(), decision);
            assert_eq!(mapped.reason_code(), reason);
            assert_eq!(mapped.message, code);
            assert_delegated_lease_failure(&mapped);
        }
    }

    #[test]
    fn refresh_paused_after_a_failure_reports_the_failure_class_and_the_wait() {
        for (failure, decision, reason) in [
            (
                OAuthError::Provider,
                Decision::Error,
                ReasonCode::UpstreamConnectionFailed,
            ),
            (
                OAuthError::BeforeSend,
                Decision::Error,
                ReasonCode::UpstreamConnectionFailed,
            ),
            (
                OAuthError::InvalidResponse,
                Decision::Error,
                ReasonCode::UpstreamProtocolFailed,
            ),
            (
                OAuthError::RequestRejected,
                Decision::Error,
                ReasonCode::UpstreamProtocolFailed,
            ),
            (
                OAuthError::Permission,
                Decision::Deny,
                ReasonCode::CredentialInvalid,
            ),
        ] {
            let code = failure.code();
            let paused = OAuthError::RefreshPaused {
                seconds: 12,
                failure: Box::new(failure),
            };
            assert_eq!(paused.code(), code);
            let mapped = oauth_provider_error("gmail", paused);
            assert_eq!(mapped.decision(), decision);
            assert_eq!(mapped.reason_code(), reason);
            assert_delegated_lease_failure(&mapped);
            assert_ne!(mapped.reason_code(), ReasonCode::UpstreamRateLimited);
            let result = mapped.result.as_deref().unwrap();
            assert_eq!(result["retryAfterSeconds"], 12);
            let retry_at = result["retryAt"].as_str().unwrap();
            assert_eq!(
                result,
                &serde_json::json!({"retryAfterSeconds": 12, "retryAt": retry_at})
            );
            assert_eq!(
                mapped.message,
                format!(
                    "gmail OAuth token refresh is paused after a failed attempt ({code}). Retry after 12s (at {retry_at})."
                )
            );
        }
    }

    #[test]
    fn throttled_refresh_is_an_upstream_rate_limit_with_the_known_wait() {
        let before = chrono::Utc::now();
        let mapped = oauth_provider_error("gmail", OAuthError::RetryLater(30));
        assert_eq!(mapped.decision(), Decision::Error);
        assert_eq!(mapped.reason_code(), ReasonCode::UpstreamRateLimited);
        assert_delegated_lease_failure(&mapped);
        let result = mapped.result.as_deref().unwrap();
        assert_eq!(result["limitScope"], "upstream");
        assert_eq!(result["service"], "gmail");
        assert_eq!(result["retryAfterSeconds"], 30);
        let retry_at = chrono::DateTime::parse_from_rfc3339(result["retryAt"].as_str().unwrap())
            .unwrap()
            .with_timezone(&chrono::Utc);
        assert!(retry_at >= before + chrono::TimeDelta::seconds(30));
        assert!(retry_at <= chrono::Utc::now() + chrono::TimeDelta::seconds(31));
        assert!(result.get("retrySafe").is_none());
        assert!(result.get("executionState").is_none());
        assert_eq!(
            mapped.message,
            format!(
                "gmail OAuth token refresh is rate limited. Retry after 30s (at {}).",
                result["retryAt"].as_str().unwrap()
            )
        );

        let throttled = oauth_provider_error("gmail", OAuthError::Throttled);
        assert_eq!(throttled.reason_code(), ReasonCode::UpstreamRateLimited);
        assert_eq!(
            throttled.message,
            "gmail OAuth token refresh is rate limited. Retry later."
        );
        assert_eq!(
            throttled.result.as_deref(),
            Some(&serde_json::json!({"limitScope": "upstream", "service": "gmail"}))
        );
    }
}

#[cfg(test)]
mod dispatch_tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn access_expiry_retains_the_elapsed_cutoff_when_wall_time_is_behind() {
        let guard = DispatchAccess {
            current: Arc::default(),
            revision: 0,
            service: "example".into(),
            expires_at: super::super::now() + 3_600,
            age: Elapsed::now(),
            remaining: Duration::from_secs(5),
        };
        guard.check().unwrap();
        tokio::time::advance(Duration::from_secs(5)).await;
        assert!(guard.check().is_err());
    }
}

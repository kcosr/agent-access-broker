//! Adjudicate a consuming refresh against the *current* slot. A worker can
//! end a family only because the saved attempt itself expired. The presence
//! of a return never shortens that wait or authorizes an installation.

use std::time::Duration;
use tokio::sync::{Semaphore, SemaphorePermit};
use tokio::time::Instant;
use tokio_util::{sync::CancellationToken, task::TaskTracker};

use super::{
    OAuthConnectionStatus, OAuthError, RefreshReplay, ResolvedRegistration, SlotState, revocation,
};
use crate::postgresql::{
    driver::{Driver, Outcome},
    late_return::{self, Deposit, DepositStatus, Identity, Permit, Successor},
};

impl From<late_return::Error> for OAuthError {
    fn from(error: late_return::Error) -> Self {
        match error {
            late_return::Error::Driver(error) => Self::from(error),
            late_return::Error::Invalid => Self::StorageInvalid,
            late_return::Error::Stale => Self::Stale,
            late_return::Error::Crypto(error) => Self::from(error),
        }
    }
}

/// Cap retained successful replies across reloads, including while storage
/// is unavailable. A protected 132 KiB envelope per flight needs at most
/// 8.25 MiB here. No provider token is spent before this reservation.
static RETURNS: Semaphore = Semaphore::const_new(64);

/// Process lifetime only. A return can outlive its authorizing request and
/// term. A task receives sealed bytes, a pool handle and the capacity permit.
#[derive(Default)]
pub(crate) struct ReturnTasks {
    tracker: std::sync::Mutex<TaskTracker>,
    stop: CancellationToken,
}

impl Drop for ReturnTasks {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

impl ReturnTasks {
    /// No request-local context or term can be inherited by this task. It
    /// holds the same capacity reservation made before the provider call.
    pub(crate) fn submit(
        &self,
        driver: Driver,
        sealed: Deposit,
        capacity: SemaphorePermit<'static>,
    ) -> Option<tokio::task::JoinHandle<bool>> {
        let tracker = self.tracker.lock().expect("OAuth returns");
        if tracker.is_closed() {
            return None;
        }
        let stop = self.stop.clone();
        Some(tracker.spawn(async move {
            let _capacity = capacity;
            let id = sealed.attempt_id();
            let outcome = tokio::select! {
                biased;
                () = stop.cancelled() => return false,
                result = deposit(&driver, &sealed) => result,
            };
            match outcome {
                Ok(true) => {
                    revocation::wake();
                    true
                }
                Ok(false) => {
                    tracing::warn!(target:"agent_access_core::oauth",event="oauth_return_unconfirmed",attempt_id=%id);
                    false
                }
                Err(error) => {
                    tracing::warn!(target:"agent_access_core::oauth",event="oauth_return_unconfirmed",attempt_id=%id,outcome=error.code());
                    false
                }
            }
        }))
    }

    pub(crate) async fn drain(&self, budget: Duration) -> usize {
        let tracker = {
            let tracker = self.tracker.lock().expect("OAuth returns");
            tracker.close();
            tracker.clone()
        };
        if tokio::time::timeout(budget, tracker.wait()).await.is_ok() {
            return 0;
        }
        let outstanding = tracker.len();
        self.stop.cancel();
        outstanding
    }
}

pub(super) fn reserve(
    registration: &ResolvedRegistration,
) -> Result<Option<SemaphorePermit<'static>>, OAuthError> {
    if registration.dialect.supports_revocation()
        && registration.dialect.refresh_replay(&registration.config) == RefreshReplay::Consuming
    {
        Ok(Some(
            RETURNS.try_acquire().map_err(|_| OAuthError::RefreshBusy)?,
        ))
    } else {
        Ok(None)
    }
}

/// The former owner can return only the sealed bytes for this attempt.
/// Acknowledgement loss can be retried using these same bytes. Returning
/// false means no new receipt was confirmed and grants no further rights.
async fn deposit(driver: &Driver, sealed: &Deposit) -> Result<bool, OAuthError> {
    let deadline = sealed.retry_until;
    let mut delay = Duration::from_millis(50);
    while Instant::now() < deadline {
        match sealed.submit(driver, deadline).await {
            Ok(DepositStatus::Accepted) => return Ok(true),
            Ok(DepositStatus::Refused) => return Ok(false),
            Ok(DepositStatus::Busy) => {}
            Err(late_return::Error::Driver(error))
                if matches!(
                    error.outcome(),
                    Outcome::Unavailable | Outcome::Unknown | Outcome::NotApplied
                ) => {}
            Err(error) => return Err(error.into()),
        }
        let jitter = Duration::from_millis(u64::from(rand::random::<u8>()));
        tokio::time::sleep_until((Instant::now() + delay + jitter).min(deadline)).await;
        delay = (delay * 2).min(Duration::from_secs(5));
    }
    Ok(false)
}

/// A same-term install readback never grants authority to replay the
/// request. Only an unresolved error can still require an encrypted return.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InstallState {
    Installed,
    Retired,
    Revoking,
    AlreadyReturned,
    Expired,
    Inconsistent,
}

/// A stale callback cannot change this decision. Only the current owner can
/// act on it, in the transaction that read both the permit and the slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Position {
    /// The active grant has both intended versions. Never revoke its tokens.
    Installed,
    /// A different grant, no grant, or a closed connection without material.
    /// A matching historical revocation is still required to accept a result.
    Ended,
    /// The exact attempt is within its deadline or still runs in this owner.
    Waiting,
    /// The exact attempt expired with no local flight. The current owner must
    /// retain the predecessor for revocation before clearing it.
    Expired,
}

pub(crate) fn position(
    identity: &Identity,
    slot: Option<&SlotState>,
    now: i64,
    live: bool,
) -> Result<Position, OAuthError> {
    let b = &identity.binding;
    let Some((slot, connection)) = slot.and_then(|slot| {
        slot.connection
            .as_ref()
            .map(|connection| (slot, connection))
    }) else {
        return Ok(Position::Ended);
    };
    let family = &connection.family;
    let same_family = slot.generation == b.slot_generation
        && slot.config_fingerprint == b.fingerprint
        && connection.id == b.connection_id
        && family.id == b.family_id;
    let material = identity.successor_material_version.to_string();
    let access = identity.successor_access_version.to_string();
    let same_material = family.material_version == material;
    let same_entry = family
        .access
        .get(&b.profile)
        .is_some_and(|e| e.version == access);
    if same_family && same_material && same_entry && family.attempt.is_none() {
        return Ok(Position::Installed);
    }
    // A partial match is not evidence of rollback. This covers a new
    // attempt or revalidation already changing an installed successor.
    if same_material || family.access.values().any(|e| e.version == access) {
        return Err(OAuthError::StorageInvalid);
    }
    let attempt = identity.attempt_id.to_string();
    if !same_family {
        if family.id == b.family_id || family.attempt.as_ref().is_some_and(|a| a.id == attempt) {
            return Err(OAuthError::StorageInvalid);
        }
        return Ok(Position::Ended);
    }
    if family.material_version != b.material_version {
        return Err(OAuthError::StorageInvalid);
    }
    let Some(saved) = family.attempt.as_ref() else {
        return if connection.status == OAuthConnectionStatus::ReconnectRequired
            && family.refresh_token.is_none()
            && family.access.is_empty()
        {
            Ok(Position::Ended)
        } else {
            Err(OAuthError::StorageInvalid)
        };
    };
    if connection.status != OAuthConnectionStatus::Ready
        || saved.id != attempt
        || saved.material_version != b.material_version
        || saved.expires_at != identity.attempt_until()
    {
        return Err(OAuthError::StorageInvalid);
    }
    if live || saved.expires_at > now {
        Ok(Position::Waiting)
    } else {
        Ok(Position::Expired)
    }
}

/// The owner must observe Position::Expired. Authorized offline key
/// retirement may additionally end the exact unexpired attempt. The caller
/// atomically keeps this family and writes the cleared slot.
pub(crate) fn end_uncertain(
    slot: &mut SlotState,
    now: i64,
) -> Result<revocation::KeptFamily, OAuthError> {
    let kept = revocation::slot_family(slot, now).ok_or(OAuthError::StorageInvalid)?;
    let connection = slot.connection.as_mut().ok_or(OAuthError::StorageInvalid)?;
    connection.status = OAuthConnectionStatus::ReconnectRequired;
    connection.reason = Some(OAuthError::RefreshUncertain.code().into());
    connection.family.access.clear();
    connection.family.attempt = None;
    connection.family.refresh_token = None;
    let mut kept = kept;
    kept.material.refresh_awaited_until = None;
    kept.material.unknown_successor = true;
    Ok(kept)
}

/// Even an ended family must not cause the cleanup of a token the current
/// owner can still lend. Compare token bytes as well as intended version IDs.
pub(crate) fn overlaps(slot: Option<&SlotState>, successor: &Successor) -> bool {
    let Some(connection) = slot.and_then(|slot| slot.connection.as_ref()) else {
        return false;
    };
    let family = &connection.family;
    family
        .refresh_token
        .iter()
        .chain(family.access.values().map(|entry| &entry.token))
        .any(|token| token == &successor.access || successor.refresh.as_ref() == Some(token))
}

/// A bounded in-process throttle for invalid returns. An unhealthy row
/// cannot monopolize the worker or keep another registration from serving.
#[derive(Default)]
pub(super) struct Sweep {
    after: Option<uuid::Uuid>,
    deferred: std::collections::BTreeMap<uuid::Uuid, Instant>,
}

impl super::OAuthManager {
    /// Never resume a pre-takeover request. If this owner lost the reply to
    /// its COMMIT, an exact readback can prove the grant already exists. A
    /// confirmed late result may also be drained promptly by a still-active
    /// owner whose principal disconnected during the provider call.
    pub(super) async fn return_successor(
        &self,
        owner: &str,
        binding: &super::OAuthBinding,
        r: &ResolvedRegistration,
        (family, attempt): (&str, &str),
        permit: Option<(Permit, SemaphorePermit<'static>)>,
        (refresh, access): (Option<String>, String),
    ) {
        let Some((permit, capacity)) = permit else {
            if r.dialect.supports_revocation() && self.inner.store.term().can_commit() {
                self.settle_fenced_refresh(
                    (owner, &binding.registration, family),
                    attempt,
                    revocation::FencedRefresh::Succeeded { refresh, access },
                    None,
                )
                .await;
            }
            return;
        };
        let successor = Successor { refresh, access };
        let store = &self.inner.store;
        let id = permit.identity.attempt_id;
        if self.active().is_ok()
            && self.live(attempt)
            && store.term().can_commit()
            && let Ok(state) = store
                .oauth_resolve_install(&self.inner.ring, &permit, &successor)
                .await
        {
            match state {
                InstallState::Installed | InstallState::Retired => {}
                InstallState::Revoking | InstallState::AlreadyReturned => revocation::wake(),
                InstallState::Expired => {
                    tracing::warn!(target:"agent_access_core::oauth",event="oauth_return_unconfirmed",attempt_id=%id);
                }
                InstallState::Inconsistent => {
                    tracing::warn!(target:"agent_access_core::oauth",event="oauth_return_quarantined",attempt_id=%id);
                }
            }
            return;
        }
        let sealed = permit.seal(&self.inner.ring, &successor);
        drop(successor);
        let Some(task) = sealed.ok().and_then(|sealed| {
            store
                .oauth_returns()
                .submit(store.driver().clone(), sealed, capacity)
        }) else {
            tracing::warn!(target:"agent_access_core::oauth",event="oauth_return_unconfirmed",attempt_id=%id);
            return;
        };
        // Let a quick, local deposit be reconciled immediately. Dropping
        // this handle never cancels the independent process-owned return.
        if matches!(
            tokio::time::timeout(Duration::from_millis(500), task).await,
            Ok(Ok(true))
        ) && self.active().is_ok()
            && store.term().can_commit()
            && let Err(error) = self.drain_return(id).await
        {
            tracing::warn!(target:"agent_access_core::oauth",event="oauth_return_deferred",attempt_id=%id,outcome=error.code());
        }
    }

    async fn drain_return(&self, id: uuid::Uuid) -> Result<(), OAuthError> {
        self.active()?;
        self.inner
            .store
            .oauth_drain_return(
                &self.inner.ring,
                id,
                |binding| {
                    self.inner
                        .registrations
                        .get(&binding.registration)
                        .is_some_and(|r| {
                            r.fingerprint == binding.fingerprint
                                && r.dialect.supports_revocation()
                                && r.dialect.refresh_replay(&r.config) == RefreshReplay::Consuming
                        })
                },
                |attempt| self.live(attempt),
            )
            .await
    }

    pub(super) async fn sweep_returns(&self) -> Result<(), OAuthError> {
        let after = self
            .inner
            .returns
            .lock()
            .expect("OAuth return cursor")
            .after;
        let ids = self.inner.store.oauth_return_candidates(after).await?;
        for &id in &ids {
            {
                let mut sweep = self.inner.returns.lock().expect("OAuth return cursor");
                sweep.after = Some(id);
                sweep.deferred.retain(|_, until| *until > Instant::now());
                if sweep.deferred.contains_key(&id) {
                    continue;
                }
            }
            if let Err(error) = self.drain_return(id).await {
                if !matches!(
                    error,
                    OAuthError::StorageInvalid | OAuthError::Stale | OAuthError::Principal
                ) {
                    return Err(error);
                }
                tracing::warn!(target:"agent_access_core::oauth",event="oauth_return_quarantined",attempt_id=%id,outcome=error.code());
                let mut sweep = self.inner.returns.lock().expect("OAuth return cursor");
                if sweep.deferred.len() < 1024 {
                    sweep
                        .deferred
                        .insert(id, Instant::now() + Duration::from_secs(300));
                }
            }
        }
        if ids.len() == 32 {
            revocation::wake();
        } else {
            self.inner
                .returns
                .lock()
                .expect("OAuth return cursor")
                .after = None;
        }
        Ok(())
    }
}

//! Adjudicate a consuming refresh against the *current* slot. A worker can
//! end a family only because the saved attempt itself expired. The presence
//! of a return never shortens that wait or authorizes an installation.

use std::time::Duration;
use tokio::sync::{Semaphore, SemaphorePermit};
use tokio::time::Instant;

use super::{
    OAuthConnectionStatus, OAuthError, RefreshReplay, ResolvedRegistration, SlotState, revocation,
};
use crate::{
    CredentialKeyRing,
    postgresql::{
        driver::{Driver, Outcome},
        late_return::{self, Identity, Permit, Successor},
    },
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
pub(super) async fn deposit(
    driver: &Driver,
    ring: &CredentialKeyRing,
    permit: Permit,
    successor: Successor,
) -> Result<bool, OAuthError> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let sealed = permit.seal(ring, &successor)?;
    drop(successor);
    for delay in [50, 200, 750] {
        match sealed.submit(driver, deadline).await {
            Ok(true) => return Ok(true),
            // A concurrent cleanup has locked the permit, or installation
            // already consumed it. Never inspect the grant from this path.
            Ok(false) => {}
            Err(late_return::Error::Driver(error))
                if matches!(
                    error.outcome(),
                    Outcome::Unavailable | Outcome::Unknown | Outcome::NotApplied
                ) => {}
            Err(error) => return Err(error.into()),
        }
        let pause = Duration::from_millis(delay);
        if Instant::now() + pause >= deadline {
            return Ok(false);
        }
        tokio::time::sleep(pause).await;
    }
    Ok(sealed.submit(driver, deadline).await?)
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

/// Only call after observing Position::Expired. The caller atomically
/// inserts this family and writes the cleared slot in its guarded session.
pub(crate) fn end_expired(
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

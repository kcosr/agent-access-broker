//! Consume only a matching ended family's result. The permit is the
//! serialization point with a sender that may still be alive in another term.

use super::{COLUMNS, NewRevocation, decode, from_row, insert, write};
use crate::{
    CredentialKeyRing, ManagedStore,
    managed_store::{Session, oauth, query::bind},
    oauth::{
        OAuthError, RemoteRevocation,
        returns::{self, InstallState, Position},
        revocation::{FencedRefresh, RevocationCause, settle_outcome},
    },
    postgresql::{
        driver::Class,
        late_return::{self, Binding, Identity, Permit, Successor},
    },
};
use uuid::Uuid;

#[derive(PartialEq)]
enum Drain {
    Waiting,
    Expired,
    Merged,
}

impl ManagedStore {
    /// Only the original, still-live sender may settle a proved rollback
    /// before attempt expiry. Installation and retirement consume the same
    /// permit atomically. If it vanished, a later rotation or disconnect
    /// cannot authorize a new deposit.
    pub(crate) async fn oauth_resolve_install(
        &self,
        ring: &CredentialKeyRing,
        permit: &Permit,
        successor: &Successor,
    ) -> Result<InstallState, OAuthError> {
        let identity = &permit.identity;
        let b = &identity.binding;
        if self.term().local().deployment_id != b.deployment_id
            || self.term().id().holder_id != b.holder_id
            || self.term().id().generation != b.generation
        {
            return Err(OAuthError::Stale);
        }
        let tx = self.begin(Class::Exclusive).await?;
        let result = resolve_install(&tx, ring, identity, successor).await;
        if matches!(result, Ok(InstallState::Revoking)) {
            tx.commit().await?;
        } else {
            tx.rollback().await?;
        }
        result
    }

    pub(crate) async fn oauth_return_candidates(
        &self,
        after: Option<Uuid>,
    ) -> Result<Vec<Uuid>, OAuthError> {
        let tx = self.begin(Class::Read).await?;
        let result = late_return::candidates(tx.raw(), after)
            .await
            .map_err(Into::into);
        oauth::finish(tx, result).await
    }

    pub(crate) async fn oauth_drain_return(
        &self,
        ring: &CredentialKeyRing,
        id: Uuid,
        approved: impl Fn(&Binding) -> bool,
        live: impl Fn(&str) -> bool,
    ) -> Result<(), OAuthError> {
        // At most two independent commits. Expiry must still retire the
        // predecessor when a malformed receipt is quarantined. A crash in
        // between leaves the exact attempt on the ended family.
        for _ in 0..2 {
            let tx = self.begin(Class::Exclusive).await?;
            let result = self.drain_one(&tx, ring, id, &approved, &live).await;
            if matches!(result, Ok(Drain::Waiting)) {
                tx.rollback().await?;
                return Ok(());
            }
            if oauth::finish(tx, result).await? == Drain::Merged {
                return Ok(());
            }
        }
        Err(OAuthError::StorageInvalid)
    }

    async fn drain_one(
        &self,
        tx: &Session,
        ring: &CredentialKeyRing,
        id: Uuid,
        approved: &impl Fn(&Binding) -> bool,
        live: &impl Fn(&str) -> bool,
    ) -> Result<Drain, OAuthError> {
        let Some(locked) = late_return::lock(tx.raw(), id).await? else {
            return Ok(Drain::Waiting);
        };
        let b = &locked.identity.binding;
        if b.deployment_id != self.term().local().deployment_id || !approved(b) {
            return Err(OAuthError::Stale);
        }
        oauth::check_configuration(tx, &b.registration, &b.fingerprint).await?;
        let mut slot = oauth::read(tx, ring, &b.owner, &b.registration).await?;
        let now = locked.now.timestamp();
        let local = self.term().id().holder_id == b.holder_id
            && self.term().id().generation == b.generation
            && live(&id.to_string());
        match returns::position(&locked.identity, slot.as_ref(), now, local)? {
            Position::Installed => return Err(OAuthError::StorageInvalid),
            Position::Waiting => return Ok(Drain::Waiting),
            Position::Expired => {
                end_attempt(tx, ring, b, slot.as_mut(), now, true).await?;
                return Ok(Drain::Expired);
            }
            Position::Ended => {}
        }
        let outcome = match locked.successor(ring)? {
            Some(mut successor) => {
                if returns::overlaps(slot.as_ref(), &successor) {
                    return Err(OAuthError::StorageInvalid);
                }
                FencedRefresh::Succeeded {
                    refresh: successor.refresh.take(),
                    access: std::mem::take(&mut successor.access),
                }
            }
            None if locked.deposit_expired => FencedRefresh::Uncertain,
            None => return Ok(Drain::Waiting),
        };
        merge(tx, ring, &locked.identity, now, outcome).await?;
        locked.consume().await?;
        Ok(Drain::Merged)
    }
}

async fn resolve_install(
    tx: &Session,
    ring: &CredentialKeyRing,
    identity: &Identity,
    successor: &Successor,
) -> Result<InstallState, OAuthError> {
    let id = identity.attempt_id;
    let b = &identity.binding;
    let Some(locked) = late_return::lock(tx.raw(), id).await? else {
        // SKIP LOCKED may hide a sender that is about to commit or roll
        // back. A fresh read distinguishes this collision from consumption.
        let exists = tx
            .raw()
            .query_typed_opt(
                "SELECT 1 FROM main.oauth_refresh_permits WHERE attempt_id=$1",
                &[(&id, tokio_postgres::types::Type::UUID)],
            )
            .await?
            .is_some();
        if exists {
            return Err(OAuthError::RefreshBusy);
        }
        let slot = oauth::read(tx, ring, &b.owner, &b.registration).await?;
        // After consumption a different connection or even a partial
        // version match can reflect subsequent legitimate writes.
        let installed = matches!(
            returns::position(identity, slot.as_ref(), oauth::clock(tx).await?, false),
            Ok(Position::Installed)
        );
        return Ok(if installed {
            InstallState::Installed
        } else {
            InstallState::Retired
        });
    };
    if locked.identity != *identity {
        return Ok(InstallState::Inconsistent);
    }
    if locked.has_result() {
        return Ok(InstallState::AlreadyReturned);
    }
    if locked.deposit_expired {
        return Ok(InstallState::Expired);
    }
    oauth::check_configuration(tx, &b.registration, &b.fingerprint).await?;
    let now = locked.now.timestamp();
    let mut slot = oauth::read(tx, ring, &b.owner, &b.registration).await?;
    match returns::position(identity, slot.as_ref(), now, true)? {
        Position::Installed => return Ok(InstallState::Inconsistent),
        Position::Waiting | Position::Expired => {
            // The caller has the original permit and the provider's
            // complete reply. There is no unknowable successor here.
            end_attempt(tx, ring, b, slot.as_mut(), now, false).await?;
        }
        Position::Ended if returns::overlaps(slot.as_ref(), successor) => {
            return Ok(InstallState::Inconsistent);
        }
        Position::Ended => {}
    }
    merge(
        tx,
        ring,
        identity,
        now,
        FencedRefresh::Succeeded {
            refresh: successor.refresh.clone(),
            access: successor.access.clone(),
        },
    )
    .await?;
    locked.consume().await?;
    Ok(InstallState::Revoking)
}

async fn end_attempt(
    tx: &Session,
    ring: &CredentialKeyRing,
    b: &Binding,
    slot: Option<&mut crate::oauth::SlotState>,
    now: i64,
    unknown_successor: bool,
) -> Result<(), OAuthError> {
    oauth::active(tx, &b.owner).await?;
    let slot = slot.ok_or(OAuthError::StorageInvalid)?;
    let mut family = returns::end_uncertain(slot, now)?;
    family.material.unknown_successor = unknown_successor;
    insert(
        tx,
        ring,
        NewRevocation {
            owner: &b.owner,
            registration: &b.registration,
            fingerprint: &b.fingerprint,
            cause: RevocationCause::RefreshUncertain,
            family,
            now,
        },
    )
    .await?;
    oauth::write(tx, ring, &b.owner, &b.registration, slot).await?;
    Ok(())
}

/// Principal disablement can remove the live slot. Only this historical
/// match may proceed without checking that the user is still enabled.
pub(super) async fn merge(
    tx: &Session,
    ring: &CredentialKeyRing,
    identity: &Identity,
    now: i64,
    outcome: FencedRefresh,
) -> Result<(), crate::ManagedStoreError> {
    let b = &identity.binding;
    let stored = tx
        .fetch_optional(
            &format!(
                "SELECT {COLUMNS} FROM oauth_revocations
                WHERE owner_principal_id=$1 AND registration_id=$2 AND config_fingerprint=$3
                  AND family_id=$4 AND refresh_attempt_id=$5"
            ),
            bind![
                b.owner,
                b.registration,
                b.fingerprint,
                b.family_id,
                identity.attempt_id.to_string()
            ],
            from_row,
        )
        .await?
        .ok_or_else(super::invalid_row)?;
    let mut row = decode(ring, stored)?;
    if row.material.is_none() && row.state != RemoteRevocation::Unconfirmed {
        return Err(super::invalid_row());
    }
    settle_outcome(&mut row, outcome, now)?;
    write(tx, ring, &row).await?;
    Ok(())
}

//! Emergency key retirement is an explicit, offline decision. Only the
//! original correlation is trusted. Never use or decrypt the abandoned
//! successor, even if it was deposited before the key was retired.

use super::{NewRevocation, input_invalid, insert, invalid_row, returns::merge};
use crate::{
    CredentialKeyRing, ManagedStore, ManagedStoreError,
    managed_store::{Session, oauth, query::bind},
    oauth::{
        returns::{Position, end_uncertain, position},
        revocation::{FencedRefresh, RevocationCause},
    },
    postgresql::{
        deployment::{DeploymentApproval, DeploymentError, LocalDeployment},
        driver::Driver,
        late_return::{self, Locked},
        schema::{self, SchemaError},
    },
};
use tokio_postgres::types::Type;
use uuid::Uuid;

fn return_error(e: late_return::Error) -> ManagedStoreError {
    match e {
        late_return::Error::Driver(e) => e.into(),
        late_return::Error::Crypto(e) => e,
        _ => invalid_row(),
    }
}

impl ManagedStore {
    /// Abandon outstanding refresh returns for a retired wrapping key.
    /// The operator must first stop all owners, approve and activate the
    /// replacement key, and rewrap trustworthy material. Both keys must
    /// still be loaded. Success is the number of consumed permits, not a
    /// claim that the unknown remote tokens were successfully revoked.
    pub async fn abandon_oauth_returns(
        driver: &Driver,
        target: &LocalDeployment,
        ring: &CredentialKeyRing,
        retired_key_id: &str,
    ) -> Result<u64, ManagedStoreError> {
        if !ring.has_key(retired_key_id) || ring.active_key_id() == retired_key_id {
            return Err(input_invalid("expected a loaded, inactive encryption key"));
        }
        let tx = Session::offline(driver).await?;
        let result = async {
            schema::admit(tx.raw()).await.map_err(|e| match e {
                SchemaError::Driver(e) => ManagedStoreError::from(e),
                _ => ManagedStoreError::SchemaInvalid(e.to_string()),
            })?;
            let approval = DeploymentApproval::read(tx.raw())
                .await
                .map_err(|e| match e {
                    DeploymentError::Driver(e) => ManagedStoreError::from(e),
                    _ => ManagedStoreError::StaleOwner,
                })?;
            if approval.pending || !approval.admits(target) {
                return Err(ManagedStoreError::StaleOwner);
            }
            // The offline guard excludes new claims. Lock out a concurrent
            // renewal and sample the clock only once the row lock is held.
            let offline = tx
                .fetch_one(
                    "WITH holder AS MATERIALIZED (
                SELECT holder_id,lease_until FROM main.broker_ownership WHERE singleton FOR UPDATE
             ) SELECT holder_id IS NULL OR lease_until<=clock_timestamp() FROM holder",
                    bind![],
                    |row| row.get::<bool>(0),
                )
                .await?;
            if !offline {
                return Err(ManagedStoreError::StaleOwner);
            }

            let mut count = 0;
            loop {
                // Each candidate is rechecked under its own permit lock. A
                // concurrent sender can fill a permit but cannot issue one.
                let candidates = tx
                    .raw()
                    .query_typed(
                        "SELECT p.attempt_id FROM main.oauth_refresh_permits p
                 LEFT JOIN main.oauth_refresh_results r USING (attempt_id)
                 WHERE coalesce(r.key_id,p.issued_key_id)=$1
                 ORDER BY p.attempt_id LIMIT 32",
                        &[(&retired_key_id, Type::TEXT)],
                    )
                    .await?;
                if candidates.is_empty() {
                    break;
                }
                for candidate in candidates {
                    let id = candidate.try_get::<_, Uuid>(0).map_err(|_| invalid_row())?;
                    let locked = late_return::lock(tx.raw(), id)
                        .await
                        .map_err(return_error)?
                        .ok_or_else(|| {
                            ManagedStoreError::Unavailable("OAuth return is busy".into())
                        })?;
                    if locked.required_key() != retired_key_id
                        || locked.identity.binding.deployment_id != target.deployment_id
                    {
                        return Err(invalid_row());
                    }
                    abandon(&tx, ring, locked).await?;
                    count += 1;
                }
            }
            Ok(count)
        }
        .await;
        let count = tx.finish(result).await?;
        tracing::warn!(target: "agent_access_core::oauth",
            event = "oauth_returns_abandoned", reason = "emergency_key_retirement", count);
        Ok(count)
    }
}

async fn abandon(
    tx: &Session,
    ring: &CredentialKeyRing,
    locked: Locked<'_>,
) -> Result<(), ManagedStoreError> {
    let b = &locked.identity.binding;
    let matches = tx
        .fetch_one(
            "SELECT EXISTS(SELECT 1 FROM main.oauth_registrations
            WHERE registration_id=$1 AND fingerprint=$2)",
            bind![b.registration, b.fingerprint],
            |row| row.get::<bool>(0),
        )
        .await?;
    if !matches {
        return Err(invalid_row());
    }
    let mut slot = oauth::read(tx, ring, &b.owner, &b.registration).await?;
    let now = locked.now.timestamp();
    match position(&locked.identity, slot.as_ref(), now, false).map_err(|_| invalid_row())? {
        Position::Installed => return Err(invalid_row()),
        Position::Ended => {
            merge(tx, ring, &locked.identity, now, FencedRefresh::Uncertain).await?;
        }
        Position::Waiting | Position::Expired => {
            let slot = slot.as_mut().ok_or_else(invalid_row)?;
            let mut family = end_uncertain(slot, now).map_err(|_| invalid_row())?;
            // This exact attempt has no further right to deposit.
            family.refresh_attempt = None;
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
        }
    }
    locked.consume().await.map_err(return_error)
}

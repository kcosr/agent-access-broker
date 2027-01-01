//! SQL for a single deployment. Call after the driver has acquired the
//! exclusive transaction guard. Compare the captured predecessor in the
//! write itself, including the exact build set, pending flag and live term.
//! An uncertain commit is resolved by a new guarded read, never a replay.

use tokio_postgres::types::Type;
use uuid::Uuid;

use super::{DeploymentApproval, DeploymentError, LocalDeployment, ReleaseApproval};
use crate::postgresql::{
    driver::{Class, Driver, Outcome, Transaction},
    ownership::{TermId, prepare_transaction},
    schema::{self, SchemaError},
};

type Result<T> = std::result::Result<T, DeploymentError>;

fn builds(state: &DeploymentApproval) -> Result<serde_json::Value> {
    serde_json::to_value(&state.allowed_builds).map_err(|_| DeploymentError::Invalid)
}

async fn admitted<T>(
    driver: &Driver,
    work: impl AsyncFnOnce(&Transaction) -> Result<T>,
) -> Result<(Transaction, T)> {
    let tx = driver.begin(Class::Offline).await?;
    prepare_transaction(tx, async |tx| {
        schema::admit(tx).await.map_err(|error| match error {
            SchemaError::Driver(e) => DeploymentError::Driver(e),
            _ => DeploymentError::Invalid,
        })?;
        work(tx).await
    })
    .await
}

/// Only the offline bootstrap/import path creates this row.
pub(crate) async fn bootstrap(tx: &Transaction, initial: &DeploymentApproval) -> Result<()> {
    initial.validate()?;
    if tx.class() != Class::Offline
        || initial.pending
        || initial.admission_revision != 1
        || initial.allowed_builds.len() != 1
    {
        return Err(DeploymentError::Invalid);
    }
    let allowed = builds(initial)?;
    tx.execute_typed(
        "INSERT INTO main.deployment_approval
         (singleton, deployment_id, configuration_revision, key_set_revision,
          settings_digest, admission_revision, allowed_builds, pending)
         VALUES (true, $1, $2, $3, $4, 1, $5, false)",
        &[
            (&initial.deployment_id, Type::UUID),
            (&initial.configuration_revision, Type::INT8),
            (&initial.key_set_revision, Type::INT8),
            (&initial.settings_digest.as_slice(), Type::BYTEA),
            (&allowed, Type::JSONB),
        ],
    )
    .await?;
    Ok(())
}

impl DeploymentApproval {
    /// Ordered inspection for operator tooling, including an ineligible
    /// staged candidate. Reading a release does not approve that release.
    pub async fn inspect(driver: &Driver, expected_deployment_id: Uuid) -> Result<Self> {
        let (tx, current) = admitted(driver, Self::read).await?;
        tx.commit().await?;
        if current.deployment_id != expected_deployment_id {
            return Err(DeploymentError::Mismatch);
        }
        Ok(current)
    }

    /// Use an operator-supplied predecessor, with all starts inhibited.
    /// Never derive the expected predecessor from a new poll on a retry.
    pub async fn approve_offline(&self, driver: &Driver, target: &LocalDeployment) -> Result<Self> {
        let (tx, next) = admitted(driver, async |tx| self.offline(tx, target).await).await?;
        match tx.commit().await {
            Ok(()) => Ok(next),
            Err(error) if error.outcome() == Outcome::Unknown => {
                // Report only an exact current target as success. This is
                // state agreement, not attribution to a specific caller.
                match Self::inspect(driver, self.deployment_id).await {
                    Ok(observed) if observed == next => Ok(observed),
                    _ => Err(error.into()),
                }
            }
            Err(error) => Err(error.into()),
        }
    }

    pub(crate) async fn read(tx: &Transaction) -> Result<Self> {
        let row = tx
            .query_typed_opt(
                "SELECT deployment_id, configuration_revision, key_set_revision,
                    settings_digest, admission_revision, allowed_builds, pending
             FROM main.deployment_approval WHERE singleton",
                &[],
            )
            .await?
            .ok_or(DeploymentError::Invalid)?;
        Self::decode(&row)
    }

    pub(crate) fn decode_row(row: &tokio_postgres::Row) -> Result<Self> {
        Self::decode(row)
    }

    pub(in crate::postgresql) fn decode_authority(
        row: Option<tokio_postgres::Row>,
    ) -> Result<(Self, bool)> {
        let row = row.ok_or(DeploymentError::Invalid)?;
        let owned = row.try_get("owned").map_err(|_| DeploymentError::Invalid)?;
        Ok((Self::decode(&row)?, owned))
    }

    fn decode(row: &tokio_postgres::Row) -> Result<Self> {
        let invalid = |_| DeploymentError::Invalid;
        let settings: &[u8] = row.try_get("settings_digest").map_err(invalid)?;
        let allowed: serde_json::Value = row.try_get("allowed_builds").map_err(invalid)?;
        let state = Self {
            deployment_id: row.try_get("deployment_id").map_err(invalid)?,
            configuration_revision: row.try_get("configuration_revision").map_err(invalid)?,
            key_set_revision: row.try_get("key_set_revision").map_err(invalid)?,
            settings_digest: settings.try_into().map_err(|_| DeploymentError::Invalid)?,
            admission_revision: row.try_get("admission_revision").map_err(invalid)?,
            allowed_builds: serde_json::from_value(allowed)
                .map_err(|_| DeploymentError::Invalid)?,
            pending: row.try_get("pending").map_err(invalid)?,
        };
        state.validate()?;
        Ok(state)
    }

    /// Propose the target before sending the transaction. Retain this exact
    /// value across commit so ordered readback can distinguish a later change.
    pub fn reload_target(
        &self,
        running: &LocalDeployment,
        target: &LocalDeployment,
        pending: bool,
    ) -> Result<Self> {
        if !self.admits(running) {
            return Err(DeploymentError::Mismatch);
        }
        self.revised(target, pending)
    }

    /// Call only from an authorized active reload. If reconciliation cannot
    /// commit atomically, persist pending=true before its first mutation.
    pub(crate) async fn reload(
        &self,
        tx: &Transaction,
        term: TermId,
        running: &LocalDeployment,
        target: &LocalDeployment,
        pending: bool,
    ) -> Result<Self> {
        let next = self.reload_target(running, target, pending)?;
        self.replace(tx, Some(term), next).await
    }

    /// Finish the already-approved target after successful reconciliation,
    /// including on a successor that claimed a pending revision.
    pub(crate) async fn reconciled(
        &self,
        tx: &Transaction,
        term: TermId,
        running: &LocalDeployment,
    ) -> Result<Self> {
        if !self.pending || !self.admits(running) {
            return Err(DeploymentError::Mismatch);
        }
        let mut next = self.clone();
        next.pending = false;
        self.replace(tx, Some(term), next).await
    }

    /// Privileged offline settings change. The caller has stopped services,
    /// inhibited starts and taken the exclusive guard. A live lease refuses
    /// the change even if the caller bypassed the normal offline checks.
    pub(crate) async fn offline(&self, tx: &Transaction, target: &LocalDeployment) -> Result<Self> {
        self.validate()?;
        if self.pending
            || self.deployment_id != target.deployment_id
            || self.configuration_revision.checked_add(1) != Some(target.configuration_revision)
            || target.key_set_revision < self.key_set_revision
        {
            return Err(DeploymentError::Mismatch);
        }
        let mut next = Self::initial(target)?;
        next.admission_revision = if self.allowed_builds == next.allowed_builds {
            self.admission_revision
        } else {
            self.admission_revision
                .checked_add(1)
                .ok_or(DeploymentError::Invalid)?
        };
        self.replace(tx, None, next).await
    }

    async fn replace(&self, tx: &Transaction, term: Option<TermId>, next: Self) -> Result<Self> {
        if !matches!(
            (tx.class(), term),
            (Class::Control, Some(_)) | (Class::Offline, None)
        ) {
            return Err(DeploymentError::Invalid);
        }
        let previous = builds(self)?;
        let allowed = builds(&next)?;
        let updated = tx
            .execute_typed(
                "UPDATE main.deployment_approval
             SET configuration_revision=$8, key_set_revision=$9, settings_digest=$10,
                 admission_revision=$11, allowed_builds=$12, pending=$13
             WHERE singleton AND deployment_id=$1 AND configuration_revision=$2
               AND key_set_revision=$3 AND settings_digest=$4 AND admission_revision=$5
               AND allowed_builds=$6 AND pending=$7
               AND EXISTS (
                   SELECT 1 FROM main.broker_ownership
                    WHERE singleton AND CASE WHEN $14 IS NULL
                      THEN holder_id IS NULL OR lease_until <= clock_timestamp()
                      ELSE holder_id=$14 AND generation=$15 AND lease_until > clock_timestamp()
                    END
               )",
                &[
                    (&self.deployment_id, Type::UUID),
                    (&self.configuration_revision, Type::INT8),
                    (&self.key_set_revision, Type::INT8),
                    (&self.settings_digest.as_slice(), Type::BYTEA),
                    (&self.admission_revision, Type::INT8),
                    (&previous, Type::JSONB),
                    (&self.pending, Type::BOOL),
                    (&next.configuration_revision, Type::INT8),
                    (&next.key_set_revision, Type::INT8),
                    (&next.settings_digest.as_slice(), Type::BYTEA),
                    (&next.admission_revision, Type::INT8),
                    (&allowed, Type::JSONB),
                    (&next.pending, Type::BOOL),
                    (&term.map(|id| id.holder_id), Type::UUID),
                    (&term.map(|id| id.generation), Type::INT8),
                ],
            )
            .await?;
        if updated != 1 {
            return Err(DeploymentError::Mismatch);
        }
        Ok(next)
    }
}

impl ReleaseApproval {
    /// Only for an explicit release authorization on the active process.
    pub(crate) async fn apply(
        &self,
        tx: &Transaction,
        term: TermId,
        running: &LocalDeployment,
    ) -> Result<DeploymentApproval> {
        self.expected
            .replace(tx, Some(term), self.target(running)?)
            .await
    }
}

//! Server ownership for a single authoritative PostgreSQL deployment.
//!
//! TermId identifies a committed claim. It is not a local capability. Only
//! the supervisor can create a Term, and admission captures an irrevocable
//! local generation so that even reconfirming the same term cannot revive
//! a pending request.
use std::time::Duration;

use thiserror::Error;
use tokio::time::Instant;
use uuid::Uuid;

use super::{
    deployment::{DeploymentApproval, DeploymentError, LocalDeployment, RevisionMismatch},
    driver::{DriverError, Transaction},
    schema::{self, SchemaError},
};

mod control;
mod elapsed;
mod gate;
mod offer;
mod reload;
mod sql;
mod supervisor;

pub use elapsed::Elapsed;
pub use gate::{Permit, Term, Transfer};
pub(crate) use offer::OFFER_DDL;
pub use offer::RouteObserver;
pub use reload::ReloadError;
#[cfg(test)]
pub(crate) use sql::claim;
pub(crate) use sql::{DDL, SEED_SQL, check, claim_for, renew, surrender};
pub use supervisor::{Lifecycle, Supervisor};

#[cfg(any(test, feature = "test-support"))]
mod test_owner;
#[cfg(any(test, feature = "test-support"))]
pub use test_owner::TestOwner;

#[cfg(test)]
mod tests;

const LEASE: Duration = Duration::from_secs(30);
const MARGIN: Duration = Duration::from_secs(5);
const RENEW_AFTER: Duration = Duration::from_secs(5);
const RESERVE: Duration = Duration::from_secs(3);
const WATCHDOG: Duration = Duration::from_secs(1);

/// Only the full pair distinguishes a prior claim by this same process.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct TermId {
    pub holder_id: Uuid,
    pub generation: i64,
}

/// Safe for authenticated configuration status. Process identities,
/// endpoints and approval digests stay out of the response.
#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OwnershipStatus {
    role: &'static str,
    generation: i64,
    approved_configuration_revision: i64,
    applied_configuration_revision: i64,
    key_set_revision: i64,
    admission_revision: i64,
    last_renewal_age_ms: u64,
    reconciliation: &'static str,
}

impl Term {
    pub async fn status(
        self: &std::sync::Arc<Self>,
        driver: &super::driver::Driver,
    ) -> Result<OwnershipStatus> {
        let permit = self.admit()?;
        let tx = driver.begin(super::driver::Class::Read).await?;
        let local = self.local();
        let approved = transact(tx, async |tx| permit.checked_approval(tx, false).await).await?;
        if !permit.can_dispatch() {
            return Err(OwnershipError::Closed);
        }
        Ok(OwnershipStatus {
            role: "serving",
            generation: self.id().generation,
            approved_configuration_revision: approved.configuration_revision,
            applied_configuration_revision: local.configuration_revision,
            key_set_revision: approved.key_set_revision,
            admission_revision: approved.admission_revision,
            last_renewal_age_ms: self
                .confirmation_age()
                .as_millis()
                .try_into()
                .unwrap_or(u64::MAX),
            reconciliation: "complete",
        })
    }
}

#[derive(Clone, Debug, Error)]
pub enum OwnershipError {
    #[error(transparent)]
    Driver(#[from] DriverError),
    #[error("managed authority is not currently confirmed")]
    Closed,
    #[error("managed ownership expired or changed")]
    Replaced,
    #[error("managed deployment is not eligible")]
    Ineligible,
    #[error("{0}")]
    Revision(RevisionMismatch),
    #[error("managed ownership records are invalid")]
    Invalid,
    #[error("managed runtime did not retire cleanly")]
    IncompleteDrain,
}

impl From<DeploymentError> for OwnershipError {
    fn from(error: DeploymentError) -> Self {
        match error {
            DeploymentError::Driver(error) => Self::Driver(error),
            DeploymentError::Revision(mismatch) => Self::Revision(mismatch),
            _ => Self::Ineligible,
        }
    }
}

impl From<SchemaError> for OwnershipError {
    fn from(error: SchemaError) -> Self {
        match error.as_driver() {
            Some(error) => Self::Driver(error.clone()),
            None => Self::Ineligible,
        }
    }
}

impl From<OwnershipError> for DriverError {
    fn from(error: OwnershipError) -> Self {
        match error {
            OwnershipError::Driver(error) => error,
            OwnershipError::Closed => Self::unavailable(),
            OwnershipError::Replaced | OwnershipError::Ineligible | OwnershipError::Revision(_) => {
                Self::replaced()
            }
            OwnershipError::Invalid | OwnershipError::IncompleteDrain => Self::failed(),
        }
    }
}

type Result<T> = std::result::Result<T, OwnershipError>;

/// Explicitly finish rejected work so even an ineligible standby can reuse
/// its control connection. Keep the original failure if rollback fails too.
/// On success the caller still owns the commit decision and any readback.
pub(super) async fn prepare_transaction<T, E>(
    tx: Transaction,
    work: impl AsyncFnOnce(&Transaction) -> std::result::Result<T, E>,
) -> std::result::Result<(Transaction, T), E> {
    match work(&tx).await {
        Ok(value) => Ok((tx, value)),
        Err(error) => {
            let _ = tx.rollback().await;
            Err(error)
        }
    }
}

async fn transact<T>(
    tx: Transaction,
    work: impl AsyncFnOnce(&Transaction) -> Result<T>,
) -> Result<T> {
    let (tx, value) = prepare_transaction(tx, work).await?;
    tx.commit().await?;
    Ok(value)
}

/// A conservative local cutoff is measured from *before* the transaction,
/// including checkout, waits and commit. A late reply is never a new lease.
struct Confirmation {
    id: TermId,
    started: Elapsed,
    remaining: Duration,
}

impl Confirmation {
    fn budget(&self) -> Duration {
        self.remaining.min(LEASE).saturating_sub(MARGIN)
    }

    fn deadline(&self) -> Instant {
        self.started.monotonic + self.budget()
    }

    fn left(&self) -> Duration {
        self.budget().saturating_sub(self.started.elapsed())
    }
}

async fn approval(
    tx: &Transaction,
    local: &LocalDeployment,
    allow_pending: bool,
) -> Result<DeploymentApproval> {
    let approved = DeploymentApproval::read(tx).await?;
    if !approved.admits(local) || (approved.pending && !allow_pending) {
        return Err(OwnershipError::Ineligible);
    }
    Ok(approved)
}

impl Permit {
    /// The active owner's periodic dependency check. Keep typed failures so
    /// a shared transport outage cannot mask a bad deployment or schema.
    pub async fn check_data_ready(&self, driver: &super::driver::Driver) -> Result<()> {
        let tx = driver.begin(super::driver::Class::Read).await?;
        transact(tx, async |tx| {
            self.check(tx).await?;
            schema::check_ledger(tx).await?;
            Ok(())
        })
        .await?;
        self.can_commit()
            .then_some(())
            .ok_or(OwnershipError::Closed)
    }

    fn snapshot_approval(
        &self,
        row: Option<tokio_postgres::Row>,
        allow_pending: bool,
    ) -> Result<DeploymentApproval> {
        let (state, owned) = DeploymentApproval::decode_authority(row)?;
        if !state.admits(&self.term().local()) || (state.pending && !allow_pending) {
            return Err(OwnershipError::Ineligible);
        }
        if !owned {
            return Err(OwnershipError::Replaced);
        }
        Ok(state)
    }

    /// An unlocked snapshot can predate renewal or an approved change. Ask
    /// the supervisor for an ordered recheck on mismatch. A failed data
    /// connection alone says nothing about the lease.
    pub(crate) async fn authorize_dispatch(&self, driver: &super::driver::Driver) -> Result<()> {
        self.dispatch_row(driver, None).await.map(drop)
    }

    pub(crate) async fn dispatch_row(
        &self,
        driver: &super::driver::Driver,
        selection: Option<(&str, Option<&str>)>,
    ) -> Result<tokio_postgres::Row> {
        let term = self.term();
        let id = term.id();
        let row = driver
            .dispatch_snapshot(id.holder_id, id.generation, selection)
            .await?;
        let result = self.snapshot_approval(row.clone(), false);
        if matches!(
            result,
            Err(OwnershipError::Replaced | OwnershipError::Ineligible)
        ) && self.can_commit()
        {
            term.reconfirm();
        }
        result?;
        row.filter(|_| self.can_dispatch())
            .ok_or(OwnershipError::Closed)
    }
}

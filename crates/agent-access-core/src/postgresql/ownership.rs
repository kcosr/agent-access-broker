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
    deployment::{DeploymentApproval, DeploymentError, LocalDeployment},
    driver::{DriverError, Transaction},
    schema::{self, SchemaError},
};

mod control;
mod gate;
mod offer;
mod reload;
mod sql;
mod supervisor;

pub use gate::{Permit, Term, Transfer};
pub(crate) use offer::OFFER_DDL;
pub use offer::RouteObserver;
pub use reload::ReloadError;
pub(crate) use sql::{DDL, SEED_SQL, check, claim, renew, surrender};
pub use supervisor::{Lifecycle, Supervisor};

#[cfg(any(test, feature = "test-support"))]
mod test_owner;
#[cfg(any(test, feature = "test-support"))]
pub use test_owner::TestOwner;

#[cfg(test)]
mod tests;

const LEASE: Duration = Duration::from_secs(30);
const MARGIN: Duration = Duration::from_secs(5);
const RENEW_AFTER: Duration = Duration::from_secs(10);

/// Only the full pair distinguishes a prior claim by this same process.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct TermId {
    pub holder_id: Uuid,
    pub generation: i64,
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
    #[error("managed ownership records are invalid")]
    Invalid,
    #[error("managed runtime did not retire cleanly")]
    IncompleteDrain,
}

impl From<DeploymentError> for OwnershipError {
    fn from(error: DeploymentError) -> Self {
        match error {
            DeploymentError::Driver(error) => Self::Driver(error),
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
            OwnershipError::Replaced | OwnershipError::Ineligible => Self::replaced(),
            OwnershipError::Invalid | OwnershipError::IncompleteDrain => Self::failed(),
        }
    }
}

type Result<T> = std::result::Result<T, OwnershipError>;

/// A conservative local cutoff is measured from *before* the transaction,
/// including checkout, waits and commit. A late reply is never a new lease.
struct Confirmation {
    id: TermId,
    started: Instant,
    remaining: Duration,
}

impl Confirmation {
    fn deadline(&self) -> Instant {
        self.started + self.remaining.min(LEASE).saturating_sub(MARGIN)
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

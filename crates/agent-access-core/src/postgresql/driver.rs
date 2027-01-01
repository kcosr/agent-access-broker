//! Native asynchronous PostgreSQL connections and explicit transactions.
//!
//! All managed writers use the same transaction-scoped advisory key
//! (1094795856, 1). Approval and ownership checks belong to the caller and
//! must run *after* begin returns, in a new statement. Renewal additionally
//! locks the ownership row before it samples the database clock.
//!
//! Configure finite role/database defaults for statement_timeout, lock_timeout
//! and idle_in_transaction_session_timeout, and bound any pooler queue. Local
//! settings only apply once their commands run and disappear on rollback. A
//! client-side deadline cannot release the locks of a disconnected backend.

mod connection;
mod dispatch;
mod error;
mod pool;
mod sql;
mod transaction;

#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) use tests::wire::Relay as FaultRelay;

use std::{fmt, sync::Arc, time::Duration};

use tokio::time::Instant;

use super::config::PostgresqlConfig;
#[cfg(any(test, feature = "test-support"))]
pub(super) use connection::test_client;
pub(crate) use dispatch::{REVISION_SQL, SERVICE_LIMIT_SQL, UsageLookup};
use error::Fault;
pub use error::{DriverError, Outcome};
use pool::Pools;
pub(crate) use transaction::{CommitWitness, Transaction};

#[derive(Clone)]
pub struct Driver {
    pools: Arc<Pools>,
}

impl fmt::Debug for Driver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Driver").finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Class {
    Read,
    Snapshot,
    /// Independent usage updates. May not take an ownership row lock.
    Usage,
    Exclusive,
    Control,
    ControlRead,
    Renewal,
    /// A narrowly scoped, ownership-independent deposit.
    Auxiliary,
    /// Optional routing observation, with independent bounded capacity.
    Offer,
    Offline,
    Integrity,
    Export,
    /// One independent reader for request snapshot checks and full loads.
    /// Standbys may also use this lane without taking an ownership guard.
    Preload,
}

impl Class {
    fn budget(self) -> Duration {
        Duration::from_secs(match self {
            Self::Control | Self::ControlRead | Self::Renewal => 5,
            Self::Offer => 2,
            Self::Offline => 3600,
            Self::Integrity => 600,
            Self::Export | Self::Preload => 60,
            _ => 10,
        })
    }

    fn read_only(self) -> bool {
        matches!(
            self,
            Self::Read
                | Self::ControlRead
                | Self::Snapshot
                | Self::Integrity
                | Self::Export
                | Self::Preload
        )
    }

    fn needs_permit(self) -> bool {
        matches!(self, Self::Exclusive | Self::Usage)
    }
}

impl Driver {
    /// Construct an opaque set of bounded pools. No files are opened and no
    /// connection is made until the first probe or checkout.
    pub fn new(config: &PostgresqlConfig) -> Self {
        Self {
            pools: Arc::new(Pools::new(config)),
        }
    }

    /// Exercise current credentials and TLS on a fresh physical connection.
    /// Schema, deployment and lease eligibility must be checked separately.
    pub async fn probe(&self) -> Result<(), DriverError> {
        self.pools.probe().await
    }

    /// Clones share established connections. A new driver with identical
    /// settings still has to prove its own login.
    pub fn shares_pools_with(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.pools, &other.pools)
    }

    /// The local request snapshot check frequency, fixed at startup.
    pub fn request_snapshot_poll_interval(&self) -> Duration {
        self.pools.config().request_snapshot_poll_interval
    }

    pub fn request_snapshot_refresh_interval(&self) -> Duration {
        self.pools.config().request_snapshot_refresh_interval
    }

    pub fn request_snapshot_max_age(&self) -> Duration {
        self.pools.config().request_snapshot_max_age
    }

    pub fn policy_max_age(&self) -> Option<Duration> {
        self.pools.config().policy_max_age
    }

    /// Generation shared by this driver's pools and clones. A pool-wide
    /// invalidation after an observed transport fault expires readiness
    /// evidence from the old generation. Only compare values from the same
    /// driver. Changes on disk still require a fresh [Self::probe].
    pub fn pool_epoch(&self) -> u64 {
        self.pools.epoch()
    }

    #[cfg(test)]
    pub(crate) fn invalidate_pools_for_test(&self) {
        self.pools.invalidate(self.pools.epoch());
    }

    pub(crate) async fn begin(&self, class: Class) -> Result<Transaction, DriverError> {
        self.begin_until(class, Instant::now() + class.budget())
            .await
    }

    pub(crate) async fn begin_until(
        &self,
        class: Class,
        deadline: Instant,
    ) -> Result<Transaction, DriverError> {
        let deadline = deadline.min(Instant::now() + class.budget());
        let lease = self.pools.checkout(class, deadline).await?;
        Transaction::begin(lease, class, deadline).await
    }
}

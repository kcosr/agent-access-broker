//! Sample deployment approval and ownership at one statement snapshot.
//! Dispatch uses a separate read-only exchange. Writes sample only after
//! their transaction has acquired the appropriate guard.
//! Never pipeline a mutation or a guarded read with its lock acquisition.
use super::{Class, Driver, DriverError, Fault, Outcome, Transaction, sql};
use tokio::time::{Instant, timeout_at};
use tokio_postgres::{
    Row,
    types::{ToSql, Type},
};
use uuid::Uuid;

// A missing or expired ownership row must be distinguishable from a missing
// approval and from a replica. Only an ordered check can prove displacement.
const AUTHORITY: &str = "SELECT d.deployment_id, d.configuration_revision, d.key_set_revision,
            d.settings_digest, d.admission_revision, d.allowed_builds, d.pending,
            o.singleton IS NOT NULL AS owned,
            NOT pg_catalog.pg_is_in_recovery() AS on_primary
       FROM main.deployment_approval AS d
       LEFT JOIN main.broker_ownership AS o ON o.singleton
        AND o.holder_id=$1 AND o.generation=$2
        AND o.lease_until > pg_catalog.clock_timestamp()
      WHERE d.singleton";

fn primary(row: Option<Row>) -> Result<Option<Row>, DriverError> {
    if let Some(value) = &row
        && !value
            .try_get::<_, bool>("on_primary")
            .map_err(|_| DriverError::failed())?
    {
        return Err(DriverError::new(Outcome::NotApplied, Fault::Primary));
    }
    Ok(row)
}

impl Transaction {
    pub(in crate::postgresql) async fn authority_snapshot(
        &self,
        holder: Uuid,
        generation: i64,
    ) -> Result<Option<Row>, DriverError> {
        let row = self
            .query_typed_opt(
                AUTHORITY,
                &[(&holder, Type::UUID), (&generation, Type::INT8)],
            )
            .await?;
        primary(row)
    }
}

impl Driver {
    pub(in crate::postgresql) async fn dispatch_snapshot(
        &self,
        holder: Uuid,
        generation: i64,
    ) -> Result<Option<Row>, DriverError> {
        let deadline = Instant::now() + Class::Read.budget();
        let lease = self.pools.checkout(Class::Read, deadline).await?;
        // A single checkout owns the client. Poll the three operations in
        // wire order without waiting for a reply between them. Transaction
        // pooling pins the backend through ROLLBACK. Keep the combined query
        // future off the stack of each provider and streaming transport.
        let exchange = Box::pin(async {
            let client = lease.client();
            let begin = sql::begin(Class::Read);
            let params: &[(&(dyn ToSql + Sync), Type)] =
                &[(&holder, Type::UUID), (&generation, Type::INT8)];
            let (_, row, _) = tokio::try_join!(
                biased;
                client.batch_execute(&begin),
                client.query_typed_opt(AUTHORITY, params),
                client.batch_execute("ROLLBACK"),
            )
            .map_err(|error| DriverError::sql(error, false))?;
            primary(row)
        });
        // Drop detaches the physical connection on cancellation, timeout
        // or any failed command. Only three acknowledgements permit reuse.
        let error = match timeout_at(deadline, exchange).await {
            Ok(Ok(row)) if Instant::now() < deadline => {
                lease.return_idle();
                return Ok(row);
            }
            Ok(Err(error)) => error,
            _ => DriverError::deadline(false),
        };
        if error.invalidates_pool() {
            lease.invalidate();
        }
        Err(error)
    }
}

//! Sample deployment approval and ownership at one statement snapshot.
//! Dispatch and limit checks use read-only exchanges. Writers sample only after
//! their transaction has acquired the appropriate guard.
//! Never pipeline a mutation or a guarded read with its lock acquisition.
use super::{Class, Driver, DriverError, Fault, Outcome, Transaction, pool::Lease, sql};
use std::time::Duration;
use tokio::time::{Instant, timeout_at};
use tokio_postgres::{Client, Row, types::Type};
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

pub(crate) const SERVICE_LIMIT_SQL: &str =
    "SELECT principal_id,service,requests,window_seconds,created_at,created_by,updated_at,updated_by
       FROM main.principal_service_limits WHERE principal_id=$1 AND service=$2";

// The same primary observation is used on promotion, during routine polls
// and when a long preload would delay a policy check.
pub(crate) const REVISION_SQL: &str =
    "SELECT r.revision, r.tag, p.generation AS policy_generation, i.revision AS catalog_revision,
            r.imports_revision, r.resources_revision, r.oauth_revision
       FROM main.request_snapshot_revision AS r
       JOIN main.policy_revisions AS p ON p.id = 1
       JOIN main.imported_catalog_revision AS i ON i.singleton = 1
      WHERE r.singleton AND r.revision >= 0
        AND r.tag <> '00000000-0000-0000-0000-000000000000'
        AND NOT pg_catalog.pg_is_in_recovery()";
const POLICY_CHECK_BUDGET: Duration = Duration::from_secs(5);

/// Only these two known locking reads may accompany the authority read.
/// No arbitrary SQL, updates, or transaction control can enter this pipeline.
#[derive(Clone, Copy)]
pub(crate) enum UsageLookup<'a> {
    BrokerToken(&'a str),
    PersonalCredential {
        principal: &'a str,
        service: &'a str,
        name: &'a str,
    },
}

impl UsageLookup<'_> {
    pub(crate) fn sql(&self) -> &'static str {
        match self {
            Self::BrokerToken(_) => {
                "SELECT t.token_id,t.token_hash,t.principal_id,t.name,t.token_class,t.scopes_json,
                        t.created_at,t.expires_at,t.revoked_at,t.revoked_by,t.paused_at,t.paused_by,
                        t.last_used_at,t.created_by,p.kind,p.status,p.role,p.self_service_enabled
                   FROM main.broker_tokens t JOIN main.principals p ON t.principal_id=p.principal_id
                  WHERE t.token_hash=$1 FOR UPDATE OF t"
            }
            Self::PersonalCredential { .. } => {
                "SELECT c.credential_id,c.owner_principal_id,c.owner_kind,c.service,c.name,
                        c.profile,c.credential_kind,c.metadata_json,c.secret_backend,c.secret_ref,
                        c.material_version,c.status,m.secret_ciphertext,m.secret_nonce,m.key_id,
                        c.last_used_at,EXISTS(SELECT FROM main.imported_services WHERE service=$2)
                   FROM main.credentials c JOIN main.credential_secret_material m
                     ON m.secret_ref=c.secret_ref AND m.credential_id=c.credential_id
                  WHERE c.owner_kind='user' AND c.owner_principal_id=$1 AND c.service=$2 AND c.name=$3
                  FOR UPDATE OF c"
            }
        }
    }

    pub(super) async fn lock(self, client: &Client) -> Result<Option<Row>, tokio_postgres::Error> {
        match self {
            Self::BrokerToken(hash) => {
                client
                    .query_typed_opt(self.sql(), &[(&hash, Type::TEXT)])
                    .await
            }
            Self::PersonalCredential {
                principal,
                service,
                name,
            } => {
                client
                    .query_typed_opt(
                        self.sql(),
                        &[
                            (&principal, Type::TEXT),
                            (&service, Type::TEXT),
                            (&name, Type::TEXT),
                        ],
                    )
                    .await
            }
        }
    }
}

/// Keep the approval visible to the local gate even if a later read failed.
/// Only the gate may release the selected row to managed business logic.
pub(in crate::postgresql) struct ReadPair {
    pub(in crate::postgresql) authority: Option<Row>,
    pub(in crate::postgresql) lookup: Result<Option<Row>, DriverError>,
}

pub(super) async fn authority(
    client: &Client,
    holder: Uuid,
    generation: i64,
) -> Result<Option<Row>, tokio_postgres::Error> {
    client
        .query_typed_opt(
            AUTHORITY,
            &[(&holder, Type::UUID), (&generation, Type::INT8)],
        )
        .await
}

pub(super) fn primary(row: Option<Row>) -> Result<Option<Row>, DriverError> {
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
        static WRITER: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
            format!(
                "SELECT a.*, r.* FROM ({AUTHORITY}) a
                     LEFT JOIN ({REVISION_SQL}) r ON true"
            )
        });
        let row = self
            .query_typed_opt(
                if self.class() == Class::Exclusive {
                    &WRITER
                } else {
                    AUTHORITY
                },
                &[(&holder, Type::UUID), (&generation, Type::INT8)],
            )
            .await?;
        primary(row)
    }
}

/// Match a single selection at the same statement snapshot as ownership.
/// A missing service or action cannot hide a lost lease. Do not fetch secrets.
async fn dispatch_authority(
    client: &Client,
    holder: Uuid,
    generation: i64,
    selection: Option<(&str, Option<&str>)>,
) -> Result<Option<Row>, tokio_postgres::Error> {
    let Some((service, action)) = selection else {
        return authority(client, holder, generation).await;
    };
    static SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        format!(
        "SELECT auth.*, s.definition_json, s.status AS service_status, s.version AS service_version, s.execution_version,
                s.accepted_metadata_json, a.status AS action_status, a.version AS action_version,
                a.definition_hash, r.generation AS route_generation, r.content_hash,
                e.material_version AS execution_slot, t.material_version AS transport_slot
           FROM ({AUTHORITY}) AS auth
      LEFT JOIN main.imported_services s ON s.service=$3
      LEFT JOIN main.imported_actions a ON a.service=s.service AND a.action=$4
      LEFT JOIN main.imported_gateway_routes r ON r.service=s.service
      LEFT JOIN main.imported_secret_material e ON e.service=s.service AND e.purpose='execution'
      LEFT JOIN main.imported_secret_material t ON t.service=s.service AND t.purpose='transport'"
    )
    });
    client
        .query_typed_opt(
            SQL.as_str(),
            &[
                (&holder, Type::UUID),
                (&generation, Type::INT8),
                (&service, Type::TEXT),
                (&action, Type::TEXT),
            ],
        )
        .await
}

impl Driver {
    pub(in crate::postgresql) async fn dispatch_snapshot(
        &self,
        holder: Uuid,
        generation: i64,
        selection: Option<(&str, Option<&str>)>,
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
            let (_, row, _) = tokio::try_join!(
                biased;
                client.batch_execute(&begin),
                dispatch_authority(client, holder, generation, selection),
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

    /// A limit read shares its repeatable-read snapshot with the approval.
    /// The query never records a use. Acknowledged rollback ends the snapshot.
    pub(in crate::postgresql) async fn service_limit_snapshot(
        &self,
        holder: Uuid,
        generation: i64,
        principal: &str,
        service: &str,
    ) -> Result<ReadPair, DriverError> {
        let deadline = Instant::now() + Class::Snapshot.budget();
        let lease = self.pools.checkout(Class::Snapshot, deadline).await?;
        let exchange = Box::pin(async {
            let client = lease.client();
            let begin = sql::begin(Class::Snapshot);
            let params = [
                (
                    &principal as &(dyn tokio_postgres::types::ToSql + Sync),
                    Type::TEXT,
                ),
                (&service, Type::TEXT),
            ];
            let (opened, approval, limit, closed) = tokio::join!(
                biased;
                client.batch_execute(&begin),
                authority(client, holder, generation),
                client.query_typed_opt(SERVICE_LIMIT_SQL, &params),
                client.batch_execute("ROLLBACK"),
            );
            opened.map_err(|error| DriverError::sql(error, false))?;
            let authority = primary(approval.map_err(|error| DriverError::sql(error, false))?)?;
            let lookup = closed
                .and(limit)
                .map_err(|error| DriverError::sql(error, false));
            Ok(ReadPair { authority, lookup })
        });
        let result = match timeout_at(deadline, exchange).await {
            Ok(answer) if Instant::now() < deadline => answer,
            _ => Err(DriverError::deadline(false)),
        };
        match result.as_ref().and_then(|pair| pair.lookup.as_ref()) {
            Ok(_) => lease.return_idle(),
            Err(error) if error.invalidates_pool() => lease.invalidate(),
            Err(_) => {}
        }
        result
    }

    pub(crate) async fn poll_request_snapshot_revision(&self) -> Result<Row, DriverError> {
        let deadline = Instant::now() + Class::Preload.budget();
        let lease = self.pools.checkout(Class::Preload, deadline).await?;
        Self::revision_exchange(lease, deadline, Class::Preload).await
    }

    pub(crate) async fn try_policy_check(&self, budget: Duration) -> Result<Row, DriverError> {
        let deadline = Instant::now() + budget.min(POLICY_CHECK_BUDGET);
        let lease = self.pools.try_checkout_data(deadline).await?;
        Self::revision_exchange(lease, deadline, Class::Snapshot).await
    }

    /// Pipelining BEGIN, SELECT, and ROLLBACK keeps the observation to one
    /// exchange on either pool and pins a single backend through rollback.
    async fn revision_exchange(
        lease: Lease,
        deadline: Instant,
        class: Class,
    ) -> Result<Row, DriverError> {
        let exchange = Box::pin(async {
            let client = lease.client();
            let begin = sql::begin(class);
            let (_, row, _) = tokio::try_join!(
                biased;
                client.batch_execute(&begin),
                client.query_typed_one(REVISION_SQL, &[]),
                client.batch_execute("ROLLBACK"),
            )
            .map_err(|error| DriverError::sql(error, false))?;
            Ok::<Row, DriverError>(row)
        });
        let error = match timeout_at(deadline, exchange).await {
            Ok(Ok(row)) if Instant::now() < deadline => {
                lease.return_idle();
                return Ok(row);
            }
            Ok(Err(error)) => error,
            // The local observation budget can be much shorter than the
            // server's lock timeout. Discard this socket on cancellation,
            // without invalidating unrelated pools or prior evidence.
            _ => return Err(DriverError::deadline(false)),
        };
        if error.invalidates_pool() {
            lease.invalidate();
        }
        Err(error)
    }
}

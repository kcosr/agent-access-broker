//! Independent PostgreSQL audit destination. A serving owner, a retiring
//! owner and a read-only query all verify the same logical store. This code
//! never obtains a managed ownership guard or touches a managed relation.

mod config;
#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) use tests::fixture;

pub use config::AuditPostgresqlConfig;

use std::{sync::OnceLock, time::Duration};

use sha2::{Digest, Sha256};
use tokio::time::Instant;
use tokio_postgres::types::Type;
use uuid::Uuid;

use super::{
    driver::{Class, Driver, DriverError, Transaction},
    schema::{self, SchemaError},
};

const BASELINE: &str = include_str!("audit/001_audit.sql");
const VERSION: &str = "001_audit";
const OFFLINE_BUDGET: Duration = Duration::from_secs(10);
const PRUNE_LIMIT: i64 = 2_000;

/// Errors do not carry server diagnostics, SQL, endpoint names or event data.
#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    #[error(transparent)]
    Driver(#[from] DriverError),
    #[error("audit requires a non-nil store UUID")]
    InvalidId,
    #[error("audit storage requires a non-superuser on a writable PostgreSQL 16+ UTF-8 primary")]
    Environment,
    #[error("another PostgreSQL audit schema operation is in progress")]
    Busy,
    #[error("audit initialization requires a new or empty, exclusively owned schema")]
    Nonempty,
    #[error("PostgreSQL audit schema or migration ledger is incompatible")]
    Schema,
    #[error("PostgreSQL audit store identity does not match the approved destination")]
    Identity,
    #[error("PostgreSQL audit role does not have the required isolated privileges")]
    Privileges,
    #[error("audit retention requires a positive day count")]
    Retention,
}

type Result<T> = std::result::Result<T, AuditError>;

fn checksum() -> &'static str {
    static CHECKSUM: OnceLock<String> = OnceLock::new();
    CHECKSUM.get_or_init(|| format!("{:x}", Sha256::digest(BASELINE.as_bytes())))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Access {
    Init,
    Migrate,
    Verify,
    Read,
    Append,
    Prune,
}

impl Access {
    fn class(self) -> Class {
        match self {
            Self::Read | Self::Verify => Class::Snapshot,
            // Class::Offline and Class::Exclusive both take the managed lock.
            Self::Init | Self::Migrate | Self::Append | Self::Prune => Class::Auxiliary,
        }
    }
}

// A separate lock for audit DDL. Contending statements fail promptly even
// if a migration is in progress. The transaction-scoped guard also works
// with a transaction pooler. Every object reference is schema-qualified.
async fn prepare(tx: &Transaction, access: Access) -> Result<()> {
    tx.execute_typed("SET LOCAL search_path = pg_catalog,pg_temp", &[])
        .await?;
    let exclusive = matches!(access, Access::Init | Access::Migrate);
    let row = tx
        .query_typed_one(
            "SELECT CASE WHEN $1 THEN pg_try_advisory_xact_lock(1094795856, 2)
                    ELSE pg_try_advisory_xact_lock_shared(1094795856, 2) END,
                current_setting('is_superuser') = 'off'
                AND NOT pg_is_in_recovery()
                AND current_setting('server_version_num')::integer >= 160000
                AND current_setting('server_encoding') = 'UTF8'
                AND current_setting('client_encoding') = 'UTF8'
                AND set_config('synchronous_commit', 'on', true) = 'on'",
            &[(&exclusive, Type::BOOL)],
        )
        .await?;
    if !row.try_get(0).unwrap_or(false) {
        return Err(AuditError::Busy);
    }
    if !row.try_get(1).unwrap_or(false) {
        return Err(AuditError::Environment);
    }
    Ok(())
}

async fn catalog(tx: &Transaction) -> Result<[u8; 32]> {
    schema::catalog_for(tx, "broker_audit")
        .await
        .map_err(|err| match err {
            SchemaError::Driver(err) => AuditError::Driver(err),
            _ => AuditError::Schema,
        })
}

async fn install(tx: &Transaction, store_id: Uuid) -> Result<()> {
    let existing = tx
        .query_typed_opt(
            "SELECT n.nspowner = current_user::regrole::oid
             AND NOT EXISTS (
                 SELECT FROM pg_depend WHERE refclassid = 'pg_namespace'::regclass
                   AND refobjid = n.oid AND classid <> 'pg_default_acl'::regclass
             )
             AND NOT EXISTS (
                 SELECT FROM aclexplode(coalesce(n.nspacl, acldefault('n',n.nspowner))) a
                 WHERE a.privilege_type = 'CREATE' AND a.grantee <> n.nspowner
             )
         FROM pg_namespace n WHERE n.nspname = 'broker_audit'",
            &[],
        )
        .await?;
    match existing {
        None => tx.batch_execute("CREATE SCHEMA broker_audit").await?,
        Some(row) if row.try_get(0).unwrap_or(false) => (),
        _ => return Err(AuditError::Nonempty),
    }
    tx.batch_execute("REVOKE ALL ON SCHEMA broker_audit FROM PUBLIC")
        .await?;
    tx.batch_execute(BASELINE).await?;
    let digest = catalog(tx).await?;
    let count = tx
        .execute_typed(
            "INSERT INTO broker_audit.schema_migrations(version,store_id,checksum,catalog_digest)
         VALUES ($1,$2,$3,$4)",
            &[
                (&VERSION, Type::TEXT),
                (&store_id, Type::UUID),
                (&checksum(), Type::TEXT),
                (&digest.as_slice(), Type::BYTEA),
            ],
        )
        .await?;
    if count != 1 {
        return Err(AuditError::Schema);
    }
    Ok(())
}

/// The DDL owner, service and retention logins are distinct. A query may
/// still run when the service has lost its INSERT privilege. Neither serving
/// lane may possess UPDATE, DELETE or schema-changing privileges.
async fn check(tx: &Transaction, store_id: Uuid, access: Access) -> Result<()> {
    let digest = catalog(tx).await?;
    let rows = tx.query_typed(
        "SELECT m.store_id,
                m.version = $1 AND m.checksum = $2 AND m.catalog_digest = $3
                    AND isfinite(m.applied_at),
                n.nspowner = current_user::regrole::oid,
                NOT pg_has_role(n.nspowner,'MEMBER')
                    AND has_schema_privilege(n.oid,'USAGE')
                    AND NOT has_schema_privilege(n.oid,'CREATE')
                    AND has_table_privilege('broker_audit.schema_migrations','SELECT')
                    AND NOT has_table_privilege('broker_audit.schema_migrations','DELETE,TRUNCATE,TRIGGER')
                    AND NOT has_any_column_privilege('broker_audit.schema_migrations','INSERT,UPDATE')
                    AND has_table_privilege('broker_audit.events','SELECT')
                    AND NOT has_table_privilege('broker_audit.events','TRUNCATE,TRIGGER')
                    AND NOT has_any_column_privilege('broker_audit.events','UPDATE'),
                has_table_privilege('broker_audit.events','INSERT'),
                has_any_column_privilege('broker_audit.events','INSERT'),
                has_table_privilege('broker_audit.events','DELETE')
         FROM broker_audit.schema_migrations m CROSS JOIN pg_namespace n
         WHERE n.nspname = 'broker_audit' LIMIT 2",
        &[(&VERSION, Type::TEXT), (&checksum(), Type::TEXT), (&digest.as_slice(), Type::BYTEA)],
    ).await?;
    let [row] = rows.as_slice() else {
        return Err(AuditError::Schema);
    };
    if !row.try_get(1).unwrap_or(false) {
        return Err(AuditError::Schema);
    }
    if row.try_get::<_, Uuid>(0).ok() != Some(store_id) {
        return Err(AuditError::Identity);
    }
    let flag = |index: usize| {
        row.try_get::<_, bool>(index)
            .map_err(|_| AuditError::Privileges)
    };
    let owner = flag(2)?;
    let restricted = flag(3)?;
    let insert = flag(4)?;
    let any_insert = flag(5)?;
    let delete = flag(6)?;
    let allowed = match access {
        Access::Init | Access::Migrate => owner,
        Access::Read => restricted && !delete,
        Access::Append => restricted && insert && !delete,
        Access::Prune => restricted && !any_insert && delete,
        Access::Verify => owner || (restricted && insert && !delete),
    };
    if !allowed {
        return Err(AuditError::Privileges);
    }
    Ok(())
}

async fn begin(
    driver: &Driver,
    store_id: Uuid,
    deadline: Instant,
    access: Access,
) -> Result<Transaction> {
    if store_id.is_nil() {
        return Err(AuditError::InvalidId);
    }
    let tx = driver.begin_until(access.class(), deadline).await?;
    let result = async {
        prepare(&tx, access).await?;
        if access == Access::Init {
            install(&tx, store_id).await?;
        }
        check(&tx, store_id, access).await
    }
    .await;
    if let Err(error) = result {
        let _ = tx.rollback().await;
        return Err(error);
    }
    Ok(tx)
}

pub(crate) async fn begin_read(
    driver: &Driver,
    store_id: Uuid,
    deadline: Instant,
) -> Result<Transaction> {
    begin(driver, store_id, deadline, Access::Read).await
}

pub(crate) async fn begin_write(
    driver: &Driver,
    store_id: Uuid,
    deadline: Instant,
) -> Result<Transaction> {
    begin(driver, store_id, deadline, Access::Append).await
}

async fn offline(
    config: &AuditPostgresqlConfig,
    store_id: Uuid,
    access: Access,
) -> Result<Transaction> {
    begin(
        &config.writer_driver(),
        store_id,
        Instant::now() + OFFLINE_BUDGET,
        access,
    )
    .await
}

/// Install the first migration under the audit schema owner's login.
/// Existing stores are never reset or adopted.
pub async fn init(config: &AuditPostgresqlConfig, store_id: Uuid) -> Result<()> {
    offline(config, store_id, Access::Init)
        .await?
        .commit()
        .await?;
    Ok(())
}

/// The only supported version is the checksummed baseline. An up-to-date
/// owner migration verifies it without rewriting the ledger or events.
pub async fn migrate(config: &AuditPostgresqlConfig, store_id: Uuid) -> Result<()> {
    offline(config, store_id, Access::Migrate)
        .await?
        .commit()
        .await?;
    Ok(())
}

/// Check identity, permissions, structural fingerprint and migration ledger.
pub async fn verify(config: &AuditPostgresqlConfig, store_id: Uuid) -> Result<()> {
    offline(config, store_id, Access::Verify)
        .await?
        .commit()
        .await?;
    Ok(())
}

/// Remove at most 2,000 expired events under a separate retention role.
/// Use the database clock so every node sees the same retention boundary.
pub async fn prune(
    config: &AuditPostgresqlConfig,
    store_id: Uuid,
    retention_days: u32,
) -> Result<u64> {
    if retention_days == 0 {
        return Err(AuditError::Retention);
    }
    let tx = offline(config, store_id, Access::Prune).await?;
    let result = tx
        .execute_typed(
            "DELETE FROM broker_audit.events WHERE audit_id IN (
           SELECT audit_id FROM broker_audit.events
           WHERE ts_us < greatest(
               floor(extract(epoch FROM statement_timestamp()) * 1000000
                     - $1::numeric * 86400000000),
               '-9223372036854775808'::numeric
           )::bigint
           ORDER BY ts_us, audit_id LIMIT $2
         )",
            &[
                (&i64::from(retention_days), Type::INT8),
                (&PRUNE_LIMIT, Type::INT8),
            ],
        )
        .await;
    match result {
        Ok(removed) => {
            tx.commit().await?;
            Ok(removed)
        }
        Err(error) => {
            let _ = tx.rollback().await;
            Err(error.into())
        }
    }
}

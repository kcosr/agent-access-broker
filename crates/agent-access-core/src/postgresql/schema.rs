//! PostgreSQL admission and offline provisioning. Only a completed, checksummed
//! ledger is a supported predecessor. A failed import never becomes an upgrade.

use std::sync::OnceLock;

use rand::{RngCore, rngs::OsRng};
use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio_postgres::types::Type;
use uuid::Uuid;

use super::{
    deployment::{self, DeploymentApproval, DeploymentError},
    driver::{Class, Driver, DriverError, Outcome, Transaction},
    late_return, ownership,
};

mod ledger;
use ledger::{Ledger, Record};

#[cfg(test)]
mod tests;

pub const VERSION: &str = "003_request_snapshot_coverage";
const REQUEST_SNAPSHOT: &str = include_str!("schema/request_snapshot.sql");
const REQUEST_COVERAGE: &str = include_str!("schema/request_snapshot_coverage.sql");
// Immutable 001 SQL. Fresh stores and SQLite copies establish precisely
// this baseline before applying the same upgrade as a stopped installation.
const SCHEMA: &[&str] = &[
    include_str!("schema/ledger.sql"),
    include_str!("schema/business.sql"),
    deployment::DDL,
    ownership::DDL,
    ownership::OFFER_DDL,
    late_return::DDL,
];

const TRIGGERS: &str = include_str!("schema/triggers.sql");
const SEED: &str = "
    INSERT INTO main.policy_revisions(id, generation, updated_at, updated_by)
        VALUES (1, 0, '1970-01-01T00:00:00Z', 'system');
    INSERT INTO main.imported_catalog_revision(singleton, revision) VALUES (1, 0);";
const SEED_STREAM: &str = "
    INSERT INTO main.access_key_snapshot_sequence(singleton, stream_id, generation)
    VALUES (1, $1, $2)";
const PRIVILEGES: &str = "
    REVOKE ALL ON ALL TABLES IN SCHEMA main FROM PUBLIC;
    REVOKE ALL ON ALL SEQUENCES IN SCHEMA main FROM PUBLIC;
    REVOKE ALL ON ALL FUNCTIONS IN SCHEMA main FROM PUBLIC;";

/// An operation ID identifies a particular commit, including across a lost reply.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SchemaInfo {
    pub version: &'static str,
    pub checksum: String,
    pub operation_id: Uuid,
}

#[derive(Clone, Debug, thiserror::Error)]
pub enum SchemaError {
    #[error(transparent)]
    Driver(#[from] DriverError),
    #[error("managed PostgreSQL requires a writable UTF-8 primary and a non-superuser role")]
    Environment,
    #[error("expected an absent or empty, exclusively owned managed schema")]
    Nonempty,
    #[error("managed schema is missing or import is incomplete")]
    Incomplete,
    #[error("managed schema version or checksum is incompatible")]
    Incompatible,
    #[error("managed schema differs from its installed definition")]
    Drift,
    #[error("managed deployment approval is missing or invalid")]
    Deployment,
    #[error("managed data failed integrity checks")]
    Integrity,
    #[error("managed database change could not be confirmed. Verify before proceeding")]
    Unconfirmed,
    #[error("offline operation requires a stopped service")]
    Active,
    #[error("schema migration requires the owner of the managed schema")]
    Owner,
}

impl SchemaError {
    pub fn as_driver(&self) -> Option<&DriverError> {
        match self {
            Self::Driver(e) => Some(e),
            _ => None,
        }
    }
}

impl From<DeploymentError> for SchemaError {
    fn from(error: DeploymentError) -> Self {
        match error {
            DeploymentError::Driver(e) => Self::Driver(e),
            _ => Self::Deployment,
        }
    }
}

type Result<T> = std::result::Result<T, SchemaError>;

fn script_checksum(extra: &[&str]) -> String {
    let mut hash = Sha256::new();
    for sql in SCHEMA
        .iter()
        .copied()
        .chain([ownership::SEED_SQL, SEED, SEED_STREAM, TRIGGERS, PRIVILEGES])
        .chain(extra.iter().copied())
    {
        hash.update((sql.len() as u64).to_be_bytes());
        hash.update(sql.as_bytes());
    }
    format!("{:x}", hash.finalize())
}

fn baseline_checksum() -> &'static str {
    static VALUE: OnceLock<String> = OnceLock::new();
    VALUE.get_or_init(|| script_checksum(&[]))
}

fn snapshot_checksum() -> &'static str {
    static VALUE: OnceLock<String> = OnceLock::new();
    VALUE.get_or_init(|| script_checksum(&[REQUEST_SNAPSHOT, PRIVILEGES]))
}

pub fn checksum() -> &'static str {
    static VALUE: OnceLock<String> = OnceLock::new();
    VALUE.get_or_init(|| {
        script_checksum(&[REQUEST_SNAPSHOT, PRIVILEGES, REQUEST_COVERAGE, PRIVILEGES])
    })
}

async fn environment(tx: &Transaction) -> Result<()> {
    let row = tx
        .query_typed_one(
            "SELECT current_setting('server_encoding') = 'UTF8'
            AND current_setting('client_encoding') = 'UTF8'
            AND current_setting('server_version_num')::integer >= 160000
            AND current_setting('is_superuser') = 'off' AND NOT pg_is_in_recovery()",
            &[],
        )
        .await?;
    if !row
        .try_get::<_, bool>(0)
        .map_err(|_| SchemaError::Environment)?
    {
        return Err(SchemaError::Environment);
    }
    Ok(())
}

/// DDL is deliberately restricted to a fresh namespace. Never drop objects or
/// complete an abandoned tool's target on behalf of a later invocation.
pub(super) async fn bootstrap(tx: &Transaction, approval: &DeploymentApproval) -> Result<()> {
    if tx.class() != Class::Offline {
        return Err(SchemaError::Active);
    }
    environment(tx).await?;
    let namespace = tx.query_typed_opt(
        "SELECT n.nspowner = current_user::regrole::oid
             AND NOT EXISTS (SELECT FROM pg_class WHERE relnamespace = n.oid)
             AND NOT EXISTS (SELECT FROM pg_proc WHERE pronamespace = n.oid)
             AND NOT EXISTS (SELECT FROM pg_type WHERE typnamespace = n.oid)
             AND NOT EXISTS (SELECT FROM pg_depend WHERE refclassid = 'pg_namespace'::regclass AND refobjid = n.oid
                             AND classid <> 'pg_default_acl'::regclass)
             AND NOT EXISTS (SELECT FROM aclexplode(coalesce(n.nspacl, acldefault('n', n.nspowner))) a
                             WHERE a.privilege_type = 'CREATE' AND a.grantee <> n.nspowner)
         FROM pg_namespace n WHERE n.nspname = 'main'",
        &[],
    ).await?;
    match namespace {
        None => tx.batch_execute("CREATE SCHEMA main").await?,
        Some(row) if row.try_get(0).unwrap_or(false) => (),
        _ => return Err(SchemaError::Nonempty),
    }
    tx.batch_execute("REVOKE ALL ON SCHEMA main FROM PUBLIC")
        .await?;
    for statement in SCHEMA {
        tx.batch_execute(statement).await?;
    }
    tx.batch_execute(PRIVILEGES).await?;
    deployment::bootstrap(tx, approval).await?;
    tx.batch_execute(ownership::SEED_SQL).await?;
    Ok(())
}

pub(super) async fn install_triggers(tx: &Transaction) -> Result<()> {
    tx.batch_execute(TRIGGERS).await?;
    tx.batch_execute(PRIVILEGES).await?;
    Ok(())
}

/// Never hash relation OIDs or data-dependent state. Keep the catalog stamp
/// distinct from the portable checksum of the compiled migration scripts.
pub(super) async fn catalog(tx: &Transaction) -> Result<[u8; 32]> {
    // Deparsed CHECKs include interval literals. A role, pooler or restore
    // can default to a different output style without changing any schema.
    tx.query_typed_one(
        "SELECT pg_catalog.set_config('IntervalStyle','postgres',true),
                pg_catalog.set_config('quote_all_identifiers','off',true),
                pg_catalog.set_config('standard_conforming_strings','on',true)",
        &[],
    )
    .await?;
    let row = tx
        .query_typed_one(include_str!("schema/catalog.sql"), &[])
        .await?;
    if !row.try_get::<_, bool>(1).map_err(|_| SchemaError::Drift)? {
        return Err(SchemaError::Drift);
    }
    let bytes: &[u8] = row.try_get(0).map_err(|_| SchemaError::Drift)?;
    bytes.try_into().map_err(|_| SchemaError::Drift)
}

async fn singletons(tx: &Transaction) -> Result<()> {
    let row = tx
        .query_typed_one(
            "SELECT EXISTS(SELECT FROM main.policy_revisions WHERE id=1)
            AND EXISTS(SELECT FROM main.imported_catalog_revision WHERE singleton=1)
            AND EXISTS(SELECT FROM main.access_key_snapshot_sequence WHERE singleton=1)
            AND EXISTS(SELECT FROM main.broker_ownership WHERE singleton)
            AND EXISTS(SELECT FROM main.deployment_approval WHERE singleton)",
            &[],
        )
        .await?;
    if !row
        .try_get::<_, bool>(0)
        .map_err(|_| SchemaError::Integrity)?
    {
        return Err(SchemaError::Integrity);
    }
    Ok(())
}

pub(super) async fn integrity(tx: &Transaction) -> Result<()> {
    singletons(tx).await?;
    DeploymentApproval::read(tx).await?;
    let row = tx
        .query_typed_one(include_str!("schema/integrity.sql"), &[])
        .await?;
    if !row
        .try_get::<_, bool>(0)
        .map_err(|_| SchemaError::Integrity)?
    {
        return Err(SchemaError::Integrity);
    }
    Ok(())
}

pub(super) async fn seal(tx: &Transaction, digest: [u8; 32]) -> Result<SchemaInfo> {
    // Imported rows never populate PostgreSQL-only authority or routing state.
    let clean = tx
        .query_typed_one(
            "SELECT NOT EXISTS(SELECT FROM main.broker_mutation)
                AND NOT EXISTS(SELECT FROM main.broker_route_offer)
                AND NOT EXISTS(SELECT FROM main.oauth_refresh_permits)
                AND NOT EXISTS(SELECT FROM main.oauth_refresh_results)",
            &[],
        )
        .await?;
    if !clean
        .try_get::<_, bool>(0)
        .map_err(|_| SchemaError::Integrity)?
    {
        return Err(SchemaError::Integrity);
    }
    let baseline = Record::install_baseline(tx, digest).await?;
    upgrade(tx, &baseline, None).await
}

async fn revision(tx: &Transaction) -> Result<i64> {
    let row = tx
        .query_typed_opt(
            "SELECT revision FROM main.request_snapshot_revision
         WHERE singleton AND revision >= 0 AND tag <> '00000000-0000-0000-0000-000000000000'",
            &[],
        )
        .await?
        .ok_or(SchemaError::Integrity)?;
    row.try_get(0).map_err(|_| SchemaError::Integrity)
}

/// Fresh installations, imports and 001 upgrades install the revision
/// table first. A stopped 002 installation keeps its existing row and tag.
/// Missing ledger entries, triggers and grants all commit together.
async fn upgrade(
    tx: &Transaction,
    baseline: &Record,
    snapshot: Option<Record>,
) -> Result<SchemaInfo> {
    if tx.class() != Class::Offline {
        return Err(SchemaError::Active);
    }
    let owner = tx.query_typed_opt(
        "SELECT 1 FROM pg_namespace WHERE nspname='main' AND nspowner=current_user::regrole::oid",
        &[],
    ).await?;
    if owner.is_none() {
        return Err(SchemaError::Owner);
    }
    let snapshot = match snapshot {
        Some(record) => {
            revision(tx).await?;
            record
        }
        None => {
            tx.batch_execute(REQUEST_SNAPSHOT).await?;
            tx.batch_execute(PRIVILEGES).await?;
            if revision(tx).await? != 0 {
                return Err(SchemaError::Integrity);
            }
            baseline.install_snapshot(tx).await?
        }
    };
    tx.batch_execute(REQUEST_COVERAGE).await?;
    tx.batch_execute(PRIVILEGES).await?;
    baseline.install_current(tx, &snapshot).await
}

/// Lightweight recheck after full admission, including during renewal.
pub(crate) async fn check_ledger(tx: &Transaction) -> Result<SchemaInfo> {
    Ledger::read(tx).await?.require_current()
}

/// Admission for an existing store. No configuration can turn it into init.
pub(crate) async fn admit(tx: &Transaction) -> Result<SchemaInfo> {
    environment(tx).await?;
    let ledger = Ledger::read(tx).await?;
    ledger.check_catalog(tx).await?;
    let info = ledger.require_current()?;
    singletons(tx).await?;
    revision(tx).await?;
    Ok(info)
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct OfflineOwner {
    generation: i64,
    holder: Option<Uuid>,
}

impl OfflineOwner {
    // An expired holder may still be recorded after an unclean stop. Never
    // clear it here. An ordered readback must match that exact stopped term.
    async fn read(tx: &Transaction) -> Result<Self> {
        let row = tx
            .query_typed_opt(
                "SELECT generation,holder_id FROM main.broker_ownership
             WHERE singleton AND (holder_id IS NULL OR lease_until <= clock_timestamp())",
                &[],
            )
            .await?
            .ok_or(SchemaError::Active)?;
        Ok(Self {
            generation: row.try_get(0).map_err(|_| SchemaError::Integrity)?,
            holder: row.try_get(1).map_err(|_| SchemaError::Integrity)?,
        })
    }
}

pub(super) async fn commit(
    tx: Transaction,
    driver: &Driver,
    expected: &DeploymentApproval,
    generation: i64,
    info: SchemaInfo,
    permitted: impl FnOnce() -> bool,
) -> Result<SchemaInfo> {
    let owner = OfflineOwner {
        generation,
        holder: None,
    };
    confirm(tx, driver, expected, owner, info, permitted).await
}

/// Settle an ambiguous final commit only by a fresh, ordered observation of
/// this operation, this approved deployment and this exact stopped term.
async fn confirm(
    tx: Transaction,
    driver: &Driver,
    expected: &DeploymentApproval,
    owner: OfflineOwner,
    info: SchemaInfo,
    permitted: impl FnOnce() -> bool,
) -> Result<SchemaInfo> {
    match tx.commit_if(permitted).await {
        Ok(()) => return Ok(info),
        Err(e) if e.outcome() != Outcome::Unknown => return Err(e.into()),
        Err(_) => (),
    }
    async {
        let tx = driver.begin(Class::Offline).await?;
        let (tx, ()) = ownership::prepare_transaction(tx, async |tx| {
            if OfflineOwner::read(tx).await? != owner
                || admit(tx).await? != info
                || DeploymentApproval::read(tx).await? != *expected
            {
                return Err(SchemaError::Unconfirmed);
            }
            Ok(())
        })
        .await?;
        tx.commit().await?;
        Ok(info)
    }
    .await
    .map_err(|_: SchemaError| SchemaError::Unconfirmed)
}

async fn initialize_baseline(tx: &Transaction, approval: &DeploymentApproval) -> Result<[u8; 32]> {
    bootstrap(tx, approval).await?;
    tx.batch_execute(SEED).await?;
    let mut bytes = [0_u8; 16];
    OsRng.fill_bytes(&mut bytes);
    let stream = format!("{:032x}", u128::from_be_bytes(bytes));
    let start = 0_u64.to_be_bytes();
    tx.execute_typed(
        SEED_STREAM,
        &[(&stream, Type::TEXT), (&start.as_slice(), Type::BYTEA)],
    )
    .await?;
    install_triggers(tx).await?;
    integrity(tx).await?;
    catalog(tx).await
}

/// Provision an empty managed deployment and seed exactly three business rows.
pub async fn initialize(driver: &Driver, approval: &DeploymentApproval) -> Result<SchemaInfo> {
    let tx = driver.begin(Class::Offline).await?;
    let (tx, info) = ownership::prepare_transaction(tx, async |tx| {
        let digest = initialize_baseline(tx, approval).await?;
        seal(tx, digest).await
    })
    .await?;
    commit(tx, driver, approval, 0, info, || true).await
}

/// Offline structural and relational verification in a single read snapshot.
/// Key-ring readiness and runtime approval are separate admission requirements.
pub async fn verify(driver: &Driver) -> Result<SchemaInfo> {
    let tx = driver.begin(Class::Integrity).await?;
    let (tx, info) = ownership::prepare_transaction(tx, async |tx| {
        let info = admit(tx).await?;
        integrity(tx).await?;
        Ok::<_, SchemaError>(info)
    })
    .await?;
    tx.commit().await?;
    Ok(info)
}

/// Only an intact, stopped PostgreSQL installation may advance. Never infer
/// a migration path from SQLite history or from a partially loaded target.
pub async fn migrate(driver: &Driver, expected_deployment_id: Uuid) -> Result<SchemaInfo> {
    let tx = driver.begin(Class::Offline).await?;
    let (tx, (info, deployment, owner)) = ownership::prepare_transaction(tx, async |tx| {
        environment(tx).await?;
        let ledger = Ledger::read(tx).await?;
        ledger.check_catalog(tx).await?;
        singletons(tx).await?;
        let deployment = DeploymentApproval::read(tx).await?;
        if deployment.deployment_id != expected_deployment_id || deployment.pending {
            return Err(SchemaError::Deployment);
        }
        let owner = OfflineOwner::read(tx).await?;
        integrity(tx).await?;
        let info = match ledger.current {
            Some(record) => {
                revision(tx).await?;
                record.info
            }
            None => upgrade(tx, &ledger.baseline, ledger.snapshot).await?,
        };
        Ok((info, deployment, owner))
    })
    .await?;
    confirm(tx, driver, &deployment, owner, info, || true).await
}

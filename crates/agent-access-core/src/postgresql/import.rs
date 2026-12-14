//! Offline, one-way import of the final managed SQLite release. Source
//! admission and copying share a single read snapshot. No live code selects
//! SQLite on PostgreSQL failure.

mod catalog;
mod records;
mod row;
mod source;
mod target;
#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) use tests::legacy_snapshot;

use std::{fmt, path::PathBuf, sync::Arc};

use serde::Serialize;
use tokio::{sync::mpsc, task::spawn_blocking};

use super::{
    deployment::{DeploymentApproval, DeploymentError},
    driver::{Driver, DriverError},
    ownership::OwnershipError,
    schema::{SchemaError, SchemaInfo},
};
use crate::CredentialKeyRing;
use source::Source;

pub const SOURCE_VERSION: &str = "046_microsoft_membership_lifetime";

/// Private operator evidence. Never send per-table fingerprints to the
/// application log, public status, metrics or audit.
#[derive(Clone, Eq, PartialEq, Serialize)]
pub struct TableFingerprint {
    pub table: String,
    pub rows: u64,
    pub sha256: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Counters {
    pub flow: i64,
    pub request: i64,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportReport {
    pub source_version: &'static str,
    pub rows: u64,
    pub tables: Vec<TableFingerprint>,
    pub counters: Counters,
    /// Present only for an admitted, verified target.
    pub schema: Option<SchemaInfo>,
}

impl fmt::Debug for ImportReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImportReport")
            .field("source_version", &self.source_version)
            .field("rows", &self.rows)
            .field("tables", &self.tables.len())
            .field("schema", &self.schema)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, thiserror::Error)]
#[serde(rename_all = "snake_case")]
pub enum IssueKind {
    #[error("literal NUL in text")]
    Nul,
    #[error("invalid UTF-8")]
    Utf8,
    #[error("invalid SQLite storage class")]
    Storage,
    #[error("null key or required field")]
    Null,
    #[error("invalid JSON syntax")]
    Json,
}

/// Names are taken only from the trusted schema. A row number is relative
/// to a single table ordered by its complete primary key.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceIssue {
    pub table: String,
    pub column: String,
    pub first_row: u64,
    pub count: u64,
    pub kind: IssueKind,
}

#[derive(Debug, Default, Serialize)]
pub struct SourceIssues(pub Vec<SourceIssue>);

impl SourceIssues {
    fn add(&mut self, table: &str, column: &str, row: u64, kind: IssueKind) {
        if let Some(issue) = self
            .0
            .iter_mut()
            .find(|e| e.table == table && e.column == column && e.kind == kind)
        {
            issue.count += 1;
        } else {
            self.0.push(SourceIssue {
                table: table.to_owned(),
                column: column.to_owned(),
                first_row: row,
                count: 1,
                kind,
            });
        }
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Display for SourceIssues {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for issue in &self.0 {
            write!(
                f,
                " {}.{} row {} ({}, {} affected)",
                issue.table, issue.column, issue.first_row, issue.kind, issue.count
            )?;
        }
        Ok(())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ImportError {
    #[error(
        "expected a readable private SQLite backup with single-link regular files (0400 or 0600 on Unix)"
    )]
    Open,
    #[error(
        "expected an unlocked, stopped, standalone SQLite backup. Make a consistent checkpointed backup with no WAL, SHM or journal files. Never remove sidecars by hand"
    )]
    Unstable,
    #[error("invalid or incompatible managed SQLite schema, ledger or encoding")]
    Format,
    #[error("cannot read the managed SQLite snapshot")]
    Read,
    #[error("incompatible SQLite data.{0}")]
    Rows(SourceIssues),
    #[error("SQLite integrity or row relationships are invalid")]
    Integrity,
    #[error("source records, required keys or authenticated material are invalid")]
    Material,
    #[error("invalid, inconsistent or exhausted allocation counter")]
    Sequence,
    #[error("source copy interrupted")]
    Interrupted,
    #[error("offline ownership is no longer confirmed")]
    Ownership,
    #[error("target schema or deployment changed before verification")]
    Target,
    #[error("PostgreSQL rejected {table} rows {first} through {last} in primary-key order")]
    RejectedPage {
        table: String,
        first: u64,
        last: u64,
    },
    #[error("target contents differ for table {0}")]
    Mismatch(String),
    #[error(transparent)]
    Driver(#[from] DriverError),
    #[error(transparent)]
    Schema(#[from] SchemaError),
}

impl From<rusqlite::Error> for ImportError {
    fn from(_: rusqlite::Error) -> Self {
        Self::Read
    }
}
impl From<DeploymentError> for ImportError {
    fn from(e: DeploymentError) -> Self {
        Self::Schema(e.into())
    }
}
impl From<OwnershipError> for ImportError {
    fn from(e: OwnershipError) -> Self {
        match e {
            OwnershipError::Driver(error) => Self::Driver(error),
            _ => Self::Ownership,
        }
    }
}

type Result<T> = std::result::Result<T, ImportError>;

/// Full source preflight, with no target connection, writes or repairs.
pub async fn verify_source(path: PathBuf, keys: Option<CredentialKeyRing>) -> Result<ImportReport> {
    spawn_blocking(move || {
        let source = Source::prepare(&path, keys.as_ref())?;
        Ok(source.plan.report.clone())
    })
    .await
    .map_err(|_| ImportError::Interrupted)?
}

/// Requires a stopped source and inhibited service starts. A failed target
/// is left unsealed for investigation. Retry on a separate empty target.
pub async fn import_sqlite(
    driver: &Driver,
    deployment: &DeploymentApproval,
    path: PathBuf,
    keys: Option<CredentialKeyRing>,
) -> Result<ImportReport> {
    let source = spawn_blocking(move || Source::prepare(&path, keys.as_ref()))
        .await
        .map_err(|_| ImportError::Interrupted)??;
    let plan = Arc::clone(&source.plan);
    let target = target::Target::start(driver, deployment).await?;
    let (sender, mut receiver) = mpsc::channel(1);
    let reader = spawn_blocking(move || source.stream(sender));
    while let Some(batch) = receiver.recv().await {
        target.write(batch).await?;
    }
    reader.await.map_err(|_| ImportError::Interrupted)??;
    let schema = target.finish(&plan).await?;
    Ok(ImportReport {
        schema: Some(schema),
        ..plan.report.clone()
    })
}

/// Create an empty 046 fixture for operator and importer tests.
/// Refuse to reuse or modify an existing file.
#[cfg(any(test, feature = "test-support"))]
pub fn create_test_source(path: &std::path::Path) {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path).unwrap();
    let db = rusqlite::Connection::open(path).unwrap();
    db.execute_batch("PRAGMA foreign_keys=ON; BEGIN IMMEDIATE;")
        .unwrap();
    for (version, checksum, sql) in catalog::CATALOG {
        db.execute_batch(sql).unwrap();
        db.execute(
            "INSERT INTO schema_migrations VALUES(?1,?2,'2026-12-14T00:00:00Z')",
            [version, checksum],
        )
        .unwrap();
    }
    db.execute_batch("COMMIT;").unwrap();
}

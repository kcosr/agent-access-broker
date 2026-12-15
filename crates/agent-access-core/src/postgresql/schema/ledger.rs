//! Accept a contiguous migration prefix only. Serving requires the full
//! ledger. A catalog fingerprint is installation-specific.

use tokio_postgres::Row;

use super::{
    Digest, Result, SchemaError, SchemaInfo, Sha256, Transaction, Type, Uuid, VERSION,
    baseline_checksum, catalog, checksum, snapshot_checksum,
};

pub(super) const BASELINE: &str = "001_managed_postgresql";
pub(super) const SNAPSHOT: &str = "002_request_snapshot_revision";

pub(super) struct Record {
    pub info: SchemaInfo,
    digest: [u8; 32],
}

pub(super) struct Ledger {
    pub baseline: Record,
    pub snapshot: Option<Record>,
    pub current: Option<Record>,
}

impl Ledger {
    pub async fn read(tx: &Transaction) -> Result<Self> {
        let rows = tx
            .query_typed(
                "SELECT version,checksum,catalog_digest,operation_id,isfinite(applied_at)
                 FROM main.schema_migrations ORDER BY version LIMIT 4",
                &[],
            )
            .await
            .map_err(|error| match error.code().map(|code| code.code()) {
                Some("42P01" | "3F000") => SchemaError::Incomplete,
                Some("42703" | "42804") => SchemaError::Incompatible,
                _ => SchemaError::Driver(error),
            })?;
        let (first, second, last) = match rows.as_slice() {
            [] => return Err(SchemaError::Incomplete),
            [first] => (first, None, None),
            [first, second] => (first, Some(second), None),
            [first, second, last] => (first, Some(second), Some(last)),
            _ => return Err(SchemaError::Incompatible),
        };
        Ok(Self {
            baseline: Record::parse(first, BASELINE, baseline_checksum())?,
            snapshot: second
                .map(|row| Record::parse(row, SNAPSHOT, snapshot_checksum()))
                .transpose()?,
            current: last
                .map(|row| Record::parse(row, VERSION, checksum()))
                .transpose()?,
        })
    }

    pub fn require_current(self) -> Result<SchemaInfo> {
        self.current
            .map(|record| record.info)
            .ok_or(SchemaError::Incompatible)
    }

    pub async fn check_catalog(&self, tx: &Transaction) -> Result<()> {
        let actual = catalog(tx).await?;
        let matches = match (&self.snapshot, &self.current) {
            (None, None) => self.baseline.digest == actual,
            (Some(snapshot), None) => snapshot.digest == self.baseline.link(actual),
            (Some(snapshot), Some(current)) => {
                current.digest == self.baseline.link(snapshot.link(actual))
            }
            (None, Some(_)) => return Err(SchemaError::Incompatible),
        };
        if !matches {
            return Err(SchemaError::Drift);
        }
        Ok(())
    }
}

impl Record {
    fn parse(row: &Row, version: &'static str, checksum: &str) -> Result<Self> {
        let invalid = |_| SchemaError::Incompatible;
        let operation_id: Uuid = row.try_get(3).map_err(invalid)?;
        if row.try_get::<_, &str>(0).map_err(invalid)? != version
            || row.try_get::<_, &str>(1).map_err(invalid)? != checksum
            || operation_id.is_nil()
            || !row.try_get::<_, bool>(4).map_err(invalid)?
        {
            return Err(SchemaError::Incompatible);
        }
        let digest: &[u8] = row.try_get(2).map_err(invalid)?;
        Ok(Self {
            info: SchemaInfo {
                version,
                checksum: checksum.to_owned(),
                operation_id,
            },
            digest: digest.try_into().map_err(|_| SchemaError::Incompatible)?,
        })
    }

    // Bind the predecessor's operation and catalog to the new fingerprint.
    // Its exact structural image can no longer be computed after the upgrade.
    fn link(&self, digest: [u8; 32]) -> [u8; 32] {
        Sha256::new()
            .chain_update(self.info.operation_id.as_bytes())
            .chain_update(self.digest)
            .chain_update(digest)
            .finalize()
            .into()
    }

    pub async fn install_baseline(tx: &Transaction, digest: [u8; 32]) -> Result<Self> {
        Self::append(tx, BASELINE, baseline_checksum(), digest).await
    }

    pub async fn install_snapshot(&self, tx: &Transaction) -> Result<Self> {
        let digest = self.link(catalog(tx).await?);
        Self::append(tx, SNAPSHOT, snapshot_checksum(), digest).await
    }

    pub async fn install_current(&self, tx: &Transaction, snapshot: &Self) -> Result<SchemaInfo> {
        let digest = self.link(snapshot.link(catalog(tx).await?));
        Ok(Self::append(tx, VERSION, checksum(), digest).await?.info)
    }

    async fn append(
        tx: &Transaction,
        version: &'static str,
        checksum: &str,
        digest: [u8; 32],
    ) -> Result<Self> {
        let info = SchemaInfo {
            version,
            checksum: checksum.to_owned(),
            operation_id: Uuid::new_v4(),
        };
        if tx
            .execute_typed(
                "INSERT INTO main.schema_migrations(version,checksum,catalog_digest,operation_id)
                 VALUES ($1,$2,$3,$4)",
                &[
                    (&version, Type::TEXT),
                    (&info.checksum, Type::TEXT),
                    (&digest.as_slice(), Type::BYTEA),
                    (&info.operation_id, Type::UUID),
                ],
            )
            .await?
            != 1
        {
            return Err(SchemaError::Incomplete);
        }
        Ok(Self { info, digest })
    }
}

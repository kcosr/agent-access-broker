//! Accept only the complete checksummed migration ledger. A catalog
//! fingerprint is installation-specific.

use tokio_postgres::Row;

use super::{Result, SchemaError, SchemaInfo, Transaction, Type, Uuid, VERSION, catalog, checksum};

pub(super) struct Record {
    pub info: SchemaInfo,
    digest: [u8; 32],
}

pub(super) struct Ledger {
    pub current: Record,
}

impl Ledger {
    pub async fn read(tx: &Transaction) -> Result<Self> {
        let rows = tx
            .query_typed(
                "SELECT version,checksum,catalog_digest,operation_id,isfinite(applied_at)
                 FROM main.schema_migrations ORDER BY version LIMIT 2",
                &[],
            )
            .await
            .map_err(|error| match error.code().map(|code| code.code()) {
                Some("42P01" | "3F000") => SchemaError::Incomplete,
                Some("42703" | "42804") => SchemaError::Incompatible,
                _ => SchemaError::Driver(error),
            })?;
        let [only] = rows.as_slice() else {
            return Err(if rows.is_empty() {
                SchemaError::Incomplete
            } else {
                SchemaError::Incompatible
            });
        };
        Ok(Self {
            current: Record::parse(only, VERSION, checksum())?,
        })
    }

    pub async fn check_catalog(&self, tx: &Transaction) -> Result<()> {
        if self.current.digest != catalog(tx).await? {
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

    pub async fn install(tx: &Transaction, digest: [u8; 32]) -> Result<SchemaInfo> {
        let info = SchemaInfo {
            version: VERSION,
            checksum: checksum().to_owned(),
            operation_id: Uuid::new_v4(),
        };
        if tx
            .execute_typed(
                "INSERT INTO main.schema_migrations(version,checksum,catalog_digest,operation_id)
                 VALUES ($1,$2,$3,$4)",
                &[
                    (&info.version, Type::TEXT),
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
        Ok(info)
    }
}

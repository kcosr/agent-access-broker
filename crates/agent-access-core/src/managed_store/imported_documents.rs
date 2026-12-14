//! Bounded retained discovery bytes. Catalog reads select only safe metadata.
use super::*;
use crate::imports::IMPORT_MAX_DOCUMENT_BYTES;

fn invalid_data() -> ManagedStoreError {
    ManagedStoreError::SchemaInvalid("retained imported document is invalid".into())
}

/// Read-only receipt issued by document preparation and returned in the catalog.
/// Consumers inspect these fields; constructing a receipt does not authorize a
/// document write, which requires the opaque runtime-issued preparation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[non_exhaustive]
pub struct ImportedDocumentMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    pub byte_length: u64,
    pub sha256: String,
}

pub(crate) fn validate_document_filename(filename: Option<&str>) -> Result<(), ManagedStoreError> {
    if filename.is_some_and(|name| {
        name.is_empty()
            || name.len() > 255
            || name.chars().all(|c| c == '.')
            || name
                .chars()
                .any(|c| c.is_control() || matches!(c, '/' | '\\'))
    }) {
        return Err(input_invalid(
            "document filename must be a basename of at most 255 UTF-8 bytes",
        ));
    }
    Ok(())
}

pub(crate) fn validate_document_bytes(bytes: &[u8]) -> Result<(), ManagedStoreError> {
    if bytes.is_empty()
        || bytes.len() > IMPORT_MAX_DOCUMENT_BYTES
        || std::str::from_utf8(bytes).is_err()
    {
        return Err(input_invalid(
            "document must contain bounded UTF-8 JSON bytes",
        ));
    }
    Ok(())
}

pub(super) fn metadata(
    filename: Option<String>,
    byte_length: u64,
    sha256: String,
) -> Result<ImportedDocumentMetadata, ManagedStoreError> {
    validate_document_filename(filename.as_deref()).map_err(|_| invalid_data())?;
    if byte_length == 0
        || byte_length > IMPORT_MAX_DOCUMENT_BYTES as u64
        || sha256.len() != 64
        || !sha256
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return Err(invalid_data());
    }
    Ok(ImportedDocumentMetadata {
        filename,
        byte_length,
        sha256,
    })
}

impl ManagedStore {
    /// Load retained bytes only for discovery, pinned to the admitted service.
    pub(crate) async fn imported_document(
        &self,
        expected: &ImportedServiceRecord,
    ) -> Result<Vec<u8>, ManagedStoreError> {
        let conn = self.begin(Class::Snapshot).await?;
        let result = async {
            let record = imported_store::service_record(&conn, &expected.definition.service)
                .await?
                .ok_or(ManagedStoreError::VersionConflict)?;
            if record.version != expected.version
                || record.definition != expected.definition
                || record.document != expected.document
            {
                return Err(ManagedStoreError::VersionConflict);
            }
            let metadata = record
                .document
                .ok_or_else(|| input_invalid("upload a document before discovering this import"))?;
            read_document(&conn, &expected.definition.service, &metadata).await
        }
        .await;
        conn.finish(result).await
    }
}

async fn read_document(
    conn: &Session,
    service: &str,
    metadata: &ImportedDocumentMetadata,
) -> Result<Vec<u8>, ManagedStoreError> {
    let bytes: Vec<u8> = conn
        .fetch_one(
            "SELECT content FROM imported_source_documents WHERE service=$1",
            bind![service],
            |row| row.get(0),
        )
        .await
        .map_err(sql_unavailable)?;
    check_document(&bytes, metadata)?;
    Ok(bytes)
}

fn check_document(
    bytes: &[u8],
    metadata: &ImportedDocumentMetadata,
) -> Result<(), ManagedStoreError> {
    validate_document_bytes(bytes).map_err(|_| invalid_data())?;
    if bytes.len() as u64 != metadata.byte_length || sha256_hex(bytes) != metadata.sha256 {
        return Err(invalid_data());
    }
    Ok(())
}

pub(super) async fn write(
    conn: &Session,
    service: &str,
    upload: &crate::PreparedImportedDocumentUpload,
) -> Result<(), ManagedStoreError> {
    let metadata = upload.metadata();
    let byte_length = i64::try_from(metadata.byte_length).map_err(|_| invalid_data())?;
    conn.execute("INSERT INTO imported_source_documents(service,filename,byte_length,sha256,content) VALUES($1,$2,$3,$4,$5) ON CONFLICT(service) DO UPDATE SET filename=excluded.filename,byte_length=excluded.byte_length,sha256=excluded.sha256,content=excluded.content",
        bind![service, metadata.filename, byte_length, metadata.sha256, upload.bytes()]).await.map_err(sql_unavailable)?;
    Ok(())
}

pub(super) async fn check_rows(conn: &Session) -> Result<(), ManagedStoreError> {
    // Only integrity checks and discovery need document bytes. Limit the
    // raw results to at most 16 documents of up to 4 MiB per query.
    const PAGE: usize = 16;
    let mut after = String::new();
    loop {
        let rows = conn
            .records(
                "SELECT service, filename, byte_length, sha256, content
               FROM imported_source_documents WHERE service > $1 ORDER BY service LIMIT $2",
                bind![after, PAGE],
            )
            .await?;
        let last = rows.len() < PAGE;
        for row in rows {
            after = row.get(0)?;
            let meta = metadata(row.get(1)?, row.get(2)?, row.get(3)?)?;
            check_document(&row.get::<Vec<u8>>(4)?, &meta)?;
        }
        if last {
            return Ok(());
        }
    }
}

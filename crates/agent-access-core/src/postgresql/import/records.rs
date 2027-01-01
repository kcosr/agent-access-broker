//! Final-release structural checks beyond SQLite's CHECK, UNIQUE and FK
//! constraints. Use the persisted wire types without invoking provider hooks,
//! looking up configuration or reserializing any stored values for import.

use rusqlite::{Connection, OptionalExtension};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{
    ObjectOnly,
    imports::{
        ImportedActionDefinition, ImportedGatewayRouteCandidate, ImportedServiceDefinition,
        ImportedServiceMetadata,
    },
    managed_store::{
        GroupAgentTokenIssuanceSetting, ImportedActionRecord, ImportedCatalog,
        ImportedDocumentMetadata, ImportedServiceRecord, PrincipalAgentTokenIssuanceSetting,
        validate_document_bytes, validate_document_filename,
    },
};

use super::{ImportError, Result};

fn invalid<E>(_: E) -> ImportError {
    ImportError::Integrity
}

pub(super) fn check(db: &Connection) -> Result<()> {
    // The frozen writer could save malformed dates, but could never declare
    // no expiration. Check retained and disabled rows as well as active ones.
    let mut statement = db.prepare("SELECT metadata_json FROM credentials")?;
    let mut credentials = statement.query([])?;
    while let Some(row) = credentials.next()? {
        let raw = row.get_ref(0)?.as_str().map_err(invalid)?;
        let metadata: Value = serde_json::from_str(raw).map_err(invalid)?;
        if metadata.get("neverExpires").is_some() {
            return Err(ImportError::Integrity);
        }
    }
    let mut statement = db.prepare("SELECT namespace,username FROM principal_username_bindings")?;
    let mut bindings = statement.query([])?;
    while let Some(row) = bindings.next()? {
        if !crate::is_safe_identifier(&row.get::<_, String>(0)?)
            || !crate::is_valid_identity_username(&row.get::<_, String>(1)?)
        {
            return Err(ImportError::Integrity);
        }
    }
    for (owners, owner, contexts, principal) in [
        (
            "principals",
            "principal_id",
            "principal_agent_token_issuance_contexts",
            true,
        ),
        (
            "groups",
            "group_id",
            "group_agent_token_issuance_contexts",
            false,
        ),
    ] {
        let mut statement = db.prepare(&format!(
            "SELECT {owner},agent_token_issuance FROM {owners}"
        ))?;
        let mut values = db.prepare(&format!(
            "SELECT execution_context FROM {contexts} WHERE {owner}=?1 ORDER BY execution_context"
        ))?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            let mode: String = row.get(1)?;
            let entries = values
                .query_map([row.get::<_, String>(0)?], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<String>>>()?;
            if principal {
                PrincipalAgentTokenIssuanceSetting::new(mode.parse().map_err(invalid)?, entries)
                    .map_err(invalid)?;
            } else {
                GroupAgentTokenIssuanceSetting::new(mode.parse().map_err(invalid)?, entries)
                    .map_err(invalid)?;
            }
        }
    }
    catalog(db)
}

fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

// Count the exact serialized catalog envelope, including retired actions,
// without retaining the whole catalog, secret slots or document contents.
fn catalog(db: &Connection) -> Result<()> {
    let revision = db.query_row(
        "SELECT revision FROM imported_catalog_revision WHERE singleton=1",
        [],
        |r| r.get::<_, i64>(0),
    )?;
    let revision = u64::try_from(revision).map_err(invalid)?;
    let empty = ImportedCatalog {
        revision,
        services: Vec::new(),
    };
    let mut size = serde_json::to_vec(&empty).map_err(invalid)?.len();
    let mut separator = 0;
    let mut statement = db.prepare(
        "SELECT service,definition_json,status,version,created_at,created_by,
                updated_at,updated_by,accepted_metadata_json
         FROM imported_services ORDER BY service",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let name: String = row.get(0)?;
        let raw: String = row.get(1)?;
        let ObjectOnly(definition): ObjectOnly<ImportedServiceDefinition> =
            serde_json::from_str(&raw).map_err(invalid)?;
        if name == "broker"
            || !agent_access_provider::is_service_name(&name)
            || definition.service != name
        {
            return Err(ImportError::Integrity);
        }
        let metadata: Option<String> = row.get(8)?;
        let accepted_metadata = if let Some(value) = metadata {
            let ObjectOnly(metadata): ObjectOnly<ImportedServiceMetadata> =
                serde_json::from_str(&value).map_err(invalid)?;
            metadata.validate().map_err(invalid)?;
            Some(metadata)
        } else {
            None
        };
        let version = u64::try_from(row.get::<_, i64>(3)?).map_err(invalid)?;
        let mut record = ImportedServiceRecord {
            status: serde_json::from_value(Value::String(row.get(2)?)).map_err(invalid)?,
            definition,
            accepted_metadata,
            version,
            execution_version: version,
            created_at: row.get(4)?,
            created_by: row.get(5)?,
            updated_at: row.get(6)?,
            updated_by: row.get(7)?,
            document: document(db, &name)?,
            // Opaque routing envelopes have separate bounds and are omitted
            // from the administrative catalog.
            gateway_routes: None,
            actions: Vec::new(),
            slot_versions: Default::default(),
        };
        let mut secrets = db.prepare(
            "SELECT purpose,material_version FROM imported_secret_material WHERE service=?1",
        )?;
        let mut versions = secrets.query([&name])?;
        while let Some(slot) = versions.next()? {
            let purpose = serde_json::from_value(Value::String(slot.get(0)?)).map_err(invalid)?;
            record.slot_versions.insert(purpose, slot.get(1)?);
        }
        size += separator + serde_json::to_vec(&record).map_err(invalid)?.len();
        separator = 1;
        size += action_bytes(db, &name)?;
        if size > 64 * 1024 * 1024 {
            return Err(ImportError::Integrity);
        }
    }
    let mut statement =
        db.prepare("SELECT manifest_json,content_hash FROM imported_gateway_routes")?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let json: String = row.get(0)?;
        if hash(json.as_bytes()) != row.get::<_, String>(1)? {
            return Err(ImportError::Integrity);
        }
        let ObjectOnly(manifest): ObjectOnly<ImportedGatewayRouteCandidate> =
            serde_json::from_str(&json).map_err(invalid)?;
        manifest.encoded().map_err(invalid)?;
    }
    Ok(())
}

fn document(db: &Connection, service: &str) -> Result<Option<ImportedDocumentMetadata>> {
    let data = db
        .query_row(
            "SELECT filename,byte_length,sha256,content
         FROM imported_source_documents WHERE service=?1",
            [service],
            |r| {
                Ok((
                    ImportedDocumentMetadata {
                        filename: r.get(0)?,
                        byte_length: u64::from(r.get::<_, u32>(1)?),
                        sha256: r.get(2)?,
                    },
                    r.get::<_, Vec<u8>>(3)?,
                ))
            },
        )
        .optional()?;
    let Some((meta, bytes)) = data else {
        return Ok(None);
    };
    validate_document_filename(meta.filename.as_deref()).map_err(invalid)?;
    validate_document_bytes(&bytes).map_err(invalid)?;
    if meta.byte_length != bytes.len() as u64 || hash(&bytes) != meta.sha256 {
        return Err(ImportError::Integrity);
    }
    Ok(Some(meta))
}

fn action_bytes(db: &Connection, service: &str) -> Result<usize> {
    let mut statement = db.prepare(
        "SELECT action,source_json,definition_json,status,version,definition_hash
           FROM imported_actions WHERE service=?1 ORDER BY action",
    )?;
    let mut rows = statement.query([service])?;
    let mut size = 0;
    while let Some(row) = rows.next()? {
        let raw: String = row.get(2)?;
        let ObjectOnly(definition): ObjectOnly<ImportedActionDefinition> =
            serde_json::from_str(&raw).map_err(invalid)?;
        let source: Value = serde_json::from_str(&row.get::<_, String>(1)?).map_err(invalid)?;
        let definition_hash: String = row.get(5)?;
        if definition.action != row.get::<_, String>(0)?
            || definition.source != source
            || hash(raw.as_bytes()) != definition_hash
        {
            return Err(ImportError::Integrity);
        }
        let item = ImportedActionRecord {
            definition,
            definition_hash,
            status: serde_json::from_value(Value::String(row.get(3)?)).map_err(invalid)?,
            version: u64::try_from(row.get::<_, i64>(4)?).map_err(invalid)?,
        };
        size += usize::from(size != 0) + serde_json::to_vec(&item).map_err(invalid)?.len();
        if size > 64 * 1024 * 1024 {
            return Err(ImportError::Integrity);
        }
    }
    Ok(size)
}

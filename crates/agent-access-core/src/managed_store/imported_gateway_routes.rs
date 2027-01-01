//! Durable service routing generations; previews never own denial guards.
use super::*;
use crate::imports::{
    IMPORT_MAX_GATEWAY_ROUTE_BYTES, ImportedGatewayRouteCandidate, ImportedGatewayRouteRecord,
};

fn invalid_data() -> ManagedStoreError {
    ManagedStoreError::SchemaInvalid("retained imported gateway routes are invalid".into())
}

/// Route envelopes can each be 4 MiB. Keep at most 16 encoded rows in a
/// batch while loading a catalog or checking the whole store.
pub(super) async fn visit(
    conn: &Session,
    only: Option<&str>,
    mut handle: impl FnMut(&str, ImportedGatewayRouteRecord) -> Result<(), ManagedStoreError>,
) -> Result<(), ManagedStoreError> {
    const PAGE: usize = 16;
    let mut after = String::new();
    loop {
        let rows = conn
            .records(
                "SELECT service, manifest_json, content_hash, generation
               FROM imported_gateway_routes
              WHERE ($1 IS NULL OR service = $1) AND service > $2
              ORDER BY service LIMIT $3",
                bind![only, after, PAGE],
            )
            .await?;
        let last = rows.len() < PAGE;
        for row in rows {
            after = row.get(0)?;
            let route = decode(row.get(1)?, row.get(2)?, row.get(3)?)?;
            handle(&after, route)?;
        }
        if last {
            return Ok(());
        }
    }
}

fn decode(
    json: String,
    content_hash: String,
    generation: i64,
) -> Result<ImportedGatewayRouteRecord, ManagedStoreError> {
    if json.len() > IMPORT_MAX_GATEWAY_ROUTE_BYTES
        || sha256_hex(json.as_bytes()) != content_hash
        || generation <= 0
    {
        return Err(invalid_data());
    }
    let crate::ObjectOnly(manifest): crate::ObjectOnly<ImportedGatewayRouteCandidate> =
        serde_json::from_str(&json).map_err(|_| invalid_data())?;
    manifest.encoded().map_err(|_| invalid_data())?;
    Ok(ImportedGatewayRouteRecord {
        manifest,
        content_hash,
        generation: generation as u64,
    })
}

pub(super) async fn write(
    conn: &Session,
    service: &str,
    expected: Option<&ImportedGatewayRouteRecord>,
    candidate: &ImportedGatewayRouteCandidate,
) -> Result<(), ManagedStoreError> {
    let mut current = None;
    visit(conn, Some(service), |_, route| {
        current = Some(route);
        Ok(())
    })
    .await?;
    if current.as_ref() != expected {
        return Err(ManagedStoreError::VersionConflict);
    }
    let next = ImportedGatewayRouteRecord::next(current.as_ref(), candidate.clone())
        .map_err(input_invalid)?;
    let bytes = next.manifest.encoded().map_err(input_invalid)?;
    let json = String::from_utf8(bytes).map_err(|_| invalid_data())?;
    conn.execute(
        "INSERT INTO imported_gateway_routes(service,manifest_json,content_hash,generation) VALUES($1,$2,$3,$4) ON CONFLICT(service) DO UPDATE SET manifest_json=excluded.manifest_json,content_hash=excluded.content_hash,generation=excluded.generation",
        bind![service, json, next.content_hash, next.generation as i64],
    ).await.map_err(sql_unavailable)?;
    Ok(())
}

pub(super) async fn check_rows(conn: &Session) -> Result<(), ManagedStoreError> {
    visit(conn, None, |_, _| Ok(())).await
}

//! The cached service version covers the actions, accepted metadata and routes
//! written in the same transaction. When coverage is missing or the catalog
//! is ahead, prove just this selection on the existing dispatch exchange.
use super::*;
use crate::imports::{ImportedCredentialPurpose as Purpose, ImportedServiceMetadata};
use crate::postgresql::ownership::Permit;

impl ManagedStore {
    pub(crate) async fn check_import_dispatch(
        &self,
        permit: &Permit,
        record: &ImportedServiceRecord,
        action: Option<&str>,
    ) -> Result<(), ManagedStoreError> {
        if !Arc::ptr_eq(permit.term(), self.term()) {
            return Err(ManagedStoreError::StaleOwner);
        }
        let row = permit
            .dispatch_row(self.driver(), Some((&record.definition.service, action)))
            .await?;
        if selected(&row, record, action)? {
            Ok(())
        } else {
            Err(ManagedStoreError::VersionConflict)
        }
    }
}

fn selected(
    row: &tokio_postgres::Row,
    record: &ImportedServiceRecord,
    action: Option<&str>,
) -> Result<bool, ManagedStoreError> {
    let invalid = |_| imported_store::invalid_data();
    if record.status != ImportedServiceStatus::Enabled
        || row
            .try_get::<_, Option<&str>>("service_status")
            .map_err(invalid)?
            != Some("enabled")
    {
        return Ok(false);
    }
    let version: i64 = row.try_get("service_version").map_err(invalid)?;
    let definition = imported_store::decode_definition(
        &record.definition.service,
        row.try_get("definition_json").map_err(invalid)?,
    )?;
    let metadata = row
        .try_get::<_, Option<&str>>("accepted_metadata_json")
        .map_err(invalid)?
        .map(|json| {
            serde_json::from_str::<crate::ObjectOnly<ImportedServiceMetadata>>(json)
                .map(|v| v.0)
                .map_err(|_| imported_store::invalid_data())
        })
        .transpose()?;
    let route = record.gateway_routes.as_ref();
    if version < record.version as i64
        || row
            .try_get::<_, i64>("execution_version")
            .map_err(invalid)?
            > record.version as i64
        || !record.same_execution_contract(&definition, metadata.as_ref())
        || row
            .try_get::<_, Option<i64>>("route_generation")
            .map_err(invalid)?
            != route.map(|r| r.generation as i64)
        || row
            .try_get::<_, Option<&str>>("content_hash")
            .map_err(invalid)?
            != route.map(|r| r.content_hash.as_str())
    {
        return Ok(false);
    }
    for (purpose, column) in [
        (Purpose::Execution, "execution_slot"),
        (Purpose::Transport, "transport_slot"),
    ] {
        if row.try_get::<_, Option<&str>>(column).map_err(invalid)?
            != record.slot_versions.get(&purpose).map(String::as_str)
        {
            return Ok(false);
        }
    }
    let Some(name) = action else {
        return Ok(true);
    };
    let Some(entry) = record.actions.iter().find(|a| a.definition.action == name) else {
        return Ok(false);
    };
    Ok(entry.status == ImportedActionStatus::Enabled
        && row
            .try_get::<_, Option<&str>>("action_status")
            .map_err(invalid)?
            == Some("enabled")
        && row
            .try_get::<_, Option<i64>>("action_version")
            .map_err(invalid)?
            == Some(entry.version as i64)
        && row
            .try_get::<_, Option<&str>>("definition_hash")
            .map_err(invalid)?
            == Some(entry.definition_hash.as_str()))
}

#[cfg(test)]
mod tests;

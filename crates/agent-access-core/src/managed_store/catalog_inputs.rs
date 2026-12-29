//! Immutable catalog input for offline adapter construction. Read the
//! encrypted transport slots beside their versions. Execution and discovery
//! secrets stay on their own authorized resolution paths.
use super::*;

#[derive(Default)]
pub(crate) struct CatalogInputs {
    pub(crate) catalog: ImportedCatalog,
    transports: BTreeMap<String, imported_store::SecretRow>,
}

impl CatalogInputs {
    #[cfg(test)]
    pub(crate) fn fixture(catalog: ImportedCatalog) -> Self {
        Self {
            catalog,
            ..Self::default()
        }
    }

    pub(crate) async fn read(tx: &Session) -> Result<Self, ManagedStoreError> {
        let catalog = imported_store::catalog(tx).await?;
        let mut transports = BTreeMap::new();
        if catalog.services.iter().any(|record| {
            record
                .slot_versions
                .contains_key(&crate::imports::ImportedCredentialPurpose::Transport)
        }) {
            let rows = tx.fetch(
                "SELECT service,purpose,credential_kind,material_version,key_id,nonce,ciphertext
                 FROM imported_secret_material WHERE purpose='transport' ORDER BY service",
                bind![],
                imported_store::secret_from_row,
            ).await.map_err(sql_unavailable)?;
            for row in collect_rows(rows)? {
                transports.insert(row.service.clone(), row);
            }
        }
        Ok(Self {
            catalog,
            transports,
        })
    }

    /// Resolve only from the closed snapshot and frozen configuration. A
    /// missing row, crossed material version or failed authentication here
    /// is evidence about that snapshot. A live lookup has different semantics.
    pub(crate) fn transport(
        &self,
        service: &str,
        version: &str,
        ring: &CredentialKeyRing,
        requirement: &crate::imports::ImportedCredentialRequirement,
    ) -> Result<ExecutionCredential, ManagedStoreError> {
        let row = self
            .transports
            .get(service)
            .ok_or(ManagedStoreError::CredentialNotFound)?;
        if row.material_version != version {
            return Err(ManagedStoreError::VersionConflict);
        }
        let plaintext = imported_store::decrypt(ring, row)?;
        imported_store::imported_execution_credential(&row.credential_kind, plaintext, requirement)
    }
}

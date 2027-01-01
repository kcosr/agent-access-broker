//! An HTTP import's execution slot is bound to the same publication as
//! its adapter, including its transport. Discovery credentials are for
//! administrative refresh only. The host compiles actions and transports
//! when it publishes the runtime, so neither has to be reconstructed here.
use super::*;
use crate::imports::{ImportEndpointForm, ImportedCredentialPurpose, ImportedServiceDefinition};
use imported_store::{ImportedServiceRecord, ImportedServiceStatus, SecretRow};

pub(super) struct Imports(BTreeMap<String, Arc<Service>>);

struct Service {
    definition: ImportedServiceDefinition,
    version: u64,
    execution_version: u64,
    enabled: bool,
    transport: Option<String>,
    execution: Option<Arc<SecretRow>>,
}

impl Service {
    fn matches(&self, record: &ImportedServiceRecord) -> bool {
        self.enabled
            && record.status == ImportedServiceStatus::Enabled
            && self.execution_version <= record.version
            && self.definition.same_execution(&record.definition)
            && self.transport.as_ref()
                == record
                    .slot_versions
                    .get(&ImportedCredentialPurpose::Transport)
            && self.execution.as_ref().map(|slot| &slot.material_version)
                == record
                    .slot_versions
                    .get(&ImportedCredentialPurpose::Execution)
    }
}

// Select the slot in the same column order as the live decoder.
// Retain all service IDs to distinguish native connections from
// imports, even for a draft without any credentials.
pub(super) const SQL: &str =
    "SELECT e.service,e.purpose,e.credential_kind,e.material_version,e.key_id,e.nonce,e.ciphertext,
            s.service,s.definition_json,s.version,s.status='enabled',t.material_version,s.execution_version
       FROM main.imported_services s
  LEFT JOIN main.imported_secret_material e
         ON e.service=s.service AND e.purpose='execution' AND s.status='enabled'
  LEFT JOIN main.imported_secret_material t
         ON t.service=s.service AND t.purpose='transport'";

#[derive(Default)]
pub(super) struct Builder {
    services: BTreeMap<String, Arc<Service>>,
}

impl Builder {
    pub(super) fn push(
        &mut self,
        value: tokio_postgres::Row,
        budget: &mut Budget,
    ) -> Result<(), ManagedStoreError> {
        budget.charge(&value)?;
        let row = Record(value);
        let service = row.get::<String>(7)?;
        let definition = imported_store::decode_definition(&service, &row.get::<String>(8)?)?;
        let enabled = row.get::<bool>(10)?
            && definition
                .endpoint()
                .is_ok_and(|endpoint| endpoint.form() == ImportEndpointForm::Http);
        let execution = if enabled && row.get::<Option<String>>(0)?.is_some() {
            Some(Arc::new(imported_store::secret_from_row(&row)?))
        } else {
            None
        };
        let entry = Service {
            definition,
            version: row.get(9)?,
            execution_version: row.get(12)?,
            enabled,
            transport: row.get(11)?,
            execution,
        };
        if self.services.insert(service, Arc::new(entry)).is_some() {
            return Err(imported_store::invalid_data());
        }
        Ok(())
    }

    pub(super) fn finish(self) -> Imports {
        Imports(self.services)
    }
}

impl Imports {
    pub(super) fn contains(&self, connection: &str) -> bool {
        self.0.contains_key(connection)
    }
}

impl ManagedStore {
    // The definition can include operator settings. Compare outside
    // the snapshot lock, retaining only the selected encrypted slot.
    fn snapshot_import(
        &self,
        record: &ImportedServiceRecord,
    ) -> Option<Result<Arc<Service>, ManagedStoreError>> {
        let entry =
            self.with_request_view(|view| view.imports.0.get(&record.definition.service).cloned())?;
        self.binding.requests.metrics.import_hit();
        Some(
            entry
                .filter(|s| s.matches(record))
                .ok_or(ManagedStoreError::VersionConflict),
        )
    }

    pub(crate) fn snapshot_import_current(&self, record: &ImportedServiceRecord) -> Option<bool> {
        self.snapshot_import(record).map(|result| {
            result.is_ok_and(|entry| {
                entry.execution_version == record.execution_version
                    && entry.version == record.version
                    && entry.definition == record.definition
            })
        })
    }

    pub(in crate::managed_store) fn snapshot_import_execution(
        &self,
        record: &ImportedServiceRecord,
    ) -> Result<Option<Arc<SecretRow>>, ManagedStoreError> {
        self.snapshot_import(record)
            .map(|result| {
                result?
                    .execution
                    .clone()
                    .ok_or(ManagedStoreError::CredentialNotFound)
            })
            .transpose()
    }
}

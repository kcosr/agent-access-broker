//! Transactional imported-service definitions and service-owned encrypted tokens.
//! No imported credential is represented by a synthetic principal.
use super::*;
use crate::imports::{
    IMPORT_MAX_MANIFEST_BYTES, IMPORT_MAX_METADATA_BYTES, IMPORT_MAX_SERVICES, IMPORT_MAX_TOOLS,
    IMPORT_PREVIEW_TTL_SECONDS, ImportedActionDefinition, ImportedCredentialPurpose,
    ImportedServiceDefinition, ImportedServiceMetadata,
};

// Retired identities have their own bounded retention allowance so replacing
// tools does not consume the active discovery budget. The whole serialized
// catalog (all services, including tombstones) still has a 64 MiB ceiling.
const IMPORT_MAX_RETIRED_ACTIONS: usize = 8192;
const IMPORT_MAX_RETIRED_ACTION_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ImportedServiceStatus {
    Draft,
    Disabled,
    Enabled,
    Retired,
}
impl ImportedServiceStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::Disabled => "disabled",
            Self::Enabled => "enabled",
            Self::Retired => "retired",
        }
    }
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ImportedActionStatus {
    Enabled,
    Disabled,
    Quarantined,
    Retired,
}
impl ImportedActionStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Enabled => "enabled",
            Self::Disabled => "disabled",
            Self::Quarantined => "quarantined",
            Self::Retired => "retired",
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ImportedActionRecord {
    pub definition: ImportedActionDefinition,
    pub status: ImportedActionStatus,
    pub version: u64,
    pub definition_hash: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ImportedServiceRecord {
    pub definition: ImportedServiceDefinition,
    pub status: ImportedServiceStatus,
    pub version: u64,
    /// Service version at the last service-wide execution change. Internal
    /// dispatch evidence, including across skipped disable/enable updates.
    #[serde(skip)]
    pub execution_version: u64,
    pub actions: Vec<ImportedActionRecord>,
    pub slot_versions: BTreeMap<ImportedCredentialPurpose, String>,
    /// The service-level metadata stored with the last accepted actions
    /// (`accepted_metadata_json`); `None` for MCP and OpenAPI imports and
    /// before a command import's first acceptance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_metadata: Option<crate::imports::ImportedServiceMetadata>,
    /// Safe receipt for retained discovery bytes; the document itself is not a catalog field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub document: Option<ImportedDocumentMetadata>,
    /// Opaque routing state is internal, not an administrative catalog field.
    #[serde(skip)]
    pub gateway_routes: Option<crate::imports::ImportedGatewayRouteRecord>,
    pub created_at: String,
    pub created_by: String,
    pub updated_at: String,
    pub updated_by: String,
}

impl ImportedServiceRecord {
    pub(crate) fn same_execution_contract(
        &self,
        definition: &ImportedServiceDefinition,
        metadata: Option<&ImportedServiceMetadata>,
    ) -> bool {
        self.definition.same_execution(definition)
            && match (self.accepted_metadata.as_ref(), metadata) {
                (None, None) => true,
                (Some(old), Some(new)) => old.same_execution(new),
                _ => false,
            }
    }
}

/// An immutable catalog entry. The byte count belongs to this exact encoding
/// and is never accepted from storage or a caller.
#[derive(Debug, Serialize)]
#[serde(transparent)]
pub struct StoredImport {
    record: ImportedServiceRecord,
    #[serde(skip)]
    encoded_len: usize,
}

impl StoredImport {
    pub fn new(record: ImportedServiceRecord) -> serde_json::Result<Self> {
        let encoded_len = compact_json_len(&record)?;
        Ok(Self {
            record,
            encoded_len,
        })
    }
}

impl std::ops::Deref for StoredImport {
    type Target = ImportedServiceRecord;

    fn deref(&self) -> &Self::Target {
        &self.record
    }
}

impl PartialEq for StoredImport {
    fn eq(&self, other: &Self) -> bool {
        self.record == other.record
    }
}

impl<'de> Deserialize<'de> for StoredImport {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::new(ImportedServiceRecord::deserialize(deserializer)?)
            .map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
impl ImportedServiceRecord {
    pub(crate) fn stored(self) -> Arc<StoredImport> {
        Arc::new(StoredImport::new(self).unwrap())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ImportedCatalog {
    pub revision: u64,
    /// Records are immutable and shared across successive runtime snapshots.
    pub services: Vec<Arc<StoredImport>>,
}
impl ImportedCatalog {
    pub fn service(&self, service: &str) -> Option<&ImportedServiceRecord> {
        self.services
            .iter()
            .find(|r| r.definition.service == service)
            .map(|entry| &entry.record)
    }

    /// Both the transaction and offline type planning use store order.
    pub(crate) fn with_record(
        &self,
        record: ImportedServiceRecord,
    ) -> Result<Self, ManagedStoreError> {
        let record = Arc::new(StoredImport::new(record).map_err(encoding_error)?);
        let mut next = self.clone();
        match next
            .services
            .binary_search_by(|r| r.definition.service.cmp(&record.definition.service))
        {
            Ok(i) => next.services[i] = record,
            Err(i) => next.services.insert(i, record),
        }
        Ok(next)
    }

    fn encoded_len(&self) -> serde_json::Result<usize> {
        // The empty array already includes both brackets. Count one comma
        // between records and serialize the actual revision, including rollovers.
        let framing = compact_json_len(&Self {
            revision: self.revision,
            services: Vec::new(),
        })?;
        let mut bytes = framing.saturating_add(self.services.len().saturating_sub(1));
        for entry in &self.services {
            bytes = bytes.saturating_add(entry.encoded_len);
        }
        Ok(bytes)
    }

    fn checked(self) -> Result<Self, ManagedStoreError> {
        // Includes retained tombstones, but never pending manifests or plaintext.
        let bytes = self.encoded_len().map_err(encoding_error)?;
        debug_assert_eq!(bytes, compact_json_len(&self).map_err(encoding_error)?);
        check_encoded_len(bytes, 64 * 1024 * 1024)?;
        Ok(self)
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ImportedPreview {
    pub service: String,
    pub service_version: u64,
    pub catalog_revision: u64,
    pub config_revision: String,
    pub credential_versions: BTreeMap<String, String>,
    pub manifest_hash: String,
    /// Complete bounded discovery, including unsupported tools. No credentials.
    pub manifest: Value,
    pub created_at: String,
    pub expires_at: String,
    pub created_by: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ImportedActionWrite {
    pub definition: ImportedActionDefinition,
    pub status: ImportedActionStatus,
}
#[derive(Debug, Clone)]
pub struct ImportedPreviewAcceptance {
    pub manifest_hash: String,
    pub config_revision: String,
    pub credential_versions: BTreeMap<String, String>,
    /// The service-level metadata accepted with the actions, reconstructed
    /// from the persisted preview; written to `accepted_metadata_json` in the
    /// acceptance transaction. `None` for adapters that record none.
    pub accepted_metadata: Option<ImportedServiceMetadata>,
}
#[derive(Debug, Clone)]
pub struct ImportedServiceUpdateRequest {
    /// Adapter source policy resolved against this exact definition before the transaction.
    pub discovery_source: crate::imports::ImportedDiscoverySource,
    pub definition: ImportedServiceDefinition,
    pub status: ImportedServiceStatus,
    /// Complete retained action set: omission cannot delete an accepted identity.
    pub actions: Vec<ImportedActionWrite>,
    pub expected_version: u64,
    pub expected_catalog_revision: u64,
    pub accepted_preview: Option<ImportedPreviewAcceptance>,
    pub actor: String,
}
#[derive(Debug, Clone)]
pub struct ImportedPreviewWriteRequest {
    pub service: String,
    pub expected_version: u64,
    pub expected_catalog_revision: u64,
    pub config_revision: String,
    pub credential_versions: BTreeMap<String, String>,
    pub manifest: Value,
    /// Changed/missing accepted actions from this complete authorized observation.
    pub quarantine_actions: Vec<String>,
    pub gateway_routes: Option<crate::imports::ImportedGatewayRouteCandidate>,
    pub actor: String,
}
/// The caller builds a publication candidate while the SQLite transaction is
/// open. After this returns successfully, publishing `value` must be infallible.
#[derive(Debug)]
pub struct ImportedMutationResult<T> {
    /// The validator and result share the exact rows read back before commit.
    pub catalog: Arc<ImportedCatalog>,
    pub value: T,
}

/// Only a committed edit has a replacement catalog. A confirmation refusal
/// lets the management handler attach its classification preview.
pub enum PreparedImportOutcome<T> {
    Committed(ImportedMutationResult<T>, super::ImportedTypeEffects),
    ConfirmationRequired(&'static str),
}

/// Advisory grant IDs for the import preview. Commit checks current grants
/// separately in the write transaction.
#[derive(Default)]
pub struct ImportedGrantSummary {
    pub all: Vec<String>,
    pub by_action: BTreeMap<String, Vec<String>>,
}

impl ManagedStore {
    pub async fn imported_catalog(&self) -> Result<ImportedCatalog, ManagedStoreError> {
        let conn = self.begin(Class::Snapshot).await?;
        let result = catalog(&conn).await;
        conn.finish(result).await
    }
    pub async fn imported_discovery_credential_versions(
        &self,
        service: &str,
        expected_service_version: u64,
        requirement: Option<&crate::imports::ImportedCredentialRequirement>,
    ) -> Result<BTreeMap<String, String>, ManagedStoreError> {
        let conn = self.begin(Class::Snapshot).await?;
        let result = async {
            let record = service_record(&conn, service)
                .await?
                .ok_or_else(|| input_invalid("imported service was not found"))?;
            if record.version != expected_service_version {
                return Err(ManagedStoreError::VersionConflict);
            }
            if let crate::imports::ImportedDiscoveryCredential::PerUser { principal } =
                &record.definition.discovery
                && !record.definition.execution_bindings.iter().any(|b| {
                    b.owner_mode == crate::imports::ImportedCredentialMode::PerUser
                        && b.mechanism == crate::imports::ImportedAuthMechanism::Oauth
                })
            {
                let kind = requirement
                    .ok_or(ManagedStoreError::CredentialNotFound)?
                    .require_kind()?;
                let metadata =
                    credential_metadata_by_tuple(&conn, principal, service, "default").await?;
                if metadata.profile != kind.personal_profile()
                    || metadata.credential_kind != kind.credential_kind()
                {
                    return Err(ManagedStoreError::CredentialNotFound);
                }
            }
            discovery_versions(&conn, &record).await
        }
        .await;
        conn.finish(result).await
    }
    pub async fn imported_grant_summary(
        &self,
        service: &str,
    ) -> Result<ImportedGrantSummary, ManagedStoreError> {
        let conn = self.begin(Class::Snapshot).await?;
        let result = async {
            let rows = conn
                .records(
                    "SELECT grant_id, actions_json FROM policy_grants
                  WHERE service=$1 AND status != 'deleted' ORDER BY grant_order",
                    bind![service],
                )
                .await?;
            let mut summary = ImportedGrantSummary::default();
            for row in rows {
                let id: String = row.get(0)?;
                for action in super::policy_grant_actions(&row.get::<String>(1)?)? {
                    summary
                        .by_action
                        .entry(action)
                        .or_default()
                        .push(id.clone());
                }
                summary.all.push(id);
            }
            Ok(summary)
        }
        .await;
        conn.finish(result).await
    }

    /// A newer publication invalidates the preview but leaves the admitted
    /// service view readable. Acceptance still rechecks both versions.
    pub async fn imported_preview_for(
        &self,
        catalog: &ImportedCatalog,
        service: &str,
    ) -> Result<Option<ImportedPreview>, ManagedStoreError> {
        self.read_preview(service, Some(catalog)).await
    }

    pub async fn imported_preview(
        &self,
        service: &str,
    ) -> Result<Option<ImportedPreview>, ManagedStoreError> {
        self.read_preview(service, None).await
    }

    async fn read_preview(
        &self,
        service: &str,
        catalog: Option<&ImportedCatalog>,
    ) -> Result<Option<ImportedPreview>, ManagedStoreError> {
        let conn = self.begin(Class::Snapshot).await?;
        let result = async {
            let Some(preview) = preview(&conn, service).await? else {
                return Ok(None);
            };
            if preview.catalog_revision != revision(&conn).await?
                || catalog.is_some_and(|c| c.revision != preview.catalog_revision)
            {
                return Ok(None);
            }
            let loaded;
            let record = match catalog {
                Some(c) => c.service(service),
                None => {
                    loaded = service_record(&conn, service).await?;
                    loaded.as_ref()
                }
            }
            .ok_or_else(|| input_invalid("imported service was not found"))?;
            if preview.service_version != record.version
                || discovery_versions(&conn, record).await.ok().as_ref()
                    != Some(&preview.credential_versions)
                || DateTime::parse_from_rfc3339(&preview.expires_at).map_err(|_| invalid_data())?
                    <= Utc::now()
            {
                return Ok(None);
            }
            Ok(Some(preview))
        }
        .await;
        conn.finish(result).await
    }
    pub async fn create_imported_service<T>(
        &self,
        definition: ImportedServiceDefinition,
        actor: &str,
        validate: impl FnOnce(&Arc<ImportedCatalog>) -> Result<T, ManagedStoreError>,
    ) -> Result<ImportedMutationResult<T>, ManagedStoreError> {
        self.create_imported_service_with_routes(definition, None, actor, validate)
            .await
    }

    pub async fn create_imported_service_with_routes<T>(
        &self,
        definition: ImportedServiceDefinition,
        gateway_routes: Option<crate::imports::ImportedGatewayRouteCandidate>,
        actor: &str,
        validate: impl FnOnce(&Arc<ImportedCatalog>) -> Result<T, ManagedStoreError>,
    ) -> Result<ImportedMutationResult<T>, ManagedStoreError> {
        definition.validate().map_err(input_invalid)?;
        validate_actor(actor)?;
        let json = bounded_json(&definition, 32768)?;
        let tx = self.begin_publication(PublicationBasis::Catalog).await?;
        let staged = async {
            self.require_import_admin(&tx, actor).await?;
            require_discovery_owner(&definition, actor)?;
            require_unused_service_identity(&tx, &definition.service).await?;
            if service_record(&tx, &definition.service).await?.is_some() {
                return Err(input_invalid(
                    "imported service identity already exists and cannot be recycled",
                ));
            }
            if count_table(&tx, "imported_services").await? >= IMPORT_MAX_SERVICES as u64 {
                return Err(input_invalid("imported service capacity is exhausted"));
            }
            let now = normalized_now_string();
            tx.execute(
                "INSERT INTO imported_services(service, definition_json, status, version, execution_version,
                     created_at, created_by, updated_at, updated_by)
                 VALUES($1, $2, 'draft', 1, 1, $3, $4, $3, $4)",
                bind![definition.service, json, now, actor,],
            )
            .await?;
            if let Some(routes) = &gateway_routes {
                super::imported_gateway_routes::write(&tx, &definition.service, None, routes)
                    .await?;
            }
            self.prepare_publication(&tx, &definition.service, validate).await
        }
        .await;
        finish(tx, staged).await
    }
    /// Updates an imported service. An acceptance whose resource type
    /// changes delete attribute values or drop types must also publish the
    /// managed policy, so it is rejected here; use
    /// [`Self::update_imported_service_with_policy`].
    pub async fn update_imported_service<T>(
        &self,
        request: ImportedServiceUpdateRequest,
        validate: impl FnOnce(&Arc<ImportedCatalog>) -> Result<T, ManagedStoreError>,
    ) -> Result<ImportedMutationResult<T>, ManagedStoreError> {
        self.update_imported_service_with_policy(request, |catalog, transaction| match transaction
            .and_then(|transaction| transaction.policy)
        {
            None => validate(catalog),
            Some(_) => Err(input_invalid(
                "this acceptance changes stored resources and must publish the managed policy",
            )),
        })
        .await
        .map(|(result, _)| result)
    }
    /// Updates an imported service. An acceptance applies its resource type
    /// changes in the same transaction: it rechecks every change that depends
    /// on stored resources and rejects the update, naming the resources, when
    /// one no longer applies; deletes removed attributes' values; and drops
    /// unused removed types. When it deletes values or drops a type it also
    /// advances the managed policy revision. Whenever an acceptance changes
    /// the import's resource types, `validate` receives the transaction's
    /// resource catalog, and any advanced policy state, to check against the
    /// new registry and publish with the catalog.
    pub async fn update_imported_service_with_policy<T>(
        &self,
        request: ImportedServiceUpdateRequest,
        validate: impl FnOnce(
            &Arc<ImportedCatalog>,
            Option<super::ImportedTypeTransaction<'_>>,
        ) -> Result<T, ManagedStoreError>,
    ) -> Result<(ImportedMutationResult<T>, super::ImportedTypeEffects), ManagedStoreError> {
        match self
            .update_prepared_import(request, None, Ok(()), |catalog, transaction, ()| {
                validate(catalog, transaction)
            })
            .await?
        {
            PreparedImportOutcome::Committed(result, effects) => Ok((result, effects)),
            PreparedImportOutcome::ConfirmationRequired(message) => Err(input_invalid(message)),
        }
    }

    /// Give confirmation priority over any offline preparation error.
    /// Check current grants under the transaction guard before any effect.
    pub(crate) async fn update_prepared_import<T, P>(
        &self,
        request: ImportedServiceUpdateRequest,
        unconfirmed: Option<UnconfirmedImportChange>,
        prepared: Result<P, ManagedStoreError>,
        validate: impl FnOnce(
            &Arc<ImportedCatalog>,
            Option<super::ImportedTypeTransaction<'_>>,
            P,
        ) -> Result<T, ManagedStoreError>,
    ) -> Result<PreparedImportOutcome<T>, ManagedStoreError> {
        validate_actor(&request.actor)?;
        let tx = self.begin_publication(PublicationBasis::Catalog).await?;
        let staged = async {
            self.require_import_admin(&tx, &request.actor).await?;
            let old = require_version(
                &tx,
                &request.definition.service,
                request.expected_version,
                request.expected_catalog_revision,
            ).await?;
            if let Some(change) = unconfirmed
                && let Some(message) = change.missing_confirmation(&tx, &request.definition.service).await?
            {
                return Ok(PreparedImportOutcome::ConfirmationRequired(message));
            }
            let prepared = prepared?;
            let newly_enabled = request.status == ImportedServiceStatus::Enabled
                && old.status != ImportedServiceStatus::Enabled;
            if request.definition != old.definition || newly_enabled {
                request.definition.validate().map_err(input_invalid)?;
            }
            if request.definition.discovery != old.definition.discovery {
                require_discovery_owner(&request.definition, &request.actor)?;
            }
            validate_actions(
                &request.definition.service,
                &request.actions,
                &old.actions,
                newly_enabled,
            )?;
            let empty_draft_edit = old.status == ImportedServiceStatus::Draft
                && old.actions.is_empty()
                && request.actions.is_empty()
                && request.accepted_preview.is_none();
            if !old.definition.same_base_destination(&request.definition)
                || (!empty_draft_edit && !old.definition.same_destination(&request.definition))
            {
                return Err(input_invalid(
                    "changing an import destination requires a new service identity",
                ));
            }
            if empty_draft_edit && !old.definition.same_destination(&request.definition) {
                if request.discovery_source == crate::imports::ImportedDiscoverySource::Remote {
                    tx.execute(
                        "DELETE FROM imported_source_documents WHERE service=$1",
                        bind![&request.definition.service],
                    ).await
                    .map_err(sql_unavailable)?;
                }
                // Settings are adapter-owned, so conservatively invalidate both token
                // purposes for any destination/settings/delivery change. Do not
                // repurpose another user's stored personal token or silently delete it.
                let has_personal_credentials: bool = tx
                    .fetch_one(
                        "SELECT EXISTS(SELECT 1 FROM credentials WHERE service=$1)",
                        bind![&request.definition.service],
                        |row| row.get(0),
                    ).await
                    .map_err(sql_unavailable)?;
                if has_personal_credentials {
                    return Err(input_invalid(
                        "remove personal credentials before changing draft connection settings or token delivery",
                    ));
                }
                tx.execute(
                    "DELETE FROM imported_secret_material WHERE service=$1 AND purpose IN ('execution','discovery')",
                    bind![&request.definition.service],
                ).await.map_err(sql_unavailable)?;
            }
            if old.status == ImportedServiceStatus::Retired
                && request.status != ImportedServiceStatus::Retired
            {
                return Err(input_invalid(
                    "retired imported service identities cannot be reused",
                ));
            }
            if old.status != ImportedServiceStatus::Draft
                && request.status == ImportedServiceStatus::Draft
            {
                return Err(input_invalid(
                    "accepted imported services cannot become drafts",
                ));
            }
            if let Some(acceptance) = &request.accepted_preview {
                require_discovery_owner(&old.definition, &request.actor)?;
                let pending = preview(&tx, &request.definition.service).await?
                    .ok_or(ManagedStoreError::VersionConflict)?;
                if pending.service_version != old.version
                    || pending.catalog_revision != request.expected_catalog_revision
                    || pending.manifest_hash != acceptance.manifest_hash
                    || pending.config_revision != acceptance.config_revision
                    || pending.credential_versions != acceptance.credential_versions
                    || discovery_versions(&tx, &old).await? != acceptance.credential_versions
                    || DateTime::parse_from_rfc3339(&pending.expires_at).map_err(|_| invalid_data())?
                        <= Utc::now()
                {
                    return Err(ManagedStoreError::VersionConflict);
                }
            }
            if old.status != ImportedServiceStatus::Draft
                && old.definition.execution_bindings.iter().any(|binding| {
                    !request
                        .definition
                        .execution_bindings
                        .iter()
                        .any(|candidate| candidate.owner_mode == binding.owner_mode)
                })
            {
                return Err(input_invalid(
                    "accepted credential modes must be retained as unavailable bindings",
                ));
            }
            // The accepted credential declaration is fixed once stored, and it
            // bounds the import's credential modes after every update, including
            // the acceptance that stores it.
            let metadata = match &request.accepted_preview {
                Some(acceptance) => {
                    check_accepted_metadata(&old, acceptance.accepted_metadata.as_ref())?;
                    acceptance.accepted_metadata.as_ref()
                }
                None => old.accepted_metadata.as_ref(),
            };
            if let Some(metadata) = metadata {
                metadata
                    .admits_bindings(&request.definition)
                    .map_err(input_invalid)?;
            }
            // Retire old mappings before inserting replacements, regardless of the
            // caller's order, so the live-source uniqueness constraint stays valid.
            for action in request
                .actions
                .iter()
                .filter(|action| action.status == ImportedActionStatus::Retired)
                .chain(
                    request
                        .actions
                        .iter()
                        .filter(|action| action.status != ImportedActionStatus::Retired),
                )
            {
                let old_action = old
                    .actions
                    .iter()
                    .find(|v| v.definition.action == action.definition.action);
                let changed = old_action
                    .is_none_or(|v| v.definition != action.definition || v.status != action.status);
                let version = old_action.map_or(1, |v| v.version + u64::from(changed));
                let definition_json =
                    bounded_json(&action.definition, crate::imports::IMPORT_MAX_TOOL_BYTES)?;
                let hash = sha256_hex(definition_json.as_bytes());
                // Structural equality misses signed zero. Retain the rewrite
                // if the stored hash differs from the exact encoding.
                if !changed && old_action.is_some_and(|old| old.definition_hash == hash) {
                    continue;
                }
                let source =
                    serde_json::to_string(&action.definition.source).map_err(|_| invalid_data())?;
                tx.execute(
                    "INSERT INTO imported_actions(service, action, source_json,
                         definition_json, definition_hash, status, version)
                     VALUES($1, $2, $3, $4, $5, $6, $7)
                     ON CONFLICT(service, action) DO UPDATE
                     SET definition_json=excluded.definition_json,
                         definition_hash=excluded.definition_hash, status=excluded.status, version=excluded.version",
                    bind![
                        request.definition.service,
                        action.definition.action,
                        source,
                        definition_json,
                        hash,
                        action.status.as_str(),
                        db_version(version)?,
                    ],
                ).await?;
            }
            let json = bounded_json(&request.definition, 32768)?;
            // Action, route and credential changes have their own scoped versions.
            // Service-wide changes must also invalidate action-less operations.
            let invalidate = (old.status == ImportedServiceStatus::Enabled
                && request.status != ImportedServiceStatus::Enabled)
                || !old.same_execution_contract(&request.definition, metadata);
            tx.execute(
                "UPDATE imported_services
                 SET definition_json=$2, status=$3, version=version+1, updated_at=$4,
                     updated_by=$5, execution_version=CASE WHEN $6=1 THEN version+1 ELSE execution_version END
                 WHERE service=$1",
                bind![
                    request.definition.service,
                    json,
                    request.status.as_str(),
                    normalized_now_string(),
                    request.actor,
                    invalidate,
                ],
            ).await?;
            let accepted_metadata = request
                .accepted_preview
                .as_ref()
                .and_then(|acceptance| acceptance.accepted_metadata.as_ref());
            let (effects, policy) = match accepted_metadata {
                Some(metadata) => {
                    let plan = crate::imports::ImportedTypeAcceptance::plan(
                        old.accepted_metadata.as_ref(),
                        metadata,
                    )
                    .map_err(input_invalid)?;
                    super::imported_resource_types::apply_type_acceptance(&tx, &plan, &request.actor).await?
                }
                None => Default::default(),
            };
            // Any change to the resource types is checked against every stored
            // resource, effects or not, so a mismatch fails here rather than at
            // the next startup.
            let old_types = old
                .accepted_metadata
                .as_ref()
                .map_or(&[][..], |old| &old.resource_types[..]);
            let types_changed =
                accepted_metadata.is_some_and(|metadata| metadata.resource_types != old_types);
            let loaded;
            let transaction = if types_changed {
                let catalog = match &policy {
                    Some(policy) => &policy.catalog,
                    None => {
                        loaded = super::resources::resource_catalog(&tx).await?;
                        &loaded
                    }
                };
                Some(super::ImportedTypeTransaction {
                    catalog,
                    policy: policy.as_ref(),
                })
            } else {
                None
            };
            if let Some(acceptance) = &request.accepted_preview {
                write_accepted_metadata(
                    &tx,
                    &request.definition.service,
                    acceptance.accepted_metadata.as_ref(),
                ).await?;
            }
            tx.execute(
                "DELETE FROM imported_previews WHERE service=$1",
                bind![&request.definition.service],
            ).await
            .map_err(sql_unavailable)?;
            drop(old);
            drop(request.actions);
            let result = self.prepare_publication(&tx, &request.definition.service, |catalog| validate(catalog, transaction, prepared)).await?;
            Ok(PreparedImportOutcome::Committed(result, effects))
        }.await;
        if matches!(staged, Ok(PreparedImportOutcome::ConfirmationRequired(_))) {
            // A normal refusal must never create a mutation receipt.
            tx.rollback().await?;
            return staged;
        }
        finish(tx, staged).await
    }
    pub async fn write_imported_preview<T>(
        &self,
        request: ImportedPreviewWriteRequest,
        validate: impl FnOnce(&Arc<ImportedCatalog>) -> Result<T, ManagedStoreError>,
    ) -> Result<ImportedMutationResult<T>, ManagedStoreError> {
        self.write_prepared_imported_preview(request, None, None, validate)
            .await
    }
    pub async fn write_imported_document_preview<T>(
        &self,
        request: ImportedPreviewWriteRequest,
        upload: &crate::PreparedImportedDocumentUpload,
        validate: impl FnOnce(&Arc<ImportedCatalog>) -> Result<T, ManagedStoreError>,
    ) -> Result<ImportedMutationResult<T>, ManagedStoreError> {
        self.write_prepared_imported_preview(request, Some(upload), None, validate)
            .await
    }
    /// Recheck the resource facts used during discovery before storing its
    /// preview, upload and quarantine in one transaction.
    pub async fn write_prepared_imported_preview<T>(
        &self,
        request: ImportedPreviewWriteRequest,
        upload: Option<&crate::PreparedImportedDocumentUpload>,
        usage: Option<&crate::imports::ImportedTypeUsage>,
        validate: impl FnOnce(&Arc<ImportedCatalog>) -> Result<T, ManagedStoreError>,
    ) -> Result<ImportedMutationResult<T>, ManagedStoreError> {
        validate_actor(&request.actor)?;
        validate_preview_context(&request.config_revision, &request.credential_versions)?;
        let manifest = bounded_json(&request.manifest, IMPORT_MAX_MANIFEST_BYTES)?;
        let tx = self.begin_publication(PublicationBasis::Catalog).await?;
        let staged = async {
            self.require_import_admin(&tx, &request.actor).await?;
            let record = require_version(
                &tx,
                &request.service,
                request.expected_version,
                request.expected_catalog_revision,
            )
            .await?;
            if let Some(usage) = usage
                && !usage.is_empty()
                && super::imported_resource_types::type_usage(&tx, usage.keys().map(String::as_str))
                    .await?
                    != *usage
            {
                return Err(ManagedStoreError::VersionConflict);
            }
            require_discovery_owner(&record.definition, &request.actor)?;
            if record.status == ImportedServiceStatus::Retired {
                return Err(input_invalid(
                    "retired imported services cannot be refreshed",
                ));
            }
            if discovery_versions(&tx, &record).await? != request.credential_versions {
                return Err(ManagedStoreError::VersionConflict);
            }
            if let Some(upload) = upload {
                upload.validate(&record, request.expected_catalog_revision)?;
                super::imported_documents::write(&tx, &request.service, upload).await?;
            }
            if let Some(routes) = &request.gateway_routes {
                super::imported_gateway_routes::write(
                    &tx,
                    &request.service,
                    record.gateway_routes.as_ref(),
                    routes,
                )
                .await?;
            }
            let mut seen = BTreeSet::new();
            for action in &request.quarantine_actions {
                if !seen.insert(action) {
                    return Err(input_invalid("duplicate quarantine action"));
                }
                let stored = record
                    .actions
                    .iter()
                    .find(|r| r.definition.action == *action)
                    .ok_or_else(|| input_invalid("quarantine action was not found"))?;
                if stored.status != ImportedActionStatus::Retired
                    && stored.status != ImportedActionStatus::Quarantined
                {
                    tx.execute(
                        "UPDATE imported_actions
                         SET status='quarantined', version=version+1
                         WHERE service=$1 AND action=$2",
                        bind![request.service, action,],
                    )
                    .await?;
                }
            }
            let now = Utc::now();
            let pending = ImportedPreview {
                service: request.service.clone(),
                service_version: record.version + 1,
                catalog_revision: request.expected_catalog_revision + 1,
                config_revision: request.config_revision,
                credential_versions: request.credential_versions,
                manifest_hash: sha256_hex(manifest.as_bytes()),
                manifest: request.manifest,
                created_at: now.to_rfc3339_opts(SecondsFormat::Secs, true),
                expires_at: (now + Duration::seconds(IMPORT_PREVIEW_TTL_SECONDS))
                    .to_rfc3339_opts(SecondsFormat::Secs, true),
                created_by: request.actor.clone(),
            };
            tx.execute(
                "INSERT INTO imported_previews(service, preview_json)
                 VALUES($1, $2)
                 ON CONFLICT(service) DO UPDATE
                 SET preview_json=excluded.preview_json",
                bind![
                    request.service,
                    bounded_json(&pending, IMPORT_MAX_MANIFEST_BYTES + 262144)?,
                ],
            )
            .await?;
            touch(&tx, &request.service, &request.actor).await?;
            self.prepare_publication(&tx, &request.service, validate)
                .await
        }
        .await;
        finish(tx, staged).await
    }
}

// Services are an authority namespace, not just a presentation label. A removed
// built-in may leave credentials or delegated administration behind in this DB.
// Import creation must never attach a new endpoint to that retained authority.
async fn require_unused_service_identity(
    conn: &Session,
    service: &str,
) -> Result<(), ManagedStoreError> {
    let used: bool = conn
        .fetch_one(
            "SELECT EXISTS(
            SELECT 1 FROM credentials WHERE service=$1
            UNION ALL SELECT 1 FROM rights WHERE service=$1
            UNION ALL SELECT 1 FROM policy_grants WHERE service=$1
            UNION ALL SELECT 1 FROM service_policy_management_assignments WHERE service=$1
            UNION ALL SELECT 1 FROM principal_service_limits WHERE service=$1
        )",
            bind![service],
            |row| row.get(0),
        )
        .await
        .map_err(sql_unavailable)?;
    if used {
        return Err(input_invalid(
            "service identity already in use by retained credentials or authority",
        ));
    }
    Ok(())
}
fn require_discovery_owner(
    definition: &ImportedServiceDefinition,
    actor: &str,
) -> Result<(), ManagedStoreError> {
    if let crate::imports::ImportedDiscoveryCredential::PerUser { principal } =
        &definition.discovery
        && principal != actor
    {
        return Err(ManagedStoreError::RightMissing);
    }
    Ok(())
}

impl ManagedStore {
    pub async fn can_manage_imported_oauth(
        &self,
        actor: &str,
        service: &str,
    ) -> Result<bool, ManagedStoreError> {
        let conn = self.begin(Class::Snapshot).await?;
        let result = admin_oauth_admission(&conn, actor, service).await;
        conn.finish(result).await
    }
}
pub(super) async fn admin_oauth_admission(
    conn: &Session,
    actor: &str,
    service: &str,
) -> Result<bool, ManagedStoreError> {
    let principal = principal_by_id_without_groups(conn, actor).await?;
    if principal.status != "active" || principal.role != PrincipalRole::Admin {
        return Ok(false);
    }
    let Some(record) = service_record(conn, service).await? else {
        return Ok(false);
    };
    Ok(
        matches!(&record.definition.discovery, crate::imports::ImportedDiscoveryCredential::PerUser { principal } if principal == actor)
            && record.definition.execution_bindings.iter().any(|b| {
                b.is_supported()
                    && b.owner_mode == crate::imports::ImportedCredentialMode::PerUser
                    && b.mechanism == crate::imports::ImportedAuthMechanism::Oauth
            }),
    )
}
pub(super) async fn oauth_admission_version(
    conn: &Session,
    service: &str,
    version: u64,
) -> Result<bool, ManagedStoreError> {
    Ok(service_record(conn, service)
        .await?
        .is_some_and(|r| r.version == version && r.status != ImportedServiceStatus::Retired))
}

async fn discovery_versions(
    conn: &Session,
    record: &ImportedServiceRecord,
) -> Result<BTreeMap<String, String>, ManagedStoreError> {
    let mut versions = BTreeMap::new();
    let slot = |purpose: ImportedCredentialPurpose| {
        record
            .slot_versions
            .get(&purpose)
            .cloned()
            .ok_or(ManagedStoreError::CredentialNotFound)
    };
    match &record.definition.discovery {
        crate::imports::ImportedDiscoveryCredential::Anonymous => {}
        crate::imports::ImportedDiscoveryCredential::Execution => {
            versions.insert(
                "execution".into(),
                slot(ImportedCredentialPurpose::Execution)?,
            );
        }
        crate::imports::ImportedDiscoveryCredential::Slot => {
            versions.insert(
                "discovery".into(),
                slot(ImportedCredentialPurpose::Discovery)?,
            );
        }
        crate::imports::ImportedDiscoveryCredential::PerUser { principal } => {
            if principal_by_id_without_groups(conn, principal)
                .await?
                .status
                != "active"
            {
                return Err(ManagedStoreError::PrincipalDisabled);
            }
            let oauth = record.definition.execution_bindings.iter().find(|b| {
                b.owner_mode == crate::imports::ImportedCredentialMode::PerUser
                    && b.mechanism == crate::imports::ImportedAuthMechanism::Oauth
            });
            if let Some(binding) = oauth {
                let registration = binding
                    .registration_id
                    .as_deref()
                    .ok_or(ManagedStoreError::CredentialNotFound)?;
                let version: Option<String> = conn.fetch_optional("SELECT s.generation || ':' || s.config_fingerprint || ':' || s.discovery_revision FROM oauth_slots s JOIN oauth_registrations r ON r.registration_id=s.registration_id AND r.fingerprint=s.config_fingerprint WHERE s.owner_principal_id=$1 AND s.registration_id=$2", bind![principal,registration], |r| r.get(0)).await.map_err(sql_unavailable)?;
                versions.insert(
                    "personal_oauth".into(),
                    version.ok_or(ManagedStoreError::CredentialNotFound)?,
                );
            } else {
                let metadata = credential_metadata_by_tuple(
                    conn,
                    principal,
                    &record.definition.service,
                    "default",
                )
                .await?;
                if metadata.status != "active" {
                    return Err(ManagedStoreError::CredentialNotFound);
                }
                versions.insert(format!("user:{principal}"), metadata.material_version);
            }
        }
    }
    if record.definition.transport_auth {
        versions.insert(
            "transport".into(),
            slot(ImportedCredentialPurpose::Transport)?,
        );
    }
    Ok(versions)
}

fn validate_preview_context(
    config: &str,
    credentials: &BTreeMap<String, String>,
) -> Result<(), ManagedStoreError> {
    if config.is_empty()
        || config.len() > 256
        || credentials.len() > 8
        || credentials
            .iter()
            .any(|(k, v)| k.is_empty() || k.len() > 256 || v.is_empty() || v.len() > 256)
    {
        return Err(input_invalid("import preview revision metadata is invalid"));
    }
    Ok(())
}
fn validate_actions(
    service: &str,
    actions: &[ImportedActionWrite],
    old: &[ImportedActionRecord],
    validate_all: bool,
) -> Result<(), ManagedStoreError> {
    validate_action_capacity(actions)?;
    let mut names = BTreeSet::new();
    let mut sources = BTreeSet::new();
    for action in actions {
        let previous = old
            .iter()
            .find(|previous| previous.definition.action == action.definition.action);
        if validate_all
            || previous.is_none_or(|previous| {
                previous.definition != action.definition
                    || (previous.status != ImportedActionStatus::Enabled
                        && action.status == ImportedActionStatus::Enabled)
            })
        {
            action.definition.validate(service).map_err(input_invalid)?;
        }
        if !names.insert(&action.definition.action)
            || (action.status != ImportedActionStatus::Retired
                && !sources.insert(
                    serde_json::to_string(&action.definition.source).map_err(|_| invalid_data())?,
                ))
        {
            return Err(input_invalid(
                "duplicate imported action name or upstream identity",
            ));
        }
    }
    validate_retained_actions(actions, old)
}
fn validate_action_capacity(actions: &[ImportedActionWrite]) -> Result<(), ManagedStoreError> {
    let (active, retired): (Vec<_>, Vec<_>) = actions
        .iter()
        .partition(|action| action.status != ImportedActionStatus::Retired);
    if active.len() > IMPORT_MAX_TOOLS {
        return Err(input_invalid(
            "non-retired import action count exceeds limit",
        ));
    }
    if retired.len() > IMPORT_MAX_RETIRED_ACTIONS {
        return Err(input_invalid(
            "retired import action count exceeds retention limit",
        ));
    }
    check_json_size(&active, IMPORT_MAX_MANIFEST_BYTES)?;
    check_json_size(&retired, IMPORT_MAX_RETIRED_ACTION_BYTES)?;
    Ok(())
}
fn validate_retained_actions(
    actions: &[ImportedActionWrite],
    old: &[ImportedActionRecord],
) -> Result<(), ManagedStoreError> {
    for previous in old {
        let Some(candidate) = actions
            .iter()
            .find(|v| v.definition.action == previous.definition.action)
        else {
            return Err(input_invalid(
                "accepted action identities must be retained; disable or retire them",
            ));
        };
        if candidate.definition.source != previous.definition.source {
            return Err(input_invalid("accepted action mappings are immutable"));
        }
        if previous.status == ImportedActionStatus::Retired
            && candidate.status != ImportedActionStatus::Retired
        {
            return Err(input_invalid("retired action identities cannot be reused"));
        }
    }
    Ok(())
}
// The catalog and action lists are checked but never stored as one JSON
// value. Use the same compact serializer as bounded_json, without allocating
// a second catalog just to measure its length.
#[derive(Default)]
struct JsonLength(usize);

impl std::io::Write for JsonLength {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(bytes.len());
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn check_json_size<T: Serialize + ?Sized>(value: &T, max: usize) -> Result<(), ManagedStoreError> {
    check_encoded_len(compact_json_len(value).map_err(encoding_error)?, max)
}

fn encoding_error(_: serde_json::Error) -> ManagedStoreError {
    input_invalid("import data cannot be encoded")
}

fn compact_json_len<T: Serialize + ?Sized>(value: &T) -> serde_json::Result<usize> {
    let mut count = JsonLength::default();
    serde_json::to_writer(&mut count, value)?;
    Ok(count.0)
}

fn check_encoded_len(len: usize, max: usize) -> Result<(), ManagedStoreError> {
    if len > max {
        return Err(input_invalid("import data exceeds size limit"));
    }
    Ok(())
}

fn bounded_json<T: Serialize + ?Sized>(value: &T, max: usize) -> Result<String, ManagedStoreError> {
    let json = serde_json::to_string(value).map_err(encoding_error)?;
    check_encoded_len(json.len(), max)?;
    Ok(json)
}
pub(super) fn invalid_data() -> ManagedStoreError {
    ManagedStoreError::SchemaInvalid("imported service records are invalid".into())
}
fn db_version(value: u64) -> Result<i64, ManagedStoreError> {
    i64::try_from(value).map_err(|_| input_invalid("import version exceeds database range"))
}
fn row_version(row: &Record, index: usize) -> Decoded<u64> {
    let value: i64 = row.get(index)?;
    u64::try_from(value).map_err(|_| DriverError::failed())
}
pub(crate) async fn revision(conn: &Session) -> Result<u64, ManagedStoreError> {
    conn.fetch_one(
        "SELECT revision FROM imported_catalog_revision WHERE singleton=1",
        bind![],
        |r| row_version(r, 0),
    )
    .await
    .map_err(sql_unavailable)
}
async fn require_version(
    conn: &Session,
    service: &str,
    version: u64,
    catalog_revision: u64,
) -> Result<ImportedServiceRecord, ManagedStoreError> {
    if revision(conn).await? != catalog_revision {
        return Err(ManagedStoreError::VersionConflict);
    }
    let record = service_record(conn, service)
        .await?
        .ok_or_else(|| input_invalid("imported service was not found"))?;
    if record.version != version {
        return Err(ManagedStoreError::VersionConflict);
    }
    Ok(record)
}
async fn touch(conn: &Session, service: &str, actor: &str) -> Result<(), ManagedStoreError> {
    conn.execute(
        "UPDATE imported_services
         SET version=version+1, updated_at=$2, updated_by=$3
         WHERE service=$1",
        bind![service, normalized_now_string(), actor,],
    )
    .await?;
    Ok(())
}
impl ManagedStore {
    async fn prepare_publication<T>(
        &self,
        tx: &Session,
        service: &str,
        validate: impl FnOnce(&Arc<ImportedCatalog>) -> Result<T, ManagedStoreError>,
    ) -> Result<ImportedMutationResult<T>, ManagedStoreError> {
        let revision = tx.fetch_one(
            "UPDATE imported_catalog_revision SET revision=revision+1 WHERE singleton=1 RETURNING revision",
            bind![],
            |r| row_version(r, 0),
        ).await?;
        let catalog = Arc::new(match &self.import_base {
            Some(base) => changed_catalog(tx, base, service, revision).await?,
            None => catalog_at_revision(tx, revision).await?,
        });
        let value = validate(&catalog)?;
        Ok(ImportedMutationResult { catalog, value })
    }
}

/// The exclusive transaction has already checked the installed policy and catalog.
/// Verify the edited record and every service and execution version against this
/// attempt's immutable base before sharing its untouched records.
async fn changed_catalog(
    tx: &Session,
    base: &ImportedCatalog,
    service: &str,
    revision: u64,
) -> Result<ImportedCatalog, ManagedStoreError> {
    if base.revision.checked_add(1) != Some(revision) {
        return Err(ManagedStoreError::VersionConflict);
    }
    let record = service_record(tx, service)
        .await?
        .ok_or_else(invalid_data)?;
    let previous = base.service(service).map_or(0, |old| old.version);
    if previous.checked_add(1) != Some(record.version) {
        return Err(ManagedStoreError::VersionConflict);
    }
    let mut next = base.with_record(record)?;
    next.revision = revision;
    let rows = tx
        .records(
            "SELECT service, version, execution_version FROM imported_services ORDER BY service",
            bind![],
        )
        .await?;
    if rows.len() != next.services.len() {
        return Err(ManagedStoreError::VersionConflict);
    }
    for (row, expected) in rows.iter().zip(&next.services) {
        if row.get::<String>(0)? != expected.definition.service
            || row_version(row, 1)? != expected.version
            || row_version(row, 2)? != expected.execution_version
        {
            return Err(ManagedStoreError::VersionConflict);
        }
    }
    next.checked()
}

/// A validation error is a normal rejection. Roll it back explicitly to
/// return a clean connection. A successful mutation must publish its catalog.
async fn finish<T>(
    tx: Session,
    result: Result<T, ManagedStoreError>,
) -> Result<T, ManagedStoreError> {
    match result {
        Ok(value) => {
            tx.commit_for_publication().await?;
            Ok(value)
        }
        Err(error) => {
            let _ = tx.rollback().await;
            Err(error)
        }
    }
}
/// Checks the metadata an acceptance stores against the accepted record. The
/// execution credential's declaration is fixed once stored: stored slots and
/// personal credentials assume its kind, and grants its modes.
fn check_accepted_metadata(
    old: &ImportedServiceRecord,
    metadata: Option<&ImportedServiceMetadata>,
) -> Result<(), ManagedStoreError> {
    if let (Some(previous), Some(metadata)) = (&old.accepted_metadata, metadata)
        && previous.credential != metadata.credential
    {
        return Err(input_invalid(
            "an accepted credential declaration cannot change; create a new import",
        ));
    }
    if old.accepted_metadata.is_some() && metadata.is_none() {
        return Err(input_invalid("accepted import metadata cannot be removed"));
    }
    Ok(())
}
/// Stores the metadata accepted with the actions, already checked by
/// [`check_accepted_metadata`].
async fn write_accepted_metadata(
    conn: &Session,
    service: &str,
    metadata: Option<&ImportedServiceMetadata>,
) -> Result<(), ManagedStoreError> {
    let json = metadata
        .map(|metadata| {
            metadata.validate().map_err(input_invalid)?;
            bounded_json(metadata, IMPORT_MAX_METADATA_BYTES)
        })
        .transpose()?;
    conn.execute(
        "UPDATE imported_services SET accepted_metadata_json=$2 WHERE service=$1",
        bind![service, json],
    )
    .await
    .map_err(sql_unavailable)?;
    Ok(())
}
async fn preview(
    conn: &Session,
    service: &str,
) -> Result<Option<ImportedPreview>, ManagedStoreError> {
    let json: Option<String> = conn
        .fetch_optional(
            "SELECT preview_json FROM imported_previews WHERE service=$1",
            bind![service],
            |r| r.get(0),
        )
        .await
        .map_err(sql_unavailable)?;
    json.map(|v| {
        serde_json::from_str(&v)
            .map(|crate::ObjectOnly(preview)| preview)
            .map_err(|_| invalid_data())
    })
    .transpose()
}
pub(super) async fn catalog(conn: &Session) -> Result<ImportedCatalog, ManagedStoreError> {
    catalog_at_revision(conn, revision(conn).await?).await
}

async fn catalog_at_revision(
    conn: &Session,
    revision: u64,
) -> Result<ImportedCatalog, ManagedStoreError> {
    let services = load_records(conn, None)
        .await?
        .into_values()
        .map(|record| StoredImport::new(record).map(Arc::new))
        .collect::<Result<_, _>>()
        .map_err(encoding_error)?;
    ImportedCatalog { revision, services }.checked()
}
pub(crate) async fn contains_service(
    conn: &Session,
    service: &str,
) -> Result<bool, ManagedStoreError> {
    conn.fetch_one(
        "SELECT EXISTS(SELECT 1 FROM imported_services WHERE service=$1)",
        bind![service],
        |row| row.get(0),
    )
    .await
    .map_err(sql_unavailable)
}

/// Load one service or the whole catalog from a single snapshot. Read
/// independent one-to-many collections separately so a service's actions
/// never multiply its credential slots or duplicate a route manifest.
async fn load_records(
    conn: &Session,
    only: Option<&str>,
) -> Result<BTreeMap<String, ImportedServiceRecord>, ManagedStoreError> {
    let mut services = BTreeMap::new();
    for row in conn
        .records(
            "SELECT s.service, s.definition_json, s.status, s.version,
                s.created_at, s.created_by, s.updated_at, s.updated_by, s.accepted_metadata_json,
                d.filename, d.byte_length, d.sha256, s.execution_version
           FROM imported_services s
           LEFT JOIN imported_source_documents d ON d.service = s.service
          WHERE ($1 IS NULL OR s.service = $1) ORDER BY s.service",
            bind![only],
        )
        .await?
    {
        let service: String = row.get(0)?;
        let entry = decode_service(&row, &service)?;
        services.insert(service, entry);
    }
    if services.is_empty() {
        return Ok(services);
    }

    for row in conn
        .records(
            "SELECT service, definition_json, status, version, definition_hash
           FROM imported_actions WHERE ($1 IS NULL OR service = $1) ORDER BY service, action",
            bind![only],
        )
        .await?
    {
        let service: String = row.get(0)?;
        let entry = services.get_mut(&service).ok_or_else(invalid_data)?;
        entry.actions.push(ImportedActionRecord {
            definition: serde_json::from_str(&row.get::<String>(1)?)
                .map(|crate::ObjectOnly(definition)| definition)
                .map_err(|_| invalid_data())?,
            status: serde_json::from_value(Value::String(row.get(2)?))
                .map_err(|_| invalid_data())?,
            version: row_version(&row, 3)?,
            definition_hash: row.get(4)?,
        });
    }
    for row in conn
        .records(
            "SELECT service, purpose, material_version FROM imported_secret_material
          WHERE ($1 IS NULL OR service = $1) ORDER BY service, purpose",
            bind![only],
        )
        .await?
    {
        let service: String = row.get(0)?;
        let entry = services.get_mut(&service).ok_or_else(invalid_data)?;
        let purpose =
            serde_json::from_value(Value::String(row.get(1)?)).map_err(|_| invalid_data())?;
        entry.slot_versions.insert(purpose, row.get(2)?);
    }
    super::imported_gateway_routes::visit(conn, only, |service, route| {
        let entry = services.get_mut(service).ok_or_else(invalid_data)?;
        entry.gateway_routes = Some(route);
        Ok(())
    })
    .await?;
    Ok(services)
}

pub(crate) async fn service_record(
    conn: &Session,
    service: &str,
) -> Result<Option<ImportedServiceRecord>, ManagedStoreError> {
    Ok(load_records(conn, Some(service)).await?.remove(service))
}

pub(super) fn decode_definition(
    service: &str,
    json: &str,
) -> Result<ImportedServiceDefinition, ManagedStoreError> {
    let crate::ObjectOnly(definition): crate::ObjectOnly<ImportedServiceDefinition> =
        serde_json::from_str(json).map_err(|_| invalid_data())?;
    // Evolving adapter/config validation must not make retained records unreadable.
    // The runtime marks unsupported records unavailable. Administrators can retire them.
    if service == "broker"
        || definition.service != service
        || !agent_access_provider::is_service_name(service)
    {
        return Err(invalid_data());
    }
    Ok(definition)
}

fn decode_service(row: &Record, service: &str) -> Result<ImportedServiceRecord, ManagedStoreError> {
    let definition = decode_definition(service, &row.get::<String>(1)?)?;
    let accepted_metadata = row
        .get::<Option<String>>(8)?
        .map(|json| {
            let crate::ObjectOnly(metadata): crate::ObjectOnly<ImportedServiceMetadata> =
                serde_json::from_str(&json).map_err(|_| invalid_data())?;
            metadata.validate().map_err(|_| invalid_data())?;
            Ok::<_, ManagedStoreError>(metadata)
        })
        .transpose()?;
    let document = match row.get::<Option<u64>>(10)? {
        Some(length) => Some(super::imported_documents::metadata(
            row.get(9)?,
            length,
            row.get(11)?,
        )?),
        None => None,
    };
    Ok(ImportedServiceRecord {
        definition,
        status: serde_json::from_value(Value::String(row.get(2)?)).map_err(|_| invalid_data())?,
        version: row_version(row, 3)?,
        execution_version: row_version(row, 12)?,
        created_at: row.get(4)?,
        created_by: row.get(5)?,
        updated_at: row.get(6)?,
        updated_by: row.get(7)?,
        accepted_metadata,
        document,
        actions: Vec::new(),
        slot_versions: BTreeMap::new(),
        gateway_routes: None,
    })
}
/// Never derive Debug or Serialize for raw service token inputs.
pub struct ImportedSecretWriteRequest {
    pub service: String,
    pub purpose: ImportedCredentialPurpose,
    pub expected_version: u64,
    pub expected_catalog_revision: u64,
    pub token: String,
    /// Required exactly when this slot's resolved contract uses username/token material.
    pub username: Option<String>,
    pub actor: String,
}

/// Ephemeral attestation of the plaintext and version written by this transaction.
/// Never serialized, logged, persisted, or constructible by publication callers.
pub struct ImportedSecretWriteProof {
    service: String,
    purpose: ImportedCredentialPurpose,
    material_version: String,
    token_digest: [u8; 32],
}
impl ImportedSecretWriteProof {
    pub(crate) fn target(&self) -> (&str, ImportedCredentialPurpose) {
        (&self.service, self.purpose)
    }
    pub(crate) fn bind_transport(
        &self,
        service: &str,
        token_digest: &[u8; 32],
    ) -> Result<String, ManagedStoreError> {
        if self.service != service
            || self.purpose != ImportedCredentialPurpose::Transport
            || &self.token_digest != token_digest
        {
            return Err(input_invalid(
                "prepared transport does not match the secret write",
            ));
        }
        Ok(self.material_version.clone())
    }
}

pub struct ImportedSecretDeleteRequest {
    pub service: String,
    pub purpose: ImportedCredentialPurpose,
    pub expected_version: u64,
    pub expected_catalog_revision: u64,
    pub actor: String,
}
pub(super) struct SecretRow {
    pub(super) service: String,
    pub(super) purpose: String,
    pub(super) credential_kind: String,
    pub(super) material_version: String,
    pub(super) key_id: String,
    pub(super) nonce: Vec<u8>,
    pub(super) ciphertext: Vec<u8>,
}
impl ManagedStore {
    pub async fn write_imported_secret<T>(
        &self,
        request: ImportedSecretWriteRequest,
        ring: &CredentialKeyRing,
        contract: &crate::PreparedImportedCredentialContract,
        validate: impl FnOnce(
            &Arc<ImportedCatalog>,
            &ImportedSecretWriteProof,
        ) -> Result<T, ManagedStoreError>,
    ) -> Result<ImportedMutationResult<T>, ManagedStoreError> {
        validate_actor(&request.actor)?;
        let tx = self.begin_publication(PublicationBasis::Catalog).await?;
        let staged = async {
            self.require_import_admin(&tx, &request.actor).await?;
            let record = require_version(
                &tx,
                &request.service,
                request.expected_version,
                request.expected_catalog_revision,
            ).await?;
            if record.status == ImportedServiceStatus::Retired {
                return Err(input_invalid(
                    "retired imports cannot receive new credentials",
                ));
            }
            let requirement = contract.validate(revision(&tx).await?, &record, request.purpose, false)?;
            let kind = requirement.require_kind()?;
            let plaintext = requirement.plaintext(&request.token, request.username.as_deref())?;
            let mut row = SecretRow {
                service: request.service.clone(),
                purpose: request.purpose.as_str().into(),
                credential_kind: kind.credential_kind().into(),
                material_version: Uuid::new_v4().to_string(),
                key_id: ring.active_key_id().into(),
                nonce: Vec::new(),
                ciphertext: Vec::new(),
            };
            let encrypted = encrypt(ring, &row, &plaintext)?;
            row.nonce = encrypted.nonce;
            row.ciphertext = encrypted.ciphertext;
            tx.execute(
                "INSERT INTO imported_secret_material(service, purpose, credential_kind,
                     material_version, key_id, nonce, ciphertext)
                 VALUES($1, $2, $3, $4, $5, $6, $7)
                 ON CONFLICT(service, purpose) DO UPDATE
                 SET credential_kind=excluded.credential_kind,
                     material_version=excluded.material_version, key_id=excluded.key_id, nonce=excluded.nonce, ciphertext=excluded.ciphertext",
                bind![
                    row.service,
                    row.purpose,
                    row.credential_kind,
                    row.material_version,
                    row.key_id,
                    row.nonce,
                    row.ciphertext,
                ],
            ).await?;
            touch(&tx, &request.service, &request.actor).await?;
            tx.execute(
                "DELETE FROM imported_previews WHERE service=$1",
                bind![&request.service],
            ).await
            .map_err(sql_unavailable)?;
            use sha2::Digest as _;
            let proof = ImportedSecretWriteProof {
                service: request.service,
                purpose: request.purpose,
                material_version: row.material_version,
                token_digest: Sha256::digest(request.token.as_bytes()).into(),
            };
            self.prepare_publication(&tx, &proof.service, |catalog| validate(catalog, &proof)).await
        }.await;
        finish(tx, staged).await
    }
    pub async fn delete_imported_secret<T>(
        &self,
        request: ImportedSecretDeleteRequest,
        validate: impl FnOnce(&Arc<ImportedCatalog>) -> Result<T, ManagedStoreError>,
    ) -> Result<ImportedMutationResult<T>, ManagedStoreError> {
        validate_actor(&request.actor)?;
        let tx = self.begin_publication(PublicationBasis::Catalog).await?;
        let staged = async {
            self.require_import_admin(&tx, &request.actor).await?;
            require_version(
                &tx,
                &request.service,
                request.expected_version,
                request.expected_catalog_revision,
            )
            .await?;
            tx.execute(
                "DELETE FROM imported_secret_material WHERE service=$1 AND purpose=$2",
                bind![request.service, request.purpose.as_str()],
            )
            .await
            .map_err(sql_unavailable)?;
            touch(&tx, &request.service, &request.actor).await?;
            tx.execute(
                "DELETE FROM imported_previews WHERE service=$1",
                bind![&request.service],
            )
            .await
            .map_err(sql_unavailable)?;
            self.prepare_publication(&tx, &request.service, validate)
                .await
        }
        .await;
        finish(tx, staged).await
    }
    /// The host must authorize the purpose and compare its admitted service and
    /// action revisions before resolving. A stale token is never substituted.
    pub async fn resolve_imported_secret(
        &self,
        service: &str,
        purpose: ImportedCredentialPurpose,
        expected_material_version: &str,
        ring: &CredentialKeyRing,
        requirement: &crate::imports::ImportedCredentialRequirement,
    ) -> Result<ExecutionCredential, ManagedStoreError> {
        let (kind, plaintext) = self
            .imported_secret_plaintext(service, purpose, expected_material_version, ring)
            .await?;
        imported_execution_credential(&kind, plaintext, requirement)
    }

    /// Resolve only the execution slot selected by a published HTTP import.
    /// Management, command execution and adapter construction continue to
    /// use live reads, including for discovery and transport credentials.
    pub(crate) async fn resolve_imported_agent_slot(
        &self,
        principal: &str,
        record: &ImportedServiceRecord,
        ring: &CredentialKeyRing,
        requirement: &crate::imports::ImportedCredentialRequirement,
    ) -> Result<ExecutionCredential, ManagedStoreError> {
        let purpose = ImportedCredentialPurpose::Execution;
        let version = record
            .slot_versions
            .get(&purpose)
            .ok_or(ManagedStoreError::CredentialNotFound)?;
        if self.snapshot_credential_selection(principal)
            && let Some(row) = self.snapshot_import_execution(record)?
        {
            let plaintext = decrypt(ring, &row)?;
            return imported_execution_credential(&row.credential_kind, plaintext, requirement);
        }
        self.resolve_imported_secret(
            &record.definition.service,
            purpose,
            version,
            ring,
            requirement,
        )
        .await
    }

    /// A service-owned slot as a command import receives it, decrypted at
    /// `expected_material_version` exactly as [`Self::resolve_imported_secret`]
    /// decrypts it for execution. The plaintext stays in zeroizing storage.
    pub(crate) async fn resolve_imported_command_credential(
        &self,
        service: &str,
        purpose: ImportedCredentialPurpose,
        expected_material_version: &str,
        ring: &CredentialKeyRing,
    ) -> Result<crate::imports::CommandCredential, ManagedStoreError> {
        let (kind, plaintext) = self
            .imported_secret_plaintext(service, purpose, expected_material_version, ring)
            .await?;
        match kind.as_str() {
            "bearer_token" => Ok(crate::imports::CommandCredential::token(plaintext)),
            "basic_api_token" => {
                let plaintext = zeroize::Zeroizing::new(plaintext);
                let secret = serde_json::from_str(&plaintext)
                    .map_err(|_| ManagedStoreError::CredentialDecryptFailed)?;
                super::command_credential_from_secret("basic_api_token", secret)
            }
            _ => Err(ManagedStoreError::CredentialInvalid(
                "unsupported credential kind".to_string(),
            )),
        }
    }

    /// The stored kind and decrypted plaintext of a slot at
    /// `expected_material_version`.
    async fn imported_secret_plaintext(
        &self,
        service: &str,
        purpose: ImportedCredentialPurpose,
        expected_material_version: &str,
        ring: &CredentialKeyRing,
    ) -> Result<(String, String), ManagedStoreError> {
        let conn = self.begin(Class::Snapshot).await?;
        let result = async {
            let row = secret_row(&conn, service, purpose.as_str())
                .await?
                .ok_or(ManagedStoreError::CredentialNotFound)?;
            if row.material_version != expected_material_version {
                return Err(ManagedStoreError::VersionConflict);
            }
            let plaintext = decrypt(ring, &row)?;
            Ok((row.credential_kind, plaintext))
        }
        .await;
        conn.finish(result).await
    }
}
pub(super) fn imported_execution_credential(
    kind: &str,
    plaintext: String,
    requirement: &crate::imports::ImportedCredentialRequirement,
) -> Result<ExecutionCredential, ManagedStoreError> {
    let secret = if kind == "bearer_token" {
        serde_json::json!({"token": plaintext})
    } else {
        serde_json::from_str(&plaintext).map_err(|_| ManagedStoreError::CredentialDecryptFailed)?
    };
    requirement.validate_stored_secret(kind, &secret)?;
    super::execution_credential_from_secret(kind, secret)
}

async fn secret_row(
    conn: &Session,
    service: &str,
    purpose: &str,
) -> Result<Option<SecretRow>, ManagedStoreError> {
    conn.fetch_optional("SELECT service,purpose,credential_kind,material_version,key_id,nonce,ciphertext FROM imported_secret_material WHERE service=$1 AND purpose=$2",bind![service,purpose],secret_from_row).await.map_err(sql_unavailable)
}
async fn secret_rows(conn: &Session) -> Result<Vec<SecretRow>, ManagedStoreError> {
    let statement = "SELECT service,purpose,credential_kind,material_version,key_id,nonce,ciphertext FROM imported_secret_material ORDER BY service,purpose";
    collect_rows(
        conn.fetch(statement, bind![], secret_from_row)
            .await
            .map_err(sql_unavailable)?,
    )
}
pub(super) fn secret_from_row(row: &Record) -> Decoded<SecretRow> {
    Ok(SecretRow {
        service: row.get(0)?,
        purpose: row.get(1)?,
        credential_kind: row.get(2)?,
        material_version: row.get(3)?,
        key_id: row.get(4)?,
        nonce: row.get(5)?,
        ciphertext: row.get(6)?,
    })
}
fn aad(row: &SecretRow) -> Result<Vec<u8>, ManagedStoreError> {
    serde_json::to_vec(&(
        "aab-imported-service-credential:v1",
        &row.service,
        &row.purpose,
        &row.credential_kind,
        &row.material_version,
        &row.key_id,
    ))
    .map_err(|_| ManagedStoreError::CredentialEncryptFailed)
}
fn encrypt(
    ring: &CredentialKeyRing,
    row: &SecretRow,
    plaintext: &str,
) -> Result<EncryptedSecret, ManagedStoreError> {
    let key = ring
        .keys
        .get(&row.key_id)
        .ok_or_else(|| ManagedStoreError::EncryptionKeyMissing(row.key_id.clone()))?;
    let cipher =
        Aes256Gcm::new_from_slice(key).map_err(|_| ManagedStoreError::CredentialEncryptFailed)?;
    let mut nonce = [0; 12];
    OsRng.fill_bytes(&mut nonce);
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext.as_bytes(),
                aad: &aad(row)?,
            },
        )
        .map_err(|_| ManagedStoreError::CredentialEncryptFailed)?;
    Ok(EncryptedSecret {
        key_id: row.key_id.clone(),
        nonce: nonce.to_vec(),
        ciphertext,
    })
}
pub(super) fn decrypt(
    ring: &CredentialKeyRing,
    row: &SecretRow,
) -> Result<String, ManagedStoreError> {
    let key = ring
        .keys
        .get(&row.key_id)
        .ok_or_else(|| ManagedStoreError::EncryptionKeyMissing(row.key_id.clone()))?;
    let cipher =
        Aes256Gcm::new_from_slice(key).map_err(|_| ManagedStoreError::CredentialDecryptFailed)?;
    let nonce: [u8; 12] = row
        .nonce
        .as_slice()
        .try_into()
        .map_err(|_| ManagedStoreError::CredentialDecryptFailed)?;
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &row.ciphertext,
                aad: &aad(row)?,
            },
        )
        .map_err(|_| ManagedStoreError::CredentialDecryptFailed)?;
    String::from_utf8(plaintext).map_err(|_| ManagedStoreError::CredentialDecryptFailed)
}
pub(super) async fn check_ready(
    conn: &Session,
    ring: Option<&CredentialKeyRing>,
) -> Result<(), ManagedStoreError> {
    for row in secret_rows(conn).await? {
        let ring =
            ring.ok_or_else(|| ManagedStoreError::EncryptionKeyMissing(row.key_id.clone()))?;
        decrypt(ring, &row)?;
    }
    Ok(())
}
pub(super) async fn rewrap(
    store: &ManagedStore,
    ring: &CredentialKeyRing,
    from: &str,
    to: &str,
) -> Result<u64, ManagedStoreError> {
    let mut pages = rewrap::Pages::<(String, String)>::new(
        store,
        from,
        "SELECT count(*) FROM imported_secret_material WHERE key_id=$1",
    )
    .await?;
    while let Some((transaction, after, limit)) = pages.next().await? {
        let tx = &transaction;
        let result = async {
            let rows = tx.fetch(
                "SELECT service,purpose,credential_kind,material_version,key_id,nonce,ciphertext
                 FROM imported_secret_material
                 WHERE key_id=$1 AND ($2 IS NULL OR (service,purpose)>($2,$3))
                 ORDER BY service,purpose LIMIT $4 FOR UPDATE",
                bind![from, after.map(|k| &k.0), after.map(|k| &k.1), limit],
                secret_from_row,
            ).await?;
            let mut changes = rewrap::Pairs::default();
            for row in rows {
                let mut row = row?;
                let plaintext = zeroize::Zeroizing::new(decrypt(ring, &row)?);
                row.key_id = to.into();
                let encrypted = encrypt(ring, &row, &plaintext)?;
                changes.push(
                    row.service,
                    row.purpose,
                    row.material_version,
                    row.nonce,
                    encrypted,
                );
            }
            changes
                .apply(
                    tx,
                    from,
                    to,
                    "UPDATE imported_secret_material AS m
                 SET key_id=$2, nonce=p.nonce, ciphertext=p.ciphertext
                 FROM unnest($3,$4,$5,$6,$7,$8)
                   AS p(service,purpose,version,previous,nonce,ciphertext)
                 WHERE m.service=p.service AND m.purpose=p.purpose
                   AND m.material_version=p.version AND m.key_id=$1 AND m.nonce=p.previous",
                )
                .await
        }
        .await;
        pages.finish(transaction, result).await?;
    }
    let (written, _) = pages.counts();
    Ok(written)
}

#[cfg(test)]
impl ManagedStore {
    async fn write_imported_secret_for_test<T>(
        &self,
        request: ImportedSecretWriteRequest,
        ring: &CredentialKeyRing,
        validate: impl FnOnce(
            &Arc<ImportedCatalog>,
            &ImportedSecretWriteProof,
        ) -> Result<T, ManagedStoreError>,
    ) -> Result<ImportedMutationResult<T>, ManagedStoreError> {
        let prepared = crate::PreparedImportedCredentialContract::for_test(
            self.imported_catalog().await?,
            &request.service,
            request.purpose,
            false,
        )?;
        self.write_imported_secret(request, ring, &prepared, validate)
            .await
    }
    async fn resolve_imported_secret_for_test(
        &self,
        service: &str,
        purpose: ImportedCredentialPurpose,
        version: &str,
        ring: &CredentialKeyRing,
    ) -> Result<ExecutionCredential, ManagedStoreError> {
        let catalog = self.imported_catalog().await?;
        let record = catalog
            .service(service)
            .ok_or(ManagedStoreError::CredentialNotFound)?;
        let contract = crate::imports::test_credential_contract(
            &record.definition,
            &crate::imports::ImportedAdapterContext::new(record.accepted_metadata.as_ref(), None),
        )
        .map_err(input_invalid)?;
        self.resolve_imported_secret(
            service,
            purpose,
            version,
            ring,
            contract
                .requirement(purpose)
                .ok_or(ManagedStoreError::CredentialNotFound)?,
        )
        .await
    }
    async fn imported_discovery_credential_versions_for_test(
        &self,
        service: &str,
        version: u64,
    ) -> Result<BTreeMap<String, String>, ManagedStoreError> {
        let catalog = self.imported_catalog().await?;
        let record = catalog
            .service(service)
            .ok_or(ManagedStoreError::CredentialNotFound)?;
        let contract = crate::imports::test_credential_contract(
            &record.definition,
            &crate::imports::ImportedAdapterContext::new(record.accepted_metadata.as_ref(), None),
        )
        .map_err(input_invalid)?;
        self.imported_discovery_credential_versions(
            service,
            version,
            contract.requirement(ImportedCredentialPurpose::Execution),
        )
        .await
    }
    async fn upsert_user_credential_for_test(
        &self,
        ring: &CredentialKeyRing,
        request: CredentialWriteRequest,
        purpose: CredentialManagementPurpose,
    ) -> Result<CredentialMetadata, ManagedStoreError> {
        let catalog = self.imported_catalog().await?;
        if catalog.service(&request.service).is_none() {
            return self.upsert_user_credential(ring, request, purpose).await;
        }
        let prepared = crate::PreparedImportedCredentialContract::for_test(
            catalog,
            &request.service,
            ImportedCredentialPurpose::Execution,
            true,
        )?;
        self.upsert_imported_user_credential(ring, request, purpose, &prepared)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::imports::{
        ImportedCredentialBinding, ImportedCredentialDelivery, ImportedCredentialKind,
        ImportedCredentialMode, ImportedDiscoveryCredential,
    };
    use agent_access_provider::test_support::bearer_credential;
    use serde_json::json;
    include!("managed_store/imported_store_golden_tests.rs");
    include!("managed_store/import_writer_tests.rs");
    include!("managed_store/command_imports_store_tests.rs");
    include!("managed_store/imported_basic_tests.rs");
    include!("managed_store/imported_document_tests.rs");
    include!("managed_store/imported_gateway_route_tests.rs");
    include!("managed_store/imported_gateway_credentials_tests.rs");
    async fn fixture() -> (
        tempfile::TempDir,
        crate::postgresql::test_support::ManagedFixture,
        ManagedStore,
        CredentialKeyRing,
    ) {
        let temp = tempfile::TempDir::new().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
        let config = crate::postgresql::test_support::ManagedFixture::new().await;
        let store = config.store();
        let ring = CredentialKeyRing {
            active_key: "old".into(),
            keys: Arc::new(BTreeMap::from([
                ("old".into(), [7; 32]),
                ("new".into(), [8; 32]),
            ])),
        };
        store
            .create_principal(
                PrincipalWriteRequest {
                    agent_token_issuance: test_principal_issuance(
                        PrincipalAgentTokenIssuance::Inherit,
                    ),
                    role: crate::PrincipalRole::User,
                    self_service_enabled: None,
                    principal_id: "admin".into(),
                    kind: "user".into(),
                    display_name: None,
                    email: None,
                    external_subject: None,
                    created_by: "test".into(),
                },
                &test_execution_contexts(),
            )
            .await
            .unwrap();
        store
            .patch_principal_access(
                crate::PrincipalAccessPatchRequest {
                    agent_token_issuance: None,
                    principal_id: ("admin").into(),
                    role: Some(crate::PrincipalRole::Admin),
                    self_service_enabled: None,
                    actor: ("test").into(),
                },
                &test_execution_contexts(),
            )
            .await
            .unwrap();
        (temp, config, store, ring)
    }
    fn definition() -> ImportedServiceDefinition {
        ImportedServiceDefinition {
            service: "observability".into(),
            display_name: "Observability".into(),
            adapter_kind: "mcp_http".into(),
            endpoint: "https://tools.example/mcp".into(),
            connection_settings: BTreeMap::new(),
            execution_bindings: vec![ImportedCredentialBinding::token(
                ImportedCredentialMode::Service,
                ImportedCredentialDelivery::Bearer,
            )],
            discovery: ImportedDiscoveryCredential::Execution,
            transport_auth: false,
            invocation_limit: None,
        }
    }
    fn action() -> ImportedActionWrite {
        ImportedActionWrite {
            definition: ImportedActionDefinition {
                download: false,
                action: "query".into(),
                source: json!({"toolName":"upstream_query"}),
                label: None,
                description: "Query telemetry".into(),
                input_schema: json!({"type":"object","properties":{"query":{"type":"string"}},"required":["query"]}),
                output_schema: None,
                annotations: json!({"readOnlyHint":true}),
                read_only: true,
            },
            status: ImportedActionStatus::Enabled,
        }
    }
    #[test]
    fn size_only_validation_counts_compact_json_bytes_at_the_exact_limit() {
        let data = serde_json::json!([{"label": "🎫 \\ \" \n", "nested": [1, 0.12345678901234567, -0.0, null]}, {}]);
        let bytes = serde_json::to_vec(&data).unwrap().len();
        for limit in [bytes - 1, bytes, bytes + 1] {
            let checked = check_json_size(&data, limit);
            assert_eq!(checked.is_ok(), limit >= bytes);
            assert_eq!(
                checked.err().map(|e| e.to_string()),
                bounded_json(&data, limit).err().map(|e| e.to_string())
            );
        }
    }

    fn accept(_: &Arc<ImportedCatalog>) -> Result<(), ManagedStoreError> {
        Ok(())
    }
    fn reject(_: &Arc<ImportedCatalog>) -> Result<(), ManagedStoreError> {
        Err(input_invalid("candidate rejected"))
    }
    fn update(catalog: &ImportedCatalog) -> ImportedServiceUpdateRequest {
        let service = &catalog.services[0];
        ImportedServiceUpdateRequest {
            discovery_source: crate::imports::ImportedDiscoverySource::Remote,
            definition: service.definition.clone(),
            status: ImportedServiceStatus::Disabled,
            actions: service
                .actions
                .iter()
                .map(|a| ImportedActionWrite {
                    definition: a.definition.clone(),
                    status: a.status,
                })
                .collect(),
            expected_version: service.version,
            expected_catalog_revision: catalog.revision,
            accepted_preview: None,
            actor: "admin".into(),
        }
    }
    fn slot(catalog: &ImportedCatalog, token: &str) -> ImportedSecretWriteRequest {
        ImportedSecretWriteRequest {
            service: "observability".into(),
            purpose: ImportedCredentialPurpose::Execution,
            expected_version: catalog.services[0].version,
            expected_catalog_revision: catalog.revision,
            token: token.into(),
            username: None,
            actor: "admin".into(),
        }
    }
    fn pending(catalog: &ImportedCatalog) -> ImportedPreviewWriteRequest {
        ImportedPreviewWriteRequest {
            gateway_routes: None,
            service: "observability".into(),
            expected_version: catalog.services[0].version,
            expected_catalog_revision: catalog.revision,
            config_revision: "config-one".into(),
            credential_versions: BTreeMap::from([(
                "execution".into(),
                catalog.services[0].slot_versions[&ImportedCredentialPurpose::Execution].clone(),
            )]),
            manifest: json!({"tools":[{"name":"upstream_query"}]}),
            quarantine_actions: Vec::new(),
            actor: "admin".into(),
        }
    }
    // Seed a matching installed pair. Subsequent store-level commits simulate
    // a peer with no runtime publication in this process.
    async fn publication_fixture() -> (ManagedStore, ImportedServiceUpdateRequest) {
        let (_temp, _config, store, _) = fixture().await;
        store
            .create_imported_service(definition(), "admin", accept)
            .await
            .unwrap();
        store
            .create_policy_grant(
                super::super::tests::policy_grant_create_request("first".into()),
                |_, _, _, _| Ok(()),
            )
            .await
            .unwrap();
        store
            .pg_client()
            .await
            .batch_execute(
                "UPDATE main.policy_revisions SET generation = 13 WHERE id = 1;
             UPDATE main.imported_catalog_revision SET revision = 9 WHERE singleton = 1;",
            )
            .await
            .unwrap();
        store.install_test_versions(13, 9);
        let mut rename = update(&store.imported_catalog().await.unwrap());
        rename.status = ImportedServiceStatus::Draft;
        rename.definition.display_name = "Updated".into();
        (store, rename)
    }

    async fn last_commit(store: &ManagedStore) -> Uuid {
        store
            .pg_client()
            .await
            .query_one(
                "SELECT operation_id FROM main.broker_mutation WHERE singleton",
                &[],
            )
            .await
            .unwrap()
            .get(0)
    }

    #[tokio::test]
    async fn publication_guard_rejects_an_import_copying_stale_policy() {
        use super::super::tests::policy_grant_create_request;
        let (store, rename) = publication_fixture().await;
        store
            .create_policy_grant(
                policy_grant_create_request("second".into()),
                |_, _, _, _| Ok(()),
            )
            .await
            .unwrap();
        let before = last_commit(&store).await;
        query::BUSINESS_READS
            .scope(Default::default(), async {
                let crossed = store.update_imported_service(rename.clone(), accept).await;
                assert!(matches!(
                    crossed,
                    Err(ManagedStoreError::PublicationBehind {
                        generation: 14,
                        catalog: 9
                    })
                ));
                query::BUSINESS_READS.with(|trace| assert!(trace.borrow().is_empty()));
            })
            .await;
        assert_eq!(last_commit(&store).await, before);
        assert_eq!(store.imported_catalog().await.unwrap().revision, 9);

        // The grant writer reconstructs all policy rows, including the peer's
        // grant. Its retained references must come from those same locked rows.
        let next = store
            .create_policy_grant(
                policy_grant_create_request("third".into()),
                |grants, basis, _, _| {
                    assert_eq!(basis.previous.len(), 2);
                    assert_eq!(basis.previous[1].grant_id, "second");
                    assert_eq!(grants.len(), 3);
                    Ok(())
                },
            )
            .await
            .unwrap();
        assert_eq!(next.revision.generation, 15);
        store.install_test_versions(15, 9);
        let renamed = store.update_imported_service(rename, accept).await.unwrap();
        assert_eq!(renamed.catalog.revision, 10);
    }

    #[tokio::test]
    async fn publication_guard_yields_revoke_before_effects_and_preserves_preconditions() {
        let (store, rename) = publication_fixture().await;
        store
            .update_imported_service(rename.clone(), accept)
            .await
            .unwrap();
        let before = last_commit(&store).await;
        let revoke = ManagedPolicyGrantStatusRequest {
            grant_id: "first".into(),
            expected_version: 1,
            updated_by: "admin".into(),
        };
        query::BUSINESS_READS
            .scope(Default::default(), async {
                let crossed = store
                    .delete_policy_grant(revoke.clone(), |_, _, _, _| Ok(()))
                    .await;
                assert!(matches!(
                    crossed,
                    Err(ManagedStoreError::PublicationBehind {
                        generation: 13,
                        catalog: 10
                    })
                ));
                query::BUSINESS_READS.with(|trace| assert!(trace.borrow().is_empty()));
            })
            .await;
        assert_eq!(last_commit(&store).await, before);
        assert_eq!(store.active_policy_grants().await.unwrap().len(), 1);
        assert_eq!(store.policy_revision().await.unwrap().generation, 13);
        // Independent writers still run while the installed catalog lags.
        store.test_writer().await.commit().await.unwrap();
        store.install_test_versions(13, 10);
        assert!(matches!(
            store.update_imported_service(rename, accept).await,
            Err(ManagedStoreError::VersionConflict)
        ));
        let removed = store
            .delete_policy_grant(revoke, |_, _, _, _| Ok(()))
            .await
            .unwrap();
        assert_eq!(removed.revision.generation, 14);
        assert!(removed.active_grants.is_empty());
    }

    #[tokio::test]
    async fn rejected_imports_roll_back_and_reuse_the_writer_connection() {
        async fn backend(store: &ManagedStore) -> i64 {
            let tx = store.test_writer().await;
            let pid = tx
                .fetch_one("SELECT pg_backend_pid()", bind![], |row| row.get(0))
                .await
                .unwrap();
            tx.rollback().await.unwrap();
            pid
        }
        // This private fixture executes its data operations serially.
        let (_temp, _config, store, _) = fixture().await;
        let pid = backend(&store).await;
        // Reject once before any write, then again after building the
        // proposed catalog, before its validation could allow publication.
        assert!(
            store
                .create_imported_service(definition(), "absent", accept)
                .await
                .is_err()
        );
        assert_eq!(backend(&store).await, pid);
        assert!(
            store
                .create_imported_service(definition(), "admin", reject)
                .await
                .is_err()
        );
        assert_eq!(backend(&store).await, pid);
        assert_eq!(
            store.imported_catalog().await.unwrap(),
            ImportedCatalog::default()
        );
    }

    #[tokio::test]
    async fn full_catalog_uses_bounded_ordered_reads_and_private_integrity_pages() {
        let (_temp, _config, store, _) = fixture().await;
        let tx = store.test_writer().await;
        let service = serde_json::to_string(&definition()).unwrap();
        let now = normalized_now_string();
        tx.execute(
            "INSERT INTO imported_services
                    (service,definition_json,status,version,execution_version,created_at,created_by,updated_at,updated_by)
             SELECT name,replace($1,'observability',name),'disabled',1,1,$2,'admin',$2,'admin'
               FROM (SELECT 'meter-' || lpad(i::text,3,'0') AS name FROM generate_series(1,$3) i) s",
            bind![service,now,IMPORT_MAX_SERVICES],
        ).await.unwrap();
        for name in ["second", "first"] {
            let mut tool = action().definition;
            tool.action = name.to_owned();
            tool.source = json!({"toolName":name});
            let def = serde_json::to_string(&tool).unwrap();
            let source = serde_json::to_string(&tool.source).unwrap();
            let hash = sha256_hex(def.as_bytes());
            tx.execute(
                "INSERT INTO imported_actions
                        (service,action,source_json,definition_json,definition_hash,status,version)
                 SELECT service,$1,$2,$3,$4,'enabled',1 FROM imported_services",
                bind![name, source, def, hash],
            )
            .await
            .unwrap();
        }
        // Exceed one page for both private 4 MiB payload types.
        let route = gateway_route_candidate("/private-route");
        let manifest = String::from_utf8(route.encoded().unwrap()).unwrap();
        let digest = route.content_hash().unwrap();
        tx.execute(
            "INSERT INTO imported_gateway_routes (service,manifest_json,content_hash,generation)
             SELECT service,$1,$2,1 FROM imported_services ORDER BY service LIMIT 17",
            bind![manifest, digest],
        )
        .await
        .unwrap();
        let bytes = b"{}".as_slice();
        let digest = sha256_hex(bytes);
        tx.execute(
            "INSERT INTO imported_source_documents (service,filename,byte_length,sha256,content)
             SELECT service,service || '.json',2,$1,$2 FROM imported_services ORDER BY service LIMIT 17",
            bind![digest,bytes],
        ).await.unwrap();
        tx.commit().await.unwrap();

        query::BUSINESS_READS
            .scope(std::cell::RefCell::default(), async {
                let catalog = store.imported_catalog().await.unwrap();
                query::BUSINESS_READS.with(|trace| {
                    let reads = trace.borrow();
                    // Services and document receipts, actions, slot versions,
                    // two route batches and the revision for the whole catalog.
                    assert_eq!(reads.len(), 6, "unexpected catalog reads: {reads:#?}");
                    assert!(reads.iter().all(|sql| {
                        !["d.content", "ciphertext", "nonce", "preview_json"]
                            .iter()
                            .any(|private| sql.contains(private))
                    }));
                });
                assert_eq!(catalog.services.len(), IMPORT_MAX_SERVICES);
                for (index, record) in catalog.services.iter().enumerate() {
                    let name = format!("meter-{:03}", index + 1);
                    assert_eq!(record.definition.service, name);
                    assert_eq!(record.actions.len(), 2);
                    assert_eq!(record.actions[0].definition.action, "first");
                    assert_eq!(record.actions[1].definition.action, "second");
                    assert_eq!(record.gateway_routes.is_some(), index < 17);
                    assert_eq!(record.document.is_some(), index < 17);
                    if index < 17 {
                        assert_eq!(
                            record.document.as_ref().unwrap().filename,
                            Some(format!("{name}.json"))
                        );
                    }
                }
                let tx = store.test_writer().await;
                let selected = service_record(&tx, "meter-017").await.unwrap().unwrap();
                assert_eq!(selected, **catalog.services[16]);
                query::BUSINESS_READS.with(|trace| trace.borrow_mut().clear());
                super::super::imported_gateway_routes::check_rows(&tx)
                    .await
                    .unwrap();
                super::super::imported_documents::check_rows(&tx)
                    .await
                    .unwrap();
                query::BUSINESS_READS.with(|trace| assert_eq!(trace.borrow().len(), 4));
                tx.rollback().await.unwrap();
            })
            .await;
    }

    #[tokio::test]
    async fn draft_persists_without_principal_and_candidate_failure_rolls_back() {
        let (_temp, config, store, _) = fixture().await;
        assert!(
            store
                .create_imported_service(definition(), "admin", reject)
                .await
                .is_err()
        );
        assert_eq!(
            store.imported_catalog().await.unwrap(),
            ImportedCatalog::default()
        );
        let result = store
            .create_imported_service(definition(), "admin", |c| Ok(Arc::clone(c)))
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&result.value, &result.catalog));
        assert_eq!(result.value.services.len(), 1);
        assert_eq!(result.catalog.revision, 1);
        assert_eq!(
            result.catalog.services[0].status,
            ImportedServiceStatus::Draft
        );
        let tx = store.test_writer().await;
        assert_eq!(count_table(&tx, "principals").await.unwrap(), 1);
        tx.rollback().await.unwrap();
        drop(store);
        let reopened = config.store();
        assert_eq!(reopened.imported_catalog().await.unwrap(), *result.catalog);
        assert!(
            reopened
                .create_imported_service(definition(), "admin", accept)
                .await
                .is_err()
        );
    }
    #[tokio::test]
    async fn empty_draft_can_choose_connection_settings_but_acceptance_freezes_them() {
        let (_temp, _config, store, _) = fixture().await;
        let mut definition = definition();
        definition.discovery = ImportedDiscoveryCredential::Anonymous;
        let draft = store
            .create_imported_service(definition, "admin", accept)
            .await
            .unwrap()
            .catalog;
        assert!(
            store
                .imported_discovery_credential_versions_for_test(
                    "observability",
                    draft.services[0].version
                )
                .await
                .unwrap()
                .is_empty()
        );
        let mut retarget = update(&draft);
        retarget.definition.endpoint = "https://other.example/api".into();
        assert!(
            store
                .update_imported_service(retarget, accept)
                .await
                .is_err()
        );
        let mut edit = update(&draft);
        edit.status = ImportedServiceStatus::Draft;
        edit.definition
            .connection_settings
            .insert("selectedProfile".into(), "api-key".into());
        edit.definition.execution_bindings[0].delivery = ImportedCredentialDelivery::RawHeader {
            name: "X-Api-Key".into(),
        };
        let configured = store
            .update_imported_service(edit, accept)
            .await
            .unwrap()
            .catalog;
        let mut accept_with_retarget = update(&configured);
        accept_with_retarget.actions.push(action());
        accept_with_retarget
            .definition
            .connection_settings
            .insert("selectedProfile".into(), "other".into());
        assert!(
            store
                .update_imported_service(accept_with_retarget, accept)
                .await
                .is_err()
        );
        let mut acceptance = update(&configured);
        acceptance.actions.push(action());
        let accepted = store
            .update_imported_service(acceptance, accept)
            .await
            .unwrap()
            .catalog;
        let mut edit = update(&accepted);
        edit.definition
            .connection_settings
            .insert("selectedProfile".into(), "other".into());
        assert!(store.update_imported_service(edit, accept).await.is_err());
    }

    #[tokio::test]
    async fn draft_destination_changes_invalidate_saved_tokens_atomically() {
        let (_temp, _config, store, ring) = fixture().await;
        let mut definition = definition();
        definition.discovery = ImportedDiscoveryCredential::Slot;
        definition
            .connection_settings
            .insert("definitionUrl".into(), "https://docs.example/old".into());
        let mut catalog = store
            .create_imported_service(definition, "admin", accept)
            .await
            .unwrap()
            .catalog;
        for delivery_change in [false, true] {
            for purpose in [
                ImportedCredentialPurpose::Execution,
                ImportedCredentialPurpose::Discovery,
            ] {
                let mut write = slot(&catalog, "draft-secret");
                write.purpose = purpose;
                catalog = store
                    .write_imported_secret_for_test(write, &ring, |catalog, _| accept(catalog))
                    .await
                    .unwrap()
                    .catalog;
            }
            let saved = catalog.clone();
            let change = || {
                let mut edit = update(&saved);
                edit.status = ImportedServiceStatus::Draft;
                if delivery_change {
                    edit.definition.execution_bindings[0].delivery =
                        ImportedCredentialDelivery::RawHeader {
                            name: "X-Api-Key".into(),
                        };
                } else {
                    edit.definition
                        .connection_settings
                        .insert("definitionUrl".into(), "https://docs.example/new".into());
                }
                edit
            };
            assert!(
                store
                    .update_imported_service(change(), reject)
                    .await
                    .is_err()
            );
            assert_eq!(store.imported_catalog().await.unwrap(), *saved);
            for (purpose, version) in &saved.services[0].slot_versions {
                assert!(
                    store
                        .resolve_imported_secret_for_test("observability", *purpose, version, &ring)
                        .await
                        .is_ok()
                );
            }
            catalog = store
                .update_imported_service(change(), accept)
                .await
                .unwrap()
                .catalog;
            assert!(catalog.services[0].slot_versions.is_empty());
            assert!(
                store
                    .imported_discovery_credential_versions_for_test(
                        "observability",
                        catalog.services[0].version
                    )
                    .await
                    .is_err()
            );
            for (purpose, version) in &saved.services[0].slot_versions {
                assert!(matches!(
                    store
                        .resolve_imported_secret_for_test("observability", *purpose, version, &ring)
                        .await,
                    Err(ManagedStoreError::CredentialNotFound)
                ));
            }
        }
    }

    #[tokio::test]
    async fn draft_destination_changes_cannot_repurpose_personal_credentials() {
        let (_temp, _config, store, ring) = fixture().await;
        let catalog = store
            .create_imported_service(definition(), "admin", accept)
            .await
            .unwrap()
            .catalog;
        store
            .upsert_user_credential_for_test(
                &ring,
                CredentialWriteRequest {
                    owner_principal_id: "admin".into(),
                    service: "observability".into(),
                    name: "default".into(),
                    profile: "token".into(),
                    credential_kind: "bearer_token".into(),
                    secret: json!({"token":"personal-token"}),
                    metadata: json!({}),
                    actor: "admin".into(),
                },
                crate::CredentialManagementPurpose::Administrative,
            )
            .await
            .unwrap();
        let mut edit = update(&catalog);
        edit.status = ImportedServiceStatus::Draft;
        edit.definition.execution_bindings[0].delivery = ImportedCredentialDelivery::RawHeader {
            name: "X-Api-Key".into(),
        };
        let error = store
            .update_imported_service(edit, accept)
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("remove personal credentials"));
        assert_eq!(store.imported_catalog().await.unwrap(), *catalog);
    }

    #[tokio::test]
    async fn execution_version_distinguishes_skipped_edits_and_rolls_back_with_the_service() {
        let (_temp, _config, store, _) = fixture().await;
        let draft = store
            .create_imported_service(definition(), "admin", accept)
            .await
            .unwrap()
            .catalog;
        assert_eq!(draft.services[0].execution_version, 1);
        let mut request = update(&draft);
        request.status = ImportedServiceStatus::Enabled;
        request.actions.push(action());
        let mut catalog = store
            .update_imported_service(request, accept)
            .await
            .unwrap()
            .catalog;
        let original = catalog.services[0].clone();
        assert!(
            serde_json::to_value(&original)
                .unwrap()
                .get("executionVersion")
                .is_none()
        );

        for restore in [false, true] {
            let mut request = update(&catalog);
            request.status = ImportedServiceStatus::Enabled;
            if restore {
                request.definition = original.definition.clone();
            } else {
                request.definition.display_name.push_str(" renamed");
                request.definition.discovery = ImportedDiscoveryCredential::Anonymous;
                request.definition.invocation_limit =
                    Some(crate::imports::ImportedInvocationLimit {
                        requests: 12,
                        window_seconds: 60,
                    });
            }
            catalog = store
                .update_imported_service(request, accept)
                .await
                .unwrap()
                .catalog;
            assert_eq!(
                catalog.services[0].execution_version,
                original.execution_version
            );
        }
        let prepared_version = catalog.services[0].version;
        assert!(
            store
                .update_imported_service(update(&catalog), reject)
                .await
                .is_err()
        );
        assert_eq!(store.imported_catalog().await.unwrap(), *catalog);
        let disabled = store
            .update_imported_service(update(&catalog), accept)
            .await
            .unwrap()
            .catalog;
        assert_eq!(disabled.services[0].execution_version, prepared_version + 1);
        let mut request = update(&disabled);
        request.status = ImportedServiceStatus::Enabled;
        catalog = store
            .update_imported_service(request, accept)
            .await
            .unwrap()
            .catalog;
        let restored = &catalog.services[0];
        assert_eq!(restored.definition, original.definition);
        assert_eq!(restored.actions, original.actions);
        assert_eq!(restored.status, original.status);
        assert_eq!(restored.execution_version, disabled.services[0].version);
        assert!(restored.execution_version > prepared_version);

        // Binding changes can also return to the same values without any
        // action revision. Both edges retire the prior execution proof.
        for profile in [Some("changed".to_owned()), None] {
            let mut request = update(&catalog);
            request.status = ImportedServiceStatus::Enabled;
            request.definition.execution_bindings[0].profile = profile;
            catalog = store
                .update_imported_service(request, accept)
                .await
                .unwrap()
                .catalog;
            assert_eq!(
                catalog.services[0].execution_version,
                catalog.services[0].version
            );
        }
        assert_eq!(catalog.services[0].definition, original.definition);
        assert_eq!(catalog.services[0].actions, original.actions);
        assert_eq!(store.imported_catalog().await.unwrap(), *catalog);
    }

    #[tokio::test]
    async fn definitions_enforce_retention_destination_and_optimistic_versions() {
        let (_temp, _config, store, _) = fixture().await;
        let draft = store
            .create_imported_service(definition(), "admin", accept)
            .await
            .unwrap()
            .catalog;
        let mut request = update(&draft);
        request.actions.push(action());
        let accepted = store
            .update_imported_service(request, accept)
            .await
            .unwrap()
            .catalog;
        assert_eq!(accepted.services[0].actions[0].version, 1);
        assert!(matches!(
            store.update_imported_service(update(&draft), accept).await,
            Err(ManagedStoreError::VersionConflict)
        ));
        let mut request = update(&accepted);
        request.definition.endpoint = "https://other.example/mcp".into();
        assert!(
            store
                .update_imported_service(request, accept)
                .await
                .is_err()
        );
        let mut request = update(&accepted);
        request.actions.clear();
        assert!(
            store
                .update_imported_service(request, accept)
                .await
                .is_err()
        );
        let mut request = update(&accepted);
        request.actions[0].definition.source = json!({"toolName":"different"});
        assert!(
            store
                .update_imported_service(request, accept)
                .await
                .is_err()
        );
        let mut request = update(&accepted);
        request.actions[0].status = ImportedActionStatus::Retired;
        request.status = ImportedServiceStatus::Retired;
        let retired = store
            .update_imported_service(request, accept)
            .await
            .unwrap()
            .catalog;
        assert_eq!(retired.services[0].actions[0].version, 2);
        assert!(
            store
                .update_imported_service(update(&retired), accept)
                .await
                .is_err()
        );
        assert_eq!(store.imported_catalog().await.unwrap(), *retired);
        assert!(
            store
                .create_imported_service(definition(), "admin", accept)
                .await
                .is_err()
        );
    }
    #[tokio::test]
    async fn retired_sources_allow_fresh_actions_but_reserve_old_names() {
        let (_temp, _config, store, _) = fixture().await;
        let draft = store
            .create_imported_service(definition(), "admin", accept)
            .await
            .unwrap()
            .catalog;
        let mut request = update(&draft);
        request.actions.push(action());
        let accepted = store
            .update_imported_service(request, accept)
            .await
            .unwrap()
            .catalog;
        let mut duplicate = update(&accepted);
        let mut replacement = action();
        replacement.definition.action = "query_replacement".into();
        duplicate.actions.push(replacement.clone());
        assert!(
            store
                .update_imported_service(duplicate, accept)
                .await
                .is_err()
        );
        assert_eq!(store.imported_catalog().await.unwrap(), *accepted);
        let mut request = update(&accepted);
        request.actions[0].status = ImportedActionStatus::Retired;
        // New mapping first exercises transaction ordering against the SQL index.
        request.actions.insert(0, replacement);
        let replaced = store
            .update_imported_service(request, accept)
            .await
            .unwrap()
            .catalog;
        assert_eq!(replaced.services[0].actions.len(), 2);
        let mut request = update(&replaced);
        request
            .actions
            .iter_mut()
            .find(|action| action.definition.action == "query")
            .unwrap()
            .status = ImportedActionStatus::Enabled;
        assert!(
            store
                .update_imported_service(request, accept)
                .await
                .is_err()
        );
        let mut request = update(&replaced);
        request
            .actions
            .iter_mut()
            .for_each(|action| action.status = ImportedActionStatus::Retired);
        let mut third = action();
        third.definition.action = "query_third".into();
        request.actions.insert(0, third);
        let replaced_twice = store
            .update_imported_service(request, accept)
            .await
            .unwrap()
            .catalog;
        assert_eq!(replaced_twice.services[0].actions.len(), 3);
        assert_eq!(
            replaced_twice.services[0]
                .actions
                .iter()
                .filter(|action| action.status == ImportedActionStatus::Enabled)
                .count(),
            1
        );
        // The index independently rejects two non-retired identities for a source.
        assert!(
            store
                .pg_client()
                .await
                .execute(
                    "UPDATE imported_actions SET status='enabled' WHERE action='query'",
                    &[]
                )
                .await
                .is_err()
        );
        assert_eq!(store.imported_catalog().await.unwrap(), *replaced_twice);
    }
    #[tokio::test]
    async fn near_limit_catalog_can_replace_many_actions_without_spending_live_capacity_on_tombstones()
     {
        let (_temp, config, store, _) = fixture().await;
        let draft = store
            .create_imported_service(definition(), "admin", accept)
            .await
            .unwrap()
            .catalog;
        let mut request = update(&draft);
        request.actions = (0..1500)
            .map(|index| {
                let mut action = action();
                action.definition.action = format!("query_{index}");
                action.definition.source = json!({"toolName":format!("upstream_{index}")});
                action.definition.description = "x".repeat(9 * 1024);
                action
            })
            .collect();
        let accepted = store
            .update_imported_service(request, accept)
            .await
            .unwrap()
            .catalog;
        let mut request = update(&accepted);
        let mut replacements = Vec::new();
        for old in request.actions.iter_mut().take(600) {
            old.status = ImportedActionStatus::Retired;
            let mut replacement = old.clone();
            replacement.status = ImportedActionStatus::Enabled;
            replacement.definition.action.push_str("_replacement");
            replacements.push(replacement);
        }
        request.actions.extend(replacements);
        assert_eq!(request.actions.len(), 2100);
        assert!(serde_json::to_vec(&request.actions).unwrap().len() > IMPORT_MAX_MANIFEST_BYTES);
        let replaced = store
            .update_imported_service(request, accept)
            .await
            .unwrap()
            .catalog;
        assert_eq!(
            replaced.services[0]
                .actions
                .iter()
                .filter(|action| action.status != ImportedActionStatus::Retired)
                .count(),
            1500
        );
        assert_eq!(
            replaced.services[0]
                .actions
                .iter()
                .filter(|action| action.status == ImportedActionStatus::Retired)
                .count(),
            600
        );

        drop(store);
        let reopened = config.store();
        assert_eq!(reopened.imported_catalog().await.unwrap(), *replaced);
    }

    #[test]
    fn retained_action_capacity_is_bounded_separately_from_active_actions() {
        let mut retired = action();
        retired.status = ImportedActionStatus::Retired;
        let mut actions = vec![retired.clone(); IMPORT_MAX_RETIRED_ACTIONS];
        actions.extend(vec![action(); IMPORT_MAX_TOOLS]);
        validate_action_capacity(&actions).unwrap();
        actions.push(action());
        assert!(validate_action_capacity(&actions).is_err());
        actions.pop();
        actions.push(retired.clone());
        assert!(validate_action_capacity(&actions).is_err());
        // Each definition fits its own 256 KiB bound. The aggregate retention
        // allowance independently bounds schema/annotation storage.
        retired.definition.annotations = json!({"payload":"x".repeat(200 * 1024)});
        assert!(bounded_json(&retired.definition, crate::imports::IMPORT_MAX_TOOL_BYTES).is_ok());
        let retired = vec![retired; 170];
        assert!(serde_json::to_vec(&retired).unwrap().len() > IMPORT_MAX_RETIRED_ACTION_BYTES);
        assert!(validate_action_capacity(&retired).is_err());
        let mut active = action();
        active.definition.annotations = json!({"payload":"x".repeat(200 * 1024)});
        assert!(validate_action_capacity(&vec![active; 85]).is_err());
    }
    #[tokio::test]
    async fn complete_observation_quarantines_atomically_and_preview_acceptance_is_bound() {
        // Actions, previews and routes are covered through the enclosing
        // service version. Every supported catalog write must also advance
        // the import domain and global request revision in the same commit.
        async fn revisions(store: &ManagedStore) -> (i64, i64, i64, i64) {
            let row = store
                .pg_client()
                .await
                .query_one(
                    "SELECT c.revision, coalesce(s.version,0), r.imports_revision, r.revision
                   FROM imported_catalog_revision c CROSS JOIN request_snapshot_revision r
                   LEFT JOIN imported_services s ON s.service='observability'",
                    &[],
                )
                .await
                .unwrap();
            (row.get(0), row.get(1), row.get(2), row.get(3))
        }
        let (_temp, _config, store, ring) = fixture().await;
        let mut prior = revisions(&store).await;
        let mut advanced = |next: (i64, i64, i64, i64)| {
            assert_eq!(next.0, prior.0 + 1);
            assert_eq!(next.1, prior.1 + 1);
            assert!(next.2 > prior.2);
            assert!(next.3 > prior.3);
            prior = next;
        };
        let draft = store
            .create_imported_service(definition(), "admin", accept)
            .await
            .unwrap()
            .catalog;
        advanced(revisions(&store).await);
        let draft = store
            .write_imported_secret_for_test(slot(&draft, "discovery-token"), &ring, |catalog, _| {
                accept(catalog)
            })
            .await
            .unwrap()
            .catalog;
        advanced(revisions(&store).await);
        let mut request = update(&draft);
        request.actions.push(action());
        let accepted = store
            .update_imported_service(request, accept)
            .await
            .unwrap()
            .catalog;
        advanced(revisions(&store).await);
        let mut request = pending(&accepted);
        request.quarantine_actions.push("query".into());
        assert!(
            store
                .write_imported_preview(request.clone(), reject)
                .await
                .is_err()
        );
        assert_eq!(store.imported_catalog().await.unwrap(), *accepted);
        assert!(
            store
                .imported_preview("observability")
                .await
                .unwrap()
                .is_none()
        );
        let observed = store
            .write_imported_preview(request, accept)
            .await
            .unwrap()
            .catalog;
        advanced(revisions(&store).await);
        assert_eq!(
            observed.services[0].actions[0].status,
            ImportedActionStatus::Quarantined
        );
        let preview = store
            .imported_preview("observability")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(preview.catalog_revision, observed.revision);
        let mut request = update(&observed);
        request.accepted_preview = Some(ImportedPreviewAcceptance {
            manifest_hash: "wrong".into(),
            config_revision: preview.config_revision.clone(),
            credential_versions: preview.credential_versions.clone(),
            accepted_metadata: None,
        });
        assert!(matches!(
            store.update_imported_service(request.clone(), accept).await,
            Err(ManagedStoreError::VersionConflict)
        ));
        request.accepted_preview.as_mut().unwrap().manifest_hash = preview.manifest_hash;
        request.actions[0].status = ImportedActionStatus::Enabled;
        let accepted = store
            .update_imported_service(request, accept)
            .await
            .unwrap()
            .catalog;
        advanced(revisions(&store).await);
        assert_eq!(
            accepted.services[0].actions[0].status,
            ImportedActionStatus::Enabled
        );
        assert!(
            store
                .imported_preview("observability")
                .await
                .unwrap()
                .is_none()
        );
    }
    #[tokio::test]
    async fn preview_expires_and_rotating_credentials_invalidates_it() {
        let (_temp, _config, store, ring) = fixture().await;
        let draft = store
            .create_imported_service(definition(), "admin", accept)
            .await
            .unwrap()
            .catalog;
        let draft = store
            .write_imported_secret_for_test(slot(&draft, "discovery-token"), &ring, |catalog, _| {
                accept(catalog)
            })
            .await
            .unwrap()
            .catalog;
        let observed = store
            .write_imported_preview(pending(&draft), accept)
            .await
            .unwrap()
            .catalog;
        let mut expired = store
            .imported_preview("observability")
            .await
            .unwrap()
            .unwrap();
        expired.expires_at = "2000-01-01T00:00:00Z".into();
        store
            .pg_client()
            .await
            .execute(
                "UPDATE imported_previews SET preview_json=$1",
                &[&serde_json::to_string(&expired).unwrap()],
            )
            .await
            .unwrap();
        assert!(
            store
                .imported_preview("observability")
                .await
                .unwrap()
                .is_none()
        );
        let refreshed = store
            .write_imported_preview(pending(&observed), accept)
            .await
            .unwrap()
            .catalog;
        assert!(
            store
                .imported_preview("observability")
                .await
                .unwrap()
                .is_some()
        );
        store
            .write_imported_secret_for_test(
                slot(&refreshed, "sentinel-token"),
                &ring,
                |catalog, _| accept(catalog),
            )
            .await
            .unwrap();
        assert!(
            store
                .imported_preview("observability")
                .await
                .unwrap()
                .is_none()
        );
    }
    #[tokio::test]
    async fn snapshot_imported_execution_slot_requires_the_published_contract_and_versions() {
        let (_temp, _config, store, ring) = fixture().await;
        let draft = store
            .create_imported_service(definition(), "admin", accept)
            .await
            .unwrap()
            .catalog;
        let provisioned = store
            .write_imported_secret_for_test(slot(&draft, "previous"), &ring, |catalog, _| {
                accept(catalog)
            })
            .await
            .unwrap()
            .catalog;
        let mut request = update(&provisioned);
        request.actions.push(action());
        request.status = ImportedServiceStatus::Enabled;
        let enabled = store
            .update_imported_service(request, accept)
            .await
            .unwrap()
            .catalog;
        let record: &ImportedServiceRecord = &enabled.services[0];
        store.activate_request_snapshot().await;
        assert_eq!(store.snapshot_import_current(record), Some(true));
        let ciphertext = store.snapshot_import_execution(record).unwrap().unwrap();
        assert_eq!(decrypt(&ring, &ciphertext).unwrap(), "previous");

        // A stale adapter cannot obtain any execution slot, even when the
        // encrypted row still has the same material version.
        for slot in [
            ImportedCredentialPurpose::Execution,
            ImportedCredentialPurpose::Transport,
        ] {
            let mut stale = record.clone();
            stale.slot_versions.insert(slot, "other".into());
            assert!(matches!(
                store.snapshot_import_execution(&stale),
                Err(ManagedStoreError::VersionConflict)
            ));
        }
        let mut stale = record.clone();
        stale.definition.endpoint.push_str("/other");
        assert_eq!(store.snapshot_import_current(&stale), Some(false));
        let mut stale = record.clone();
        stale.version += 1;
        assert_eq!(store.snapshot_import_current(&stale), Some(false));
        let mut stale = record.clone();
        stale.status = ImportedServiceStatus::Disabled;
        assert_eq!(store.snapshot_import_current(&stale), Some(false));
        let mut stale = record.clone();
        stale.execution_version += 1;
        assert_eq!(store.snapshot_import_current(&stale), Some(false));

        let rotated = store
            .write_imported_secret_for_test(slot(&enabled, "successor"), &ring, |catalog, _| {
                accept(catalog)
            })
            .await
            .unwrap()
            .catalog;
        assert!(store.snapshot_import_current(record).is_none());
        store.activate_request_snapshot().await;
        assert_eq!(store.snapshot_import_current(record), Some(false));
        let replacement = store
            .snapshot_import_execution(&rotated.services[0])
            .unwrap()
            .unwrap();
        assert_eq!(decrypt(&ring, &replacement).unwrap(), "successor");
    }

    #[tokio::test]
    async fn secrets_are_service_owned_encrypted_versioned_and_retained_in_key_inventory() {
        let (_temp, _config, store, ring) = fixture().await;
        let draft = store
            .create_imported_service(definition(), "admin", accept)
            .await
            .unwrap()
            .catalog;
        assert!(
            store
                .write_imported_secret_for_test(
                    slot(&draft, "do-not-commit"),
                    &ring,
                    |catalog, _| reject(catalog)
                )
                .await
                .is_err()
        );
        assert!(store.active_credential_key_ids().await.unwrap().is_empty());
        let with_secret = store
            .write_imported_secret_for_test(
                slot(&draft, "unique-private-sentinel"),
                &ring,
                |catalog, _| accept(catalog),
            )
            .await
            .unwrap()
            .catalog;
        let version = &with_secret.services[0].slot_versions[&ImportedCredentialPurpose::Execution];
        assert!(!format!("{with_secret:?}").contains("unique-private-sentinel"));
        assert!(
            !serde_json::to_string(&with_secret)
                .unwrap()
                .contains("unique-private-sentinel")
        );
        assert_eq!(
            store
                .resolve_imported_secret_for_test(
                    "observability",
                    ImportedCredentialPurpose::Execution,
                    version,
                    &ring
                )
                .await
                .unwrap(),
            bearer_credential("unique-private-sentinel")
        );
        assert!(matches!(
            store
                .resolve_imported_secret_for_test(
                    "observability",
                    ImportedCredentialPurpose::Execution,
                    "stale",
                    &ring
                )
                .await,
            Err(ManagedStoreError::VersionConflict)
        ));
        let tx = store.test_writer().await;
        let row = secret_row(&tx, "observability", "execution")
            .await
            .unwrap()
            .unwrap();
        tx.rollback().await.unwrap();
        assert!(
            !row.ciphertext
                .windows("unique-private-sentinel".len())
                .any(|v| v == b"unique-private-sentinel")
        );
        let mut retire = update(&with_secret);
        retire.status = ImportedServiceStatus::Retired;
        let retired = store
            .update_imported_service(retire, accept)
            .await
            .unwrap()
            .catalog;
        assert_eq!(
            store.active_credential_key_ids().await.unwrap(),
            vec!["old"]
        );
        assert!(store.check_ready(None).await.is_err());
        store.check_ready(Some(&ring)).await.unwrap();
        let summary = store
            .rewrap_credentials(&ring, "old", "new", "admin")
            .await
            .unwrap();
        assert_eq!(summary.rewrapped, 1);
        assert_eq!(
            store.active_credential_key_ids().await.unwrap(),
            vec!["new"]
        );
        assert_eq!(store.imported_catalog().await.unwrap(), *retired);
        assert_eq!(
            store
                .resolve_imported_secret_for_test(
                    "observability",
                    ImportedCredentialPurpose::Execution,
                    version,
                    &ring
                )
                .await
                .unwrap(),
            bearer_credential("unique-private-sentinel")
        );
        let tx = store.test_writer().await;
        assert_eq!(count_table(&tx, "principals").await.unwrap(), 1);
        tx.rollback().await.unwrap();
        let delete = ImportedSecretDeleteRequest {
            service: "observability".into(),
            purpose: ImportedCredentialPurpose::Execution,
            expected_version: retired.services[0].version,
            expected_catalog_revision: retired.revision,
            actor: "admin".into(),
        };
        store.delete_imported_secret(delete, accept).await.unwrap();
        assert!(store.active_credential_key_ids().await.unwrap().is_empty());
    }
    #[tokio::test]
    async fn ciphertext_cannot_move_between_purposes() {
        let (_temp, _config, store, ring) = fixture().await;
        let draft = store
            .create_imported_service(definition(), "admin", accept)
            .await
            .unwrap()
            .catalog;
        store
            .write_imported_secret_for_test(slot(&draft, "private-token"), &ring, |catalog, _| {
                accept(catalog)
            })
            .await
            .unwrap();
        store
            .pg_client()
            .await
            .execute(
                "UPDATE imported_secret_material SET purpose='discovery'",
                &[],
            )
            .await
            .unwrap();
        assert!(matches!(
            store.check_ready(Some(&ring)).await,
            Err(ManagedStoreError::CredentialDecryptFailed)
        ));
    }

    #[tokio::test]
    async fn administrator_demotion_is_checked_inside_mutation_transaction() {
        let (_temp, _config, store, ring) = fixture().await;
        let draft = store
            .create_imported_service(definition(), "admin", accept)
            .await
            .unwrap()
            .catalog;
        store
            .create_principal(
                PrincipalWriteRequest {
                    agent_token_issuance: test_principal_issuance(
                        PrincipalAgentTokenIssuance::Inherit,
                    ),
                    role: crate::PrincipalRole::User,
                    self_service_enabled: None,
                    principal_id: "second-admin".into(),
                    kind: "user".into(),
                    display_name: None,
                    email: None,
                    external_subject: None,
                    created_by: "test".into(),
                },
                &test_execution_contexts(),
            )
            .await
            .unwrap();
        store
            .patch_principal_access(
                crate::PrincipalAccessPatchRequest {
                    agent_token_issuance: None,
                    principal_id: ("second-admin").into(),
                    role: Some(crate::PrincipalRole::Admin),
                    self_service_enabled: None,
                    actor: ("test").into(),
                },
                &test_execution_contexts(),
            )
            .await
            .unwrap();
        store
            .patch_principal_access(
                crate::PrincipalAccessPatchRequest {
                    agent_token_issuance: None,
                    principal_id: ("admin").into(),
                    role: Some(crate::PrincipalRole::User),
                    self_service_enabled: None,
                    actor: "test".into(),
                },
                &test_execution_contexts(),
            )
            .await
            .unwrap();
        assert!(matches!(
            store.update_imported_service(update(&draft), accept).await,
            Err(ManagedStoreError::RightMissing)
        ));
        assert!(matches!(
            store
                .write_imported_secret_for_test(slot(&draft, "secret"), &ring, |catalog, _| {
                    accept(catalog)
                })
                .await,
            Err(ManagedStoreError::RightMissing)
        ));
        let mut other = definition();
        other.service = "another".into();
        assert!(matches!(
            store.create_imported_service(other, "admin", accept).await,
            Err(ManagedStoreError::RightMissing)
        ));
        assert_eq!(store.imported_catalog().await.unwrap(), *draft);
    }
    #[tokio::test]
    async fn personal_discovery_rotation_invalidates_observation_and_acceptance_without_service_change()
     {
        let (_temp, _config, store, ring) = fixture().await;
        let mut definition = definition();
        definition
            .execution_bindings
            .push(ImportedCredentialBinding::token(
                ImportedCredentialMode::PerUser,
                ImportedCredentialDelivery::Bearer,
            ));
        definition.discovery = ImportedDiscoveryCredential::PerUser {
            principal: "admin".into(),
        };
        let draft = store
            .create_imported_service(definition, "admin", accept)
            .await
            .unwrap()
            .catalog;
        let draft = store
            .write_imported_secret_for_test(slot(&draft, "service-token"), &ring, |catalog, _| {
                accept(catalog)
            })
            .await
            .unwrap()
            .catalog;
        let token = |secret: &str| CredentialWriteRequest {
            owner_principal_id: "admin".into(),
            service: "observability".into(),
            name: "default".into(),
            profile: "token".into(),
            credential_kind: "bearer_token".into(),
            secret: json!({"token": secret}),
            metadata: json!({}),
            actor: "admin".into(),
        };
        store
            .upsert_user_credential_for_test(
                &ring,
                token("first-token"),
                crate::CredentialManagementPurpose::Administrative,
            )
            .await
            .unwrap();
        let mut request = pending(&draft);
        request.credential_versions = store
            .imported_discovery_credential_versions_for_test(
                "observability",
                draft.services[0].version,
            )
            .await
            .unwrap();
        let observed = store
            .write_imported_preview(request.clone(), accept)
            .await
            .unwrap()
            .catalog;
        let preview = store
            .imported_preview("observability")
            .await
            .unwrap()
            .unwrap();
        store
            .upsert_user_credential_for_test(
                &ring,
                token("rotated-token"),
                crate::CredentialManagementPurpose::Administrative,
            )
            .await
            .unwrap();
        assert_eq!(store.imported_catalog().await.unwrap(), *observed);
        assert!(
            store
                .imported_preview("observability")
                .await
                .unwrap()
                .is_none()
        );
        let mut accept_request = update(&observed);
        accept_request.accepted_preview = Some(ImportedPreviewAcceptance {
            manifest_hash: preview.manifest_hash,
            config_revision: preview.config_revision,
            credential_versions: preview.credential_versions,
            accepted_metadata: None,
        });
        assert!(matches!(
            store.update_imported_service(accept_request, accept).await,
            Err(ManagedStoreError::VersionConflict)
        ));
        request.expected_version = observed.services[0].version;
        request.expected_catalog_revision = observed.revision;
        assert!(matches!(
            store.write_imported_preview(request, accept).await,
            Err(ManagedStoreError::VersionConflict)
        ));
    }
    #[tokio::test]
    async fn import_identity_cannot_reuse_retained_service_credentials_or_authority() {
        for leftover in ["credential", "right", "grant", "manager", "limit"] {
            let (_temp, _config, store, ring) = fixture().await;
            if leftover == "credential" {
                store
                    .upsert_user_credential_for_test(
                        &ring,
                        CredentialWriteRequest {
                            owner_principal_id: "admin".into(),
                            service: "observability".into(),
                            name: "default".into(),
                            profile: "token".into(),
                            credential_kind: "bearer_token".into(),
                            secret: json!({"token":"old-endpoint-token"}),
                            metadata: json!({}),
                            actor: "admin".into(),
                        },
                        crate::CredentialManagementPurpose::Administrative,
                    )
                    .await
                    .unwrap();
            } else {
                let sql = match leftover {
                    "right" => {
                        "INSERT INTO rights(right_id,principal_id,right_name,service,created_by,created_at,revoked_at) VALUES('old','admin','credentials:self:write','observability','admin','2026-01-01','2026-01-02')"
                    }
                    "grant" => {
                        "INSERT INTO policy_grants(grant_id,grant_order,service,actions_json,resources_json,credential_mode,status,version,created_at,created_by,updated_at,updated_by) VALUES('old',0,'observability','[\"query\"]','{}','per_user','deleted',1,'2026-01-01','admin','2026-01-01','admin')"
                    }
                    "manager" => {
                        "INSERT INTO service_policy_management_assignments(assignment_id,service,principal_id,created_at,created_by) VALUES('old','observability','admin','2026-01-01','admin')"
                    }
                    "limit" => {
                        "INSERT INTO principal_service_limits(principal_id,service,requests,window_seconds,created_at,created_by,updated_at,updated_by) VALUES('admin','observability',1,60,'2026-01-01','admin','2026-01-01','admin')"
                    }
                    _ => unreachable!(),
                };
                store.pg_client().await.execute(sql, &[]).await.unwrap();
            }
            let rejected = store
                .create_imported_service(definition(), "admin", accept)
                .await;
            assert!(
                matches!(rejected, Err(ManagedStoreError::InputInvalid(ref reason)) if reason.contains("identity already in use")),
                "{leftover}: {rejected:?}"
            );
            assert_eq!(
                store.imported_catalog().await.unwrap(),
                ImportedCatalog::default()
            );
        }
    }

    #[tokio::test]
    async fn personal_discovery_requires_its_owner_for_selection_observation_and_acceptance() {
        let (_temp, _config, store, ring) = fixture().await;
        store
            .create_principal(
                PrincipalWriteRequest {
                    agent_token_issuance: test_principal_issuance(
                        PrincipalAgentTokenIssuance::Inherit,
                    ),
                    role: crate::PrincipalRole::User,
                    self_service_enabled: None,
                    principal_id: "second-admin".into(),
                    kind: "user".into(),
                    display_name: None,
                    email: None,
                    external_subject: None,
                    created_by: "test".into(),
                },
                &test_execution_contexts(),
            )
            .await
            .unwrap();
        store
            .patch_principal_access(
                crate::PrincipalAccessPatchRequest {
                    agent_token_issuance: None,
                    principal_id: ("second-admin").into(),
                    role: Some(crate::PrincipalRole::Admin),
                    self_service_enabled: None,
                    actor: ("test").into(),
                },
                &test_execution_contexts(),
            )
            .await
            .unwrap();
        let mut personal = definition();
        personal
            .execution_bindings
            .push(ImportedCredentialBinding::token(
                ImportedCredentialMode::PerUser,
                ImportedCredentialDelivery::Bearer,
            ));
        personal.discovery = ImportedDiscoveryCredential::PerUser {
            principal: "second-admin".into(),
        };
        assert!(matches!(
            store
                .create_imported_service(personal.clone(), "admin", accept)
                .await,
            Err(ManagedStoreError::RightMissing)
        ));
        personal.discovery = ImportedDiscoveryCredential::PerUser {
            principal: "admin".into(),
        };
        let draft = store
            .create_imported_service(personal, "admin", accept)
            .await
            .unwrap()
            .catalog;
        let draft = store
            .write_imported_secret_for_test(slot(&draft, "service-token"), &ring, |catalog, _| {
                accept(catalog)
            })
            .await
            .unwrap()
            .catalog;
        store
            .upsert_user_credential_for_test(
                &ring,
                CredentialWriteRequest {
                    owner_principal_id: "admin".into(),
                    service: "observability".into(),
                    name: "default".into(),
                    profile: "token".into(),
                    credential_kind: "bearer_token".into(),
                    secret: json!({"token":"personal-token"}),
                    metadata: json!({}),
                    actor: "admin".into(),
                },
                crate::CredentialManagementPurpose::Administrative,
            )
            .await
            .unwrap();
        let mut changed = update(&draft);
        changed.definition.discovery = ImportedDiscoveryCredential::PerUser {
            principal: "second-admin".into(),
        };
        assert!(matches!(
            store.update_imported_service(changed, accept).await,
            Err(ManagedStoreError::RightMissing)
        ));
        let mut observation = pending(&draft);
        observation.credential_versions = store
            .imported_discovery_credential_versions_for_test(
                "observability",
                draft.services[0].version,
            )
            .await
            .unwrap();
        observation.actor = "second-admin".into();
        assert!(matches!(
            store
                .write_imported_preview(observation.clone(), accept)
                .await,
            Err(ManagedStoreError::RightMissing)
        ));
        assert_eq!(store.imported_catalog().await.unwrap(), *draft);
        observation.actor = "admin".into();
        let observed = store
            .write_imported_preview(observation, accept)
            .await
            .unwrap()
            .catalog;
        let preview = store
            .imported_preview("observability")
            .await
            .unwrap()
            .unwrap();
        let mut acceptance = update(&observed);
        acceptance.actor = "second-admin".into();
        acceptance.accepted_preview = Some(ImportedPreviewAcceptance {
            manifest_hash: preview.manifest_hash,
            config_revision: preview.config_revision,
            credential_versions: preview.credential_versions,
            accepted_metadata: None,
        });
        assert!(matches!(
            store.update_imported_service(acceptance, accept).await,
            Err(ManagedStoreError::RightMissing)
        ));
        // Cleanup by another base administrator uses no personal token.
        let mut disable = update(&observed);
        disable.actor = "second-admin".into();
        store
            .update_imported_service(disable, accept)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn reserved_broker_namespace_is_rejected_even_in_persisted_imports() {
        let (_temp, _config, store, _) = fixture().await;
        let mut reserved = definition();
        reserved.service = "broker".into();
        assert!(
            store
                .create_imported_service(reserved.clone(), "admin", accept)
                .await
                .is_err()
        );
        store
            .create_imported_service(definition(), "admin", accept)
            .await
            .unwrap();
        store
            .pg_client()
            .await
            .execute(
                "UPDATE imported_services SET service='broker', definition_json=$1",
                &[&serde_json::to_string(&reserved).unwrap()],
            )
            .await
            .unwrap();
        assert!(store.imported_catalog().await.is_err());
    }

    #[tokio::test]
    async fn retained_semantically_invalid_records_remain_readable_and_can_be_disabled_or_retired()
    {
        let (_temp, config, store, _) = fixture().await;
        let draft = store
            .create_imported_service(definition(), "admin", accept)
            .await
            .unwrap()
            .catalog;
        let mut enabled = update(&draft);
        enabled.actions.push(action());
        enabled.status = ImportedServiceStatus::Enabled;
        let enabled = store
            .update_imported_service(enabled, accept)
            .await
            .unwrap()
            .catalog;
        let mut unsupported = enabled.services[0].definition.clone();
        unsupported
            .connection_settings
            .insert("future-setting".into(), "true".into());
        let mut unsupported_action = action().definition;
        unsupported_action.input_schema = json!({"type":"object","properties":{"x":{"$ref":"https://unsupported.invalid/schema"}}});
        {
            let conn = store.pg_client().await;
            conn.execute(
                "UPDATE imported_services SET definition_json=$1",
                &[&serde_json::to_string(&unsupported).unwrap()],
            )
            .await
            .unwrap();
            conn.execute(
                "UPDATE imported_actions SET definition_json=$1",
                &[&serde_json::to_string(&unsupported_action).unwrap()],
            )
            .await
            .unwrap();
        }
        drop(store);
        let store = config.store();
        let retained = store.imported_catalog().await.unwrap();
        let disabled = store
            .update_imported_service(update(&retained), accept)
            .await
            .unwrap()
            .catalog;
        let mut enable = update(&disabled);
        enable.status = ImportedServiceStatus::Enabled;
        assert!(matches!(
            store.update_imported_service(enable, accept).await,
            Err(ManagedStoreError::InputInvalid(_))
        ));
        let mut disable_action = update(&disabled);
        disable_action.actions[0].status = ImportedActionStatus::Disabled;
        let disabled = store
            .update_imported_service(disable_action, accept)
            .await
            .unwrap()
            .catalog;
        let mut enable_action = update(&disabled);
        enable_action.actions[0].status = ImportedActionStatus::Enabled;
        assert!(matches!(
            store.update_imported_service(enable_action, accept).await,
            Err(ManagedStoreError::InputInvalid(_))
        ));
        let mut retire = update(&disabled);
        retire.status = ImportedServiceStatus::Retired;
        store.update_imported_service(retire, accept).await.unwrap();
        let mut wrong_identity = unsupported;
        wrong_identity.service = "different".into();
        store
            .pg_client()
            .await
            .execute(
                "UPDATE imported_services SET definition_json=$1",
                &[&serde_json::to_string(&wrong_identity).unwrap()],
            )
            .await
            .unwrap();
        assert!(
            store.imported_catalog().await.is_err(),
            "stored identity mismatch remains structural corruption"
        );
    }
}

//! Offline import preparation returns one transaction to run against the
//! serialized current policy. Nothing in preparation may write to the store.
use super::*;
use crate::state::{CatalogBasis, ReloadableState};
use tokio::time::Instant;

type Commit<T> = Box<
    dyn FnOnce(BrokerRuntime, PreparedImportWriter) -> Result<(BrokerRuntime, T), ManagedStoreError>
        + Send,
>;

impl ManagementContext {
    fn import_writer(&self, deadline: Instant) -> Result<PreparedImportWriter, ManagedStoreError> {
        if !matches!(self.policy_write_scope, Some(PolicyWriteScope::Global)) {
            return Err(ManagedStoreError::RightMissing);
        }
        let source = self.identity.source.as_ref();
        let token = source.and_then(|source| source.token_id.as_deref());
        let credential = match (
            source.and_then(|source| source.token_class.as_ref()),
            self.browser_session.as_ref(),
        ) {
            (Some(BrokerTokenClass::Admin), None) => ImportCredential::AdminToken(
                token
                    .ok_or(ManagedStoreError::BrokerTokenNotFound)?
                    .to_owned(),
            ),
            (Some(BrokerTokenClass::UserManage), Some(session))
                if Some(session.token_id()) == token =>
            {
                ImportCredential::BrowserSession(session.token_id().to_owned())
            }
            (None, None) if self.principal_role.is_none() => ImportCredential::Classless,
            _ => return Err(ManagedStoreError::BrokerTokenClassDenied),
        };
        Ok(PreparedImportWriter {
            credential,
            principal: self.identity.principal.clone(),
            deadline,
            unconfirmed: None,
            discovery_usage: None,
        })
    }

    pub(super) async fn publish_import<T, F>(
        &self,
        state: &Arc<ReloadableState>,
        basis: CatalogBasis,
        prepare: F,
    ) -> Result<T, ManagedStoreError>
    where
        T: Send + 'static,
        F: FnOnce(BrokerRuntime) -> Result<Commit<T>, ManagedStoreError> + Send + 'static,
    {
        // Body receipt and any remote discovery have finished. One publication
        // budget now covers the import queue, preparation and writer admission.
        let deadline = Instant::now() + state.reload_timeout;
        let writer = self.import_writer(deadline)?;
        state
            .prepare_imported_service_mutation(
                self.snapshot.clone(),
                basis,
                deadline,
                move |runtime| {
                    let commit = prepare(runtime)?;
                    Ok(move |current: BrokerRuntime| commit(current, writer))
                },
            )
            .await
    }
}

fn import_store(runtime: &BrokerRuntime) -> Result<&ManagedStore, ManagedStoreError> {
    runtime
        .managed_store()
        .ok_or_else(|| invalid("imported services require managed storage"))
}

type ChangeResult = Result<(Value, Option<Value>), (&'static str, Vec<ClassificationChange>)>;

pub(super) fn prepare_change(
    runtime: BrokerRuntime,
    change: Change,
    body: Bytes,
    service: Option<String>,
    actor: String,
    config_revision: String,
) -> Result<Commit<ChangeResult>, ManagedStoreError> {
    let store = import_store(&runtime)?;
    match change {
        Change::Create => {
            let definition: ImportedServiceDefinition = parse(body)?;
            runtime.require_import_destination(&definition)?;
            runtime.require_import_bindings(&definition, None)?;
            validate_discovery_owner(&definition, &actor)?;
            let service = definition.service.clone();
            let gateway_routes = runtime.initial_imported_gateway_routes(&definition)?;
            let record = ImportedServiceRecord {
                gateway_routes: gateway_routes
                    .as_ref()
                    .map(|routes| imports::ImportedGatewayRouteRecord::next(None, routes.clone()))
                    .transpose()
                    .map_err(|_| invalid("initial gateway routes are invalid"))?,
                definition: definition.clone(),
                status: ImportedServiceStatus::Draft,
                version: 1,
                actions: vec![],
                slot_versions: Default::default(),
                accepted_metadata: None,
                document: None,
                created_at: String::new(),
                created_by: actor.clone(),
                updated_at: String::new(),
                updated_by: actor.clone(),
            };
            let providers = runtime.prepare_imported_service_change(record, None)?;
            Ok(Box::new(move |runtime, writer| {
                let store = runtime.import_writer(writer)?;
                let mutation = store.create_imported_service_with_routes(
                    definition,
                    gateway_routes,
                    &actor,
                    |catalog| runtime.with_imported_catalog(catalog.clone(), providers),
                )?;
                let response = record_result(&mutation.value, &mutation.catalog, &service);
                Ok((mutation.value, Ok((response, None))))
            }))
        }
        Change::SecretPut(purpose) => {
            let service = service.ok_or_else(|| invalid("service is required"))?;
            let body: SecretBody = parse(body)?;
            let mut record = checked_record(&runtime, &service, &body.versions)?.clone();
            runtime.require_import_destination(&record.definition)?;
            if record.status == ImportedServiceStatus::Retired {
                return Err(invalid("retired imports cannot receive credentials"));
            }
            let contract = runtime.prepare_imported_secret_contract(&service, purpose)?;
            // The placeholder only signals presence; the store assigns the material version.
            record.slot_versions.insert(purpose, "pending".into());
            let override_token =
                (purpose == ImportedCredentialPurpose::Transport).then(|| Some(body.token.clone()));
            let providers = runtime.prepare_imported_service_change(record, override_token)?;
            let request = ImportedSecretWriteRequest {
                service: service.clone(),
                purpose,
                expected_version: body.versions.expected_version,
                expected_catalog_revision: body.versions.expected_catalog_revision,
                token: body.token,
                username: body.username,
                actor,
            };
            Ok(Box::new(move |runtime, writer| {
                let store = runtime.import_writer(writer)?;
                let mutation = store.write_imported_secret(
                    request,
                    runtime
                        .credential_key_ring()
                        .ok_or_else(|| invalid("import encryption is unavailable"))?,
                    &contract,
                    |catalog, proof| {
                        runtime.with_imported_catalog(
                            catalog.clone(),
                            providers.bind_secret_write(proof)?,
                        )
                    },
                )?;
                let response = record_result(&mutation.value, &mutation.catalog, &service);
                Ok((mutation.value, Ok((response, None))))
            }))
        }
        Change::SecretDelete(purpose) => {
            let service = service.ok_or_else(|| invalid("service is required"))?;
            let versions = parse_versions(body)?;
            let mut record = checked_record(&runtime, &service, &versions)?.clone();
            record.slot_versions.remove(&purpose);
            let providers = runtime.prepare_imported_service_change(
                record,
                (purpose == ImportedCredentialPurpose::Transport).then_some(None),
            )?;
            let request = ImportedSecretDeleteRequest {
                service: service.clone(),
                purpose,
                expected_version: versions.expected_version,
                expected_catalog_revision: versions.expected_catalog_revision,
                actor,
            };
            Ok(Box::new(move |runtime, writer| {
                let store = runtime.import_writer(writer)?;
                let mutation = store.delete_imported_secret(request, |catalog| {
                    runtime.with_imported_catalog(catalog.clone(), providers)
                })?;
                let response = record_result(&mutation.value, &mutation.catalog, &service);
                Ok((mutation.value, Ok((response, None))))
            }))
        }
        kind => {
            let service = service.ok_or_else(|| invalid("service is required"))?;
            let record = runtime
                .imported_catalog()
                .service(&service)
                .ok_or_else(|| invalid("imported service was not found"))?;
            let Prepared {
                request,
                classification_changes,
                unconfirmed,
            } = prepare_update(&runtime, store, record, actor, &config_revision, body, kind)?;
            let previous_metadata = record.accepted_metadata.clone();
            let mut document = record.document.clone();
            if record.status == ImportedServiceStatus::Draft
                && record.actions.is_empty()
                && request.actions.is_empty()
                && request.accepted_preview.is_none()
                && !record.definition.same_destination(&request.definition)
                && request.discovery_source == ImportedDiscoverySource::Remote
            {
                document = None;
            }
            let actions = request
                .actions
                .iter()
                .map(|a| ImportedActionRecord {
                    definition: a.definition.clone(),
                    status: a.status,
                    version: 0,
                    definition_hash: String::new(),
                })
                .collect();
            // An acceptance stores the preview's metadata; build the
            // provider from what will be committed, never the old one.
            let candidate = ImportedServiceRecord {
                definition: request.definition.clone(),
                status: request.status,
                actions,
                accepted_metadata: match &request.accepted_preview {
                    Some(acceptance) => acceptance.accepted_metadata.clone(),
                    None => record.accepted_metadata.clone(),
                },
                document,
                version: record.version,
                slot_versions: record.slot_versions.clone(),
                gateway_routes: record.gateway_routes.clone(),
                created_at: record.created_at.clone(),
                created_by: record.created_by.clone(),
                updated_at: record.updated_at.clone(),
                updated_by: record.updated_by.clone(),
            };
            let providers = runtime.prepare_imported_service_change(candidate, None);
            let accepted_metadata = request
                .accepted_preview
                .as_ref()
                .and_then(|acceptance| acceptance.accepted_metadata.clone());
            Ok(Box::new(move |runtime, mut writer| {
                writer.unconfirmed = unconfirmed;
                let (mutation, effects) =
                    match runtime.commit_imported_service_update(request, providers, writer)? {
                        PreparedImportOutcome::ConfirmationRequired(message) => {
                            let changes = classification_changes.ok_or_else(|| invalid(message))?;
                            return Ok((runtime, Err((message, changes))));
                        }
                        PreparedImportOutcome::Committed(result, effects) => (result, effects),
                    };
                let mut response = record_result(&mutation.value, &mutation.catalog, &service);
                if !effects.is_empty() {
                    response["resourceTypeEffects"] = json!(effects);
                }
                if let Some(changes) = classification_changes {
                    response["classificationChanges"] = json!(changes);
                }
                let completion = super::super::import_types::acceptance_audit(
                    &service,
                    previous_metadata.as_ref(),
                    accepted_metadata.as_ref(),
                    &effects,
                );
                Ok((mutation.value, Ok((response, completion))))
            }))
        }
    }
}

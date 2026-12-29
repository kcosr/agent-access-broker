//! Immutable imported catalogs are published with the enclosing runtime snapshot.
//! Existing providers, identity, audit and OAuth state are shared across import edits.
use super::*;
use crate::imports::{
    ImportEndpointForm, ImportedAdapterContext, ImportedCredentialKind, ImportedProvider,
};
use crate::{ImportedActionStatus, ImportedCatalog, ImportedServiceRecord, ImportedServiceStatus};
#[cfg(test)]
mod authentication_tests;
mod authority;
mod continuity;
pub(super) use continuity::ActionFences;
mod credentials;
mod documents;
mod gateway;
pub use credentials::PreparedImportedCredentialContract;
pub(super) use credentials::{
    ImportedCredentialContracts, credential_contract, resolve_credential_contracts,
};
pub use documents::PreparedImportedDocumentUpload;
use gateway::compile_executable;
pub use gateway::{GatewayExecutionBinding, ImportedGatewayDispatchFence};
pub(super) use gateway::{ImportedExecutable, ImportedGatewayDiagnostic, managed_gateway_configs};
#[cfg(test)]
mod command_tests;
#[cfg(test)]
mod invocation_limit_tests;
mod mcp_names;
mod retained_grants;

/// Opaque provider preparation. Its provenance must match the committed catalog;
/// callers cannot substitute arbitrary providers or attest their own token writes.
pub struct PreparedImportedProviders {
    base_catalog: Arc<ImportedCatalog>,
    providers: BTreeMap<String, ImportedExecutable>,
    service: String,
    definition: ImportedServiceDefinition,
    status: ImportedServiceStatus,
    enabled_actions: Vec<ImportedActionDefinition>,
    /// The accepted metadata the provider was built with; the committed
    /// record must carry the same.
    accepted_metadata: Option<crate::imports::ImportedServiceMetadata>,
    document: Option<crate::ImportedDocumentMetadata>,
    gateway_routes: Option<crate::imports::ImportedGatewayRouteRecord>,
    gateway_actions: Option<Vec<crate::ImportedActionRecord>>,
    transport: PreparedTransport,
    credential_contracts: ImportedCredentialContracts,
}

enum PreparedTransport {
    Existing(Option<String>),
    ReplacementPending([u8; 32]),
    ReplacementBound(String),
    Deleted,
}

impl PreparedImportedProviders {
    /// Bind a replacement to the exact plaintext/version accepted by the store.
    /// The proof is only available inside that secret write's transaction callback.
    pub fn bind_secret_write(
        mut self,
        proof: &crate::ImportedSecretWriteProof,
    ) -> Result<Self, ManagedStoreError> {
        let (service, purpose) = proof.target();
        if service != self.service {
            return Err(preparation_mismatch());
        }
        if purpose == ImportedCredentialPurpose::Transport {
            let PreparedTransport::ReplacementPending(digest) = &self.transport else {
                return Err(preparation_mismatch());
            };
            self.transport =
                PreparedTransport::ReplacementBound(proof.bind_transport(&self.service, digest)?);
        }
        Ok(self)
    }

    fn validate(
        self,
        runtime: &BrokerRuntime,
        catalog: &ImportedCatalog,
    ) -> Result<BTreeMap<String, ImportedExecutable>, ManagedStoreError> {
        if !Arc::ptr_eq(&self.base_catalog, &runtime.imported_catalog) {
            return Err(preparation_mismatch());
        }
        let record = catalog
            .service(&self.service)
            .ok_or_else(preparation_mismatch)?;
        if record.definition != self.definition
            || record.status != self.status
            || enabled_definitions(record) != self.enabled_actions
            || record.accepted_metadata != self.accepted_metadata
            || record.document != self.document
            || record.gateway_routes != self.gateway_routes
            || self
                .gateway_actions
                .as_ref()
                .is_some_and(|actions| &record.actions != actions)
        {
            return Err(preparation_mismatch());
        }
        let committed = record
            .slot_versions
            .get(&ImportedCredentialPurpose::Transport);
        let transport_matches = match &self.transport {
            PreparedTransport::Existing(version) => committed == version.as_ref(),
            PreparedTransport::ReplacementBound(version) => committed == Some(version),
            PreparedTransport::Deleted => committed.is_none(),
            PreparedTransport::ReplacementPending(_) => false,
        };
        if !transport_matches
            || (record.definition.transport_auth
                && committed.is_none()
                && self.providers.contains_key(&self.service))
        {
            return Err(preparation_mismatch());
        }
        // An imported mutation owns exactly one service. Other records and provider
        // Arcs remain those of its admitted runtime, including unavailable records.
        for old in &runtime.imported_catalog.services {
            let name = &old.definition.service;
            if name != &self.service && catalog.service(name) != Some(old) {
                return Err(preparation_mismatch());
            }
        }
        for candidate in &catalog.services {
            let name = &candidate.definition.service;
            if name == &self.service {
                continue;
            }
            if runtime.imported_catalog.service(name) != Some(candidate) {
                return Err(preparation_mismatch());
            }
            match self.providers.get(name) {
                None if !runtime.imported_executable_available(name) => {}
                Some(prepared)
                    if prepared.gateway().is_some_and(|candidate| {
                        runtime
                            .gateways
                            .get(name)
                            .is_some_and(|old| Arc::ptr_eq(old, candidate))
                    }) => {}
                Some(prepared)
                    if prepared.provider().is_some_and(|candidate| {
                        runtime
                            .providers
                            .get(name)
                            .is_some_and(|old| Arc::ptr_eq(old, &candidate))
                    }) && runtime.command_providers.get(name).is_some()
                        == prepared.command().is_some() => {}
                _ => return Err(preparation_mismatch()),
            }
        }
        Ok(self.providers)
    }
}

fn enabled_definitions(record: &ImportedServiceRecord) -> Vec<ImportedActionDefinition> {
    let mut actions = record
        .actions
        .iter()
        .filter(|action| action.status == ImportedActionStatus::Enabled)
        .map(|action| action.definition.clone())
        .collect::<Vec<_>>();
    actions.sort_by(|left, right| left.action.cmp(&right.action));
    actions
}

pub(super) fn validate_gateway_request_headers(
    config: &BrokerConfig,
    adapter: &dyn crate::imports::ImportedAdapter,
    action: &ImportedActionDefinition,
) -> Result<(), ImportedGatewayDiagnostic> {
    if adapter.gateway_kind().is_none() {
        return Ok(());
    }
    let names = adapter
        .request_header_names(action)
        .map_err(|_| ImportedGatewayDiagnostic::ActionPlanInvalid)?;
    if names.iter().any(|name| {
        config
            .identity
            .sources
            .iter()
            .any(|source| source.header.eq_ignore_ascii_case(name))
    }) {
        return Err(ImportedGatewayDiagnostic::IdentityHeaderCollision);
    }
    Ok(())
}
/// Core's adapter inputs for `record`: its accepted metadata and, for a
/// `command:<name>` endpoint, the operator's `[command_imports.<name>]` entry.
pub(super) fn adapter_context<'a>(
    config: &'a BrokerConfig,
    record: &'a ImportedServiceRecord,
) -> ImportedAdapterContext<'a> {
    let command = record
        .definition
        .endpoint()
        .ok()
        .and_then(|endpoint| endpoint.command_name().map(str::to_owned))
        .and_then(|name| config.command_imports.get(&name));
    ImportedAdapterContext::new(record.accepted_metadata.as_ref(), command)
        .with_gateway_routes(record.gateway_routes.as_ref())
}

/// Whether an adapter built the provider shape its endpoint form requires:
/// a command hook exactly for `command:<name>` endpoints.
fn provider_matches_endpoint(
    definition: &ImportedServiceDefinition,
    provider: &ImportedProvider,
) -> bool {
    matches!(
        (
            definition.endpoint().map(|endpoint| endpoint.form()),
            provider
        ),
        (Ok(ImportEndpointForm::Http), ImportedProvider::Upstream(_))
            | (
                Ok(ImportEndpointForm::Command),
                ImportedProvider::Command(_)
            )
    )
}

fn preparation_mismatch() -> ManagedStoreError {
    ManagedStoreError::InputInvalid(
        "prepared imported provider does not match the committed definition or credential".into(),
    )
}

/// The adapter-resolved kind; an unavailable contract never defaults to token.
pub(super) fn execution_credential_kind(
    contract: Option<&ImportedCredentialContract>,
) -> Option<ImportedCredentialKind> {
    contract?
        .requirement(ImportedCredentialPurpose::Execution)?
        .kind()
}

/// Whether the retained definition explicitly declares no execution credential.
/// Runtime admission separately requires the selected adapter's capability;
/// retained modes remain stable when an adapter is no longer linked.
pub(crate) fn credential_free(definition: &ImportedServiceDefinition) -> bool {
    definition.execution_bindings.is_empty()
}

/// The credential modes an import's grants may name: its bindings' modes,
/// or service mode alone for a credential-free import.
fn declared_modes(definition: &ImportedServiceDefinition) -> Vec<&'static str> {
    if credential_free(definition) {
        return vec![ImportedCredentialMode::Service.as_str()];
    }
    definition
        .execution_bindings
        .iter()
        .map(|binding| binding.owner_mode.as_str())
        .collect()
}

/// The service descriptor of `record`, whose scopes bind the Broker types
/// the generation's `resource_types` registers.
pub(super) fn descriptor_with_contract(
    record: &ImportedServiceRecord,
    config: &BrokerConfig,
    resource_types: &ResourceTypeRegistry,
    contract: Option<&ImportedCredentialContract>,
) -> ServiceDescriptor {
    let modes = declared_modes(&record.definition);
    let adapter = config
        .providers
        .registry()
        .imported_adapter(&record.definition.adapter_kind);
    let gateway = record.gateway_routes.is_some()
        || adapter.is_some_and(|adapter| adapter.gateway_kind().is_some());
    // Raw gateway responses have no Broker JSON result envelope. Their
    // sensitive, private/no-store delivery is enforced by the gateway host,
    // independently of JSON output pointers used by invoke services.
    let sensitive_output_pointers: Vec<String> = if gateway {
        Vec::new()
    } else {
        adapter
            .map(|adapter| adapter.sensitive_output_pointers())
            .unwrap_or(&["/result"])
            .iter()
            .map(|pointer| (*pointer).to_owned())
            .collect()
    };
    let mut resource_scopes = BTreeMap::new();
    let actions = record
        .actions
        .iter()
        .map(|action_record| {
            let definition = &action_record.definition;
            let shape =
                authority::action_shape(record, adapter, definition, &modes, resource_types);
            let mut action = ActionDescriptor::new(
                &definition.action,
                &definition.description,
                definition.input_schema.clone(),
            )
            .credential_modes(shape.credential_modes);
            action.listing_of = shape.listing_of;
            if let Some(scope) = shape.scope {
                action = action.scope(scope.name.clone());
                resource_scopes.insert(scope.name.clone(), authority::scope_binding(&scope));
            }
            action.scoped_mcp_name_source = ScopedMcpNameSource::Imported {
                name: adapter.and_then(|adapter| adapter.scoped_mcp_name(definition).ok()),
            };
            if definition.download {
                action = action.raw_download();
            }
            // Gateway operations return raw upstream responses and have no
            // invocation result. An invocation action whose schemas the
            // adapter cannot state has none here; the provider builder
            // leaves its import unavailable.
            if let Some(schemas) = adapter
                .filter(|_| !gateway)
                .and_then(|adapter| adapter.result_schemas(definition).ok())
            {
                action = action.result_schemas(schemas);
            }
            action.read_only = definition.read_only;
            action.sensitive_output_pointers = sensitive_output_pointers.clone();
            action.audit_inputs = shape.audit_inputs;
            action
        })
        .collect();
    let mut descriptor = ServiceDescriptor::new(
        record.definition.service.clone(),
        record.definition.display_name.clone(),
    )
    .with_resource_scopes(resource_scopes)
    .with_actions(actions)
    .with_credentials(if credential_free(&record.definition) {
        CredentialDescriptor::without_execution_credential()
    } else if record
        .definition
        .execution_bindings
        .iter()
        .any(|b| b.mechanism == ImportedAuthMechanism::Oauth)
    {
        CredentialDescriptor::default()
            .profile("token", "bearer_token")
            .delegated(
                "Connect your account to authorize this imported service's reviewed actions.",
            )
    } else {
        match execution_credential_kind(contract) {
            Some(kind) => CredentialDescriptor::default()
                .profile(kind.personal_profile(), kind.credential_kind()),
            None => CredentialDescriptor::default(),
        }
    });
    if gateway {
        descriptor.surface = ServiceSurface::Gateway {
            kind: adapter
                .and_then(|adapter| adapter.gateway_kind())
                .unwrap_or(&record.definition.adapter_kind)
                .into(),
            broker_hosts: config
                .imports
                .gateway_bindings
                .get(&record.definition.service)
                .map(|b| b.broker_hosts.clone())
                .unwrap_or_default(),
        };
        descriptor.credentials.verification_supported = false;
    }
    // An HTTP import acts on its endpoint; a command import declares none.
    match UpstreamAuthority::from_base_url(&record.definition.endpoint) {
        Ok(authority) => descriptor.with_upstream_authority(authority),
        Err(_) => descriptor,
    }
}

fn destination_allowed(config: &BrokerConfig, definition: &ImportedServiceDefinition) -> bool {
    let Some(adapter) = config
        .providers
        .registry()
        .imported_adapter(&definition.adapter_kind)
    else {
        return false;
    };
    if adapter.development_only()
        && (config.deployment.environment == "production" || !config.deployment.enable_fake_service)
    {
        return false;
    }
    match (
        adapter.gateway_kind(),
        config.imports.gateway_bindings.get(&definition.service),
    ) {
        (Some(_), Some(binding)) if binding.endpoint == definition.endpoint => {}
        (None, None) => {}
        _ => return false,
    }
    definition.validate().is_ok()
        && (!credential_free(definition) || adapter.supports_credential_free_execution())
        && definition
            .endpoint()
            .is_ok_and(|endpoint| endpoint.form() == adapter.endpoint_form())
        && adapter.validate_definition(definition).is_ok()
        && config.imports.permits(
            &config.command_imports,
            adapter.endpoint_form(),
            &definition.service,
            &definition.adapter_kind,
            &definition.endpoint,
        )
        && adapter
            .additional_destinations(definition)
            .is_ok_and(|destinations| {
                destinations.iter().all(|destination| {
                    config.imports.permits(
                        &config.command_imports,
                        adapter.endpoint_form(),
                        &definition.service,
                        &definition.adapter_kind,
                        destination,
                    )
                })
            })
}

/// Whether `binding` may authenticate `definition`. An OAuth binding needs
/// the OAuth companion that the selected adapter for its import kind declares:
/// the binding, the operator registration and that companion name the same
/// dialect, and the registration's approved resource, the profile's target
/// and its audience all equal the import endpoint exactly. Selecting a
/// dialect without such an import role never makes it eligible.
fn oauth_binding_allowed(
    config: &BrokerConfig,
    definition: &ImportedServiceDefinition,
    binding: &ImportedCredentialBinding,
) -> bool {
    if binding.mechanism != ImportedAuthMechanism::Oauth {
        return true;
    }
    let Some(companion) = config
        .providers
        .registry()
        .import_authentication(&definition.adapter_kind)
    else {
        return false;
    };
    let Some(registration) = binding
        .registration_id
        .as_ref()
        .and_then(|id| config.oauth.registrations.get(id))
    else {
        return false;
    };
    let Some(profile) = binding
        .profile
        .as_ref()
        .and_then(|id| registration.permission_profiles.get(id))
    else {
        return false;
    };
    binding.adapter_id.as_deref() == Some(companion.dialect.id())
        && registration.adapter.as_str() == companion.dialect.id()
        && profile.target == definition.endpoint
        && profile.audience == definition.endpoint
        && (companion.approved_resource)(registration).as_deref()
            == Some(definition.endpoint.as_str())
}

/// The safe import-authentication projection: one group per selected import
/// kind whose adapter declares an OAuth companion, with that companion's
/// dialect and every operator registration it approves (possibly none). Each
/// registration carries its issuer, approved resource and permission
/// profiles, never secrets, secret references or other adapter settings.
fn import_authentication(config: &BrokerConfig) -> serde_json::Value {
    let groups = config
        .providers
        .registry()
        .import_authentications()
        .map(|(kind, companion)| {
            let registrations = config
                .oauth
                .registrations
                .iter()
                .filter(|(_, registration)| registration.adapter.as_str() == companion.dialect.id())
                .filter_map(|(id, registration)| {
                    let resource = (companion.approved_resource)(registration)?;
                    let profiles = registration
                        .permission_profiles
                        .iter()
                        .map(|(id, profile)| {
                            json!({
                                "id": id,
                                "scopeMode": profile.scope_mode,
                                "scopes": profile.requested_scopes(),
                            })
                        })
                        .collect::<Vec<_>>();
                    Some(json!({
                        "id": id,
                        "issuer": registration.base_url,
                        "resource": resource,
                        "permissionProfiles": profiles,
                    }))
                })
                .collect::<Vec<_>>();
            json!({
                "importKind": kind,
                "dialectId": companion.dialect.id(),
                "registrations": registrations,
            })
        })
        .collect();
    serde_json::Value::Array(groups)
}

pub(super) fn effective_credentials_with_contracts(
    config: &mut BrokerConfig,
    catalog: &ImportedCatalog,
    contracts: &ImportedCredentialContracts,
) {
    config.credentials.imported_modes.clear();
    for record in &catalog.services {
        let service = &record.definition.service;
        // A credential-free import is available in service mode without a
        // slot; it has no bindings to select from.
        let modes = if credential_free(&record.definition) {
            vec![ImportedCredentialMode::Service.as_str().to_string()]
        } else {
            record
                .definition
                .execution_bindings
                .iter()
                .filter(|binding| {
                    binding.is_supported()
                        && (binding.mechanism == ImportedAuthMechanism::Oauth
                            || execution_credential_kind(contracts.get(service)).is_some())
                        && oauth_binding_allowed(config, &record.definition, binding)
                        && (binding.owner_mode != ImportedCredentialMode::Service
                            || record
                                .slot_versions
                                .contains_key(&ImportedCredentialPurpose::Execution))
                })
                .map(|binding| binding.owner_mode.as_str().to_string())
                .collect::<Vec<_>>()
        };
        config.credentials.per_user.remove(service);
        config.credentials.connections.remove(service);
        if modes.iter().any(|mode| mode == "per_user") {
            let binding = record
                .definition
                .execution_bindings
                .iter()
                .find(|binding| binding.owner_mode == ImportedCredentialMode::PerUser)
                .expect("selected mode");
            config.credentials.connections.insert(
                service.clone(),
                personal_connection(record, binding, contracts.get(service)),
            );
            config.credentials.per_user.insert(
                service.clone(),
                CredentialConfig {
                    kind: "connection".into(),
                    username_ref: None,
                    token_ref: None,
                    path: None,
                    read_only: None,
                    provider: None,
                    connection: Some(service.clone()),
                    profile: None,
                },
            );
        }
        config
            .credentials
            .imported_modes
            .insert(service.clone(), modes);
        if let Some(limit) = &record.definition.invocation_limit {
            let max_wait = config
                .limits
                .invocations
                .services
                .get(service)
                .and_then(|configured| configured.max_wait.clone());
            config.limits.invocations.services.insert(
                service.clone(),
                crate::InvocationLimitConfig {
                    requests: u64::from(limit.requests),
                    window: format!("{}s", limit.window_seconds),
                    max_wait,
                },
            );
        }
    }
}

/// The single-consumer credential connection an import's supported,
/// allowed personal binding publishes under the imported service ID. It
/// mirrors that binding and never adds a second method: an approved OAuth
/// binding gives OAuth only, and a static binding sets `token_profiles`,
/// which people, service accounts and system principals alike use, to the
/// one profile the accepted declaration fixes (`token`, or `username-token`
/// for command imports that declare it). Service and system principals
/// therefore select nothing for an OAuth import, and command imports never
/// offer OAuth.
fn personal_connection(
    record: &ImportedServiceRecord,
    binding: &ImportedCredentialBinding,
    contract: Option<&ImportedCredentialContract>,
) -> crate::ConnectionConfig {
    let display_name = Some(record.definition.display_name.clone());
    if binding.mechanism == ImportedAuthMechanism::Oauth {
        crate::ConnectionConfig {
            display_name,
            token_profiles: None,
            service_account_token_profiles: None,
            oauth: binding
                .registration_id
                .clone()
                .zip(binding.profile.clone())
                .map(|(registration, profile)| crate::ConnectionOAuthConfig {
                    registration,
                    profile,
                }),
        }
    } else {
        let profile = execution_credential_kind(contract)
            .expect("ready static binding")
            .personal_profile();
        crate::ConnectionConfig {
            display_name,
            token_profiles: Some(vec![profile.into()]),
            service_account_token_profiles: None,
            oauth: None,
        }
    }
}

/// Retained modes validate old references, but never determine execution availability.
pub(super) fn retention_config_with_contracts(
    config: &BrokerConfig,
    catalog: &ImportedCatalog,
    contracts: &ImportedCredentialContracts,
) -> BrokerConfig {
    let mut retained = config.clone();
    effective_credentials_with_contracts(&mut retained, catalog, contracts);
    for record in &catalog.services {
        retained.credentials.imported_modes.insert(
            record.definition.service.clone(),
            declared_modes(&record.definition)
                .into_iter()
                .map(str::to_owned)
                .collect(),
        );
    }
    retained
}

#[cfg(test)]
pub(super) fn descriptor(
    record: &ImportedServiceRecord,
    config: &BrokerConfig,
    types: &ResourceTypeRegistry,
) -> ServiceDescriptor {
    descriptor_with_contract(
        record,
        config,
        types,
        credential_contract(config, record).ok().as_ref(),
    )
}
#[cfg(test)]
pub(super) fn effective_credentials(config: &mut BrokerConfig, catalog: &ImportedCatalog) {
    let contracts = resolve_credential_contracts(config, catalog);
    effective_credentials_with_contracts(config, catalog, &contracts)
}
#[cfg(test)]
pub(super) fn retention_config(config: &BrokerConfig, catalog: &ImportedCatalog) -> BrokerConfig {
    retention_config_with_contracts(
        config,
        catalog,
        &resolve_credential_contracts(config, catalog),
    )
}

impl BrokerRuntime {
    pub fn imported_catalog(&self) -> &ImportedCatalog {
        &self.imported_catalog
    }
    /// The command hook of an available command import; core calls it
    /// instead of `Provider::invoke` for that service.
    pub fn command_provider(
        &self,
        service: &str,
    ) -> Option<&Arc<dyn crate::imports::CommandProvider>> {
        self.command_providers.get(service)
    }
    pub fn import_operator_allowed(&self, definition: &ImportedServiceDefinition) -> bool {
        destination_allowed(&self.config, definition)
    }
    pub fn available_import_kinds(&self) -> Vec<String> {
        if !self.config.imports.enabled {
            return Vec::new();
        }
        self.config
            .imports
            .allowed_kinds
            .iter()
            .filter(|kind| {
                self.config
                    .providers
                    .registry()
                    .imported_adapter(kind)
                    .is_some_and(|adapter| {
                        (!adapter.development_only()
                            || (self.config.deployment.environment != "production"
                                && self.config.deployment.enable_fake_service))
                            && adapter.gateway_kind().is_none_or(|kind| {
                                self.config
                                    .providers
                                    .registry()
                                    .gateway(kind)
                                    .and_then(|registration| registration.managed_builder())
                                    .is_some()
                            })
                    })
            })
            .cloned()
            .collect()
    }

    /// The approved command names, `[command_imports]` keys, that command
    /// imports may name as `command:<name>`. Paths are never exposed.
    pub fn approved_command_imports(&self) -> Vec<String> {
        self.config.command_imports.keys().cloned().collect()
    }

    pub fn imported_gateway_bindings(&self) -> Vec<crate::ImportedGatewayBindingView> {
        self.config
            .imports
            .gateway_bindings
            .iter()
            .map(|(service, binding)| {
                let reason = if self.imported_catalog.service(service).is_some() {
                    Some("This service identity is already retained by an import.")
                } else if !self.config.imports.enabled
                    || self.config.imports.disabled_services.contains(service)
                {
                    Some("This binding is disabled by operator policy.")
                } else if !self.available_import_kinds().iter().any(|kind| {
                    self.config
                        .providers
                        .registry()
                        .imported_adapter(kind)
                        .is_some_and(|adapter| adapter.gateway_kind().is_some())
                }) {
                    Some("No permitted gateway adapter and protocol module are linked.")
                } else {
                    None
                };
                crate::ImportedGatewayBindingView {
                    service: service.clone(),
                    endpoint: binding.endpoint.clone(),
                    broker_hosts: binding.broker_hosts.clone(),
                    auth_modes: binding.auth_modes.clone(),
                    allow_forwarded_identity: binding.allow_forwarded_identity,
                    available: reason.is_none(),
                    unavailable_reason: reason.map(str::to_owned),
                }
            })
            .collect()
    }

    pub fn initial_imported_gateway_routes(
        &self,
        definition: &ImportedServiceDefinition,
    ) -> Result<Option<crate::imports::ImportedGatewayRouteCandidate>, ManagedStoreError> {
        self.require_import_destination(definition)?;
        let adapter = self
            .config
            .providers
            .registry()
            .imported_adapter(&definition.adapter_kind)
            .ok_or_else(|| {
                ManagedStoreError::InputInvalid("import adapter is not linked".into())
            })?;
        let routes = adapter
            .initial_gateway_routes()
            .map_err(ManagedStoreError::InputInvalid)?;
        if routes.is_some() != adapter.gateway_kind().is_some() {
            return Err(ManagedStoreError::InputInvalid(
                "import adapter has an inconsistent gateway routing contract".into(),
            ));
        }
        if let Some(routes) = &routes {
            routes.encoded().map_err(ManagedStoreError::InputInvalid)?;
        }
        Ok(routes)
    }

    pub fn import_catalog_revision(&self) -> u64 {
        self.imported_catalog.revision
    }

    pub fn imported_service_unavailable_reason(&self, service: &str) -> Option<&'static str> {
        let record = self.imported_catalog.service(service)?;
        if record.status != ImportedServiceStatus::Enabled {
            return Some("Imported service is not enabled.");
        }
        if self
            .config
            .providers
            .registry()
            .imported_adapter(&record.definition.adapter_kind)
            .is_none()
        {
            return Some("The imported adapter is not linked in this broker.");
        }
        if let Some(kind) = self
            .config
            .providers
            .registry()
            .imported_adapter(&record.definition.adapter_kind)
            .and_then(|adapter| adapter.gateway_kind())
            && self
                .config
                .providers
                .registry()
                .gateway(kind)
                .and_then(|registration| registration.managed_builder())
                .is_none()
        {
            return Some("The imported gateway protocol module is not linked in this broker.");
        }
        if !destination_allowed(&self.config, &record.definition) {
            return Some("Imported service is disabled by operator policy.");
        }
        if !self.imported_executable_available(service) {
            if let Some(diagnostic) = self.imported_gateway_diagnostics.get(service) {
                return Some(diagnostic.message());
            }
            return Some(
                "The retained definition or transport credential is unavailable; review the import before enabling it.",
            );
        }
        if self
            .effective_credentials
            .imported_modes
            .get(service)
            .is_none_or(Vec::is_empty)
        {
            return Some("No supported execution credential mode is provisioned.");
        }
        if !record
            .actions
            .iter()
            .any(|action| action.status == ImportedActionStatus::Enabled)
        {
            return Some("No accepted actions are currently enabled.");
        }
        None
    }

    pub fn imported_action_available(&self, service: &str, action: &str) -> bool {
        self.compiled_action_current(service, action)
            && (!self.import_dispatch.contains_key(service)
                || self.imported_service_dispatchable(service))
    }

    /// Whether the imported `service` still dispatches under this
    /// generation: its dispatch fence was not retired by a later change of
    /// its record or operator settings, it is enabled and allowed, and its
    /// provider is built. `false` for a service that is not imported.
    pub(crate) fn imported_service_dispatchable(&self, service: &str) -> bool {
        let Some(record) = self.imported_catalog.service(service) else {
            return false;
        };
        self.import_dispatch
            .get(service)
            .is_some_and(|current| current.load(Ordering::Acquire))
            && record.status == ImportedServiceStatus::Enabled
            && destination_allowed(&self.config, &record.definition)
            && self.imported_executable_available(service)
    }

    pub fn imported_mode_available(&self, service: &str, mode: &str) -> bool {
        self.imported_catalog.service(service).is_none()
            || self
                .effective_credentials
                .imported_modes
                .get(service)
                .is_some_and(|modes| modes.iter().any(|available| available == mode))
    }

    pub fn shares_import_catalog(&self, replacement: &Self) -> bool {
        Arc::ptr_eq(&self.imported_catalog, &replacement.imported_catalog)
    }

    /// Reuse per-service fences across unrelated edits and configuration reloads.
    pub(super) fn initialize_import_dispatch(&mut self, previous: Option<&Self>) {
        self.import_dispatch = Arc::new(
            self.imported_catalog
                .services
                .iter()
                .map(|record| {
                    let name = &record.definition.service;
                    let prior = previous
                        .filter(|old| {
                            old.imported_catalog.service(name).is_some_and(|prior| {
                                if Arc::ptr_eq(&old.config, &self.config) {
                                    prior.same_service_execution(record)
                                } else {
                                    prior == record
                                }
                            }) && old.managed_store.as_ref().map(|store| store.term().id())
                                == self.managed_store.as_ref().map(|store| store.term().id())
                                && old
                                    .config
                                    .identity
                                    .sources
                                    .iter()
                                    .map(|source| source.header.to_ascii_lowercase())
                                    .collect::<BTreeSet<_>>()
                                    == self
                                        .config
                                        .identity
                                        .sources
                                        .iter()
                                        .map(|source| source.header.to_ascii_lowercase())
                                        .collect::<BTreeSet<_>>()
                                && ProviderLimits::from(&old.config.limits)
                                    == ProviderLimits::from(&self.config.limits)
                                && old.config.network.outbound_tls.trust
                                    == self.config.network.outbound_tls.trust
                                && old.config.network.outbound_tls.ca_certificate
                                    == self.config.network.outbound_tls.ca_certificate
                                && match (
                                    &old.config.network.egress_proxy,
                                    &self.config.network.egress_proxy,
                                ) {
                                    (None, None) => true,
                                    (Some(old), Some(new)) => {
                                        old.url == new.url
                                            && old.username_ref == new.username_ref
                                            && old.password_ref == new.password_ref
                                    }
                                    _ => false,
                                }
                                && (Arc::ptr_eq(&old.config, &self.config)
                                    || destination_allowed(&old.config, &record.definition)
                                        == destination_allowed(&self.config, &record.definition))
                                && adapter_context(&old.config, record).command
                                    == adapter_context(&self.config, record).command
                                && old.imported_executable_available(name)
                                    == self.imported_executable_available(name)
                                && old
                                    .config
                                    .imports
                                    .gateway_bindings
                                    .get(name)
                                    .map(|binding| binding.fingerprint())
                                    == self
                                        .config
                                        .imports
                                        .gateway_bindings
                                        .get(name)
                                        .map(|binding| binding.fingerprint())
                        })
                        .and_then(|old| old.import_dispatch.get(name))
                        .filter(|flag| flag.load(Ordering::Acquire));
                    (
                        name.clone(),
                        prior
                            .cloned()
                            .unwrap_or_else(|| Arc::new(AtomicBool::new(true))),
                    )
                })
                .collect(),
        );
        self.import_actions = Arc::new(self.prepare_action_fences(previous));
    }

    pub fn retire_import_dispatch(&self) {
        for actions in self.import_actions.values() {
            for flag in actions.values() {
                flag.store(false, Ordering::Release);
            }
        }
        for flag in self.import_dispatch.values() {
            flag.store(false, Ordering::Release);
        }
    }

    pub fn retire_superseded_import_dispatch(&self, replacement: &Self) {
        let (_, retire) = self.prepare_dispatch_retirement(replacement);
        retire();
    }

    /// Compare catalogs outside the admission critical section. The closure
    /// touches only superseded flags, never the whole catalog or any I/O.
    pub fn prepare_dispatch_retirement(
        &self,
        replacement: &Self,
    ) -> (Vec<String>, impl FnOnce() + use<>) {
        let mut changed = Vec::new();
        let mut retired = Vec::new();
        for (service, old) in self.import_dispatch.iter() {
            let start = retired.len();
            if replacement
                .import_dispatch
                .get(service)
                .is_none_or(|new| !Arc::ptr_eq(old, new))
            {
                retired.push(old.clone());
            }
            let next = replacement.import_actions.get(service);
            for (action, flag) in &self.import_actions[service] {
                if next
                    .and_then(|actions| actions.get(action))
                    .is_none_or(|new| !Arc::ptr_eq(flag, new))
                {
                    retired.push(flag.clone());
                }
            }
            if start != retired.len()
                || self.invocation_limits.service_limit(service)
                    != replacement.invocation_limits.service_limit(service)
            {
                changed.push(service.clone());
            }
        }
        (changed, move || {
            for flag in retired {
                flag.store(false, Ordering::Release);
            }
        })
    }

    /// Prepare a new coherent runtime without restarting any host subsystem.
    /// Supplied providers must have been built from these accepted definitions.
    /// No managed-store access occurs here, so this can finalize a DB candidate.
    pub fn with_imported_catalog(
        &self,
        catalog: ImportedCatalog,
        prepared: PreparedImportedProviders,
    ) -> Result<Self, ManagedStoreError> {
        crate::imports_config::validate_imported_gateway_bindings(&self.config, &catalog)
            .map_err(ManagedStoreError::InputInvalid)?;
        self.validate_import_mcp_names(&catalog)?;
        let changed_service = prepared.service.clone();
        let contracts = prepared.credential_contracts.clone();
        let imported_providers = prepared.validate(self, &catalog)?;
        // The registry publishes with the catalog that declares its types.
        let resource_types = Arc::new(self.imported_resource_types(&catalog)?);
        let mut next = self.clone();
        let mut config = (*self.config).clone();
        let mut services = (*self.services).clone();
        let mut providers = (*self.providers).clone();
        let mut command_providers = (*self.command_providers).clone();
        let mut gateways = (*self.gateways).clone();
        for old in &self.imported_catalog.services {
            let name = &old.definition.service;
            services.remove(name);
            providers.remove(name);
            command_providers.remove(name);
            gateways.remove(name);
            config.credentials.per_user.remove(name);
        }
        for record in &catalog.services {
            let name = &record.definition.service;
            if let Some(owner) = imported_service_collision(&config, &services, name) {
                return Err(ManagedStoreError::InputInvalid(format!(
                    "imported service {name} collides with {owner}"
                )));
            }
            let old = self.imported_catalog.service(name);
            let newly_enabled = record.status == ImportedServiceStatus::Enabled
                && old.is_none_or(|old| old.status != ImportedServiceStatus::Enabled)
                || record.actions.iter().any(|action| {
                    action.status == ImportedActionStatus::Enabled
                        && old.is_none_or(|old| {
                            !old.actions.iter().any(|prior| {
                                prior.definition.action == action.definition.action
                                    && prior.status == ImportedActionStatus::Enabled
                            })
                        })
                });
            if (old.is_none() || newly_enabled) && !destination_allowed(&config, &record.definition)
            {
                return Err(ManagedStoreError::InputInvalid("import creation or enabling requires an allowed destination and linked adapter".into()));
            }
            if old.is_none_or(|old| old.definition != record.definition) || newly_enabled {
                record
                    .definition
                    .validate()
                    .map_err(ManagedStoreError::InputInvalid)?;
            }
            let definition = descriptor_with_contract(
                record,
                &config,
                resource_types.registry(),
                contracts.get(name),
            );
            if imported_providers.contains_key(name) {
                definition
                    .validate()
                    .map_err(|errors| ManagedStoreError::InputInvalid(errors.join("; ")))?;
            }
            // prepared.validate proved every other record and executable
            // identical under this configuration. Only the edited service
            // needs its destination checked again in the transaction.
            let required = *name == changed_service
                && record.status == ImportedServiceStatus::Enabled
                && destination_allowed(&config, &record.definition)
                && (!record.definition.transport_auth
                    || record
                        .slot_versions
                        .contains_key(&ImportedCredentialPurpose::Transport))
                && (self.imported_executable_available(name) || newly_enabled);
            if required && !imported_providers.contains_key(name) {
                return Err(ManagedStoreError::InputInvalid(
                    "prepared provider missing for available imported service".into(),
                ));
            }
            services.insert(name.clone(), Arc::new(definition));
        }
        let mut invocation_limit_errors = Vec::new();
        crate::invocation_limits::validate_invocation_limit_service_references(
            &config,
            &services,
            &mut invocation_limit_errors,
        );
        if !invocation_limit_errors.is_empty() {
            return Err(ManagedStoreError::InputInvalid(
                invocation_limit_errors.join("; "),
            ));
        }
        for name in imported_providers.keys() {
            let record = catalog.service(name).ok_or_else(|| {
                ManagedStoreError::InputInvalid(
                    "prepared provider is not an imported service".into(),
                )
            })?;
            if record.status != ImportedServiceStatus::Enabled
                || (*name == changed_service && !destination_allowed(&config, &record.definition))
            {
                return Err(ManagedStoreError::InputInvalid(
                    "prepared provider is not an enabled permitted import".into(),
                ));
            }
        }
        for (name, provider) in imported_providers {
            if let Some(command) = provider.command() {
                command_providers.insert(name.clone(), command.clone());
            }
            if let Some(gateway) = provider.gateway() {
                gateways.insert(name.clone(), gateway.clone());
            }
            if let Some(provider) = provider.provider() {
                providers.insert(name, provider);
            }
        }
        // `config` began as source TOML, so its per-import wait policy and rate
        // fallback survive every publication. Stored import rates override only
        // requests/window; removing one reveals the configured fallback again.
        effective_credentials_with_contracts(&mut config, &catalog, &contracts);
        // The publication's synthesized connections join the configured
        // ones, whose implicit types are resolved again; a catalog that
        // breaks a check across them is not published.
        let connection_errors = crate::connections::resolve_effective_connections(
            &mut config.credentials,
            &services,
            &config.gateways,
            &config.oauth,
            config.providers.registry(),
        );
        if !connection_errors.is_empty() {
            return Err(ManagedStoreError::InputInvalid(
                connection_errors.join("; "),
            ));
        }
        next.effective_credentials = Arc::new(config.credentials.clone());
        next.invocation_limits = Arc::new(crate::ConfiguredInvocationLimits::from_config(&config));
        next.resource_types = resource_types;
        next.services = Arc::new(services);
        next.providers = Arc::new(providers);
        next.command_providers = Arc::new(command_providers);
        next.gateways = Arc::new(gateways);
        let mut gateway_configs = config.gateways.clone();
        gateway_configs.extend(managed_gateway_configs(&config, &catalog));
        next.gateway_configs = Arc::new(gateway_configs);
        next.imported_catalog = Arc::new(catalog);
        next.imported_credential_contracts = Arc::new(contracts);
        let mut diagnostics = (*self.imported_gateway_diagnostics).clone();
        diagnostics.remove(&changed_service);
        diagnostics.retain(|service, _| next.imported_catalog.service(service).is_some());
        next.imported_gateway_diagnostics = Arc::new(diagnostics);
        next.initialize_import_dispatch(Some(self));
        next.initialize_scoped_mcp_readiness(Some(&changed_service));
        next.policy_snapshot = Arc::new(ArcSwap::from(self.policy_snapshot()));
        next.check_import_catalog_budgets()?;
        next.check_retained_import_grants(&changed_service)?;
        Ok(next)
    }

    pub(super) fn check_import_catalog_budgets(&self) -> Result<(), ManagedStoreError> {
        if self.imported_catalog.services.is_empty() {
            return Ok(());
        }
        let mut catalog = crate::empty_catalog(json!({}));
        catalog.resource_types = self.resource_type_metadata();
        catalog.services = self
            .services
            .values()
            .filter_map(|service| {
                let mut descriptor = (**service).clone();
                descriptor.actions.retain(|action| {
                    self.compiled_action_current(&descriptor.service, &action.action)
                });
                (!descriptor.actions.is_empty())
                    .then(|| {
                        api_service_spec(&descriptor, self.scoped_mcp_ready(&descriptor.service))
                    })
                    .flatten()
            })
            .collect();
        // Publication bounds the schema-bearing projection of both transports,
        // independently of any connection's output-schema selection.
        for mode in [
            crate::mcp::ProjectionMode::Http,
            crate::mcp::ProjectionMode::Stdio,
        ] {
            crate::mcp::project_catalog_bounded(
                &catalog,
                mode,
                crate::mcp::OutputSchemas::On,
                self.config.mcp.max_catalog_bytes,
            )
            .map_err(|error| {
                ManagedStoreError::InputInvalid(if error.0 == "catalog exceeds work limit" {
                    "import would exceed the complete MCP catalog budget".into()
                } else {
                    format!("import catalog cannot be projected: {error}")
                })
            })?;
        }
        struct BoundedWriter(usize);
        impl std::io::Write for BoundedWriter {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0 = self
                    .0
                    .checked_sub(bytes.len())
                    .ok_or_else(|| std::io::Error::other("catalog budget"))?;
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let openapi = crate::openapi_from_catalog(
            &catalog,
            crate::RenderAuthMode::Omit,
            &[],
            "broker_session",
        );
        let send = crate::send_schema_from_catalog(&catalog);
        for value in [
            serde_json::to_value(&catalog)
                .map_err(|_| ManagedStoreError::InputInvalid("catalog cannot be encoded".into()))?,
            openapi,
            send,
        ] {
            serde_json::to_writer(BoundedWriter(64 * 1024 * 1024), &value).map_err(|_| {
                ManagedStoreError::InputInvalid(
                    "import would exceed a runtime projection budget".into(),
                )
            })?;
        }
        Ok(())
    }

    pub(super) fn validate_new_imported_grants(
        &self,
        grants: &[ManagedPolicyGrantRecord],
        previous: &[ManagedPolicyGrantRecord],
    ) -> Result<(), ManagedStoreError> {
        for grant in grants {
            if self.imported_catalog.service(&grant.service).is_none() {
                continue;
            }
            for action in &grant.actions {
                let retained = previous.iter().any(|old| {
                    old.grant_id == grant.grant_id
                        && old.service == grant.service
                        && old.actions.contains(action)
                        && old.credential_mode == grant.credential_mode
                        && old.status != "deleted"
                        && (grant.status != "active" || old.status == "active")
                        && grant
                            .subjects
                            .iter()
                            .all(|subject| old.subjects.contains(subject))
                        && grant
                            .execution_contexts
                            .iter()
                            .all(|context| old.execution_contexts.contains(context))
                });
                if !retained
                    && (!self.imported_action_available(&grant.service, action)
                        || !self.imported_mode_available(&grant.service, &grant.credential_mode))
                {
                    return Err(ManagedStoreError::InputInvalid("new grant selections require an available imported action and credential mode".into()));
                }
            }
        }
        Ok(())
    }
}

/// Executables and safe failure classifications for one startup generation.
pub(super) struct BuiltImportedProviders {
    pub providers: BTreeMap<String, ImportedExecutable>,
    pub gateway_diagnostics: BTreeMap<String, ImportedGatewayDiagnostic>,
}

/// Build host-controlled adapters offline, after the snapshot has closed.
pub(super) fn build_providers(
    config: &BrokerConfig,
    inputs: &crate::managed_store::CatalogInputs,
    contracts: &ImportedCredentialContracts,
    resource_types: &ResourceTypeRegistry,
    source: catalog::Source<'_>,
    ring: Option<&CredentialKeyRing>,
    network: &HostNetwork,
) -> Result<BuiltImportedProviders, CatalogBuildError> {
    let catalog = &inputs.catalog;
    crate::imports_config::validate_imported_gateway_bindings(config, catalog)
        .map_err(|error| CatalogBuildError::invalid("gateway_bindings", error))?;
    if let catalog::Source::Activation(_) = source {
        for kind in &config.imports.allowed_kinds {
            if config.providers.registry().imported_adapter(kind).is_none() {
                tracing::warn!(
                    event = "import_adapter_unlinked",
                    kind,
                    "imports of this kind remain unavailable"
                );
            }
        }
        // Each generation reports approved commands it cannot use yet.
        for warning in crate::command_import_warnings(config) {
            tracing::warn!(event = "command_import_config_warning", warning = %warning);
        }
    }
    // Only immutable deployment inputs can reuse a compiled executable.
    // Still authenticate its same-snapshot transport and repeat graph checks.
    let reusable = match source {
        catalog::Source::Activation(_) => BTreeMap::new(),
        catalog::Source::Refresh(runtime, _) => runtime
            .imported_catalog
            .services
            .iter()
            .map(|record| (&record.definition.service, (record, runtime)))
            .collect(),
    };
    let mut providers = BTreeMap::new();
    let mut gateway_diagnostics = BTreeMap::new();
    for record in &catalog.services {
        source.check()?;
        let definition = &record.definition;
        if record.status != ImportedServiceStatus::Enabled
            || !destination_allowed(config, definition)
        {
            continue;
        }
        let is_gateway = record.gateway_routes.is_some()
            || config
                .providers
                .registry()
                .imported_adapter(&definition.adapter_kind)
                .is_some_and(|adapter| adapter.gateway_kind().is_some());
        let mut unavailable = |diagnostic: ImportedGatewayDiagnostic| {
            if is_gateway {
                diagnostic.warn(&definition.service);
                gateway_diagnostics.insert(definition.service.clone(), diagnostic);
            }
        };
        if definition.validate().is_err()
            || descriptor_with_contract(
                record,
                config,
                resource_types,
                contracts.get(&definition.service),
            )
            .validate()
            .is_err()
        {
            unavailable(ImportedGatewayDiagnostic::DefinitionInvalid);
            continue;
        }
        let Some(adapter) = config
            .providers
            .registry()
            .imported_adapter(&definition.adapter_kind)
        else {
            continue;
        };
        if adapter.development_only()
            && (config.deployment.environment == "production"
                || !config.deployment.enable_fake_service)
        {
            continue;
        }
        let Some(contract) = contracts.get(&definition.service) else {
            unavailable(ImportedGatewayDiagnostic::CredentialContractUnavailable);
            continue;
        };
        let transport = if definition.transport_auth {
            match record
                .slot_versions
                .get(&ImportedCredentialPurpose::Transport)
            {
                Some(version) => Some(
                    inputs
                        .transport(
                            &definition.service,
                            version,
                            ring.ok_or_else(|| {
                                CatalogBuildError::invalid(
                                    "encryption_key_missing",
                                    "import encryption unavailable",
                                )
                                .for_service(&definition.service)
                            })?,
                            contract
                                .requirement(ImportedCredentialPurpose::Transport)
                                .ok_or_else(|| {
                                    CatalogBuildError::invalid(
                                        "transport_contract",
                                        "import transport contract unavailable",
                                    )
                                    .for_service(&definition.service)
                                })?,
                        )
                        .map_err(|error| {
                            CatalogBuildError::transport(error).for_service(&definition.service)
                        })?,
                ),
                None => continue,
            }
        } else {
            None
        };
        if let Some(&(old, runtime)) = reusable.get(&definition.service)
            && old == record
            && let Some(executable) = runtime.imported_executable(&definition.service)
        {
            providers.insert(definition.service.clone(), executable);
            continue;
        }
        let actions = record
            .actions
            .iter()
            .filter(|action| {
                record.gateway_routes.is_some() || action.status == ImportedActionStatus::Enabled
            })
            .map(|action| action.definition.clone())
            .collect::<Vec<_>>();
        let clients = network.client_factory(ClientCaller::ImportAdapter {
            kind: adapter.kind(),
            service: record.definition.service.clone(),
        });
        let host = agent_access_provider::host::build_context(
            network.limits(),
            &clients,
            ProviderAttributionConfig::default(),
            None,
        );
        // Retained non-dispatchable plans still reserve their routes. Only
        // enabled actions may send a declared header under this configuration.
        if let Err(diagnostic) = record
            .actions
            .iter()
            .filter(|action| action.status == ImportedActionStatus::Enabled)
            .try_for_each(|action| {
                validate_gateway_request_headers(config, adapter, &action.definition)
            })
        {
            unavailable(diagnostic);
            continue;
        }
        if actions.iter().any(|action| {
            adapter.validate_action(action).is_err()
                || (adapter.gateway_kind().is_none()
                    && (adapter.scoped_mcp_name(action).is_err()
                        || adapter.result_schemas(action).is_err()))
        }) {
            unavailable(ImportedGatewayDiagnostic::ActionPlanInvalid);
            continue;
        }
        let provider = match adapter.build(
            definition,
            &actions,
            transport,
            &adapter_context(config, record),
            &host,
        ) {
            Ok(provider) => provider,
            Err(_) => {
                unavailable(ImportedGatewayDiagnostic::AdapterBuildRejected);
                continue;
            }
        };
        match compile_executable(config, record, provider) {
            Ok(executable) => {
                providers.insert(definition.service.clone(), executable);
            }
            Err(diagnostic) => unavailable(diagnostic),
        }
    }
    Ok(BuiltImportedProviders {
        providers,
        gateway_diagnostics,
    })
}

impl BrokerRuntime {
    fn imported_executable(&self, name: &str) -> Option<ImportedExecutable> {
        if let Some(gateway) = self.gateways.get(name) {
            return Some(ImportedExecutable::Gateway(gateway.clone()));
        }
        Some(ImportedExecutable::Invoke(
            match self.command_providers.get(name) {
                Some(command) => ImportedProvider::Command(command.clone()),
                None => ImportedProvider::Upstream(self.providers.get(name)?.clone()),
            },
        ))
    }

    /// The safe import-authentication projection offered by import
    /// administration; see [`import_authentication`].
    pub fn import_authentication(&self) -> serde_json::Value {
        import_authentication(&self.config)
    }

    /// Validate new or changed bindings. Retained unavailable bindings must not
    /// block administration of another credential mode on the same service.
    pub fn require_import_bindings(
        &self,
        definition: &ImportedServiceDefinition,
        previous: Option<&ImportedServiceDefinition>,
    ) -> Result<(), ManagedStoreError> {
        if definition.execution_bindings.iter().any(|binding| {
            binding.is_supported()
                && !previous.is_some_and(|old| old.execution_bindings.contains(binding))
                && !oauth_binding_allowed(&self.config, definition, binding)
        }) {
            return Err(ManagedStoreError::InputInvalid("import OAuth binding requires an approved adapter, registration, permission profile, and matching resource".into()));
        }
        Ok(())
    }

    /// Whether acceptance stores service metadata for `definition`: exactly
    /// for `command:<name>` endpoints.
    pub fn import_records_service_metadata(&self, definition: &ImportedServiceDefinition) -> bool {
        definition
            .endpoint()
            .is_ok_and(|endpoint| endpoint.form() == ImportEndpointForm::Command)
    }

    /// Whether `definition` declares no execution credential, so enabling
    /// it needs no provisioned credential.
    pub fn import_credential_free(&self, definition: &ImportedServiceDefinition) -> bool {
        credential_free(definition)
            && self
                .config
                .providers
                .registry()
                .imported_adapter(&definition.adapter_kind)
                .is_some_and(|adapter| {
                    adapter.supports_credential_free_execution()
                        && adapter.validate_definition(definition).is_ok()
                })
    }

    pub fn import_binding_available(
        &self,
        definition: &ImportedServiceDefinition,
        binding: &ImportedCredentialBinding,
    ) -> bool {
        binding.is_supported() && oauth_binding_allowed(&self.config, definition, binding)
    }

    pub fn require_import_destination(
        &self,
        definition: &ImportedServiceDefinition,
    ) -> Result<(), ManagedStoreError> {
        definition
            .validate()
            .map_err(ManagedStoreError::InputInvalid)?;
        let adapter = self
            .config
            .providers
            .registry()
            .imported_adapter(&definition.adapter_kind)
            .ok_or_else(|| {
                ManagedStoreError::InputInvalid(
                    "import adapter is not linked in this broker".into(),
                )
            })?;
        if definition
            .endpoint()
            .map_err(ManagedStoreError::InputInvalid)?
            .form()
            != adapter.endpoint_form()
        {
            return Err(ManagedStoreError::InputInvalid(
                "import endpoint form does not match the import kind".into(),
            ));
        }
        adapter
            .validate_definition(definition)
            .map_err(ManagedStoreError::InputInvalid)?;
        if adapter.development_only()
            && (self.config.deployment.environment == "production"
                || !self.config.deployment.enable_fake_service)
        {
            return Err(ManagedStoreError::InputInvalid(
                "development import adapter is not permitted".into(),
            ));
        }
        if !destination_allowed(&self.config, definition) {
            return Err(ManagedStoreError::InputInvalid(
                "import destination is disabled by operator policy".into(),
            ));
        }
        Ok(())
    }

    /// Compile the changed service outside the DB transaction. Existing providers
    /// remain shared. An explicit transport override is used for slot rotation or
    /// deletion so no old secret can be paired with the newly published version.
    /// A replacement is the token plaintext the store will write; its digest
    /// binds the store's write proof, and the adapter receives it only as an
    /// opaque credential.
    pub async fn prepare_imported_service_change(
        &self,
        record: &ImportedServiceRecord,
        transport_override: Option<Option<String>>,
    ) -> Result<PreparedImportedProviders, ManagedStoreError> {
        // Gateway builders consume exact durable action revisions. Predict only
        // the store's documented change rule and verify the committed parity.
        let mut normalized = record.clone();
        if record.gateway_routes.is_some() {
            let previous = self.imported_catalog.service(&record.definition.service);
            for action in &mut normalized.actions {
                let old = previous.and_then(|old| {
                    old.actions
                        .iter()
                        .find(|old| old.definition.action == action.definition.action)
                });
                action.version = old
                    .map_or(Some(1), |old| {
                        old.version.checked_add(u64::from(
                            old.definition != action.definition || old.status != action.status,
                        ))
                    })
                    .ok_or_else(preparation_mismatch)?;
                action.definition_hash = format!(
                    "{:x}",
                    Sha256::digest(
                        serde_json::to_vec(&action.definition)
                            .map_err(|_| preparation_mismatch())?
                    )
                );
            }
            normalized
                .actions
                .sort_by(|left, right| left.definition.action.cmp(&right.definition.action));
        }
        let record = &normalized;
        let mut providers = self
            .imported_catalog
            .services
            .iter()
            .filter_map(|old| {
                let name = &old.definition.service;
                let provider = self.imported_executable(name)?;
                Some((name.clone(), provider))
            })
            .collect::<BTreeMap<_, _>>();
        let definition = &record.definition;
        providers.remove(&definition.service);
        let transport_provenance = match &transport_override {
            None => PreparedTransport::Existing(
                record
                    .slot_versions
                    .get(&ImportedCredentialPurpose::Transport)
                    .cloned(),
            ),
            Some(None) => PreparedTransport::Deleted,
            Some(Some(token)) => {
                PreparedTransport::ReplacementPending(Sha256::digest(token.as_bytes()).into())
            }
        };
        let mut contracts = (*self.imported_credential_contracts).clone();
        match credential_contract(&self.config, record) {
            Ok(contract) => {
                contracts.insert(definition.service.clone(), contract);
            }
            Err(_) => {
                contracts.remove(&definition.service);
            }
        }
        let mut prepared = PreparedImportedProviders {
            base_catalog: self.imported_catalog.clone(),
            providers,
            service: definition.service.clone(),
            definition: definition.clone(),
            status: record.status,
            enabled_actions: enabled_definitions(record),
            accepted_metadata: record.accepted_metadata.clone(),
            document: record.document.clone(),
            gateway_routes: record.gateway_routes.clone(),
            gateway_actions: record
                .gateway_routes
                .as_ref()
                .map(|_| record.actions.clone()),
            transport: transport_provenance,
            credential_contracts: contracts,
        };
        if record.status != ImportedServiceStatus::Enabled
            || !destination_allowed(&self.config, definition)
        {
            return Ok(prepared);
        }
        self.require_import_destination(definition)?;
        let contract = prepared
            .credential_contracts
            .get(&definition.service)
            .ok_or(ManagedStoreError::CredentialNotFound)?;
        let transport = if definition.transport_auth {
            match transport_override {
                Some(value) => value
                    .map(|token| {
                        contract
                            .requirement(ImportedCredentialPurpose::Transport)
                            .ok_or(ManagedStoreError::CredentialNotFound)?
                            .plaintext(&token, None)?;
                        Ok::<_, ManagedStoreError>(agent_access_provider::host::bearer_credential(
                            token,
                        ))
                    })
                    .transpose()?,
                None => match record
                    .slot_versions
                    .get(&ImportedCredentialPurpose::Transport)
                {
                    Some(version) => Some(
                        self.managed_store
                            .as_ref()
                            .ok_or(ManagedStoreError::Unavailable(
                                "import storage or encryption unavailable".into(),
                            ))?
                            .resolve_imported_secret(
                                &definition.service,
                                ImportedCredentialPurpose::Transport,
                                version,
                                self.credential_key_ring.as_ref().ok_or(
                                    ManagedStoreError::Unavailable(
                                        "import storage or encryption unavailable".into(),
                                    ),
                                )?,
                                contract
                                    .requirement(ImportedCredentialPurpose::Transport)
                                    .ok_or(ManagedStoreError::CredentialNotFound)?,
                            )
                            .await?,
                    ),
                    None => None,
                },
            }
        } else {
            None
        };
        if definition.transport_auth && transport.is_none() {
            return Ok(prepared);
        }
        let adapter = self
            .config
            .providers
            .registry()
            .imported_adapter(&definition.adapter_kind)
            .ok_or_else(|| {
                ManagedStoreError::InputInvalid("import adapter is not linked".into())
            })?;
        let actions = record
            .actions
            .iter()
            .filter(|action| {
                record.gateway_routes.is_some() || action.status == ImportedActionStatus::Enabled
            })
            .map(|action| action.definition.clone())
            .collect::<Vec<_>>();
        for action in record
            .actions
            .iter()
            .filter(|action| action.status == ImportedActionStatus::Enabled)
        {
            validate_gateway_request_headers(&self.config, adapter, &action.definition).map_err(
                |diagnostic| {
                    diagnostic.warn(&definition.service);
                    ManagedStoreError::InputInvalid(diagnostic.message().into())
                },
            )?;
        }
        for action in &actions {
            adapter.validate_action(action).map_err(|error| {
                if adapter.gateway_kind().is_some() {
                    let diagnostic = ImportedGatewayDiagnostic::ActionPlanInvalid;
                    diagnostic.warn(&definition.service);
                    ManagedStoreError::InputInvalid(diagnostic.message().into())
                } else {
                    ManagedStoreError::InputInvalid(error)
                }
            })?;
            if adapter.gateway_kind().is_none() {
                adapter
                    .scoped_mcp_name(action)
                    .map_err(ManagedStoreError::InputInvalid)?;
                adapter
                    .result_schemas(action)
                    .map_err(ManagedStoreError::InputInvalid)?;
            }
        }
        let clients = self.network.client_factory(ClientCaller::ImportAdapter {
            kind: adapter.kind(),
            service: record.definition.service.clone(),
        });
        let host = agent_access_provider::host::build_context(
            self.network.limits(),
            &clients,
            ProviderAttributionConfig::default(),
            None,
        );
        let provider = adapter
            .build(
                definition,
                &actions,
                transport,
                &adapter_context(&self.config, record),
                &host,
            )
            .map_err(|_| ImportedGatewayDiagnostic::AdapterBuildRejected)
            .and_then(|provider| compile_executable(&self.config, record, provider))
            .map_err(|diagnostic| {
                if adapter.gateway_kind().is_some() || record.gateway_routes.is_some() {
                    diagnostic.warn(&definition.service);
                    ManagedStoreError::InputInvalid(diagnostic.message().into())
                } else {
                    ManagedStoreError::InputInvalid(
                        "imported provider could not be prepared".into(),
                    )
                }
            })?;
        prepared
            .providers
            .insert(definition.service.clone(), provider);
        Ok(prepared)
    }

    pub(super) async fn resolve_imported_execution_credential(
        &self,
        service: &str,
        mode: &str,
        identity: &IdentityContext,
    ) -> Result<ExecutionCredential, ProviderError> {
        let record = self
            .imported_catalog
            .service(service)
            .ok_or_else(import_credential_unavailable)?;
        if mode != "service" || !self.imported_mode_available(service, mode) {
            return Err(import_credential_unavailable());
        }
        self.imported_service_credential(record, identity)
            .await
            .ok_or_else(import_credential_unavailable)?
            .map_err(provider_error_from_managed_store)
    }

    /// Discovery and invocation use the same declared service slot. The
    /// transport credential belongs to the compiled provider and cannot
    /// substitute for an absent execution credential.
    pub(super) async fn imported_service_credential(
        &self,
        record: &ImportedServiceRecord,
        identity: &IdentityContext,
    ) -> Option<Result<ExecutionCredential, ManagedStoreError>> {
        let service = &record.definition.service;
        let store = self.managed_store.as_ref()?;
        let ring = self.credential_key_ring.as_ref()?;
        record
            .slot_versions
            .get(&ImportedCredentialPurpose::Execution)?;
        let requirement = self
            .imported_credential_contracts
            .get(service)?
            .requirement(ImportedCredentialPurpose::Execution)?;
        Some(
            self.select_request_credential(
                service,
                identity,
                store.resolve_imported_agent_slot(&identity.principal, record, ring, requirement),
            )
            .await,
        )
    }
}
fn import_credential_unavailable() -> ProviderError {
    ProviderError::deny(
        ReasonCode::CredentialNotProvisioned,
        "imported execution credential is unavailable",
    )
}

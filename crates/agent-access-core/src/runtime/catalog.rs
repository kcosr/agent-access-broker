//! Assemble the complete managed graph from a closed repeatable-read snapshot.
//! Activation and observed changes validate the same graph, including retained
//! imports. Only activation constructs deployment-owned components.
use super::*;
use crate::managed_store::CatalogInputs;

/// Only deterministic validation of the checked graph may count toward
/// rejecting it. Preserve operational errors until the observer can retry.
#[derive(Debug)]
pub(crate) enum CatalogBuildError {
    Invalid(Box<CatalogRejection>),
    Failed(ManagedStoreError),
}

/// Keep detailed activation diagnostics private. The running owner can
/// report only a fixed reason and a previously validated service ID.
#[derive(Debug)]
pub(crate) struct CatalogRejection {
    error: RuntimeError,
    pub(crate) reason: &'static str,
    pub(crate) service: Option<String>,
}

impl CatalogBuildError {
    fn rejected(reason: &'static str, error: RuntimeError) -> Self {
        Self::Invalid(Box::new(CatalogRejection {
            error,
            reason,
            service: None,
        }))
    }

    pub(super) fn invalid(reason: &'static str, message: impl Into<String>) -> Self {
        Self::rejected(
            reason,
            RuntimeError::ManagedStore {
                message: message.into(),
            },
        )
    }

    pub(crate) fn for_service(mut self, service: &str) -> Self {
        if let Self::Invalid(info) = &mut self
            && agent_access_provider::is_service_name(service)
        {
            info.service = Some(service.to_owned());
        }
        self
    }

    /// This classification is specific to offline resolution of a slot
    /// against the same catalog and the deployment's frozen key ring.
    pub(crate) fn transport(error: ManagedStoreError) -> Self {
        match error {
            ManagedStoreError::CredentialDecryptFailed
            | ManagedStoreError::CredentialInvalid(_)
            | ManagedStoreError::CredentialNotFound
            | ManagedStoreError::EncryptionKeyMissing(_)
            | ManagedStoreError::EncryptionKeyInvalid(_)
            | ManagedStoreError::VersionConflict
            | ManagedStoreError::InputInvalid(_)
            | ManagedStoreError::SchemaInvalid(_) => Self::rejected(
                error.reason_code().as_str(),
                runtime_managed_store_error(error),
            ),
            error => Self::Failed(error),
        }
    }
}

// Activation reports the original diagnostic and never retries here.
impl From<CatalogBuildError> for RuntimeError {
    fn from(error: CatalogBuildError) -> Self {
        match error {
            CatalogBuildError::Invalid(info) => info.error,
            CatalogBuildError::Failed(error) => runtime_managed_store_error(error),
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum Source<'a> {
    Activation(Option<&'a BrokerRuntime>),
    Refresh(&'a BrokerRuntime, &'a dyn Fn() -> bool),
}

impl<'a> Source<'a> {
    pub(super) fn previous(self) -> Option<&'a BrokerRuntime> {
        match self {
            Self::Activation(previous) => previous,
            Self::Refresh(runtime, _) => Some(runtime),
        }
    }

    pub(super) fn check(self) -> Result<(), CatalogBuildError> {
        if let Self::Refresh(_, cancelled) = self
            && cancelled()
        {
            return Err(CatalogBuildError::Failed(ManagedStoreError::StaleOwner));
        }
        Ok(())
    }
}

pub(super) struct Assembly {
    pub(super) resource_types: EffectiveResourceTypes,
    pub(super) imported_credential_contracts: imports::ImportedCredentialContracts,
    pub(super) imported_catalog: crate::ImportedCatalog,
    pub(super) services: BTreeMap<String, Arc<ServiceDescriptor>>,
    pub(super) providers: BTreeMap<String, Arc<dyn Provider>>,
    pub(super) command_providers: BTreeMap<String, Arc<dyn crate::imports::CommandProvider>>,
    pub(super) imported_gateways: BTreeMap<String, Arc<dyn agent_access_provider::GatewayProtocol>>,
    pub(super) imported_gateway_diagnostics: BTreeMap<String, imports::ImportedGatewayDiagnostic>,
    pub(super) serving: Arc<serving::ServingCatalog>,
    pub(super) policy_snapshot: Arc<ArcSwap<PolicySnapshot>>,
}

pub(super) fn assemble(
    config: &mut BrokerConfig,
    provider_map: BTreeMap<String, ServiceProvider>,
    inputs: CatalogInputs,
    policy: Option<(crate::ManagedPolicyState, ManagedPolicySubjectCatalog)>,
    ring: Option<&CredentialKeyRing>,
    network: &HostNetwork,
    source: Source<'_>,
) -> Result<Assembly, CatalogBuildError> {
    source.check()?;
    let imported_catalog = &inputs.catalog;
    let previous = source.previous();
    // Stored imported types join the registry before anything validates
    // the stored resources and descriptors that use them.
    let resource_types = EffectiveResourceTypes::composition(config.providers.registry())
        .with_imported(
            imported_catalog,
            previous.map(|previous| &*previous.resource_types),
        )
        .map_err(|error| CatalogBuildError::invalid("resource_types", error))?;
    let imported_credential_contracts =
        imports::resolve_credential_contracts(config, imported_catalog);
    let mut services = build_service_descriptors(config, &provider_map, &resource_types)
        .map_err(|error| CatalogBuildError::rejected("descriptors", error))?;
    // An observed refresh keeps the deployment inputs fixed. Each import
    // resolves only its own declared types, including retained declarations.
    // Check the complete registry above and collisions below before reusing
    // a descriptor. File activation always rebuilds the descriptors.
    let prior = match source {
        Source::Activation(_) => BTreeMap::new(),
        Source::Refresh(runtime, _) => runtime
            .imported_catalog
            .services
            .iter()
            .map(|record| (&record.definition.service, (record, runtime)))
            .collect(),
    };
    for record in &imported_catalog.services {
        source.check()?;
        let name = &record.definition.service;
        if let Some(owner) = imported_service_collision(config, &services, name) {
            return Err(CatalogBuildError::invalid(
                "service_collision",
                format!("retained imported service {name} collides with {owner}"),
            )
            .for_service(name));
        }
        if let Some(&(old, runtime)) = prior.get(name)
            && old == record
            && imports::same_action_number_signs(old, record)
            && runtime.imported_credential_contracts.get(name)
                == imported_credential_contracts.get(name)
            && let Some(descriptor) = runtime.services.get(name)
        {
            services.insert(name.clone(), descriptor.clone());
            continue;
        }
        let descriptor = imports::descriptor_with_contract(
            record,
            config,
            resource_types.registry(),
            imported_credential_contracts.get(name),
        );
        // Retained metadata survives an adapter becoming unavailable. The
        // provider builder fails that service closed on semantic validation.
        services.insert(name.clone(), Arc::new(descriptor));
    }
    let mut invocation_limit_errors = Vec::new();
    crate::invocation_limits::validate_invocation_limit_service_references(
        config,
        &services,
        &mut invocation_limit_errors,
    );
    crate::finish_validation(invocation_limit_errors)
        .map_err(|error| CatalogBuildError::rejected("invocation_limits", error.into()))?;

    let imports::BuiltImportedProviders {
        providers: imported_providers,
        gateway_diagnostics: imported_gateway_diagnostics,
    } = imports::build_providers(
        config,
        &inputs,
        &imported_credential_contracts,
        &services,
        source,
        ring,
        network,
    )?;
    let mut providers: BTreeMap<_, _> = provider_map
        .into_iter()
        .map(|(name, provider)| (name, provider.provider))
        .collect();
    let mut command_providers = BTreeMap::new();
    let mut imported_gateways = BTreeMap::new();
    for (service, executable) in imported_providers {
        if let Some(command) = executable.command() {
            command_providers.insert(service.clone(), command.clone());
        }
        if let Some(gateway) = executable.gateway() {
            imported_gateways.insert(service.clone(), gateway.clone());
        }
        if let Some(provider) = executable.provider() {
            providers.insert(service, provider);
        }
    }
    imports::effective_credentials_with_contracts(
        config,
        imported_catalog,
        &imported_credential_contracts,
    );
    // Imports add connections offline validation cannot see. The
    // published connections hold their implicit types.
    let connection_errors = crate::connections::resolve_effective_connections(
        &mut config.credentials,
        &services,
        &config.gateways,
        &config.oauth,
        config.providers.registry(),
    );
    if !connection_errors.is_empty() {
        return Err(CatalogBuildError::rejected(
            "connections",
            RuntimeError::Config(ConfigError::Invalid {
                errors: connection_errors,
            }),
        ));
    }

    source.check()?;
    let retention = imports::retention_config_with_contracts(
        config,
        imported_catalog,
        &imported_credential_contracts,
    );
    let policy_snapshot = if config.policy.authority == "toml" {
        PolicySnapshot::from_config(&retention, 0)
    } else {
        let (state, subjects) = policy.ok_or_else(|| {
            CatalogBuildError::invalid(
                "policy_missing",
                "managed policy authority requires managed store",
            )
        })?;
        validated_policy_snapshot(
            &retention,
            &services,
            imported_catalog,
            resource_types.registry(),
            state,
            &subjects,
        )
        .map_err(|error| CatalogBuildError::rejected("policy_validation", error))?
    };
    source.check()?;
    let serving = Arc::new(serving::ServingCatalog::new(
        config,
        &resource_types,
        &services,
        imported_catalog,
        source,
        |name| {
            providers.contains_key(name)
                || imported_gateways.contains_key(name)
                || config.gateways.contains_key(name)
        },
    )?);
    source.check()?;
    Ok(Assembly {
        serving,
        resource_types,
        imported_credential_contracts,
        imported_catalog: inputs.catalog,
        services,
        providers,
        command_providers,
        imported_gateways,
        imported_gateway_diagnostics,
        policy_snapshot: Arc::new(ArcSwap::from_pointee(policy_snapshot)),
    })
}

impl BrokerRuntime {
    /// Prepare an unpublished runtime on the blocking worker. Keep the
    /// deployment, sessions, network, process registry and caller binding.
    /// No shared dispatch flag may be retired until publication succeeds.
    pub(crate) fn prepare_catalog_refresh(
        &self,
        inputs: CatalogInputs,
        state: crate::ManagedPolicyState,
        subjects: ManagedPolicySubjectCatalog,
        cancelled: impl Fn() -> bool,
    ) -> Result<Self, CatalogBuildError> {
        let source = Source::Refresh(self, &cancelled);
        source.check()?;
        let mut config = (*self.config).clone();
        let imported = self
            .imported_catalog
            .services
            .iter()
            .map(|record| &record.definition.service)
            .collect::<BTreeSet<_>>();
        let native = self
            .providers
            .iter()
            .filter(|(name, _)| !imported.contains(name))
            .map(|(name, provider)| {
                (
                    name.clone(),
                    ServiceProvider::new((*self.services[name]).clone(), provider.clone()),
                )
            })
            .collect();
        let assembly = assemble(
            &mut config,
            native,
            inputs,
            Some((state, subjects)),
            self.credential_key_ring(),
            &self.network,
            source,
        )?;
        let mut gateways = (*self.gateways).clone();
        gateways.retain(|name, _| config.gateways.contains_key(name));
        gateways.extend(assembly.imported_gateways);
        let mut gateway_configs = config.gateways.clone();
        gateway_configs.extend(imports::managed_gateway_configs(
            &config,
            &assembly.imported_catalog,
        ));
        let mut next = self.clone();
        next.services = Arc::new(assembly.services);
        next.providers = Arc::new(assembly.providers);
        next.command_providers = Arc::new(assembly.command_providers);
        next.gateways = Arc::new(gateways);
        next.gateway_configs = Arc::new(gateway_configs);
        next.invocation_limits = Arc::new(crate::ConfiguredInvocationLimits::from_config(&config));
        next.effective_credentials = Arc::new(config.credentials);
        next.resource_types = Arc::new(assembly.resource_types);
        next.imported_catalog = Arc::new(assembly.imported_catalog);
        next.imported_credential_contracts = Arc::new(assembly.imported_credential_contracts);
        next.imported_gateway_diagnostics = Arc::new(assembly.imported_gateway_diagnostics);
        next.serving = assembly.serving;
        next.policy_snapshot = assembly.policy_snapshot;
        next.finish_catalog(Some(self))
            .map_err(|error| CatalogBuildError::rejected("catalog_budget", error))?;
        source.check()?;
        Ok(next)
    }

    pub(super) fn finish_catalog(&mut self, previous: Option<&Self>) -> Result<(), RuntimeError> {
        self.initialize_import_dispatch(previous);
        self.check_import_catalog_budgets()
            .map_err(runtime_managed_store_error)
    }
}

//! An import proposal is scoped to one immutable configuration and catalog.
//! The SQL owner rechecks the complete inputs to this work before publishing.
//! In particular this preparation makes no decisions about live policy.
use super::*;

fn declarations(record: &ImportedServiceRecord) -> &[ImportedResourceTypeDeclaration] {
    record
        .accepted_metadata
        .as_ref()
        .map(|m| m.resource_types.as_slice())
        .unwrap_or_default()
}

impl BrokerRuntime {
    fn proposed_types(
        &self,
        record: &ImportedServiceRecord,
    ) -> Result<Arc<EffectiveResourceTypes>, ManagedStoreError> {
        let service = &record.definition.service;
        if self
            .imported_catalog
            .service(service)
            .map(declarations)
            .unwrap_or_default()
            == declarations(record)
        {
            return Ok(self.resource_types.clone());
        }
        let mut candidate = (*self.imported_catalog).clone();
        candidate
            .services
            .retain(|r| &r.definition.service != service);
        candidate.services.push(record.clone());
        candidate
            .services
            .sort_by(|l, r| l.definition.service.cmp(&r.definition.service));
        self.imported_resource_types(&candidate).map(Arc::new)
    }

    pub(super) fn prepare_import_publication(
        &self,
        compiled: CompiledImport,
    ) -> Result<PreparedImportedProviders, ManagedStoreError> {
        let record = &compiled.record;
        let service = &record.definition.service;
        let types = self.proposed_types(record)?;
        let contract = compiled.credential_contracts.get(service);
        let provider = compiled.providers.get(service);
        // The descriptor builder consumes the service definition, approved
        // metadata, credential contract and action definitions. Transport
        // evidence and execution versions are still checked separately.
        let prior = self
            .imported_catalog
            .service(service)
            .filter(|old| {
                let mut definition = old.definition.clone();
                definition.invocation_limit = record.definition.invocation_limit.clone();
                definition
                    .display_name
                    .clone_from(&record.definition.display_name);
                definition == record.definition
                    && old.accepted_metadata == record.accepted_metadata
                    && old.gateway_routes == record.gateway_routes
                    && self.imported_credential_contracts.get(service) == contract
                    && same_actions(old, record)
            })
            .and_then(|_| self.services.get(service));
        let descriptor = if let Some(old) = prior {
            let mut descriptor = old.clone();
            if old.display_name != record.definition.display_name {
                Arc::make_mut(&mut descriptor)
                    .display_name
                    .clone_from(&record.definition.display_name);
            }
            descriptor
        } else {
            Arc::new(descriptor_with_contract(
                record,
                &self.config,
                types.registry(),
                contract,
            ))
        };
        // Definition validation checks the label and rate. The provider
        // descriptor checks only the service identity and execution fields.
        if provider.is_some() && (prior.is_none() || !self.imported_executable_available(service)) {
            descriptor
                .validate()
                .map_err(|errors| ManagedStoreError::InputInvalid(errors.join("; ")))?;
        }
        let serving = serving::ServingCatalog::changed(
            self,
            &types,
            &descriptor,
            record,
            provider.is_some(),
        )?;
        Ok(PreparedImportedProviders {
            compiled,
            descriptor,
            types,
            serving,
        })
    }
}

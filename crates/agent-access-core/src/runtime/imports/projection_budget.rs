//! Render the expensive schemas on a blocking worker before an import writer
//! opens its exclusive transaction. Only the exact checked inputs can publish.
use super::*;

pub(super) struct CheckedProjection {
    catalog: Box<crate::ApiCatalog>,
    max_bytes: usize,
}

impl CheckedProjection {
    pub(super) fn verify(self, runtime: &BrokerRuntime) -> Result<(), ManagedStoreError> {
        if self.max_bytes != runtime.config.mcp.max_catalog_bytes
            || *self.catalog != runtime.budget_inputs()
        {
            return Err(preparation_mismatch());
        }
        Ok(())
    }
}

impl BrokerRuntime {
    pub(super) async fn prepare_projection(
        &self,
        record: &ImportedServiceRecord,
        compiled: CompiledImport,
    ) -> Result<PreparedImportedProviders, ManagedStoreError> {
        let base = self.clone();
        let record = record.clone();
        tokio::task::spawn_blocking(move || {
            let catalog = base.proposed_budget_inputs(record, &compiled)?;
            let max_bytes = base.config.mcp.max_catalog_bytes;
            check(&catalog, max_bytes)?;
            Ok(PreparedImportedProviders {
                compiled,
                projection: CheckedProjection {
                    catalog: Box::new(catalog),
                    max_bytes,
                },
            })
        })
        .await
        .map_err(|_| ManagedStoreError::Unavailable("catalog projection worker failed".into()))?
    }

    /// A single-service edit can change the registry and this descriptor.
    /// The transaction still validates record and executable identity, the
    /// credentials, grants and actual projection of the returned rows.
    fn proposed_budget_inputs(
        &self,
        record: ImportedServiceRecord,
        compiled: &CompiledImport,
    ) -> Result<crate::ApiCatalog, ManagedStoreError> {
        let mut imports = (*self.imported_catalog).clone();
        let name = &compiled.service;
        imports
            .services
            .retain(|old| old.definition.service != *name);
        imports.services.push(record);
        imports
            .services
            .sort_by(|a, b| a.definition.service.cmp(&b.definition.service));
        let types = self.imported_resource_types(&imports)?;
        let mut inputs = self.budget_inputs();
        inputs.resource_types = types.metadata();
        inputs.services.retain(|service| service.service != *name);
        if compiled.providers.contains_key(name) {
            let edited = imports.service(name).ok_or_else(preparation_mismatch)?;
            let mut descriptor = descriptor_with_contract(
                edited,
                &self.config,
                types.registry(),
                compiled.credential_contracts.get(name),
            );
            let enabled = compiled
                .enabled_actions
                .iter()
                .map(|action| action.action.as_str())
                .collect::<BTreeSet<_>>();
            descriptor
                .actions
                .retain(|action| enabled.contains(action.action.as_str()));
            if descriptor.surface == ServiceSurface::Invoke && !descriptor.actions.is_empty() {
                let ready = crate::mcp::evaluate_scoped_mcp_readiness(
                    &descriptor,
                    self.config.mcp.max_catalog_bytes,
                )
                .ready;
                if let Some(service) = api_service_spec(&descriptor, ready) {
                    inputs.services.push(service);
                    inputs.services.sort_by(|a, b| a.service.cmp(&b.service));
                }
            }
        }
        canonicalize(&mut inputs);
        Ok(inputs)
    }

    pub(super) fn budget_inputs(&self) -> crate::ApiCatalog {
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
        canonicalize(&mut catalog);
        catalog
    }
}

// The API accepts any action order. PostgreSQL reads the actions in name
// order. Use a deterministic order on both sides of the budget check.
fn canonicalize(catalog: &mut crate::ApiCatalog) {
    for service in &mut catalog.services {
        service.actions.sort_by(|a, b| a.action.cmp(&b.action));
    }
}

pub(super) fn check(
    catalog: &crate::ApiCatalog,
    max_bytes: usize,
) -> Result<(), ManagedStoreError> {
    // Publication bounds the schema-bearing projection of both transports,
    // independently of any connection's output-schema selection.
    for mode in [
        crate::mcp::ProjectionMode::Http,
        crate::mcp::ProjectionMode::Stdio,
    ] {
        crate::mcp::project_catalog_bounded(
            catalog,
            mode,
            crate::mcp::OutputSchemas::On,
            max_bytes,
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
    let openapi =
        crate::openapi_from_catalog(catalog, crate::RenderAuthMode::Omit, &[], "broker_session");
    let send = crate::send_schema_from_catalog(&catalog);
    for value in [
        serde_json::to_value(catalog)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn projection_must_fit_and_match_the_publication_exactly() {
        let runtime = BrokerRuntime::new(crate::runtime::tests::base_fake_config())
            .await
            .unwrap();
        let inputs = runtime.budget_inputs();
        let max_bytes = runtime.config.mcp.max_catalog_bytes;
        check(&inputs, max_bytes).unwrap();
        assert!(check(&inputs, 1).is_err());
        let checked = || CheckedProjection {
            catalog: Box::new(inputs.clone()),
            max_bytes,
        };
        checked().verify(&runtime).unwrap();
        let mut changed = checked();
        changed.catalog.services[0].display_name.push('!');
        assert!(changed.verify(&runtime).is_err());
        let mut changed = checked();
        changed.max_bytes += 1;
        assert!(changed.verify(&runtime).is_err());
    }
}

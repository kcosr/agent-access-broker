//! Configuration-scoped, caller-independent encodings. No permissions, live
//! credential evidence or provider handles belong in these values. Select the
//! caller's view on the same runtime before looking up any bytes.
use super::*;
use crate::{
    ActionJson, ApiServiceSelection, PreparedApiAction, PreparedApiRoutes, PreparedApiService, mcp,
};
use serde_json::value::{RawValue, to_raw_value};

mod detail;
pub use detail::PreparedActionDetail;

struct Capability {
    raw: Arc<ActionJson>,
    escaped: usize,
    digest: [u8; 32],
}

struct Invoke {
    api: PreparedApiAction,
    detail: Option<detail::Detail>,
}

struct Action {
    capability: Arc<Capability>,
    invoke: Option<(Arc<Invoke>, mcp::PreparedAction)>,
}

impl Action {
    fn new(descriptor: &ServiceDescriptor, action: &ActionDescriptor, http: bool) -> Self {
        let capability = action.capabilities();
        let raw = to_raw_value(&capability).expect("serializable action capabilities");
        let mut input = None;
        let invoke = if descriptor.surface == ServiceSurface::Invoke {
            crate::api_action_spec(&descriptor.service, action).map(|mut spec| {
                mcp::apply_action_output_content_preference(
                    &mut spec,
                    descriptor.preferred_output_content_format,
                );
                let tool = mcp::PreparedAction::new(
                    &descriptor.service,
                    &descriptor.display_name,
                    &spec,
                    http,
                );
                // MCP can relocate local references. Share its allocation
                // when identical, otherwise catalog and capabilities can
                // still share the unmodified input.
                let original = to_raw_value(&spec.input_schema).expect("serializable input schema");
                let schema = tool
                    .encoded_inputs()
                    .filter(|mcp| mcp.get() == original.get())
                    .cloned()
                    .unwrap_or_else(|| original.into());
                let api = PreparedApiAction::prepare(&descriptor.service, &spec, &schema);
                let detail =
                    http.then(|| detail::Detail::new(api.catalog_json(), &spec, &capability));
                input = Some(schema);
                (Arc::new(Invoke { api, detail }), tool)
            })
        } else {
            None
        };
        let encoded = Capability {
            digest: Sha256::digest(raw.get().as_bytes()).into(),
            escaped: detail::escaped_len(raw.get()),
            raw: Arc::new(match input {
                Some(schema) => ActionJson::share(raw, &schema),
                None => ActionJson::whole(raw),
            }),
        };
        Self {
            capability: Arc::new(encoded),
            invoke,
        }
    }

    fn relabel(&self, label: &str) -> Self {
        Self {
            capability: self.capability.clone(),
            invoke: self
                .invoke
                .as_ref()
                .map(|(api, tool)| (api.clone(), tool.relabel(label))),
        }
    }
}

struct Service {
    api: PreparedApiService,
    helpers: mcp::PreparedHelpers,
    readiness: mcp::ScopedMcpReadiness,
    actions: BTreeMap<String, Arc<Action>>,
}

/// After structural equality, check the one distinction JSON number
/// equality erases. A negative zero occupies one extra byte on the wire.
pub(super) fn same_zero_signs(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(a), Value::Number(b)) if a.is_f64() => {
            a.as_f64().map(f64::to_bits) == b.as_f64().map(f64::to_bits)
        }
        (Value::Array(a), Value::Array(b)) => a.iter().zip(b).all(|(a, b)| same_zero_signs(a, b)),
        (Value::Object(a), Value::Object(b)) => a
            .values()
            .zip(b.values())
            .all(|(a, b)| same_zero_signs(a, b)),
        _ => true,
    }
}

fn reusable_action(a: &ActionDescriptor, b: &ActionDescriptor) -> bool {
    std::ptr::eq(a, b)
        || (a == b
            && same_zero_signs(&a.input_schema, &b.input_schema)
            && a.documentation
                .iter()
                .zip(&b.documentation)
                .all(|(a, b)| same_zero_signs(a, b))
            && a.result_schemas
                .iter()
                .zip(&b.result_schemas)
                .all(|(a, b)| {
                    same_zero_signs(a.success(), b.success())
                        && a.error()
                            .zip(b.error())
                            .is_none_or(|(a, b)| same_zero_signs(a, b))
                }))
}

impl Service {
    fn prepare(
        config: &BrokerConfig,
        descriptor: &ServiceDescriptor,
        available: bool,
        record: Option<&crate::ImportedServiceRecord>,
        previous: Option<(&ServiceDescriptor, &Self)>,
    ) -> Self {
        let service = &descriptor.service;
        let helpers = previous
            .map(|(_, old)| old.helpers.clone())
            .unwrap_or_else(|| {
                mcp::PreparedHelpers::new(
                    &mcp::McpView::Service(service.clone()),
                    config.mcp.enabled,
                )
            });
        let enabled = record.map(|record| {
            record
                .actions
                .iter()
                .filter(|a| {
                    available
                        && record.status == crate::ImportedServiceStatus::Enabled
                        && a.status == crate::ImportedActionStatus::Enabled
                })
                .map(|a| a.definition.action.as_str())
                .collect::<BTreeSet<_>>()
        });
        let mut actions = BTreeMap::new();
        let previous = previous.filter(|(old, _)| {
            old.service == *service
                && old.surface == descriptor.surface
                && old.preferred_output_content_format == descriptor.preferred_output_content_format
        });
        let prior = previous
            .into_iter()
            .flat_map(|(old, _)| &old.actions)
            .map(|a| (a.action.as_str(), a))
            .collect::<BTreeMap<_, _>>();
        for action in &descriptor.actions {
            if enabled
                .as_ref()
                .is_some_and(|names| !names.contains(action.action.as_str()))
            {
                continue;
            }
            let reusable = previous
                .filter(|_| {
                    prior
                        .get(action.action.as_str())
                        .is_some_and(|old| reusable_action(old, action))
                })
                .and_then(|(old, prepared)| {
                    Some((&old.display_name, prepared.actions.get(&action.action)?))
                });
            let prepared = match reusable {
                Some((label, old)) if label == &descriptor.display_name => old.clone(),
                Some((_, old)) => Arc::new(old.relabel(&descriptor.display_name)),
                None => Arc::new(Action::new(descriptor, action, config.mcp.enabled)),
            };
            actions.insert(action.action.clone(), prepared);
        }
        let readiness = if available {
            mcp::prepared_readiness(
                descriptor,
                &helpers,
                descriptor
                    .actions
                    .iter()
                    .filter_map(|action| Some(&actions.get(&action.action)?.invoke.as_ref()?.1)),
                config.mcp.max_catalog_bytes,
            )
        } else {
            mcp::ScopedMcpReadiness::unavailable()
        };
        Self {
            api: PreparedApiService::new(descriptor),
            helpers,
            readiness,
            actions,
        }
    }
}

#[derive(Clone)]
pub(super) struct ServingCatalog {
    routes: Arc<PreparedApiRoutes>,
    aggregate: mcp::PreparedHelpers,
    services: BTreeMap<String, Arc<Service>>,
}

type Descriptors = BTreeMap<String, Arc<ServiceDescriptor>>;

impl ServingCatalog {
    pub(super) fn new(
        config: &BrokerConfig,
        types: &EffectiveResourceTypes,
        services: &Descriptors,
        catalog: &crate::ImportedCatalog,
        source: catalog::Source<'_>,
        available: impl Fn(&str) -> bool,
    ) -> Result<Self, catalog::CatalogBuildError> {
        // A file reload still rebuilds the descriptors, permissions, routes
        // and readiness. Only matching action encodings can be reused.
        let previous = source
            .previous()
            .filter(|old| old.config.mcp.enabled == config.mcp.enabled);
        let services = services
            .iter()
            .map(|(name, descriptor)| {
                source.check()?;
                let prior = previous.and_then(|old| {
                    Some((
                        old.services.get(name)?.as_ref(),
                        old.serving.services.get(name)?.as_ref(),
                    ))
                });
                let value = Service::prepare(
                    config,
                    descriptor,
                    available(name),
                    catalog.service(name),
                    prior,
                );
                Ok((name.clone(), Arc::new(value)))
            })
            .collect::<Result<_, catalog::CatalogBuildError>>()?;
        source.check()?;
        Ok(Self {
            routes: Arc::new(PreparedApiRoutes::new(types.registry(), &types.metadata())),
            aggregate: mcp::PreparedHelpers::new(&mcp::McpView::Aggregate, config.mcp.enabled),
            services,
        })
    }

    /// Only one record can change during a local mutation. All other
    /// descriptors and their action order are checked again before commit.
    pub(super) fn changed(
        runtime: &BrokerRuntime,
        types: &Arc<EffectiveResourceTypes>,
        descriptor: &ServiceDescriptor,
        record: &crate::ImportedServiceRecord,
        available: bool,
    ) -> Result<Arc<Self>, ManagedStoreError> {
        let name = &descriptor.service;
        let mut next = (*runtime.serving).clone();
        if !Arc::ptr_eq(types, &runtime.resource_types) {
            next.routes = Arc::new(PreparedApiRoutes::new(types.registry(), &types.metadata()));
        }
        let previous = runtime
            .services
            .get(name)
            .zip(next.services.get(name))
            .map(|(d, s)| (d.as_ref(), s.as_ref()));
        let service = Service::prepare(
            &runtime.config,
            descriptor,
            available,
            Some(record),
            previous,
        );
        next.services.insert(name.clone(), Arc::new(service));
        next.check(
            &runtime.services,
            Some(descriptor),
            runtime.config.mcp.max_catalog_bytes,
        )?;
        Ok(Arc::new(next))
    }

    // Keep the synthetic admission documents independent of identity, routes
    // and host additions. Never charge a filtered user's grants here.
    fn check(
        &self,
        services: &Descriptors,
        changed: Option<&ServiceDescriptor>,
        limit: usize,
    ) -> Result<(), ManagedStoreError> {
        let mut tools = Vec::new();
        let mut selected = Vec::new();
        for (name, prepared) in &self.services {
            let descriptor = changed
                .filter(|d| &d.service == name)
                .or_else(|| services.get(name).map(Arc::as_ref))
                .ok_or(ManagedStoreError::VersionConflict)?;
            let mut actions = Vec::new();
            // This is descriptor order, including the store's action
            // order. Send-schema references include the projected index.
            for action in &descriptor.actions {
                if let Some((invoke, tool)) = prepared
                    .actions
                    .get(&action.action)
                    .and_then(|a| a.invoke.as_ref())
                {
                    actions.push(&invoke.api);
                    tools.push(tool);
                }
            }
            if !actions.is_empty() {
                selected.push(ApiServiceSelection {
                    service: &prepared.api,
                    actions,
                    scoped_mcp_ready: prepared.readiness.ready,
                    resource_scopes: descriptor.resource_scopes.iter().collect(),
                    availability: None,
                });
            }
        }
        mcp::check_prepared_catalog(&self.aggregate, tools.into_iter(), limit).map_err(
            |error| {
                ManagedStoreError::InputInvalid(if error.0 == "catalog exceeds work limit" {
                    "import would exceed the complete MCP catalog budget".into()
                } else {
                    format!("import catalog cannot be projected: {error}")
                })
            },
        )?;
        if self
            .routes
            .synthetic_lengths(&selected)
            .is_none_or(|lengths| lengths.into_iter().any(|size| size > 64 * 1024 * 1024))
        {
            return Err(ManagedStoreError::InputInvalid(
                "import would exceed a runtime projection budget".into(),
            ));
        }
        Ok(())
    }
}

impl BrokerRuntime {
    pub(super) fn check_import_catalog_budgets(&self) -> Result<(), ManagedStoreError> {
        if self.imported_catalog.services.is_empty() {
            return Ok(());
        }
        self.serving
            .check(&self.services, None, self.config.mcp.max_catalog_bytes)
    }
    fn prepared_action(&self, service: &str, action: &str) -> Option<&Action> {
        self.serving
            .services
            .get(service)?
            .actions
            .get(action)
            .map(Arc::as_ref)
    }
    pub fn prepared_capability(&self, service: &str, action: &str) -> Option<&Arc<ActionJson>> {
        Some(&self.prepared_action(service, action)?.capability.raw)
    }
    pub fn prepared_capability_digest(&self, service: &str, action: &str) -> Option<&[u8; 32]> {
        Some(&self.prepared_action(service, action)?.capability.digest)
    }
    pub fn prepared_capability_escaped_len(&self, service: &str, action: &str) -> Option<usize> {
        Some(self.prepared_action(service, action)?.capability.escaped)
    }
    pub fn prepared_api_action(&self, service: &str, action: &str) -> Option<&PreparedApiAction> {
        Some(
            &self
                .prepared_action(service, action)?
                .invoke
                .as_ref()?
                .0
                .api,
        )
    }
    pub fn prepared_action_detail(
        &self,
        service: &str,
        action: &str,
        keep_result_schemas: bool,
        preference: Option<OutputContentFormat>,
    ) -> Option<PreparedActionDetail<'_>> {
        let invoke = &self.prepared_action(service, action)?.invoke.as_ref()?.0;
        Some(invoke.detail.as_ref()?.select(
            invoke.api.catalog_json(),
            keep_result_schemas,
            preference,
        ))
    }
    pub fn prepared_api_service(&self, service: &str) -> Option<&PreparedApiService> {
        Some(&self.serving.services.get(service)?.api)
    }
    pub fn prepared_api_routes(&self) -> &PreparedApiRoutes {
        &self.serving.routes
    }
    pub fn prepared_mcp_helpers(&self, service: Option<&str>) -> Option<&mcp::PreparedHelpers> {
        match service {
            Some(name) => Some(&self.serving.services.get(name)?.helpers),
            None => Some(&self.serving.aggregate),
        }
    }
    pub fn prepared_mcp_action(&self, service: &str, action: &str) -> Option<&mcp::PreparedAction> {
        Some(&self.prepared_action(service, action)?.invoke.as_ref()?.1)
    }
    pub fn scoped_mcp_diagnostics(&self, service: &str) -> mcp::ScopedMcpReadiness {
        self.serving
            .services
            .get(service)
            .map(|s| s.readiness.clone())
            .unwrap_or_else(mcp::ScopedMcpReadiness::unavailable)
    }
    pub fn scoped_mcp_ready(&self, service: &str) -> bool {
        self.serving
            .services
            .get(service)
            .is_some_and(|s| s.readiness.ready)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn file_reload_reuses_unchanged_actions_and_rebuilds_for_http_mcp() {
        let mut config = super::super::tests::base_fake_config();
        let original = BrokerRuntime::new(config.clone()).await.unwrap();
        config.limits.max_concurrent_requests += 1;
        let inputs = super::super::RuntimeInputs::from_process(
            &config,
            false,
            None,
            config.local_socket.path.is_some(),
            None,
        )
        .unwrap();
        let reloaded = BrokerRuntime::new_for_reload(config.clone(), &original, &inputs)
            .await
            .unwrap();
        let cold = BrokerRuntime::new(config.clone()).await.unwrap();
        for (service, entries) in &reloaded.serving.services {
            for (name, entry) in &entries.actions {
                let previous = &original.serving.services[service].actions[name];
                let fresh = &cold.serving.services[service].actions[name];
                assert!(Arc::ptr_eq(previous, entry));
                assert_eq!(
                    entry.capability.raw.text(None),
                    fresh.capability.raw.text(None)
                );
                if let Some((invoke, _)) = &entry.invoke {
                    assert_eq!(
                        invoke.api.catalog_json().text(None),
                        fresh
                            .invoke
                            .as_ref()
                            .unwrap()
                            .0
                            .api
                            .catalog_json()
                            .text(None)
                    );
                }
            }
        }
        let previous = &reloaded.serving.services["fake"].actions["echo"];
        assert!(
            previous
                .invoke
                .as_ref()
                .unwrap()
                .1
                .encoded_inputs()
                .is_none()
        );
        // Exercise the catalog constructor separately from listener authentication.
        config.mcp.enabled = true;
        let enabled = ServingCatalog::new(
            &config,
            &reloaded.resource_types,
            &reloaded.services,
            &reloaded.imported_catalog,
            catalog::Source::Activation(Some(&reloaded)),
            |_| true,
        )
        .unwrap();
        let current = &enabled.services["fake"].actions["echo"];
        assert!(!Arc::ptr_eq(previous, current));
        assert!(
            current
                .invoke
                .as_ref()
                .unwrap()
                .1
                .encoded_inputs()
                .is_some()
        );
    }

    #[test]
    fn different_schema_bytes_require_new_encodings_even_for_signed_zero() {
        let action = ActionDescriptor::new(
            "inspect",
            "Inspect",
            json!({
                "type":"object", "properties":{"k":{"type":"number","examples":[-0.0_f64]}}
            }),
        );
        let mut changed = action.clone();
        assert!(reusable_action(&action, &changed));
        changed.input_schema["properties"]["k"]["examples"][0] = json!(0.0_f64);
        assert_eq!(action, changed);
        assert!(!reusable_action(&action, &changed));
        changed.input_schema["properties"]["k"]["examples"][0] = json!(1);
        assert!(!reusable_action(&action, &changed));
    }

    #[test]
    fn relocated_mcp_input_does_not_duplicate_the_original_in_discovery() {
        let mut action = ActionDescriptor::new(
            "inspect",
            "Inspect",
            json!({
                "type":"object",
                "$defs":{"item":{"type":"string","description":"data".repeat(1024)}},
                "properties":{"k":{"$ref":"#/$defs/item"}}
            }),
        );
        action.documentation = Some(json!({"example":action.input_schema}));
        let service = ServiceDescriptor::new("example", "Example").with_actions(vec![action]);
        let action = &service.actions[0];
        let encoded = Action::new(&service, action, true);
        let (invoke, tool) = encoded.invoke.as_ref().unwrap();
        let catalog = invoke.api.catalog_json();
        assert!(encoded.capability.raw.shares_value_with(catalog));
        assert_eq!(
            catalog.decode().unwrap()["inputSchema"],
            action.input_schema
        );
        assert_eq!(
            encoded.capability.raw.decode().unwrap(),
            json!(action.capabilities())
        );
        let inputs: Value = serde_json::from_str(tool.encoded_inputs().unwrap().get()).unwrap();
        assert_eq!(
            inputs["properties"]["k"]["$ref"],
            "#/properties/inputs/$defs/item"
        );
    }

    #[test]
    fn identical_large_input_has_one_allocation_across_five_prepared_shapes() {
        let action = ActionDescriptor::new(
            "inspect",
            "Inspect",
            json!({
                "type":"object", "properties":{"k":{"type":"string","description":"📎".repeat(4096)}}
            }),
        );
        let service = ServiceDescriptor::new("example", "Example").with_actions(vec![action]);
        let action = &service.actions[0];
        let encoded = Action::new(&service, action, true);
        let (invoke, tool) = encoded.invoke.as_ref().unwrap();
        let input = tool.encoded_inputs().unwrap();
        assert_eq!(Arc::strong_count(input), 5);
        let raw = &encoded.capability.raw;
        let expected = serde_json::to_vec(&action.capabilities()).unwrap();
        assert_eq!(raw.encoded_len(), expected.len());
        assert_eq!(serde_json::to_vec(raw).unwrap(), expected);
        assert_eq!(raw.decode().unwrap(), json!(action.capabilities()));
        let mut doc = crate::JsonDocument::new();
        raw.append(&mut doc);
        assert_eq!(doc.len(), Some(expected.len()));
        assert_eq!(doc.into_chunks().flatten().collect::<Vec<_>>(), expected);
        let catalog = invoke.api.catalog_json().decode().unwrap();
        assert_eq!(catalog["inputSchema"], action.input_schema);
    }
}

//! Keep the policy and the descriptor registry that authorized a discovery
//! response together. Only small fields and selected JSON leaves outlive it.
use super::*;
use crate::ActionJson;
use crate::access::{PersonalCredential, UpstreamFact};

pub struct DiscoverySelection<'a> {
    original: &'a BrokerRuntime,
    live: Option<decision::Active>,
    policy: Option<Arc<PolicySnapshot>>,
}

impl BrokerRuntime {
    /// Select after admission waits. Subsequent credential checks use this
    /// same catalog, even if another publication completes in the meantime.
    pub fn discovery_selection(&self) -> Result<DiscoverySelection<'_>, ProviderError> {
        let (live, snapshot) = self.decision_context()?;
        self.check_discovery_catalog(live.as_ref())?;
        Ok(DiscoverySelection {
            original: self,
            live,
            policy: Some(snapshot.for_discovery()),
        })
    }

    /// Management and administrative specs have separate admission rules.
    /// No caller service can be selected without a governed policy decision.
    pub fn ungoverned_discovery_selection(&self) -> Result<DiscoverySelection<'_>, ProviderError> {
        let live = self.current_managed_runtime();
        self.check_discovery_catalog(live.as_ref())?;
        Ok(DiscoverySelection {
            original: self,
            live,
            policy: None,
        })
    }
}

impl DiscoverySelection<'_> {
    pub fn runtime(&self) -> &BrokerRuntime {
        self.live.as_deref().unwrap_or(self.original)
    }

    pub(in crate::runtime) fn policy(&self) -> Option<&Arc<PolicySnapshot>> {
        self.policy.as_ref()
    }

    /// Policy visibility alone, including gateway services, for /v1/me.
    pub fn policy_service_names(
        &self,
        identity: &IdentityContext,
        context: &ExecutionContext,
    ) -> BTreeSet<&str> {
        let Some(snapshot) = self.policy() else {
            return BTreeSet::new();
        };
        self.runtime()
            .visible_service_descriptors_for_service(identity, context, snapshot, None)
            .into_iter()
            .map(|service| service.descriptor.service.as_str())
            .collect()
    }

    pub async fn services(
        &self,
        identity: &IdentityContext,
        context: &ExecutionContext,
        selected: Option<&str>,
    ) -> Vec<SelectedService<'_>> {
        let Some(snapshot) = self.policy() else {
            return Vec::new();
        };
        self.runtime()
            .available_service_descriptors(identity, context, snapshot, selected)
            .await
            .into_iter()
            .filter(|service| service.descriptor.is_invoke())
            .map(|service| {
                let mut selected = service.descriptor;
                selected.availability = Some(service.availability);
                selected
            })
            .collect()
    }

    /// The catalog and tool views additionally require the agent token class.
    pub async fn api_services(
        &self,
        identity: &IdentityContext,
        context: &ExecutionContext,
        selected: Option<&str>,
    ) -> Vec<SelectedService<'_>> {
        if !Self::allows_api_services(identity) {
            return Vec::new();
        }
        self.services(identity, context, selected).await
    }

    pub fn allows_api_services(identity: &IdentityContext) -> bool {
        identity
            .source
            .as_ref()
            .and_then(|source| source.token_class.as_ref())
            .is_none_or(|class| *class == BrokerTokenClass::AgentInvoke)
    }

    /// Administrative specs keep the complete scope map and omit availability.
    /// The host verifies administrative access before requesting this view.
    pub fn all_services(&self) -> Vec<SelectedService<'_>> {
        self.runtime().all_invoke_services(ActionSource::Discovery)
    }
}

impl BrokerRuntime {
    pub(in crate::runtime) fn all_invoke_services(
        &self,
        source: ActionSource,
    ) -> Vec<SelectedService<'_>> {
        self.services
            .values()
            .filter(|descriptor| matches!(descriptor.surface, ServiceSurface::Invoke))
            .filter_map(|descriptor| {
                let actions = descriptor
                    .actions
                    .iter()
                    .filter(|action| source.available(self, &descriptor.service, &action.action))
                    .collect::<Vec<_>>();
                (!actions.is_empty()).then(|| SelectedService::new(self, descriptor, actions))
            })
            .collect()
    }
}

/// The descriptor supplies static service metadata. Its unfiltered action and
/// scope lists must not be used in place of the selected fields below.
#[derive(Clone)]
pub struct SelectedService<'a> {
    runtime: &'a BrokerRuntime,
    pub descriptor: &'a ServiceDescriptor,
    pub actions: Vec<&'a ActionDescriptor>,
    pub resource_scopes: BTreeMap<&'a String, &'a ResourceScopeCapabilities>,
    pub availability: Option<ServiceAvailability>,
    pub(super) personal: Option<UpstreamFact>,
}

impl<'a> SelectedService<'a> {
    pub(in crate::runtime) fn new(
        runtime: &'a BrokerRuntime,
        descriptor: &'a ServiceDescriptor,
        actions: Vec<&'a ActionDescriptor>,
    ) -> Self {
        Self {
            runtime,
            descriptor,
            actions,
            resource_scopes: descriptor.resource_scopes.iter().collect(),
            availability: None,
            personal: None,
        }
    }

    /// Reuse the original observation for a caller's access summary. Its
    /// private grouping key and generation never enter service projections.
    pub fn personal_dependency(&self) -> Option<UpstreamFact> {
        self.personal.clone()
    }

    pub(in crate::runtime) fn personal_credential(&self) -> Option<PersonalCredential> {
        self.personal
            .as_ref()
            .filter(|fact| !fact.key.starts_with("local:"))
            .map(|fact| fact.credential.clone())
    }

    pub(in crate::runtime) fn name(&self) -> &str {
        &self.descriptor.service
    }

    pub(in crate::runtime) fn is_invoke(&self) -> bool {
        matches!(self.descriptor.surface, ServiceSurface::Invoke)
    }

    pub(in crate::runtime) fn action(&self, name: &str) -> Option<&'a ActionDescriptor> {
        self.actions
            .iter()
            .copied()
            .find(|action| action.action == name)
    }

    pub(in crate::runtime) fn action_resource_scope(
        &self,
        name: &str,
    ) -> Option<&ResourceScopeCapabilities> {
        let name = self.action(name)?.resource_scope.as_ref()?;
        self.resource_scopes.get(name).copied()
    }

    fn scopes(&self) -> BTreeMap<String, ResourceScopeCapabilities> {
        self.resource_scopes
            .iter()
            .map(|(&name, &scope)| (name.clone(), scope.clone()))
            .collect()
    }

    /// Only consumers explicitly requesting owned SDK projections need to
    /// materialize actions. Never copy the source descriptor's hidden schemas.
    fn metadata(&self) -> ServiceDescriptor {
        let source = self.descriptor;
        let mut descriptor = ServiceDescriptor::new(&source.service, &source.display_name);
        descriptor.surface = source.surface.clone();
        descriptor.credentials = source.credentials.clone();
        if self.actions.is_empty() {
            descriptor.credentials.verification_inputs.clear();
        }
        descriptor.preferred_output_content_format = source.preferred_output_content_format;
        descriptor.resource_scopes = self.scopes();
        descriptor
    }

    pub(in crate::runtime) fn owned_capabilities(&self) -> ServiceCapabilities {
        let mut capabilities = self.metadata().capabilities();
        capabilities.actions = self
            .actions
            .iter()
            .map(|action| action.capabilities())
            .collect();
        capabilities
    }

    pub(in crate::runtime) fn owned_api_spec(&self) -> Option<ApiServiceSpec> {
        crate::api_service_selection(
            &self.metadata(),
            self.runtime.scoped_mcp_ready(self.name()),
            self.actions.iter().copied(),
        )
    }

    /// Compact services_list metadata. Action names follow helper order even
    /// when the native descriptor uses a different wire order.
    pub fn summary(&self) -> Value {
        let mut names = self
            .actions
            .iter()
            .map(|a| a.action.as_str())
            .collect::<Vec<_>>();
        names.sort_unstable();
        let mut value = json!({
            "service": self.descriptor.service,
            "displayName": self.descriptor.display_name,
            "surface": "invoke",
            "actions": names,
            "availability": self.availability,
        });
        if let Some(credential) = self.personal_credential() {
            value["personalCredential"] = json!(credential);
        }
        value
    }

    fn fields(&self) -> ServiceFields {
        let descriptor = self.descriptor;
        let gateway_kind = match &descriptor.surface {
            ServiceSurface::Gateway { kind, .. } => Some(kind.clone()),
            _ => None,
        };
        ServiceFields {
            display_name: descriptor.display_name.clone(),
            surface: if descriptor.is_gateway() {
                "gateway"
            } else {
                "invoke"
            },
            gateway_kind,
            broker_hosts: descriptor.broker_hosts(),
            credential_verification_inputs: if self.actions.is_empty() {
                Vec::new()
            } else {
                descriptor.credential_verification_inputs()
            },
            credential_verification_supported: descriptor.credentials.verification_supported,
            scope_types: self.resource_scopes.keys().copied().cloned().collect(),
            resource_scopes: self.scopes(),
        }
    }

    /// Include all capability fields, in selection order, even for a cursor
    /// restricted to a single action. The private cursor still binds the
    /// identity, hidden token restrictions, coverage and availability.
    pub(in crate::runtime) fn cursor_capabilities(&self) -> Option<Value> {
        let service = &self.descriptor.service;
        let actions = self
            .actions
            .iter()
            .map(|a| self.runtime.prepared_capability_digest(service, &a.action))
            .collect::<Option<Vec<_>>>()?;
        Some(json!({"service":service, "fields":self.fields(), "actions":actions}))
    }

    pub fn prepared(&self) -> Option<PreparedDiscoveredService> {
        let service = &self.descriptor.service;
        Some(PreparedDiscoveredService {
            service: service.clone(),
            fields: self.fields(),
            actions: self
                .actions
                .iter()
                .map(|a| {
                    self.runtime
                        .prepared_capability(service, &a.action)
                        .cloned()
                })
                .collect::<Option<Vec<_>>>()?,
            availability: self.availability.clone()?,
            personal_credential: self.personal_credential(),
            scoped_mcp_ready: self.runtime.scoped_mcp_ready(service),
        })
    }
}

/// Mirrors the non-action portion of the provider's service capabilities.
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ServiceFields {
    display_name: String,
    surface: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    gateway_kind: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    broker_hosts: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    credential_verification_inputs: Vec<String>,
    credential_verification_supported: bool,
    scope_types: Vec<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    resource_scopes: BTreeMap<String, ResourceScopeCapabilities>,
}

/// A service selected for delivery. Once live limits have been read, the
/// response retains no runtime, client or credential while streaming.
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PreparedDiscoveredService {
    pub service: String,
    #[serde(flatten)]
    fields: ServiceFields,
    pub actions: Vec<Arc<ActionJson>>,
    pub availability: ServiceAvailability,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub personal_credential: Option<PersonalCredential>,
    #[serde(skip)]
    pub scoped_mcp_ready: bool,
}

impl PreparedDiscoveredService {
    /// Append fields only. Service detail adds its own readiness and limits
    /// before closing the object. Action JSON was encoded at publication.
    pub fn append_fields(self, document: &mut crate::JsonDocument) -> Option<()> {
        let fields = Bytes::from(serde_json::to_vec(&self.fields).ok()?);
        document.literal("\"service\":");
        document.json(&self.service);
        document.literal(",");
        document.push(fields.slice(1..fields.len() - 1));
        document.literal(",\"actions\":[");
        for (index, action) in self.actions.into_iter().enumerate() {
            if index > 0 {
                document.literal(",");
            }
            action.append(document);
        }
        document.literal("],\"availability\":");
        document.json(&self.availability);
        if let Some(credential) = self.personal_credential {
            document.literal(",\"personalCredential\":");
            document.json(&credential);
        }
        Some(())
    }
}

//! Authoritative backend service descriptors.
//!
//! A backend builds its [`ServiceDescriptor`] from its typed configuration
//! alone. Configuration validation, managed policy, runtime admission, catalog
//! projection, and credential management all read this one definition instead
//! of keeping parallel per-service tables.

use crate::attribution::AttributionCapability;
use crate::presentation::{ActionPresentation, OutputContentFormat};
use crate::{
    ActionCapabilities, ActionResultSchemas, ResourceScopeCapabilities, ServiceCapabilities,
    UpstreamAuthority, UpstreamResourceOwnership,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

mod supplemental;
pub use supplemental::SupplementalPermissionDescriptor;

const PROJECT_KEY_VERIFICATION_INPUT: &str = "projectKey";
const JOB_VERIFICATION_INPUTS: [&str; 2] = ["controller", "job"];

/// The definition of one service: its actions, resource scopes and
/// credentials. The public fields are what the host reads; a backend builds
/// one with [`Self::new`] and the `with_*` builders.
///
/// ```
/// use agent_access_provider::{ActionDescriptor, CredentialDescriptor, ServiceDescriptor};
/// use serde_json::json;
///
/// let descriptor = ServiceDescriptor::new("example", "Example")
///     .with_actions(vec![
///         ActionDescriptor::new("item.view", "View an item", json!({"type": "object"}))
///             .credential_modes(["service"])
///             .read_only(),
///     ])
///     .with_credentials(CredentialDescriptor::default().profile("api_token", "bearer_token"));
/// descriptor.validate().unwrap();
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
pub struct ServiceDescriptor {
    pub service: String,
    pub display_name: String,
    pub surface: ServiceSurface,
    /// Resource scope names mapped to the resource type each one authorizes.
    pub resource_scopes: BTreeMap<String, ResourceScopeCapabilities>,
    pub actions: Vec<ActionDescriptor>,
    /// Policy-only permissions for optional enhancements of declared reads.
    pub supplemental_permissions: Vec<SupplementalPermissionDescriptor>,
    pub credentials: CredentialDescriptor,
    /// Largest embedded upstream body the broker renders for this service.
    pub presentation_body_limit: Option<u64>,
    /// Soft service preference for declared rich-content output fields.
    pub preferred_output_content_format: Option<OutputContentFormat>,
    /// The upstream instance this service's credentials act on, from its
    /// configuration. A credential connection's consumers must agree on it,
    /// and an OAuth dialect checks it against a registration; a service that
    /// declares none can share a credential connection with no other service.
    pub upstream_authority: Option<UpstreamAuthority>,
    /// Pure management URL-entry capability; never ordinary agent instance metadata.
    pub location_entry: Option<crate::LocationEntryCapability>,
}

#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceSurface {
    Invoke,
    Gateway {
        kind: String,
        broker_hosts: Vec<String>,
    },
}

/// One action of a service. The public fields are what the host reads; a
/// backend builds one with [`Self::new`] and the builders.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
pub struct ActionDescriptor {
    pub action: String,
    /// Exact presentation name provenance; never an execution identity.
    pub scoped_mcp_name_source: ScopedMcpNameSource,
    pub description: String,
    /// Extended, public usage documentation. Kept outside MCP tool definitions.
    pub documentation: Option<Value>,
    /// Explicitly reviewed read operation; defaults to false for new actions.
    pub read_only: bool,
    /// Additional write authority required by a gateway primary action.
    /// The host checks both actions on the same target and winning mode.
    pub supplemental_to: Option<String>,
    pub input_schema: Value,
    /// Scope the action is authorized against; unscoped actions need an
    /// explicit grant without a resource selection.
    pub resource_scope: Option<String>,
    /// Explicit live enumeration of this resource type under this action's
    /// own authority. Discovery never infers this capability from its name.
    pub listing_of: Option<crate::ResourceType>,
    /// Resolve private attributes for exactly one admitted resource of this backend.
    pub requires_resource_attributes: bool,
    pub credential_modes: Vec<String>,
    /// The upstream accepts only a static (token) credential for this action,
    /// never delegated (OAuth) access; see [`Self::token_only`].
    pub token_only: bool,
    pub lookup: LookupRequirement,
    /// The broker computes the search boundary from policy and hands it to
    /// the native provider, which enforces it according to its declared mode.
    pub native_search: Option<NativeSearchEnforcement>,
    /// Ask the host to report universal same-mode reach for this ordinary
    /// scoped read; see [`Self::reports_universal_reach`].
    pub reports_universal_reach: bool,
    /// Direct same-service reads whose exact-scope, same-mode authority the
    /// host reports for optional content; see [`Self::companion_read`].
    pub companion_read_actions: Vec<String>,
    pub upstream_resource_ownership: Option<UpstreamResourceOwnership>,
    pub io: ActionIo,
    /// JSON pointers into sensitive response values, including deliberate secret
    /// exports and opaque imported payloads; these responses are never cached.
    pub sensitive_output_pointers: Vec<String>,
    /// Top-level inputs whose supplied values the host copies into the
    /// action's audit records, in declaration order; see
    /// [`Self::audit_input`]. Agents never see these declarations.
    pub audit_inputs: Vec<AuditInput>,
    pub attribution: Option<AttributionCapability>,
    /// Handles issued by this action must survive restarts and reloads, so
    /// the broker must hold a stable signing key.
    pub requires_stable_signing_key: bool,
    /// Validate a local signed scope locator before lookup material is acquired.
    pub requires_scope_locator_validation: bool,
    /// Declared rich-content fields and their concrete output formats;
    /// `None` means the result has no selected body fields.
    pub presentation: Option<ActionPresentation>,
    /// The provider payload schemas the host composes into advertised output
    /// schemas; `None` publishes none. See [`Self::result_schemas`].
    pub result_schemas: Option<ActionResultSchemas>,
}

/// One top-level action input whose supplied value the host copies into the
/// action's audit records, with the label people see beside it. Declared
/// with [`ActionDescriptor::audit_input`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditInput {
    input: String,
    label: String,
}

impl AuditInput {
    /// Records the top-level input `input`, shown as `label`.
    pub fn new(input: impl Into<String>, label: impl Into<String>) -> Self {
        Self {
            input: input.into(),
            label: label.into(),
        }
    }

    /// The name of the top-level input property.
    pub fn input(&self) -> &str {
        &self.input
    }

    /// The label shown beside the recorded value.
    pub fn label(&self) -> &str {
        &self.label
    }
}

/// The longest audit input label, in UTF-8 bytes.
const AUDIT_INPUT_LABEL_MAX_BYTES: usize = 64;

/// How a reviewed native search enforces its admitted resource boundary.
/// Imports cannot declare native search enforcement.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeSearchEnforcement {
    /// The upstream query applies the boundary before pagination; every result is checked.
    UpstreamConstrained,
    /// The provider may retrieve unauthorized candidates, but discards them before release.
    ResultFiltered,
}

/// Imported source names cannot fall back to a built-in canonical action name.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopedMcpNameSource {
    CanonicalAction,
    Imported { name: Option<String> },
}

/// When a provider needs the broker's lookup credential for an action.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LookupRequirement {
    None,
    /// Only for execution-time confirmation after policy selection.
    Execution,
    /// Before policy, to resolve the action's resource scope from upstream
    /// metadata. Also implies execution-time lookup.
    ScopeResolution,
}

impl LookupRequirement {
    pub fn credential_required(self) -> bool {
        !matches!(self, Self::None)
    }

    pub fn before_policy(self) -> bool {
        matches!(self, Self::ScopeResolution)
    }
}

/// The credentials a service's invocations use. Build it from
/// [`Default`] (a required execution credential of any generally supported
/// kind) or [`Self::without_execution_credential`] with the builders.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialDescriptor {
    /// Whether invocations need a broker-selected execution credential.
    pub execution_required: bool,
    /// Set when `credentials.per_user.<service>` may be a delegated (`oauth`)
    /// credential, which reaches the provider as
    /// `ExecutionAccess::Delegated` instead of a static credential.
    pub delegated: Option<DelegatedConnection>,
    /// Credential kinds accepted for `credentials.service.<service>`; empty
    /// means every generally supported kind.
    pub service_kinds: Vec<&'static str>,
    /// Managed-store credential profiles and the credential kind each stores.
    pub profiles: Vec<CredentialProfile>,
    /// Inputs credential verification needs besides the credential, such as
    /// `repository` for a check that reads one repository.
    pub verification_inputs: Vec<&'static str>,
    /// Whether the service implements active credential verification.
    pub verification_supported: bool,
    /// Scalar action scope authorizing an exact project credential probe.
    /// The host requires a matching `per_user` grant before running the probe.
    pub project_verification_scope: Option<&'static str>,
    /// Scalar action scope authorizing an exact controller and job probe.
    /// The host requires a matching `per_user` grant before running the probe.
    pub job_verification_scope: Option<&'static str>,
}

impl CredentialDescriptor {
    /// A service whose invocations need no broker-selected execution
    /// credential (the provider obtains any authority itself).
    pub fn without_execution_credential() -> Self {
        Self {
            execution_required: false,
            ..Self::default()
        }
    }

    /// Accepts delegated credentials; `description` tells a person what
    /// connecting their account for this service allows.
    pub fn delegated(mut self, description: &'static str) -> Self {
        self.delegated = Some(DelegatedConnection { description });
        self
    }

    pub fn verification_input(mut self, input: &'static str) -> Self {
        self.verification_inputs.push(input);
        self
    }

    /// Verifies a stored credential against the exact `projectKey` the
    /// caller supplies. At least one `per_user` action must use `scope`.
    pub fn with_project_verification(mut self, scope: &'static str) -> Self {
        self.verification_supported = true;
        self.verification_inputs = vec![PROJECT_KEY_VERIFICATION_INPUT];
        self.project_verification_scope = Some(scope);
        self
    }

    /// Verifies a stored credential against an exact `controller` and `job`.
    /// At least one `per_user` action must use `scope`, whose resource type
    /// must accept `controller/job` as an exact target. The host dispatches a
    /// probe only for a configured controller alias matching
    /// `^[a-z][a-z0-9_-]{0,62}$` that
    /// [`Provider::resource_roots`](crate::Provider::resource_roots) returns
    /// for that resource type.
    pub fn with_job_verification(mut self, scope: &'static str) -> Self {
        self.verification_supported = true;
        self.verification_inputs = JOB_VERIFICATION_INPUTS.to_vec();
        self.job_verification_scope = Some(scope);
        self
    }

    /// Keeps setup and readiness available without offering an active probe.
    pub fn without_verification(mut self) -> Self {
        self.verification_supported = false;
        self
    }

    pub fn service_kinds(mut self, kinds: &[&'static str]) -> Self {
        self.service_kinds = kinds.to_vec();
        self
    }

    /// Declares the managed-store token profile `name` storing `kind`.
    pub fn profile(mut self, name: impl Into<String>, kind: &'static str) -> Self {
        self.profiles.push(CredentialProfile::new(name, kind));
        self
    }

    /// Declares `profile`, built with its optional label and route-bound
    /// flag.
    pub fn with_profile(mut self, profile: CredentialProfile) -> Self {
        self.profiles.push(profile);
        self
    }
}

/// How a service that accepts delegated credentials presents the account
/// connection a person makes for it, declared with
/// [`CredentialDescriptor::delegated`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegatedConnection {
    /// What connecting allows, shown where the person connects the account.
    pub description: &'static str,
}

impl Default for CredentialDescriptor {
    fn default() -> Self {
        Self {
            execution_required: true,
            delegated: None,
            service_kinds: Vec::new(),
            profiles: Vec::new(),
            verification_inputs: Vec::new(),
            verification_supported: true,
            project_verification_scope: None,
            job_verification_scope: None,
        }
    }
}

/// A managed-store credential profile and the credential kind it stores.
///
/// A credential connection lists the profiles it accepts, and a stored token
/// keeps the profile it was saved as. The host lends a credential with its
/// profile ([`crate::ExecutionCredential::profile`]).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialProfile {
    pub name: String,
    pub kind: &'static str,
    /// The name people see where they choose a token type; management falls
    /// back to [`Self::name`] when it is unset.
    pub label: Option<String>,
    /// Only the declaring provider may present a credential of this profile,
    /// because the provider decides where it goes. The host never lets a
    /// Git gateway present one: configuration rejects a connection listing
    /// it beside a Git gateway consumer, and the gateway refuses it before
    /// sending.
    pub route_bound: bool,
}

impl CredentialProfile {
    pub fn new(name: impl Into<String>, kind: &'static str) -> Self {
        Self {
            name: name.into(),
            kind,
            label: None,
            route_bound: false,
        }
    }

    /// Sets the label people see for the profile.
    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.label = Some(label.into());
        self
    }

    /// Marks the profile route-bound: only this provider may present it.
    pub fn route_bound(mut self) -> Self {
        self.route_bound = true;
        self
    }
}

impl ActionDescriptor {
    fn is_native_scoped_json_read(&self) -> bool {
        self.read_only
            && self.resource_scope.is_some()
            && self.native_search.is_none()
            && !self.requires_resource_attributes
            && matches!(self.io, ActionIo::Json)
            && matches!(
                self.scoped_mcp_name_source,
                ScopedMcpNameSource::CanonicalAction
            )
    }

    /// Raw adapter-selected name before the narrower scoped MCP profile is applied.
    pub fn raw_scoped_mcp_name(&self) -> Option<&str> {
        match &self.scoped_mcp_name_source {
            ScopedMcpNameSource::CanonicalAction => Some(&self.action),
            ScopedMcpNameSource::Imported { name } => name.as_deref(),
        }
    }

    /// An invoke action with JSON I/O and no scope, lookup, or extras.
    pub fn new(
        action: impl Into<String>,
        description: impl Into<String>,
        input_schema: Value,
    ) -> Self {
        Self {
            action: action.into(),
            scoped_mcp_name_source: ScopedMcpNameSource::CanonicalAction,
            description: description.into(),
            documentation: None,
            read_only: false,
            supplemental_to: None,
            input_schema,
            resource_scope: None,
            listing_of: None,
            requires_resource_attributes: false,
            credential_modes: Vec::new(),
            token_only: false,
            lookup: LookupRequirement::None,
            native_search: None,
            reports_universal_reach: false,
            companion_read_actions: Vec::new(),
            upstream_resource_ownership: None,
            io: ActionIo::Json,
            sensitive_output_pointers: Vec::new(),
            audit_inputs: Vec::new(),
            attribution: None,
            requires_stable_signing_key: false,
            requires_scope_locator_validation: false,
            presentation: None,
            result_schemas: None,
        }
    }

    /// Enables the synchronous local locator hook for a native containment
    /// action. The host must validate it before acquiring lookup material.
    pub fn scope_locator_validation(mut self) -> Self {
        self.requires_scope_locator_validation = true;
        self
    }

    /// Request private attributes from one authorized exact resource at dispatch.
    pub fn resource_attributes(mut self) -> Self {
        self.requires_resource_attributes = true;
        self
    }

    /// Mark this action as reviewed read-only without changing authorization.
    pub fn read_only(mut self) -> Self {
        self.read_only = true;
        self
    }

    /// Declare this gateway write as supplemental to one ordinary gateway
    /// write in the same scalar resource scope and credential modes. This
    /// action cannot be classified as a primary request or used as a probe.
    pub fn supplemental_to(mut self, primary: impl Into<String>) -> Self {
        self.supplemental_to = Some(primary.into());
        self
    }

    pub fn scope(mut self, scope: impl Into<String>) -> Self {
        self.resource_scope = Some(scope.into());
        self
    }

    /// Declare live enumeration of the action's own resource type.
    ///
    /// The action must be a scoped, reviewed read-only JSON collection without
    /// private resource attributes. Native actions also declare their search
    /// enforcement. This is a discovery hint, never authority for another
    /// action: callers must check that action's access independently.
    pub fn listing_of(mut self, resource_type: crate::ResourceType) -> Self {
        self.listing_of = Some(resource_type);
        self
    }

    pub fn credential_modes<I, S>(mut self, modes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.credential_modes = modes.into_iter().map(Into::into).collect();
        self
    }

    /// Mark an action whose upstream operation accepts only a static (token)
    /// credential, never delegated (OAuth) access, such as one the upstream
    /// documents as requiring a personal access token.
    ///
    /// The host checks it for each grant region with the credential mode
    /// that region's winning grant selects. Where a `per_user` grant wins and
    /// the caller's credential connection selects OAuth, discovery hides the
    /// action and invocation denies it without acquiring, refreshing or using
    /// the caller's OAuth credential; it never falls back to another grant or
    /// credential. The denial precedes any lookup when the lookup would use
    /// the caller's own credential; after a shared lookup credential resolved
    /// scope, final policy denies it as `scope_unresolved`. A `service`
    /// region with a static credential, and a
    /// `per_user` region whose connection selects a stored token, keep it
    /// usable. Only native descriptors carry it; imported services' never do.
    pub fn token_only(mut self) -> Self {
        self.token_only = true;
        self
    }

    pub fn lookup(mut self, lookup: LookupRequirement) -> Self {
        self.lookup = lookup;
        self
    }

    pub fn native_search(mut self, enforcement: NativeSearchEnforcement) -> Self {
        self.native_search = Some(enforcement);
        self
    }

    /// Request [`crate::AdmittedContext::universal_reach`] for this action.
    ///
    /// Only native ordinary scoped read actions without private resource
    /// attributes may opt in. The host proves that this same action admits
    /// every canonical resource under the operation's selected credential
    /// mode, context, caller ceiling and policy generation. This permits only
    /// disclosure of other-resource metadata already carried in the same
    /// upstream result: it never authorizes additional requests, credential
    /// acquisition or wider confinement. Exact resource authority is unchanged.
    /// This declaration is not a public catalog capability or an input option.
    pub fn reports_universal_reach(mut self) -> Self {
        self.reports_universal_reach = true;
        self
    }

    /// Ask the host to prove this companion read on the admitted resources.
    ///
    /// Companions are direct, canonical action names in this service, declared
    /// once each. Source and companion must be ordinary native scoped JSON
    /// reads without private resource attributes. The host independently
    /// selects each companion's winning grant under the same snapshot and
    /// caller ceilings and requires the source credential mode. It never
    /// follows a companion's own declarations or selects another credential.
    ///
    /// A false proof does not deny the source operation: the provider must
    /// check [`crate::AdmittedContext::companion_read_authorized`] for each
    /// direct read that the requested expansion needs before
    /// retrieving any optional companion content. The proof never widens
    /// resource scopes and does not authorize arbitrary nested invocations.
    pub fn companion_read(mut self, action: impl Into<String>) -> Self {
        self.companion_read_actions.push(action.into());
        self
    }

    pub fn upstream_resource_ownership(mut self, ownership: UpstreamResourceOwnership) -> Self {
        self.upstream_resource_ownership = Some(ownership);
        self
    }

    pub fn raw_download(mut self) -> Self {
        self.io = raw_download_io();
        self
    }

    pub fn multipart_upload(mut self, plan: MultipartUploadSpec) -> Self {
        self.io = ActionIo::MultipartUpload { plan };
        self
    }

    pub fn sensitive_output(mut self, pointer: impl Into<String>) -> Self {
        self.sensitive_output_pointers.push(pointer.into());
        self
    }

    /// Records the supplied value of the top-level input `input` in the
    /// action's audit records, shown as `label`. Declare only what the call
    /// concerns, such as its target or search, never bodies or secrets;
    /// [`ServiceDescriptor::validate`] rejects an input whose schema is
    /// marked sensitive.
    pub fn audit_input(mut self, input: impl Into<String>, label: impl Into<String>) -> Self {
        self.audit_inputs.push(AuditInput::new(input, label));
        self
    }

    pub fn attribution(mut self, capability: AttributionCapability) -> Self {
        self.attribution = Some(capability);
        self
    }

    pub fn requires_stable_signing_key(mut self) -> Self {
        self.requires_stable_signing_key = true;
        self
    }

    pub fn documentation(mut self, documentation: Value) -> Self {
        self.documentation = Some(documentation);
        self
    }

    pub fn presentation(mut self, presentation: Option<ActionPresentation>) -> Self {
        self.presentation = presentation;
        self
    }

    /// Declares the schemas of the action's provider payloads: its success
    /// `result` and, optionally, its provider errors' `result`. The host
    /// composes them with the presentation's selected content fields,
    /// the shared failure details and the Broker envelope into the
    /// action's advertised MCP output schema, catalog entry and OpenAPI
    /// response. [`ServiceDescriptor::validate`] checks them against the
    /// authoring profile [`ActionResultSchemas`] describes.
    ///
    /// ```
    /// use agent_access_provider::{ActionDescriptor, ActionResultSchemas};
    /// use serde_json::json;
    ///
    /// let action = ActionDescriptor::new("item.view", "View an item", json!({"type": "object"}))
    ///     .result_schemas(ActionResultSchemas::new(json!({
    ///         "type": "object",
    ///         "properties": {"id": {"type": "string"}},
    ///         "required": ["id"]
    ///     })));
    /// assert!(action.result_schemas.is_some());
    /// ```
    pub fn result_schemas(mut self, schemas: ActionResultSchemas) -> Self {
        self.result_schemas = Some(schemas);
        self
    }

    /// Scope types required by the action, as projected on the wire.
    pub fn required_scope_types(&self) -> Vec<String> {
        self.resource_scope.iter().cloned().collect()
    }

    pub fn capabilities(&self) -> ActionCapabilities {
        ActionCapabilities {
            action: self.action.clone(),
            read_only: self.read_only,
            supplemental_to: self.supplemental_to.clone(),
            description: self.description.clone(),
            documentation: self.documentation.clone(),
            required_scope_types: self.required_scope_types(),
            listing_of: self.listing_of.clone(),
            companion_read_actions: self.companion_read_actions.clone(),
            credential_modes: self.credential_modes.clone(),
            lookup_required: self.lookup.credential_required(),
            upstream_resource_ownership: self.upstream_resource_ownership,
            input_schema: self.input_schema.clone(),
        }
    }
}

/// Raw-download I/O: the result streams as the response body and the
/// envelope metadata travels in a base64 JSON header.
pub fn raw_download_io() -> ActionIo {
    ActionIo::RawDownload {
        metadata_header: RESULT_METADATA_HEADER.to_string(),
        metadata_encoding: HeaderEncoding::Base64Json,
    }
}

/// Standard attachment upload: one or more files described under
/// `/attachments`, located by the given action inputs.
pub fn attachment_upload_plan(
    locator_inputs: &[&str],
    max_files: Option<usize>,
) -> MultipartUploadSpec {
    MultipartUploadSpec {
        role: "attachment".to_string(),
        metadata_pointer: "/attachments".to_string(),
        field_name_prefix: "file".to_string(),
        min_files: 1,
        max_files,
        locator_inputs: locator_inputs
            .iter()
            .map(|input| input.to_string())
            .collect(),
        metadata_fields: vec![
            "field".to_string(),
            "filename".to_string(),
            "contentType".to_string(),
            "size".to_string(),
            "sha256".to_string(),
        ],
        caller_content_type_allowed: true,
    }
}

impl ServiceDescriptor {
    /// An invoke service named `service`, shown as `display_name`, with no
    /// resource scopes or actions. Its invocations need a broker-selected
    /// execution credential of any generally supported kind, and it renders
    /// embedded bodies without a service-specific limit.
    pub fn new(service: impl Into<String>, display_name: impl Into<String>) -> Self {
        Self {
            service: service.into(),
            display_name: display_name.into(),
            surface: ServiceSurface::Invoke,
            resource_scopes: BTreeMap::new(),
            actions: Vec::new(),
            supplemental_permissions: Vec::new(),
            credentials: CredentialDescriptor::default(),
            presentation_body_limit: None,
            preferred_output_content_format: None,
            upstream_authority: None,
            location_entry: None,
        }
    }

    pub fn with_surface(mut self, surface: ServiceSurface) -> Self {
        self.surface = surface;
        self
    }

    /// Resource scope names mapped to the resource type each one authorizes.
    pub fn with_resource_scopes(
        mut self,
        resource_scopes: BTreeMap<String, ResourceScopeCapabilities>,
    ) -> Self {
        self.resource_scopes = resource_scopes;
        self
    }

    pub fn with_location_entry(mut self, capability: crate::LocationEntryCapability) -> Self {
        self.location_entry = Some(capability);
        self
    }

    pub fn with_actions(mut self, actions: Vec<ActionDescriptor>) -> Self {
        self.actions = actions;
        self
    }

    pub fn with_credentials(mut self, credentials: CredentialDescriptor) -> Self {
        self.credentials = credentials;
        self
    }

    /// Largest embedded upstream body the broker renders for this service.
    pub fn with_presentation_body_limit(mut self, bytes: u64) -> Self {
        self.presentation_body_limit = Some(bytes);
        self
    }

    /// Selects a soft preference without changing an action's supported formats.
    pub fn with_preferred_output_content_format(mut self, format: OutputContentFormat) -> Self {
        self.preferred_output_content_format = Some(format);
        self
    }

    /// Declares the upstream instance this service's credentials act on,
    /// derived from the configuration alone.
    pub fn with_upstream_authority(mut self, authority: UpstreamAuthority) -> Self {
        self.upstream_authority = Some(authority);
        self
    }

    /// Built-in registrations may not claim imported naming provenance.
    pub fn validate_builtin_mcp_names(&self) -> Result<(), Vec<String>> {
        let errors: Vec<_> = self
            .actions
            .iter()
            .filter(|action| {
                !matches!(
                    action.scoped_mcp_name_source,
                    ScopedMcpNameSource::CanonicalAction
                )
            })
            .map(|action| {
                format!(
                    "service {} action {} must use canonical built-in MCP naming",
                    self.service, action.action
                )
            })
            .collect();
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    pub fn action(&self, action: &str) -> Option<&ActionDescriptor> {
        self.actions
            .iter()
            .find(|candidate| candidate.action == action)
    }

    pub fn scope_types(&self) -> BTreeSet<String> {
        self.resource_scopes.keys().cloned().collect()
    }

    /// The resource scope an action is authorized against and its binding.
    pub fn action_resource_scope(
        &self,
        action: &str,
    ) -> Option<(&str, &ResourceScopeCapabilities)> {
        let scope = self.action(action)?.resource_scope.as_deref()?;
        self.resource_scopes
            .get_key_value(scope)
            .map(|(scope, binding)| (scope.as_str(), binding))
    }

    /// The token profile `profile` this service declares.
    pub fn credential_profile(&self, profile: &str) -> Option<&CredentialProfile> {
        self.credentials
            .profiles
            .iter()
            .find(|candidate| candidate.name == profile)
    }

    pub fn credential_profile_kind(&self, profile: &str) -> Option<&'static str> {
        self.credential_profile(profile)
            .map(|candidate| candidate.kind)
    }

    /// Hosts agents use to reach a gateway service; empty for invoke services.
    pub fn broker_hosts(&self) -> Vec<String> {
        match &self.surface {
            ServiceSurface::Invoke => Vec::new(),
            ServiceSurface::Gateway { broker_hosts, .. } => broker_hosts.clone(),
        }
    }

    /// Inputs credential verification needs besides the credential, as
    /// projected on the wire by capability discovery and credential targets.
    pub fn credential_verification_inputs(&self) -> Vec<String> {
        self.credentials
            .verification_inputs
            .iter()
            .map(|input| (*input).to_string())
            .collect()
    }

    pub fn is_gateway(&self) -> bool {
        matches!(self.surface, ServiceSurface::Gateway { .. })
    }

    /// Full wire projection, including management-only permission choices.
    pub fn capabilities(&self) -> ServiceCapabilities {
        let (surface, gateway_kind) = match &self.surface {
            ServiceSurface::Invoke => ("invoke".to_string(), None),
            ServiceSurface::Gateway { kind, .. } => ("gateway".to_string(), Some(kind.clone())),
        };
        ServiceCapabilities {
            service: self.service.clone(),
            display_name: self.display_name.clone(),
            surface,
            gateway_kind,
            broker_hosts: self.broker_hosts(),
            credential_verification_inputs: self.credential_verification_inputs(),
            credential_verification_supported: self.credentials.verification_supported,
            scope_types: self.resource_scopes.keys().cloned().collect(),
            resource_scopes: self.resource_scopes.clone(),
            supplemental_permissions: self.supplemental_permission_capabilities(),
            actions: self
                .actions
                .iter()
                .map(ActionDescriptor::capabilities)
                .collect(),
        }
    }

    /// Structural checks every descriptor must pass before a runtime or
    /// validation catalog may use it.
    pub fn validate(&self) -> Result<(), Vec<String>> {
        let service = &self.service;
        let mut errors = Vec::new();
        if service == "broker" || !crate::is_service_name(service) {
            errors.push(format!("service {service} has an invalid service name"));
        }
        if let Some(connection) = &self.credentials.delegated
            && (connection.description.trim().is_empty() || connection.description.len() > 512)
        {
            errors.push(format!(
                "service {service} needs a delegated connection description of at most 512 bytes"
            ));
        }
        let verification = &self.credentials;
        if verification.project_verification_scope.is_some()
            && verification.job_verification_scope.is_some()
        {
            errors.push(format!(
                "service {service} cannot declare both project and job credential verification"
            ));
        }
        for (kind, scope, inputs) in [
            (
                "project",
                verification.project_verification_scope,
                &[PROJECT_KEY_VERIFICATION_INPUT][..],
            ),
            (
                "job",
                verification.job_verification_scope,
                &JOB_VERIFICATION_INPUTS[..],
            ),
        ] {
            if let Some(scope) = scope {
                if !verification.verification_supported
                    || verification.verification_inputs != inputs
                {
                    errors.push(format!(
                        "service {service} {kind} verification requires active verification with only {}",
                        inputs.join(", ")
                    ));
                }
                if !matches!(self.surface, ServiceSurface::Invoke)
                    || self
                        .resource_scopes
                        .get(scope)
                        .and_then(ResourceScopeCapabilities::as_scalar)
                        .is_none()
                    || !self.actions.iter().any(|action| {
                        action.resource_scope.as_deref() == Some(scope)
                            && action
                                .credential_modes
                                .iter()
                                .any(|mode| mode == "per_user")
                    })
                {
                    errors.push(format!(
                        "service {service} {kind} verification scope {scope} must be a scalar scope of a per_user invoke action"
                    ));
                }
            } else if inputs
                .iter()
                .any(|input| verification.verification_inputs.contains(input))
            {
                errors.push(format!(
                    "service {service} {} verification input requires a {kind} verification scope",
                    inputs.join(", ")
                ));
            }
        }
        if let Some(location) = &self.location_entry
            && (!location.validate()
                || self.upstream_authority.as_ref().is_none_or(|authority| {
                    !crate::location::is_canonical_https_dns_origin(authority.origin())
                        || !authority.instance_path().is_empty()
                })
                || !matches!(self.surface, ServiceSurface::Invoke))
        {
            errors.push(format!("service {service} location entry requires valid metadata and an HTTPS DNS origin without port or instance path"));
        }
        if !matches!(self.surface, ServiceSurface::Invoke)
            && self
                .resource_scopes
                .values()
                .any(|scope| scope.as_containment().is_some())
        {
            errors.push(format!(
                "service {service} gateways cannot declare containment scopes"
            ));
        }
        for (scope, binding) in &self.resource_scopes {
            if let Some(contract) = binding.as_containment()
                && (contract.validate_shape().is_err()
                    || self.upstream_authority.as_ref().is_none_or(|authority| {
                        !crate::location::is_canonical_https_dns_origin(authority.origin())
                    }))
            {
                errors.push(format!("service {service} scope {scope} requires a valid containment declaration and canonical HTTPS site origin"));
            }
        }
        let mut profiles = BTreeSet::new();
        for profile in &self.credentials.profiles {
            // One declaration per name: lookups by name return the first,
            // so a duplicate could not carry a different kind, label or
            // route binding.
            if !profiles.insert(profile.name.as_str()) {
                errors.push(format!(
                    "service {service} declares token profile {} more than once",
                    profile.name
                ));
            }
            if profile
                .label
                .as_deref()
                .is_some_and(|label| label.trim().is_empty() || label.len() > 128)
            {
                errors.push(format!(
                    "service {service} token profile {} needs a label of at most 128 bytes",
                    profile.name
                ));
            }
        }
        self.validate_supplemental_permissions(&mut errors);
        let mut actions = BTreeSet::new();
        for action in &self.actions {
            let name = &action.action;
            if let Some(primary) = &action.supplemental_to {
                let same_modes = |target: &ActionDescriptor| {
                    action.credential_modes.iter().collect::<BTreeSet<_>>()
                        == target.credential_modes.iter().collect::<BTreeSet<_>>()
                };
                let scalar_scope = action
                    .resource_scope
                    .as_ref()
                    .and_then(|scope| self.resource_scopes.get(scope))
                    .and_then(ResourceScopeCapabilities::as_scalar)
                    .is_some();
                if !matches!(self.surface, ServiceSurface::Gateway { .. })
                    || action.read_only
                    || !scalar_scope
                    || primary == name
                    || self.action(primary).is_none_or(|target| {
                        target.read_only
                            || target.supplemental_to.is_some()
                            || target.resource_scope != action.resource_scope
                            || !same_modes(target)
                    })
                {
                    errors.push(format!(
                        "{service}.{name} supplementalTo must name a distinct ordinary gateway write with the same scalar resource scope and credential modes"
                    ));
                }
            }
            if action
                .documentation
                .as_ref()
                .is_some_and(|value| !value.is_object())
            {
                errors.push(format!("{service}.{name} documentation must be an object"));
            }
            if !crate::is_action_name(name) {
                errors.push(format!("{service}.{name} has an invalid action name"));
            }
            if !actions.insert(name.as_str()) {
                errors.push(format!("{service}.{name} is declared more than once"));
            }
            if let Some(scope) = &action.resource_scope
                && !self.resource_scopes.contains_key(scope)
            {
                errors.push(format!(
                    "{service}.{name} references undeclared resource scope {scope}"
                ));
            }
            let containment = action
                .resource_scope
                .as_ref()
                .and_then(|scope| self.resource_scopes.get(scope))
                .and_then(ResourceScopeCapabilities::as_containment);
            if containment.is_some()
                && (action.requires_resource_attributes
                    || !matches!(
                        action.scoped_mcp_name_source,
                        ScopedMcpNameSource::CanonicalAction
                    ))
            {
                errors.push(format!("{service}.{name} containment requires a native action without private resource attributes"));
            }
            if action.requires_scope_locator_validation
                && (containment.is_none()
                    || action.lookup != LookupRequirement::ScopeResolution
                    || action.native_search.is_some()
                    || !matches!(
                        action.scoped_mcp_name_source,
                        ScopedMcpNameSource::CanonicalAction
                    ))
            {
                errors.push(format!("{service}.{name} local scope locator validation requires a native containment lookup action"));
            }
            if action.requires_resource_attributes
                && (action.resource_scope.is_none() || action.native_search.is_some())
            {
                errors.push(format!(
                    "{service}.{name} private attributes require one exact scoped target"
                ));
            }
            if action.native_search.is_some() && action.resource_scope.is_none() {
                errors.push(format!(
                    "{service}.{name} declares native search without a resource scope"
                ));
            }
            if let Some(listing_of) = &action.listing_of {
                let binding = action
                    .resource_scope
                    .as_ref()
                    .and_then(|scope| self.resource_scopes.get(scope));
                let collection = match action.scoped_mcp_name_source {
                    ScopedMcpNameSource::CanonicalAction => action.native_search.is_some(),
                    ScopedMcpNameSource::Imported { .. } => true,
                };
                if !action.read_only
                    || !matches!(action.io, ActionIo::Json)
                    || action.requires_resource_attributes
                    || !collection
                    || binding.is_none_or(|binding| !binding.accepts_resource_type(listing_of))
                {
                    errors.push(format!(
                        "{service}.{name} listingOf requires a read-only JSON collection of its own scoped resource type without private resource attributes"
                    ));
                }
            }
            if action.reports_universal_reach
                && (!action.read_only
                    || action.resource_scope.is_none()
                    || action.native_search.is_some()
                    || action.requires_resource_attributes
                    || !matches!(
                        action.scoped_mcp_name_source,
                        ScopedMcpNameSource::CanonicalAction
                    ))
            {
                errors.push(format!(
                    "{service}.{name} universal reach requires a native ordinary scoped read without private resource attributes"
                ));
            }
            if !action.companion_read_actions.is_empty() {
                if !action.is_native_scoped_json_read() {
                    errors.push(format!(
                        "{service}.{name} companion reads require a native ordinary scoped JSON read without private resource attributes"
                    ));
                }
                let mut companions = BTreeSet::new();
                for companion in &action.companion_read_actions {
                    if !crate::is_action_name(companion)
                        || companion == name
                        || !companions.insert(companion)
                    {
                        errors.push(format!(
                            "{service}.{name} companion reads must be distinct canonical action names other than the source"
                        ));
                        continue;
                    }
                    if self.action(companion).is_none_or(|target| {
                        !target.is_native_scoped_json_read()
                            || target.resource_scope != action.resource_scope
                    }) {
                        errors.push(format!(
                            "{service}.{name} companion read {companion} must name a native ordinary scoped JSON read in the same service and resource scope"
                        ));
                    }
                }
            }
            if action.credential_modes.is_empty() {
                errors.push(format!("{service}.{name} declares no credential modes"));
            }
            if action.input_schema.get("type").and_then(Value::as_str) != Some("object") {
                errors.push(format!(
                    "{service}.{name} input schema must describe an object"
                ));
            } else if let Err(error) = jsonschema::validator_for(&action.input_schema) {
                errors.push(format!("{service}.{name} input schema is invalid: {error}"));
            }
            if action.lookup == LookupRequirement::ScopeResolution
                && action.resource_scope.is_none()
            {
                errors.push(format!(
                    "{service}.{name} resolves its resource scope by lookup but declares no resource scope"
                ));
            }
            if let Some(schemas) = &action.result_schemas {
                let body_fields = action
                    .presentation
                    .map(|presentation| presentation.body_fields())
                    .unwrap_or_default();
                crate::result_schema::validate_action_result_schemas(
                    &format!("{service}.{name}"),
                    schemas,
                    &body_fields,
                    &mut errors,
                );
            }
            if action
                .presentation
                .as_ref()
                .is_some_and(|presentation| presentation.validate().is_err())
            {
                errors.push(format!(
                    "{service}.{name} declares an invalid response presentation"
                ));
            }
            if action.presentation.is_some() && matches!(action.io, ActionIo::RawDownload { .. }) {
                errors.push(format!(
                    "{service}.{name} streams its result and cannot declare a response presentation"
                ));
            }
            if let ActionIo::MultipartUpload { plan } = &action.io {
                for input in &plan.locator_inputs {
                    if action
                        .input_schema
                        .pointer(&format!("/properties/{input}"))
                        .is_none()
                        && !schema_mentions_property(&action.input_schema, input)
                    {
                        errors.push(format!(
                            "{service}.{name} upload locator input {input} is not an input property"
                        ));
                    }
                }
            }
            for pointer in &action.sensitive_output_pointers {
                if !pointer.starts_with("/result/") {
                    errors.push(format!(
                        "{service}.{name} sensitive output {pointer} must point into /result"
                    ));
                } else if !is_json_pointer(pointer) {
                    errors.push(format!(
                        "{service}.{name} sensitive output {pointer} is not a JSON pointer"
                    ));
                }
            }
            let mut audit_inputs = BTreeSet::new();
            for audit_input in &action.audit_inputs {
                let input = audit_input.input();
                if !audit_inputs.insert(input) {
                    errors.push(format!(
                        "{service}.{name} declares audit input {input} more than once"
                    ));
                }
                let label = audit_input.label();
                if label.trim().is_empty()
                    || label.len() > AUDIT_INPUT_LABEL_MAX_BYTES
                    || label.chars().any(char::is_control)
                {
                    errors.push(format!(
                        "{service}.{name} audit input {input} needs a label of at most {AUDIT_INPUT_LABEL_MAX_BYTES} bytes without control characters"
                    ));
                }
                let Some(schema) = action
                    .input_schema
                    .get("properties")
                    .and_then(Value::as_object)
                    .and_then(|properties| properties.get(input))
                else {
                    errors.push(format!(
                        "{service}.{name} audit input {input} is not a top-level input property"
                    ));
                    continue;
                };
                // A sensitive input schema root marks every input sensitive.
                if action
                    .input_schema
                    .get("x-agent-access-sensitive")
                    .and_then(Value::as_bool)
                    == Some(true)
                    || schema_has_key(schema, &|key, value| {
                        key == "x-agent-access-sensitive" && value.as_bool() == Some(true)
                    })
                {
                    errors.push(format!(
                        "{service}.{name} audit input {input} has a sensitive schema"
                    ));
                }
                if schema_has_key(schema, &|key, _| {
                    matches!(key, "$ref" | "$dynamicRef" | "$recursiveRef")
                }) {
                    errors.push(format!(
                        "{service}.{name} audit input {input} schema uses a reference"
                    ));
                }
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }
}

impl ServiceDescriptor {
    /// Every resource scope must bind a registered resource type and offer
    /// only selector forms that type supports.
    pub fn validate_resource_types(&self, registry: &crate::ResourceTypeRegistry) -> Vec<String> {
        let mut errors = Vec::new();
        for (scope, binding) in &self.resource_scopes {
            match binding {
                ResourceScopeCapabilities::Scalar {
                    resource_type,
                    selectors,
                } => {
                    let Some(descriptor) = registry.get(resource_type) else {
                        errors.push(format!("service {} scope {scope} uses unregistered resource type {resource_type}", self.service));
                        continue;
                    };
                    for selector in selectors {
                        if selector == "subtree"
                            || !descriptor.selector_kinds().contains(&selector.as_str())
                        {
                            errors.push(format!("service {} scalar scope {scope} offers unsupported selector {selector} for resource type {resource_type}", self.service));
                        }
                    }
                }
                ResourceScopeCapabilities::Containment(contract) => {
                    if contract.validate(registry).is_err() {
                        errors.push(format!(
                            "service {} scope {scope} has an invalid containment contract",
                            self.service
                        ));
                    }
                }
            }
        }
        if let Some(location) = &self.location_entry
            && (registry
                .get(location.normalizer())
                .is_none_or(|descriptor| !descriptor.has_location_normalizer())
                || location
                    .resource_types()
                    .iter()
                    .any(|resource_type| registry.get(resource_type).is_none()))
        {
            errors.push(format!(
                "service {} location entry references an unregistered normalizer or resource type",
                self.service
            ));
        }
        errors
    }
}

/// Whether every `~` in the pointer starts an RFC 6901 escape.
fn is_json_pointer(pointer: &str) -> bool {
    let mut characters = pointer.chars();
    while let Some(character) = characters.next() {
        if character == '~' && !matches!(characters.next(), Some('0' | '1')) {
            return false;
        }
    }
    true
}

/// Whether any object anywhere in `schema` has a member that `matches`.
fn schema_has_key(schema: &Value, matches: &dyn Fn(&str, &Value) -> bool) -> bool {
    match schema {
        Value::Object(object) => object
            .iter()
            .any(|(key, value)| matches(key, value) || schema_has_key(value, matches)),
        Value::Array(items) => items.iter().any(|value| schema_has_key(value, matches)),
        _ => false,
    }
}

/// Whether any `properties` object in a schema (including `oneOf`/`anyOf`
/// branches) declares the property.
fn schema_mentions_property(schema: &Value, property: &str) -> bool {
    match schema {
        Value::Object(object) => {
            object
                .get("properties")
                .and_then(Value::as_object)
                .is_some_and(|properties| properties.contains_key(property))
                || object
                    .values()
                    .any(|value| schema_mentions_property(value, property))
        }
        Value::Array(items) => items
            .iter()
            .any(|value| schema_mentions_property(value, property)),
        _ => false,
    }
}

/// Response header carrying a raw download's JSON metadata.
pub const RESULT_METADATA_HEADER: &str = "X-Agent-Access-Result-Metadata";

/// How an action exchanges data with callers beyond its JSON inputs and
/// result.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(
    tag = "type",
    rename_all = "snake_case",
    rename_all_fields = "camelCase"
)]
#[non_exhaustive]
pub enum ActionIo {
    Json,
    MultipartUpload {
        plan: MultipartUploadSpec,
    },
    RawDownload {
        metadata_header: String,
        metadata_encoding: HeaderEncoding,
    },
}

/// How a multipart upload action receives its files: the form fields that
/// carry them and the JSON metadata that describes them. See
/// [`attachment_upload_plan`] for the standard attachment plan.
#[non_exhaustive]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MultipartUploadSpec {
    pub role: String,
    pub metadata_pointer: String,
    pub field_name_prefix: String,
    pub min_files: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_files: Option<usize>,
    pub locator_inputs: Vec<String>,
    pub metadata_fields: Vec<String>,
    pub caller_content_type_allowed: bool,
}

impl MultipartUploadSpec {
    /// One or more `role` files in form fields named from
    /// `field_name_prefix`, described by the metadata at `metadata_pointer`.
    /// It has no locator inputs or metadata fields and the broker sets each
    /// part's content type, until the builders change that.
    pub fn new(
        role: impl Into<String>,
        metadata_pointer: impl Into<String>,
        field_name_prefix: impl Into<String>,
    ) -> Self {
        Self {
            role: role.into(),
            metadata_pointer: metadata_pointer.into(),
            field_name_prefix: field_name_prefix.into(),
            min_files: 1,
            max_files: None,
            locator_inputs: Vec::new(),
            metadata_fields: Vec::new(),
            caller_content_type_allowed: false,
        }
    }

    /// At least `min_files` and, when bounded, at most `max_files` files.
    pub fn with_file_count(mut self, min_files: usize, max_files: Option<usize>) -> Self {
        self.min_files = min_files;
        self.max_files = max_files;
        self
    }

    /// Action inputs that locate where the files go.
    pub fn with_locator_inputs(mut self, locator_inputs: Vec<String>) -> Self {
        self.locator_inputs = locator_inputs;
        self
    }

    /// Fields each file's metadata entry carries.
    pub fn with_metadata_fields(mut self, metadata_fields: Vec<String>) -> Self {
        self.metadata_fields = metadata_fields;
        self
    }

    /// Callers may set each part's content type.
    pub fn allowing_caller_content_type(mut self) -> Self {
        self.caller_content_type_allowed = true;
        self
    }
}

#[non_exhaustive]
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HeaderEncoding {
    Base64Json,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AttributionRepresentation, AttributionVerb, ResourceType, ServiceSurface};
    use serde_json::json;

    fn service(actions: Vec<ActionDescriptor>) -> ServiceDescriptor {
        ServiceDescriptor {
            service: "example".to_string(),
            display_name: "Example".to_string(),
            surface: ServiceSurface::Invoke,
            resource_scopes: BTreeMap::from([(
                "project".to_string(),
                ResourceScopeCapabilities::new(
                    ResourceType::new("example_project").unwrap(),
                    vec!["exact".to_string()],
                ),
            )]),
            actions,
            supplemental_permissions: Vec::new(),
            credentials: CredentialDescriptor::without_execution_credential(),
            presentation_body_limit: None,
            preferred_output_content_format: None,
            upstream_authority: None,
            location_entry: None,
        }
    }

    fn action(name: &str) -> ActionDescriptor {
        ActionDescriptor::new(
            name,
            "test action",
            json!({
                "type": "object",
                "properties": {"project": {"type": "string"}, "body": {"type": "string"}}
            }),
        )
        .scope("project")
        .credential_modes(["service"])
    }

    fn errors(actions: Vec<ActionDescriptor>) -> Vec<String> {
        service(actions).validate().err().unwrap_or_default()
    }

    fn gateway(actions: Vec<ActionDescriptor>) -> ServiceDescriptor {
        let mut descriptor = service(actions);
        descriptor.surface = ServiceSurface::Gateway {
            kind: "example".into(),
            broker_hosts: vec!["git.example".into()],
        };
        descriptor
    }

    #[test]
    fn supplemental_gateway_writes_publish_the_primary_relation() {
        let descriptor = gateway(vec![
            action("repo.push"),
            action("repo.tag.create").supplemental_to("repo.push"),
        ]);
        descriptor.validate().unwrap();
        let capabilities = serde_json::to_value(descriptor.capabilities()).unwrap();
        assert!(capabilities["actions"][0].get("supplementalTo").is_none());
        assert_eq!(capabilities["actions"][1]["supplementalTo"], "repo.push");
    }

    #[test]
    fn supplemental_modes_match_as_supported_sets_in_both_directions() {
        for modes in [
            vec!["service"],
            vec!["per_user"],
            vec!["service", "per_user"],
        ] {
            let descriptor = gateway(vec![
                action("repo.push").credential_modes(modes.clone()),
                action("repo.tag.create")
                    .credential_modes(modes.into_iter().rev())
                    .supplemental_to("repo.push"),
            ]);
            descriptor.validate().unwrap();
        }
        for (primary_mode, tag_mode) in [("service", "per_user"), ("per_user", "service")] {
            let descriptor = gateway(vec![
                action("repo.push").credential_modes([primary_mode]),
                action("repo.tag.create")
                    .credential_modes([tag_mode])
                    .supplemental_to("repo.push"),
            ]);
            assert!(
                descriptor
                    .validate()
                    .unwrap_err()
                    .iter()
                    .any(|error| error.contains("supplementalTo"))
            );
        }
    }

    #[test]
    fn supplemental_relations_require_one_level_same_scope_gateway_writes() {
        for (primary, supplemental) in [
            (
                action("repo.push"),
                action("repo.tag.create").supplemental_to("missing"),
            ),
            (
                action("repo.push"),
                action("repo.tag.create").supplemental_to("repo.tag.create"),
            ),
            (
                action("repo.push").read_only(),
                action("repo.tag.create").supplemental_to("repo.push"),
            ),
            (
                action("repo.push"),
                action("repo.tag.create")
                    .read_only()
                    .supplemental_to("repo.push"),
            ),
            (
                action("repo.push"),
                action("repo.tag.create")
                    .scope("other")
                    .supplemental_to("repo.push"),
            ),
            (
                action("repo.push"),
                action("repo.tag.create")
                    .credential_modes(["per_user"])
                    .supplemental_to("repo.push"),
            ),
            (
                action("repo.push").supplemental_to("repo.tag.create"),
                action("repo.tag.create").supplemental_to("repo.push"),
            ),
            (
                action("repo.push").supplemental_to("repo.base"),
                action("repo.tag.create").supplemental_to("repo.push"),
            ),
        ] {
            let mut descriptor = gateway(vec![action("repo.base"), primary, supplemental]);
            descriptor.resource_scopes.insert(
                "other".into(),
                ResourceScopeCapabilities::new(
                    ResourceType::new("other_project").unwrap(),
                    vec!["exact".into()],
                ),
            );
            assert!(
                descriptor
                    .validate()
                    .unwrap_err()
                    .iter()
                    .any(|error| error.contains("supplementalTo"))
            );
        }
        let descriptor = service(vec![
            action("repo.push"),
            action("repo.tag.create").supplemental_to("repo.push"),
        ]);
        assert!(
            descriptor
                .validate()
                .unwrap_err()
                .iter()
                .any(|error| error.contains("supplementalTo"))
        );
        let mut descriptor = gateway(vec![
            action("repo.push"),
            action("repo.tag.create").supplemental_to("repo.push"),
        ]);
        for action in &mut descriptor.actions {
            action.resource_scope = None;
        }
        assert!(
            descriptor
                .validate()
                .unwrap_err()
                .iter()
                .any(|error| error.contains("supplementalTo"))
        );
    }

    #[test]
    fn project_verification_declares_one_input_and_a_per_user_scalar_scope() {
        let mut descriptor = service(vec![action("item.view").credential_modes(["per_user"])])
            .with_credentials(CredentialDescriptor::default().with_project_verification("project"));
        descriptor.validate().unwrap();
        let capabilities = descriptor.capabilities();
        assert!(capabilities.credential_verification_supported);
        assert_eq!(capabilities.credential_verification_inputs, ["projectKey"]);

        for credentials in [
            CredentialDescriptor::default().verification_input("projectKey"),
            CredentialDescriptor::default().with_project_verification("undeclared"),
            CredentialDescriptor::default()
                .with_project_verification("project")
                .without_verification(),
            CredentialDescriptor::default()
                .with_project_verification("project")
                .verification_input("repository"),
        ] {
            let invalid = descriptor.clone().with_credentials(credentials);
            assert!(invalid.validate().is_err(), "{:?}", invalid.credentials);
        }

        descriptor.actions = vec![action("item.view")];
        assert!(descriptor.validate().is_err());
    }

    #[test]
    fn job_verification_requires_the_controller_job_pair_and_one_scalar_scope() {
        let expected = ["controller", "job"];
        let credentials = CredentialDescriptor::default().with_job_verification("job");
        let mut descriptor = service(vec![action("job.view").credential_modes(["per_user"])])
            .with_credentials(credentials);
        let scope = descriptor.resource_scopes.remove("project").unwrap();
        descriptor.resource_scopes.insert("job".into(), scope);
        descriptor.actions[0].resource_scope = Some("job".into());
        descriptor.validate().unwrap();
        assert_eq!(descriptor.credential_verification_inputs(), expected);

        for credentials in [
            CredentialDescriptor::default()
                .verification_input("controller")
                .verification_input("job"),
            CredentialDescriptor::default().with_job_verification("unknown"),
            CredentialDescriptor::default()
                .with_job_verification("job")
                .verification_input("repository"),
            CredentialDescriptor::default()
                .with_project_verification("job")
                .with_job_verification("job"),
        ] {
            let invalid = descriptor.clone().with_credentials(credentials);
            assert!(invalid.validate().is_err(), "{:?}", invalid.credentials);
        }
    }

    #[test]
    fn extended_documentation_must_be_an_object() {
        assert!(
            errors(vec![
                action("item.view").documentation(json!({"examples": []}))
            ])
            .is_empty()
        );
        assert!(
            errors(vec![action("item.view").documentation(json!("invalid"))])
                .iter()
                .any(|error| error.contains("documentation must be an object"))
        );
    }

    #[test]
    fn capability_read_only_requires_explicit_backend_classification() {
        // Names do not classify tools: an unreviewed "read" remains potentially writable.
        let unreviewed = action("item.read").capabilities();
        let reviewed = action("item.view").read_only().capabilities();
        assert!(!unreviewed.read_only);
        assert!(reviewed.read_only);
        assert_eq!(serde_json::to_value(unreviewed).unwrap()["readOnly"], false);
        assert_eq!(serde_json::to_value(reviewed).unwrap()["readOnly"], true);
    }

    #[test]
    fn token_only_is_an_explicit_opt_in() {
        assert!(!action("item.token").token_only);
        let marked = action("item.token").token_only();
        assert!(marked.token_only);
        assert_eq!(errors(vec![marked]), Vec::<String>::new());
    }

    #[test]
    fn listing_metadata_is_explicit_and_requires_a_matching_read_collection() {
        let resource_type = ResourceType::new("example_project").unwrap();
        let ordinary = action("project.list")
            .read_only()
            .native_search(NativeSearchEnforcement::ResultFiltered);
        assert!(ordinary.listing_of.is_none());
        assert!(
            serde_json::to_value(ordinary.capabilities())
                .unwrap()
                .get("listingOf")
                .is_none()
        );
        let listing = ordinary.clone().listing_of(resource_type.clone());
        assert!(errors(vec![listing.clone()]).is_empty());
        let mut second_listing = listing.clone();
        second_listing.action = "project.enumerate".into();
        assert!(errors(vec![listing.clone(), second_listing]).is_empty());
        assert_eq!(listing.capabilities().listing_of, Some(resource_type));
        assert_eq!(
            serde_json::to_value(listing.capabilities()).unwrap()["listingOf"],
            "example_project"
        );

        let mut unscoped = listing.clone();
        unscoped.resource_scope = None;
        let mut write = listing.clone();
        write.read_only = false;
        let mut ordinary_read = listing.clone();
        ordinary_read.native_search = None;
        for invalid in [
            unscoped,
            write,
            ordinary_read,
            listing.clone().raw_download(),
            listing.clone().resource_attributes(),
            listing.listing_of(ResourceType::new("other_project").unwrap()),
        ] {
            assert!(
                errors(vec![invalid])
                    .iter()
                    .any(|error| error.contains("listingOf requires"))
            );
        }
    }

    #[test]
    fn imported_listing_metadata_uses_the_same_scope_contract_without_native_search() {
        let mut imported = action("project.list")
            .read_only()
            .listing_of(ResourceType::new("example_project").unwrap());
        imported.scoped_mcp_name_source = ScopedMcpNameSource::Imported {
            name: Some("list_projects".into()),
        };
        assert!(errors(vec![imported]).is_empty());
    }

    #[test]
    fn universal_reach_is_native_scoped_read_only_and_not_a_catalog_capability() {
        let ordinary = action("item.view").read_only();
        assert!(!ordinary.reports_universal_reach);
        let marked = ordinary.clone().reports_universal_reach();
        assert!(marked.reports_universal_reach);
        assert!(errors(vec![marked.clone()]).is_empty());
        assert_eq!(ordinary.capabilities(), marked.capabilities());

        let mut unscoped = marked.clone();
        unscoped.resource_scope = None;
        let mut write = marked.clone();
        write.read_only = false;
        let mut imported = marked.clone();
        imported.scoped_mcp_name_source = ScopedMcpNameSource::Imported {
            name: Some("upstream-view".into()),
        };
        for invalid in [
            unscoped,
            write,
            imported,
            marked.clone().resource_attributes(),
            marked
                .clone()
                .native_search(NativeSearchEnforcement::UpstreamConstrained),
            marked.native_search(NativeSearchEnforcement::ResultFiltered),
        ] {
            assert!(
                errors(vec![invalid])
                    .iter()
                    .any(|error| error.contains("universal reach requires")),
            );
        }
    }

    #[test]
    fn companion_reads_are_direct_native_same_scope_json_reads() {
        let source = action("item.view").read_only().companion_read("item.list");
        let target = action("item.list").read_only();
        assert!(errors(vec![source.clone(), target.clone()]).is_empty());
        assert_eq!(source.capabilities().companion_read_actions, ["item.list"]);
        assert!(action("plain").companion_read_actions.is_empty());
        for invalid in [
            source.clone().companion_read("item.list"),
            source.clone().companion_read("item.view"),
            source.clone().companion_read(""),
            source.clone().companion_read("unknown"),
            source.clone().companion_read("bad action"),
            source.clone().raw_download(),
            source.clone().resource_attributes(),
            source
                .clone()
                .native_search(NativeSearchEnforcement::ResultFiltered),
        ] {
            assert!(!errors(vec![invalid, target.clone()]).is_empty());
        }
        let mut unscoped = target.clone();
        unscoped.resource_scope = None;
        let mut write = target.clone();
        write.read_only = false;
        let mut imported = target.clone();
        imported.scoped_mcp_name_source = ScopedMcpNameSource::Imported {
            name: Some("list".into()),
        };
        for invalid in [
            unscoped,
            write,
            imported,
            target.clone().raw_download(),
            target.clone().resource_attributes(),
            target
                .clone()
                .native_search(NativeSearchEnforcement::ResultFiltered),
        ] {
            assert!(
                errors(vec![source.clone(), invalid])
                    .iter()
                    .any(|error| error.contains("companion read"))
            );
        }
        // The declaration is a flat set. A target may itself declare a
        // companion, but that does not change the source's declaration.
        let target = target.companion_read("item.body");
        assert!(errors(vec![source, target, action("item.body").read_only()]).is_empty());
    }

    #[test]
    fn well_formed_descriptors_pass() {
        assert_eq!(
            errors(vec![
                action("item.view").lookup(LookupRequirement::ScopeResolution),
                action("item.comment").attribution(AttributionCapability::required(
                    AttributionVerb::Add,
                    "body",
                    AttributionRepresentation::GitlabMarkdown,
                )),
                action("item.token").sensitive_output("/result/token~1value"),
            ]),
            Vec::<String>::new()
        );
    }

    #[test]
    fn delegated_services_describe_their_connection() {
        let with = |description: &'static str| {
            let mut service = service(vec![action("item.view")]);
            service.credentials = CredentialDescriptor::default().delegated(description);
            service.validate().err().unwrap_or_default()
        };
        assert_eq!(with("Lets agents read items."), Vec::<String>::new());
        let too_long: &'static str = Box::leak("x".repeat(513).into_boxed_str());
        for description in ["", "   ", too_long] {
            assert_eq!(
                with(description),
                ["service example needs a delegated connection description of at most 512 bytes"]
            );
        }
    }

    #[test]
    fn token_profiles_are_declared_once_with_bounded_labels() {
        let with = |credentials: CredentialDescriptor| {
            let mut service = service(vec![action("item.view")]);
            service.credentials = credentials;
            service.validate().err().unwrap_or_default()
        };
        assert_eq!(
            with(
                CredentialDescriptor::default()
                    .profile("site-token", "basic_api_token")
                    .with_profile(
                        CredentialProfile::new("routed-token", "bearer_token")
                            .with_label("Routed token")
                            .route_bound()
                    )
            ),
            Vec::<String>::new()
        );
        // A route-bound duplicate after an unrestricted declaration, or any
        // other repeat, is rejected rather than shadowed.
        for duplicate in [
            CredentialProfile::new("routed-token", "bearer_token").route_bound(),
            CredentialProfile::new("routed-token", "basic_api_token"),
            CredentialProfile::new("routed-token", "bearer_token").with_label("Other"),
        ] {
            assert_eq!(
                with(
                    CredentialDescriptor::default()
                        .profile("routed-token", "bearer_token")
                        .with_profile(duplicate)
                ),
                ["service example declares token profile routed-token more than once"]
            );
        }
        let too_long: &'static str = Box::leak("x".repeat(129).into_boxed_str());
        for label in ["", " ", too_long] {
            assert_eq!(
                with(CredentialDescriptor::default().with_profile(
                    CredentialProfile::new("site-token", "basic_api_token").with_label(label)
                )),
                ["service example token profile site-token needs a label of at most 128 bytes"]
            );
        }
    }

    #[test]
    fn input_schemas_must_compile_and_describe_objects() {
        let mut invalid_pattern = action("item.view");
        invalid_pattern.input_schema = json!({
            "type": "object",
            "properties": {"project": {"type": "string", "pattern": "("}}
        });
        let mut not_an_object = action("item.list");
        not_an_object.input_schema = json!({"type": "array"});
        let errors = errors(vec![invalid_pattern, not_an_object]);
        assert_eq!(errors.len(), 2, "{errors:?}");
        assert!(errors[0].starts_with("example.item.view input schema is invalid"));
        assert_eq!(
            errors[1],
            "example.item.list input schema must describe an object"
        );
    }

    #[test]
    fn audit_inputs_are_declared_in_order_and_hidden_from_capabilities() {
        let plain = action("item.comment");
        let declared = plain
            .clone()
            .audit_input("project", "Project")
            .audit_input(String::from("body"), String::from("Body"));
        assert_eq!(
            declared.audit_inputs,
            [
                AuditInput::new("project", "Project"),
                AuditInput::new("body", "Body")
            ]
        );
        assert_eq!(declared.audit_inputs[0].input(), "project");
        assert_eq!(declared.audit_inputs[0].label(), "Project");
        assert!(plain.audit_inputs.is_empty());
        assert_eq!(plain.capabilities(), declared.capabilities());
        assert_eq!(errors(vec![declared]), Vec::<String>::new());
    }

    #[test]
    fn audit_inputs_name_unique_top_level_properties() {
        let mut nested = action("item.nested");
        nested.input_schema = json!({
            "type": "object",
            "properties": {"target": {
                "type": "object",
                "properties": {"project": {"type": "string"}}
            }}
        });
        assert_eq!(
            errors(vec![
                action("item.view").audit_input("issue", "Issue"),
                nested.audit_input("project", "Project"),
                action("item.edit")
                    .audit_input("project", "Project")
                    .audit_input("project", "Other project"),
            ]),
            [
                "example.item.view audit input issue is not a top-level input property",
                "example.item.nested audit input project is not a top-level input property",
                "example.item.edit declares audit input project more than once",
            ]
        );
    }

    #[test]
    fn audit_input_labels_are_short_printable_text() {
        let longest = "x".repeat(64);
        assert!(errors(vec![action("item.view").audit_input("project", longest)]).is_empty());
        // 63 ASCII bytes plus a two-byte character: 65 bytes in 64 characters.
        let too_long = format!("{}é", "x".repeat(63));
        for label in ["", "   ", too_long.as_str(), "Pro\nject", "Pro\u{7}ject"] {
            assert_eq!(
                errors(vec![action("item.view").audit_input("project", label)]),
                [
                    "example.item.view audit input project needs a label of at most 64 bytes without control characters"
                ],
                "{label:?}"
            );
        }
    }

    #[test]
    fn audit_inputs_reject_sensitive_or_referenced_schemas() {
        let with_property = |property: Value| {
            let mut action = action("item.view").audit_input("project", "Project");
            action.input_schema = json!({
                "type": "object",
                "$defs": {"key": {"$dynamicAnchor": "key", "type": "string"}},
                "properties": {"project": property, "token": {
                    "type": "string", "x-agent-access-sensitive": true
                }}
            });
            errors(vec![action])
        };
        // A sensitive sibling does not affect the declared property, and an
        // explicit false marker is not sensitive.
        assert!(
            with_property(json!({"type": "string", "x-agent-access-sensitive": false})).is_empty()
        );
        for sensitive in [
            json!({"type": "string", "x-agent-access-sensitive": true}),
            json!({"type": "object", "properties": {
                "secret": {"type": "string", "x-agent-access-sensitive": true}
            }}),
            json!({"anyOf": [
                {"type": "string"},
                {"type": "array", "items": {"x-agent-access-sensitive": true}}
            ]}),
        ] {
            assert_eq!(
                with_property(sensitive),
                ["example.item.view audit input project has a sensitive schema"]
            );
        }
        let mut root_sensitive = action("item.view").audit_input("project", "Project");
        root_sensitive.input_schema = json!({
            "type": "object",
            "x-agent-access-sensitive": true,
            "properties": {"project": {"type": "string"}}
        });
        assert_eq!(
            errors(vec![root_sensitive]),
            ["example.item.view audit input project has a sensitive schema"]
        );
        for referenced in [
            json!({"$ref": "#/$defs/key"}),
            json!({"type": "array", "items": {"$ref": "#/$defs/key"}}),
            json!({"oneOf": [{"type": "string"}, {"$dynamicRef": "#key"}]}),
        ] {
            assert_eq!(
                with_property(referenced),
                ["example.item.view audit input project schema uses a reference"]
            );
        }
    }

    #[test]
    fn result_schemas_are_validated_against_the_profile_and_presentation() {
        use crate::presentation::{
            ActionPresentation, BodyPathSegment, EmbeddedBody, EmbeddedBodyCodec,
            OutputContentFormat, RenderBudget, RenderError, SelectedContent,
        };
        struct Codec;
        impl EmbeddedBodyCodec for Codec {
            fn supported_formats(&self) -> &'static [OutputContentFormat] {
                &[OutputContentFormat::Text]
            }
            fn select(
                &self,
                _source: &Value,
                _format: OutputContentFormat,
                _max_body_bytes: u64,
                _budget: &mut RenderBudget,
            ) -> Result<Option<SelectedContent>, RenderError> {
                Ok(None)
            }
        }
        static CODEC: Codec = Codec;
        static BODIES: [EmbeddedBody; 1] = [EmbeddedBody::new(
            &[BodyPathSegment::Field("comments"), BodyPathSegment::Each],
            "body",
            &CODEC,
        )];
        let presented = |schemas| {
            action("item.view")
                .presentation(Some(ActionPresentation::new(
                    &BODIES,
                    &[OutputContentFormat::Text],
                    OutputContentFormat::Text,
                )))
                .result_schemas(schemas)
        };
        let comments = json!({"type": "object", "properties": {"comments": {
            "type": "array", "items": {"type": "object", "properties": {"body": {"type": "string"}}}
        }}});
        assert_eq!(
            errors(vec![presented(ActionResultSchemas::new(comments))]),
            Vec::<String>::new()
        );
        // A presentation and its schema cannot drift: every owner resolves.
        assert_eq!(
            errors(vec![presented(ActionResultSchemas::new(
                json!({"type": "object"})
            ))]),
            [
                "example.item.view success result schema does not resolve body field /result/comments/*/body"
            ]
        );
        // The error schema need not carry the owner.
        assert_eq!(
            errors(vec![presented(
                ActionResultSchemas::new(json!({"type": "object", "properties": {"comments": {
                    "type": "array", "items": {"type": "object", "properties":{"body":{"type":"string"}}}
                }}}))
                .with_error(json!({"type": "object", "properties": {"code": {"type": "string"}}}))
            )]),
            Vec::<String>::new()
        );
        assert_eq!(
            errors(vec![action("item.list").result_schemas(ActionResultSchemas::new(
                json!({"type": "object", "properties": {"when": {"type": "string", "format": "date-time"}}})
            ))]),
            ["example.item.list success result schema: /properties/when uses keyword format outside the result schema profile"]
        );
        // Schemas are optional and never part of capability discovery.
        let plain = action("item.view");
        let declared = plain
            .clone()
            .result_schemas(ActionResultSchemas::new(json!({"type": "object"})));
        assert_eq!(plain.capabilities(), declared.capabilities());
        assert!(errors(vec![plain]).is_empty());
    }

    #[test]
    fn impossible_combinations_are_rejected() {
        let mut unscoped_lookup = action("item.view").lookup(LookupRequirement::ScopeResolution);
        unscoped_lookup.resource_scope = None;
        let presented_download = action("item.download").raw_download().presentation(Some(
            crate::presentation::ActionPresentation::new(
                &[],
                &[OutputContentFormat::Text],
                OutputContentFormat::Text,
            ),
        ));
        let malformed_pointer = action("item.token").sensitive_output("/result/~2");
        assert_eq!(
            errors(vec![unscoped_lookup, presented_download, malformed_pointer,]),
            [
                "example.item.view resolves its resource scope by lookup but declares no resource scope",
                "example.item.download declares an invalid response presentation",
                "example.item.download streams its result and cannot declare a response presentation",
                "example.item.token sensitive output /result/~2 is not a JSON pointer",
            ]
        );
    }
}

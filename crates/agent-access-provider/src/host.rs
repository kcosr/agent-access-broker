//! The host cooperation ports: what the Broker host implements and calls to
//! build providers and run their hooks.
//!
//! This module is public and supported, and it is a cooperation contract, not
//! a sandbox. Every module a distribution links is trusted with the whole
//! process; these ports keep cooperating modules on the documented path and
//! catch mistakes, but nothing here can prove which component called them.
//! Rust visibility cannot make the host a friend of SDK internals, so the
//! host-only constructors and scopes are public here, in one documented place,
//! instead of on the types they produce. A provider only consumes what they
//! produce; provider tests may implement or call them (`test_support` builds
//! on them).
//!
//! The ports are:
//!
//! - **The network factory contract**: [`UpstreamClientFactory`] builds each
//!   upstream client from a [`ClientTransportSpec`] and returns a
//!   [`TransportClient`] with its sanitized route, applying
//!   [`configure_client_profile`]. [`build_context`] lends the factory, the
//!   generation's limits, the active attribution and the optional
//!   service-scoped signing key to a backend's build.
//! - **Admitted request values**: [`scope_request`] for scope resolution,
//!   [`basic_credential`] and [`bearer_credential`] for static material,
//!   with [`credential_with_profile`] naming the token profile it was stored
//!   or configured as,
//!   [`admitted_request`] for the admission decision, with
//!   [`admitted_inputs`] sharing its inputs back with the host,
//!   [`spooled_body_part`] and
//!   [`spooled_body_file`] for body parts the host spooled to disk,
//!   [`invocation`] for the final invocation built after staging, and
//!   [`with_output_content_format`] for its admitted output format.
//! - **Initial scopes**: [`with_correlation_context`] and
//!   [`with_provider_context`] set the correlation and provider action that
//!   upstream requests carry; [`hook_context`] and [`with_hook_context`] run a
//!   provider hook whose outcomes the host then checks with its
//!   [`HookContext`] ([`ContractViolation`]); [`provider_finalization_context`]
//!   and [`with_provider_finalization`] set the operation deadline and its
//!   bounded finalization marker. [`InvocationScope`](crate::InvocationScope)
//!   carries all of them onto spawned work.
//! - **Signer wrapping**: [`service_signing_key`] scopes the host's stable key
//!   to one service.
//! - **Delegated-lease wrapping**: [`delegated_credential`] lends a host
//!   [`DelegatedLease`] to one invocation, under the
//!   [`delegated_binding_id`] the host derived for it.
//! - **The host-origin failure port**: [`port_failure`] marks a failure one of
//!   the [`HostPort`]s produced, which providers pass on unchanged.
//! - **Host request authorization**: [`authorize_host_request`] adds an
//!   [`UpstreamAuthorization`](crate::UpstreamAuthorization) to a request the
//!   host sends with its own client, such as the Git smart HTTP gateway's,
//!   and [`token_as_basic`] presents token material there as HTTP Basic with
//!   a configured username. Both are host-only: provider, adapter, reference
//!   and helper crates never use them, and
//!   `scripts/check-crate-boundaries.mjs` rejects them there.
//!
//! Nothing here resolves secret references, loads keys or TLS files, reads the
//! process environment or touches a store: those stay inside the host. Nothing
//! here returns credential material either. The host keeps the plaintext it
//! decrypts, and the credentials these ports build present it upstream only
//! as an [`UpstreamAuthorization`](crate::UpstreamAuthorization).
use crate::{
    AdmittedContext, AdmittedRequest, BrokerBodyPart, BrokerBodyPartFile, BuildContext,
    ClientProfile, ContainmentAuthorization, ContainmentBoundary,
    ContainmentCollectionAuthorization, ContainmentError, ContainmentEvidence,
    ContainmentEvidenceLevel, ContainmentScopeCapabilities, CorrelationContext, CredentialMode,
    CredentialPlacement, Decision, DelegatedBindingId, DelegatedCredential, DelegatedLease,
    EgressDeclaration, EgressRoute, ExecutionAccess, ExecutionCredential, HookPhase,
    InvocationAuthority, InvocationIdentity, LocalScopeRequest, LookupAccess,
    ProviderAttributionConfig, ProviderError, ProviderFinalizationContext, ProviderInvocation,
    ProviderLimits, ProviderReasonDefinition, ProviderState, ReasonCode, ResourceAttributes,
    ResourceTypeRegistry, ScopeRequest, StableSigningKey, TypedResourceSelector,
};
use serde_json::Value;
use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use url::Url;

pub use crate::admitted::with_output_content_format;
pub use crate::contract::{ContractViolation, HookContext};
pub use crate::correlation::{with_correlation_context, with_provider_context};
pub use crate::finalization::with_provider_finalization;
pub use crate::signing::service_signing_key;

/// Constructs configured upstream HTTP clients for one runtime generation.
///
/// The host's implementation captures the generation's limits, outbound TLS
/// trust and proxy environment, together with the category of the caller it
/// serves: the host's OAuth manager, or one native registration with its
/// development-only marker. A spec's label or provider identity never changes
/// that category.
///
/// Every returned client applies the requested [`ClientProfile`] (see
/// [`configure_client_profile`]), never follows a redirect on its own, and is
/// routed as its [`EgressDeclaration`] asks. A route the host does not grant to
/// this caller fails construction instead of silently routing elsewhere.
pub trait UpstreamClientFactory: Send + Sync {
    /// Builds the client `spec` describes, or explains why the host refuses
    /// or cannot build it.
    fn build_client(
        &self,
        spec: &ClientTransportSpec<'_>,
    ) -> Result<TransportClient, UpstreamClientFactoryError>;
}

/// What one upstream client needs from the host transport. The SDK builds it
/// from an [`UpstreamClientSpec`](crate::UpstreamClientSpec); a factory only
/// reads it.
#[derive(Debug, Clone, Copy)]
pub struct ClientTransportSpec<'a> {
    label: &'a str,
    provider: &'static str,
    base: &'a Url,
    egress: EgressDeclaration<'a>,
    profile: ClientProfile,
}

impl<'a> ClientTransportSpec<'a> {
    pub(crate) fn new(
        label: &'a str,
        provider: &'static str,
        base: &'a Url,
        egress: EgressDeclaration<'a>,
        profile: ClientProfile,
    ) -> Self {
        Self {
            label,
            provider,
            base,
            egress,
            profile,
        }
    }

    /// The configuration path naming the client in diagnostics, such as
    /// `providers.jira.egress_proxy`. It is safe to show and decides nothing.
    pub fn label(&self) -> &'a str {
        self.label
    }

    /// The `provider` the client's traces record. It decides nothing.
    pub fn provider(&self) -> &'static str {
        self.provider
    }

    /// The service's base URL, whose origin the route is selected for.
    pub fn base(&self) -> &'a Url {
        self.base
    }

    /// The route the provider asks for; the factory decides whether this
    /// caller may have it.
    pub fn egress(&self) -> EgressDeclaration<'a> {
        self.egress
    }

    /// The time and retry profile the client must apply.
    pub fn profile(&self) -> ClientProfile {
        self.profile
    }
}

/// Host ownership for an HTTP request. Each physical send, including a
/// redirect or retry, needs a new transfer. The host releases any database
/// locks before returning it.
#[async_trait::async_trait]
pub trait TransferAuthority: Send + Sync {
    /// Refusal happens before dispatch and must retain the host failure.
    /// `delegated_version` identifies the access used to construct this
    /// send's authorization, including a refreshed or redirected request.
    async fn start(
        &self,
        delegated_version: Option<&str>,
    ) -> Result<Arc<dyn OutboundTransfer>, ProviderError>;
}

/// A single outbound effect, held until the response body ends or is dropped.
#[async_trait::async_trait]
pub trait OutboundTransfer: Send + Sync {
    /// Recheck local admission after the last await, just before sending.
    fn check_dispatch(&self) -> Result<(), ProviderError>;

    /// Check each frame, even when a pause resumes before a timer has fired.
    fn can_continue(&self) -> bool;

    /// Wakes blocked headers, uploads and response readers on loss of authority.
    /// A bounded response needed to settle an outstanding grant may finish.
    async fn interrupted(&self);
}

/// A configured client and the sanitized route its traffic takes.
#[derive(Clone)]
pub struct TransportClient {
    pub(crate) client: reqwest::Client,
    pub(crate) route: EgressRoute,
    pub(crate) authority: Option<Arc<dyn TransferAuthority>>,
}

impl fmt::Debug for TransportClient {
    fn fmt(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt.debug_struct("TransportClient")
            .field("route", &self.route)
            .finish_non_exhaustive()
    }
}

impl TransportClient {
    /// A client the factory configured, with the route its traffic takes.
    pub fn new(client: reqwest::Client, route: EgressRoute) -> Self {
        Self {
            client,
            route,
            authority: None,
        }
    }

    /// Bind this client to a host that requires per-send admission.
    pub fn with_authority(mut self, authority: Arc<dyn TransferAuthority>) -> Self {
        self.authority = Some(authority);
        self
    }

    /// The route used for audit. A factory that records the route must
    /// forward the original client including its authority.
    pub fn route(&self) -> &EgressRoute {
        &self.route
    }
}

/// Why the host could not construct a client. Providers treat the cause as
/// opaque; the host recovers its own diagnostics from it.
pub struct UpstreamClientFactoryError(Box<dyn Error + Send + Sync>);

impl UpstreamClientFactoryError {
    /// Wraps the host's own cause, which travels to the host's diagnostics
    /// as the source of the provider's build error.
    pub fn new(cause: impl Into<Box<dyn Error + Send + Sync>>) -> Self {
        Self(cause.into())
    }

    /// The host's cause.
    pub fn into_cause(self) -> Box<dyn Error + Send + Sync> {
        self.0
    }
}

impl fmt::Debug for UpstreamClientFactoryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("UpstreamClientFactoryError")
            .field(&self.0)
            .finish()
    }
}

impl fmt::Display for UpstreamClientFactoryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl Error for UpstreamClientFactoryError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.0.source()
    }
}

/// The context a backend builds its provider from for one runtime generation:
/// the generation's limits, the client factory serving this backend, the
/// attribution its configuration activates and the optional stable signing
/// key, which must already be scoped to the backend's service with
/// [`service_signing_key`].
pub fn build_context<'a>(
    limits: &'a ProviderLimits,
    clients: &'a dyn UpstreamClientFactory,
    attribution: ProviderAttributionConfig,
    stable_signing_key: Option<Arc<dyn StableSigningKey>>,
) -> BuildContext<'a> {
    BuildContext {
        limits,
        clients,
        attribution,
        stable_signing_key,
    }
}

/// Applies `profile`'s time bounds and retry policy, measured against
/// `limits`, and disables automatic redirects. Every
/// [`UpstreamClientFactory`] applies it to the clients it builds.
pub fn configure_client_profile(
    builder: reqwest::ClientBuilder,
    profile: ClientProfile,
    limits: &ProviderLimits,
) -> reqwest::ClientBuilder {
    let timeout = Duration::from_millis(limits.request_timeout_ms);
    let builder = builder.redirect(reqwest::redirect::Policy::none());
    match profile {
        ClientProfile::Request => builder.timeout(timeout),
        ClientProfile::SingleAttempt => builder.timeout(timeout).retry(reqwest::retry::never()),
        ClientProfile::Stream => builder,
        ClientProfile::Upload => builder.connect_timeout(timeout),
        ClientProfile::Bounded { total, connect } => builder
            .timeout(total)
            .connect_timeout(connect)
            .retry(reqwest::retry::never()),
    }
}

/// The host's inputs for one scope-resolution request: the caller's inputs, the
/// host-selected execution context, minimal identity, correlation and the
/// lookup access the host selected, if any.
///
/// Intentionally exhaustive: the host supplies every input, so a new one
/// fails to compile until the host provides it.
#[derive(Clone, Copy)]
pub struct ScopeRequestParts<'a> {
    pub service: &'a str,
    pub action: &'a str,
    pub inputs: &'a Value,
    pub execution_context: &'a str,
    pub identity: &'a InvocationIdentity,
    pub correlation: &'a CorrelationContext,
    pub lookup_access: Option<&'a LookupAccess>,
    pub containment_evidence_level: ContainmentEvidenceLevel,
    pub containment_roots: &'a [TypedResourceSelector],
    pub locator_state: Option<&'a ProviderState>,
}

impl std::fmt::Debug for ScopeRequestParts<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        crate::scope::fmt_scope_request_debug(scope_request(*self), "ScopeRequestParts", f)
    }
}

/// The request a provider's scope resolution receives. It carries no admitted
/// authority and no execution credential.
pub fn scope_request(parts: ScopeRequestParts<'_>) -> ScopeRequest<'_> {
    ScopeRequest {
        service: parts.service,
        action: parts.action,
        inputs: parts.inputs,
        execution_context: parts.execution_context,
        identity: parts.identity,
        correlation: parts.correlation,
        lookup_access: parts.lookup_access,
        containment_evidence_level: parts.containment_evidence_level,
        containment_roots: parts.containment_roots,
        locator_state: parts.locator_state,
    }
}

/// Every host-owned input to local locator validation. Intentionally exhaustive:
/// the host must account for every security-relevant local binding.
pub struct LocalScopeRequestParts<'a> {
    pub service: &'a str,
    pub action: &'a str,
    pub inputs: &'a Value,
    pub execution_context: &'a str,
    pub identity: &'a InvocationIdentity,
    pub correlation: &'a CorrelationContext,
}
pub fn local_scope_request(parts: LocalScopeRequestParts<'_>) -> LocalScopeRequest<'_> {
    LocalScopeRequest {
        service: parts.service,
        action: parts.action,
        inputs: parts.inputs,
        execution_context: parts.execution_context,
        identity: parts.identity,
        correlation: parts.correlation,
    }
}

/// Validates and seals the exact operation evidence the host has admitted.
pub fn containment_authorization(
    site_origin: &str,
    contract: ContainmentScopeCapabilities,
    evidence: ContainmentEvidence,
    registry: &ResourceTypeRegistry,
    evidence_level: ContainmentEvidenceLevel,
    authority_digest: String,
) -> Result<ContainmentAuthorization, ContainmentError> {
    ContainmentAuthorization::new(
        site_origin,
        contract,
        evidence,
        registry,
        evidence_level,
        authority_digest,
    )
}

/// Seals the effective collection boundaries and independent token ceiling.
/// Providers never select or rerank the supplied boundaries.
#[allow(clippy::too_many_arguments)]
pub fn containment_collection_authorization(
    site_origin: &str,
    contract: ContainmentScopeCapabilities,
    grant_boundaries: Vec<ContainmentBoundary>,
    token_boundary: Option<ContainmentBoundary>,
    registry: &ResourceTypeRegistry,
    evidence_level: ContainmentEvidenceLevel,
    authority_digest: String,
) -> Result<ContainmentCollectionAuthorization, ContainmentError> {
    ContainmentCollectionAuthorization::new(
        site_origin,
        contract,
        grant_boundaries,
        token_boundary,
        registry,
        evidence_level,
        authority_digest,
    )
}

/// Local validation may not return upstream, result, object or audit details.
/// Call after checking the local hook reason contract.
pub fn strip_scope_locator_details(mut error: ProviderError) -> ProviderError {
    error.result = None;
    error.audit = None;
    error.object_ids = None;
    error.upstream_status = None;
    error.upstream_duration_ms = None;
    error
}

/// A `basic_api_token` credential from the host's validated material.
pub fn basic_credential(username: String, token: String) -> ExecutionCredential {
    ExecutionCredential::basic(username, token)
}

/// A `bearer_token` credential from the host's validated material.
pub fn bearer_credential(token: String) -> ExecutionCredential {
    ExecutionCredential::bearer(token)
}

/// `credential` as the token profile `profile` it was stored or configured
/// as, which [`ExecutionCredential::profile`] reports.
pub fn credential_with_profile(
    credential: ExecutionCredential,
    profile: impl Into<String>,
) -> ExecutionCredential {
    credential.with_profile(profile.into())
}

/// The direct companion actions that passed the host's checks for this request.
/// Use the empty default when no proofs were computed.
#[derive(Clone, Default)]
pub struct CompanionReads(pub(crate) BTreeSet<String>);

impl From<BTreeSet<String>> for CompanionReads {
    fn from(actions: BTreeSet<String>) -> Self {
        Self(actions)
    }
}

impl fmt::Debug for CompanionReads {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CompanionReads(..)")
    }
}

/// Policy-only permissions proved on this request's owner and selected mode.
/// The empty default authorizes no enhancement.
#[derive(Clone, Default)]
pub struct SupplementalPermissions(pub(crate) BTreeSet<String>);

impl From<BTreeSet<String>> for SupplementalPermissions {
    fn from(ids: BTreeSet<String>) -> Self {
        Self(ids)
    }
}

impl fmt::Debug for SupplementalPermissions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SupplementalPermissions(..)")
    }
}

/// The host's admission decision for one operation: the admitted context, the
/// caller's inputs and the execution and lookup material it selected.
///
/// Intentionally exhaustive: the host supplies every input, so a new one
/// fails to compile until the host provides it. The `universal_reach` field
/// intentionally requires every constructor to supply the host's proof;
/// constructors that do not compute it must pass false. Pass an empty set
/// for `authorized_companion_reads` and `authorized_supplemental_permissions`
/// when the corresponding proofs are absent.
#[derive(Debug)]
pub struct AdmittedRequestParts {
    pub service: String,
    pub action: String,
    pub execution_context: String,
    pub identity: InvocationIdentity,
    pub correlation: CorrelationContext,
    pub credential_mode: CredentialMode,
    /// Built from the action's validated contract, never from provider
    /// output alone.
    pub authority: InvocationAuthority,
    /// Host-computed disclosure proof, false unless the action opts in.
    /// Does not expand `authority`; see [`AdmittedContext::universal_reach`].
    pub universal_reach: bool,
    /// Only declared direct reads proved on the exact resources in the selected mode.
    pub authorized_companion_reads: CompanionReads,
    /// Only separately granted permissions proved for this primary read.
    pub authorized_supplemental_permissions: SupplementalPermissions,
    pub inputs: Value,
    pub execution: ExecutionAccess,
    /// Delegated lookup access holds the same lease as delegated
    /// execution material, never a second acquisition.
    pub lookup_access: Option<LookupAccess>,
}

/// The read-only admitted request that multipart admission receives and the
/// final invocation is built from.
pub fn admitted_request(parts: AdmittedRequestParts) -> AdmittedRequest {
    let AdmittedRequestParts {
        service,
        action,
        execution_context,
        identity,
        correlation,
        credential_mode,
        authority,
        universal_reach,
        authorized_companion_reads,
        authorized_supplemental_permissions,
        inputs,
        execution,
        lookup_access,
    } = parts;
    AdmittedRequest::new(
        AdmittedContext::new(
            service,
            action,
            execution_context,
            identity,
            correlation,
            credential_mode,
            authority,
            universal_reach,
            authorized_companion_reads,
            authorized_supplemental_permissions,
        ),
        inputs,
        execution,
        lookup_access,
    )
}

/// A shared handle to `request`'s inputs. The host keeps it after the final
/// invocation consumes the request, so that it can explain an
/// `input_invalid` denial of those inputs from the action's input schema.
pub fn admitted_inputs(request: &AdmittedRequest) -> Arc<Value> {
    request.shared_inputs()
}

/// A body part the host spooled to `path` while consuming the request body,
/// with its measured size and SHA-256. The part owns the file: dropping the
/// last handle deletes it.
pub fn spooled_body_part(
    name: String,
    file_name: Option<String>,
    content_type: Option<String>,
    path: PathBuf,
    size: u64,
    sha256: String,
) -> BrokerBodyPart {
    BrokerBodyPart::from_temp_file(name, file_name, content_type, path, size, sha256)
}

/// The owning handle of a file the host spooled to `path`, with its measured
/// size and SHA-256. Dropping it deletes the file.
pub fn spooled_body_file(path: PathBuf, size: u64, sha256: String) -> BrokerBodyPartFile {
    BrokerBodyPartFile::new(path, size, sha256)
}

/// The final invocation, built only after staging: body consumption, the
/// revision fences, and decryption of only the admitted resource's
/// attributes.
pub fn invocation(
    request: AdmittedRequest,
    body_parts: Vec<BrokerBodyPart>,
    resource_attributes: ResourceAttributes,
    state: Option<ProviderState>,
) -> ProviderInvocation {
    ProviderInvocation::new(request, body_parts, resource_attributes, state)
}

/// A delegated credential lending `lease` to one invocation. The host has
/// already acquired the lease under its binding identity and revalidates it
/// immediately before dispatch.
pub fn delegated_credential(lease: Arc<dyn DelegatedLease>) -> DelegatedCredential {
    DelegatedCredential::new(lease)
}

/// A delegated binding identity from the host's domain-separated digest of
/// the lease's binding fields.
pub fn delegated_binding_id(digest: [u8; 32]) -> DelegatedBindingId {
    DelegatedBindingId::from_digest(digest)
}

/// A host cooperation port whose failures reach providers, which pass them on
/// unchanged. Each port has an exact allowlist of decisions and reasons.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HostPort {
    /// [`DelegatedLease`]: acquiring, revalidating,
    /// rejecting and recovering a delegated credential.
    DelegatedLease,
    /// Host ownership checks at the boundary of an outbound request or
    /// command, including revalidation of an admitted identity or selected
    /// credential. Only the host can classify a failure on this port.
    ManagedTransfer,
    /// The admitted operation the host hands a provider: its authority
    /// accessors and its provider state. A provider that asks for an
    /// authority its action was not admitted with
    /// ([`AuthorityMismatch`](crate::AuthorityMismatch)), or finds its own
    /// state missing or of another type
    /// ([`ProviderStateError`](crate::ProviderStateError)), passes on
    /// `broker_provider_contract_failed` with its diagnostic code.
    AdmittedOperation,
}

impl HostPort {
    /// Whether a failure from this port may carry `reason` with `decision`.
    pub fn permits(self, decision: &Decision, reason: ReasonCode) -> bool {
        match self {
            Self::DelegatedLease => matches!(
                (decision, reason),
                (
                    Decision::Error,
                    ReasonCode::UpstreamConnectionFailed
                        | ReasonCode::UpstreamProtocolFailed
                        | ReasonCode::UpstreamRateLimited
                        | ReasonCode::ConcurrencyLimited
                        | ReasonCode::ManagedStoreUnavailable
                        | ReasonCode::ManagedStoreOutcomeUnknown
                        | ReasonCode::OperationFailed
                ) | (
                    Decision::Deny,
                    ReasonCode::VersionConflict | ReasonCode::CredentialInvalid
                )
            ),
            Self::ManagedTransfer => matches!(
                (decision, reason),
                (
                    Decision::Error,
                    ReasonCode::ManagedStoreUnavailable
                        | ReasonCode::ManagedStoreOutcomeUnknown
                        | ReasonCode::OperationFailed
                ) | (
                    Decision::Deny,
                    ReasonCode::BrokerTokenNotFound
                        | ReasonCode::BrokerTokenExpired
                        | ReasonCode::BrokerTokenPaused
                        | ReasonCode::BrokerTokenRevoked
                        | ReasonCode::PrincipalRequired
                        | ReasonCode::PrincipalDisabled
                        | ReasonCode::IdentityInvalid
                        | ReasonCode::CredentialInvalid
                        | ReasonCode::CredentialExpired
                )
            ),
            Self::AdmittedOperation => matches!(
                (decision, reason),
                (Decision::Error, ReasonCode::BrokerProviderContractFailed)
            ),
        }
    }
}

/// The context of one provider hook the host runs: its service and action,
/// the hook phase, and the domain reasons the service's backend registered
/// (none for an imported service), pinned with the prepared operation.
pub fn hook_context(
    service: impl Into<String>,
    action: impl Into<String>,
    phase: HookPhase,
    domain_reasons: &'static [&'static ProviderReasonDefinition],
) -> HookContext {
    HookContext::new(service.into(), action.into(), phase, domain_reasons)
}

/// The deadline and bounded finalization marker of one provider execution.
/// Run the execution inside it with [`with_provider_finalization`]; the
/// provider reads it with
/// [`current_provider_finalization`](crate::current_provider_finalization).
pub fn provider_finalization_context(
    deadline: Option<tokio::time::Instant>,
) -> ProviderFinalizationContext {
    ProviderFinalizationContext::new(deadline)
}

/// Runs `future` as the provider hook `context` describes. Its service and
/// action become the current provider action, and upstream traces it starts,
/// including from work it moves onto other tasks with
/// [`InvocationScope`](crate::InvocationScope), are checked against it.
pub async fn with_hook_context<F: std::future::Future>(
    context: HookContext,
    future: F,
) -> F::Output {
    crate::correlation::with_hook(context, future).await
}

/// Marks `error` as a failure `port` produced. Its decision and reason are
/// then fixed: a provider that returns it passes the host's failure on, such
/// as a delegated lease's `concurrency_limited` while a refresh is in
/// progress, which ordinary provider errors cannot report. Message, result
/// and audit fields stay editable.
///
/// Only a host implementing `port` calls this. Origin is a cooperation
/// contract between trusted modules, not proof of which component built the
/// value. A domain failure, or an allow outcome, is returned unchanged.
pub fn port_failure(port: HostPort, error: ProviderError) -> ProviderError {
    error.into_host_origin(port)
}

/// Host-only: `request` with `authorization`'s header, replacing any value it
/// already has for that header, for a request the host sends with its own
/// client rather than through an [`UpstreamClient`](crate::UpstreamClient),
/// such as the Git smart HTTP gateway's. Material no header value can hold
/// makes the request fail to build, as reqwest's `bearer_auth` would.
///
/// The returned request carries the credential. Provider, adapter, reference
/// and helper code never calls this: it presents credentials only through the
/// upstream client's send methods
/// ([`UpstreamCall::with_authorization`](crate::UpstreamCall::with_authorization)),
/// and `scripts/check-crate-boundaries.mjs` rejects any use in those crates.
pub fn authorize_host_request(
    request: reqwest::RequestBuilder,
    authorization: &crate::UpstreamAuthorization,
) -> reqwest::RequestBuilder {
    authorization.apply_to_builder(request)
}

/// Host-only: the placement presenting token material, a `bearer_token`
/// credential's token or delegated access, as
/// `Authorization: Basic <base64 of username:token>` under `username`, for an
/// upstream that accepts tokens only as HTTP Basic, such as a Git smart HTTP
/// server behind the gateway. Present it with
/// [`ExecutionCredential::authorization_as`] or
/// [`DelegatedAccess::authorization_as`](crate::DelegatedAccess::authorization_as),
/// then attach the result with [`authorize_host_request`].
///
/// The placement checks before presenting anything. `username` must be 1 to
/// 64 printable ASCII characters (space through `~`) without a colon, and the
/// token 1 to 32,768 visible ASCII characters, as
/// [`CredentialPlacement::bearer`] requires; otherwise presentation fails with
/// [`InvalidMaterial`](crate::CredentialPlacementError::InvalidMaterial). A
/// `basic_api_token` credential fails with
/// [`KindMismatch`](crate::CredentialPlacementError::KindMismatch): it
/// presents its own stored username through
/// [`ExecutionCredential::authorization`]. The header is sensitive, and the
/// resulting authorization exposes nothing, like every presented credential.
///
/// Provider, adapter, reference and helper code never uses this: a provider
/// presents credentials in their own scheme or in a placement of its own, and
/// `scripts/check-crate-boundaries.mjs` rejects any use in those crates.
pub fn token_as_basic(username: impl Into<String>) -> CredentialPlacement {
    CredentialPlacement::token_as_basic(username.into())
}

/// Host-only: lends a request head after removing credential and identity carriers.
/// Protocol modules cannot construct or replace the host's sanitized head.
pub fn gateway_request_head<'a>(
    method: &'a reqwest::Method,
    path_and_query: &'a str,
    headers: &'a reqwest::header::HeaderMap,
) -> crate::GatewayRequestHead<'a> {
    crate::GatewayRequestHead::new(method, path_and_query, headers)
}

/// Host-only: constructs the bounded, replay-preserving body consumed by a protocol hook.
/// Protocol modules retain the body supplied to preflight and cannot replace it.
pub fn gateway_body(
    stream: crate::GatewayBodyStream,
    max_bytes: usize,
    idle_timeout: Duration,
) -> crate::GatewayBody {
    crate::GatewayBody::new(stream, max_bytes, idle_timeout)
}

/// Host-only: takes back every inspected byte followed by the remaining inbound stream.
/// Protocol modules inspect through `GatewayBody` and return that same body.
pub fn gateway_body_stream(body: crate::GatewayBody) -> crate::GatewayBodyStream {
    body.into_stream()
}

/// Whether bounded preflight reached EOF without failure and retains no data
/// or trailer frames. Empty data frames do not count as retained frames.
/// Only this state is eligible for a bodyless credential-recovery attempt.
pub fn gateway_body_is_empty_complete(body: &crate::GatewayBody) -> bool {
    body.is_empty_complete()
}

/// A terminal inspection failure that must be checked before dispatching a plan.
pub fn gateway_body_failure(body: &crate::GatewayBody) -> Option<crate::GatewayBodyError> {
    body.failure()
}

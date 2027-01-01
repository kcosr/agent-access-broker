//! An admitted agent is evidence about the caller, never permission to
//! dispatch. An operation binds its credential, catalog publication and
//! transport to that evidence only within the corresponding host hook.
use super::*;
use crate::{
    managed_store::{
        AttestedRequestIdentity, AttestedSnapshotAdmission, BrokerTokenIdentity,
        CredentialMaterialFence, SnapshotAdmission,
    },
    postgresql::ownership::{Elapsed, Transfer},
};

/// A connection lookup returns its selected credential and material proof
/// together. A pre-scope lookup lends both to the final invocation.
pub(super) type Selection<T> = (T, Option<CredentialMaterialFence>);

/// Present only on a successful agent snapshot hit.
/// This holds a keyed digest, never the submitted bearer. No Debug or serde.
pub(super) struct RequestToken {
    hash: String,
    application_id: Option<String>,
    view_generation: u64,
    original: BrokerTokenIdentity,
    parsed_caveats: Option<Arc<AgentInvokeTokenCaveats>>,
    membership_until: Option<chrono::DateTime<Utc>>,
    expires: Option<chrono::DateTime<Utc>>,
    read_at: chrono::DateTime<Utc>,
    age: Elapsed,
}

impl RequestToken {
    pub(super) fn from_snapshot(
        admission: Option<SnapshotAdmission>,
        original: &BrokerTokenIdentity,
        parsed_caveats: Option<Arc<AgentInvokeTokenCaveats>>,
    ) -> Option<Self> {
        let SnapshotAdmission {
            hash,
            application_id,
            view_generation,
            age,
            read_at,
            membership_until,
            cached_caveats: _,
        } = admission?;
        if original.token_class != BrokerTokenClass::AgentInvoke {
            return None;
        }
        let expires = original
            .expires_at
            .as_deref()
            .map(chrono::DateTime::parse_from_rfc3339)
            .transpose()
            .ok()?
            .map(|time| time.to_utc());
        Some(Self {
            hash,
            view_generation,
            original: original.clone(),
            parsed_caveats,
            application_id,
            membership_until,
            expires,
            age,
            read_at,
        })
    }

    fn check_time(&self) -> Result<chrono::DateTime<Utc>, ProviderError> {
        // Rebuilding the snapshot must not extend the lifetime of a token
        // or credential already selected before an upload or a clock step.
        let elapsed = chrono::Duration::from_std(self.age.elapsed()).map_err(|_| unavailable())?;
        let now = self
            .read_at
            .checked_add_signed(elapsed)
            .ok_or_else(unavailable)?
            .max(Utc::now());
        if self.expires.is_some_and(|expires| expires <= now) {
            return Err(IdentityFailure::BrokerTokenExpired.provider_error());
        }
        if self.membership_until.is_some_and(|until| until <= now) {
            // Renewal may have extended the evidence. Only a new admission
            // can use that extension. The bearer itself did not expire.
            return Err(unavailable());
        }
        Ok(now)
    }
}

/// Present only on a successful attested-identity snapshot hit.
/// Holds the private proof and pinned config snapshots; no Debug or serde.
pub(super) struct RequestAttested {
    view_generation: u64,
    proof: crate::AttestedIdentityProof,
    original: AttestedRequestIdentity,
    applications: Arc<crate::RegisteredApplications>,
    access_key_types: Arc<crate::AccessKeyTypes>,
    username_policy: Option<Arc<crate::AccountUsernamePolicy>>,
    membership_until: Option<chrono::DateTime<Utc>>,
    expires: Option<chrono::DateTime<Utc>>,
    read_at: chrono::DateTime<Utc>,
    age: Elapsed,
}

impl RequestAttested {
    fn check_time(&self) -> Result<chrono::DateTime<Utc>, ProviderError> {
        let elapsed = chrono::Duration::from_std(self.age.elapsed()).map_err(|_| unavailable())?;
        let now = self
            .read_at
            .checked_add_signed(elapsed)
            .ok_or_else(unavailable)?
            .max(Utc::now());
        if self.expires.is_some_and(|expires| expires <= now) {
            return Err(attested_denied(&self.proof));
        }
        if self.membership_until.is_some_and(|until| until <= now) {
            return Err(unavailable());
        }
        Ok(now)
    }
}

enum RequestAuthority {
    Token(Box<RequestToken>),
    Attested(Box<RequestAttested>),
}

impl RequestAuthority {
    fn check_time(&self) -> Result<chrono::DateTime<Utc>, ProviderError> {
        match self {
            Self::Token(token) => token.check_time(),
            Self::Attested(attested) => attested.check_time(),
        }
    }

    fn matches_snapshot(&self, store: &ManagedStore) -> bool {
        match self {
            Self::Token(token) => store.snapshot_token_matches_admitted(
                token.view_generation,
                &token.hash,
                &token.original,
                token.expires,
                token.membership_until,
            ),
            Self::Attested(attested) => store.snapshot_attested_matches_admitted(
                attested.view_generation,
                &attested.proof,
                &attested.original,
                attested.expires,
                attested.membership_until,
                attested.username_policy.as_ref(),
                &|id| attested.applications.registration(id),
                &attested.access_key_types,
            ),
        }
    }
}

/// The exact admitted identity, after the runtime applied group and scope
/// normalization, bound to this request's ownership registration.
pub(crate) struct RequestAgent {
    authority: RequestAuthority,
    identity: IdentityContext,
    parsed_caveats: Option<Arc<AgentInvokeTokenCaveats>>,
}

pub(super) fn cached_agent_invoke_caveats(
    identity: &IdentityContext,
) -> Option<Arc<AgentInvokeTokenCaveats>> {
    let source = identity.source.as_ref()?;
    let permit = Permit::current()?;
    let agent = permit.request_agent()?;
    let cached = agent.parsed_caveats.as_ref()?;
    let agent_source = agent.identity.source.as_ref()?;
    if agent.identity.principal == identity.principal
        && agent_source.token_class == source.token_class
        && agent_source.token_id == source.token_id
        && agent_source.token_scopes == source.token_scopes
    {
        Some(Arc::clone(cached))
    } else {
        None
    }
}

pub(super) fn clear_request_agent() {
    if let Some(permit) = Permit::current() {
        permit.set_request_agent(None);
    }
}

impl BrokerRuntime {
    pub(super) fn admit_token_identity(
        &self,
        source: &IdentitySourceResolver,
        resolved: ResolvedTokenIdentity,
        token: Option<Box<RequestToken>>,
        admission: &IngressAdmission,
    ) -> AdmittedIdentity {
        let source_audit = source.audit(&resolved);
        let mut identity = self.identity_from_principal_groups(
            resolved.principal,
            resolved.principal_kind,
            resolved.subject,
            resolved.groups,
            Some(resolved.policy_groups),
            Some(source_audit),
        );
        identity.caller_id = admission.caller_id().map(str::to_owned);
        if let Some(mut token) = token
            && let Some(permit) = Permit::current()
            && self
                .managed_store()
                .is_some_and(|store| Arc::ptr_eq(store.term(), permit.term()))
        {
            let parsed_caveats = token.parsed_caveats.take();
            permit.set_request_agent(Some(Arc::new(RequestAgent {
                authority: RequestAuthority::Token(token),
                identity: identity.clone(),
                parsed_caveats,
            })));
        }
        AdmittedIdentity {
            identity,
            proof: None,
            membership_renewal: resolved.membership_renewal,
        }
    }

    pub(super) fn attach_attested_request_agent(
        &self,
        snapshot: AttestedSnapshotAdmission,
        original: AttestedRequestIdentity,
        identity: &IdentityContext,
        parsed_caveats: Option<Arc<AgentInvokeTokenCaveats>>,
    ) {
        if let Some(permit) = Permit::current()
            && self
                .managed_store()
                .is_some_and(|store| Arc::ptr_eq(store.term(), permit.term()))
        {
            let proof = original.proof.clone();
            permit.set_request_agent(Some(Arc::new(RequestAgent {
                authority: RequestAuthority::Attested(Box::new(RequestAttested {
                    view_generation: snapshot.view_generation,
                    proof,
                    original,
                    applications: self.applications.clone(),
                    access_key_types: self.access_key_types.clone(),
                    username_policy: snapshot.username_policy,
                    membership_until: snapshot.membership_until,
                    expires: snapshot.expires,
                    read_at: snapshot.read_at,
                    age: snapshot.age,
                })),
                identity: identity.clone(),
                parsed_caveats,
            })));
        }
    }
}

#[derive(PartialEq, Eq)]
enum Target {
    Client(ClientCaller),
    Gateway,
}

struct Publication {
    action: String,
    catalog: Arc<crate::ImportedCatalog>,
    current: Arc<AtomicBool>,
}

struct Delegated {
    principal: String,
    manager: crate::OAuthManager,
    binding: crate::oauth::OAuthBinding,
    credential: agent_access_provider::DelegatedCredential,
}

impl BrokerRuntime {
    fn request_target(&self, service: &str) -> Option<Target> {
        if let Some(record) = self.imported_catalog.service(service) {
            let adapter = self
                .config
                .providers
                .registry()
                .imported_adapter(&record.definition.adapter_kind)?;
            if adapter.development_only() || self.command_provider(service).is_some() {
                return None;
            }
            return Some(if adapter.gateway_kind().is_some() {
                Target::Gateway
            } else {
                Target::Client(ClientCaller::ImportAdapter {
                    kind: adapter.kind(),
                    service: service.to_owned(),
                })
            });
        }
        if self.config.gateways.contains_key(service) {
            let registration = self.gateway_registration(service)?;
            return (registration.kind() == "git_http"
                && registration.module().crate_name() == "agent-access-git-http")
                .then_some(Target::Gateway);
        }
        // The registration is the one used to construct this runtime's client
        // factory. Never trust a caller-supplied label, URL or trace name.
        let registration = self
            .config
            .providers
            .registered()
            .find_map(|(registration, _)| {
                (registration.kind() == service && !registration.is_development_only())
                    .then_some(registration)
            })?;
        Some(Target::Client(ClientCaller::native(
            registration,
            &self.config.deployment,
        )))
    }

    fn request_agent(&self, identity: &IdentityContext) -> Option<Arc<RequestAgent>> {
        // Retain an operation's proof even if admission closes while a
        // credential is being selected. Dispatch will then fail closed.
        let permit = Permit::current()?;
        if !Arc::ptr_eq(permit.term(), self.managed_store()?.term()) {
            return None;
        }
        permit
            .request_agent()
            .filter(|agent| agent.identity == *identity)
    }

    /// Presentation defaults come from the same read as the authenticated
    /// token. An inner None is a direct token. An outer None needs a live
    /// lookup, including when a different request supplied the token ID.
    pub fn admitted_token_application(&self, token_id: &str) -> Option<Option<String>> {
        let agent = self.managed_store()?.current_request_agent()?;
        match &agent.authority {
            RequestAuthority::Token(token) if token.original.token_id == token_id => {
                Some(token.application_id.clone())
            }
            _ => None,
        }
    }

    /// A live metadata read supplies the grant relation, which is absent
    /// from the request snapshot. If this request retained its admission
    /// proof, that read must agree with both facts already established.
    pub(crate) fn matches_admitted_deadline(
        &self,
        identity: &IdentityContext,
        expires_at: Option<chrono::DateTime<Utc>>,
        application_id: Option<&str>,
    ) -> bool {
        let Some(agent) = self.request_agent(identity) else {
            return true;
        };
        matches!(&agent.authority, RequestAuthority::Token(token)
            if token.expires == expires_at && token.application_id.as_deref() == application_id)
    }

    /// A matching current snapshot already established active registration
    /// when it resolved this exact agent or attested caller and its groups.
    pub(super) fn snapshot_registration(&self, service: &str, identity: &IdentityContext) -> bool {
        let Some(store) = self.managed_store() else {
            return false;
        };
        store.current_request_agent().is_some_and(|agent| {
            agent.identity == *identity
                && agent.authority.check_time().is_ok()
                && self.request_target(service).is_some()
                && agent.authority.matches_snapshot(store)
        })
    }

    /// Only allow a personal lookup in the specific provider selection or
    /// discovery future. A management check or command can
    /// never borrow eligibility from another lookup in the same request.
    pub(super) fn select_request_credential<F: Future>(
        &self,
        service: &str,
        identity: &IdentityContext,
        lookup: F,
    ) -> impl Future<Output = F::Output> + use<F> {
        let selection = self
            .request_target(service)
            .and_then(|_| self.request_agent(identity));
        SELECTING.scope(selection, lookup)
    }

    pub(super) fn lookup_dispatch(
        &self,
        service: &str,
        action: &str,
        identity: &IdentityContext,
        lookup: &PreScopeLookup,
        material: Option<&CredentialMaterialFence>,
    ) -> Option<Arc<RequestDispatch>> {
        match lookup {
            PreScopeLookup::PerUser(LookupAccess::Static(_)) => {
                self.selected_dispatch(service, action, identity, "per_user", material.cloned())
            }
            PreScopeLookup::Shared(LookupAccess::Static(_)) => {
                self.selected_dispatch(service, action, identity, "service", None)
            }
            PreScopeLookup::PerUser(LookupAccess::Delegated(credential)) => {
                self.delegated_dispatch(service, action, identity, credential)
            }
            _ => None,
        }
    }

    pub(super) fn execution_dispatch(
        &self,
        service: &str,
        action: &str,
        identity: &IdentityContext,
        mode: &str,
        access: &ExecutionAccess,
        material: Option<CredentialMaterialFence>,
    ) -> Option<Arc<RequestDispatch>> {
        match access {
            ExecutionAccess::Static(_) => {
                self.selected_dispatch(service, action, identity, mode, material)
            }
            ExecutionAccess::Delegated(credential) if mode == "per_user" => {
                self.delegated_dispatch(service, action, identity, credential)
            }
            ExecutionAccess::None => self.operation_dispatch(service, action, identity, None, None),
            _ => None,
        }
    }

    pub(super) fn selected_dispatch(
        &self,
        service: &str,
        action: &str,
        identity: &IdentityContext,
        mode: &str,
        material: Option<CredentialMaterialFence>,
    ) -> Option<Arc<RequestDispatch>> {
        match (mode, &material) {
            ("service", None) | ("per_user", Some(_)) => {}
            // A configured file credential is selected afresh by the host.
            // Database-backed personal selections always require a fence.
            ("per_user", None)
                if self.imported_catalog.service(service).is_none()
                    && self
                        .effective_credentials
                        .per_user
                        .get(service)
                        .is_some_and(|entry| entry.kind != "connection") => {}
            // Without snapshot admission, preserve the live authorization path.
            ("per_user", None)
                if self.request_agent(identity).is_none()
                    && self.imported_catalog.service(service).is_some() => {}
            _ => return None,
        }
        self.operation_dispatch(service, action, identity, material, None)
    }

    pub(super) fn delegated_dispatch(
        &self,
        service: &str,
        action: &str,
        identity: &IdentityContext,
        credential: &agent_access_provider::DelegatedCredential,
    ) -> Option<Arc<RequestDispatch>> {
        let (_, crate::Selection::OAuth(selected)) = self.personal_selection(service, identity)?
        else {
            return None;
        };
        let access = Delegated {
            principal: identity.principal.clone(),
            manager: self.oauth.clone()?,
            binding: selected.binding(),
            credential: credential.clone(),
        };
        self.operation_dispatch(service, action, identity, None, Some(access))
    }

    pub(super) fn anonymous_dispatch(
        &self,
        service: &str,
        action: &str,
        identity: &IdentityContext,
    ) -> Option<Arc<RequestDispatch>> {
        self.operation_dispatch(service, action, identity, None, None)
    }

    fn operation_dispatch(
        &self,
        service: &str,
        action: &str,
        identity: &IdentityContext,
        material: Option<CredentialMaterialFence>,
        delegated: Option<Delegated>,
    ) -> Option<Arc<RequestDispatch>> {
        let agent = self.request_agent(identity);
        let target = self.request_target(service)?;
        let publication = if self.imported_catalog.service(service).is_some() {
            Some(Publication {
                catalog: self.imported_catalog.clone(),
                action: action.to_owned(),
                // An absent import flag must deny dispatch, never select
                // the generic lease-only transfer path.
                current: self
                    .import_actions
                    .get(service)
                    .and_then(|a| a.get(action))
                    .cloned()
                    .unwrap_or_else(|| Arc::new(AtomicBool::new(false))),
            })
        } else if agent.is_some() || material.is_some() {
            // Live authentication has no snapshot agent, but a selected
            // personal token still has a version and an enforced deadline.
            None
        } else {
            return None;
        };
        Some(Arc::new(RequestDispatch {
            store: self.managed_store()?.clone(),
            target,
            service: service.to_owned(),
            publication,
            network: self.network.generation(),
            agent,
            material,
            delegated,
        }))
    }

    /// The host binds the actual upstream authorization to this prepared operation.
    pub async fn start_gateway_transfer(
        &self,
        prepared: &PreparedGatewayOperation,
        delegated_version: Option<&str>,
    ) -> Result<Option<DispatchTransfer>, ProviderError> {
        if let Some(proof) = prepared.access.dispatch() {
            if proof.target != Target::Gateway
                || proof.service != prepared.service
                || !Arc::ptr_eq(&proof.network, &self.network.generation())
                || proof.delegated.is_some() != delegated_version.is_some()
            {
                return Err(unavailable());
            }
            return proof.start(delegated_version).await.map(Some);
        }
        self.start_managed_transfer()
            .await
            .map(|transfer| transfer.map(DispatchTransfer::live))
            .map_err(provider_error_from_managed_store)
    }
}

impl ManagedStore {
    fn current_request_agent(&self) -> Option<Arc<RequestAgent>> {
        let permit = Permit::current()?;
        if !Arc::ptr_eq(permit.term(), self.term()) || !permit.can_dispatch() {
            return None;
        }
        permit.request_agent()
    }

    pub(crate) fn snapshot_principal(&self, principal_id: &str) -> bool {
        self.current_request_agent().is_some_and(|agent| {
            agent.identity.principal == principal_id && agent.authority.check_time().is_ok()
        })
    }

    pub(crate) fn snapshot_agent_matches(&self, principal_id: &str) -> bool {
        let Some(agent) = self.current_request_agent() else {
            self.record_snapshot_not_eligible();
            return false;
        };
        if agent.identity.principal != principal_id || agent.authority.check_time().is_err() {
            self.record_snapshot_not_eligible();
            return false;
        }
        agent.authority.matches_snapshot(self)
    }

    pub(crate) fn snapshot_credential_selection(&self, principal_id: &str) -> bool {
        let Some(agent) = self.current_request_agent() else {
            self.record_snapshot_not_eligible();
            return false;
        };
        let selecting = SELECTING
            .try_with(|selection| {
                selection
                    .as_ref()
                    .is_some_and(|current| Arc::ptr_eq(current, &agent))
            })
            .unwrap_or(false);
        if !selecting
            || agent.identity.principal != principal_id
            || agent.authority.check_time().is_err()
        {
            self.record_snapshot_not_eligible();
            return false;
        }
        agent.authority.matches_snapshot(self)
    }
}

tokio::task_local! {
    static SELECTING: Option<Arc<RequestAgent>>;
    static CURRENT_DISPATCH: Option<HookScope>;
}

#[derive(Clone)]
struct HookScope {
    proof: Option<Arc<RequestDispatch>>,
    lifetime: Weak<()>,
}

impl HookScope {
    fn current() -> Option<Self> {
        CURRENT_DISPATCH.try_with(Clone::clone).ok().flatten()
    }

    fn lifetime() -> Option<Weak<()>> {
        CURRENT_DISPATCH
            .try_with(|scope| scope.as_ref().map(|hook| hook.lifetime.clone()))
            .ok()
            .flatten()
    }
}

/// Only the original hook owns the lifetime. Returning or cancelling it
/// revokes every captured scope, including attempts still being prepared.
pub(super) async fn with_dispatch<F: Future>(
    proof: Option<Arc<RequestDispatch>>,
    hook: F,
) -> F::Output {
    let lifetime = Arc::new(());
    let scope = HookScope {
        proof,
        lifetime: Arc::downgrade(&lifetime),
    };
    let result = CURRENT_DISPATCH.scope(Some(scope), hook).await;
    drop(lifetime);
    result
}

/// Carries the request permit and imported execution binding into a
/// transport task spawned by the MCP library. Capturing or reinstalling
/// the scope cannot extend its lifetime or select a different client.
pub struct ImportedOperationScope {
    permit: Option<Permit>,
    hook: Option<HookScope>,
}

impl ImportedOperationScope {
    pub fn current() -> Self {
        let mut hook = HookScope::current();
        if let Some(scope) = &mut hook {
            scope.proof = scope.proof.take().filter(|proof| {
                matches!(
                    proof.target,
                    Target::Client(ClientCaller::ImportAdapter { .. })
                )
            });
        }
        Self {
            permit: Permit::current(),
            hook,
        }
    }

    pub async fn run<F: Future>(&self, future: F) -> F::Output {
        // Propagate even an expired binding so the transport refuses it
        // instead of falling back to a fresh live authorization.
        let scoped = CURRENT_DISPATCH.scope(self.hook.clone(), future);
        match &self.permit {
            Some(permit) => permit.scope(scoped).await,
            None => scoped.await,
        }
    }
}

pub(crate) struct RequestDispatch {
    // Network clients are built before the runtime applies its Microsoft
    // directory settings. Recheck with the same store handle as admission.
    store: ManagedStore,
    target: Target,
    service: String,
    publication: Option<Publication>,
    delegated: Option<Delegated>,
    network: Arc<()>,
    agent: Option<Arc<RequestAgent>>,
    material: Option<CredentialMaterialFence>,
}

/// One physical attempt. Its authorization is checked synchronously at
/// the last send boundary. Only ownership can interrupt an established stream.
pub struct DispatchTransfer {
    pub(crate) transfer: Transfer,
    hook: Option<Weak<()>>,
    proof: Option<Arc<RequestDispatch>>,
    access: Option<crate::oauth::DispatchAccess>,
}

impl DispatchTransfer {
    pub(crate) fn live(transfer: Transfer) -> Self {
        Self {
            transfer,
            hook: HookScope::lifetime(),
            proof: None,
            access: None,
        }
    }

    pub(crate) fn check_dispatch(&self) -> Result<(), ProviderError> {
        if self
            .hook
            .as_ref()
            .is_some_and(|hook| hook.strong_count() == 0)
        {
            return Err(unavailable());
        }
        if let Some(proof) = &self.proof {
            proof.check_selected()?;
            if let Some(access) = &self.access {
                access.check()?;
                proof.check_access_time(access.expires_at())?;
            }
        }
        self.transfer
            .can_dispatch()
            .then_some(())
            .ok_or_else(unavailable)
    }

    pub fn into_transfer(self) -> Result<Transfer, ProviderError> {
        self.check_dispatch()?;
        Ok(self.transfer)
    }
}

impl RequestDispatch {
    #[cfg(test)]
    pub(super) fn bind_test_adapter(&mut self, kind: &'static str) {
        self.target = Target::Client(ClientCaller::ImportAdapter {
            kind,
            service: self.service.clone(),
        });
    }

    pub(crate) fn for_client(caller: &ClientCaller, generation: &Arc<()>) -> Option<Arc<Self>> {
        HookScope::current()?.proof.filter(|proof| {
            matches!(&proof.target, Target::Client(bound) if caller == bound)
                && Arc::ptr_eq(generation, &proof.network)
        })
    }

    /// Every physical send enters here, including metadata lookups, retries
    /// and redirect hops. Never hold a database transaction over network I/O.
    pub(crate) async fn start(
        self: &Arc<Self>,
        presented: Option<&str>,
    ) -> Result<DispatchTransfer, ProviderError> {
        let store = &self.store;
        // Live and snapshot admissions share presentation, credential and
        // selection checks. A live admission never borrows a snapshot proof.
        let permit = store.term().admit().map_err(|_| unavailable())?;
        if !permit.can_dispatch()
            || self.agent.as_ref().is_some_and(|agent| {
                !store
                    .current_request_agent()
                    .is_some_and(|current| Arc::ptr_eq(&current, agent))
            })
        {
            return Err(unavailable());
        }
        self.check_selected()?;
        let mut checked_owner = false;
        if let Some(publication) = &self.publication {
            let record = publication
                .catalog
                .service(&self.service)
                .ok_or_else(unavailable)?;
            if self.agent.is_none() || store.snapshot_import_current(record) != Some(true) {
                Box::pin(store.check_import_dispatch(&permit, record, Some(&publication.action)))
                    .await
                    .map_err(import_dispatch_error)?;
                checked_owner = true;
            }
        } else if self.agent.is_none() && self.material.is_none() {
            return Err(unavailable());
        }
        let access = if let Some(access) = &self.delegated {
            // A redirect can intentionally omit authorization. It still
            // belongs to this invocation and must validate its lease.
            let held = access.credential.access();
            let version = presented.unwrap_or_else(|| held.version());
            Some(
                access
                    .manager
                    .check_dispatch_access(
                        &access.principal,
                        &self.service,
                        &access.binding,
                        &access.credential,
                        version,
                    )
                    .await?,
            )
        } else if presented.is_some() {
            return Err(unavailable());
        } else {
            None
        };
        if let Some(material) = &self.material
            && (self.agent.is_none()
                || !store
                    .snapshot_fence_current(material)
                    .map_err(dispatch_error)?)
        {
            // Only a guarded confirmation of the SAME material can proceed.
            store
                .validate_credential_material_fence(material)
                .await
                .map_err(dispatch_error)?;
            if !checked_owner {
                permit
                    .authorize_dispatch(store.driver())
                    .await
                    .map_err(|_| unavailable())?;
            }
        }
        // Identity is last. No database wait after this point can carry a
        // snapshot-admitted identity across a later observed revocation.
        if let Some(agent) = &self.agent {
            match &agent.authority {
                RequestAuthority::Token(token) => {
                    let matched = store
                        .recheck_admitted_broker_token(
                            token.view_generation,
                            &token.hash,
                            &token.original,
                            token.expires,
                            token.membership_until,
                        )
                        .await
                        .map_err(dispatch_error)?;
                    if !matched {
                        return Err(IdentityFailure::Invalid.provider_error());
                    }
                }
                RequestAuthority::Attested(attested) => {
                    let matched = store
                        .recheck_admitted_attested_identity(
                            attested.view_generation,
                            &attested.proof,
                            &attested.original,
                            attested.expires,
                            attested.membership_until,
                            attested.username_policy.as_ref(),
                            &|id| attested.applications.registration(id),
                            &attested.access_key_types,
                        )
                        .await
                        .map_err(|error| attested_dispatch_error(&attested.proof, error))?;
                    if !matched {
                        return Err(attested_denied(&attested.proof));
                    }
                }
            }
        }
        let attempt = DispatchTransfer {
            transfer: permit.start_transfer().map_err(|_| unavailable())?,
            hook: HookScope::lifetime(),
            proof: Some(self.clone()),
            access,
        };
        attempt.check_dispatch()?;
        Ok(attempt)
    }

    fn check_time(&self) -> Result<chrono::DateTime<Utc>, ProviderError> {
        match &self.agent {
            Some(agent) => agent.authority.check_time(),
            None => Ok(Utc::now()),
        }
    }

    fn check_access_time(&self, expires_at: i64) -> Result<(), ProviderError> {
        let now = self.check_time()?;
        if now.timestamp() >= expires_at {
            return Err(ProviderError::deny(
                ReasonCode::CredentialExpired,
                "delegated credential expired",
            ));
        }
        Ok(())
    }

    pub(crate) fn check_selected(&self) -> Result<(), ProviderError> {
        if self
            .publication
            .as_ref()
            .is_some_and(|p| !p.current.load(Ordering::Acquire))
        {
            return Err(import_changed());
        }
        let now = self.check_time()?;
        if let Some(material) = &self.material {
            material.validate_current_at(now).map_err(dispatch_error)?;
        }
        Ok(())
    }
}

fn import_dispatch_error(error: ManagedStoreError) -> ProviderError {
    match error {
        ManagedStoreError::VersionConflict => import_changed(),
        _ => unavailable(),
    }
}

fn import_changed() -> ProviderError {
    ProviderError::deny(
        ReasonCode::ServiceActionDenied,
        "imported service changed or is unavailable",
    )
}

fn unavailable() -> ProviderError {
    provider_error_from_managed_store(ManagedStoreError::StaleOwner)
}

fn dispatch_error(error: ManagedStoreError) -> ProviderError {
    match error {
        ManagedStoreError::BrokerTokenNotFound => {
            IdentityFailure::BrokerTokenNotFound.provider_error()
        }
        ManagedStoreError::BrokerTokenExpired => {
            IdentityFailure::BrokerTokenExpired.provider_error()
        }
        ManagedStoreError::BrokerTokenPaused => IdentityFailure::BrokerTokenPaused.provider_error(),
        ManagedStoreError::BrokerTokenRevoked => {
            IdentityFailure::BrokerTokenRevoked.provider_error()
        }
        ManagedStoreError::PrincipalRequired | ManagedStoreError::PrincipalNotFound => {
            IdentityFailure::PrincipalRequired.provider_error()
        }
        ManagedStoreError::PrincipalDisabled => IdentityFailure::PrincipalDisabled.provider_error(),
        ManagedStoreError::CredentialInvalid(_)
        | ManagedStoreError::CredentialExpired
        | ManagedStoreError::OutcomeUnknown
        | ManagedStoreError::StorageFailure => provider_error_from_managed_store(error),
        _ => unavailable(),
    }
}

fn attested_denied(proof: &crate::AttestedIdentityProof) -> ProviderError {
    if proof.is_username() {
        IdentityFailure::AssertionDenied.provider_error()
    } else {
        IdentityFailure::Invalid.provider_error()
    }
}

fn attested_dispatch_error(
    proof: &crate::AttestedIdentityProof,
    error: ManagedStoreError,
) -> ProviderError {
    match error {
        ManagedStoreError::AttestedIdentityDenied => attested_denied(proof),
        other => dispatch_error(other),
    }
}

#[cfg(test)]
impl ManagedStore {
    /// Store tests use real agent lookups without needing a backend registry.
    pub(crate) async fn test_snapshot_credential_selection<F: Future>(
        &self,
        identity: &BrokerTokenIdentity,
        admission: SnapshotAdmission,
        future: F,
    ) -> F::Output {
        let permit = Permit::current().expect("request permit");
        assert!(Arc::ptr_eq(permit.term(), self.term()));
        let token = RequestToken::from_snapshot(Some(admission), identity, None)
            .expect("eligible agent token");
        let agent = Arc::new(RequestAgent {
            authority: RequestAuthority::Token(Box::new(token)),
            identity: IdentityContext {
                principal: identity.principal_id.clone(),
                authenticated: true,
                ..IdentityContext::anonymous()
            },
            parsed_caveats: None,
        });
        permit.set_request_agent(Some(agent.clone()));
        let result = SELECTING.scope(Some(agent), future).await;
        permit.set_request_agent(None);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn snapshot_deadline_survives_a_wall_clock_behind_the_lease_clock() {
        let mut identity = BrokerTokenIdentity {
            principal_id: "alice".into(),
            principal_kind: Some(crate::PrincipalKind::User),
            groups: vec![],
            policy_groups: vec![],
            membership_renewal: None,
            role: crate::PrincipalRole::Admin,
            self_service_enabled: true,
            token_class: BrokerTokenClass::AgentInvoke,
            token_id: "id".into(),
            scopes: serde_json::json!({}),
            expires_at: Some((Utc::now() + chrono::Duration::seconds(30)).to_rfc3339()),
        };
        assert!(RequestToken::from_snapshot(None, &identity, None).is_none());
        // Simulate a correction before admission. The source snapshot is
        // already twenty seconds ahead of the new wall-clock reading.
        let admission = || SnapshotAdmission {
            application_id: None,
            view_generation: 1,
            hash: "hash".into(),
            membership_until: None,
            cached_caveats: None,
            age: Elapsed::now(),
            read_at: Utc::now() + chrono::Duration::seconds(20),
        };
        let token = RequestToken::from_snapshot(Some(admission()), &identity, None).unwrap();
        let mut expiring = admission();
        expiring.membership_until = Some(expiring.read_at + chrono::Duration::seconds(3));
        let membership = RequestToken::from_snapshot(Some(expiring), &identity, None).unwrap();
        tokio::time::advance(Duration::from_secs(3)).await;
        assert_eq!(
            membership.check_time().unwrap_err().reason_code(),
            ReasonCode::ManagedStoreUnavailable
        );
        identity.token_class = BrokerTokenClass::Admin;
        assert!(RequestToken::from_snapshot(Some(admission()), &identity, None).is_none());
        token.check_time().unwrap();
        tokio::time::advance(Duration::from_secs(11)).await;
        assert_eq!(
            token.check_time().unwrap_err().reason_code(),
            ReasonCode::BrokerTokenExpired
        );
    }
}

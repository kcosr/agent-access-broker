//! An admitted agent is evidence about the caller, never permission to
//! dispatch. Only a native operation with a known static credential can
//! combine that evidence with its own selected material and transport.
use super::*;
use crate::{
    managed_store::{BrokerTokenIdentity, CredentialMaterialFence, SnapshotAdmission},
    postgresql::ownership::{Elapsed, Transfer},
};

/// A connection lookup returns its selected credential and material proof
/// together. A pre-scope lookup lends both to the final invocation.
pub(super) type Selection<T> = (T, Option<CredentialMaterialFence>);

/// Present only on a successful directly issued, local agent snapshot hit.
/// This holds a keyed digest, never the submitted bearer. No Debug or serde.
pub(super) struct RequestToken {
    hash: String,
    original: BrokerTokenIdentity,
    expires: Option<chrono::DateTime<Utc>>,
    read_at: chrono::DateTime<Utc>,
    age: Elapsed,
}

impl RequestToken {
    pub(super) fn from_snapshot(
        admission: Option<SnapshotAdmission>,
        original: &BrokerTokenIdentity,
    ) -> Option<Self> {
        let SnapshotAdmission { hash, age, read_at } = admission?;
        if original.token_class != BrokerTokenClass::AgentInvoke
            || original.membership_renewal.is_some()
        {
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
            original: original.clone(),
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
        Ok(now)
    }
}

/// The exact admitted identity, after the runtime applied group and scope
/// normalization, bound to this request's ownership registration.
pub(crate) struct RequestAgent {
    token: RequestToken,
    identity: IdentityContext,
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
        if let Some(token) = token
            && let Some(permit) = Permit::current()
            && self
                .managed_store()
                .is_some_and(|store| Arc::ptr_eq(store.term(), permit.term()))
        {
            permit.set_request_agent(Some(Arc::new(RequestAgent {
                token: *token,
                identity: identity.clone(),
            })));
        }
        AdmittedIdentity {
            identity,
            proof: None,
            membership_renewal: resolved.membership_renewal,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Target {
    GitLab,
    GitHttp,
}

impl BrokerRuntime {
    fn request_target(&self, service: &str) -> Option<Target> {
        if self.imported_catalog.service(service).is_some() {
            return None;
        }
        if self.config.gateways.contains_key(service) {
            let registration = self.gateway_registration(service)?;
            return (registration.kind() == "git_http"
                && registration.module().crate_name() == "agent-access-git-http")
                .then_some(Target::GitHttp);
        }
        // Bind the operation to the approved linked implementation. A
        // replacement module can reuse a kind or descriptor in another
        // build, but does not inherit these dispatch checks by name.
        self.config
            .providers
            .registered()
            .any(|(registration, _)| {
                registration.kind() == service
                    && registration.kind() == "gitlab"
                    && registration.module().crate_name() == "agent-access-gitlab"
                    && !registration.is_development_only()
            })
            .then_some(Target::GitLab)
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

    /// A matching current snapshot already established active registration
    /// when it resolved this exact direct agent and its groups.
    pub(super) fn snapshot_registration(&self, service: &str, identity: &IdentityContext) -> bool {
        let Some(store) = self.managed_store() else {
            return false;
        };
        store.current_request_agent().is_some_and(|agent| {
            agent.identity == *identity
                && agent.token.check_time().is_ok()
                && self.request_target(service).is_some()
                && store.snapshot_token_matches(&agent.token.hash, &agent.token.original)
        })
    }

    /// Only allow a personal lookup in the specific native selection or
    /// discovery future. A management check, imported adapter or command can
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
        identity: &IdentityContext,
        lookup: &PreScopeLookup,
        material: Option<&CredentialMaterialFence>,
    ) -> Option<Arc<RequestDispatch>> {
        let mode = match lookup {
            PreScopeLookup::PerUser(LookupAccess::Static(_)) => "per_user",
            PreScopeLookup::Shared(LookupAccess::Static(_)) => "service",
            _ => return None,
        };
        self.selected_dispatch(service, identity, mode, material.cloned())
    }

    pub(super) fn selected_dispatch(
        &self,
        service: &str,
        identity: &IdentityContext,
        mode: &str,
        material: Option<CredentialMaterialFence>,
    ) -> Option<Arc<RequestDispatch>> {
        match (mode, &material) {
            ("service", None) | ("per_user", Some(_)) => {}
            _ => return None,
        }
        Some(Arc::new(RequestDispatch {
            target: self.request_target(service)?,
            network: self.network.generation(),
            agent: self.request_agent(identity)?,
            material,
        }))
    }

    /// The gateway skips the live owner read only for an exact, prepared
    /// native Git operation. Imported and delegated requests always retain it.
    pub async fn start_gateway_transfer(
        &self,
        prepared: &PreparedGatewayOperation,
    ) -> Result<Option<Transfer>, ProviderError> {
        if let Some(proof) = prepared.access.dispatch() {
            if proof.target != Target::GitHttp
                || !Arc::ptr_eq(&proof.network, &self.network.generation())
            {
                return Err(unavailable());
            }
            let store = self.managed_store().ok_or_else(unavailable)?;
            return proof.start(store).await.map(Some);
        }
        self.start_managed_transfer()
            .await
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
            agent.identity.principal == principal_id && agent.token.check_time().is_ok()
        })
    }

    pub(crate) fn snapshot_credential_selection(&self, principal_id: &str) -> bool {
        let Some(agent) = self.current_request_agent() else {
            return false;
        };
        agent.identity.principal == principal_id
            && agent.token.check_time().is_ok()
            && self.snapshot_token_matches(&agent.token.hash, &agent.token.original)
            && SELECTING
                .try_with(|selection| {
                    selection
                        .as_ref()
                        .is_some_and(|current| Arc::ptr_eq(current, &agent))
                })
                .unwrap_or(false)
    }
}

tokio::task_local! {
    static SELECTING: Option<Arc<RequestAgent>>;
    static NATIVE_HOOK: Option<Arc<RequestDispatch>>;
}

/// Bind evidence only to one invocation of one provider hook. The next
/// hook, another operation, and tasks spawned by providers do not inherit it.
pub(super) fn native_hook<F: Future>(
    proof: Option<Arc<RequestDispatch>>,
    hook: F,
) -> impl Future<Output = F::Output> {
    NATIVE_HOOK.scope(proof, hook)
}

pub(crate) struct RequestDispatch {
    target: Target,
    network: Arc<()>,
    agent: Arc<RequestAgent>,
    material: Option<CredentialMaterialFence>,
}

impl RequestDispatch {
    pub(crate) fn for_client(generation: &Arc<()>) -> Option<Arc<Self>> {
        NATIVE_HOOK
            .try_with(Clone::clone)
            .ok()
            .flatten()
            .filter(|proof| {
                proof.target == Target::GitLab && Arc::ptr_eq(generation, &proof.network)
            })
    }

    /// Every physical send enters here, including metadata lookups, retries
    /// and redirect hops. Never hold a database transaction over network I/O.
    pub(crate) async fn start(&self, store: &ManagedStore) -> Result<Transfer, ProviderError> {
        let permit = Permit::current().ok_or_else(unavailable)?;
        if !store
            .current_request_agent()
            .is_some_and(|agent| Arc::ptr_eq(&agent, &self.agent))
        {
            return Err(unavailable());
        }
        self.check_selected()?;
        if let Some(material) = &self.material
            && !store
                .snapshot_fence_current(material)
                .map_err(dispatch_error)?
        {
            // Only a guarded confirmation of the SAME material can proceed.
            store
                .validate_credential_material_fence(material)
                .await
                .map_err(dispatch_error)?;
            permit
                .authorize_dispatch(store.driver())
                .await
                .map_err(|_| unavailable())?;
        }
        // Identity is last, after any contended metadata or owner reads.
        // A miss does the ordered live token lookup, including its own
        // transaction guard and owner check. No subsequent database waits.
        let (current, _) = store
            .recheck_broker_token(&self.agent.token.hash)
            .await
            .map_err(dispatch_error)?;
        if current != self.agent.token.original {
            return Err(IdentityFailure::Invalid.provider_error());
        }
        self.check_selected()?;
        permit.start_transfer().map_err(|_| unavailable())
    }

    pub(crate) fn check_selected(&self) -> Result<(), ProviderError> {
        let now = self.agent.token.check_time()?;
        if let Some(material) = &self.material {
            material.validate_current_at(now).map_err(dispatch_error)?;
        }
        Ok(())
    }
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
        let token =
            RequestToken::from_snapshot(Some(admission), identity).expect("eligible agent token");
        let agent = Arc::new(RequestAgent {
            token,
            identity: IdentityContext {
                principal: identity.principal_id.clone(),
                authenticated: true,
                ..IdentityContext::anonymous()
            },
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
        assert!(RequestToken::from_snapshot(None, &identity).is_none());
        // Simulate a correction before admission. The source snapshot is
        // already twenty seconds ahead of the new wall-clock reading.
        let admission = || SnapshotAdmission {
            hash: "hash".into(),
            age: Elapsed::now(),
            read_at: Utc::now() + chrono::Duration::seconds(20),
        };
        let token = RequestToken::from_snapshot(Some(admission()), &identity).unwrap();
        identity.token_class = BrokerTokenClass::Admin;
        assert!(RequestToken::from_snapshot(Some(admission()), &identity).is_none());
        token.check_time().unwrap();
        tokio::time::advance(Duration::from_secs(11)).await;
        assert_eq!(
            token.check_time().unwrap_err().reason_code(),
            ReasonCode::BrokerTokenExpired
        );
    }
}

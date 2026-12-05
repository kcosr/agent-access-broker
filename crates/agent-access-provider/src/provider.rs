use crate::{
    AdmittedRequest, BodyAdmission, CorrelationContext, ExecutionCredential, LocalScopeRequest,
    ProviderCredentialVerification, ProviderError, ProviderInvocation, ProviderResult,
    ProviderState, ReasonCode, ResourceType, ScopeRequest, ScopeResolution, ServiceDescriptor,
};
use async_trait::async_trait;
use std::sync::Arc;

/// A provider paired with the descriptor of the service it serves. The
/// runtime reads a service's definition only from here: for configured
/// backends the descriptor is the configuration's own, so validation,
/// admission, discovery, and the catalog all see the same one.
#[non_exhaustive]
#[derive(Clone)]
pub struct ServiceProvider {
    pub descriptor: ServiceDescriptor,
    pub provider: Arc<dyn Provider>,
}

impl ServiceProvider {
    pub fn new(descriptor: ServiceDescriptor, provider: Arc<dyn Provider>) -> Self {
        Self {
            descriptor,
            provider,
        }
    }
}

impl std::fmt::Debug for ServiceProvider {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ServiceProvider")
            .field("service", &self.descriptor.service)
            .finish_non_exhaustive()
    }
}

#[async_trait]
pub trait Provider: Send + Sync {
    /// Validates only local locator syntax and signed ownership/context facts.
    /// The host runs this synchronously before acquiring lookup material, only
    /// for native actions declaring scope_locator_validation. It supplies the
    /// returned opaque state to resolve_scopes in this same operation.
    fn validate_scope_locator(
        &self,
        _request: LocalScopeRequest<'_>,
    ) -> Result<Option<ProviderState>, ProviderError> {
        Ok(None)
    }

    /// Names the canonical resources an action operates on. A local
    /// resolver returns immediately; an action-only provider explicitly
    /// returns [`ScopeResolution::no_resources`]. Lookup uses only the
    /// host-selected credential in the request.
    async fn resolve_scopes(
        &self,
        request: ScopeRequest<'_>,
    ) -> Result<ScopeResolution, ProviderError>;

    /// Configured top-level namespace values of a resource type, such as
    /// CloudBees CI controller aliases. Discovery reports only the roots a
    /// caller's effective coverage reaches; never return them to callers
    /// unfiltered.
    fn resource_roots(&self, _resource_type: &ResourceType) -> Vec<String> {
        Vec::new()
    }

    /// Admits multipart body-part metadata before the host consumes the
    /// body, and states what happens to the operation's provider state. It
    /// sees the admitted request (no body data, no decrypted private
    /// attributes) and the current state, and cannot change the service,
    /// identity, authority, credential selection or policy.
    async fn authorize_body_parts(
        &self,
        _request: &AdmittedRequest,
        _state: Option<&ProviderState>,
    ) -> Result<BodyAdmission, ProviderError> {
        Err(ProviderError::deny(
            ReasonCode::BodyMalformed,
            "action does not accept multipart body parts",
        ))
    }

    /// Verifies selected credential material upstream. `None` means
    /// verification is unsupported, never that it succeeded.
    async fn verify_execution_credential(
        &self,
        _credential: &ExecutionCredential,
        _correlation: &CorrelationContext,
    ) -> Result<Option<ProviderCredentialVerification>, ProviderError> {
        Ok(None)
    }

    /// Verifies a stored credential against an exact project key that the
    /// host authorized for the credential's owner. A service opts into this
    /// hook through [`crate::CredentialDescriptor::with_project_verification`].
    async fn verify_project_credential(
        &self,
        _credential: &ExecutionCredential,
        _project_key: &str,
        _correlation: &CorrelationContext,
    ) -> Result<ProviderCredentialVerification, ProviderError> {
        Err(ProviderError::deny(
            ReasonCode::ServiceActionDenied,
            "service does not support project credential verification",
        ))
    }

    /// Verifies a stored credential against the exact controller and job the
    /// host authorized for its owner. The service must opt in with
    /// [`crate::CredentialDescriptor::with_job_verification`].
    /// The host dispatches only for a configured controller alias returned
    /// by [`Self::resource_roots`] for the declared scope's resource type.
    /// The alias must match `^[a-z][a-z0-9_-]{0,62}$`, and the exact
    /// authorized resource is `controller/job`.
    async fn verify_job_credential(
        &self,
        _credential: &ExecutionCredential,
        _controller: &str,
        _job: &str,
        _correlation: &CorrelationContext,
    ) -> Result<ProviderCredentialVerification, ProviderError> {
        Err(ProviderError::deny(
            ReasonCode::ServiceActionDenied,
            "service does not support job credential verification",
        ))
    }

    async fn invoke(&self, request: ProviderInvocation) -> Result<ProviderResult, ProviderError>;
}

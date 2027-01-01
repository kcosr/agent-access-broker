//! Development fixtures, each an independent selection for an assembly:
//!
//! - [`FAKE_BACKEND`]: the `fake` backend, one `echo` action authorized
//!   against `fake_project` resources, used by smoke tests and local fixtures;
//! - [`OAUTH_STUB_BACKEND`]: the `oauth_stub` records backend, reading
//!   `oauth_collection` resources with the caller's delegated OAuth access;
//! - [`STUB_OAUTH_DIALECT`]: the `stub` OAuth dialect for the independent
//!   OAuth test server.
//!
//! Every fixture is development-only: configuring one requires a
//! non-production deployment with `deployment.enable_fake_service`.
mod oauth_records;
mod oauth_stub;

pub use oauth_records::{OAUTH_COLLECTION_RESOURCE, OAUTH_STUB_BACKEND, OAuthStubProviderConfig};
pub use oauth_stub::STUB_OAUTH_DIALECT;

use agent_access_provider::{
    ActionDescriptor, ActionResultSchemas, BackendConfig, BackendRegistration, BuildContext,
    CredentialDescriptor, EgressProxyConfig, Provider, ProviderBuildError, ProviderError,
    ProviderInvocation, ProviderResult, ReasonCode, ResourceScopeCapabilities, ResourceScopes,
    ResourceType, ResourceTypeDescriptor, ScopeRequest, ScopeResolution, ServiceDescriptor,
    ServiceProvider, ValidationContext, parse_backend_config,
};
use async_trait::async_trait;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;

#[derive(Debug, Clone)]
pub struct FakeProvider;

impl Default for FakeProvider {
    fn default() -> Self {
        Self
    }
}

impl FakeProvider {
    /// The `echo` action's `fake_project` scope, resolved locally. Test
    /// providers reuse it for their own echo-shaped actions.
    pub fn echo_scopes(
        &self,
        action: &str,
        inputs: &Value,
    ) -> Result<ResourceScopes, ProviderError> {
        if action != "echo" {
            return Err(ProviderError::deny(
                ReasonCode::ServiceActionDenied,
                "fake action is not supported",
            ));
        }
        let Some(object) = inputs.as_object() else {
            return Err(ProviderError::deny(
                ReasonCode::InputInvalid,
                "fake.echo inputs must be a JSON object",
            ));
        };
        for key in object.keys() {
            if key != "project" && key != "message" {
                return Err(ProviderError::deny(
                    ReasonCode::InputInvalid,
                    format!("fake.echo input {key} is not supported"),
                ));
            }
        }
        let Some(project) = inputs.get("project").and_then(Value::as_str) else {
            return Err(ProviderError::deny(
                ReasonCode::InputInvalid,
                "fake.echo requires project",
            ));
        };
        if inputs.get("message").and_then(Value::as_str).is_none() {
            return Err(ProviderError::deny(
                ReasonCode::InputInvalid,
                "fake.echo requires message",
            ));
        }
        if !is_fake_project_key(project) {
            return Err(ProviderError::deny(
                ReasonCode::InputInvalid,
                "fake.echo project is invalid",
            ));
        }
        let mut scopes = ResourceScopes::new();
        scopes.insert("project".to_string(), vec![project.to_string()]);
        Ok(scopes)
    }
}

#[async_trait]
impl Provider for FakeProvider {
    async fn resolve_scopes(
        &self,
        request: ScopeRequest<'_>,
    ) -> Result<ScopeResolution, ProviderError> {
        self.echo_scopes(request.action(), request.inputs())
            .map(ScopeResolution::resources)
    }

    async fn invoke(&self, request: ProviderInvocation) -> Result<ProviderResult, ProviderError> {
        let Some(message) = request.inputs().get("message").and_then(Value::as_str) else {
            return Err(ProviderError::deny(
                ReasonCode::InputInvalid,
                "fake.echo requires message",
            ));
        };
        let project = request
            .authority()
            .resources()
            .and_then(|scopes| scopes.get("project"))
            .and_then(|values| values.first())
            .cloned()
            .unwrap_or_default();
        Ok(ProviderResult::new(json!({
            "provider": "fake",
            "action": request.action(),
            "project": project,
            "message": message,
            "credentialMode": request.credential_mode(),
            "principal": request.identity().principal,
        }))
        .with_audit(json!({
            "provider": "fake",
            "operation": "echo",
            "messageLength": message.len(),
        })))
    }
}

/// `[providers.fake]`: the fake backend has no settings.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FakeProviderConfig {}

/// The fake service: its projects, actions, and credential modes.
pub fn fake_descriptor() -> ServiceDescriptor {
    ServiceDescriptor::new("fake", "Fake Provider")
        .with_resource_scopes(BTreeMap::from([(
            "project".to_string(),
            ResourceScopeCapabilities::new(
                FAKE_PROJECT_RESOURCE.id().clone(),
                vec!["exact".to_string(), "all".to_string()],
            ),
        )]))
        .with_actions(vec![
            ActionDescriptor::new(
                "echo",
                "Echo scalar inputs after policy and credential selection",
                json!({
                    "type": "object",
                    "required": ["project", "message"],
                    "properties": {
                        "project": { "type": "string" },
                        "message": { "type": "string" }
                    },
                    "additionalProperties": false
                }),
            )
            .read_only()
            .scope("project")
            .credential_modes(["service", "per_user"])
            // The echoed message is content, which audit never records.
            .audit_input("project", "Project")
            .result_schemas(echo_result_schemas()),
        ])
        .with_credentials(CredentialDescriptor::without_execution_credential())
}

/// The `echo` result: the admitted request echoed back.
fn echo_result_schemas() -> ActionResultSchemas {
    let string = || json!({"type": "string"});
    ActionResultSchemas::new(json!({
        "type": "object",
        "properties": {
            "provider": {"type": "string", "const": "fake"},
            "action": string(),
            "project": string(),
            "message": string(),
            "credentialMode": {"type": "string", "enum": ["service", "per_user"]},
            "principal": string()
        },
        "required": ["provider", "action", "project", "message", "credentialMode", "principal"]
    }))
}

/// The fake provider paired with its descriptor, for runtimes built without
/// a `[providers.fake]` table.
pub fn fake_service_provider() -> ServiceProvider {
    ServiceProvider::new(fake_descriptor(), Arc::new(FakeProvider))
}

pub static FAKE_BACKEND: BackendRegistration = BackendRegistration::new(
    agent_access_provider::module_metadata!(),
    "fake",
    parse_backend_config::<FakeProviderConfig>,
)
.with_resource_types(&[&FAKE_PROJECT_RESOURCE])
.development_only();

impl BackendConfig for FakeProviderConfig {
    fn deployment_settings(&self) -> serde_json::Value {
        let Self {} = self;
        serde_json::json!({})
    }

    fn kind(&self) -> &'static str {
        "fake"
    }

    fn validate(&self, _context: &ValidationContext<'_>, _errors: &mut Vec<String>) {}

    fn descriptor(&self) -> ServiceDescriptor {
        fake_descriptor()
    }

    fn egress_proxies(&self) -> Vec<(String, &EgressProxyConfig)> {
        Vec::new()
    }

    fn build(&self, _host: &BuildContext<'_>) -> Result<Arc<dyn Provider>, ProviderBuildError> {
        Ok(Arc::new(FakeProvider))
    }
}

/// Projects of the development fake service.
pub static FAKE_PROJECT_RESOURCE: ResourceTypeDescriptor = ResourceTypeDescriptor::new(
    ResourceType::from_static("fake_project"),
    "Fake project",
    "Fake projects",
    "TEST",
    is_fake_project_key,
    &[],
);

fn is_fake_project_key(value: &str) -> bool {
    let mut chars = value.chars();
    matches!(chars.next(), Some(first) if first.is_ascii_uppercase())
        && chars.all(|ch| ch.is_ascii_uppercase() || ch.is_ascii_digit() || ch == '_')
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_access_provider::CredentialMode;
    use agent_access_provider::test_support::{InvocationBuilder, assert_result_conforms};
    use std::future::Future;
    use std::task::{Context, Poll, Waker};

    /// The echo awaits nothing, so one poll completes it.
    fn invoke(request: ProviderInvocation) -> Result<ProviderResult, ProviderError> {
        let invocation = FakeProvider.invoke(request);
        let mut invocation = std::pin::pin!(invocation);
        match invocation
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Ready(outcome) => outcome,
            Poll::Pending => panic!("the fake echo completes without waiting"),
        }
    }

    #[test]
    fn echo_results_match_their_declared_schemas() {
        let descriptor = fake_descriptor();
        descriptor.validate().unwrap();
        let echo = descriptor.action("echo").unwrap();
        for mode in [CredentialMode::Service, CredentialMode::PerUser] {
            let outcome = invoke(
                InvocationBuilder::new("fake", "echo")
                    .inputs(json!({"project": "TEST", "message": "hello"}))
                    .resources(ResourceScopes::from([(
                        "project".to_string(),
                        vec!["TEST".to_string()],
                    )]))
                    .credential_mode(mode)
                    .build(),
            );
            assert_result_conforms(echo, &outcome);
            assert_eq!(outcome.unwrap().result["project"], "TEST");
        }
        let denied = invoke(InvocationBuilder::new("fake", "echo").build());
        assert_result_conforms(echo, &denied);
        assert!(denied.is_err());
    }
}

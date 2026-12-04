//! Project-scoped SonarQube Server access using Broker-selected credentials.

mod actions;
mod documentation;
mod issue;
mod project;
mod reads;
mod search;
mod upstream;
mod writes;

#[cfg(test)]
mod provider_tests;

use agent_access_provider::deps::{async_trait, url::Url};
use agent_access_provider::{
    BackendConfig, BackendRegistration, BuildContext, ClientProfile, ContinuationSigner,
    CredentialDescriptor, CredentialSource, EgressDeclaration, EgressProxyConfig, Provider,
    ProviderBuildError, ProviderError, ProviderInvocation, ProviderResult, ReasonCode,
    ResourceScopeCapabilities, ResourceScopes, ResourceSelector, ResourceType,
    ResourceTypeDescriptor, ScopeRequest, ScopeResolution, ServiceDescriptor, StaticCredentialKind,
    UpstreamClient, UpstreamClientSpec, ValidationContext, module_metadata, parse_backend_config,
    url_allowed_by_patterns, validate_upstream_allowlist, validate_upstream_base_url,
};
use serde::Deserialize;
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::sync::Arc;

use actions::{Action, Inputs};
use upstream::{SonarUpstream, endpoint, scope_unresolved};

const SERVICE: &str = "sonarqube";
const CONFIG: &str = "providers.sonarqube";
const PROJECT_SCOPE: &str = "project";
const COMPONENT_ROUTE: &str = "api/components/show";
const QUALITY_GATE_ROUTE: &str = "api/qualitygates/project_status";
const MEASURE_ROUTE: &str = "api/measures/component";
const ISSUE_SEARCH_ROUTE: &str = "api/issues/search";
const COMMENT_ROUTE: &str = "api/issues/add_comment";
const TRANSITION_ROUTE: &str = "api/issues/do_transition";
const API_ROUTES: &[&str] = &[
    COMPONENT_ROUTE,
    QUALITY_GATE_ROUTE,
    MEASURE_ROUTE,
    ISSUE_SEARCH_ROUTE,
    COMMENT_ROUTE,
    TRANSITION_ROUTE,
];
const BEARER_TOKEN: &str = "bearer_token";

/// Links the SonarQube Server provider and its project resource type.
pub static SONARQUBE_BACKEND: BackendRegistration = BackendRegistration::new(
    module_metadata!(),
    SERVICE,
    parse_backend_config::<SonarConfig>,
)
.with_resource_types(&[&PROJECT_RESOURCE]);

static PROJECT_RESOURCE: ResourceTypeDescriptor = ResourceTypeDescriptor::new(
    ResourceType::from_static("sonarqube_project"),
    "SonarQube project",
    "SonarQube projects",
    "payments-api",
    actions::is_project_key,
    &[],
)
.with_action_inputs(project_action_inputs);

fn project_action_inputs(selector: &ResourceSelector) -> Option<Map<String, Value>> {
    match selector {
        ResourceSelector::Exact { value } => Some(Map::from_iter([(
            "projectKey".into(),
            Value::String(value.clone()),
        )])),
        _ => None,
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SonarConfig {
    base_url: String,
    allowed_upstream_hosts: Vec<String>,
}

/// Resolve relative API routes under the configured instance context path.
fn instance_directory(mut base: Url) -> Option<Url> {
    base.path_segments_mut().ok()?.pop_if_empty().push("");
    Some(base)
}

impl BackendConfig for SonarConfig {
    fn kind(&self) -> &'static str {
        SERVICE
    }

    fn validate(&self, context: &ValidationContext<'_>, errors: &mut Vec<String>) {
        let base = validate_upstream_base_url(
            "providers.sonarqube.base_url",
            &self.base_url,
            context.production(),
            errors,
        );
        validate_upstream_allowlist(
            "providers.sonarqube.allowed_upstream_hosts",
            &self.allowed_upstream_hosts,
            context.production(),
            errors,
        );
        if let Some(base) = base {
            for route in API_ROUTES {
                if let Some(url) = endpoint(&base, route)
                    && !url_allowed_by_patterns(&url, &self.allowed_upstream_hosts)
                {
                    errors.push(format!(
                        "{CONFIG}.allowed_upstream_hosts must cover {route} under {CONFIG}.base_url"
                    ));
                }
            }
        }

        let kinds = context.credentials;
        if let Some(source) = kinds.service
            && !matches!(
                source,
                CredentialSource::Static {
                    kind: BEARER_TOKEN,
                    profile: None,
                    ..
                }
            )
        {
            errors.push("credentials.service.sonarqube must be a static bearer_token".into());
        }
        if !kinds.per_user_profiles.is_empty()
            || kinds.per_user_delegated
            || kinds.per_user_secret_store
        {
            errors.push(
                "credentials.per_user.sonarqube is unsupported; configure a service token".into(),
            );
        }
        if kinds.lookup.is_some() {
            errors.push(
                "credentials.lookup.sonarqube is unsupported; configure a service token".into(),
            );
        }
    }

    fn descriptor(&self) -> ServiceDescriptor {
        ServiceDescriptor::new(SERVICE, "SonarQube")
            .with_resource_scopes(BTreeMap::from([(
                PROJECT_SCOPE.into(),
                ResourceScopeCapabilities::new(
                    PROJECT_RESOURCE.id().clone(),
                    vec!["exact".into(), "all".into()],
                ),
            )]))
            .with_credentials(
                CredentialDescriptor::default()
                    .service_kinds(&[BEARER_TOKEN])
                    .without_verification(),
            )
            .with_actions(actions::descriptors())
    }

    fn egress_proxies(&self) -> Vec<(String, &EgressProxyConfig)> {
        Vec::new()
    }

    fn build(&self, host: &BuildContext<'_>) -> Result<Arc<dyn Provider>, ProviderBuildError> {
        let base = Url::parse(&self.base_url)
            .ok()
            .and_then(instance_directory)
            .ok_or_else(|| ProviderBuildError::invalid(format!("{CONFIG}.base_url is invalid")))?;
        let client = UpstreamClient::build(
            UpstreamClientSpec::new(
                CONFIG,
                SERVICE,
                &base,
                EgressDeclaration::Ordinary(None),
                &self.allowed_upstream_hosts,
                ClientProfile::SingleAttempt,
            ),
            host.clients(),
        )?;
        Ok(Arc::new(SonarProvider {
            upstream: SonarUpstream::new(client, host.limits().max_upstream_response_bytes),
            signer: ContinuationSigner::new(host.stable_signing_key().cloned()),
        }))
    }
}

struct SonarProvider {
    upstream: SonarUpstream,
    signer: ContinuationSigner,
}

#[async_trait]
impl Provider for SonarProvider {
    async fn resolve_scopes(
        &self,
        request: ScopeRequest<'_>,
    ) -> Result<ScopeResolution, ProviderError> {
        let action = Action::parse(request.action())?;
        let inputs = action.parse_inputs(request.inputs())?;
        Ok(ScopeResolution::resources(ResourceScopes::from([(
            PROJECT_SCOPE.into(),
            vec![inputs.project_key().to_owned()],
        )])))
    }

    async fn invoke(&self, request: ProviderInvocation) -> Result<ProviderResult, ProviderError> {
        let action = Action::parse(request.action())?;
        let inputs = action.parse_inputs(request.inputs())?;
        let scopes = request.resource_scopes()?;
        let Some([admitted]) = scopes.get(PROJECT_SCOPE).map(Vec::as_slice) else {
            return Err(scope_unresolved());
        };
        if admitted != inputs.project_key() {
            return Err(scope_unresolved());
        }
        let authorization = match request.execution().static_credential() {
            Some(credential) if credential.kind() == StaticCredentialKind::BearerToken => {
                credential.authorization()
            }
            _ => {
                return Err(ProviderError::deny(
                    ReasonCode::CredentialNotProvisioned,
                    "SonarQube requires a service bearer token",
                ));
            }
        };
        let budget = match &inputs {
            Inputs::ProjectView { .. } => 1,
            Inputs::IssueCommentAdd { .. } | Inputs::IssueTransitionApply { .. } => 3,
            _ => 2,
        };
        let operation = self.upstream.operation(&authorization, budget);
        match inputs {
            Inputs::ProjectView { .. } => project::view_project(&operation, admitted).await,
            Inputs::QualityGateView(target) => {
                reads::view_quality_gate(&operation, admitted, target.reference).await
            }
            Inputs::MeasureList {
                target,
                metric_keys,
            } => reads::list_measures(&operation, admitted, target.reference, &metric_keys).await,
            Inputs::IssueView(locator) => issue::view_issue(&operation, locator).await,
            Inputs::IssueCommentAdd { locator, text } => {
                writes::write_issue(&operation, locator, writes::IssueWrite::Comment(text)).await
            }
            Inputs::IssueTransitionApply {
                locator,
                transition,
            } => {
                writes::write_issue(
                    &operation,
                    locator,
                    writes::IssueWrite::Transition(transition),
                )
                .await
            }
            Inputs::IssueSearch(search) => {
                search::search_issues(&operation, &self.signer, request.context(), search).await
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_access_provider::{CredentialProfile, ProviderLimits, ServiceCredentialKinds};

    fn config(base_url: &str, allowlist: &str) -> SonarConfig {
        SonarConfig {
            base_url: base_url.into(),
            allowed_upstream_hosts: vec![allowlist.into()],
        }
    }

    fn errors(
        config: &SonarConfig,
        environment: &str,
        kinds: ServiceCredentialKinds<'_>,
    ) -> Vec<String> {
        let mut errors = Vec::new();
        let limits = ProviderLimits::default();
        config.validate(
            &ValidationContext::new(environment, "static", &limits, kinds),
            &mut errors,
        );
        errors
    }

    #[test]
    fn config_requires_a_covered_https_api_base_in_production() {
        let kinds = ServiceCredentialKinds::default();
        let allowlist = "https://sonar.example.test/sq/api/**";
        for base in [
            "https://sonar.example.test/sq",
            "https://sonar.example.test/sq/",
        ] {
            assert!(errors(&config(base, allowlist), "production", kinds).is_empty());
        }
        for base in [
            "https://unrelated.example.test/sq",
            "https://sonar.example.test/other",
            "https://user@sonar.example.test/sq",
            "https://sonar.example.test/sq?key=value",
            "https://sonar.example.test/sq#site",
            "http://sonar.example.test/sq",
            "mailto:invalid@example.test",
        ] {
            assert!(!errors(&config(base, allowlist), "production", kinds).is_empty());
        }

        let loopback = config(
            "http://127.0.0.1:9000/sq",
            "http://127.0.0.1:9000/sq/api/**",
        );
        assert!(errors(&loopback, "development", kinds).is_empty());
        assert!(!errors(&loopback, "production", kinds).is_empty());
    }

    #[test]
    fn allowlist_must_cover_the_route_for_all_project_inputs() {
        let base = "https://sonar.example.test/sq";
        for pattern in [
            "https://sonar.example.test/sq/api/components/status",
            "https://sonar.example.test/sq/api/components/show?component=approved",
        ] {
            assert!(
                !errors(
                    &config(base, pattern),
                    "production",
                    ServiceCredentialKinds::default()
                )
                .is_empty()
            );
        }
    }

    #[test]
    fn config_accepts_only_static_service_bearer_credentials() {
        let config = config(
            "https://sonar.example.test/sq",
            "https://sonar.example.test/sq/api/**",
        );
        let kinds = ServiceCredentialKinds::default();
        assert!(errors(&config, "production", kinds).is_empty());
        assert!(
            errors(
                &config,
                "production",
                kinds.with_service(Some(CredentialSource::static_kind(BEARER_TOKEN)))
            )
            .is_empty()
        );
        let profile = [CredentialProfile::new("personal", BEARER_TOKEN)];
        for unsupported in [
            kinds.with_service(Some(CredentialSource::static_kind("basic_api_token"))),
            kinds.with_service(Some(CredentialSource::SecretStore)),
            kinds.with_per_user_profiles(&profile),
            kinds.with_per_user_delegated(true),
            kinds.with_per_user_secret_store(true),
            kinds.with_lookup(Some(CredentialSource::static_kind(BEARER_TOKEN))),
        ] {
            assert!(!errors(&config, "production", unsupported).is_empty());
        }
    }
}

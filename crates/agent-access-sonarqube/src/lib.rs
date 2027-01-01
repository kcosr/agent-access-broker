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
    CorrelationContext, CredentialDescriptor, CredentialProfile, CredentialSource,
    EgressDeclaration, EgressProxyConfig, ExecutionCredential, Provider, ProviderBuildError,
    ProviderCredentialVerification, ProviderError, ProviderInvocation, ProviderResult, ReasonCode,
    ResourceScopeCapabilities, ResourceScopes, ResourceSelector, ResourceType,
    ResourceTypeDescriptor, ScopeRequest, ScopeResolution, ServiceDescriptor, StaticCredentialKind,
    UpstreamAuthority, UpstreamAuthorization, UpstreamClient, UpstreamClientSpec,
    ValidationContext, module_metadata, parse_backend_config, url_allowed_by_patterns,
    validate_upstream_allowlist, validate_upstream_base_url,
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
const USER_TOKEN_PROFILE: &str = "sonarqube-user-token";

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
    fn deployment_settings(&self) -> serde_json::Value {
        let Self {
            base_url,
            allowed_upstream_hosts,
        } = self;
        serde_json::json!({
            "base_url": base_url,
            "allowed_upstream_hosts": allowed_upstream_hosts,
        })
    }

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
                    profile: None | Some(USER_TOKEN_PROFILE),
                    ..
                }
            )
        {
            errors.push(format!(
                "credentials.service.sonarqube must be a static {BEARER_TOKEN}, with no profile or profile {USER_TOKEN_PROFILE}"
            ));
        }
        if kinds.per_user_delegated
            || kinds.per_user_secret_store
            || kinds
                .per_user_profiles
                .iter()
                .any(|profile| profile.name != USER_TOKEN_PROFILE || profile.kind != BEARER_TOKEN)
        {
            errors.push(format!(
                "credentials.per_user.sonarqube must use a token-only connection for {USER_TOKEN_PROFILE}"
            ));
        }
        if kinds.lookup.is_some() {
            errors.push("credentials.lookup.sonarqube is unsupported".into());
        }
    }

    fn descriptor(&self) -> ServiceDescriptor {
        let descriptor = ServiceDescriptor::new(SERVICE, "SonarQube")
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
                    .with_profile(
                        CredentialProfile::new(USER_TOKEN_PROFILE, BEARER_TOKEN)
                            .with_label("SonarQube User token")
                            .route_bound(),
                    )
                    .with_project_verification(PROJECT_SCOPE),
            )
            .with_actions(actions::descriptors());
        match UpstreamAuthority::from_base_url(&self.base_url) {
            Ok(authority) => descriptor.with_upstream_authority(authority),
            Err(_) => descriptor,
        }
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

fn bearer_authorization(
    credential: Option<&ExecutionCredential>,
) -> Result<UpstreamAuthorization, ProviderError> {
    match credential {
        Some(credential) if credential.kind() == StaticCredentialKind::BearerToken => {
            Ok(credential.authorization())
        }
        _ => Err(ProviderError::deny(
            ReasonCode::CredentialNotProvisioned,
            "SonarQube requires a User bearer token",
        )),
    }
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

    async fn verify_project_credential(
        &self,
        credential: &ExecutionCredential,
        project_key: &str,
        _correlation: &CorrelationContext,
    ) -> Result<ProviderCredentialVerification, ProviderError> {
        if !actions::is_project_key(project_key) {
            return Err(ProviderError::deny(
                ReasonCode::InputInvalid,
                "SonarQube requires a valid project key to verify access",
            ));
        }
        let authorization = bearer_authorization(Some(credential))?;
        let operation = self.upstream.operation(&authorization, 1);
        project::verify_credential_access(&operation, project_key).await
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
        let authorization = bearer_authorization(request.execution().static_credential())?;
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
    use agent_access_provider::{ProviderLimits, ServiceCredentialKinds};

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
    fn config_accepts_shared_and_managed_personal_bearer_credentials() {
        let config = config(
            "https://sonar.example.test/sq",
            "https://sonar.example.test/sq/api/**",
        );
        let kinds = ServiceCredentialKinds::default();
        let profiles = [CredentialProfile::new(USER_TOKEN_PROFILE, BEARER_TOKEN).route_bound()];
        let shared = CredentialSource::static_kind(BEARER_TOKEN);
        let profiled = CredentialSource::static_profile(BEARER_TOKEN, USER_TOKEN_PROFILE);
        let personal = kinds.with_per_user_profiles(&profiles);
        for supported in [
            kinds,
            kinds.with_service(Some(shared)),
            kinds.with_service(Some(profiled)),
            personal,
            personal.with_service(Some(shared)),
            personal.with_service(Some(profiled)),
        ] {
            assert!(errors(&config, "production", supported).is_empty());
        }
    }

    #[test]
    fn config_rejects_unsupported_credential_sources() {
        let config = config(
            "https://sonar.example.test/sq",
            "https://sonar.example.test/sq/api/**",
        );
        let kinds = ServiceCredentialKinds::default();
        let profiles = [CredentialProfile::new(USER_TOKEN_PROFILE, BEARER_TOKEN).route_bound()];
        let other_profile = [CredentialProfile::new("other-user-token", BEARER_TOKEN)];
        let wrong_kind = [CredentialProfile::new(
            USER_TOKEN_PROFILE,
            "basic_api_token",
        )];
        let personal = kinds.with_per_user_profiles(&profiles);
        for (unsupported, section) in [
            (
                kinds.with_service(Some(CredentialSource::static_kind("basic_api_token"))),
                "service",
            ),
            (
                kinds.with_service(Some(CredentialSource::static_profile(
                    BEARER_TOKEN,
                    "other-user-token",
                ))),
                "service",
            ),
            (
                kinds.with_service(Some(CredentialSource::SecretStore)),
                "service",
            ),
            (kinds.with_per_user_profiles(&other_profile), "per_user"),
            (kinds.with_per_user_profiles(&wrong_kind), "per_user"),
            (kinds.with_per_user_delegated(true), "per_user"),
            (personal.with_per_user_delegated(true), "per_user"),
            (kinds.with_per_user_secret_store(true), "per_user"),
            (
                kinds.with_lookup(Some(CredentialSource::static_kind(BEARER_TOKEN))),
                "lookup",
            ),
        ] {
            let errors = errors(&config, "production", unsupported);
            assert_eq!(errors.len(), 1, "{errors:?}");
            assert!(
                errors[0].starts_with(&format!("credentials.{section}.sonarqube ")),
                "{errors:?}"
            );
        }
    }

    #[test]
    fn descriptor_publishes_one_route_bound_token_profile_and_instance_authority() {
        let descriptor = config(
            "https://SONAR.example.test:443/sq/",
            "https://sonar.example.test/sq/api/**",
        )
        .descriptor();
        descriptor.validate().unwrap();

        let credentials = &descriptor.credentials;
        assert!(credentials.execution_required);
        assert_eq!(credentials.service_kinds, [BEARER_TOKEN]);
        assert!(credentials.delegated.is_none());
        assert!(credentials.verification_supported);
        assert_eq!(descriptor.credential_verification_inputs(), ["projectKey"]);
        let [profile] = credentials.profiles.as_slice() else {
            panic!("expected one SonarQube token profile");
        };
        assert_eq!(profile.name, "sonarqube-user-token");
        assert_eq!(profile.kind, BEARER_TOKEN);
        assert_eq!(profile.label.as_deref(), Some("SonarQube User token"));
        assert!(profile.route_bound);

        let authority = descriptor.upstream_authority.unwrap();
        assert_eq!(authority.origin(), "https://sonar.example.test");
        assert_eq!(authority.instance_path(), "/sq");
    }
}

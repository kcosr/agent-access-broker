use crate::{COMPONENT_ROUTE, ISSUE_SEARCH_ROUTE, MEASURE_ROUTE, QUALITY_GATE_ROUTE, SERVICE};
use agent_access_provider::deps::http::Method;
use agent_access_provider::deps::reqwest::Response;
use agent_access_provider::deps::url::Url;
use agent_access_provider::{
    BodyReadError, EgressRoute, ProviderError, ProviderResult, ReasonCode, UpstreamAuthorization,
    UpstreamCall, UpstreamClient, UpstreamError, UpstreamRequestBudget, UpstreamRetryAfter,
    read_bounded_body, take_upstream_trace, upstream_rate_limited,
};
use serde_json::Value;
use std::time::Instant;

const SONAR_RESPONSE_LIMIT: u64 = 2 * 1024 * 1024;

pub(crate) struct SonarUpstream {
    client: UpstreamClient,
    max_response_bytes: u64,
}

impl SonarUpstream {
    pub(crate) fn new(client: UpstreamClient, max_response_bytes: u64) -> Self {
        Self {
            client,
            max_response_bytes: max_response_bytes.min(SONAR_RESPONSE_LIMIT),
        }
    }

    pub(crate) fn operation<'a>(
        &'a self,
        authorization: &'a UpstreamAuthorization,
        max_requests: u32,
    ) -> SonarOperation<'a> {
        SonarOperation {
            upstream: self,
            authorization,
            budget: UpstreamRequestBudget::new(max_requests),
        }
    }
}

/// The credential and request budget of one admitted operation.
pub(crate) struct SonarOperation<'a> {
    upstream: &'a SonarUpstream,
    authorization: &'a UpstreamAuthorization,
    budget: UpstreamRequestBudget,
}

impl SonarOperation<'_> {
    pub(crate) fn base(&self) -> &Url {
        self.upstream.client.base()
    }

    pub(crate) fn egress_route(&self) -> &EgressRoute {
        self.upstream.client.egress_route()
    }

    pub(crate) async fn get<T>(
        &self,
        stage: ReadStage,
        query: &[(&str, &str)],
        validate: impl FnOnce(&Value) -> Result<T, ProviderError>,
    ) -> Result<ReadResponse<T>, ProviderError> {
        let client = &self.upstream.client;
        let url = endpoint(client.base(), stage.path())
            .ok_or_else(|| protocol_failure("The SonarQube endpoint is invalid"))?;
        let request = client
            .request(Method::GET, url)
            .header("Accept", "application/json")
            .query(query);
        let started = Instant::now();
        let mut response = client
            .send(
                request,
                UpstreamCall::new(stage.operation())
                    .with_authorization(self.authorization)
                    .with_request_budget(&self.budget),
            )
            .await
            .map_err(request_failure)?;
        let status = response.status().as_u16();
        let trace = take_upstream_trace(&mut response);
        let result = match status_failure(stage, &response) {
            Some(error) => Err(error),
            None => read_bounded_body(response, self.upstream.max_response_bytes, None)
                .await
                .map_err(body_failure)
                .and_then(|body| {
                    let decoded = serde_json::from_slice(&body)
                        .map_err(|_| protocol_failure("SonarQube returned invalid JSON"))?;
                    validate(&decoded)
                }),
        };
        if let Some(trace) = trace {
            trace.complete(result.as_ref().err().map(ProviderError::reason_code));
        }
        let duration_ms = started.elapsed().as_millis() as u64;
        result
            .map(|value| ReadResponse {
                value,
                status,
                duration_ms,
            })
            .map_err(|error| {
                if error.reason_code() == ReasonCode::ScopeUnresolved {
                    error
                } else {
                    error.with_upstream(Some(status), Some(duration_ms))
                }
            })
    }
}

pub(crate) struct ReadResponse<T> {
    value: T,
    status: u16,
    duration_ms: u64,
}

impl<T> ReadResponse<T> {
    pub(crate) fn into_value(self) -> T {
        self.value
    }

    pub(crate) fn into_result(self, project: impl FnOnce(T) -> ProviderResult) -> ProviderResult {
        project(self.value).with_upstream(Some(self.status), Some(self.duration_ms))
    }
}

#[derive(Clone, Copy)]
pub(crate) enum ReadStage {
    ProjectProof,
    QualityGate,
    Measures,
    IssueLookup,
    IssueSearch { has_created_from: bool },
}

impl ReadStage {
    fn path(self) -> &'static str {
        match self {
            Self::ProjectProof => COMPONENT_ROUTE,
            Self::QualityGate => QUALITY_GATE_ROUTE,
            Self::Measures => MEASURE_ROUTE,
            Self::IssueLookup | Self::IssueSearch { .. } => ISSUE_SEARCH_ROUTE,
        }
    }

    fn operation(self) -> &'static str {
        match self {
            Self::ProjectProof => "components.show",
            Self::QualityGate => "qualitygates.project_status",
            Self::Measures => "measures.component",
            Self::IssueLookup => "issues.lookup",
            Self::IssueSearch { .. } => "issues.search",
        }
    }
}

/// Appends a fixed Web API path to the configured instance URL, preserving any context path.
pub(crate) fn endpoint(base: &Url, route: &str) -> Option<Url> {
    let mut url = base.clone();
    url.path_segments_mut()
        .ok()?
        .pop_if_empty()
        .extend(route.split('/'));
    Some(url)
}

pub(crate) fn scope_unresolved() -> ProviderError {
    ProviderError::deny(
        ReasonCode::ScopeUnresolved,
        "The requested SonarQube project or reference could not be confirmed",
    )
}

pub(crate) fn protocol_failure(message: &'static str) -> ProviderError {
    ProviderError::error(ReasonCode::UpstreamProtocolFailed, message)
}

fn status_failure(stage: ReadStage, response: &Response) -> Option<ProviderError> {
    Some(match (stage, response.status().as_u16()) {
        (_, 200..=299) => return None,
        (ReadStage::ProjectProof, 400 | 403 | 404) | (ReadStage::IssueLookup, 403 | 404) => {
            scope_unresolved()
        }
        (ReadStage::IssueSearch { has_created_from }, 400) => ProviderError::deny(
            ReasonCode::InputInvalid,
            if has_created_from {
                "SonarQube rejected the issue search. Check createdFrom against the SonarQube Server clock"
            } else {
                "SonarQube rejected the issue search filters"
            },
        ),
        (_, 401) => ProviderError::deny(
            ReasonCode::UpstreamUnauthorized,
            "SonarQube rejected the Broker service credential",
        ),
        (_, 403) => ProviderError::deny(
            ReasonCode::UpstreamForbidden,
            "SonarQube denied access to the requested resource",
        ),
        (_, 404) => ProviderError::deny(
            ReasonCode::ResourceNotFound,
            "SonarQube could not find the requested resource",
        ),
        (_, 429) => upstream_rate_limited(
            SERVICE,
            UpstreamRetryAfter::from_headers(response.headers()),
        ),
        (_, 300..=399) => protocol_failure("SonarQube redirected the request"),
        _ => ProviderError::error(
            ReasonCode::UpstreamFailed,
            "SonarQube returned an error for the request",
        ),
    })
}

fn request_failure(error: UpstreamError) -> ProviderError {
    if let UpstreamError::Authorization(error) = error {
        return *error;
    }
    ProviderError::error(error.reason_code(), "The SonarQube request failed")
}

fn body_failure(error: BodyReadError) -> ProviderError {
    match error {
        BodyReadError::TooLarge => {
            protocol_failure("The SonarQube response exceeded the response byte limit")
        }
        BodyReadError::IdleTimeout
        | BodyReadError::Transport {
            timed_out: true, ..
        } => ProviderError::error(
            ReasonCode::UpstreamTimeout,
            "The SonarQube response timed out",
        ),
        BodyReadError::Transport { .. } => ProviderError::error(
            ReasonCode::UpstreamConnectionFailed,
            "The SonarQube response could not be read",
        ),
        _ => protocol_failure("The SonarQube response could not be read"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actions::ProjectRef;
    use crate::project::verify_project;
    use agent_access_provider::test_support::{TestHost, bearer_credential, in_invocation_hook};
    use agent_access_provider::{ClientProfile, EgressDeclaration, UpstreamClientSpec};
    use serde_json::json;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[test]
    fn appends_fixed_route_to_the_instance_base() {
        for (base, expected) in [
            (
                "https://sonar.example.test",
                "https://sonar.example.test/api/components/show",
            ),
            (
                "https://sonar.example.test/quality/sonar",
                "https://sonar.example.test/quality/sonar/api/components/show",
            ),
            (
                "https://sonar.example.test/quality/sonar/",
                "https://sonar.example.test/quality/sonar/api/components/show",
            ),
        ] {
            assert_eq!(
                endpoint(&Url::parse(base).unwrap(), COMPONENT_ROUTE)
                    .unwrap()
                    .as_str(),
                expected,
            );
        }
    }

    #[tokio::test]
    async fn operation_refuses_to_send_after_its_budget_is_exhausted() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/components/show"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "component": {"key": "sample", "qualifier": "TRK"},
            })))
            .expect(1)
            .mount(&server)
            .await;
        let host = TestHost::default();
        let base = Url::parse(&server.uri()).unwrap();
        let allowed = [format!("{}/api/**", server.uri())];
        let client = UpstreamClient::build(
            UpstreamClientSpec::new(
                "providers.sonarqube",
                SERVICE,
                &base,
                EgressDeclaration::Ordinary(None),
                &allowed,
                ClientProfile::SingleAttempt,
            ),
            host.context().clients(),
        )
        .unwrap();
        let upstream = SonarUpstream::new(client, 2048);
        let authorization = bearer_credential("fixture-token").authorization();
        let operation = upstream.operation(&authorization, 1);
        in_invocation_hook(SERVICE, "project.view", async {
            verify_project(&operation, "sample", ProjectRef::Main)
                .await
                .unwrap();
            let error = verify_project(&operation, "sample", ProjectRef::Main)
                .await
                .err()
                .expect("the second request must exceed the budget");
            assert_eq!(error.reason_code(), ReasonCode::UpstreamProtocolFailed);
            assert!(error.upstream_status.is_none());
        })
        .await;
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }
}

use crate::{COMPONENT_ROUTE, SERVICE};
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

    pub(crate) fn egress_route(&self) -> &EgressRoute {
        self.client.egress_route()
    }

    pub(crate) async fn get_project(
        &self,
        project_key: &str,
        authorization: &UpstreamAuthorization,
        budget: &UpstreamRequestBudget,
        project_result: impl FnOnce(&Value) -> Result<ProviderResult, ProviderError>,
    ) -> Result<ProviderResult, ProviderError> {
        let url = endpoint(self.client.base(), COMPONENT_ROUTE)
            .ok_or_else(|| protocol_failure("The SonarQube project endpoint is invalid"))?;
        let request = self
            .client
            .request(Method::GET, url)
            .header("Accept", "application/json")
            .query(&[("component", project_key)]);
        let started = Instant::now();
        let mut response = self
            .client
            .send(
                request,
                UpstreamCall::new("components.show")
                    .with_authorization(authorization)
                    .with_request_budget(budget),
            )
            .await
            .map_err(request_failure)?;
        let status = response.status().as_u16();
        let trace = take_upstream_trace(&mut response);
        let result = match project_status_failure(&response) {
            Some(error) => Err(error),
            None => read_bounded_body(response, self.max_response_bytes, None)
                .await
                .map_err(body_failure)
                .and_then(|body| {
                    let decoded = serde_json::from_slice(&body).map_err(|_| {
                        protocol_failure("SonarQube returned invalid JSON for the project")
                    })?;
                    project_result(&decoded)
                }),
        };
        if let Some(trace) = trace {
            trace.complete(result.as_ref().err().map(ProviderError::reason_code));
        }
        let duration_ms = Some(started.elapsed().as_millis() as u64);
        result
            .map(|result| result.with_upstream(Some(status), duration_ms))
            .map_err(|error| {
                if error.reason_code() == ReasonCode::ScopeUnresolved {
                    error
                } else {
                    error.with_upstream(Some(status), duration_ms)
                }
            })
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

fn project_status_failure(response: &Response) -> Option<ProviderError> {
    Some(match response.status().as_u16() {
        200..=299 => return None,
        400 | 403 | 404 => scope_unresolved(),
        401 => ProviderError::deny(
            ReasonCode::UpstreamUnauthorized,
            "SonarQube rejected the Broker service credential",
        ),
        429 => upstream_rate_limited(
            SERVICE,
            UpstreamRetryAfter::from_headers(response.headers()),
        ),
        300..=399 => protocol_failure("SonarQube redirected the project request"),
        _ => ProviderError::error(
            ReasonCode::UpstreamFailed,
            "SonarQube returned an error for the project request",
        ),
    })
}

fn request_failure(error: UpstreamError) -> ProviderError {
    if let UpstreamError::Authorization(error) = error {
        return *error;
    }
    ProviderError::error(error.reason_code(), "The SonarQube project request failed")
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
}

use crate::{
    CloudbeesCiProvider, Reply, check_job_identity, is_cloudbees_ci_resource_path,
    job_scope_unresolved, parse_json, protocol_error, response_too_large,
};
use agent_access_provider::{
    ExecutionCredential, ProviderCredentialVerification, ProviderError, ReasonCode,
    UpstreamRequestBudget,
};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use std::time::Instant;

impl CloudbeesCiProvider {
    pub(super) async fn verify_job_access(
        &self,
        credential: &ExecutionCredential,
        controller_alias: &str,
        job: &str,
    ) -> Result<ProviderCredentialVerification, ProviderError> {
        let controller = self
            .controllers
            .get(controller_alias)
            .filter(|_| is_cloudbees_ci_resource_path(&format!("{controller_alias}/{job}"), false))
            .ok_or_else(|| {
                ProviderError::deny(
                    ReasonCode::InputInvalid,
                    "Provide a configured CloudBees CI controller and a Jenkins full job name",
                )
            })?;
        let started = Instant::now();
        let budget = UpstreamRequestBudget::new(2);
        let get = |url| {
            self.request_with_size_error(
                controller,
                credential,
                Method::GET,
                url,
                self.response_limit,
                response_too_large,
                None,
                Some(&budget),
            )
        };
        let identity_url = Self::tree(
            Self::append(controller.base.clone(), &["whoAmI", "api", "json"]),
            "authenticated,anonymous",
        );
        let identity = get(identity_url).await?;
        verify_reply(&identity, check_authenticated)?;

        let job_url = Self::tree(
            Self::append(Self::job_url(&controller.base, job), &["api", "json"]),
            "fullName",
        );
        let job_reply = get(job_url).await?;
        if job_reply.status == StatusCode::NOT_FOUND {
            return Err(job_scope_unresolved());
        }
        verify_reply(&job_reply, |value| check_job_identity(value, job))?;
        Ok(ProviderCredentialVerification::new(
            job_reply.status.as_u16(),
            started.elapsed().as_millis() as u64,
            json!({
                "controller": controller_alias,
                "job": job,
                "egressProxy": controller.single_attempt_client.egress_route().audit_value(),
            }),
        ))
    }
}

fn verify_reply(
    reply: &Reply,
    validate: impl FnOnce(&Value) -> Result<(), ProviderError>,
) -> Result<(), ProviderError> {
    let result = if reply.status == StatusCode::OK {
        parse_json(reply).and_then(|value| validate(&value))
    } else {
        Err(protocol_error())
    };
    result.map_err(|error| {
        if error.reason_code() == ReasonCode::ScopeUnresolved {
            error
        } else {
            error.with_upstream(Some(reply.status.as_u16()), Some(reply.duration_ms))
        }
    })
}

fn check_authenticated(value: &Value) -> Result<(), ProviderError> {
    let authenticated = value.get("authenticated").and_then(Value::as_bool);
    let anonymous = value.get("anonymous").and_then(Value::as_bool);
    match (authenticated, anonymous) {
        (Some(true), Some(false)) => Ok(()),
        (Some(_), Some(_)) => Err(ProviderError::error(
            ReasonCode::UpstreamUnauthorized,
            "CloudBees CI did not authenticate the selected credential",
        )),
        _ => Err(protocol_error()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::provider;
    use agent_access_provider::test_support::basic_credential;
    use agent_access_provider::{CorrelationContext, Provider};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn verification_stops_on_anonymous_invalid_redirected_or_oversized_proofs() {
        let server = MockServer::start().await;
        let mut provider = provider(&server);
        provider.response_limit = 128;
        let json_reply = |body| ResponseTemplate::new(200).set_body_json(body);
        for (identity, job, expected, expected_status) in [
            (
                json_reply(json!({"authenticated": true, "anonymous": true})),
                None,
                ReasonCode::UpstreamUnauthorized,
                Some(200),
            ),
            (
                json_reply(json!({"authenticated": false, "anonymous": false})),
                None,
                ReasonCode::UpstreamUnauthorized,
                Some(200),
            ),
            (
                json_reply(json!({"authenticated": true})),
                None,
                ReasonCode::UpstreamProtocolFailed,
                Some(200),
            ),
            (
                json_reply(json!({"authenticated": true, "anonymous": "false"})),
                None,
                ReasonCode::UpstreamProtocolFailed,
                Some(200),
            ),
            (
                ResponseTemplate::new(201)
                    .set_body_json(json!({"authenticated": true, "anonymous": false})),
                None,
                ReasonCode::UpstreamProtocolFailed,
                Some(201),
            ),
            (
                ResponseTemplate::new(302).insert_header("Location", "/team-ci/other"),
                None,
                ReasonCode::UpstreamProtocolFailed,
                None,
            ),
            (
                json_reply(json!({"authenticated": true, "anonymous": false})),
                Some(json_reply(
                    json!({"fullName": "example", "extra": "x".repeat(128)}),
                )),
                ReasonCode::UpstreamProtocolFailed,
                None,
            ),
            (
                json_reply(json!({"authenticated": true, "anonymous": false})),
                Some(ResponseTemplate::new(202).set_body_json(json!({"fullName": "example"}))),
                ReasonCode::UpstreamProtocolFailed,
                Some(202),
            ),
        ] {
            server.reset().await;
            Mock::given(method("GET"))
                .and(path("/team-ci/whoAmI/api/json"))
                .respond_with(identity)
                .expect(1)
                .mount(&server)
                .await;
            let expected_requests = if let Some(job) = job {
                Mock::given(method("GET"))
                    .and(path("/team-ci/job/example/api/json"))
                    .respond_with(job)
                    .expect(1)
                    .mount(&server)
                    .await;
                2
            } else {
                1
            };
            let error = provider
                .verify_job_credential(
                    &basic_credential("member", "fixture-token"),
                    "team-ci",
                    "example",
                    &CorrelationContext::for_tests(),
                )
                .await
                .unwrap_err();
            assert_eq!(error.reason_code(), expected);
            assert_eq!(error.upstream_status, expected_status);
            assert_eq!(
                server.received_requests().await.unwrap().len(),
                expected_requests
            );
        }
    }
}

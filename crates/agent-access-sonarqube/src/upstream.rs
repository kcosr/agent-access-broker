use crate::{
    COMMENT_ROUTE, COMPONENT_ROUTE, ISSUE_SEARCH_ROUTE, MEASURE_ROUTE, QUALITY_GATE_ROUTE, SERVICE,
    TRANSITION_ROUTE,
};
use agent_access_provider::deps::http::Method;
use agent_access_provider::deps::reqwest::{RequestBuilder, Response};
use agent_access_provider::deps::url::Url;
use agent_access_provider::{
    BodyReadError, EgressRoute, MutationReceipt, ProviderCredentialVerification, ProviderError,
    ProviderResult, ReasonCode, UpstreamAuthorization, UpstreamCall, UpstreamClient, UpstreamError,
    UpstreamRequestBudget, UpstreamRetryAfter, read_bounded_body, take_upstream_trace,
    upstream_rate_limited,
};
use serde_json::Value;
use std::time::Instant;

const SONAR_RESPONSE_LIMIT: u64 = 2 * 1024 * 1024;
pub(crate) const MUTATION_RESPONSE_STAGE: &str = "mutation_response";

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
    ) -> Result<SonarResponse<T>, ProviderError> {
        let request = self.request(Method::GET, stage.path())?.query(query);
        let started = Instant::now();
        let response = self
            .send(request, stage.operation())
            .await
            .map_err(request_failure)?;
        self.handle_response(
            response,
            started,
            |response| read_status_failure(stage, response),
            validate,
            None,
        )
        .await
    }

    pub(crate) async fn post<T>(
        &self,
        stage: WriteStage,
        form: &[(&str, &str)],
        safe_locators: &Value,
        validate: impl FnOnce(&Value) -> Result<T, ProviderError>,
    ) -> Result<SonarResponse<T>, ProviderError> {
        let request = self.request(Method::POST, stage.path())?.form(form);
        let started = Instant::now();
        let response = self
            .send(request, stage.operation())
            .await
            .map_err(write_request_failure)?;
        self.handle_response(
            response,
            started,
            |response| write_status_failure(stage, response),
            validate,
            Some(safe_locators),
        )
        .await
    }

    fn request(&self, method: Method, path: &'static str) -> Result<RequestBuilder, ProviderError> {
        let client = &self.upstream.client;
        let url = endpoint(client.base(), path)
            .ok_or_else(|| protocol_failure("The SonarQube endpoint is invalid"))?;
        Ok(client
            .request(method, url)
            .header("Accept", "application/json"))
    }

    async fn send(
        &self,
        request: RequestBuilder,
        operation: &'static str,
    ) -> Result<Response, UpstreamError> {
        self.upstream
            .client
            .send(
                request,
                UpstreamCall::new(operation)
                    .with_authorization(self.authorization)
                    .with_request_budget(&self.budget),
            )
            .await
    }

    async fn handle_response<T>(
        &self,
        mut response: Response,
        started: Instant,
        status_failure: impl FnOnce(&Response) -> Option<ProviderError>,
        validate: impl FnOnce(&Value) -> Result<T, ProviderError>,
        accepted_write_locators: Option<&Value>,
    ) -> Result<SonarResponse<T>, ProviderError> {
        let status = response.status().as_u16();
        let trace = take_upstream_trace(&mut response);
        let result = match status_failure(&response) {
            Some(error) => Err(error),
            None => {
                let decoded = read_bounded_body(response, self.upstream.max_response_bytes, None)
                    .await
                    .map_err(body_failure)
                    .and_then(|body| {
                        let decoded = serde_json::from_slice(&body)
                            .map_err(|_| protocol_failure("SonarQube returned invalid JSON"))?;
                        validate(&decoded)
                    });
                match accepted_write_locators {
                    Some(locators) => decoded.map_err(|error| {
                        error.or_mutation_receipt(MutationReceipt::applied_unverified(
                            MUTATION_RESPONSE_STAGE,
                            locators.clone(),
                        ))
                    }),
                    None => decoded,
                }
            }
        };
        if let Some(trace) = trace {
            trace.complete(result.as_ref().err().map(ProviderError::reason_code));
        }
        let duration_ms = started.elapsed().as_millis() as u64;
        result
            .map(|value| SonarResponse {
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

pub(crate) struct SonarResponse<T> {
    value: T,
    status: u16,
    duration_ms: u64,
}

impl<T> SonarResponse<T> {
    pub(crate) fn into_value(self) -> T {
        self.value
    }

    pub(crate) fn into_result(self, project: impl FnOnce(T) -> ProviderResult) -> ProviderResult {
        project(self.value).with_upstream(Some(self.status), Some(self.duration_ms))
    }
}

impl SonarResponse<()> {
    pub(crate) fn into_credential_verification(
        self,
        audit: Value,
    ) -> ProviderCredentialVerification {
        ProviderCredentialVerification::new(self.status, self.duration_ms, audit)
    }
}

#[derive(Clone, Copy)]
pub(crate) enum ReadStage {
    ProjectProof,
    CredentialProjectProof,
    QualityGate,
    Measures,
    IssueLookup,
    IssueSearch { has_created_from: bool },
}

impl ReadStage {
    fn path(self) -> &'static str {
        match self {
            Self::ProjectProof | Self::CredentialProjectProof => COMPONENT_ROUTE,
            Self::QualityGate => QUALITY_GATE_ROUTE,
            Self::Measures => MEASURE_ROUTE,
            Self::IssueLookup | Self::IssueSearch { .. } => ISSUE_SEARCH_ROUTE,
        }
    }

    fn operation(self) -> &'static str {
        match self {
            Self::ProjectProof | Self::CredentialProjectProof => "components.show",
            Self::QualityGate => "qualitygates.project_status",
            Self::Measures => "measures.component",
            Self::IssueLookup => "issues.lookup",
            Self::IssueSearch { .. } => "issues.search",
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum WriteStage {
    Comment,
    Transition,
}

impl WriteStage {
    fn path(self) -> &'static str {
        match self {
            Self::Comment => COMMENT_ROUTE,
            Self::Transition => TRANSITION_ROUTE,
        }
    }

    fn operation(self) -> &'static str {
        match self {
            Self::Comment => "issues.add_comment",
            Self::Transition => "issues.do_transition",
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

pub(crate) fn transition_unavailable() -> ProviderError {
    ProviderError::deny(
        ReasonCode::VersionConflict,
        "The requested transition is unavailable for the current SonarQube issue and credential",
    )
}

pub(crate) fn protocol_failure(message: &'static str) -> ProviderError {
    ProviderError::error(ReasonCode::UpstreamProtocolFailed, message)
}

fn read_status_failure(stage: ReadStage, response: &Response) -> Option<ProviderError> {
    Some(match (stage, response.status().as_u16()) {
        (ReadStage::ProjectProof, 400 | 403 | 404)
        | (ReadStage::CredentialProjectProof, 400 | 404)
        | (ReadStage::IssueLookup, 403 | 404) => scope_unresolved(),
        (ReadStage::IssueSearch { has_created_from }, 400) => ProviderError::deny(
            ReasonCode::InputInvalid,
            if has_created_from {
                "SonarQube rejected the issue search. Check createdFrom against the SonarQube Server clock"
            } else {
                "SonarQube rejected the issue search filters"
            },
        ),
        _ => return shared_status_failure(response),
    })
}

fn write_status_failure(stage: WriteStage, response: &Response) -> Option<ProviderError> {
    let status = response.status();
    let failure = match (stage, status.as_u16()) {
        (WriteStage::Comment, 400) => ProviderError::deny(
            ReasonCode::InputInvalid,
            "SonarQube rejected the issue comment inputs",
        ),
        (WriteStage::Transition, 400) => transition_unavailable(),
        (_, 404) => scope_unresolved(),
        _ => shared_status_failure(response)?,
    };
    // A definitive rejection carries no receipt. A redirect or server error
    // can be returned after the upstream processed the mutation.
    Some(if status.is_client_error() {
        failure
    } else {
        failure.with_mutation_receipt(MutationReceipt::unknown())
    })
}

fn shared_status_failure(response: &Response) -> Option<ProviderError> {
    Some(match response.status().as_u16() {
        200..=299 => return None,
        401 => ProviderError::deny(
            ReasonCode::UpstreamUnauthorized,
            "SonarQube rejected the selected bearer token",
        ),
        403 => ProviderError::deny(
            ReasonCode::UpstreamForbidden,
            "SonarQube denied access to the requested resource",
        ),
        404 => ProviderError::deny(
            ReasonCode::ResourceNotFound,
            "SonarQube could not find the requested resource",
        ),
        429 => upstream_rate_limited(
            SERVICE,
            UpstreamRetryAfter::from_headers(response.headers()),
        ),
        300..=399 => protocol_failure("SonarQube redirected the request"),
        _ => ProviderError::error(
            ReasonCode::UpstreamFailed,
            "SonarQube returned an error for the request",
        ),
    })
}

fn write_request_failure(error: UpstreamError) -> ProviderError {
    let receipt = match &error {
        UpstreamError::Authorization(error)
            if error.reason_code().host_port()
                == Some(agent_access_provider::host::HostPort::ManagedTransfer) =>
        {
            MutationReceipt::not_applied()
        }
        UpstreamError::NotSent { .. } => MutationReceipt::not_applied(),
        UpstreamError::NotAllowed
        | UpstreamError::RequestBudgetExceeded
        | UpstreamError::Authorization(_) => {
            return request_failure(error);
        }
        _ => MutationReceipt::unknown(),
    };
    request_failure(error).with_mutation_receipt(receipt)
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
    use agent_access_provider::{
        ClientProfile, Decision, EgressDeclaration, ProviderLimits, UpstreamClientSpec,
    };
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
        let upstream = fixture_upstream(&server.uri(), ProviderLimits::default());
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
    const FIXTURE_CONTEXT: &str = "/fixtures/sonar";
    const FIXTURE_TOKEN: &str = "write-fixture-token";
    const FORM_TEXT: &str = "a + &/%\n☃";

    fn fixture_upstream(base: &str, limits: ProviderLimits) -> SonarUpstream {
        let max_response_bytes = limits.max_upstream_response_bytes;
        let allowed = [format!("{}/api/**", base.trim_end_matches('/'))];
        let base = Url::parse(base).unwrap();
        let host = TestHost::with_limits(limits);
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
        SonarUpstream::new(client, max_response_bytes)
    }

    fn locators() -> Value {
        json!({"projectKey": "sample", "issueKey": "K_42"})
    }

    async fn invoke_write<T>(
        upstream: &SonarUpstream,
        stage: WriteStage,
        validate: impl FnOnce(&Value) -> Result<T, ProviderError>,
    ) -> Result<SonarResponse<T>, ProviderError> {
        let authorization = bearer_credential(FIXTURE_TOKEN).authorization();
        let operation = upstream.operation(&authorization, 1);
        let (action, field) = match stage {
            WriteStage::Comment => ("issue.comment.add", ("text", FORM_TEXT)),
            WriteStage::Transition => ("issue.transition.apply", ("transition", "reopen")),
        };
        in_invocation_hook(
            SERVICE,
            action,
            operation.post(stage, &[("issue", "K_42"), field], &locators(), validate),
        )
        .await
    }

    async fn serve_write(server: &MockServer, stage: WriteStage, response: ResponseTemplate) {
        server.reset().await;
        Mock::given(method("POST"))
            .and(path(format!("{FIXTURE_CONTEXT}/{}", stage.path())))
            .respond_with(response)
            .expect(1)
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn comment_post_uses_one_url_encoded_form_on_the_instance_origin() {
        let server = MockServer::start().await;
        let upstream = fixture_upstream(
            &format!("{}{FIXTURE_CONTEXT}", server.uri()),
            ProviderLimits::default(),
        );
        serve_write(
            &server,
            WriteStage::Comment,
            ResponseTemplate::new(200).set_body_json(json!({"issue":{"key":"K_42"}})),
        )
        .await;
        let response = invoke_write(&upstream, WriteStage::Comment, |body| {
            Ok(body["issue"]["key"].clone())
        })
        .await
        .unwrap()
        .into_result(ProviderResult::new);
        assert_eq!(response.result, "K_42");
        assert_eq!(response.upstream_status, Some(200));
        let sent = server.received_requests().await.unwrap();
        let [request] = sent.as_slice() else {
            panic!("expected exactly one POST");
        };
        assert!(request.url.query().is_none());
        assert_eq!(
            request.headers["authorization"].to_str().unwrap(),
            format!("Bearer {FIXTURE_TOKEN}")
        );
        assert_eq!(
            request.headers["content-type"].to_str().unwrap(),
            "application/x-www-form-urlencoded"
        );
        assert_eq!(
            request.body.as_slice(),
            b"issue=K_42&text=a+%2B+%26%2F%25%0A%E2%98%83"
        );
    }

    #[tokio::test]
    async fn post_rejections_and_indeterminate_responses_carry_distinct_outcomes() {
        let server = MockServer::start().await;
        let upstream = fixture_upstream(
            &format!("{}{FIXTURE_CONTEXT}", server.uri()),
            ProviderLimits::default(),
        );
        for (stage, status, reason, decision, mutation_status) in [
            (
                WriteStage::Comment,
                400,
                ReasonCode::InputInvalid,
                Decision::Deny,
                None,
            ),
            (
                WriteStage::Transition,
                400,
                ReasonCode::VersionConflict,
                Decision::Deny,
                None,
            ),
            (
                WriteStage::Comment,
                401,
                ReasonCode::UpstreamUnauthorized,
                Decision::Deny,
                None,
            ),
            (
                WriteStage::Comment,
                403,
                ReasonCode::UpstreamForbidden,
                Decision::Deny,
                None,
            ),
            (
                WriteStage::Transition,
                404,
                ReasonCode::ScopeUnresolved,
                Decision::Deny,
                None,
            ),
            (
                WriteStage::Comment,
                429,
                ReasonCode::UpstreamRateLimited,
                Decision::Error,
                None,
            ),
            (
                WriteStage::Transition,
                418,
                ReasonCode::UpstreamFailed,
                Decision::Error,
                None,
            ),
            (
                WriteStage::Comment,
                302,
                ReasonCode::UpstreamProtocolFailed,
                Decision::Error,
                Some("unknown"),
            ),
            (
                WriteStage::Transition,
                503,
                ReasonCode::UpstreamFailed,
                Decision::Error,
                Some("unknown"),
            ),
        ] {
            let response = ResponseTemplate::new(status)
                .insert_header("Location", "/fixtures/sonar/api/redirected")
                .insert_header("Retry-After", "10")
                .set_body_json(json!({"errors":[{"msg":"upstream private marker"}]}));
            serve_write(&server, stage, response).await;
            let error = invoke_write(&upstream, stage, |_| -> Result<(), ProviderError> {
                panic!("a rejected response must not be validated")
            })
            .await
            .err()
            .expect("the status must fail");
            assert_eq!(error.reason_code(), reason);
            assert_eq!(error.decision(), decision);
            assert!(!error.message.contains("private marker"));
            assert_eq!(error.upstream_status, (status != 404).then_some(status));
            let result = error.result.as_deref();
            assert_eq!(
                result.and_then(|result| result["mutationStatus"].as_str()),
                mutation_status
            );
            if mutation_status.is_some() {
                assert_eq!(result.unwrap()["retrySafe"], false);
            }
            if status == 429 {
                assert_eq!(result.unwrap()["retryAfterSeconds"], 10);
            }
            if status == 400 && matches!(stage, WriteStage::Transition) {
                assert_eq!(error.message, transition_unavailable().message);
            }
            assert_eq!(server.received_requests().await.unwrap().len(), 1);
        }
    }

    #[tokio::test]
    async fn unreadable_or_unverified_accepted_post_has_request_owned_locators() {
        let server = MockServer::start().await;
        let upstream = fixture_upstream(
            &format!("{}{FIXTURE_CONTEXT}", server.uri()),
            ProviderLimits::default().with_max_upstream_response_bytes(128),
        );
        for (body, verification_error, reason) in [
            (
                "invalid JSON".to_string(),
                None,
                ReasonCode::UpstreamProtocolFailed,
            ),
            ("x".repeat(129), None, ReasonCode::UpstreamProtocolFailed),
            (
                r#"{"issue":{"project":"other"}}"#.to_string(),
                Some(scope_unresolved()),
                ReasonCode::ScopeUnresolved,
            ),
            (
                r#"{"issue":{"issueStatus":"OPEN"}}"#.to_string(),
                Some(ProviderError::error(
                    ReasonCode::MutationVerificationFailed,
                    "unexpected status",
                )),
                ReasonCode::MutationVerificationFailed,
            ),
        ] {
            serve_write(
                &server,
                WriteStage::Transition,
                ResponseTemplate::new(200).set_body_string(body),
            )
            .await;
            let error = invoke_write(&upstream, WriteStage::Transition, |_| {
                Err::<(), _>(
                    verification_error.expect("unreadable responses must not be validated"),
                )
            })
            .await
            .err()
            .expect("the accepted response cannot be verified");
            assert_eq!(error.reason_code(), reason);
            assert_eq!(
                error.upstream_status,
                (reason != ReasonCode::ScopeUnresolved).then_some(200)
            );
            let result = error.result.as_deref().unwrap();
            assert_eq!(result["mutationStatus"], "applied_unverified");
            assert_eq!(result["retrySafe"], false);
            assert_eq!(result["verificationStage"], MUTATION_RESPONSE_STAGE);
            assert_eq!(result["safeLocators"], locators());
            assert_eq!(server.received_requests().await.unwrap().len(), 1);
        }
    }

    #[tokio::test]
    async fn a_timed_out_post_has_unknown_outcome_and_is_never_retried() {
        let server = MockServer::start().await;
        let upstream = fixture_upstream(
            &format!("{}{FIXTURE_CONTEXT}", server.uri()),
            ProviderLimits::default().with_request_timeout_ms(500),
        );
        serve_write(
            &server,
            WriteStage::Comment,
            ResponseTemplate::new(200).set_delay(std::time::Duration::from_secs(2)),
        )
        .await;
        let error = invoke_write(&upstream, WriteStage::Comment, |_| Ok(()))
            .await
            .err()
            .expect("the server withheld response headers past the deadline");
        assert_eq!(error.reason_code(), ReasonCode::UpstreamTimeout);
        assert_eq!(
            error.result.as_deref().unwrap()["mutationStatus"],
            "unknown"
        );
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    #[test]
    fn managed_transfer_refusal_keeps_host_origin_and_marks_only_a_write_unsent() {
        use agent_access_provider::host::{HostPort, port_failure};

        let refusal = port_failure(
            HostPort::ManagedTransfer,
            ProviderError::error(
                ReasonCode::ManagedStoreUnavailable,
                "outbound request owner unavailable",
            ),
        );
        let denied = || UpstreamError::Authorization(Box::new(refusal.clone()));
        let read = request_failure(denied());
        assert_eq!(
            read.reason_code().host_port(),
            Some(HostPort::ManagedTransfer)
        );
        assert_eq!(read, refusal);
        let write = write_request_failure(denied());
        assert_eq!(
            write.reason_code().host_port(),
            Some(HostPort::ManagedTransfer)
        );
        assert_eq!(
            write,
            refusal.with_mutation_receipt(MutationReceipt::not_applied())
        );
    }

    #[test]
    fn setup_and_proven_unsent_post_have_different_receipts() {
        for failure in [
            UpstreamError::NotAllowed,
            UpstreamError::RequestBudgetExceeded,
        ] {
            assert!(write_request_failure(failure).result.is_none());
        }
        let denied = ProviderError::deny(ReasonCode::CredentialNotProvisioned, "no credential");
        assert_eq!(
            write_request_failure(UpstreamError::Authorization(Box::new(denied.clone()))),
            denied,
        );
        let error = write_request_failure(UpstreamError::NotSent {
            timed_out: false,
            detail: "private connection detail".into(),
        });
        assert_eq!(error.reason_code(), ReasonCode::UpstreamConnectionFailed);
        assert!(!error.message.contains("private connection detail"));
        let result = error.result.as_deref().unwrap();
        assert_eq!(result["mutationStatus"], "not_applied");
        assert_eq!(result["retrySafe"], true);
    }
}

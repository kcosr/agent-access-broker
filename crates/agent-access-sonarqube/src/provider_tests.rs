mod read_failures;
mod read_pages;
mod writes;

use super::*;
use agent_access_provider::deps::toml::de::ValueDeserializer;
use agent_access_provider::test_support::{
    InvocationBuilder, ScopeRequestFixture, TestHost, assert_result_conforms, basic_credential,
    bearer_credential, in_invocation_hook,
};
use agent_access_provider::{Decision, ExecutionAccess, ProviderLimits, ServiceCredentialKinds};
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const PROJECT: &str = "Example:Payments_v2.0";
const ACTION: &str = "project.view";
const TOKEN: &str = "sonar-project-view-fixture-token";
const SHOW_PATH: &str = "/fixture/sonar/api/components/show";
const PRIVATE_MESSAGE: &str = "unprojected upstream fixture details";

struct Fixture {
    provider: Arc<dyn Provider>,
    descriptor: ServiceDescriptor,
    host: TestHost,
}

impl Fixture {
    fn new(origin: &str, limits: ProviderLimits) -> Self {
        let table = format!(
            r#"{{ base_url = "{origin}/fixture/sonar", allowed_upstream_hosts = ["{origin}/fixture/sonar/api/**"] }}"#
        );
        let config = SONARQUBE_BACKEND
            .parse_config(ValueDeserializer::parse(&table).unwrap())
            .unwrap();
        let mut errors = Vec::new();
        config.validate(
            &ValidationContext::new(
                "development",
                "toml",
                &limits,
                ServiceCredentialKinds::default()
                    .with_service(Some(CredentialSource::static_kind(BEARER_TOKEN))),
            ),
            &mut errors,
        );
        assert!(errors.is_empty(), "{errors:?}");
        let descriptor = config.descriptor();
        descriptor.validate().unwrap();
        let host = TestHost::with_limits(limits);
        let provider = config.build(&host.context()).unwrap();
        Self {
            provider,
            descriptor,
            host,
        }
    }

    async fn invoke(&self, invocation: InvocationBuilder) -> Result<ProviderResult, ProviderError> {
        let request = invocation.build();
        let action = self.descriptor.action(request.action()).unwrap();
        let outcome =
            in_invocation_hook(SERVICE, &action.action, self.provider.invoke(request)).await;
        assert_result_conforms(action, &outcome);
        if let Err(error) = &outcome {
            let diagnostic = format!("{error:?}");
            assert!(!diagnostic.contains(PRIVATE_MESSAGE));
            assert!(!diagnostic.contains(TOKEN));
        }
        outcome
    }

    async fn project_reply(
        &self,
        server: &MockServer,
        response: ResponseTemplate,
    ) -> Result<ProviderResult, ProviderError> {
        server.reset().await;
        Mock::given(method("GET"))
            .and(path(SHOW_PATH))
            .respond_with(response)
            .expect(1)
            .mount(server)
            .await;
        let result = self.invoke(project_call()).await;
        let requests = server.received_requests().await.unwrap();
        let [request] = requests.as_slice() else {
            panic!("expected one upstream request, got {}", requests.len());
        };
        let query: Vec<_> = request.url.query_pairs().collect();
        assert_eq!(request.method.as_str(), "GET");
        assert_eq!(request.url.path(), SHOW_PATH);
        let [(name, value)] = query.as_slice() else {
            panic!("expected one project query parameter, got {}", query.len());
        };
        assert_eq!(name, "component");
        assert_eq!(value, PROJECT);
        assert_eq!(
            request.headers["authorization"].to_str().unwrap(),
            format!("Bearer {TOKEN}")
        );
        assert_eq!(
            request.headers["accept"].to_str().unwrap(),
            "application/json"
        );
        assert!(request.body.is_empty());
        result
    }
}

fn resources(projects: &[&str]) -> ResourceScopes {
    ResourceScopes::from([(
        PROJECT_SCOPE.to_owned(),
        projects.iter().map(|key| (*key).to_owned()).collect(),
    )])
}

fn project_call() -> InvocationBuilder {
    InvocationBuilder::new(SERVICE, ACTION)
        .inputs(json!({"projectKey": PROJECT}))
        .resources(resources(&[PROJECT]))
        .credential(bearer_credential(TOKEN))
}

fn sonar_error(status: u16) -> ResponseTemplate {
    ResponseTemplate::new(status).set_body_json(json!({"errors": [{"msg": PRIVATE_MESSAGE}]}))
}

#[tokio::test]
async fn project_view_routes_the_selected_credential_to_the_exact_context_path() {
    let server = MockServer::start().await;
    let fixture = Fixture::new(&server.uri(), ProviderLimits::default());
    let clients = fixture.host.built_clients();
    let [client] = clients.as_slice() else {
        panic!("expected one upstream client, got {}", clients.len());
    };
    assert_eq!(client.profile, ClientProfile::SingleAttempt);
    assert_eq!(client.base.path(), "/fixture/sonar/");

    let request = ScopeRequestFixture::new(SERVICE, ACTION, json!({"projectKey": PROJECT}));
    let resolved = fixture
        .provider
        .resolve_scopes(request.request())
        .await
        .unwrap();
    assert_eq!(resolved.scopes().unwrap(), &resources(&[PROJECT]));
    assert!(server.received_requests().await.unwrap().is_empty());

    let response = ResponseTemplate::new(200).set_body_json(json!({
        "component": {
            "key": PROJECT,
            "qualifier": "TRK",
            "name": "Synthetic project",
            "analysisDate": "2026-07-22T14:08:01+0130",
            "description": PRIVATE_MESSAGE,
            "version": "2.6.1",
            "tags": ["fixture"],
        },
        "ancestors": [],
    }));
    let result = fixture.project_reply(&server, response).await.unwrap();
    assert_eq!(
        result.result,
        json!({"projectKey": PROJECT, "name": "Synthetic project", "lastAnalysisAt": "2026-07-22T14:08:01+0130"})
    );
    assert_eq!(result.object_ids, Some(json!({"projectKey": PROJECT})));
    assert_eq!(result.upstream_status, Some(200));
    assert!(result.upstream_duration_ms.is_some());
}

#[tokio::test]
async fn project_proof_failures_are_indistinguishable() {
    let server = MockServer::start().await;
    let fixture = Fixture::new(&server.uri(), ProviderLimits::default());
    let missing_project = fixture
        .project_reply(&server, sonar_error(404))
        .await
        .unwrap_err();
    assert_eq!(missing_project.decision(), Decision::Deny);
    assert_eq!(missing_project.reason_code(), ReasonCode::ScopeUnresolved);
    assert!(missing_project.upstream_status.is_none());
    assert!(missing_project.result.is_none());

    for response in [
        sonar_error(400),
        sonar_error(403),
        ResponseTemplate::new(200).set_body_json(json!({"ancestors": []})),
        ResponseTemplate::new(200).set_body_json(
            json!({"component": {"key": "example:payments_v2.0", "qualifier": "TRK"}}),
        ),
        ResponseTemplate::new(200)
            .set_body_json(json!({"component": {"key": PROJECT, "qualifier": "VW"}})),
        ResponseTemplate::new(200).set_body_json(
            json!({"component": {"key": PROJECT, "qualifier": "TRK"}, "ancestors": [{}]}),
        ),
        ResponseTemplate::new(200).set_body_json(
            json!({"component": {"key": PROJECT, "qualifier": "TRK", "pullRequest": "42"}}),
        ),
    ] {
        assert_eq!(
            fixture.project_reply(&server, response).await.unwrap_err(),
            missing_project,
        );
    }
}

#[tokio::test]
async fn project_view_classifies_upstream_statuses_without_a_redirect_request() {
    let server = MockServer::start().await;
    let fixture = Fixture::new(&server.uri(), ProviderLimits::default());
    for (status, decision, reason, response) in [
        (
            401,
            Decision::Deny,
            ReasonCode::UpstreamUnauthorized,
            sonar_error(401),
        ),
        (
            429,
            Decision::Error,
            ReasonCode::UpstreamRateLimited,
            sonar_error(429).insert_header("Retry-After", "999999"),
        ),
        (
            302,
            Decision::Error,
            ReasonCode::UpstreamProtocolFailed,
            sonar_error(302).insert_header("Location", "/fixture/sonar/api/redirected"),
        ),
        (
            500,
            Decision::Error,
            ReasonCode::UpstreamFailed,
            sonar_error(500),
        ),
    ] {
        let error = fixture.project_reply(&server, response).await.unwrap_err();
        assert_eq!(error.reason_code(), reason);
        assert_eq!(error.decision(), decision);
        assert_eq!(error.upstream_status, Some(status));
        if status == 429 {
            let result = error.result.as_deref().unwrap();
            assert_eq!(result["limitScope"], "upstream");
            assert_eq!(result["service"], SERVICE);
            assert_eq!(result["retryAfterSeconds"], 86_400);
        } else {
            assert!(error.result.is_none());
        }
    }
}

#[tokio::test]
async fn project_view_sanitizes_malformed_payloads_and_enforces_both_byte_caps() {
    let server = MockServer::start().await;
    let fixture = Fixture::new(&server.uri(), ProviderLimits::default());
    let malformed = fixture
        .project_reply(
            &server,
            ResponseTemplate::new(200).set_body_string(PRIVATE_MESSAGE),
        )
        .await
        .unwrap_err();
    assert_eq!(malformed.reason_code(), ReasonCode::UpstreamProtocolFailed);
    assert_eq!(malformed.upstream_status, Some(200));

    for (limits, length) in [
        (ProviderLimits::default(), 2 * 1024 * 1024 + 1),
        (
            ProviderLimits::default().with_max_upstream_response_bytes(128),
            129,
        ),
    ] {
        let fixture = Fixture::new(&server.uri(), limits);
        let error = fixture
            .project_reply(
                &server,
                ResponseTemplate::new(200).set_body_string("x".repeat(length)),
            )
            .await
            .unwrap_err();
        assert_eq!(error.reason_code(), ReasonCode::UpstreamProtocolFailed);
        assert_eq!(error.upstream_status, Some(200));
        assert!(error.message.contains("exceeded the response byte limit"));
    }
}

#[tokio::test]
async fn project_view_sanitizes_connection_failure_and_request_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_origin = format!("http://{}", listener.local_addr().unwrap());
    let peer = tokio::spawn(async move {
        drop(listener.accept().await.unwrap());
    });
    let connection_error = Fixture::new(&closed_origin, ProviderLimits::default())
        .invoke(project_call())
        .await
        .unwrap_err();
    assert_eq!(
        connection_error.reason_code(),
        ReasonCode::UpstreamConnectionFailed
    );
    assert!(connection_error.upstream_status.is_none());
    peer.await.unwrap();

    let server = MockServer::start().await;
    let fixture = Fixture::new(
        &server.uri(),
        ProviderLimits::default().with_request_timeout_ms(500),
    );
    let timeout = fixture
        .project_reply(
            &server,
            ResponseTemplate::new(200).set_delay(std::time::Duration::from_secs(2)),
        )
        .await
        .unwrap_err();
    assert_eq!(timeout.reason_code(), ReasonCode::UpstreamTimeout);
    assert!(timeout.upstream_status.is_none());
}

#[tokio::test]
async fn project_view_sanitizes_read_failures_after_response_headers() {
    for (stalled, reason) in [
        (false, ReasonCode::UpstreamConnectionFailed),
        (true, ReasonCode::UpstreamTimeout),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let peer = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = BufReader::new(stream);
            loop {
                let mut line = String::new();
                assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
            }
            let partial = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 256\r\nConnection: close\r\n\r\n{{\"description\": \"{PRIVATE_MESSAGE}"
            );
            stream
                .get_mut()
                .write_all(partial.as_bytes())
                .await
                .unwrap();
            if stalled {
                std::future::pending::<()>().await;
            }
            stream.get_mut().shutdown().await.unwrap();
        });
        let fixture = Fixture::new(
            &origin,
            ProviderLimits::default().with_request_timeout_ms(1_000),
        );
        let error = fixture.invoke(project_call()).await.unwrap_err();
        if stalled {
            peer.abort();
            assert!(peer.await.unwrap_err().is_cancelled());
        } else {
            peer.await.unwrap();
        }
        assert_eq!(error.reason_code(), reason);
        assert_eq!(error.upstream_status, Some(200));
        assert!(error.result.is_none());
    }
}

#[tokio::test]
async fn project_view_rejects_unproven_admission_or_an_unsuitable_credential_locally() {
    let server = MockServer::start().await;
    let fixture = Fixture::new(&server.uri(), ProviderLimits::default());
    for (invocation, reason) in [
        (
            project_call().resources(resources(&["Other"])),
            ReasonCode::ScopeUnresolved,
        ),
        (
            project_call().resources(resources(&[PROJECT, "Other"])),
            ReasonCode::ScopeUnresolved,
        ),
        (
            project_call().execution(ExecutionAccess::None),
            ReasonCode::CredentialNotProvisioned,
        ),
        (
            project_call().credential(basic_credential("fixture", TOKEN)),
            ReasonCode::CredentialNotProvisioned,
        ),
    ] {
        let error = fixture.invoke(invocation).await.unwrap_err();
        assert_eq!(error.reason_code(), reason);
        assert_eq!(error.decision(), Decision::Deny);
        assert!(server.received_requests().await.unwrap().is_empty());
    }
}

#[test]
fn exact_project_selector_constructs_action_inputs_and_all_does_not() {
    let exact = ResourceSelector::Exact {
        value: PROJECT.into(),
    };
    assert_eq!(
        PROJECT_RESOURCE.action_inputs(&exact).map(Value::Object),
        Some(json!({"projectKey": PROJECT})),
    );
    assert_eq!(PROJECT_RESOURCE.action_inputs(&ResourceSelector::All), None);
}

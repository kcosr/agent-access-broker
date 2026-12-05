use super::*;
use wiremock::matchers::header;

const TRACE: &str = "/api/v4/projects/42/jobs/1234/trace";
const BODY: &str = "TRACE_TEXT_SENTINEL";

#[test]
fn trace_input_validation_matches_the_job_locator_and_output_bounds() {
    for (value, max_bytes) in [
        (json!(null), 16_384),
        (json!(1024), 1024),
        (json!(65_536), 65_536),
    ] {
        let mut inputs = json!({"project":"sip/service", "jobId":"1234"});
        if !value.is_null() {
            inputs["maxBytes"] = value;
        }
        let (project, job_id, parsed_max) = crate::job_trace::parse_inputs(&inputs).unwrap();
        assert_eq!(project.project, "sip/service");
        assert_eq!((job_id, parsed_max), (1234, max_bytes));
    }
    for value in [
        json!(null),
        json!(0),
        json!(1023),
        json!(65_537),
        json!("1024"),
    ] {
        assert!(
            crate::job_trace::parse_inputs(&json!({
                "project":"sip/service", "jobId":1234, "maxBytes":value,
            }))
            .is_err()
        );
    }
    for inputs in [
        json!({"project":"sip/service", "jobId":0}),
        json!({"project":"sip/service", "jobId":1234, "offset":1}),
        json!({"project":"../service", "jobId":1234}),
    ] {
        assert!(crate::job_trace::parse_inputs(&inputs).is_err());
    }
}

#[tokio::test]
async fn trace_body_is_fetched_with_execution_credential_after_ownership_checks() {
    let server = MockServer::start().await;
    let provider = provider(&server, None);
    mount_lookup(
        &server,
        json!({"id":1234, "status":"failed", "pipeline":{"id":8,"project_id":42}}),
    )
    .await;
    Mock::given(method("GET"))
        .and(path(TRACE))
        .and(header("authorization", "Bearer trace-execution-token"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(BODY, "text/plain"))
        .expect(1)
        .mount(&server)
        .await;
    let result = provider.invoke_strict(invocation()).await.unwrap();
    assert_eq!(result.result["text"], BODY);
    assert_eq!(result.result["jobStatus"], "failed");
    assert_eq!(result.result["pipelineId"], 8);
    assert_eq!(result.result["sourceEnd"], BODY.len());
    let audit = result.audit.unwrap();
    assert_eq!(audit["gitlab"]["outputBytes"], BODY.len());
    assert_eq!(audit["gitlab"]["maxBytes"], 16_384);
    assert_eq!(audit["gitlab"]["maxLogScanBytes"], 16 * 1024 * 1024);
    assert!(!audit.to_string().contains(BODY));
    assert_eq!(result.object_ids.unwrap()["job"], "sip/service:job/1234");
}

#[tokio::test]
async fn invalid_job_ownership_and_oversized_archived_trace_prevent_get() {
    let expected = crate::job_trace::SCAN_EXCEEDED.code();
    for (metadata, reason) in [
        (json!({"id":1234}), "scope_unresolved"),
        (
            json!({"id":1234, "pipeline":{"project_id":9}}),
            "scope_unresolved",
        ),
        (
            json!({"id":5678, "pipeline":{"project_id":42}}),
            "scope_unresolved",
        ),
        (
            json!({
                "id":1234, "pipeline":{"project_id":42},
                "artifacts":[{"file_type":"trace","size":11}],
            }),
            expected,
        ),
    ] {
        let server = MockServer::start().await;
        let provider = provider(&server, Some(10));
        mount_lookup(&server, metadata).await;
        Mock::given(path(TRACE))
            .respond_with(ResponseTemplate::new(200).set_body_raw(BODY, "text/plain"))
            .expect(0)
            .mount(&server)
            .await;
        let error = provider.invoke_strict(invocation()).await.unwrap_err();
        assert_eq!(error.reason_code().as_str(), reason);
        assert_eq!(error.upstream_status, None);
        assert_eq!(error.upstream_duration_ms, None);
        if reason == expected {
            assert_eq!(
                *error.result.unwrap(),
                json!({"scannedBytes":0, "maxLogScanBytes":10, "reachedEnd":false})
            );
        }
    }
}

#[tokio::test]
async fn trace_failure_keeps_observed_upstream_facts_and_safe_scan_counts() {
    let server = MockServer::start().await;
    let provider = provider(&server, Some(10));
    mount_lookup(
        &server,
        json!({"id":1234, "pipeline":{"id":8,"project_id":42}}),
    )
    .await;
    Mock::given(method("GET"))
        .and(path(TRACE))
        .and(header("authorization", "Bearer trace-execution-token"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(BODY, "text/plain"))
        .expect(1)
        .mount(&server)
        .await;

    let failure = provider.invoke_strict(invocation()).await.unwrap_err();
    assert_eq!(failure.upstream_status, Some(200));
    assert!(failure.upstream_duration_ms.is_some());
    assert_eq!(
        failure.reason_code().as_str(),
        crate::job_trace::SCAN_EXCEEDED.code()
    );
    assert_eq!(
        *failure.result.unwrap(),
        json!({"scannedBytes":0, "maxLogScanBytes":10, "reachedEnd":false})
    );
    let audit = failure.audit.unwrap();
    assert_eq!(audit["gitlab"]["scannedBytes"], 0);
    assert!(!audit.to_string().contains(BODY));
}

fn provider(server: &MockServer, scan_cap: Option<u64>) -> GitlabProvider {
    let mut config = config();
    config.api_base_url = format!("{}/api/v4", server.uri());
    config.allowed_upstream_hosts = vec![format!("{}/api/v4/**", server.uri())];
    config.content.max_log_scan_bytes = scan_cap;
    let host = agent_access_provider::test_support::TestHost::default();
    GitlabProvider::new(config, &host.context()).unwrap()
}

fn invocation() -> ProviderInvocation {
    InvocationBuilder::from(test_invocation(
        "job.trace.read",
        json!({"project":"sip/service", "jobId":1234}),
    ))
    .credential(bearer_credential("trace-execution-token"))
    .lookup_credential(bearer_credential("trace-lookup-token"))
    .build()
}

async fn mount_lookup(server: &MockServer, job: Value) {
    for (route, response) in [
        (
            "/api/v4/projects/sip%2Fservice",
            json!({"id":42, "path_with_namespace":"sip/service"}),
        ),
        ("/api/v4/projects/42/jobs/1234", job),
    ] {
        Mock::given(method("GET"))
            .and(path(route))
            .and(header("authorization", "Bearer trace-lookup-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(response))
            .expect(1)
            .mount(server)
            .await;
    }
}

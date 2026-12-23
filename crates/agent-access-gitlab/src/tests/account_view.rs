use super::*;
use agent_access_provider::test_support::{
    ScopeRequestFixture, in_invocation_hook, install_trace_capture,
};
use wiremock::matchers::header;

const ACTION: &str = "account.view";

fn personal_invocation() -> InvocationBuilder {
    InvocationBuilder::new("gitlab", ACTION)
        .identity(InvocationIdentity::new("broker-principal", true))
        .credential_mode(CredentialMode::PerUser)
        .credential(bearer_credential("personal"))
}

#[test]
fn descriptor_requires_personal_access_and_marks_all_result_fields_sensitive() {
    let descriptor = gitlab_descriptor(&config());
    let action = descriptor.action(ACTION).unwrap();
    assert!(action.read_only);
    assert_eq!(action.credential_modes, ["per_user"]);
    assert!(!action.token_only);
    assert_eq!(action.resource_scope, None);
    assert_eq!(action.lookup, LookupRequirement::None);
    assert_eq!(
        action.input_schema,
        json!({"type":"object","properties":{},"required":[],"additionalProperties":false})
    );
    assert_eq!(
        action.sensitive_output_pointers,
        ["/result/id", "/result/username", "/result/name"]
    );
    assert!(action.audit_inputs.is_empty());
}

#[tokio::test]
async fn invalid_inputs_and_missing_personal_authority_make_no_requests() {
    let server = MockServer::start().await;
    let provider = provider_for_server(&server);
    for inputs in [
        Value::Null,
        json!([]),
        json!("private-value"),
        json!({"project":"private-value"}),
        json!({"id":42}),
        json!({"username":"private-value"}),
        json!({"credentialMode":"service"}),
    ] {
        let fixture = ScopeRequestFixture::new("gitlab", ACTION, inputs.clone());
        for error in [
            provider
                .resolve_scopes(fixture.request())
                .await
                .unwrap_err(),
            provider
                .invoke_strict(personal_invocation().inputs(inputs).build())
                .await
                .unwrap_err(),
        ] {
            assert_eq!(error.reason_code(), ReasonCode::InputInvalid);
            assert!(!format!("{error:?}").contains("private-value"));
        }
    }
    for (request, reason) in [
        (
            personal_invocation().credential_mode(CredentialMode::Service),
            ReasonCode::ServiceActionDenied,
        ),
        (
            personal_invocation()
                .execution(ExecutionAccess::None)
                .lookup_credential(bearer_credential("lookup")),
            ReasonCode::CredentialNotProvisioned,
        ),
    ] {
        let error = provider.invoke_strict(request.build()).await.unwrap_err();
        assert_eq!(error.reason_code(), reason);
    }
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn only_the_execution_token_reaches_user_and_the_profile_stays_out_of_audit() {
    let server = MockServer::start().await;
    let provider = provider_for_server(&server);
    let fixture = ScopeRequestFixture::new("gitlab", ACTION, json!({}));
    let scopes = provider.resolve_scopes(fixture.request()).await.unwrap();
    assert!(scopes.scopes().unwrap().is_empty());
    assert!(server.received_requests().await.unwrap().is_empty());

    Mock::given(method("GET"))
        .and(path("/api/v4/user"))
        .and(header("authorization", "Bearer personal"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": 78562411, "username": "test.user", "name": "Test Person",
            "email": "private@example.test", "is_admin": true,
            "identities": [{"provider":"private-provider","extern_uid":"other-id"}]
        })))
        .expect(1)
        .mount(&server)
        .await;
    let request = personal_invocation()
        .lookup_credential(bearer_credential("lookup"))
        .build();
    let capture = install_trace_capture().start();
    let result = capture
        .run(agent_access_provider::host::with_provider_context(
            CorrelationContext::for_tests(),
            "gitlab".into(),
            ACTION.into(),
            in_invocation_hook("gitlab", ACTION, provider.invoke_strict(request)),
        ))
        .await
        .unwrap();
    assert_eq!(
        result.result,
        json!({"id":78562411,"username":"test.user","name":"Test Person"})
    );
    assert!(result.object_ids.is_none());
    assert_eq!(result.upstream_status, Some(200));
    assert!(result.upstream_duration_ms.is_some());
    let audit = result.audit.unwrap();
    assert_eq!(audit["gitlab"]["operation"], ACTION);
    let events = capture.take_upstream_requests();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["upstreamOperation"], ACTION);
    let diagnostics = format!("{events:?} {audit}");
    for private in [
        "78562411",
        "test.user",
        "Test Person",
        "private@",
        "private-provider",
        "other-id",
        "Bearer personal",
    ] {
        assert!(!diagnostics.contains(private), "{diagnostics}");
    }
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].url.query().is_none());
}

#[tokio::test]
async fn malformed_identity_is_never_returned_or_echoed() {
    let server = MockServer::start().await;
    let provider = provider_for_server(&server);
    for invalid in [
        json!({"id":0}),
        json!({"id":-1}),
        json!({"id":"42"}),
        json!({"id":null}),
        json!({"username":null}),
        json!({"username":" "}),
        json!({"username":"pad "}),
        json!({"username":"a b"}),
        json!({"username":"a,b"}),
        json!({"username":"user\nname"}),
        json!({"username":"private@example.test"}),
        json!({"username":"x".repeat(256)}),
    ] {
        let mut user = json!({"id":42, "username":"private-user", "name":"private name"});
        user.as_object_mut()
            .unwrap()
            .extend(invalid.as_object().unwrap().clone());
        let _mock = Mock::given(method("GET"))
            .and(path("/api/v4/user"))
            .respond_with(ResponseTemplate::new(200).set_body_json(user))
            .expect(1)
            .mount_as_scoped(&server)
            .await;
        let error = provider
            .invoke_strict(personal_invocation().build())
            .await
            .unwrap_err();
        assert_eq!(error.reason_code(), ReasonCode::UpstreamProtocolFailed);
        assert_eq!(error.upstream_status, Some(200));
        assert!(error.upstream_duration_ms.is_some());
        assert_eq!(error.audit.as_ref().unwrap()["gitlab"]["operation"], ACTION);
        assert!(error.result.is_none());
        assert!(!format!("{error:?}").contains("private"));
    }
}

#[tokio::test]
async fn missing_account_endpoint_is_an_upstream_failure() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v4/user"))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&server)
        .await;
    let error = provider_for_server(&server)
        .invoke_strict(personal_invocation().build())
        .await
        .unwrap_err();
    assert_eq!(error.reason_code(), ReasonCode::UpstreamFailed);
    assert_eq!(error.upstream_status, Some(404));
}

#[tokio::test]
async fn response_budget_covers_unprojected_fields() {
    let server = MockServer::start().await;
    let provider = provider_for_server_with_limits(
        &server,
        ProviderLimits::default().with_max_upstream_response_bytes(128),
    );
    Mock::given(method("GET"))
        .and(path("/api/v4/user"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id":42, "username":"test-user", "bio":"x".repeat(128)
        })))
        .expect(1)
        .mount(&server)
        .await;
    let error = provider
        .invoke_strict(personal_invocation().build())
        .await
        .unwrap_err();
    assert_eq!(error.reason_code(), ReasonCode::UpstreamProtocolFailed);
    assert!(error.message.contains("byte cap"));
}

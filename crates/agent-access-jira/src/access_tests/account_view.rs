use super::*;
use crate::account::VIEW;

fn personal() -> InvocationBuilder {
    InvocationBuilder::new("jira", VIEW).credential_mode(CredentialMode::PerUser)
}

#[tokio::test]
async fn account_view_is_personal_and_unscoped_and_refuses_selectors_before_dispatch() {
    let server = MockServer::start().await;
    let provider = provider(&server);
    let descriptor = jira_descriptor(&provider.config);
    let action = descriptor.action(VIEW).unwrap();
    assert!(action.read_only);
    assert_eq!(action.credential_modes, ["per_user"]);
    assert!(action.resource_scope.is_none());
    assert_eq!(action.lookup, LookupRequirement::None);
    assert!(action.audit_inputs.is_empty());
    assert_eq!(
        action.sensitive_output_pointers,
        ["/result/accountId", "/result/displayName"]
    );
    let empty = ScopeRequestFixture::new("jira", VIEW, json!({}));
    let scope = provider.resolve_scopes(empty.request()).await.unwrap();
    assert!(scope.scopes().unwrap().is_empty());
    let validator = jsonschema::validator_for(&action.input_schema).unwrap();
    assert!(validator.is_valid(&json!({})));
    for inputs in [
        Value::Null,
        json!([]),
        json!({"project":"PROJ"}),
        json!({"accountId":"private"}),
        json!({"user":null}),
    ] {
        assert!(!validator.is_valid(&inputs));
        let fixture = ScopeRequestFixture::new("jira", VIEW, inputs.clone());
        let error = provider
            .resolve_scopes(fixture.request())
            .await
            .unwrap_err();
        assert_eq!(error.reason_code(), ReasonCode::InputInvalid);
        assert!(!error.message.contains("private"));
        let request = personal()
            .inputs(inputs)
            .credential(bearer_credential("blocked"));
        let error = provider.invoke_checked(request.build()).await.unwrap_err();
        assert_eq!(error.reason_code(), ReasonCode::InputInvalid);
    }
    for (request, reason) in [
        (
            InvocationBuilder::new("jira", VIEW).credential(bearer_credential("shared")),
            ReasonCode::ServiceActionDenied,
        ),
        (
            personal().lookup_credential(bearer_credential("lookup")),
            ReasonCode::CredentialNotProvisioned,
        ),
        (
            personal().body_part(BrokerBodyPart::in_memory("file", None, None, vec![])),
            ReasonCode::BodyMalformed,
        ),
    ] {
        let error = provider.invoke_checked(request.build()).await.unwrap_err();
        assert_eq!(error.reason_code(), reason);
    }
    assert!(requests(&server).await.is_empty());
}

#[tokio::test]
async fn account_view_uses_only_the_selected_tokens_route_and_projects_the_identity() {
    let server = MockServer::start().await;
    let provider = provider(&server);
    let basic = "Basic YWxpY2VAZXhhbXBsZS5jb206dG9rZW4=";
    let token = basic_credential("alice@example.com", "token");
    for (base, credential) in [
        (SITE, token.clone()),
        (
            GATEWAY,
            credential_with_profile(token, "atlassian-scoped-api-token"),
        ),
    ] {
        answer(
            &server,
            "GET",
            &format!("{base}/myself"),
            basic,
            200,
            json!({
                "accountId":"private:42", "displayName":"Private Name",
                "emailAddress":"private@example.com", "groups":["private-group"]
            }),
        )
        .await;
        let outcome = provider
            .invoke_checked(personal().credential(credential).build())
            .await
            .unwrap();
        assert_eq!(
            outcome.result,
            json!({"accountId":"private:42","displayName":"Private Name"})
        );
        assert_eq!(outcome.upstream_status, Some(200));
        assert!(outcome.object_ids.is_none());
        let audit = outcome.audit.unwrap();
        assert_eq!(audit["operation"], VIEW);
        assert!(!audit.to_string().to_lowercase().contains("private"));
    }
    assert_eq!(
        requests(&server).await,
        [
            format!("GET {SITE}/myself {basic}"),
            format!("GET {GATEWAY}/myself {basic}")
        ]
    );
}

#[tokio::test]
async fn account_view_does_not_substitute_a_name_or_retry_after_a_token_failure() {
    for (status, reason) in [
        (200, ReasonCode::UpstreamProtocolFailed),
        (401, ReasonCode::UpstreamUnauthorized),
        (403, ReasonCode::UpstreamForbidden),
        (404, ReasonCode::UpstreamFailed),
    ] {
        let server = MockServer::start().await;
        let provider = provider(&server);
        answer(
            &server,
            "GET",
            &format!("{GATEWAY}/myself"),
            "Bearer token",
            status,
            json!({"displayName":"private", "emailAddress":"private@example.com"}),
        )
        .await;
        let error = provider
            .invoke_checked(personal().credential(bearer_credential("token")).build())
            .await
            .unwrap_err();
        assert_eq!(error.reason_code(), reason);
        if status == 200 || status == 404 {
            assert_eq!(error.upstream_status, Some(status));
            assert_eq!(error.audit.as_ref().unwrap()["operation"], VIEW);
        }
        if status == 200 {
            assert!(error.upstream_duration_ms.is_some());
        }
        assert!(!format!("{error:?}").contains("private"));
        assert_eq!(requests(&server).await.len(), 1);
    }
}

#[tokio::test]
async fn account_view_requires_a_current_site_bound_lease_without_a_jira_profile_call() {
    let server = MockServer::start().await;
    let mut provider = provider(&server);
    let lease = Lease::new(CLOUD_ID);
    let request = || {
        personal()
            .delegated(delegated_credential(lease.clone()))
            .build()
    };
    let outcome = provider.invoke_checked(request()).await.unwrap();
    assert_eq!(outcome.result, json!({"accountId":"personal:123"}));
    assert_eq!(
        outcome.audit.unwrap(),
        json!({"provider":"jira", "operation":VIEW, "credentialMode":"per_user"})
    );
    assert!(outcome.object_ids.is_none());
    assert!(outcome.upstream_status.is_none());
    assert!(outcome.upstream_duration_ms.is_none());
    let wrong_site = personal().delegated(delegated_credential(Lease::new(OTHER_CLOUD_ID)));
    let error = provider
        .invoke_checked(wrong_site.build())
        .await
        .unwrap_err();
    assert_eq!(error.reason_code(), ReasonCode::CredentialInvalid);
    provider.limits.max_upstream_response_bytes = 1;
    let error = provider.invoke_checked(request()).await.unwrap_err();
    assert_eq!(error.reason_code(), ReasonCode::UpstreamProtocolFailed);
    for failure in lease_failures() {
        lease.fail_revalidation(failure.clone());
        assert_eq!(
            provider.invoke_checked(request()).await.unwrap_err(),
            failure
        );
    }
    assert!(requests(&server).await.is_empty());
}

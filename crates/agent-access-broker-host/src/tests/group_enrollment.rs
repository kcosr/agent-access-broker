//! Managed group enrollment settings use normal admin authority and captured audit changes.
use super::audit_query::{AuditFixture, Backend, audit_fixture};
use super::*;
use agent_access_core::{GroupWriteRequest, PrincipalAccessPatchRequest, PrincipalRole};
use axum::http::{HeaderMap, HeaderValue};

fn events(fixture: &AuditFixture, request_id: &str) -> Vec<Value> {
    fixture
        .records()
        .into_iter()
        .filter(|record| record["agentRequestId"] == request_id)
        .collect()
}

fn assert_change(fixture: &AuditFixture, request_id: &str, previous: bool, current: bool) {
    let events = events(fixture, request_id);
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(events[0]["brokerRequestId"], events[1]["brokerRequestId"]);
    assert_eq!(
        events[0]["providerAudit"]["management"]["phase"],
        "preflight"
    );
    assert_eq!(
        events[0]["providerAudit"]["management"]["target"],
        json!({
            "group":"onboarding", "autoEnrollNewMicrosoftUsers":current,
        })
    );
    assert_eq!(events[1]["providerAudit"]["management"]["phase"], "success");
    assert_eq!(
        events[1]["providerAudit"]["management"]["target"],
        json!({
            "group":"onboarding", "autoEnrollNewMicrosoftUsers":{"previous":previous,"current":current},
        })
    );
}

#[tokio::test]
async fn group_enrollment_http_crud_and_captured_audit_round_trip() {
    for backend in [Backend::Sqlite, Backend::Jsonl] {
        let fixture = audit_fixture(backend).await;
        let (status, created) = fixture.request(Method::POST, &fixture.admin, "/v1/admin/groups",
            Some(r#"{"groupId":"onboarding","displayName":"Private label","description":"Private description","autoEnrollNewMicrosoftUsers":true}"#), "enrollment-create").await;
        assert_eq!(status, StatusCode::OK, "{created}");
        assert_eq!(created["result"]["autoEnrollNewMicrosoftUsers"], true);
        assert_change(&fixture, "enrollment-create", false, true);

        let (status, listed) = fixture
            .request(
                Method::GET,
                &fixture.admin,
                "/v1/admin/groups",
                None,
                "enrollment-list",
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{listed}");
        assert_eq!(listed["result"][0]["autoEnrollNewMicrosoftUsers"], true);
        let (status, inspected) = fixture
            .request(
                Method::GET,
                &fixture.admin,
                "/v1/admin/groups/onboarding",
                None,
                "enrollment-inspect",
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{inspected}");
        assert_eq!(inspected["result"]["autoEnrollNewMicrosoftUsers"], true);

        let (status, no_op) = fixture
            .request(
                Method::PATCH,
                &fixture.admin,
                "/v1/admin/groups/onboarding",
                Some(r#"{"autoEnrollNewMicrosoftUsers":true}"#),
                "enrollment-no-op",
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{no_op}");
        assert_eq!(no_op["result"]["updatedAt"], created["result"]["updatedAt"]);
        assert_eq!(events(&fixture, "enrollment-no-op").len(), 1);

        let (status, changed) = fixture
            .request(
                Method::PATCH,
                &fixture.admin,
                "/v1/admin/groups/onboarding",
                Some(r#"{"autoEnrollNewMicrosoftUsers":false}"#),
                "enrollment-clear",
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{changed}");
        assert_eq!(changed["result"]["autoEnrollNewMicrosoftUsers"], false);
        assert_change(&fixture, "enrollment-clear", true, false);

        let (status, metadata) = fixture
            .request(
                Method::PATCH,
                &fixture.admin,
                "/v1/admin/groups/onboarding",
                Some(r#"{"description":"A different private description"}"#),
                "enrollment-metadata",
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{metadata}");
        assert_eq!(metadata["result"]["autoEnrollNewMicrosoftUsers"], false);
        let metadata_events = events(&fixture, "enrollment-metadata");
        assert_eq!(metadata_events.len(), 1);
        assert_eq!(
            metadata_events[0]["providerAudit"]["management"]["target"],
            json!({"group":"onboarding"})
        );

        for (group, supplied) in [
            ("omitted", ""),
            ("explicit-false", ",\"autoEnrollNewMicrosoftUsers\":false"),
        ] {
            let request_id = format!("enrollment-create-{group}");
            let body = format!("{{\"groupId\":\"{group}\"{supplied}}}");
            let (status, result) = fixture
                .request(
                    Method::POST,
                    &fixture.admin,
                    "/v1/admin/groups",
                    Some(&body),
                    &request_id,
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{result}");
            assert_eq!(result["result"]["autoEnrollNewMicrosoftUsers"], false);
            assert_eq!(events(&fixture, &request_id).len(), 1);
        }
        for request_id in [
            "enrollment-create",
            "enrollment-clear",
            "enrollment-metadata",
        ] {
            let serialized = serde_json::to_string(&events(&fixture, request_id)).unwrap();
            assert!(!serialized.contains("Private label"));
            assert!(!serialized.contains("Private description"));
            assert!(!serialized.contains("A different private description"));
        }
    }
}

#[tokio::test]
async fn group_enrollment_rejects_null_and_non_boolean_settings() {
    let fixture = audit_fixture(Backend::Sqlite).await;
    fixture
        .state
        .current()
        .runtime
        .managed_store()
        .unwrap()
        .create_group(
            GroupWriteRequest {
                agent_token_issuance: Default::default(),
                group_id: "onboarding".into(),
                display_name: None,
                description: None,
                auto_enroll_new_microsoft_users: false,
                created_by: "test".into(),
            },
            &agent_access_core::ConfiguredExecutionContexts::from_config(None).unwrap(),
        )
        .await
        .unwrap();
    for value in [Value::Null, json!("true"), json!(1), json!([]), json!({})] {
        for method in [Method::POST, Method::PATCH] {
            let mut body = json!({"autoEnrollNewMicrosoftUsers":value});
            let path = if method == Method::POST {
                body["groupId"] = json!("invalid");
                "/v1/admin/groups"
            } else {
                "/v1/admin/groups/onboarding"
            };
            let response = authed_json_request(
                fixture.app.clone(),
                method,
                path,
                "enrollment-invalid",
                "Authorization",
                format!("Bearer {}", fixture.admin),
                Some(&body.to_string()),
            )
            .await;
            assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        }
    }
    let store = fixture
        .state
        .current()
        .runtime
        .managed_store()
        .unwrap()
        .clone();
    assert!(store.group("invalid").await.is_err());
    assert!(
        !store
            .group("onboarding")
            .await
            .unwrap()
            .auto_enroll_new_microsoft_users
    );
}

#[tokio::test]
async fn group_enrollment_requires_admin_write_authority() {
    let fixture = audit_fixture(Backend::Sqlite).await;
    let snapshot = fixture.state.current();
    let store = snapshot.runtime.managed_store().unwrap();
    store
        .create_group(
            GroupWriteRequest {
                agent_token_issuance: Default::default(),
                group_id: "onboarding".into(),
                display_name: None,
                description: None,
                auto_enroll_new_microsoft_users: false,
                created_by: "test".into(),
            },
            &agent_access_core::ConfiguredExecutionContexts::from_config(None).unwrap(),
        )
        .await
        .unwrap();
    store
        .patch_principal_access(
            PrincipalAccessPatchRequest {
                agent_token_issuance: None,
                principal_id: "carol".into(),
                role: Some(PrincipalRole::Auditor),
                self_service_enabled: None,
                actor: "test".into(),
            },
            &agent_access_core::ConfiguredExecutionContexts::from_config(None).unwrap(),
        )
        .await
        .unwrap();
    let auditor = store
        .issue_broker_token(
            snapshot.runtime.broker_token_hasher().unwrap(),
            agent_access_core::BrokerTokenIssueRequest {
                principal_id: "carol".into(),
                name: "auditor".into(),
                token_class: agent_access_core::BrokerTokenClass::Admin,
                scopes: json!({}),
                expires_at: None,
                created_by: "test".into(),
            },
        )
        .await
        .unwrap()
        .token;
    for token in [&fixture.alice, &fixture.bob, &auditor] {
        for (method, path, body) in [
            (
                Method::POST,
                "/v1/admin/groups",
                r#"{"groupId":"denied","autoEnrollNewMicrosoftUsers":true}"#,
            ),
            (
                Method::PATCH,
                "/v1/admin/groups/onboarding",
                r#"{"autoEnrollNewMicrosoftUsers":true}"#,
            ),
        ] {
            let (status, result) = fixture
                .request(method, token, path, Some(body), "enrollment-denied")
                .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{result}");
        }
    }
    assert!(store.group("denied").await.is_err());
    assert!(
        !store
            .group("onboarding")
            .await
            .unwrap()
            .auto_enroll_new_microsoft_users
    );
}

#[tokio::test]
async fn group_enrollment_browser_edits_require_csrf() {
    let fixture = browser_rate_fixture(test_limits()).await;
    let snapshot = fixture.state.current();
    let store = snapshot.runtime.managed_store().unwrap();
    store
        .patch_principal_access(
            PrincipalAccessPatchRequest {
                agent_token_issuance: None,
                principal_id: "alice".into(),
                role: Some(PrincipalRole::Admin),
                self_service_enabled: None,
                actor: "test".into(),
            },
            &agent_access_core::ConfiguredExecutionContexts::from_config(None).unwrap(),
        )
        .await
        .unwrap();
    for (method, path, body) in [
        (
            Method::POST,
            "/v1/admin/groups",
            r#"{"groupId":"onboarding","autoEnrollNewMicrosoftUsers":true}"#,
        ),
        (
            Method::PATCH,
            "/v1/admin/groups/onboarding",
            r#"{"autoEnrollNewMicrosoftUsers":false}"#,
        ),
    ] {
        for csrf in [None, Some(fixture.csrf.as_str())] {
            let mut request = Request::builder()
                .method(method.clone())
                .uri(path)
                .extension(ConnectInfo(
                    "127.0.0.1:43100".parse::<SocketAddr>().unwrap(),
                ))
                .header(REQUEST_ID_HEADER, "enrollment-browser-csrf")
                .header("Cookie", &fixture.cookie)
                .header("Host", "localhost")
                .header("Origin", "http://localhost")
                .header("Content-Type", "application/json");
            if let Some(csrf) = csrf {
                request = request.header("X-Agent-Access-CSRF", csrf);
            }
            let response = fixture
                .app
                .clone()
                .oneshot(request.body(Body::from(body)).unwrap())
                .await
                .unwrap();
            let status = response.status();
            let result = response_json(response).await;
            assert_eq!(
                status,
                if csrf.is_some() {
                    StatusCode::OK
                } else {
                    StatusCode::FORBIDDEN
                },
                "{result}"
            );
            if csrf.is_none() {
                assert_eq!(result["reasonCode"], "csrf_invalid");
            }
        }
    }
    assert!(
        !store
            .group("onboarding")
            .await
            .unwrap()
            .auto_enroll_new_microsoft_users
    );
}

#[tokio::test]
async fn group_enrollment_preflight_failure_prevents_write_and_completion_failure_preserves_commit()
{
    for operation in ["admin.groups.create", "admin.groups.patch"] {
        for phase in ["preflight", "success"] {
            let fixture = audit_fixture(Backend::Sqlite).await;
            let store = fixture
                .state
                .current()
                .runtime
                .managed_store()
                .unwrap()
                .clone();
            let is_create = operation == "admin.groups.create";
            if !is_create {
                store
                    .create_group(
                        GroupWriteRequest {
                            agent_token_issuance: Default::default(),
                            group_id: "onboarding".into(),
                            display_name: None,
                            description: None,
                            auto_enroll_new_microsoft_users: false,
                            created_by: "test".into(),
                        },
                        &agent_access_core::ConfiguredExecutionContexts::from_config(None).unwrap(),
                    )
                    .await
                    .unwrap();
            }
            let connection =
                rusqlite::Connection::open(fixture.audit_path.as_ref().unwrap()).unwrap();
            connection.execute_batch(&format!("CREATE TRIGGER fail_enrollment_audit BEFORE INSERT ON audit_events WHEN NEW.phase = '{phase}' AND NEW.action = '{operation}' BEGIN SELECT RAISE(ABORT, 'private-audit-failure'); END;")).unwrap();
            let (method, path, body) = if is_create {
                (
                    Method::POST,
                    "/v1/admin/groups",
                    r#"{"groupId":"onboarding","autoEnrollNewMicrosoftUsers":true}"#,
                )
            } else {
                (
                    Method::PATCH,
                    "/v1/admin/groups/onboarding",
                    r#"{"autoEnrollNewMicrosoftUsers":true}"#,
                )
            };
            let (status, result) = fixture
                .request(
                    method,
                    &fixture.admin,
                    path,
                    Some(body),
                    "enrollment-audit-failure",
                )
                .await;
            if phase == "preflight" {
                assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{result}");
                assert_eq!(result["reasonCode"], "audit_unavailable");
                if is_create {
                    assert!(store.group("onboarding").await.is_err());
                } else {
                    assert!(
                        !store
                            .group("onboarding")
                            .await
                            .unwrap()
                            .auto_enroll_new_microsoft_users
                    );
                }
            } else {
                assert_eq!(status, StatusCode::OK, "{result}");
                assert_eq!(result["result"]["autoEnrollNewMicrosoftUsers"], true);
                assert!(
                    store
                        .group("onboarding")
                        .await
                        .unwrap()
                        .auto_enroll_new_microsoft_users
                );
                let audit = events(&fixture, "enrollment-audit-failure");
                assert_eq!(audit.len(), 1);
                assert_eq!(
                    audit[0]["providerAudit"]["management"]["phase"],
                    "preflight"
                );
            }
            assert!(!result.to_string().contains("private-audit-failure"));
        }
    }
}

#[tokio::test]
async fn group_enrollment_mutation_owner_completes_audit_after_waiter_cancellation() {
    use crate::handlers::management::admin::committed_group_mutation;
    use crate::handlers::management::common::{
        ManagementAccess, management_context, management_write_audit_preflight,
    };
    let fixture = audit_fixture(Backend::Sqlite).await;
    let mut headers = HeaderMap::new();
    headers.insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {}", fixture.admin)).unwrap(),
    );
    headers.insert(
        REQUEST_ID_HEADER,
        HeaderValue::from_static("enrollment-cancelled"),
    );
    let operation = "admin.groups.create";
    let context = management_context(
        &crate::state::AppState {
            reloadable: fixture.state.clone(),
        },
        "127.0.0.1:43210".parse().unwrap(),
        &headers,
        operation,
        ManagementAccess::AdminWrite,
    )
    .await
    .unwrap();
    let target = Some(json!({"group":"onboarding","autoEnrollNewMicrosoftUsers":true}));
    management_write_audit_preflight(&context, operation, target.clone())
        .await
        .unwrap();
    let (committed_tx, committed_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let waiter = tokio::spawn(committed_group_mutation(
        crate::state::AppState {
            reloadable: fixture.state.clone(),
        },
        context,
        operation,
        target,
        move |store, environment| async move {
            let result = store
                .create_group_with_effect(
                    GroupWriteRequest {
                        agent_token_issuance:
                            agent_access_core::GroupAgentTokenIssuanceSetting::new(
                                agent_access_core::AgentTokenIssuanceMode::ReadOnly,
                                vec!["default".into()],
                            )
                            .unwrap(),
                        group_id: "onboarding".into(),
                        display_name: None,
                        description: None,
                        auto_enroll_new_microsoft_users: true,
                        created_by: "admin".into(),
                    },
                    environment.contexts(),
                )
                .await?;
            committed_tx.send(()).unwrap();
            tokio::time::timeout(Duration::from_secs(10), release_rx)
                .await
                .unwrap()
                .unwrap();
            Ok(result)
        },
    ));
    committed_rx.await.unwrap();
    waiter.abort();
    assert!(waiter.await.unwrap_err().is_cancelled());
    let runtime = fixture.broker.runtime();
    runtime
        .managed_store()
        .unwrap()
        .patch_group(
            agent_access_core::GroupPatchRequest {
                group_id: "onboarding".into(),
                display_name: None,
                description: None,
                status: None,
                auto_enroll_new_microsoft_users: None,
                agent_token_issuance: Some(
                    agent_access_core::GroupAgentTokenIssuanceSetting::default(),
                ),
                updated_by: "admin".into(),
            },
            runtime.execution_context_registry(),
        )
        .await
        .unwrap();
    release_tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if events(&fixture, "enrollment-cancelled").len() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let audit = events(&fixture, "enrollment-cancelled");
    assert_eq!(audit.len(), 2);
    assert_eq!(audit[0]["brokerRequestId"], audit[1]["brokerRequestId"]);
    assert_eq!(
        audit[0]["providerAudit"]["management"]["phase"],
        "preflight"
    );
    assert_eq!(
        audit[0]["providerAudit"]["management"]["target"],
        json!({
            "group":"onboarding", "autoEnrollNewMicrosoftUsers":true,
        })
    );
    let success = audit
        .iter()
        .find(|event| event["providerAudit"]["management"]["phase"] == "success")
        .unwrap();
    assert_eq!(
        success["providerAudit"]["management"]["target"],
        json!({
            "group":"onboarding", "autoEnrollNewMicrosoftUsers":{"previous":false,"current":true},
            "agentTokenIssuance":{
                "previous":{"mode":"disabled","allowedExecutionContexts":[]},
                "current":{"mode":"read_only","allowedExecutionContexts":["default"]},
            },
        })
    );
}

#[tokio::test]
async fn group_enrollment_toml_projection_is_false_and_flag_writes_are_rejected() {
    let token_path = temp_path("group-enrollment-toml-admin-token");

    let audit_path = temp_path("group-enrollment-toml.audit.sqlite");
    std::fs::write(&token_path, "synthetic-admin-token").unwrap();
    let mut config = fake_config(audit_path.to_str().unwrap());
    config.identity = IdentityConfig {
        trusted_callers: Default::default(),
        mode: "required".into(),
        authority: "toml".into(),
        sources: vec![IdentitySourceConfig {
            name: "admin".into(),
            kind: "static_principals".into(),
            header: "Authorization".into(),
            scheme: "Bearer".into(),
            principals: vec![StaticPrincipalConfig {
                principal: "admin".into(),
                token_refs: vec![format!("file:{}", token_path.display())],
            }],
        }],
        groups: vec![IdentityGroupConfig {
            id: "onboarding".into(),
            status: "active".into(),
            members: vec!["admin".into()],
        }],
    };
    config.management = agent_access_core::ManagementConfig {
        enabled: true,
        admin_principals: vec!["admin".into()],
        allow_classless_admin_identities: true,
        ..Default::default()
    };
    let database = agent_access_core::postgresql::test_support::ManagedFixture::new().await;
    database.configure(&mut config, false);
    let broker = TestBroker::start_config(&config).await;
    let snapshot = broker.state().current();
    let store = snapshot.runtime.managed_store().unwrap();
    store
        .create_group(
            GroupWriteRequest {
                agent_token_issuance: agent_access_core::GroupAgentTokenIssuanceSetting::new(
                    agent_access_core::AgentTokenIssuanceMode::WriteCapable,
                    vec!["default".into()],
                )
                .unwrap(),
                group_id: "onboarding".into(),
                display_name: None,
                description: None,
                auto_enroll_new_microsoft_users: false,
                created_by: "test".into(),
            },
            &agent_access_core::ConfiguredExecutionContexts::from_config(None).unwrap(),
        )
        .await
        .unwrap();
    for (path, is_list) in [
        ("/v1/admin/groups", true),
        ("/v1/admin/groups/onboarding", false),
    ] {
        let response = authed_json_request(
            broker.app(),
            Method::GET,
            path,
            "enrollment-toml-read",
            "Authorization",
            "Bearer synthetic-admin-token",
            None,
        )
        .await;
        let status = response.status();
        let response = response_json(response).await;
        assert_eq!(status, StatusCode::OK, "{response}");
        let group = if is_list {
            assert_eq!(response["result"].as_array().unwrap().len(), 1);
            &response["result"][0]
        } else {
            &response["result"]
        };
        assert_eq!(group["groupId"], "onboarding");
        assert_eq!(group["autoEnrollNewMicrosoftUsers"], false);
        assert_eq!(
            group["agentTokenIssuance"],
            json!({"mode":"disabled","allowedExecutionContexts":[]}),
            "TOML groups never contribute dormant managed issuance authority"
        );
        assert_eq!(group["memberCount"], 1, "project the TOML membership");
    }
    for (method, path, body, request_id, group_id) in [
        (
            Method::POST,
            "/v1/admin/groups",
            r#"{"groupId":"new-default","autoEnrollNewMicrosoftUsers":true,"agentTokenIssuance":{"mode":"read_only","allowedExecutionContexts":["default"]}}"#,
            "enrollment-toml-create",
            "new-default",
        ),
        (
            Method::PATCH,
            "/v1/admin/groups/onboarding",
            r#"{"autoEnrollNewMicrosoftUsers":true,"agentTokenIssuance":{"mode":"read_only","allowedExecutionContexts":["default"]}}"#,
            "enrollment-toml-patch",
            "onboarding",
        ),
    ] {
        let response = authed_json_request(
            broker.app(),
            method,
            path,
            request_id,
            "Authorization",
            "Bearer synthetic-admin-token",
            Some(body),
        )
        .await;
        let status = response.status();
        let response = response_json(response).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
        assert_eq!(response["reasonCode"], "input_invalid");
        let audit: Vec<_> = read_audit_records(&audit_path)
            .into_iter()
            .filter(|record| record["agentRequestId"] == request_id)
            .collect();
        let preflight = audit
            .iter()
            .find(|record| record["providerAudit"]["management"]["phase"] == "preflight")
            .expect("attempted change retains mandatory preflight");
        assert_eq!(
            preflight["providerAudit"]["management"]["target"],
            json!({"group":group_id,"autoEnrollNewMicrosoftUsers":true})
        );
        assert!(
            audit
                .iter()
                .all(|record| { record["providerAudit"]["management"]["phase"] != "success" })
        );
    }
    let external_id = "3ac3958c-08ef-4264-90e8-b6dd3367005d";
    let body = json!({"groupId":"new-linked","externalGroupId":external_id}).to_string();
    let response = authed_json_request(
        broker.app(),
        Method::POST,
        "/v1/admin/groups",
        "enrollment-toml-linked-create",
        "Authorization",
        "Bearer synthetic-admin-token",
        Some(&body),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(response_json(response).await["reasonCode"], "input_invalid");
    let records: Vec<_> = read_audit_records(&audit_path)
        .into_iter()
        .filter(|r| r["agentRequestId"] == "enrollment-toml-linked-create")
        .collect();
    assert_eq!(records.len(), 1, "{records:?}");
    assert_ne!(records[0]["decision"], "allow");
    assert_eq!(
        records[0]["providerAudit"]["management"]["target"]["externalGroupId"],
        external_id
    );
    assert!(store.group("new-linked").await.is_err());
    assert!(store.group("new-default").await.is_err());
    assert!(
        !store
            .group("onboarding")
            .await
            .unwrap()
            .auto_enroll_new_microsoft_users
    );
}

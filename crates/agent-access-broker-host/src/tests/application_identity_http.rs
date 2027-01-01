use super::super::application_identity as application;
use super::*;
use agent_access_core::{ApplicationAccessKeyMint, ApplicationTokenMint};

async fn application_fixture(
    waiting: bool,
) -> (Fixture, ApplicationTokenMint, ApplicationAccessKeyMint) {
    let mut fixture = fixture_with_config(|config| {
        config.execution_context = Some(ExecutionContextConfig {
            allowed_values: vec!["default".into(), "internal".into()],
            default_context: Some("default".into()),
        });
        application::configure(config, &["fake"]);
        config
            .applications
            .get_mut(application::APP)
            .unwrap()
            .allowed_execution_contexts = vec!["default".into()];
        config
            .identity
            .trusted_callers
            .get_mut("relay")
            .unwrap()
            .allow_identity_token_resolution = true;
        if waiting {
            config.limits.invocations.services.insert(
                "fake".into(),
                agent_access_core::InvocationLimitConfig {
                    requests: 1,
                    window: "2s".into(),
                    max_wait: Some("10s".into()),
                },
            );
        }
    })
    .await;
    let runtime = fixture._broker.runtime();
    let connected = application::connect(&runtime, "alice").await;
    let key = application::mint(&runtime, &connected, true).await;
    fixture.fingerprint = application::fingerprint(&key.issued.key);
    (fixture, connected, key)
}

#[tokio::test]
async fn application_keys_filter_discovery_and_enforce_access_and_registration_limits_with_attributed_audit()
 {
    let (f, connected, key) = application_fixture(false).await;
    let headers = f.path_headers(Via::Fingerprint);
    let runtime = f._broker.runtime();
    for read_only in [false, true] {
        application::set_read_only(&runtime, &connected, read_only).await;
        let actions = if read_only {
            vec!["echo".to_owned()]
        } else {
            all_fake_actions()
        };
        let (status, me) = f.get("/v1/me").await;
        assert_eq!(status, StatusCode::OK, "{me}");
        assert_eq!(me["principal"], "alice");
        assert_eq!(me["readOnlyAccess"], read_only);
        for path in ["/v1/capabilities", "/v1/spec/catalog"] {
            let (status, listing) = f.get(path).await;
            assert_eq!(status, StatusCode::OK, "{listing}");
            assert_eq!(
                service_actions(&listing["services"], "fake"),
                Some(actions.clone())
            );
            assert!(service_actions(&listing["services"], "jira").is_none());
        }
        let (_, openapi) = f.get("/v1/spec/openapi.json").await;
        assert!(openapi["paths"].get("/v1/invoke/fake/echo").is_some());
        for action in ["note.write", "file.export", "file.upload"] {
            assert_eq!(
                openapi["paths"]
                    .get(format!("/v1/invoke/fake/{action}"))
                    .is_some(),
                !read_only
            );
        }
        assert!(
            openapi["paths"]
                .get("/v1/invoke/jira/issue.comment.add")
                .is_none()
        );
        let (_, schema) = f.get("/v1/spec/send-schema.json").await;
        let validator = jsonschema::validator_for(&schema).unwrap();
        for action in ["echo", "note.write"] {
            assert_eq!(validator.is_valid(&json!({"version":"agent-access.send.v2","kind":"invoke","service":"fake","action":action,"inputs":note()})), action == "echo" || !read_only);
        }
        let (_, services) = f.get("/v1/services").await;
        assert_eq!(
            services
                .as_array()
                .unwrap()
                .iter()
                .map(|value| value["service"].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["fake"]
        );
        let (_, listed) = f.get("/v1/services/fake/actions?resource=TEST").await;
        assert_eq!(listed["actions"], json!(actions));
        let (_, resources) = f.get("/v1/services/fake/resource-access").await;
        assert!(
            !resources["registeredResources"]["items"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        let (status, body) = f.invoke("fake/echo", &headers, note()).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let before = f.provider.work();
        let (status, body) = f.invoke("fake/note.write", &headers, note()).await;
        if read_only {
            assert_read_only_denial(status, &body);
            assert_eq!(f.provider.work(), before);
        } else {
            assert_eq!(status, StatusCode::OK, "{body}");
        }
    }
    let before = f.provider.work();
    let mut raw_headers = headers.clone();
    raw_headers.push((ACCEPT.as_str(), RAW_RESULT_MIME.into()));
    let (status, body) = f
        .invoke("fake/file.export", &raw_headers, json!({"project":"TEST"}))
        .await;
    assert_read_only_denial(status, &body);
    let mut multipart_headers = headers.clone();
    multipart_headers.push((
        CONTENT_TYPE.as_str(),
        "multipart/form-data; boundary=synthetic-boundary".into(),
    ));
    let metadata = "--synthetic-boundary\r\nContent-Disposition: form-data; name=\"request\"\r\nContent-Type: application/json\r\n\r\n{\"inputs\":{\"project\":\"TEST\",\"attachments\":[]}}\r\n--synthetic-boundary--\r\n";
    let response = f
        .rest(
            Method::POST,
            "/v1/invoke/fake/file.upload",
            &multipart_headers,
            Body::from(metadata),
        )
        .await;
    assert_read_only_denial(response.status(), &response_json(response).await);
    assert_eq!(f.provider.work(), before);

    application::set_read_only(&runtime, &connected, false).await;
    let (status, body) = f.invoke("jira/issue.comment.add", &headers, note()).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(
        body.to_string()
            .contains("identity access is not allowed to invoke this service")
    );
    let mut config = runtime.config().clone();
    config
        .applications
        .get_mut(application::APP)
        .unwrap()
        .allowed_execution_contexts = vec!["internal".into()];
    f._broker.reload_config(&config).await;
    let before = f.provider.work();
    let (status, body) = f.invoke("fake/echo", &headers, note()).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["reasonCode"], "execution_context_denied");
    assert!(
        body.to_string()
            .contains("identity access is not allowed in this execution context")
    );
    assert_eq!(f.provider.work(), before);
    let (status, listing) = f.get("/v1/spec/catalog").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{listing}");
    assert_eq!(listing["reasonCode"], "execution_context_denied");

    config
        .applications
        .get_mut(application::APP)
        .unwrap()
        .allowed_execution_contexts = vec!["default".into()];
    config
        .applications
        .get_mut(application::APP)
        .unwrap()
        .connect = agent_access_core::ApplicationConnectLevel::ReadOnly;
    f._broker.reload_config(&config).await;
    let (status, body) = f.invoke("fake/note.write", &headers, note()).await;
    assert_read_only_denial(status, &body);
    let (status, body) = f.invoke("fake/echo", &headers, note()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let records = read_audit_records(&f.audit_path);
    let invocations: Vec<_> = records
        .iter()
        .filter(|record| record["identitySource"]["type"] == "forwarded_application_key")
        .collect();
    assert!(!invocations.is_empty());
    for record in invocations {
        assert_eq!(record["identitySource"]["applicationId"], application::APP);
        assert_eq!(record["identitySource"]["keyId"], key.issued.record.key_id);
        assert!(record["identitySource"].get("tokenId").is_none());
        assert!(!record.to_string().contains(&f.fingerprint));
        assert!(!record.to_string().contains(&key.issued.key));
        if ["execution_context_denied", "service_action_denied"]
            .contains(&record["reasonCode"].as_str().unwrap_or(""))
        {
            assert!(
                record["providerAudit"].get("brokerToken").is_none(),
                "{record}"
            );
            assert!(
                record["providerAudit"]["identityAccess"].is_object(),
                "{record}"
            );
        }
    }
}

#[tokio::test]
async fn forwarded_keys_refuse_http_mcp_management_and_raw_credentials_without_changing_precedence()
{
    let (f, connected, key) = application_fixture(false).await;
    let mut config = f._broker.runtime().config().clone();
    config.applications.get_mut(application::APP).unwrap().mcp =
        Some(agent_access_core::ApplicationMcpConfig {
            output_schemas: Some(agent_access_core::mcp::OutputSchemas::On),
            include_text_copy: Some(false),
            preferred_output_content_format: None,
        });
    f._broker.reload_config(&config).await;
    let runtime = f._broker.runtime();
    application::set_read_only(&runtime, &connected, true).await;
    let mut headers = f.path_headers(Via::Fingerprint);
    for path in ["/v1/admin/principals", "/v1/tokens", "/v1/credentials"] {
        let response = f.rest(Method::GET, path, &headers, Body::empty()).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{path}");
    }
    for path in [
        "/mcp",
        "/mcp/fake",
        "/mcp/fake?outputSchemas=off&includeTextCopy=true",
    ] {
        let response = f.mcp(path, Via::Fingerprint, None, json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"synthetic-runner","version":"1"}}})).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{path}");
    }
    for token in ["invalid-explicit-token", key.issued.key.as_str()] {
        let mut supplied = headers.clone();
        supplied.push((AUTHORIZATION.as_str(), format!("Bearer {token}")));
        let response = f
            .rest(Method::GET, "/v1/me", &supplied, Body::empty())
            .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    headers.push((AUTHORIZATION.as_str(), format!("Bearer {}", f.agent_token)));
    let (status, body) = f.invoke("fake/note.write", &headers, note()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let plain = application::mint(&runtime, &connected, false).await;
    let response = f
        .rest(
            Method::GET,
            "/v1/me",
            &[
                (CALLER, format!("Bearer {RELAY}")),
                (FINGERPRINT, application::fingerprint(&plain.issued.key)),
            ],
            Body::empty(),
        )
        .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    // The resolution endpoint's fingerprint form remains identity-token-only.
    for key in [&key.issued.key, &plain.issued.key] {
        let response = f
            .rest(
                Method::POST,
                "/v1/access-keys/resolve",
                &[
                    (CALLER, format!("Bearer {RELAY}")),
                    (CONTENT_TYPE.as_str(), "application/json".into()),
                ],
                Body::from(
                    json!({"identityTokenFingerprint":application::fingerprint(key)}).to_string(),
                ),
            )
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response_json(response).await, json!({"active":false}));
    }
}

#[tokio::test]
async fn queued_http_keys_revalidate_current_limits_and_full_active_state_while_unchanged_requests_succeed()
 {
    for change in [
        "unchanged",
        "read_only",
        "services",
        "contexts",
        "username",
        "revoked",
        "type_reload_cancels_queue",
    ] {
        let (f, connected, key) = application_fixture(true).await;
        let runtime = f._broker.runtime();
        let headers = f.path_headers(Via::Fingerprint);
        let (status, body) = f.invoke("fake/echo", &headers, note()).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let mut request = Request::builder()
            .method(Method::POST)
            .uri("/v1/invoke/fake/note.write")
            .header(REQUEST_ID_HEADER, "application-wait")
            .extension(ConnectInfo(
                "127.0.0.1:47101".parse::<SocketAddr>().unwrap(),
            ))
            .header(CONTENT_TYPE, "application/json");
        for (name, value) in &headers {
            request = request.header(*name, value);
        }
        let app = f.app.clone();
        let mut waiting = tokio::spawn(async move {
            app.oneshot(
                request
                    .body(Body::from(json!({"inputs":note()}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap()
        });
        let state = f._broker.state();
        tokio::select! {
            () = application::wait_for_queue(&state, "fake") => {},
            completed = &mut waiting => {
                let response = completed.unwrap();
                panic!("{change} completed before queue: {} {:?}", response.status(), response_json(response).await);
            },
        }
        let mut config = runtime.config().clone();
        match change {
            "unchanged" => {}
            "read_only" => application::set_read_only(&runtime, &connected, true).await,
            "services" => {
                config
                    .applications
                    .get_mut(application::APP)
                    .unwrap()
                    .allowed_services = Some(vec!["jira".into()]);
                f._broker.reload_config(&config).await;
            }
            "contexts" => {
                config
                    .applications
                    .get_mut(application::APP)
                    .unwrap()
                    .allowed_execution_contexts = vec!["internal".into()];
                f._broker.reload_config(&config).await;
            }
            "username" => {
                runtime
                    .managed_store()
                    .unwrap()
                    .set_account_username("alice", "alice.changed", "admin")
                    .await
                    .unwrap()
                    .unwrap();
            }
            "revoked" => {
                runtime
                    .managed_store()
                    .unwrap()
                    .revoke_application_token(
                        runtime.broker_token_hasher().unwrap(),
                        application::APP,
                        &key.issued.key,
                    )
                    .await
                    .unwrap();
            }
            "type_reload_cancels_queue" => {
                let kind = config
                    .access_key_types
                    .get_mut(application::KEY_TYPE)
                    .unwrap();
                kind.lifetime_options = vec!["1s".into()];
                kind.default_lifetime = "1s".into();
                f._broker.reload_config(&config).await;
            }
            _ => unreachable!(),
        }
        let response = tokio::time::timeout(Duration::from_secs(10), waiting)
            .await
            .unwrap()
            .unwrap();
        if change == "unchanged" {
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(f.provider.work(), (2, 2));
        } else {
            assert!(!response.status().is_success(), "{change}");
            assert_eq!(f.provider.work(), (1, 1), "{change}");
        }
    }
}

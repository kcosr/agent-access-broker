use super::super::application_identity as application;
use super::*;

#[tokio::test]
async fn application_key_git_limits_apply_to_fetch_push_and_unread_pack_bodies() {
    let (f, audit_path) =
        managed_git_push_fixture_with(|config| application::configure(config, &["gitlab_git"]))
            .await;
    let runtime = f.broker.as_ref().unwrap().runtime();
    let connection = application::connect(&runtime, "alice").await;
    let key = application::mint(&runtime, &connection, true).await;
    let hash = application::fingerprint(&key.issued.key);
    for uri in [UPLOAD_PACK_REFS, RECEIVE_PACK_REFS] {
        assert_reaches_upstream(
            &git_request_as(
                &f,
                &hash,
                Method::GET,
                uri,
                "application-full",
                Body::empty(),
            )
            .await,
            uri,
        );
    }
    application::set_read_only(&runtime, &connection, true).await;
    assert_reaches_upstream(
        &git_request_as(
            &f,
            &hash,
            Method::GET,
            UPLOAD_PACK_REFS,
            "application-fetch",
            Body::empty(),
        )
        .await,
        "fetch",
    );
    let push = git_request_as(
        &f,
        &hash,
        Method::GET,
        RECEIVE_PACK_REFS,
        "application-push-discovery",
        Body::empty(),
    )
    .await;
    assert_eq!(push.status(), StatusCode::FORBIDDEN);
    let polled = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let observed = polled.clone();
    let body = Body::from_stream(futures_util::stream::poll_fn(move |_| {
        observed.store(true, Ordering::SeqCst);
        std::task::Poll::Ready(Some(Ok::<Bytes, std::io::Error>(Bytes::from_static(
            b"unread pack",
        ))))
    }));
    let response = git_request_as(
        &f,
        &hash,
        Method::POST,
        "/sip/service.git/git-receive-pack",
        "application-push",
        body,
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(!polled.load(Ordering::SeqCst));
    application::set_read_only(&runtime, &connection, false).await;
    let mut config = runtime.config().clone();
    for (limit, expected) in [
        ("contexts", "execution_context_denied"),
        ("services", "service_action_denied"),
        ("read_only", "service_action_denied"),
    ] {
        let app = config.applications.get_mut(application::APP).unwrap();
        app.allowed_execution_contexts = vec!["internal".into(), "external".into()];
        app.allowed_services = Some(vec!["gitlab_git".into()]);
        app.connect = agent_access_core::ApplicationConnectLevel::ReadWrite;
        match limit {
            "contexts" => app.allowed_execution_contexts = vec!["external".into()],
            "services" => app.allowed_services = Some(vec!["fake".into()]),
            "read_only" => app.connect = agent_access_core::ApplicationConnectLevel::ReadOnly,
            _ => unreachable!(),
        }
        f.broker.as_ref().unwrap().reload_config(&config).await;
        let response = git_request_as(
            &f,
            &hash,
            Method::GET,
            RECEIVE_PACK_REFS,
            limit,
            Body::empty(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{limit}");
        assert_eq!(response.headers()[REASON_CODE_HEADER], expected, "{limit}");
    }
    let records = read_audit_records(&audit_path);
    let invocations: Vec<_> = records
        .iter()
        .filter(|record| record["identitySource"]["type"] == "forwarded_application_key")
        .collect();
    assert!(!invocations.is_empty());
    for record in invocations {
        assert_eq!(record["identitySource"]["applicationId"], application::APP);
        assert_eq!(record["identitySource"]["keyId"], key.issued.record.key_id);
        assert!(record["identitySource"].get("tokenId").is_none());
        assert!(record["providerAudit"].get("brokerToken").is_none());
        assert!(!record.to_string().contains(&hash));
        assert!(!record.to_string().contains(&key.issued.key));
    }
}

#[tokio::test]
async fn queued_git_keys_revalidate_after_waits_and_unchanged_fetch_and_push_continue() {
    for change in [
        "unchanged_fetch",
        "unchanged_push",
        "read_only",
        "services",
        "contexts",
        "revoked",
        "username",
        "type_reload_cancels_queue",
    ] {
        let (f, _) = managed_git_push_fixture_with(|config| {
            application::configure(config, &["gitlab_git"]);
            config.limits.invocations.services.insert(
                "gitlab_git".into(),
                agent_access_core::InvocationLimitConfig {
                    requests: 1,
                    window: "2s".into(),
                    max_wait: Some("10s".into()),
                },
            );
        })
        .await;
        let runtime = f.broker.as_ref().unwrap().runtime();
        let connection = application::connect(&runtime, "alice").await;
        let key = application::mint(&runtime, &connection, true).await;
        let hash = application::fingerprint(&key.issued.key);
        let seed = git_request_as(
            &f,
            &hash,
            Method::POST,
            "/sip/service.git/git-upload-pack",
            "application-seed",
            Body::from("0000"),
        )
        .await;
        assert_reaches_upstream(&seed, "seed");
        let uri = if change == "unchanged_fetch" {
            "/sip/service.git/git-upload-pack"
        } else {
            "/sip/service.git/git-receive-pack"
        };
        let polled = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let observed = polled.clone();
        let body = Body::from_stream(futures_util::stream::once(async move {
            observed.store(true, Ordering::SeqCst);
            Ok::<Bytes, std::io::Error>(Bytes::from_static(b"0000"))
        }));
        let app = f.app.clone();
        let waiting_hash = hash.clone();
        let mut waiting = tokio::spawn(async move {
            gateway_request(GatewayRequestSpec {
                app,
                method: Method::POST,
                uri: uri.parse().unwrap(),
                host: Some("git.example.test"),
                request_id: Some("application-wait"),
                authorization: None,
                headers: &[
                    ("x-agent-access-caller-authorization", PROXY),
                    ("x-aw-identity-token-sha256", &waiting_hash),
                    (EXECUTION_CONTEXT_HEADER, "internal"),
                    (
                        CONTENT_TYPE.as_str(),
                        if uri.ends_with("upload-pack") {
                            "application/x-git-upload-pack-request"
                        } else {
                            "application/x-git-receive-pack-request"
                        },
                    ),
                ],
                body,
            })
            .await
        });
        let state = f.broker.as_ref().unwrap().state();
        tokio::select! {
            () = application::wait_for_queue(&state, "gitlab_git") => {},
            completed = &mut waiting => {
                let response = completed.unwrap();
                panic!("{change} completed before queue: {} {:?}", response.status(), response_json(response).await);
            },
        }
        let mut config = runtime.config().clone();
        match change {
            "unchanged_fetch" | "unchanged_push" => {}
            "read_only" => application::set_read_only(&runtime, &connection, true).await,
            "services" => {
                config
                    .applications
                    .get_mut(application::APP)
                    .unwrap()
                    .allowed_services = Some(vec!["fake".into()]);
                f.broker.as_ref().unwrap().reload_config(&config).await;
            }
            "contexts" => {
                config
                    .applications
                    .get_mut(application::APP)
                    .unwrap()
                    .allowed_execution_contexts = vec!["external".into()];
                f.broker.as_ref().unwrap().reload_config(&config).await;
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
            "username" => {
                runtime
                    .managed_store()
                    .unwrap()
                    .set_account_username("alice", "alice.changed", "admin")
                    .await
                    .unwrap()
                    .unwrap();
            }
            "type_reload_cancels_queue" => {
                let kind = config
                    .access_key_types
                    .get_mut(application::KEY_TYPE)
                    .unwrap();
                kind.lifetime_options = vec!["1s".into()];
                kind.default_lifetime = "1s".into();
                f.broker.as_ref().unwrap().reload_config(&config).await;
            }
            _ => unreachable!(),
        }
        let response = tokio::time::timeout(Duration::from_secs(10), waiting)
            .await
            .unwrap()
            .unwrap();
        if change.starts_with("unchanged") {
            assert_reaches_upstream(&response, change);
        } else {
            if matches!(
                change,
                "services" | "contexts" | "type_reload_cancels_queue"
            ) {
                // Runtime publication cancels the existing rate queue before dispatch.
                assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT, "{change}");
                assert_eq!(
                    response.headers()[REASON_CODE_HEADER],
                    "operation_cancelled",
                    "{change}"
                );
            } else {
                assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{change}");
                assert_eq!(
                    response.headers()[REASON_CODE_HEADER],
                    "gateway_auth_invalid",
                    "{change}"
                );
            }
            assert!(!polled.load(Ordering::SeqCst), "{change}");
        }
    }
}

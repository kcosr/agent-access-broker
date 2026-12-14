use super::*;
use agent_access_atlassian::ATLASSIAN_OAUTH_AUDIENCE;
use agent_access_provider::host::{
    delegated_credential, provider_finalization_context, with_provider_finalization,
};
use agent_access_provider::test_support::delegated_binding_id;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::Notify;
use wiremock::matchers::header;

#[tokio::test]
async fn an_expired_reserve_and_expiry_during_a_read_never_dispatch() {
    let fixture = Fixture::new(ADD, acknowledged(ADD)).await;
    tokio::time::pause();
    for cutoff_in in [0, 1000] {
        let deadline = Deadline::now() + Duration::from_millis(cutoff_in + 250);
        let call = with_provider_finalization(
            provider_finalization_context(Some(deadline)),
            fixture.run(),
        );
        tokio::pin!(call);
        if cutoff_in > 0 {
            assert!(futures_util::poll!(&mut call).is_pending());
            tokio::time::advance(Duration::from_millis(cutoff_in)).await;
        }
        let error = call.await.unwrap_err();
        assert_eq!(error.reason_code(), ReasonCode::OperationFailed);
        assert!(error.result.is_none());
        assert!(error.object_ids.is_none());
        let requests = fixture.jira.received_requests().await.unwrap();
        if cutoff_in == 0 {
            assert!(requests.is_empty());
        }
        assert!(
            requests
                .iter()
                .all(|request| request.method.as_str() == "GET")
        );
    }
}

#[tokio::test]
async fn reserve_during_the_target_read_or_final_confirmation_stops_before_dispatch() {
    for action in [UPDATE, DELETE] {
        for (read_number, expected_path) in [
            (3, "/rest/api/3/issue/10042/worklog/351"),
            (4, "/rest/api/3/issue/10042"),
        ] {
            let fixture = Fixture::new(action, acknowledged(action)).await;
            let blocked = Arc::new(Notify::new());
            let signal = blocked.clone();
            let reads = std::sync::atomic::AtomicUsize::new(0);
            Mock::given(method("GET"))
                .and(move |_: &Request| reads.fetch_add(1, Ordering::SeqCst) + 1 == read_number)
                .respond_with(move |_: &Request| {
                    signal.notify_one();
                    confirmation().set_delay(Duration::from_secs(60))
                })
                .with_priority(1)
                .mount(&fixture.jira)
                .await;

            let deadline = Deadline::now() + Duration::from_secs(5);
            let call = with_provider_finalization(
                provider_finalization_context(Some(deadline)),
                fixture.run(),
            );
            tokio::pin!(call);
            tokio::select! {
                _ = blocked.notified() => {},
                _ = &mut call => panic!("did not reach the requested read"),
            }
            tokio::time::pause();
            let cutoff = deadline - Duration::from_millis(250);
            tokio::time::advance(cutoff.saturating_duration_since(Deadline::now())).await;
            let error = call.await.unwrap_err();
            assert!(Deadline::now() < deadline);
            tokio::time::resume();
            assert_eq!(error.reason_code(), ReasonCode::OperationFailed);
            assert!(error.result.is_none());
            assert_eq!(error.audit.unwrap()["failureStage"], "preflight");
            let sent = fixture.jira.received_requests().await.unwrap();
            assert_eq!(sent.len(), read_number);
            assert_eq!(sent.last().unwrap().url.path(), expected_path);
            assert!(sent.iter().all(|r| r.method.as_str() == "GET"));
        }
    }
}

#[tokio::test]
async fn stalled_accepted_add_under_host_deadline_keeps_only_confirmed_locators() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}/rest/api/3/", listener.local_addr().unwrap());
    let mut fixture = Fixture::new(ADD, acknowledged(ADD)).await;
    let mut config = fixture.provider.config.clone();
    config.allowed_upstream_hosts = vec![format!("{origin}**")];
    fixture.provider.backend = Arc::new(HttpJiraBackend::new_with_api_base(
        config,
        fixture.provider.limits.clone(),
        Url::parse(&origin).unwrap(),
    ));
    let server = async {
        for method in ["GET", "GET", "POST"] {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut headers = Vec::new();
            while !headers.ends_with(b"\r\n\r\n") {
                headers.push(stream.read_u8().await.unwrap());
            }
            assert!(headers.starts_with(method.as_bytes()));
            if method == "POST" {
                // Expose even a complete-looking ID in a partial 201 and
                // hold the body open until the provider cancels its read.
                stream
                    .write_all(
                        b"HTTP/1.1 201 Created\r\nContent-Length: 64\r\n\r\n{\"id\":\"777\",",
                    )
                    .await
                    .unwrap();
                std::future::pending::<()>().await;
            }
            let body = r#"{"id":"10042","key":"OPS-24","fields":{"project":{"key":"OPS"}}}"#;
            let reply = format!("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{body}");
            stream.write_all(reply.as_bytes()).await.unwrap();
        }
    };
    let deadline = Deadline::now() + Duration::from_secs(2);
    let call =
        with_provider_finalization(provider_finalization_context(Some(deadline)), fixture.run());
    let error = tokio::select! {
        result = call => result.unwrap_err(),
        _ = server => unreachable!("the 201 body never finishes"),
    };
    assert_eq!(error.reason_code(), ReasonCode::UpstreamTimeout);
    assert_eq!(error.audit.unwrap()["failureStage"], "mutation_response");
    let result = error.result.unwrap();
    assert_eq!(result["mutationStatus"], "applied_unverified");
    assert_eq!(result["retrySafe"], false);
    assert_eq!(result["verificationStage"], "mutation_response");
    assert_eq!(
        result["safeLocators"],
        json!({"issueId":"10042","issueKey":"OPS-24"})
    );
    assert!(!result.to_string().contains("777"));
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stall {
    Never,
    Presentation,
    InFlight,
    Rejection,
    Recovery,
    ReplayPresentation,
}

struct Lease {
    stall: Stall,
    blocked: Arc<Notify>,
    renewed: AtomicBool,
    rejected: Mutex<Vec<String>>,
}

impl Lease {
    async fn block(&self) {
        self.blocked.notify_one();
        std::future::pending::<()>().await;
    }
}

#[async_trait]
impl DelegatedLease for Lease {
    fn access(&self) -> DelegatedAccess {
        let token = if self.renewed.load(Ordering::SeqCst) {
            "fresh"
        } else {
            "initial"
        };
        DelegatedAccess::new(token, "site", ATLASSIAN_OAUTH_AUDIENCE, token, i64::MAX)
    }
    fn binding_identity(&self) -> DelegatedBindingId {
        delegated_binding_id("test-worklog")
    }
    async fn revalidate(&self) -> Result<(), ProviderError> {
        if self.stall == Stall::Presentation
            || (self.stall == Stall::ReplayPresentation && self.renewed.load(Ordering::SeqCst))
        {
            self.block().await;
        }
        Ok(())
    }
    async fn mark_rejected(&self, version: &str) -> Result<(), ProviderError> {
        self.rejected.lock().unwrap().push(version.to_owned());
        if self.stall == Stall::Rejection {
            self.block().await;
        }
        Ok(())
    }
    async fn recover_after_unauthorized(&self) -> Result<DelegatedAccess, ProviderError> {
        if self.stall == Stall::Recovery {
            self.block().await;
        }
        assert!(!self.renewed.swap(true, Ordering::SeqCst));
        Ok(self.access())
    }
}

async fn delegated_write(
    stall: Stall,
    replay_status: u16,
) -> Result<JiraBackendResponse<Value>, ProviderError> {
    let api = MockServer::start().await;
    let config = serde_json::from_value(json!({
        "tenant_host":"example.atlassian.net",
        "allowed_upstream_hosts":[format!("{}/**",api.uri())],
    }))
    .unwrap();
    let mut backend = HttpJiraBackend::new_with_api_base(
        config,
        ProviderLimits::default(),
        Url::parse(&format!("{}/rest/api/3/", api.uri())).unwrap(),
    );
    backend.routes.gateway_mut().unwrap().api_base =
        Url::parse(&format!("{}/ex/jira/site/rest/api/3/", api.uri())).unwrap();
    let blocked = Arc::new(Notify::new());
    let lease = Arc::new(Lease {
        stall,
        blocked: blocked.clone(),
        renewed: AtomicBool::new(false),
        rejected: Mutex::default(),
    });
    let credential =
        AtlassianCredential::delegated(delegated_credential(lease.clone()), Some("site".into()));
    let in_flight = blocked.clone();
    Mock::given(method("POST"))
        .and(header("authorization", "Bearer initial"))
        .respond_with(move |_: &Request| {
            if stall == Stall::InFlight {
                in_flight.notify_one();
                ResponseTemplate::new(201).set_delay(Duration::from_secs(60))
            } else {
                ResponseTemplate::new(401)
            }
        })
        .mount(&api)
        .await;
    Mock::given(method("POST"))
        .and(header("authorization", "Bearer fresh"))
        .respond_with(ResponseTemplate::new(replay_status).set_body_json(current()))
        .mount(&api)
        .await;
    let fields = json!({"timeSpentSeconds":1553,"started":"2026-12-14T14:30:00.010+0000"});
    let deadline = Deadline::now() + Duration::from_secs(5);
    let send = backend.change_worklog(
        "10042",
        JiraWorklogChange::Add(&fields),
        "leave",
        &credential,
        deadline,
    );
    tokio::pin!(send);
    if stall != Stall::Never {
        // Wait for the exact phase before advancing the clock. The HTTP
        // mock and the executor need no assumptions about network speed.
        tokio::select! {
            _=blocked.notified()=>{},
            _=&mut send=>panic!("unreached stall"),
        }
        tokio::time::pause();
        tokio::time::advance(deadline.saturating_duration_since(Deadline::now())).await;
    }
    let result = send.await;
    if stall != Stall::Never {
        tokio::time::resume();
    }
    let requests = api.received_requests().await.unwrap();
    assert_eq!(
        requests.len(),
        match stall {
            Stall::Presentation => 0,
            Stall::Never => 2,
            _ => 1,
        }
    );
    for request in requests {
        assert_eq!(
            request.url.path(),
            "/ex/jira/site/rest/api/3/issue/10042/worklog"
        );
        assert_eq!(request.body_json::<Value>().unwrap(), fields);
    }
    let versions = lease.rejected.lock().unwrap().clone();
    match stall {
        Stall::Presentation | Stall::InFlight => assert!(versions.is_empty()),
        Stall::Never if replay_status == 401 => assert_eq!(versions, ["initial", "fresh"]),
        _ => assert_eq!(versions, ["initial"]),
    }
    result.map_err(|error| JiraWrite::new(json!({"issueId":"10042"})).failed(error))
}

#[tokio::test]
async fn credential_wait_and_replay_expiry_are_distinct_from_in_flight_expiry() {
    for (stall, reason) in [
        (Stall::Presentation, ReasonCode::OperationFailed),
        (Stall::Rejection, ReasonCode::CredentialInvalid),
        (Stall::Recovery, ReasonCode::CredentialInvalid),
        (Stall::ReplayPresentation, ReasonCode::CredentialInvalid),
        (Stall::InFlight, ReasonCode::UpstreamTimeout),
    ] {
        let error = delegated_write(stall, 201).await.unwrap_err();
        assert_eq!(error.reason_code(), reason);
        if stall == Stall::InFlight {
            assert_eq!(error.result.unwrap()["mutationStatus"], "unknown");
        } else {
            assert!(error.result.is_none());
        }
    }
}

#[tokio::test]
async fn one_replay_after_a_delegated_401_only() {
    assert_eq!(
        delegated_write(Stall::Never, 201).await.unwrap().status,
        201
    );
    let rejected = delegated_write(Stall::Never, 401).await.unwrap_err();
    assert_eq!(rejected.reason_code(), ReasonCode::CredentialInvalid);
    assert!(rejected.result.is_none());
}

#[tokio::test]
async fn connection_refused_before_post_is_proven_not_applied() {
    // Keep the port reserved without listening so no other task can accept it.
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let base = Url::parse(&format!(
        "http://{}/rest/api/3/",
        socket.local_addr().unwrap()
    ))
    .unwrap();
    let mut config = crate::tests::jira_config();
    config.allowed_upstream_hosts = vec![format!("{base}**")];
    let backend = HttpJiraBackend::new_with_api_base(config, ProviderLimits::default(), base);
    let credential =
        AtlassianCredential::from_static(basic_credential("person@example.test", "token"));
    let fields = json!({"timeSpentSeconds":1553,"started":"2026-12-14T14:30:00.010+0000"});
    let failure = backend
        .change_worklog(
            "10042",
            JiraWorklogChange::Add(&fields),
            "leave",
            &credential,
            Deadline::now() + Duration::from_secs(5),
        )
        .await
        .expect_err("no listener");
    let error = JiraWrite::new(json!({"issueId":"10042"})).failed(failure);
    assert_eq!(error.reason_code(), ReasonCode::UpstreamConnectionFailed);
    let result = error.result.unwrap();
    assert_eq!(result["mutationStatus"], "not_applied");
    assert_eq!(result["retrySafe"], true);
}

use super::*;
use crate::host::{HostPort, OutboundTransfer, TransferAuthority, port_failure};
use std::sync::atomic::AtomicBool;
use tokio_util::sync::CancellationToken;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

#[derive(Default)]
struct Authority {
    started: AtomicU32,
    presented: std::sync::Mutex<Vec<Option<String>>>,
    refuse_first: AtomicBool,
    no_more_frames: AtomicBool,
    interrupt: CancellationToken,
}

struct Attempt {
    authority: Arc<Authority>,
    sequence: u32,
}

struct Factory(Arc<Authority>);

#[async_trait]
impl TransferAuthority for Factory {
    async fn start(
        &self,
        version: Option<&str>,
    ) -> Result<Arc<dyn OutboundTransfer>, ProviderError> {
        self.0
            .presented
            .lock()
            .unwrap()
            .push(version.map(str::to_owned));
        Ok(Arc::new(Attempt {
            sequence: self.0.started.fetch_add(1, Ordering::SeqCst),
            authority: self.0.clone(),
        }))
    }
}

#[async_trait]
impl OutboundTransfer for Attempt {
    fn check_dispatch(&self) -> Result<(), ProviderError> {
        if self.sequence > 0 || self.authority.refuse_first.load(Ordering::Acquire) {
            return Err(port_failure(
                HostPort::ManagedTransfer,
                ProviderError::error(ReasonCode::ManagedStoreUnavailable, "no owner"),
            ));
        }
        Ok(())
    }

    fn can_continue(&self) -> bool {
        !self.authority.no_more_frames.load(Ordering::Acquire)
    }

    async fn interrupted(&self) {
        self.authority.interrupt.cancelled().await
    }
}

fn client(server: &MockServer) -> (UpstreamClient, Arc<Authority>) {
    let mut client = UpstreamClient::build(
        UpstreamClientSpec::new(
            "test",
            "example",
            &Url::parse(&server.uri()).unwrap(),
            EgressDeclaration::Ordinary(None),
            &[format!("{}/**", server.uri())],
            ClientProfile::SingleAttempt,
        ),
        &crate::test_support::TestHost::default(),
    )
    .unwrap();
    let authority = Arc::new(Authority::default());
    client.authority = Some(Arc::new(Factory(authority.clone())));
    (client, authority)
}

fn refused(error: UpstreamError) {
    let UpstreamError::Authorization(failure) = error else {
        panic!("missing host refusal")
    };
    assert_eq!(
        failure.reason_code().host_port(),
        Some(HostPort::ManagedTransfer)
    );
    assert_eq!(
        failure.reason_code().standard(),
        Some(ReasonCode::ManagedStoreUnavailable)
    );
}

#[tokio::test]
async fn transfer_binds_the_presented_access_version_and_refuses_ambiguous_versions() {
    let server = MockServer::start().await;
    let (client, authority) = client(&server);
    let access = |version: &str| {
        crate::DelegatedAccess::new("private", "target", "audience", version, i64::MAX)
    };
    let first = access("selected").authorization();
    let second = access("replacement")
        .authorization_as(&crate::host::token_as_basic("oauth2"))
        .unwrap();
    let _ = client
        .authorize_dispatch(UpstreamCall::new("read").with_authorization(&first))
        .await
        .unwrap();
    // This authority refuses a second attempt. It must still see the new version.
    refused(
        client
            .authorize_dispatch(UpstreamCall::new("retry").with_authorization(&second))
            .await
            .err()
            .expect("second attempt refused"),
    );
    let ambiguous = [first, second];
    let result = client
        .authorize_dispatch(UpstreamCall::new("read").with_authorizations(&ambiguous))
        .await;
    assert!(matches!(result, Err(UpstreamError::NotSent { .. })));
    assert_eq!(
        *authority.presented.lock().unwrap(),
        [Some("selected".into()), Some("replacement".into())]
    );
}

#[tokio::test]
async fn refusal_preserves_send_budget_and_never_reaches_server() {
    let server = MockServer::start().await;
    let (client, authority) = client(&server);
    authority.refuse_first.store(true, Ordering::Release);
    let budget = UpstreamRequestBudget::new(1);
    refused(
        client
            .send(
                client
                    .request(Method::POST, client.base().clone())
                    .body("object"),
                UpstreamCall::new("write").with_request_budget(&budget),
            )
            .await
            .unwrap_err(),
    );
    assert_eq!(budget.remaining_requests(), 1);
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn each_redirect_needs_a_separate_transfer() {
    let server = MockServer::start().await;
    let (client, authority) = client(&server);
    Mock::given(path("/"))
        .respond_with(ResponseTemplate::new(302).insert_header("Location", "/next"))
        .expect(1)
        .mount(&server)
        .await;
    refused(
        client
            .get_following_redirects(
                client.base().clone(),
                RedirectRules::new(2, Duration::from_secs(2)),
                "read",
            )
            .await
            .unwrap_err(),
    );
    assert_eq!(authority.started.load(Ordering::Acquire), 2);
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn response_keeps_url_headers_and_transfer_until_last_frame() {
    for interrupt in [false, true] {
        let server = MockServer::start().await;
        let (client, authority) = client(&server);
        Mock::given(method("POST"))
            .and(wiremock::matchers::body_string("body"))
            .respond_with(
                ResponseTemplate::new(201)
                    .insert_header("x-transfer", "keep")
                    .set_body_string("saved"),
            )
            .expect(1)
            .mount(&server)
            .await;
        let url = client.base().join("create").unwrap();
        let response = client
            .send(
                client.request(Method::POST, url.clone()).body("body"),
                UpstreamCall::new("create"),
            )
            .await
            .unwrap();
        assert_eq!(response.url(), &url);
        assert_eq!(response.status(), 201);
        assert_eq!(response.headers()["x-transfer"], "keep");
        assert_eq!(response.content_length(), Some(5));
        // No wake-up. Even after a process pause, check the synchronous
        // cutoff when polling data already buffered by the transport.
        authority.no_more_frames.store(interrupt, Ordering::Release);
        if interrupt {
            assert!(response.bytes().await.is_err());
        } else {
            assert_eq!(response.bytes().await.unwrap(), "saved");
        }
    }
}

#[tokio::test]
async fn interrupt_after_dispatch_is_uncertain_and_never_replayed() {
    let server = MockServer::start().await;
    let (client, authority) = client(&server);
    let started = Arc::new(tokio::sync::Notify::new());
    let arrived = started.clone();
    Mock::given(method("POST"))
        .respond_with(move |_: &wiremock::Request| {
            arrived.notify_one();
            ResponseTemplate::new(200).set_delay(Duration::from_secs(30))
        })
        .expect(1)
        .mount(&server)
        .await;
    let request = client.send(
        client
            .request(Method::POST, client.base().clone())
            .body("body"),
        UpstreamCall::new("write"),
    );
    let (result, ()) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(request, async {
            started.notified().await;
            authority.interrupt.cancel();
        })
    })
    .await
    .unwrap();
    assert!(matches!(result, Err(UpstreamError::Transport(_))));
    assert_eq!(authority.started.load(Ordering::Acquire), 1);
}

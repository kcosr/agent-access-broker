use super::*;
use crate::ingress::guards::IngressGuards;
use crate::owner_drain::OwnerDrain;
use agent_access_core::postgresql::test_support::ManagedFixture;
use futures_util::{Stream, poll};
use http_body_util::BodyExt;
use std::{convert::Infallible, time::Duration};
use tokio::sync::oneshot;

struct Stalled {
    delivered: bool,
    dropped: Option<oneshot::Sender<(u64, bool)>>,
}

impl Stream for Stalled {
    type Item = Result<Bytes, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let captured = Permit::current().expect("stream polls inherit request admission");
        assert!(!captured.can_dispatch(), "the queued permit was revoked");
        if self.delivered {
            Poll::Pending
        } else {
            self.delivered = true;
            Poll::Ready(Some(Ok(Bytes::from_static(b"confirmed"))))
        }
    }
}

impl Drop for Stalled {
    fn drop(&mut self) {
        if let Some(done) = self.dropped.take()
            && let Some(permit) = Permit::current()
        {
            let _ = done.send((permit.generation(), permit.can_dispatch()));
        }
    }
}

fn managed_document(
    permit: Permit,
    requests: &Arc<OwnerDrain>,
    guards: &Arc<IngressGuards>,
    body: Body,
    length: usize,
    idle: Duration,
) -> Body {
    let transfer = permit.start_transfer().unwrap();
    ServingBody::new(body, permit, transfer, requests.register(), false).into_body(Some(
        DiscoveryDelivery {
            length,
            transport: guards.try_global_concurrency(1).unwrap(),
            idle,
        },
    ))
}

#[tokio::test]
async fn managed_discovery_drain_reclaims_the_original_scope_without_polling() {
    let fixture = ManagedFixture::new().await;
    let store = fixture.store();
    let term = store.term();
    let guards = Arc::new(IngressGuards::new());
    let requests = Arc::new(OwnerDrain::default());
    let permit = term.admit().unwrap();
    let generation = permit.generation();
    let (dropped, done) = oneshot::channel();
    tokio::time::pause();
    let mut body = managed_document(
        permit,
        &requests,
        &guards,
        Body::from_stream(Stalled {
            delivered: false,
            dropped: Some(dropped),
        }),
        12,
        Duration::from_secs(2),
    );
    requests.begin_shutdown();
    term.withdraw();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(requests.count(), 1);
    assert_eq!(term.outstanding(), 1);
    assert_eq!(guards.global_in_flight_requests(), 1);
    assert_eq!(requests.drain(Duration::from_secs(3)).await, 0);
    assert_eq!(term.outstanding(), 0);
    assert_eq!(guards.global_in_flight_requests(), 0);
    assert_eq!(done.await.unwrap(), (generation, false));
    let error = body.frame().await.unwrap().unwrap_err();
    assert!(error.to_string().contains("discovery response stalled"));
    assert!(body.frame().await.is_none());
    tokio::time::resume();
}

#[tokio::test]
async fn managed_discovery_final_byte_releases_the_transfer_during_grace() {
    let fixture = ManagedFixture::new().await;
    let store = fixture.store();
    let term = store.term();
    let guards = Arc::new(IngressGuards::new());
    let requests = Arc::new(OwnerDrain::default());
    let permit = term.admit().unwrap();
    let generation = permit.generation();
    let (dropped, done) = oneshot::channel();
    let mut body = managed_document(
        permit,
        &requests,
        &guards,
        Body::from_stream(Stalled {
            delivered: false,
            dropped: Some(dropped),
        }),
        b"confirmed".len(),
        Duration::from_secs(30),
    );
    term.reconfirm();
    let frame = body.frame().await.unwrap().unwrap().into_data().unwrap();
    assert!(body.is_end_stream());
    assert_eq!(requests.count(), 0);
    assert_eq!(term.outstanding(), 0);
    assert_eq!(guards.global_in_flight_requests(), 0);
    assert_eq!(done.await.unwrap(), (generation, false));
    assert_eq!(frame, "confirmed");
    assert!(body.frame().await.is_none());
}

#[tokio::test]
async fn managed_discovery_lost_term_interrupts_unpolled_and_final_frames() {
    let fixture = ManagedFixture::new().await;
    let store = fixture.store();
    let term = store.term();
    let guards = Arc::new(IngressGuards::new());
    let requests = Arc::new(OwnerDrain::default());
    let (dropped, done) = oneshot::channel();
    let permit = term.admit().unwrap();
    let generation = permit.generation();
    let mut stalled = managed_document(
        permit,
        &requests,
        &guards,
        Body::from_stream(Stalled {
            delivered: false,
            dropped: Some(dropped),
        }),
        12,
        Duration::from_secs(120),
    );
    let second = Arc::new(IngressGuards::new());
    let final_frame = futures_util::stream::once(async {
        // Lose authority between the two normal ServingBody checks.
        Permit::current().unwrap().term().poison();
        Ok::<_, Infallible>(Bytes::from_static(b"[]"))
    });
    let mut body = managed_document(
        term.admit().unwrap(),
        &requests,
        &second,
        Body::from_stream(final_frame),
        2,
        Duration::from_secs(120),
    );
    assert_eq!(term.outstanding(), 2);
    assert_eq!(requests.count(), 2);
    tokio::task::yield_now().await;
    let error = body.frame().await.unwrap().unwrap_err();
    assert!(error.to_string().contains("managed response interrupted"));
    assert_eq!(second.global_in_flight_requests(), 0);
    requests.begin_shutdown();
    assert_eq!(requests.drain(Duration::from_secs(2)).await, 0);
    assert_eq!(guards.global_in_flight_requests(), 0);
    assert_eq!(term.outstanding(), 0);
    assert_eq!(done.await.unwrap(), (generation, false));
    let error = stalled.frame().await.unwrap().unwrap_err();
    assert!(error.to_string().contains("managed response interrupted"));
    assert!(stalled.frame().await.is_none());
}

#[tokio::test]
async fn a_stalled_body_keeps_its_original_scope_until_term_cutoff_or_client_drop() {
    for cancel in [false, true] {
        let fixture = ManagedFixture::new().await;
        let store = fixture.store();
        let term = store.term();
        let requests = Arc::new(crate::owner_drain::OwnerDrain::default());
        let permit = term.admit().unwrap();
        let generation = permit.generation();
        let transfer = permit.start_transfer().unwrap();
        let (dropped, done) = oneshot::channel();
        let mut response = ServingBody::new(
            Body::from_stream(Stalled {
                delivered: false,
                dropped: Some(dropped),
            }),
            permit,
            transfer,
            requests.register(),
            false,
        );
        term.reconfirm();
        // A live transfer may still emit a completed result under its
        // original identity. It cannot dispatch another effect.
        assert_eq!(
            response
                .frame()
                .await
                .unwrap()
                .unwrap()
                .into_data()
                .unwrap(),
            "confirmed"
        );
        assert_eq!(requests.count(), 1);
        assert!(poll!(response.frame()).is_pending());
        if cancel {
            drop(response);
        } else {
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(31)).await;
            assert!(response.frame().await.unwrap().is_err());
            assert!(response.frame().await.is_none());
            tokio::time::resume();
        }
        assert_eq!(done.await.unwrap(), (generation, false));
        assert_eq!(requests.count(), 0);
    }
}

#[tokio::test]
async fn only_a_completed_non_secret_invocation_can_finish_after_cutoff() {
    let fixture = ManagedFixture::new().await;
    let store = fixture.store();
    let term = store.term();
    let requests = Arc::new(crate::owner_drain::OwnerDrain::default());
    let permit = term.admit().unwrap();
    let mut replies = Vec::new();
    for (mark, cookie) in [(true, false), (false, false), (true, true)] {
        let mut response = Json(json!({"result":"already complete"})).into_response();
        if mark {
            response
                .extensions_mut()
                .insert(crate::handlers::data::CompletedInvocation);
        }
        if cookie {
            response
                .headers_mut()
                .insert("set-cookie", "example=sample".parse().unwrap());
        }
        let allowed = completed_invocation(&mut response);
        replies.push(ServingBody::new(
            response.into_body(),
            permit.clone(),
            permit.start_transfer().unwrap(),
            requests.register(),
            allowed,
        ));
    }
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(31)).await;
    assert!(!term.serving());
    let bytes = replies[0]
        .frame()
        .await
        .unwrap()
        .unwrap()
        .into_data()
        .unwrap();
    assert_eq!(bytes, r#"{"result":"already complete"}"#);
    assert!(replies[1].frame().await.unwrap().is_err());
    assert!(replies[2].frame().await.unwrap().is_err());
    tokio::time::resume();
}

#[tokio::test]
async fn only_before_routing_is_this_attempt_known_safe_to_repeat() {
    for (dispatch, expected, safe) in [
        (Dispatch::BeforeRouting, "not_dispatched", true),
        (Dispatch::Interrupted, "unknown", false),
    ] {
        for format in [FailureFormat::Gateway, FailureFormat::Readiness] {
            let response = format.unavailable(dispatch);
            assert_eq!(
                response.headers().contains_key("retry-after"),
                safe && matches!(format, FailureFormat::Gateway),
            );
        }
        for (path, format) in [
            ("/v1/invoke/fake/echo", FailureFormat::Json),
            ("/mcp", FailureFormat::Mcp),
            ("/v1/applications/token", FailureFormat::Json),
            ("/v1/applications/revoke", FailureFormat::Json),
            ("/v1/applications/introspect", FailureFormat::Json),
        ] {
            let app = Router::new()
                .fallback(move || async move { format.unavailable(dispatch) })
                .layer(axum::middleware::from_fn(
                    crate::handlers::applications::protocol_error_contract,
                ));
            let response = app
                .oneshot(Request::post(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(response.headers()["cache-control"], "no-store");
            assert_eq!(
                response
                    .headers()
                    .get("retry-after")
                    .map(|value| value.as_bytes()),
                safe.then_some(b"1".as_slice()),
            );
            let bytes = axum::body::to_bytes(response.into_body(), 1024)
                .await
                .unwrap();
            let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            if path.starts_with("/v1/applications") {
                assert_eq!(body, json!({"error":"temporarily_unavailable"}));
            } else {
                let fields = body.get("result").unwrap_or(&body);
                assert_eq!(fields["executionState"], expected);
                assert_eq!(fields["retrySafe"], safe);
            }
        }
    }
}

#[tokio::test]
async fn early_refusals_signal_close_only_for_unread_http1_uploads() {
    for (path, format) in [
        ("/v1/invoke/fake/echo", FailureFormat::Json),
        ("/mcp", FailureFormat::Mcp),
        ("/git-receive-pack", FailureFormat::Gateway),
        ("/v1/applications/token", FailureFormat::Json),
        ("/v1/applications/revoke", FailureFormat::Json),
        ("/v1/applications/introspect", FailureFormat::Json),
    ] {
        let app = Router::new()
            .fallback(move |request: Request| async move { format.refused(&request) })
            .layer(axum::middleware::from_fn(
                crate::handlers::applications::protocol_error_contract,
            ));
        let upload =
            futures_util::stream::poll_fn(|_| -> Poll<Option<Result<Bytes, Infallible>>> {
                panic!("refusal must not poll the request body")
            });
        for (version, body, close) in [
            (Version::HTTP_10, Body::from("payload"), true),
            (Version::HTTP_11, Body::from("payload"), true),
            (Version::HTTP_11, Body::from_stream(upload), true),
            (Version::HTTP_11, Body::empty(), false),
            (Version::HTTP_2, Body::from("payload"), false),
        ] {
            let request = Request::post(path).version(version).body(body).unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(response.headers()[header::RETRY_AFTER], "1");
            assert_eq!(
                response.headers().get(header::CONNECTION),
                close.then_some(&HeaderValue::from_static("close")),
                "{version:?} {path}",
            );
        }
    }
}

#[tokio::test]
async fn http1_keep_alive_cannot_override_a_refusal_before_the_upload_arrives() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_util::sync::CancellationToken;

    let app = Router::new()
        .fallback(|request: Request| async move { FailureFormat::Json.refused(&request) })
        .layer(axum::middleware::from_fn(
            crate::handlers::applications::protocol_error_contract,
        ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let stop = CancellationToken::new();
    let server = crate::http_server::serve_http(
        listener,
        app,
        stop.cancelled(),
        CancellationToken::new(),
        None,
        "public",
    );
    let client = async {
        for version in ["1.0", "1.1"] {
            for path in ["/v1/invoke/fake/echo", "/v1/applications/token"] {
                let mut stream = TcpStream::connect(address).await.unwrap();
                let request = format!(
                    "POST {path} HTTP/{version}\r\nHost: localhost\r\nConnection: keep-alive\r\nContent-Length: 100\r\n\r\n"
                );
                stream.write_all(request.as_bytes()).await.unwrap();
                // Withhold every body byte and wait for the server's EOF.
                let mut response = String::new();
                stream.read_to_string(&mut response).await.unwrap();
                let (head, body) = response.split_once("\r\n\r\n").unwrap();
                assert!(head.starts_with(&format!("HTTP/{version} 503 ")), "{head}");
                assert!(
                    head.lines()
                        .any(|line| line.eq_ignore_ascii_case("connection: close")),
                    "{head}"
                );
                assert!(!head.to_ascii_lowercase().contains("keep-alive"));
                let value: serde_json::Value = serde_json::from_str(body).unwrap();
                if path.ends_with("/token") {
                    assert_eq!(value, json!({"error": "temporarily_unavailable"}));
                } else {
                    assert_eq!(value["result"]["executionState"], "not_dispatched");
                }
            }
        }
        stop.cancel();
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(server, client)
    })
    .await
    .expect("the server must close without waiting for a request body");
}

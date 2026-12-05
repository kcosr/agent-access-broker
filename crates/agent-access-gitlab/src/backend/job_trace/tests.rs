use super::*;
use agent_access_provider::test_support::bearer_credential;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const TRACE_PATH: &str = "/api/v4/projects/42/jobs/1234/trace";

fn backend(base: &str, limits: ProviderLimits) -> HttpGitlabBackend {
    let config = GitlabProviderConfig {
        api_base_url: format!("{base}/api/v4"),
        web_base_url: base.to_string(),
        allowed_upstream_hosts: vec![format!("{base}/api/v4/**")],
        egress_proxy: None,
        provisioning: Default::default(),
        attachments: Default::default(),
        webhooks: Default::default(),
        content: Default::default(),
        search: Default::default(),
    };
    HttpGitlabBackend::for_tests(config, limits).unwrap()
}

fn request(scan_bytes: u64) -> GitlabJobTraceReadRequest {
    GitlabJobTraceReadRequest {
        job_id: 1234,
        max_bytes: 1024,
        max_scan_bytes: scan_bytes,
        deadline: tokio::time::Instant::now() + Duration::from_secs(4),
    }
}

async fn trace(
    backend: &HttpGitlabBackend,
    request: GitlabJobTraceReadRequest,
) -> Result<GitlabBackendResponse<GitlabJobTraceTail>, GitlabJobTraceReadError> {
    let credential = GitlabCredential::from_static(bearer_credential("execution-token"));
    backend.job_trace_read(42, request, &credential).await
}

#[test]
fn decoded_tail_preserves_source_offsets_through_invalid_and_fragmented_utf8() {
    let body = b"some prefix\xf0\x9f\x92\xa9\xe2!\xff\xf0\x9f";
    // Each split, including within the malformed and incomplete sequences,
    // must yield the same text and the same source range.
    for split in 0..=body.len() {
        let mut buffer = TextTail::new(9);
        buffer.consume(&body[..split]);
        buffer.consume(&body[split..]);
        let tail = buffer.finish(body.len() as u64);
        assert_eq!(tail.text, "\u{fffd}!\u{fffd}");
        assert_eq!(tail.source_start, 15);
        assert_eq!(tail.source_end, 18);
        assert_eq!(tail.scanned_bytes, 20);
        assert_eq!(tail.pending_utf8_bytes, 2);
    }
}

#[tokio::test]
async fn bounded_trace_requests_plain_identity_and_returns_the_tail_at_the_exact_cap() {
    let server = MockServer::start().await;
    let mut body = vec![b'x'; 2048];
    body.extend_from_slice("終\n".as_bytes());
    let size = body.len() as u64;
    Mock::given(method("GET"))
        .and(path(TRACE_PATH))
        .and(header("authorization", "Bearer execution-token"))
        .and(header("accept", "text/plain"))
        .and(header("accept-encoding", "identity"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(body, "text/plain; charset=utf-8"))
        .expect(2)
        .mount(&server)
        .await;
    let backend = &backend(&server.uri(), ProviderLimits::default());
    let response = trace(backend, request(size)).await.unwrap();
    assert_eq!(response.status, 200);
    let tail = response.value;
    assert_eq!(tail.text, format!("{}終\n", "x".repeat(1020)));
    assert_eq!(tail.scanned_bytes, size);
    assert_eq!(tail.source_start, size - 1024);
    assert_eq!(tail.source_end, size);
    assert_eq!(tail.pending_utf8_bytes, 0);
    assert!(matches!(
        trace(backend, request(size - 1)).await,
        Err(GitlabJobTraceReadError {
            error,
            upstream: Some((200, _)),
        }) if matches!(*error, GitlabBackendError::JobTraceScanExceeded {
            scanned_bytes: 0, max_scan_bytes
        } if max_scan_bytes == size - 1)
    ));
}

#[tokio::test]
async fn ambiguous_or_partial_responses_cannot_return_trace_text() {
    for (status, extra) in [
        (200, "Content-Type: text/html\r\n"),
        (200, ""),
        (
            200,
            "Content-Type: text/plain\r\nContent-Type: text/plain\r\n",
        ),
        (
            200,
            "Content-Type: text/plain\r\nContent-Encoding: gzip\r\n",
        ),
        (
            200,
            "Content-Type: text/plain\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n",
        ),
        (
            200,
            "Content-Type: text/plain\r\nContent-Range: bytes 0-2/6\r\n",
        ),
        (206, "Content-Type: text/plain\r\n"),
        (302, "Location: https://example.com/another-trace\r\n"),
        (404, "Content-Type: text/plain\r\n"),
        (429, "Content-Type: text/plain\r\nRetry-After: 2\r\n"),
    ] {
        let bytes = format!(
            "HTTP/1.1 {status} Status\r\nConnection: close\r\nContent-Length: 5\r\n{extra}\r\nvalue",
        );
        let result = raw_trace(bytes.as_bytes(), 1024).await;
        let failure = result.err().expect("invalid trace response was accepted");
        assert_eq!(failure.upstream.map(|(status, _)| status), Some(status));
        let error = *failure.error;
        match status {
            302 => assert_eq!(error, GitlabBackendError::HttpStatus(302)),
            404 => assert_eq!(error, GitlabBackendError::NotFound),
            429 => assert!(matches!(error, GitlabBackendError::RateLimited(Some(_)))),
            _ => assert!(matches!(error, GitlabBackendError::Protocol(_))),
        }
        assert!(!error.to_string().contains("value"));
    }
}

#[tokio::test]
async fn unknown_length_needs_eof_below_the_scan_cap() {
    let response = concat!(
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: text/plain\r\n",
        "Transfer-Encoding: chunked\r\n\r\n3\r\nlog\r\n0\r\n\r\n",
    )
    .as_bytes();
    let tail = raw_trace(response, 4).await.unwrap().value;
    assert_eq!(tail.text, "log");
    assert_eq!(tail.source_start, 0);
    assert_eq!(tail.source_end, 3);
    for cap in [2, 3] {
        assert!(matches!(
            raw_trace(response, cap).await,
            Err(GitlabJobTraceReadError {
                error,
                upstream: Some((200, _)),
            }) if matches!(*error, GitlabBackendError::JobTraceScanExceeded {
                scanned_bytes, max_scan_bytes
            } if scanned_bytes == cap && max_scan_bytes == cap)
        ));
    }
}

#[tokio::test]
async fn close_delimited_trace_cannot_prove_its_end() {
    for version in ["HTTP/1.0", "HTTP/1.1"] {
        let response = format!(
            "{version} 200 OK\r\nConnection: close\r\nContent-Type: text/plain\r\n\r\ntrace prefix",
        );
        let failure = raw_trace(response.as_bytes(), 1024)
            .await
            .err()
            .expect("a close-delimited trace returned a tail");
        assert_eq!(failure.upstream.map(|(status, _)| status), Some(200));
        assert!(matches!(*failure.error, GitlabBackendError::Protocol(_)));
        assert!(!failure.error.to_string().contains("trace prefix"));
    }
}

#[tokio::test]
async fn empty_trace_is_complete_but_incomplete_framing_returns_no_tail() {
    let empty = concat!(
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: text/plain\r\n",
        "Content-Length: 0\r\n\r\n",
    )
    .as_bytes();
    let tail = raw_trace(empty, 10).await.unwrap().value;
    assert!(tail.text.is_empty());
    assert_eq!(
        (tail.source_start, tail.source_end, tail.scanned_bytes),
        (0, 0, 0)
    );
    let short = concat!(
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: text/plain\r\n",
        "Content-Length: 4\r\n\r\nlog",
    )
    .as_bytes();
    assert!(matches!(
        raw_trace(short, 10).await,
        Err(GitlabJobTraceReadError {
            error,
            upstream: Some((200, _)),
        }) if matches!(*error, GitlabBackendError::Transport(_))
    ));
}

#[tokio::test]
async fn elapsed_header_and_body_deadlines_and_idle_timeout_read_no_tail() {
    for (send_headers, idle, total) in [(false, 2000, 200), (true, 120, 2000), (true, 2000, 300)] {
        let (listener, address) = listener().await;
        let task = tokio::spawn(async move {
            let mut socket = accept_trace(listener).await;
            if send_headers {
                socket.write_all(PARTIAL_TRACE).await.unwrap();
            }
            // Keep the connection open until the reader abandons it.
            let mut unused = [0];
            let _ = socket.read(&mut unused).await;
        });
        let backend = &backend(
            &address,
            ProviderLimits::default().with_streaming_idle_timeout_ms(idle),
        );
        let mut request = request(64);
        request.deadline = tokio::time::Instant::now() + Duration::from_millis(total);
        let failure = trace(backend, request)
            .await
            .err()
            .expect("stalled upstream returned a trace");
        assert_eq!(
            *failure.error,
            GitlabBackendError::Timeout,
            "headers={send_headers}, idle={idle}, deadline={total}",
        );
        assert_eq!(
            failure.upstream.map(|(status, _)| status),
            send_headers.then_some(200),
        );
        wait_for_disconnect(task).await;
    }
}

#[tokio::test]
async fn aborting_a_trace_read_drops_its_incomplete_response() {
    let (listener, address) = listener().await;
    let (sent, received) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let mut socket = accept_trace(listener).await;
        socket.write_all(PARTIAL_TRACE).await.unwrap();
        sent.send(()).unwrap();
        let mut unused = [0];
        let _ = socket.read(&mut unused).await;
    });
    let client = tokio::spawn(async move {
        trace(&backend(&address, ProviderLimits::default()), request(64)).await
    });
    received.await.unwrap();
    client.abort();
    assert!(
        client
            .await
            .err()
            .expect("trace task was not aborted")
            .is_cancelled()
    );
    wait_for_disconnect(server).await;
}

const PARTIAL_TRACE: &[u8] = concat!(
    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: text/plain\r\n",
    "Transfer-Encoding: chunked\r\n\r\n1\r\nx\r\n",
)
.as_bytes();

async fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    (listener, address)
}

async fn accept_trace(listener: TcpListener) -> TcpStream {
    let (mut socket, _) = listener.accept().await.unwrap();
    let mut headers = Vec::new();
    let mut buffer = [0; 1024];
    while !headers.ends_with(b"\r\n\r\n") {
        let read = socket.read(&mut buffer).await.unwrap();
        assert_ne!(read, 0);
        headers.extend_from_slice(&buffer[..read]);
        assert!(headers.len() < 16 * 1024);
    }
    let headers = std::str::from_utf8(&headers).unwrap();
    assert_eq!(
        headers.lines().next().unwrap(),
        format!("GET {TRACE_PATH} HTTP/1.1")
    );
    socket
}

async fn raw_trace(
    response: &[u8],
    cap: u64,
) -> Result<GitlabBackendResponse<GitlabJobTraceTail>, GitlabJobTraceReadError> {
    let (listener, address) = listener().await;
    let response = response.to_owned();
    let server = tokio::spawn(async move {
        accept_trace(listener)
            .await
            .write_all(&response)
            .await
            .unwrap();
    });
    let backend = &backend(&address, ProviderLimits::default());
    let result = trace(backend, request(cap)).await;
    server.await.unwrap();
    result
}

async fn wait_for_disconnect(server: tokio::task::JoinHandle<()>) {
    tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .expect("the trace response was retained after cancellation or timeout")
        .unwrap();
}

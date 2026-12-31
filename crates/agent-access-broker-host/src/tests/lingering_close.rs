//! Uploads and Git pushes refused while their body is still unread: over real
//! connections, the client finishes sending and reads the denial within the
//! lingering bounds, lingering keeps the request's concurrency permits and
//! follows the server's shutdown, and refusals before admission still never
//! read the body.
use super::invocation_limits::{ALICE, BOB, assert_limited, limit, limit_fixture, set_fake_limit};
use super::*;
use crate::http_server::ConnectionTasks;
use crate::ingress::lingering_close::{LINGER_MAX_BYTES, LINGER_TIMEOUT};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::net::tcp::OwnedReadHalf;
use tokio_util::task::TaskTracker;

const BOUNDARY: &str = "lingering-close-boundary";
const STEP: Duration = Duration::from_secs(30);

/// The metadata part of a fake echo upload for `project`, then the headers
/// of its file part.
fn upload_prefix(project: &str) -> String {
    format!(
        "--{BOUNDARY}\r\n\
         Content-Disposition: form-data; name=\"request\"\r\n\
         Content-Type: application/json\r\n\r\n\
         {{\"inputs\":{{\"project\":\"{project}\",\"message\":\"hello\"}}}}\r\n\
         --{BOUNDARY}\r\n\
         Content-Disposition: form-data; name=\"file0\"; filename=\"large.bin\"\r\n\
         Content-Type: application/octet-stream\r\n\r\n"
    )
}

fn upload_suffix() -> String {
    format!("\r\n--{BOUNDARY}--\r\n")
}

/// The head of an HTTP/1.1 upload whose body is `file_bytes` of file data
/// between [`upload_prefix`] and [`upload_suffix`].
fn upload_head(request_id: &str, project: &str, file_bytes: usize) -> String {
    let length = upload_prefix(project).len() + file_bytes + upload_suffix().len();
    format!(
        "POST /v1/invoke/fake/echo HTTP/1.1\r\n\
         host: 127.0.0.1\r\n\
         content-type: multipart/form-data; boundary={BOUNDARY}\r\n\
         {REQUEST_ID_HEADER}: {request_id}\r\n\
         content-length: {length}\r\n\r\n"
    )
}

/// Reads one HTTP/1.1 response, framed by its length or chunked encoding.
async fn read_response(reader: &mut BufReader<OwnedReadHalf>) -> std::io::Result<(u16, Vec<u8>)> {
    read_response_with_reason(reader)
        .await
        .map(|(status, _, body)| (status, body))
}

/// Reads one HTTP/1.1 response and its reason code header, if any.
pub(super) async fn read_response_with_reason(
    reader: &mut BufReader<OwnedReadHalf>,
) -> std::io::Result<(u16, Option<String>, Vec<u8>)> {
    let head = read_response_head(reader).await?;
    let reason = head.header(&REASON_CODE_HEADER.to_ascii_lowercase());
    let body = read_response_body(reader, &head).await?;
    Ok((head.status, reason, body))
}

/// A response's status and lowercased header lines.
struct ResponseHead {
    status: u16,
    lines: Vec<String>,
}

impl ResponseHead {
    fn header(&self, name: &str) -> Option<String> {
        self.lines.iter().find_map(|line| {
            line.split_once(':')
                .filter(|(header, _)| *header == name)
                .map(|(_, value)| value.trim().to_owned())
        })
    }
}

async fn read_response_head(
    reader: &mut BufReader<OwnedReadHalf>,
) -> std::io::Result<ResponseHead> {
    let mut lines = Vec::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).await? == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        if line == "\r\n" {
            break;
        }
        lines.push(line.trim_end().to_ascii_lowercase());
    }
    let status = lines[0].split(' ').nth(1).unwrap().parse().unwrap();
    lines.remove(0);
    Ok(ResponseHead { status, lines })
}

/// Reads the body of the response `head` begins, framed by its length or
/// chunked encoding.
async fn read_response_body(
    reader: &mut BufReader<OwnedReadHalf>,
    head: &ResponseHead,
) -> std::io::Result<Vec<u8>> {
    let header = |name: &str| head.header(name);
    let mut body = Vec::new();
    if let Some(length) = header("content-length") {
        body.resize(length.parse().unwrap(), 0);
        reader.read_exact(&mut body).await?;
    } else {
        assert_eq!(header("transfer-encoding").as_deref(), Some("chunked"));
        loop {
            let mut size = String::new();
            reader.read_line(&mut size).await?;
            let size = usize::from_str_radix(size.trim_end(), 16).unwrap();
            let start = body.len();
            body.resize(start + size, 0);
            reader.read_exact(&mut body[start..]).await?;
            let mut end = [0; 2];
            reader.read_exact(&mut end).await?;
            if size == 0 {
                break;
            }
        }
    }
    Ok(body)
}

async fn connect(
    broker: &TestBroker,
) -> (BufReader<OwnedReadHalf>, tokio::net::tcp::OwnedWriteHalf) {
    connect_to(broker.running().public_addr()).await
}

pub(super) async fn connect_to(
    address: SocketAddr,
) -> (BufReader<OwnedReadHalf>, tokio::net::tcp::OwnedWriteHalf) {
    let stream = TcpStream::connect(address).await.unwrap();
    let (read, write) = stream.into_split();
    (BufReader::new(read), write)
}

fn denial_reason(body: &[u8]) -> Value {
    let value: Value = serde_json::from_slice(body).unwrap();
    assert_eq!(value["decision"], "deny", "{value}");
    value["reasonCode"].clone()
}

/// A client that sends its whole upload before reading, the hardest case:
/// without lingering, the Broker closes the connection after refusing the
/// metadata, and the unread remainder resets it.
#[tokio::test]
async fn a_refused_upload_is_read_to_its_end_so_the_client_gets_the_denial() {
    let broker = TestBroker::start_config(&fake_config("")).await;
    let (mut reader, mut writer) = connect(&broker).await;
    let file_bytes = 6 * 1024 * 1024;
    assert!((file_bytes as u64) < LINGER_MAX_BYTES);
    let mut request = upload_head("lingering-denied", "OTHER", file_bytes).into_bytes();
    request.extend_from_slice(upload_prefix("OTHER").as_bytes());
    request.resize(request.len() + file_bytes, b'x');
    request.extend_from_slice(upload_suffix().as_bytes());
    tokio::time::timeout(STEP, writer.write_all(&request))
        .await
        .unwrap()
        .expect("the Broker reads the refused upload to its end");
    let (status, body) = tokio::time::timeout(STEP, read_response(&mut reader))
        .await
        .unwrap()
        .expect("the client reads the denial");
    assert_eq!(status, 403);
    assert_eq!(denial_reason(&body), "service_action_denied");

    // The connection stays usable: nothing was left unread.
    writer
        .write_all(b"GET /v1/healthz HTTP/1.1\r\nhost: 127.0.0.1\r\n\r\n")
        .await
        .unwrap();
    let (status, _) = tokio::time::timeout(STEP, read_response(&mut reader))
        .await
        .unwrap()
        .expect("the refused upload's connection serves the next request");
    assert_eq!(status, 200);
}

/// A remainder over the lingering cap is not read: the Broker closes the
/// connection after the cap, long before the declared body ends, which is
/// beyond what socket buffers can absorb too.
#[tokio::test]
async fn lingering_after_a_refusal_reads_a_bounded_amount() {
    let broker = TestBroker::start_config(&fake_config("")).await;
    let (mut reader, mut writer) = connect(&broker).await;
    let file_bytes = 16 * LINGER_MAX_BYTES as usize;
    let chunk = vec![b'x'; 64 * 1024];
    writer
        .write_all(upload_head("lingering-bounded", "OTHER", file_bytes).as_bytes())
        .await
        .unwrap();
    writer
        .write_all(upload_prefix("OTHER").as_bytes())
        .await
        .unwrap();
    writer.write_all(&chunk).await.unwrap();
    let (status, body) = tokio::time::timeout(STEP, read_response(&mut reader))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status, 403);
    assert_eq!(denial_reason(&body), "service_action_denied");

    let mut sent = chunk.len();
    let refused = tokio::time::timeout(STEP, async {
        while sent < file_bytes {
            writer.write_all(&chunk).await?;
            sent += chunk.len();
        }
        Ok::<_, std::io::Error>(())
    })
    .await
    .expect("the Broker stops lingering within its time limit");
    assert!(
        refused.is_err(),
        "the Broker accepted the whole {file_bytes}-byte remainder"
    );
    assert!(sent < file_bytes, "{sent}");
}

/// An upload whose first frame holds the metadata for `project` and the
/// file part's headers. The test sends the rest through the returned sender,
/// after the response, as a client still uploading does. The counter records
/// the frames read, and the end of the body as one more.
fn streamed_upload(
    project: &str,
) -> (
    Body,
    tokio::sync::mpsc::UnboundedSender<Bytes>,
    Arc<AtomicUsize>,
) {
    streamed_body(Bytes::from(upload_prefix(project)))
}

/// A body whose first frame is `first`; the test sends the rest through the
/// returned sender. The counter records the frames read, and the end of the
/// body as one more.
fn streamed_body(
    first: Bytes,
) -> (
    Body,
    tokio::sync::mpsc::UnboundedSender<Bytes>,
    Arc<AtomicUsize>,
) {
    let (sender, receiver) = tokio::sync::mpsc::unbounded_channel();
    sender.send(first).unwrap();
    let read = Arc::new(AtomicUsize::new(0));
    let counter = read.clone();
    let body = Body::from_stream(stream::unfold(receiver, move |mut receiver| {
        let counter = counter.clone();
        async move {
            let frame = receiver.recv().await;
            counter.fetch_add(1, Ordering::SeqCst);
            frame.map(|frame| (Ok::<_, std::io::Error>(frame), receiver))
        }
    }));
    (body, sender, read)
}

/// Sends the rest of a [`streamed_upload`]: `frames` frames of file data and
/// the closing boundary, then its end. Returns how many reads that makes.
fn finish_upload(sender: tokio::sync::mpsc::UnboundedSender<Bytes>, frames: usize) -> usize {
    for _ in 0..frames {
        let _ = sender.send(Bytes::from(vec![b'x'; 1024]));
    }
    let _ = sender.send(Bytes::from(upload_suffix()));
    // The first frame, the file frames, the boundary and the end.
    frames + 3
}

fn upload_request(
    request_id: &str,
    token: &str,
    body: Body,
    tasks: &ConnectionTasks,
) -> Request<Body> {
    Request::builder()
        .method(Method::POST)
        .uri("/v1/invoke/fake/echo")
        .extension(ConnectInfo(
            "127.0.0.1:43200".parse::<SocketAddr>().unwrap(),
        ))
        .extension(tasks.clone())
        .header(REQUEST_ID_HEADER, request_id)
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .header(
            CONTENT_TYPE,
            format!("multipart/form-data; boundary={BOUNDARY}"),
        )
        .body(body)
        .unwrap()
}

async fn settle(tracker: &TaskTracker) {
    tracker.close();
    tokio::time::timeout(STEP, tracker.wait())
        .await
        .expect("lingering is bounded");
    tracker.reopen();
}

#[tokio::test]
async fn only_refusals_after_admission_read_the_rest_of_the_body() {
    let fixture = limit_fixture(|config| set_fake_limit(config, 1, "1m")).await;
    let tracker = TaskTracker::new();
    let tasks = ConnectionTasks::tracked_by(tracker.clone());

    // Refused by policy after admission, which counts against the limit:
    // the connection reads the rest of the body to its end.
    let (body, sender, read) = streamed_upload("OTHER");
    let response = fixture
        .app
        .clone()
        .oneshot(upload_request("lingering-admitted", ALICE, body, &tasks))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        response_json(response).await["reasonCode"],
        "service_action_denied"
    );
    let reads = finish_upload(sender, 64);
    settle(&tracker).await;
    assert_eq!(read.load(Ordering::SeqCst), reads);

    // Rate limited before admission: the body is never read.
    let (body, sender, read) = streamed_upload("TEST");
    let response = fixture
        .app
        .clone()
        .oneshot(upload_request("lingering-limited", ALICE, body, &tasks))
        .await
        .unwrap();
    assert_limited(response, 1).await;
    finish_upload(sender, 64);
    settle(&tracker).await;
    assert_eq!(read.load(Ordering::SeqCst), 0);
}

async fn assert_concurrency_limited(response: axum::response::Response) {
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        response_json(response).await["reasonCode"],
        "concurrency_limited"
    );
}

pub(super) async fn wait_until(mut done: impl FnMut() -> bool) {
    tokio::time::timeout(STEP, async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the condition holds in time");
}

#[tokio::test]
async fn lingering_keeps_the_request_permits_within_the_concurrency_limits() {
    let fixture = limit_fixture(|config| {
        config.limits.max_concurrent_requests = 2;
        config.limits.max_concurrent_requests_per_principal = 1;
    })
    .await;
    let guards = fixture.state.shared_ingress.clone();
    let tracker = TaskTracker::new();
    let tasks = ConnectionTasks::tracked_by(tracker.clone());
    let refuse = |request_id: &'static str, token: &'static str| {
        let (body, rest, _) = streamed_upload("OTHER");
        let response = fixture
            .app
            .clone()
            .oneshot(upload_request(request_id, token, body, &tasks));
        async move {
            let response = response.await.unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
            assert_eq!(
                response_json(response).await["reasonCode"],
                "service_action_denied"
            );
            rest
        }
    };

    // Alice's refused upload lingers for the rest of its body, holding her
    // only request slot.
    let alice_rest = refuse("permits-alice-refused", ALICE).await;
    assert_eq!(guards.principal_in_flight_requests("alice"), 1);
    assert_eq!(guards.global_in_flight_requests(), 1);
    assert_concurrency_limited(fixture.invoke("permits-alice-limited", ALICE).await).await;

    // Bob's lingers too, and together they fill the global capacity.
    let bob_rest = refuse("permits-bob-refused", BOB).await;
    assert_eq!(guards.global_in_flight_requests(), 2);
    assert_concurrency_limited(fixture.invoke("permits-bob-limited", BOB).await).await;

    // Alice's body finishes: her lingering ends and her next request runs.
    finish_upload(alice_rest, 4);
    wait_until(|| guards.principal_in_flight_requests("alice") == 0).await;
    assert_eq!(guards.global_in_flight_requests(), 1);
    assert_eq!(
        fixture
            .invoke("permits-alice-released", ALICE)
            .await
            .status(),
        StatusCode::OK
    );

    // Bob's never does: his lingering times out, then his request runs.
    settle(&tracker).await;
    assert_eq!(guards.global_in_flight_requests(), 0);
    assert_eq!(guards.principal_in_flight_requests("bob"), 0);
    assert_eq!(
        fixture.invoke("permits-bob-released", BOB).await.status(),
        StatusCode::OK
    );
    drop(bob_rest);
}

const SHUTDOWN_FILE_BYTES: usize = 1024 * 1024;

/// Starts a broker with `shutdown_timeout`, and on one connection an upload
/// refused after the first 64 KiB of its declared [`SHUTDOWN_FILE_BYTES`]
/// file, which then lingers. Returns the broker, its ingress guards and the
/// connection.
async fn lingering_broker(
    shutdown_timeout: Duration,
) -> (
    TestBroker,
    Arc<crate::ingress::guards::IngressGuards>,
    BufReader<OwnedReadHalf>,
    tokio::net::tcp::OwnedWriteHalf,
) {
    let broker = TestBroker::start_with(
        TestBroker::config_builder(&fake_config("")).shutdown_timeout(shutdown_timeout),
    )
    .await;
    let guards = broker.state().shared_ingress.clone();
    let (mut reader, mut writer) = connect(&broker).await;
    writer
        .write_all(upload_head("lingering-shutdown", "OTHER", SHUTDOWN_FILE_BYTES).as_bytes())
        .await
        .unwrap();
    writer
        .write_all(upload_prefix("OTHER").as_bytes())
        .await
        .unwrap();
    writer.write_all(&[b'x'; 64 * 1024]).await.unwrap();
    let (status, body) = tokio::time::timeout(STEP, read_response(&mut reader))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status, 403);
    assert_eq!(denial_reason(&body), "service_action_denied");
    // The discarding task holds the request's permits while it waits.
    assert_eq!(guards.global_in_flight_requests(), 1);
    assert_eq!(guards.principal_in_flight_requests("anonymous"), 1);
    (broker, guards, reader, writer)
}

#[tokio::test]
async fn graceful_shutdown_waits_for_a_lingering_body_to_finish() {
    let (broker, guards, mut reader, mut writer) = lingering_broker(STEP).await;
    let stopping = tokio::spawn(broker.stop());
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !stopping.is_finished(),
        "graceful shutdown waits for the lingering body"
    );
    assert_eq!(guards.global_in_flight_requests(), 1);

    // The rest arrives: discarding reads it to its end, and shutdown finishes
    // without being forced.
    let mut rest = vec![b'x'; SHUTDOWN_FILE_BYTES - 64 * 1024];
    rest.extend_from_slice(upload_suffix().as_bytes());
    writer
        .write_all(&rest)
        .await
        .expect("the stopping Broker still reads the lingering body");
    let report = tokio::time::timeout(STEP, stopping)
        .await
        .expect("shutdown finishes once the lingering body has")
        .unwrap();
    assert!(report.is_clean(), "{report:?}");
    assert_eq!(guards.global_in_flight_requests(), 0);
    assert_eq!(guards.principal_in_flight_requests("anonymous"), 0);
    // Nothing was left unread, so the connection closes in order.
    let mut tail = Vec::new();
    let closed = tokio::time::timeout(STEP, reader.read_to_end(&mut tail))
        .await
        .unwrap()
        .expect("the connection closes without a reset");
    assert_eq!(closed, 0, "{}", String::from_utf8_lossy(&tail));
}

#[tokio::test]
async fn forced_shutdown_cancels_a_lingering_body() {
    let (broker, guards, mut reader, _writer) = lingering_broker(Duration::from_millis(500)).await;
    let lingering = std::time::Instant::now();
    let report = tokio::time::timeout(LINGER_TIMEOUT, broker.stop())
        .await
        .expect("forced shutdown does not wait out the lingering timeout");
    assert!(report.was_forced(), "{report:?}");
    // The discarding task ended with its connection, before its own timeout,
    // and released the request's permits.
    assert!(lingering.elapsed() < LINGER_TIMEOUT);
    assert_eq!(guards.global_in_flight_requests(), 0);
    assert_eq!(guards.principal_in_flight_requests("anonymous"), 0);
    let mut tail = Vec::new();
    let closed = tokio::time::timeout(Duration::from_secs(1), reader.read_to_end(&mut tail))
        .await
        .expect("the connection is closed");
    if let Ok(read) = closed {
        assert_eq!(read, 0, "{}", String::from_utf8_lossy(&tail));
    }
}

const GIT_HOST: &str = "git.example.test";
const RECEIVE_PACK: &str = "/sip/service.git/git-receive-pack";

/// A gateway that may push `sip/service`, with room for large packs, that
/// refuses pushes to `refs/heads/protected`. Its upstream is not allowed, so
/// nothing is ever forwarded.
async fn push_gateway(configure: impl FnOnce(&mut BrokerConfig)) -> GatewayRouterFixture {
    test_gateway_router_with_config(true, &["repo.fetch", "repo.push"], |config| {
        let gateway = config.gateways.get_mut("gitlab_git").unwrap();
        gateway.request_body_max_bytes = Some(64 * 1024 * 1024);
        gateway.protocol_fields.get_mut("git").unwrap()["deny_ref_patterns"] =
            toml::Value::Array(vec![toml::Value::String("refs/heads/protected".into())]);
        configure(config);
    })
    .await
}

/// A push's command prefix creating `reference`, as Git sends it, and the
/// start of its pack.
fn push_prefix(reference: &str) -> Vec<u8> {
    let command = format!(
        "{} {} {reference}\0report-status side-band-64k",
        "0".repeat(40),
        "2".repeat(40)
    );
    let mut prefix = format!("{:04x}{command}", command.len() + 4).into_bytes();
    prefix.extend_from_slice(b"0000PACK");
    prefix
}

/// A whole HTTP/1.1 receive-pack POST to `reference`, with `headers` and a
/// pack of `pack_bytes`, in one request as Git sends a push that fits its
/// `http.postBuffer`.
pub(super) fn push_request_bytes(reference: &str, headers: &str, pack_bytes: usize) -> Vec<u8> {
    let mut body = push_prefix(reference);
    body.resize(body.len() + pack_bytes, b'x');
    let mut request = format!(
        "POST {RECEIVE_PACK} HTTP/1.1\r\n\
         host: {GIT_HOST}\r\n\
         content-type: application/x-git-receive-pack-request\r\n\
         {headers}content-length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    request.extend_from_slice(&body);
    request
}

fn gateway_basic(token: &str) -> String {
    format!(
        "authorization: Basic {}\r\n",
        BASE64.encode(format!("agent-access:{token}"))
    )
}

/// Git writes a push's whole body before it reads the answer. Refused at
/// any point after admission, before or after the command prefix is read,
/// the Broker reads the rest of the body without forwarding it, so the
/// client gets the refusal instead of a reset and its connection stays
/// usable.
#[tokio::test]
async fn a_refused_push_is_read_to_its_end_so_the_client_gets_the_refusal() {
    let fixture = push_gateway(|_| {}).await;
    let address = fixture._broker.running().gateway_addr().unwrap();
    let authorization = gateway_basic(&fixture.agent_token);
    let pack_bytes = 6 * 1024 * 1024;
    assert!((pack_bytes as u64) < LINGER_MAX_BYTES);
    for (case, reference, headers, status, reason) in [
        (
            "refused before the body is read",
            "refs/heads/feature",
            format!("{authorization}content-encoding: gzip\r\n"),
            400,
            "gateway_header_denied",
        ),
        (
            "refused after the command prefix",
            "refs/heads/protected",
            authorization.clone(),
            403,
            "git_ref_denied",
        ),
        (
            "failed before reaching the upstream",
            "refs/heads/feature",
            authorization.clone(),
            502,
            "gateway_upstream_denied",
        ),
    ] {
        let (mut reader, mut writer) = connect_to(address).await;
        let request = push_request_bytes(reference, &headers, pack_bytes);
        tokio::time::timeout(STEP, writer.write_all(&request))
            .await
            .unwrap()
            .unwrap_or_else(|error| panic!("{case}: the push was not read to its end: {error}"));
        let (got, got_reason, _) =
            tokio::time::timeout(STEP, read_response_with_reason(&mut reader))
                .await
                .unwrap()
                .unwrap_or_else(|error| panic!("{case}: no refusal: {error}"));
        assert_eq!(
            (got, got_reason.as_deref()),
            (status, Some(reason)),
            "{case}"
        );

        // Nothing was left unread: the connection serves the next request.
        writer
            .write_all(
                format!(
                    "GET /sip/service.git/info/refs?service=git-upload-pack HTTP/1.1\r\n\
                     host: {GIT_HOST}\r\n{authorization}\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let (next, next_reason, _) =
            tokio::time::timeout(STEP, read_response_with_reason(&mut reader))
                .await
                .unwrap()
                .unwrap_or_else(|error| panic!("{case}: the connection was closed: {error}"));
        assert_eq!(
            (next, next_reason.as_deref()),
            (502, Some("gateway_upstream_denied")),
            "{case}"
        );
    }
}

pub(super) fn push_request_through_router(
    request_id: &str,
    token: &str,
    body: Body,
    tasks: &ConnectionTasks,
) -> Request<Body> {
    Request::builder()
        .method(Method::POST)
        .uri(RECEIVE_PACK)
        .extension(ConnectInfo(
            "127.0.0.1:43201".parse::<SocketAddr>().unwrap(),
        ))
        .extension(tasks.clone())
        .header("Host", GIT_HOST)
        .header(REQUEST_ID_HEADER, request_id)
        .header(
            AUTHORIZATION,
            format!("Basic {}", BASE64.encode(format!("agent-access:{token}"))),
        )
        .header(CONTENT_TYPE, "application/x-git-receive-pack-request")
        .body(body)
        .unwrap()
}

/// Sends `frames` frames of pack data, then ends the body. Returns how many
/// reads the whole body makes: the prefix, the frames and the end.
fn finish_push(sender: tokio::sync::mpsc::UnboundedSender<Bytes>, frames: usize) -> usize {
    for _ in 0..frames {
        let _ = sender.send(Bytes::from(vec![b'x'; 1024]));
    }
    frames + 2
}

#[tokio::test]
async fn only_push_refusals_after_admission_read_the_rest_of_the_pack() {
    let fixture = push_gateway(|config| {
        config
            .limits
            .invocations
            .services
            .insert("gitlab_git".into(), limit(1, "1m"));
    })
    .await;
    let tracker = TaskTracker::new();
    let tasks = ConnectionTasks::tracked_by(tracker.clone());

    // Refused after admission, which spends the window: the connection reads
    // the rest of the pack to its end.
    let (body, sender, read) = streamed_body(Bytes::from(push_prefix("refs/heads/protected")));
    let response = fixture
        .app
        .clone()
        .oneshot(push_request_through_router(
            "lingering-push-refused",
            &fixture.agent_token,
            body,
            &tasks,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(response.headers()[REASON_CODE_HEADER], "git_ref_denied");
    let reads = finish_push(sender, 64);
    settle(&tracker).await;
    assert_eq!(read.load(Ordering::SeqCst), reads);

    // Rate limited before admission: the pack is never read.
    let (body, sender, read) = streamed_body(Bytes::from(push_prefix("refs/heads/feature")));
    let response = fixture
        .app
        .clone()
        .oneshot(push_request_through_router(
            "lingering-push-limited",
            &fixture.agent_token,
            body,
            &tasks,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(response.headers()[REASON_CODE_HEADER], "rate_limited");
    finish_push(sender, 64);
    settle(&tracker).await;
    assert_eq!(read.load(Ordering::SeqCst), 0);
}

/// The bytes of a pack POST's body the [`EarlyOrigin`] reads before it
/// refuses it.
const EARLY_READ: usize = 64 * 1024;

/// How an [`EarlyOrigin`] answers its one pack POST before the whole pack has
/// arrived.
#[derive(Clone, Copy)]
pub(super) enum EarlyAnswer {
    /// Reads at least [`EARLY_READ`] body bytes, answers 413 and then reads
    /// nothing more until told to close the connection.
    RefuseThenStall,
    /// Reads at least [`EARLY_READ`] body bytes, answers 413 and keeps reading
    /// whatever the Broker still forwards, until the upload ends or fails.
    RefuseThenRead,
    /// Sends 200 response headers at once, reads the whole chunked pack, then
    /// sends its report and ends the response.
    AcceptThenRead,
    /// Completes a zero-length or fixed-length 200 response at once, then
    /// continues reading the whole chunked pack.
    AcceptCompleteThenRead { with_report: bool },
    /// Reads at least [`EARLY_READ`] body bytes, completes an empty 200
    /// response, and then stops reading until told to close the connection.
    AcceptCompleteThenStall,
}

const EARLY_REPORT: &[u8] = b"unpack ok\n";

/// An HTTPS Git origin that answers one pack POST before the whole pack has
/// arrived, counting the body bytes it receives: raw for a refusal, decoded
/// for an accepted pack.
pub(super) struct EarlyOrigin {
    base_url: String,
    read: Arc<AtomicUsize>,
    ended: Arc<std::sync::atomic::AtomicBool>,
    close: std::sync::mpsc::Sender<()>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl EarlyOrigin {
    pub(super) fn start(answer: EarlyAnswer) -> Self {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
        use std::io::{BufRead, Read, Write};
        let fixture = |name: &str| {
            std::fs::read(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../agent-access-core/tests/fixtures/outbound-tls")
                    .join(name),
            )
            .unwrap()
        };
        let tls = Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                CertificateDer::pem_slice_iter(&fixture("leaf-a.pem"))
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap(),
                PrivateKeyDer::from_pem_slice(&fixture("leaf-a.key")).unwrap(),
            )
            .unwrap(),
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        // Keep the receive window small even on hosts with TCP autotuning.
        if matches!(answer, EarlyAnswer::RefuseThenStall) {
            socket2::SockRef::from(&listener)
                .set_recv_buffer_size(8192)
                .unwrap();
        }
        let base_url = format!("https://{}", listener.local_addr().unwrap());
        let read = Arc::new(AtomicUsize::new(0));
        let ended = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (counter, end) = (read.clone(), ended.clone());
        let (close, closing) = std::sync::mpsc::channel::<()>();
        let thread = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(STEP)).unwrap();
            let connection = rustls::ServerConnection::new(tls).unwrap();
            let mut tls = rustls::StreamOwned::new(connection, stream);
            let mut received = Vec::new();
            let mut buffer = [0_u8; 16 * 1024];
            let head = loop {
                let read = tls.read(&mut buffer).unwrap();
                assert!(read > 0, "the request ended early");
                received.extend_from_slice(&buffer[..read]);
                if let Some(end) = received.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
                    break end + 4;
                }
            };
            if matches!(
                answer,
                EarlyAnswer::AcceptThenRead | EarlyAnswer::AcceptCompleteThenRead { .. }
            ) {
                if let EarlyAnswer::AcceptCompleteThenRead { with_report } = answer {
                    let report = if with_report { EARLY_REPORT } else { b"" };
                    write!(tls, "HTTP/1.1 200 OK\r\ncontent-type: application/x-git-receive-pack-result\r\ncontent-length: {}\r\n\r\n", report.len()).unwrap();
                    tls.write_all(report).unwrap();
                } else {
                    tls.write_all(
                        b"HTTP/1.1 200 OK\r\n\
                          content-type: application/x-git-receive-pack-result\r\n\
                          transfer-encoding: chunked\r\n\r\n",
                    )
                    .unwrap();
                }
                tls.flush().unwrap();
                let mut pack = std::io::BufReader::new(Read::chain(
                    std::io::Cursor::new(received.split_off(head)),
                    &mut tls,
                ));
                loop {
                    let mut size = String::new();
                    let line = pack.read_line(&mut size);
                    if matches!(answer, EarlyAnswer::AcceptCompleteThenRead { .. })
                        && (line.is_err() || matches!(line, Ok(0)))
                    {
                        break;
                    }
                    line.unwrap();
                    let size = usize::from_str_radix(size.trim_end(), 16).unwrap();
                    let mut chunk = vec![0_u8; size + 2];
                    let read = pack.read_exact(&mut chunk);
                    if matches!(answer, EarlyAnswer::AcceptCompleteThenRead { .. }) && read.is_err()
                    {
                        break;
                    }
                    read.unwrap();
                    if size == 0 {
                        break;
                    }
                    counter.fetch_add(size, Ordering::SeqCst);
                }
                drop(pack);
                if matches!(answer, EarlyAnswer::AcceptThenRead) {
                    write!(tls, "{:x}\r\n", EARLY_REPORT.len()).unwrap();
                    tls.write_all(EARLY_REPORT).unwrap();
                    tls.write_all(b"\r\n0\r\n\r\n").unwrap();
                    tls.flush().unwrap();
                }
                end.store(true, Ordering::SeqCst);
                let _ = closing.recv_timeout(STEP);
                return;
            }
            while received.len() - head < EARLY_READ {
                let read = tls.read(&mut buffer).unwrap();
                assert!(read > 0, "the request ended early");
                received.extend_from_slice(&buffer[..read]);
            }
            counter.store(received.len() - head, Ordering::SeqCst);
            if matches!(answer, EarlyAnswer::AcceptCompleteThenStall) {
                tls.write_all(b"HTTP/1.1 200 OK\r\ncontent-type: application/x-git-receive-pack-result\r\ncontent-length: 0\r\n\r\n").unwrap();
                tls.flush().unwrap();
                let _ = closing.recv_timeout(STEP);
                return;
            }
            let answer_body = b"upstream refused the pack\n";
            write!(
                tls,
                "HTTP/1.1 413 Payload Too Large\r\ncontent-type: text/plain\r\ncontent-length: {}\r\n\r\n",
                answer_body.len()
            )
            .unwrap();
            tls.write_all(answer_body).unwrap();
            tls.flush().unwrap();
            if let EarlyAnswer::RefuseThenRead = answer {
                // Whatever the Broker still forwards, until the upload stops.
                while let Ok(read @ 1..) = tls.read(&mut buffer) {
                    counter.fetch_add(read, Ordering::SeqCst);
                }
                end.store(true, Ordering::SeqCst);
            }
            // Unread bytes remain: closing resets the Broker's upload.
            let _ = closing.recv_timeout(STEP);
        });
        Self {
            base_url,
            read,
            ended,
            close,
            thread: Some(thread),
        }
    }

    /// The body bytes it has read.
    fn read(&self) -> usize {
        self.read.load(Ordering::SeqCst)
    }

    /// Whether the upload it was reading ended or failed.
    fn ended(&self) -> bool {
        self.ended.load(Ordering::SeqCst)
    }

    /// Closes the connection and waits until it is closed.
    pub(super) fn close(&mut self) {
        let _ = self.close.send(());
        self.thread.take().unwrap().join().unwrap();
    }
}

/// A gateway that may push `sip/service` to `origin`.
async fn early_origin_gateway(origin: &EarlyOrigin) -> GatewayRouterFixture {
    early_origin_gateway_with_body_timeout(origin, None).await
}

async fn early_origin_gateway_with_body_timeout(
    origin: &EarlyOrigin,
    timeout_ms: Option<u64>,
) -> GatewayRouterFixture {
    push_gateway(|config| {
        configure_early_origin(config, origin);
        if let Some(timeout_ms) = timeout_ms {
            config.limits.request_body_timeout_ms = timeout_ms;
        }
    })
    .await
}

pub(super) fn configure_early_origin(config: &mut BrokerConfig, origin: &EarlyOrigin) {
    let base_url = origin.base_url.clone();
    let gateway = config.gateways.get_mut("gitlab_git").unwrap();
    gateway.request_body_max_bytes = Some(64 * 1024 * 1024);
    gateway.upstream_base_url = base_url.clone();
    gateway.allowed_upstream_hosts = vec![format!("{base_url}/**")];
    config.network.outbound_tls = agent_access_core::OutboundTlsConfig {
        trust: agent_access_core::OutboundTlsTrustMode::Custom,
        ca_certificate: Some(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../agent-access-core/tests/fixtures/outbound-tls/ca-a.pem"),
        ),
    };
}

/// An upstream that answers a push early, before the whole pack was sent,
/// keeps the gateway's upstream request holding the unfinished body after
/// the response. Once that request lets go of it, the connection discards the
/// rest without forwarding it, so the client finishes sending and reuses the
/// connection, and the request's permits are released.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_push_answered_early_upstream_is_read_to_its_end_once_the_upstream_lets_go() {
    let mut origin = EarlyOrigin::start(EarlyAnswer::RefuseThenStall);
    let fixture = early_origin_gateway(&origin).await;
    let guards = fixture._broker.state().shared_ingress.clone();
    let address = fixture._broker.running().gateway_addr().unwrap();
    let authorization = gateway_basic(&fixture.agent_token);
    let pack_bytes = 4 * 1024 * 1024;
    let first_bytes = 256 * 1024;
    let request = push_request_bytes("refs/heads/feature", &authorization, pack_bytes);
    let split = request.len() - pack_bytes + first_bytes;

    // The client sends the command prefix and the start of the pack; the
    // origin answers before the rest arrives.
    let (mut reader, mut writer) = connect_to(address).await;
    writer.write_all(&request[..split]).await.unwrap();
    let (status, _, body) = tokio::time::timeout(STEP, read_response_with_reason(&mut reader))
        .await
        .unwrap()
        .expect("the client reads the origin's early answer");
    assert_eq!(status, 413);
    assert_eq!(body, b"upstream refused the pack\n");
    // The answer is delivered and the upstream request still holds the body:
    // the connection waits for it, holding the request's permits.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(guards.global_in_flight_requests(), 1);

    // The upstream lets go: the rest of the pack is discarded, not forwarded.
    origin.close();
    tokio::time::timeout(STEP, writer.write_all(&request[split..]))
        .await
        .unwrap()
        .expect("the Broker reads the rest of the pack");
    assert!(origin.read() >= EARLY_READ && origin.read() < first_bytes);

    // Nothing was left unread: the connection serves the next request.
    writer
        .write_all(
            format!(
                "GET /sip/service.git/info/refs?service=git-upload-pack HTTP/1.1\r\n\
                 host: {GIT_HOST}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let (next, reason, _) = tokio::time::timeout(STEP, read_response_with_reason(&mut reader))
        .await
        .unwrap()
        .expect("the connection serves the next request");
    assert_eq!(
        (next, reason.as_deref()),
        (401, Some("gateway_auth_required"))
    );
    wait_until(|| guards.global_in_flight_requests() == 0).await;
    assert_eq!(guards.principal_in_flight_requests("gateway-user"), 0);
    assert_abandoned_upload_audit(&fixture, 413, ReasonCode::UpstreamProtocolFailed).await;
}

/// The pace of a client resuming its upload: one chunk every tenth of a
/// second.
const RESUMED_CHUNK: usize = 64 * 1024;
const RESUMED_PACE: Duration = Duration::from_millis(100);

/// An origin that refuses a push early but keeps reading, while the client
/// keeps uploading, does not receive the pack past the lingering deadline:
/// the upstream request still holding the body is stopped there, within the
/// frame already in flight, and only then are the request's permits released.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_push_refused_early_upstream_is_no_longer_forwarded_after_the_lingering_deadline() {
    let origin = EarlyOrigin::start(EarlyAnswer::RefuseThenRead);
    let fixture = early_origin_gateway(&origin).await;
    let guards = fixture._broker.state().shared_ingress.clone();
    let address = fixture._broker.running().gateway_addr().unwrap();
    let authorization = gateway_basic(&fixture.agent_token);
    let pack_bytes = 160 * RESUMED_CHUNK;
    let first_bytes = 2 * RESUMED_CHUNK;
    let request = push_request_bytes("refs/heads/feature", &authorization, pack_bytes);
    let mut sent = request.len() - pack_bytes + first_bytes;

    let (mut reader, mut writer) = connect_to(address).await;
    writer.write_all(&request[..sent]).await.unwrap();
    let (status, _, _) = tokio::time::timeout(STEP, read_response_with_reason(&mut reader))
        .await
        .unwrap()
        .expect("the client reads the origin's early refusal");
    assert_eq!(status, 413);
    let answered = Instant::now();

    // The client resumes its upload past the deadline, until the Broker stops
    // reading it. Before the deadline the request still holds its permits.
    let mut writing = true;
    let mut checked_permits = false;
    let mut released = None;
    let mut forwarded = None;
    while answered.elapsed() < LINGER_TIMEOUT + Duration::from_secs(3) {
        if writing && sent < request.len() {
            let end = (sent + RESUMED_CHUNK).min(request.len());
            match tokio::time::timeout(STEP, writer.write_all(&request[sent..end]))
                .await
                .unwrap()
            {
                Ok(()) => sent = end,
                Err(_) => writing = false,
            }
        }
        if !checked_permits && answered.elapsed() > Duration::from_secs(3) {
            assert_eq!(guards.global_in_flight_requests(), 1);
            checked_permits = true;
        }
        if released.is_none() && guards.global_in_flight_requests() == 0 {
            released = Some(answered.elapsed());
        }
        // What the origin had received shortly after the permits were
        // released, once the frame in flight has arrived.
        if let Some(released) = released
            && forwarded.is_none()
            && answered.elapsed() > released + Duration::from_millis(300)
        {
            forwarded = Some(origin.read());
        }
        tokio::time::sleep(RESUMED_PACE).await;
    }
    assert!(checked_permits);
    let released = released.expect("the permits are released");
    assert!(
        released > LINGER_TIMEOUT - Duration::from_secs(1)
            && released < LINGER_TIMEOUT + Duration::from_secs(2),
        "{released:?}"
    );

    // Forwarding went on until about the deadline, then stopped although the
    // client kept sending, and the upstream request ended.
    let forwarded = forwarded.unwrap();
    assert!(forwarded > 1024 * 1024, "{forwarded}");
    assert_eq!(origin.read(), forwarded);
    assert!(origin.ended());
    assert_eq!(guards.principal_in_flight_requests("gateway-user"), 0);
}

/// An origin that answers 200 before it has read the whole pack, as a Git
/// backend can, still receives all of it although the upload takes longer
/// than the lingering deadline: a successful exchange is never cut off.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_push_accepted_early_upstream_is_forwarded_whole_past_the_lingering_deadline() {
    let mut origin = EarlyOrigin::start(EarlyAnswer::AcceptThenRead);
    let fixture = early_origin_gateway(&origin).await;
    let guards = fixture._broker.state().shared_ingress.clone();
    let address = fixture._broker.running().gateway_addr().unwrap();
    let authorization = gateway_basic(&fixture.agent_token);
    let pack_bytes = 80 * RESUMED_CHUNK;
    let first_bytes = 2 * RESUMED_CHUNK;
    let request = push_request_bytes("refs/heads/feature", &authorization, pack_bytes);
    let body_bytes = request.len() - request.windows(4).position(|w| w == b"\r\n\r\n").unwrap() - 4;
    let mut sent = request.len() - pack_bytes + first_bytes;

    let (mut reader, mut writer) = connect_to(address).await;
    writer.write_all(&request[..sent]).await.unwrap();
    let head = tokio::time::timeout(STEP, read_response_head(&mut reader))
        .await
        .unwrap()
        .expect("the client reads the origin's early answer");
    assert_eq!(head.status, 200);
    let answered = Instant::now();

    // The client sends the rest at its own pace, past the deadline.
    while sent < request.len() {
        let end = (sent + RESUMED_CHUNK).min(request.len());
        tokio::time::timeout(STEP, writer.write_all(&request[sent..end]))
            .await
            .unwrap()
            .expect("the push is still being forwarded");
        sent = end;
        tokio::time::sleep(RESUMED_PACE).await;
    }
    assert!(answered.elapsed() > LINGER_TIMEOUT + Duration::from_secs(1));
    let report = tokio::time::timeout(STEP, read_response_body(&mut reader, &head))
        .await
        .unwrap()
        .expect("the push completes");
    assert_eq!(report, EARLY_REPORT);
    assert!(origin.ended());
    assert_eq!(origin.read(), body_bytes);
    origin.close();
    wait_until(|| guards.global_in_flight_requests() == 0).await;
    assert_eq!(guards.principal_in_flight_requests("gateway-user"), 0);
}

/// Completing response delivery does not complete an upstream-held upload.
/// Both empty and fixed-length replies retain request capacity while the client
/// has not finished sending. A subsequent client abandonment has bounded cleanup
/// and one failed terminal audit even though the earlier upstream status was 200.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn completed_successful_push_responses_retain_capacity_until_abandoned_upload_ends() {
    for with_report in [false, true] {
        let mut origin = EarlyOrigin::start(EarlyAnswer::AcceptCompleteThenRead { with_report });
        let fixture = early_origin_gateway_with_body_timeout(&origin, Some(2_000)).await;
        let guards = fixture._broker.state().shared_ingress.clone();
        let address = fixture._broker.running().gateway_addr().unwrap();
        let authorization = gateway_basic(&fixture.agent_token);
        let pack_bytes = 1024 * 1024;
        let first_bytes = 2 * RESUMED_CHUNK;
        let request = push_request_bytes("refs/heads/feature", &authorization, pack_bytes);
        let body_bytes = request.len()
            - request
                .windows(4)
                .position(|bytes| bytes == b"\r\n\r\n")
                .unwrap()
            - 4;
        let split = request.len() - pack_bytes + first_bytes;
        let (mut reader, mut writer) = connect_to(address).await;
        writer.write_all(&request[..split]).await.unwrap();
        let (status, _, report) =
            tokio::time::timeout(STEP, read_response_with_reason(&mut reader))
                .await
                .unwrap()
                .expect("the early successful response is fully delivered");
        assert_eq!(status, 200);
        assert_eq!(report, if with_report { EARLY_REPORT } else { b"" });
        assert!(!origin.ended(), "the rest of the upload has not been sent");
        tokio::time::sleep(Duration::from_millis(200)).await;
        let retained = (
            guards.global_in_flight_requests(),
            guards.principal_in_flight_requests("gateway-user"),
        );

        writer.shutdown().await.unwrap();
        drop(writer);
        drop(reader);
        wait_until(|| guards.global_in_flight_requests() == 0).await;
        assert_eq!(guards.principal_in_flight_requests("gateway-user"), 0);
        wait_until(|| origin.ended()).await;
        assert!(origin.read() < body_bytes, "the client abandoned the pack");
        origin.close();
        assert_eq!(
            retained,
            (1, 1),
            "completed response with_report={with_report} must retain upload capacity"
        );
        assert_abandoned_upload_audit(&fixture, 200, ReasonCode::GatewayRequestBodyDenied).await;
    }
}

async fn assert_abandoned_upload_audit(
    fixture: &GatewayRouterFixture,
    status: u16,
    reason: ReasonCode,
) {
    fixture
        ._broker
        .runtime()
        .shutdown_audit(Duration::from_secs(5))
        .await
        .unwrap();
    let records: Vec<_> = read_audit_records(&fixture.audit_path)
        .into_iter()
        .filter(|record| record["service"] == "gitlab_git" && record["action"] == "repo.push")
        .collect();
    assert_eq!(records.len(), 2, "{records:?}");
    assert_eq!(records[0]["providerAudit"]["gateway"]["phase"], "started");
    assert_eq!(records[1]["providerAudit"]["gateway"]["phase"], "failed");
    assert_eq!(records[1]["upstreamStatus"], status);
    assert_eq!(records[1]["reasonCode"], reason.as_str());
    assert_eq!(records[1]["decision"], "error");
}

/// If an upstream drops an unfinished upload after completing a successful
/// response, the retained upload owner hands the body to bounded disposal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn completed_successful_push_keeps_capacity_through_abandoned_upload_disposal() {
    let mut origin = EarlyOrigin::start(EarlyAnswer::AcceptCompleteThenStall);
    let fixture = early_origin_gateway(&origin).await;
    let guards = fixture._broker.state().shared_ingress.clone();
    let address = fixture._broker.running().gateway_addr().unwrap();
    let authorization = gateway_basic(&fixture.agent_token);
    let pack_bytes = 4 * 1024 * 1024;
    let first_bytes = 256 * 1024;
    let request = push_request_bytes("refs/heads/feature", &authorization, pack_bytes);
    let split = request.len() - pack_bytes + first_bytes;
    let (mut reader, mut writer) = connect_to(address).await;
    writer.write_all(&request[..split]).await.unwrap();
    let (status, _, report) = tokio::time::timeout(STEP, read_response_with_reason(&mut reader))
        .await
        .unwrap()
        .expect("the empty successful response is fully delivered");
    assert_eq!(status, 200);
    assert!(report.is_empty());
    tokio::time::sleep(Duration::from_millis(200)).await;
    let while_held = (
        guards.global_in_flight_requests(),
        guards.principal_in_flight_requests("gateway-user"),
    );
    origin.close();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let while_discarding = (
        guards.global_in_flight_requests(),
        guards.principal_in_flight_requests("gateway-user"),
    );
    tokio::time::timeout(STEP, writer.write_all(&request[split..]))
        .await
        .unwrap()
        .expect("the Broker disposes of the abandoned upload");
    writer
        .write_all(
            format!(
                "GET /sip/service.git/info/refs?service=git-upload-pack HTTP/1.1\r\n\
                 host: {GIT_HOST}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let (next, reason, _) = tokio::time::timeout(STEP, read_response_with_reason(&mut reader))
        .await
        .unwrap()
        .expect("bounded disposal leaves the connection usable");
    assert_eq!(
        (next, reason.as_deref()),
        (401, Some("gateway_auth_required"))
    );
    wait_until(|| guards.global_in_flight_requests() == 0).await;
    assert_eq!(guards.principal_in_flight_requests("gateway-user"), 0);
    assert_eq!(
        while_held,
        (1, 1),
        "the upstream-held upload retains capacity"
    );
    assert_eq!(
        while_discarding,
        (1, 1),
        "the unfinished body retains capacity through disposal"
    );
    assert_abandoned_upload_audit(&fixture, 200, ReasonCode::UpstreamProtocolFailed).await;
}

/// Starts a push to an origin that refuses it early and keeps reading, and
/// sends nothing after the command prefix and the start of the pack, keeping
/// the connection open. Returns once the client has read the refusal.
async fn push_refused_early_then_left_unsent(
    fixture: &GatewayRouterFixture,
) -> (
    BufReader<OwnedReadHalf>,
    tokio::net::tcp::OwnedWriteHalf,
    Instant,
) {
    let address = fixture._broker.running().gateway_addr().unwrap();
    let pack_bytes = 16 * RESUMED_CHUNK;
    let request = push_request_bytes(
        "refs/heads/feature",
        &gateway_basic(&fixture.agent_token),
        pack_bytes,
    );
    let sent = request.len() - pack_bytes + 2 * RESUMED_CHUNK;
    let (mut reader, mut writer) = connect_to(address).await;
    writer.write_all(&request[..sent]).await.unwrap();
    let (status, _, _) = tokio::time::timeout(STEP, read_response_with_reason(&mut reader))
        .await
        .unwrap()
        .expect("the client reads the origin's early refusal");
    assert_eq!(status, 413);
    (reader, writer, Instant::now())
}

/// A client that stops sending after an early refusal leaves the upstream
/// request waiting for a frame that never comes. At the lingering deadline
/// that wait ends with an error: the upstream request gives the body up, the
/// client's connection ends and the request's permits are released.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_held_push_the_client_stops_sending_is_given_up_at_the_lingering_deadline() {
    let origin = EarlyOrigin::start(EarlyAnswer::RefuseThenRead);
    let fixture = early_origin_gateway(&origin).await;
    let guards = fixture._broker.state().shared_ingress.clone();
    let (mut reader, _writer, answered) = push_refused_early_then_left_unsent(&fixture).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(guards.global_in_flight_requests(), 1);
    assert!(!origin.ended());

    // The connection ends at about the deadline, though the client sent
    // nothing and closed nothing.
    let mut tail = [0_u8; 64];
    let ended = tokio::time::timeout(
        (LINGER_TIMEOUT + Duration::from_secs(2)).saturating_sub(answered.elapsed()),
        reader.read(&mut tail),
    )
    .await
    .expect("the client's connection ends at the lingering deadline");
    assert!(matches!(ended, Ok(0) | Err(_)), "{ended:?}");
    let ended = answered.elapsed();
    assert!(ended > LINGER_TIMEOUT - Duration::from_secs(1), "{ended:?}");
    wait_until(|| origin.ended()).await;
    assert_eq!(guards.global_in_flight_requests(), 0);
    assert_eq!(guards.principal_in_flight_requests("gateway-user"), 0);
}

/// Graceful shutdown waits for a lingering refusal no longer than its
/// deadline, even when the client sends nothing more and the upstream
/// request still holds the body.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn graceful_shutdown_does_not_wait_past_the_lingering_deadline_for_a_held_push() {
    let origin = EarlyOrigin::start(EarlyAnswer::RefuseThenRead);
    let fixture = early_origin_gateway(&origin).await;
    let guards = fixture._broker.state().shared_ingress.clone();
    let (_reader, _writer, answered) = push_refused_early_then_left_unsent(&fixture).await;
    let GatewayRouterFixture {
        _broker: broker,
        app,
        ..
    } = fixture;
    drop(app);
    let report = tokio::time::timeout(LINGER_TIMEOUT + Duration::from_secs(3), broker.stop())
        .await
        .expect("graceful shutdown finishes at about the lingering deadline");
    assert!(report.is_clean(), "{report:?}");
    let stopped = answered.elapsed();
    assert!(
        stopped > LINGER_TIMEOUT - Duration::from_secs(1),
        "{stopped:?}"
    );
    assert_eq!(guards.global_in_flight_requests(), 0);
    wait_until(|| origin.ended()).await;
}

/// An origin that refuses a push early, keeps its connection open and stops
/// reading leaves the upstream request blocked writing the pack, never
/// reading the client's body again, while the client keeps sending until
/// every buffer is full. At the lingering deadline the client's body is
/// dropped anyway: its connection ends, the request's permits are released,
/// and graceful shutdown does not wait past the deadline.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_push_held_by_an_upstream_that_stopped_reading_ends_at_the_lingering_deadline() {
    let origin = EarlyOrigin::start(EarlyAnswer::RefuseThenStall);
    let fixture = early_origin_gateway(&origin).await;
    let guards = fixture._broker.state().shared_ingress.clone();
    let address = fixture._broker.running().gateway_addr().unwrap();
    let pack_bytes = 32 * 1024 * 1024;
    let request = push_request_bytes(
        "refs/heads/feature",
        &gateway_basic(&fixture.agent_token),
        pack_bytes,
    );
    let sent = request.len() - pack_bytes + 2 * RESUMED_CHUNK;
    let (mut reader, mut writer) = connect_to(address).await;
    writer.write_all(&request[..sent]).await.unwrap();
    let (status, _, _) = tokio::time::timeout(STEP, read_response_with_reason(&mut reader))
        .await
        .unwrap()
        .expect("the client reads the origin's early refusal");
    assert_eq!(status, 413);
    let answered = Instant::now();

    // The client keeps sending; once the buffers are full its write blocks.
    let sending = tokio::spawn(async move {
        let result = writer.write_all(&request[sent..]).await;
        (result, writer)
    });
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        !sending.is_finished(),
        "the buffers absorbed the whole pack"
    );
    assert_eq!(guards.global_in_flight_requests(), 1);

    let GatewayRouterFixture {
        _broker: broker,
        app,
        ..
    } = fixture;
    drop(app);
    let report = tokio::time::timeout(LINGER_TIMEOUT + Duration::from_secs(3), broker.stop())
        .await
        .expect("graceful shutdown finishes at about the lingering deadline");
    assert!(report.is_clean(), "{report:?}");
    let stopped = answered.elapsed();
    assert!(
        stopped > LINGER_TIMEOUT - Duration::from_secs(1),
        "{stopped:?}"
    );
    assert_eq!(guards.global_in_flight_requests(), 0);
    assert_eq!(guards.principal_in_flight_requests("gateway-user"), 0);

    // The client's connection ended: its blocked write failed and its read
    // side is closed.
    let (written, _writer) = tokio::time::timeout(Duration::from_secs(2), sending)
        .await
        .expect("the client's write ends with its connection")
        .unwrap();
    assert!(written.is_err(), "{written:?}");
    let mut tail = [0_u8; 64];
    let read = tokio::time::timeout(Duration::from_secs(2), reader.read(&mut tail))
        .await
        .expect("the client's connection is closed");
    assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
    drop(origin);
}

/// Keep frames ready so the transport stalls writing to the origin, never
/// waiting for its next ingress frame. Far larger than both socket buffers.
pub(super) fn ready_pack() -> Body {
    let frames = std::iter::once(Bytes::from(push_prefix("refs/heads/feature")))
        .chain(std::iter::repeat_n(Bytes::from(vec![b'x'; 16384]), 2048))
        .map(Ok::<_, std::io::Error>);
    Body::from_stream(stream::iter(frames))
}

pub(super) async fn check_stalled_refusal(response: axum::response::Response) {
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let answer = axum::body::to_bytes(response.into_body(), 65536)
        .await
        .unwrap();
    assert_eq!(answer.as_ref(), b"upstream refused the pack\n");
}

async fn check_detached(fixture: &GatewayRouterFixture, origin: &mut EarlyOrigin) {
    let guards = fixture._broker.state().shared_ingress.clone();
    assert_eq!(guards.global_in_flight_requests(), 0);
    assert_eq!(guards.principal_in_flight_requests("gateway-user"), 0);
    assert!(crate::handlers::gateway::detached_uploads() > 0);
    wait_until(|| {
        read_audit_records(&fixture.audit_path).iter().any(|r| {
            r["action"] == "repo.push"
                && r["providerAudit"]["gateway"]["phase"] == "failed"
                && r["upstreamStatus"] == 413
                && r["reasonCode"] == "gateway_request_body_denied"
        })
    })
    .await;
    origin.close();
    wait_until(|| crate::handlers::gateway::detached_uploads() == 0).await;
    fixture
        ._broker
        .runtime()
        .shutdown_audit(Duration::from_secs(5))
        .await
        .unwrap();
    let records = require_audit_request(
        &fixture.audit_path,
        "stalled-refusal",
        "gitlab_git",
        "repo.push",
    );
    assert_eq!(records.len(), 2);
    assert_eq!(records[0]["providerAudit"]["gateway"]["phase"], "started");
    assert_eq!(records[1]["decision"], "error");
    assert!(
        records[1]["providerAudit"]["gateway"]["message"]
            .as_str()
            .unwrap()
            .contains("uncertain")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stalled_refusal_releases_capacity_before_the_origin_closes() {
    let mut origin = EarlyOrigin::start(EarlyAnswer::RefuseThenStall);
    let fixture = early_origin_gateway(&origin).await;
    let guards = fixture._broker.state().shared_ingress.clone();
    let tracker = TaskTracker::new();
    let tasks = ConnectionTasks::tracked_by(tracker.clone());
    let response = fixture
        .app
        .clone()
        .oneshot(push_request_through_router(
            "stalled-refusal",
            &fixture.agent_token,
            ready_pack(),
            &tasks,
        ))
        .await
        .unwrap();
    check_stalled_refusal(response).await;
    let answered = Instant::now();
    assert_eq!(guards.global_in_flight_requests(), 1);
    tokio::time::timeout(LINGER_TIMEOUT + Duration::from_secs(2), settle(&tracker))
        .await
        .unwrap();
    assert!(answered.elapsed() >= LINGER_TIMEOUT - Duration::from_secs(1));
    assert_eq!(guards.global_in_flight_requests(), 0);
    assert_eq!(guards.principal_in_flight_requests("gateway-user"), 0);
    // A second authenticated request gets through admission to Git policy.
    let next = fixture
        .app
        .clone()
        .oneshot(push_request_through_router(
            "after-refusal",
            &fixture.agent_token,
            Body::from(push_prefix("refs/heads/protected")),
            &tasks,
        ))
        .await
        .unwrap();
    assert_eq!(next.headers()[REASON_CODE_HEADER], "git_ref_denied");
    drop(next);
    settle(&tracker).await;
    check_detached(&fixture, &mut origin).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelling_the_connection_task_settles_a_stalled_refusal() {
    let mut origin = EarlyOrigin::start(EarlyAnswer::RefuseThenStall);
    let fixture = early_origin_gateway(&origin).await;
    let tracker = TaskTracker::new();
    let tasks = ConnectionTasks::tracked_by(tracker.clone());
    let response = fixture
        .app
        .clone()
        .oneshot(push_request_through_router(
            "stalled-refusal",
            &fixture.agent_token,
            ready_pack(),
            &tasks,
        ))
        .await
        .unwrap();
    check_stalled_refusal(response).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        fixture
            ._broker
            .state()
            .shared_ingress
            .global_in_flight_requests(),
        1
    );
    tasks.cancel_for_test();
    tokio::time::timeout(Duration::from_secs(2), settle(&tracker))
        .await
        .unwrap();
    check_detached(&fixture, &mut origin).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stalled_refusal_without_a_connection_uses_the_earlier_body_deadline() {
    let mut origin = EarlyOrigin::start(EarlyAnswer::RefuseThenStall);
    let fixture = early_origin_gateway_with_body_timeout(&origin, Some(2_000)).await;
    let tasks = ConnectionTasks::tracked_by(TaskTracker::new());
    let mut request = push_request_through_router(
        "stalled-refusal",
        &fixture.agent_token,
        ready_pack(),
        &tasks,
    );
    request.extensions_mut().remove::<ConnectionTasks>();
    let response = fixture.app.clone().oneshot(request).await.unwrap();
    check_stalled_refusal(response).await;
    let guards = fixture._broker.state().shared_ingress.clone();
    assert_eq!(guards.global_in_flight_requests(), 1);
    tokio::time::timeout(
        Duration::from_secs(4),
        wait_until(|| guards.global_in_flight_requests() == 0),
    )
    .await
    .unwrap();
    check_detached(&fixture, &mut origin).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http2_stalled_refusal_leaves_sibling_streams_usable() {
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::service::TowerToHyperService;
    let mut origin = EarlyOrigin::start(EarlyAnswer::RefuseThenStall);
    let fixture = early_origin_gateway(&origin).await;
    let guards = fixture._broker.state().shared_ingress.clone();
    let tracker = TaskTracker::new();
    let tasks = ConnectionTasks::tracked_by(tracker.clone());
    let app = fixture
        .app
        .clone()
        .layer(axum::Extension(ConnectInfo(
            "127.0.0.1:43201".parse::<SocketAddr>().unwrap(),
        )))
        .layer(axum::Extension(tasks.clone()));
    let (client, server) = tokio::io::duplex(128 * 1024);
    let serving = tokio::spawn(async move {
        hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(server), TowerToHyperService::new(app))
            .await
    });
    let (mut sender, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(client))
            .await
            .unwrap();
    let driving = tokio::spawn(connection);
    let mut request = push_request_through_router(
        "stalled-refusal",
        &fixture.agent_token,
        ready_pack(),
        &tasks,
    );
    *request.uri_mut() = format!("https://{GIT_HOST}{RECEIVE_PACK}").parse().unwrap();
    let response = tokio::time::timeout(STEP, sender.send_request(request))
        .await
        .unwrap()
        .unwrap();
    check_stalled_refusal(response.map(Body::new)).await;
    let answered = Instant::now();
    // A second stream on this same connection works both during and after cutoff.
    for after in [false, true] {
        if after {
            tokio::time::timeout(LINGER_TIMEOUT + Duration::from_secs(2), settle(&tracker))
                .await
                .unwrap();
            assert!(answered.elapsed() >= LINGER_TIMEOUT - Duration::from_secs(1));
        }
        assert_eq!(guards.global_in_flight_requests(), u32::from(!after));
        let sibling = Request::builder()
            .uri(format!(
                "https://{GIT_HOST}/sip/service.git/info/refs?service=git-upload-pack"
            ))
            .header("host", GIT_HOST)
            .body(Body::empty())
            .unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(2), sender.send_request(sibling))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(reply.headers()[REASON_CODE_HEADER], "gateway_auth_required");
        axum::body::to_bytes(Body::new(reply.into_body()), 65536)
            .await
            .unwrap();
    }
    check_detached(&fixture, &mut origin).await;
    drop(sender);
    driving.abort();
    serving.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn completed_successful_responses_allow_the_whole_upload_after_five_seconds() {
    for with_report in [false, true] {
        let mut origin = EarlyOrigin::start(EarlyAnswer::AcceptCompleteThenRead { with_report });
        let fixture = early_origin_gateway(&origin).await;
        let guards = fixture._broker.state().shared_ingress.clone();
        let (mut reader, mut writer) =
            connect_to(fixture._broker.running().gateway_addr().unwrap()).await;
        let pack = push_request_bytes(
            "refs/heads/feature",
            &gateway_basic(&fixture.agent_token),
            1024 * 1024,
        );
        let head = pack.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        let split = head + 128 * 1024;
        writer.write_all(&pack[..split]).await.unwrap();
        let (status, _, report) =
            tokio::time::timeout(STEP, read_response_with_reason(&mut reader))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(status, 200);
        assert_eq!(report, if with_report { EARLY_REPORT } else { b"" });
        tokio::time::sleep(LINGER_TIMEOUT + Duration::from_millis(300)).await;
        assert_eq!(guards.global_in_flight_requests(), 1);
        assert_eq!(guards.principal_in_flight_requests("gateway-user"), 1);
        writer.write_all(&pack[split..]).await.unwrap();
        tokio::time::timeout(Duration::from_secs(8), wait_until(|| origin.ended()))
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "report={with_report} origin bytes={} expected={} global={} detached={}",
                    origin.read(),
                    pack.len() - head,
                    guards.global_in_flight_requests(),
                    crate::handlers::gateway::detached_uploads()
                )
            });
        assert_eq!(origin.read(), pack.len() - head);
        tokio::time::timeout(
            Duration::from_secs(5),
            wait_until(|| guards.global_in_flight_requests() == 0),
        )
        .await
        .expect("completed upload releases capacity");
        assert_eq!(guards.principal_in_flight_requests("gateway-user"), 0);
        origin.close();
        fixture
            ._broker
            .runtime()
            .shutdown_audit(Duration::from_secs(5))
            .await
            .unwrap();
        let records = require_audit_action(&fixture.audit_path, "gitlab_git", "repo.push");
        assert_eq!(records.len(), 2);
        assert_eq!(records[1]["decision"], "allow");
        assert_eq!(records[1]["upstreamStatus"], 200);
    }
}

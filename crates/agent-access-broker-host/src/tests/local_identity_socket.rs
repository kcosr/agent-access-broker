//! Real Unix sockets and kernel credentials; the success fixture changes only
//! its simulated Broker UID, never the connecting process or account database.
use super::*;
use crate::local_socket::{BoundLocalSocket, test_process_account};
use agent_access_core::LocalSocketConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio_util::sync::CancellationToken;
use tracing::Instrument;

fn wire_fixture(name: &str) -> Value {
    serde_json::from_slice(
        &std::fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../tests/fixtures/local-identity-token")
                .join(name),
        )
        .unwrap(),
    )
    .unwrap()
}

struct SocketFixture {
    fixture: BrowserRateFixture,
    _directory: tempfile::TempDir,
    path: PathBuf,
    force: CancellationToken,
    connections: Arc<tokio::sync::Semaphore>,
    lookups: Arc<tokio::sync::Semaphore>,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<anyhow::Result<()>>>,
}
impl SocketFixture {
    async fn start(allow_current_user: bool) -> Self {
        Self::start_with_audit(allow_current_user, true).await
    }
    async fn start_with_audit(allow_current_user: bool, audit_enabled: bool) -> Self {
        Self::start_with_accounts(allow_current_user, audit_enabled, None).await
    }
    async fn start_with_accounts(
        allow_current_user: bool,
        audit_enabled: bool,
        accounts: Option<Arc<dyn crate::local_socket::Accounts>>,
    ) -> Self {
        Self::start_options(allow_current_user, audit_enabled, accounts, None, false).await
    }
    async fn start_options(
        allow_current_user: bool,
        audit_enabled: bool,
        accounts: Option<Arc<dyn crate::local_socket::Accounts>>,
        accept_error: Option<std::io::Error>,
        full_uid_table: bool,
    ) -> Self {
        let fixture = browser_rate_fixture_with(test_limits(), |config| {
            if !audit_enabled {
                config.audit = None;
            }
        })
        .await;
        let (uid, name) = test_process_account();
        let runtime = fixture.state.current().runtime.clone();
        let store = runtime.managed_store().unwrap();
        store
            .set_account_username("alice", &name, "admin")
            .await
            .unwrap()
            .unwrap();
        store
            .set_identity_token(
                "alice",
                wire_fixture("success.json")["identityToken"]
                    .as_str()
                    .unwrap(),
                runtime.credential_key_ring().unwrap(),
            )
            .await
            .unwrap();
        let directory = tempfile::tempdir_in("/tmp").unwrap();
        let path = directory.path().join("local.sock");
        let socket = BoundLocalSocket::bind(LocalSocketConfig {
            path: Some(path.clone()),
            operations: vec!["identity_token".into()],
            refused_os_accounts: vec![],
        })
        .unwrap();
        let socket = if allow_current_user {
            socket.with_test_broker_uid(uid.wrapping_add(1))
        } else {
            socket
        };
        let socket = match accounts {
            Some(accounts) => socket.with_test_accounts(accounts),
            None => socket,
        };
        let socket = match accept_error {
            Some(error) => socket.with_test_accept_error(error),
            None => socket,
        };
        let socket = if full_uid_table {
            socket.with_test_full_uid_table(uid)
        } else {
            socket
        };
        let (connections, lookups) = socket.test_capacity();
        let (shutdown, wait) = tokio::sync::oneshot::channel();
        let state = fixture.state.clone();
        let force = CancellationToken::new();
        let task = tokio::spawn(
            socket
                .serve(
                    state,
                    async {
                        let _ = wait.await;
                    },
                    force.clone(),
                )
                .in_current_span(),
        );
        Self {
            fixture,
            _directory: directory,
            path,
            force,
            connections,
            lookups,
            shutdown: Some(shutdown),
            task: Some(task),
        }
    }
    async fn stop(mut self) {
        self.shutdown.take().unwrap().send(()).unwrap();
        self.task.take().unwrap().await.unwrap().unwrap();
        assert!(!self.path.exists());
        assert_eq!(
            self.fixture
                .state
                .application_owners
                .drain(Duration::from_secs(2))
                .await,
            0
        );
    }
    async fn raw(&self, request: &[u8]) -> (u16, Value) {
        let mut stream = UnixStream::connect(&self.path).await.unwrap();
        stream.write_all(request).await.unwrap();
        // Oversized request input may remain unread when the socket closes.
        // Read the complete declared response, as an HTTP client does, so a
        // later reset cannot obscure a valid response or excuse a truncated one.
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            assert!(head.len() < 1024, "bounded response headers");
            head.push(stream.read_u8().await.unwrap());
        }
        let head = std::str::from_utf8(&head).unwrap();
        let status = head.split_whitespace().nth(1).unwrap().parse().unwrap();
        assert!(head.contains("Content-Type: application/json\r\n"));
        assert!(head.contains("Cache-Control: no-store\r\n"));
        let length: usize = head
            .lines()
            .find_map(|line| line.strip_prefix("Content-Length: "))
            .unwrap()
            .parse()
            .unwrap();
        assert!(length < 16 * 1024);
        let mut body = vec![0; length];
        stream.read_exact(&mut body).await.unwrap();
        (status, serde_json::from_slice(&body).unwrap())
    }

    fn records(&self) -> Vec<Value> {
        read_audit_records(&self.fixture.audit_path)
            .into_iter()
            .filter(|record| record["action"] == "local.identity_token")
            .collect()
    }
}

#[tokio::test]
async fn own_uid_is_refused_even_with_forged_broker_authentication_headers() {
    let socket = SocketFixture::start(false).await;
    let (status,body)=socket.raw(b"POST /v1/local/identity-token HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer synthetic-secret\r\nCookie: aab_session=synthetic-session\r\nX-Agent-Access-User: other-user\r\nX-AW-Identity-Token-SHA256: sha256:0000\r\nContent-Length: 0\r\n\r\n").await;
    assert_eq!(status, 403);
    assert_eq!(body, wire_fixture("refused.json"));
    let records = socket.records();
    assert_eq!(records.len(), 1);
    let (uid, name) = test_process_account();
    assert_eq!(
        records[0]["providerAudit"]["localOperation"],
        json!({"uid":uid,"accountName":name,"principalId":null,"outcome":"os_account_refused"})
    );
    let text = serde_json::to_string(&records).unwrap();
    assert!(!text.contains("synthetic-secret"));
    assert!(!text.contains("synthetic-session"));
    socket.stop().await;
}

#[tokio::test]
async fn authorized_local_token_is_delivered_even_if_the_configured_audit_fails() {
    let socket = SocketFixture::start(true).await;
    let (status, body) = socket
        .raw(b"POST /v1/local/identity-token HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await;
    assert_eq!(status, 200);
    assert_eq!(body, wire_fixture("success.json"));
    let records = socket.records();
    assert_eq!(records.len(), 1);
    assert_eq!(
        records[0]["providerAudit"]["localOperation"]["principalId"],
        "alice"
    );
    assert_eq!(
        records[0]["providerAudit"]["localOperation"]["outcome"],
        "success"
    );
    assert!(
        !serde_json::to_string(&records)
            .unwrap()
            .contains(body["identityToken"].as_str().unwrap())
    );
    let conn = rusqlite::Connection::open(&socket.fixture.audit_path).unwrap();
    conn.execute_batch("CREATE TRIGGER fail_local_audit BEFORE INSERT ON audit_events WHEN NEW.action = 'local.identity_token' BEGIN SELECT RAISE(ABORT,'synthetic-audit-failure'); END;").unwrap();
    let (status, body) = socket
        .raw(b"POST /v1/local/identity-token HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await;
    assert_eq!(status, 200);
    assert!(body == wire_fixture("success.json"));
    assert_eq!(socket.records(), records);
    let delivery = socket
        .fixture
        .state
        .current()
        .runtime
        .audit_delivery_status();
    assert_eq!(delivery["droppedPrivileged"], 1);
    socket.stop().await;
}

#[tokio::test]
async fn malformed_heads_and_bodies_use_the_json_contract_and_one_audit_each() {
    let socket = SocketFixture::start(true).await;
    let mut inputs = vec![
        b"GET /v1/local/identity-token HTTP/1.1\r\nHost: localhost\r\n\r\n".to_vec(),
        b"POST /v1/local/identity-token?ignored=yes HTTP/1.1\r\nHost: localhost\r\n\r\n".to_vec(),
        b"POST /v1/local/identity-token HTTP/1.1\r\nContent-Length: 1\r\n\r\nx".to_vec(),
        b"POST /v1/local/identity-token HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
            .to_vec(),
        b"POST /v1/local/identity-token HTTP/1.1\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n"
            .to_vec(),
        b"POST /v1/local/identity-token HTTP/1.1\r\n\r\nsecret-body".to_vec(),
        b"POST /v1/local/identity-token HTTP/1.1\r\nbad header\r\n\r\n".to_vec(),
    ];
    inputs.push(
        format!(
            "POST /v1/local/identity-token HTTP/1.1\r\n{}\r\n",
            "X-Test: unused\r\n".repeat(33)
        )
        .into_bytes(),
    );
    for input in &inputs {
        let (status, body) = socket.raw(input).await;
        assert_eq!(status, 400);
        assert_eq!(body, wire_fixture("invalid.json"));
    }
    let records = socket.records();
    assert_eq!(records.len(), inputs.len());
    assert!(
        records
            .iter()
            .all(|record| record["reasonCode"] == "request_invalid")
    );
    assert!(
        !serde_json::to_string(&records)
            .unwrap()
            .contains("secret-body")
    );
    socket.stop().await;
}

#[tokio::test]
async fn disconnected_local_request_keeps_its_audit_owner_until_drain() {
    let socket = SocketFixture::start(true).await;
    let mut stream = UnixStream::connect(&socket.path).await.unwrap();
    stream
        .write_all(b"POST /v1/local/identity-token HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    drop(stream);
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if !socket.records().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(socket.records().len(), 1);
    assert_eq!(
        socket.records()[0]["providerAudit"]["localOperation"]["outcome"],
        "success"
    );
    socket.stop().await;
}

#[tokio::test]
async fn a_local_token_is_never_released_without_a_configured_audit_sink() {
    let socket = SocketFixture::start_with_audit(true, false).await;
    let (status, body) = socket
        .raw(b"POST /v1/local/identity-token HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await;
    assert_eq!(status, 503);
    assert_eq!(body, wire_fixture("unavailable.json"));
    socket.stop().await;
}

#[tokio::test]
async fn forced_shutdown_while_waiting_for_headers_writes_no_operation_audit() {
    let mut socket = SocketFixture::start(true).await;
    let stream = UnixStream::connect(&socket.path).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while socket.fixture.state.application_owners.count() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(socket.fixture.state.application_owners.count(), 1);
    socket.force.cancel();
    socket.task.take().unwrap().await.unwrap().unwrap();
    assert_eq!(
        socket
            .fixture
            .state
            .application_owners
            .drain(Duration::from_secs(5))
            .await,
        0
    );
    let records = socket.records();
    assert!(records.is_empty());
    assert!(!socket.path.exists());
    drop(stream);
}

struct BlockingAccounts {
    uid: u32,
    name: String,
    entered: tokio::sync::mpsc::UnboundedSender<()>,
    gate: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
}
impl crate::local_socket::Accounts for BlockingAccounts {
    fn name(&self, _uid: u32) -> Option<String> {
        let _ = self.entered.send(());
        let (lock, changed) = &*self.gate;
        let guard = lock.lock().unwrap();
        let _guard = changed.wait_while(guard, |released| !*released).unwrap();
        Some(self.name.clone())
    }
    fn uid(&self, _name: &str) -> Option<u32> {
        Some(self.uid)
    }
}
struct ReleaseAccounts(Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>);
impl Drop for ReleaseAccounts {
    fn drop(&mut self) {
        *self.0.0.lock().unwrap() = true;
        self.0.1.notify_all();
    }
}

#[tokio::test]
async fn blocking_account_lookups_are_capped_off_worker_and_hold_capacity_after_disconnect() {
    let (uid, name) = test_process_account();
    let (entered, mut waits) = tokio::sync::mpsc::unbounded_channel();
    let gate = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
    let release = ReleaseAccounts(gate.clone());
    let accounts = Arc::new(BlockingAccounts {
        uid,
        name,
        entered,
        gate,
    });
    let socket = SocketFixture::start_with_accounts(true, true, Some(accounts)).await;
    let request = b"POST /v1/local/identity-token HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let mut streams = Vec::new();
    for _ in 0..4 {
        let mut stream = UnixStream::connect(&socket.path).await.unwrap();
        stream.write_all(request).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), waits.recv())
            .await
            .unwrap()
            .unwrap();
        streams.push(stream);
    }
    // The only async worker remains responsive while all four NSS jobs block.
    assert_closed_without_response(&socket.path).await;
    drop(streams.pop());
    assert_closed_without_response(&socket.path).await;
    assert!(waits.try_recv().is_err());
    assert_eq!(socket.fixture.state.application_owners.count(), 4);
    drop(release);
    assert_eq!(
        socket
            .fixture
            .state
            .application_owners
            .drain(Duration::from_secs(5))
            .await,
        0
    );
    let records = socket.records();
    assert_eq!(records.len(), 4);
    assert_eq!(
        records
            .iter()
            .filter(|record| record["providerAudit"]["localOperation"]["outcome"] == "success")
            .count(),
        4
    );
    assert_eq!(
        records
            .iter()
            .filter(|record| record["reasonCode"] == "unavailable")
            .count(),
        0
    );
    drop(streams);
    socket.stop().await;
}

const LOCAL_REQUEST: &[u8] = b"POST /v1/local/identity-token HTTP/1.1\r\nHost: localhost\r\n\r\n";

async fn assert_closed_without_response(path: &Path) {
    let mut stream = UnixStream::connect(path).await.unwrap();
    let mut byte = [0; 1];
    let result = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut byte))
        .await
        .expect("excess connection closes immediately");
    assert!(matches!(result, Ok(0)) || result.is_err());
}

async fn await_connections(socket: &SocketFixture, count: usize) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while socket.connections.available_permits() != 32 - count {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn forged_identity_headers_cannot_replace_an_otherwise_served_peer() {
    let socket = SocketFixture::start(true).await;
    let (status, body) = socket.raw(b"POST /v1/local/identity-token HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer forged-identity-secret\r\nCookie: aab_session=forged-session\r\nX-Agent-Access-User: somebody-else\r\nX-AW-Identity-Token-SHA256: sha256:0000\r\n\r\n").await;
    assert_eq!(status, 200);
    assert_eq!(body, wire_fixture("success.json"));
    let records = socket.records();
    let (uid, name) = test_process_account();
    assert_eq!(
        records[0]["providerAudit"]["localOperation"],
        json!({
            "uid": uid, "accountName": name, "principalId": "alice", "outcome": "success"
        })
    );
    let text = serde_json::to_string(&records).unwrap();
    for supplied in [
        "forged-identity-secret",
        "forged-session",
        "somebody-else",
        "sha256:0000",
    ] {
        assert!(!text.contains(supplied));
    }
    socket.stop().await;
}

#[tokio::test]
async fn socket_accept_errors_retry_without_stopping_the_listener() {
    let socket = SocketFixture::start_options(
        true,
        true,
        None,
        Some(std::io::Error::from_raw_os_error(libc::EMFILE)),
        false,
    )
    .await;
    let (status, body) = tokio::time::timeout(Duration::from_secs(5), socket.raw(LOCAL_REQUEST))
        .await
        .unwrap();
    assert_eq!(status, 200);
    assert_eq!(body, wire_fixture("success.json"));
    assert!(!socket.task.as_ref().unwrap().is_finished());
    socket.stop().await;
}

#[tokio::test]
async fn idle_connections_are_capped_per_uid_and_release_capacity_without_audit() {
    let socket = SocketFixture::start(true).await;
    let mut idle = Vec::new();
    for _ in 0..4 {
        idle.push(UnixStream::connect(&socket.path).await.unwrap());
    }
    await_connections(&socket, 4).await;
    assert_closed_without_response(&socket.path).await;
    assert_eq!(socket.connections.available_permits(), 28);
    drop(idle.pop());
    await_connections(&socket, 3).await;
    assert_eq!(socket.raw(LOCAL_REQUEST).await.0, 200);
    drop(idle);
    await_connections(&socket, 0).await;
    assert_eq!(socket.records().len(), 1);
    socket.stop().await;
}

#[tokio::test]
async fn incomplete_disconnects_and_head_timeouts_are_not_audited_or_rate_charged() {
    let socket = SocketFixture::start(false).await;
    for request in [
        b"".as_slice(),
        b"POST /v1/local/identity-token HTTP/1.1\r\nHost: local".as_slice(),
    ]
    .into_iter()
    .cycle()
    .take(20)
    {
        let mut stream = UnixStream::connect(&socket.path).await.unwrap();
        stream.write_all(request).await.unwrap();
        stream.shutdown().await.unwrap();
        assert_eq!(stream.read(&mut [0; 1]).await.unwrap(), 0);
    }
    let mut oversized = UnixStream::connect(&socket.path).await.unwrap();
    oversized.write_all(&[b'x'; 8 * 1024]).await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), oversized.read(&mut [0; 1]))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    let mut timed_out = UnixStream::connect(&socket.path).await.unwrap();
    timed_out
        .write_all(b"POST /v1/local/identity-token HTTP/1.1\r\n")
        .await
        .unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(6), timed_out.read(&mut [0; 1]))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    assert!(socket.records().is_empty());
    for _ in 0..10 {
        assert_eq!(socket.raw(LOCAL_REQUEST).await.0, 403);
    }
    assert_eq!(socket.records().len(), 10);
    socket.stop().await;
}

#[tokio::test]
async fn completed_refusals_are_rate_limited_per_uid_without_additional_audits() {
    let socket = SocketFixture::start(false).await;
    for _ in 0..10 {
        let (status, body) = socket.raw(LOCAL_REQUEST).await;
        assert_eq!(status, 403);
        assert_eq!(body["error"], "os_account_refused");
    }
    for _ in 0..4 {
        let (status, body) = socket.raw(LOCAL_REQUEST).await;
        assert_eq!(status, 429);
        assert_eq!(body["error"], "rate_limited");
        assert_eq!(
            body["message"],
            "Too many local identity-token requests; try again in a minute."
        );
    }
    assert_eq!(socket.records().len(), 10);
    assert!(
        socket
            .records()
            .iter()
            .all(|record| record["reasonCode"] == "os_account_refused")
    );
    socket.stop().await;
}

#[tokio::test]
async fn global_connection_overload_does_not_wait_for_a_request_or_write_an_audit() {
    let captured = install_trace_capture().start();
    let socket = captured.run(SocketFixture::start(true)).await;
    assert_eq!(socket.connections.available_permits(), 32);
    let held = socket
        .connections
        .clone()
        .acquire_many_owned(32)
        .await
        .unwrap();
    // No request bytes: overload must not enter the five-second intake path.
    for _ in 0..5 {
        let (status, body) = tokio::time::timeout(Duration::from_secs(1), socket.raw(b""))
            .await
            .unwrap();
        assert_eq!(status, 503);
        assert_eq!(body, wire_fixture("unavailable.json"));
    }
    assert!(socket.records().is_empty());
    assert_eq!(socket.fixture.state.application_owners.count(), 0);
    let warnings = captured
        .take_events()
        .into_iter()
        .filter(|event| event["event"] == "local_socket_connections_full")
        .collect::<Vec<_>>();
    assert_eq!(
        warnings,
        [json!({
            "level": "WARN",
            "event": "local_socket_connections_full",
            "message": "local socket connection pool is full; excess connections receive a best-effort unavailable response without an operation audit"
        })],
        "one fixed-text warning, with no peer, account, request or secret fields"
    );
    drop(held);
    assert_eq!(socket.raw(LOCAL_REQUEST).await.0, 200);
    socket.stop().await;
}

#[tokio::test]
async fn full_uid_table_closes_new_peers_before_intake_and_warns_once_without_audit() {
    let captured = install_trace_capture().start();
    let socket = captured
        .run(SocketFixture::start_options(true, true, None, None, true))
        .await;
    // Seeded windows belong to 1,024 other UIDs. These real connections still
    // use kernel peer credentials, without a request head or account lookup.
    for _ in 0..5 {
        assert_closed_without_response(&socket.path).await;
    }
    assert_eq!(socket.connections.available_permits(), 32);
    assert_eq!(socket.lookups.available_permits(), 4);
    assert_eq!(socket.fixture.state.application_owners.count(), 0);
    assert!(socket.records().is_empty());
    assert!(!socket.task.as_ref().unwrap().is_finished());
    let warnings = captured
        .take_events()
        .into_iter()
        .filter(|event| event["event"] == "local_socket_uid_table_full")
        .collect::<Vec<_>>();
    assert_eq!(
        warnings,
        [json!({
            "level": "WARN",
            "event": "local_socket_uid_table_full",
            "message": "local socket UID table is full; connections from new UIDs are closed without an operation audit"
        })],
        "one fixed-text warning, with no peer, account, request or secret fields"
    );
    socket.stop().await;
}

#[tokio::test]
async fn global_account_lookup_overload_is_audited_and_does_not_release_a_token() {
    let socket = SocketFixture::start(true).await;
    assert_eq!(socket.lookups.available_permits(), 4);
    let held = socket.lookups.clone().acquire_many_owned(4).await.unwrap();
    let (status, body) = socket.raw(LOCAL_REQUEST).await;
    assert_eq!(status, 503);
    assert_eq!(body, wire_fixture("unavailable.json"));
    assert_eq!(socket.records().len(), 1);
    assert_eq!(socket.records()[0]["reasonCode"], "unavailable");
    drop(held);
    assert_eq!(socket.raw(LOCAL_REQUEST).await.0, 200);
    socket.stop().await;
}

struct UnknownAccount;
impl crate::local_socket::Accounts for UnknownAccount {
    fn name(&self, _: u32) -> Option<String> {
        None
    }
    fn uid(&self, _: &str) -> Option<u32> {
        None
    }
}

#[tokio::test]
async fn unknown_os_account_is_refused_over_the_wire() {
    let socket =
        SocketFixture::start_with_accounts(true, true, Some(Arc::new(UnknownAccount))).await;
    let (status, body) = socket.raw(LOCAL_REQUEST).await;
    assert_eq!(status, 403);
    assert_eq!(body["error"], "os_account_unknown");
    assert_eq!(
        socket.records()[0]["providerAudit"]["localOperation"]["principalId"],
        Value::Null
    );
    socket.stop().await;
}

#[tokio::test]
async fn reachable_store_refusals_keep_their_wire_code_and_audit_principal() {
    for expected in [
        "no_matching_account",
        "identity_token_unavailable",
        "principal_disabled",
        "identity_access_paused",
        "identity_access_missing",
        "account_username_awaiting_confirmation",
        "account_username_reserved",
        "group_limit_exceeded",
        "unavailable",
    ] {
        let socket = SocketFixture::start(true).await;
        let runtime = socket.fixture.state.current().runtime.clone();
        let store = runtime.managed_store().unwrap();
        match expected {
            "no_matching_account" => {
                store
                    .set_account_username_setting(
                        "alice",
                        &agent_access_core::AccountUsernameSetting::ManualNone,
                        "admin",
                    )
                    .await
                    .unwrap()
                    .unwrap();
            }
            "identity_token_unavailable" => {
                store.remove_identity_token("alice").await.unwrap();
            }
            "principal_disabled" => {
                store.set_principal_enabled("alice", false).await.unwrap();
            }
            "identity_access_paused" => {
                let version = store.identity_access("alice").await.unwrap().version;
                store
                    .set_identity_access_paused("alice", true, version, "admin")
                    .await
                    .unwrap();
            }
            "identity_access_missing" => {
                socket
                    .fixture
                    .database
                    .store()
                    .pg_client()
                    .await
                    .execute(
                        "DELETE FROM principal_identity_access WHERE principal_id = 'alice'",
                        &[],
                    )
                    .await
                    .unwrap();
            }
            "account_username_awaiting_confirmation" | "account_username_reserved" => {
                let (_, name) = test_process_account();
                let mut config = runtime.config().clone();
                if expected == "account_username_reserved" {
                    config.usernames.reserved_names = vec![name];
                } else {
                    config.usernames.existing_usernames = vec![name];
                }
                store.configure_account_usernames(
                    agent_access_core::AccountUsernamePolicy::from_config(&config).unwrap(),
                );
            }
            "group_limit_exceeded" => {
                let contexts =
                    agent_access_core::ConfiguredExecutionContexts::from_config(None).unwrap();
                for n in 0..257 {
                    let group = format!("local-group-{n}");
                    store
                        .create_group(
                            agent_access_core::GroupWriteRequest {
                                group_id: group.clone(),
                                display_name: None,
                                description: None,
                                auto_enroll_new_microsoft_users: false,
                                agent_token_issuance: Default::default(),
                                created_by: "admin".into(),
                            },
                            &contexts,
                        )
                        .await
                        .unwrap();
                    store.add_group("alice", &group, "admin").await.unwrap();
                }
            }
            "unavailable" => {
                socket.fixture.database.store().pg_client().await.execute("UPDATE principal_identity_tokens SET ciphertext = decode('00','hex') WHERE principal_id = 'alice'", &[]).await.unwrap();
            }
            _ => unreachable!(),
        }
        let (status, body) = socket.raw(LOCAL_REQUEST).await;
        assert_eq!(
            status,
            if expected == "unavailable" { 503 } else { 403 },
            "{expected}"
        );
        assert_eq!(body["error"], expected);
        assert!(body.get("identityToken").is_none());
        let records = socket.records();
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0]["providerAudit"]["localOperation"]["outcome"],
            expected
        );
        assert_eq!(
            records[0]["providerAudit"]["localOperation"]["principalId"],
            if expected == "no_matching_account" {
                Value::Null
            } else {
                json!("alice")
            }
        );
        assert!(
            !serde_json::to_string(&records).unwrap().contains(
                wire_fixture("success.json")["identityToken"]
                    .as_str()
                    .unwrap()
            )
        );
        if expected == "group_limit_exceeded" {
            store
                .remove_group("alice", "local-group-256")
                .await
                .unwrap();
            assert_eq!(socket.raw(LOCAL_REQUEST).await.0, 200);
        }
        socket.stop().await;
    }
}

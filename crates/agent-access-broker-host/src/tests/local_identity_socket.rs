//! Real Unix sockets and kernel credentials; the success fixture changes only
//! its simulated Broker UID, never the connecting process or account database.
use super::*;
use crate::local_socket::{BoundLocalSocket, test_process_account};
use agent_access_core::LocalSocketConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio_util::sync::CancellationToken;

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
        let (shutdown, wait) = tokio::sync::oneshot::channel();
        let state = fixture.state.clone();
        let force = CancellationToken::new();
        let task = tokio::spawn(socket.serve(
            state,
            async {
                let _ = wait.await;
            },
            force.clone(),
        ));
        Self {
            fixture,
            _directory: directory,
            path,
            force,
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
async fn successful_local_token_is_audited_before_release_and_audit_failure_withholds_it() {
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
    assert_eq!(status, 503);
    assert_eq!(body, wire_fixture("unavailable.json"));
    assert!(body.get("identityToken").is_none());
    conn.execute_batch("DROP TRIGGER fail_local_audit").unwrap();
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
    inputs.push(
        format!(
            "POST /v1/local/identity-token HTTP/1.1\r\nX-Test: {}",
            "x".repeat(8192)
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
async fn forced_shutdown_while_waiting_for_headers_keeps_one_audited_owner() {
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
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["reasonCode"], "request_invalid");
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
    let (status, body) = socket.raw(request).await;
    assert_eq!(status, 503);
    assert_eq!(body, wire_fixture("unavailable.json"));
    drop(streams.pop());
    let (status, _) = socket.raw(request).await;
    assert_eq!(
        status, 503,
        "disconnect must not release a running NSS permit"
    );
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
    assert_eq!(records.len(), 6);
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
        2
    );
    drop(streams);
    socket.stop().await;
}

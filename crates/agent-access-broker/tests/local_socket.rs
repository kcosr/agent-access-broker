//! Real executable startup, CLI override, reload and local-listener wiring.
#![cfg(target_os = "linux")]

#[path = "support/postgresql.rs"]
mod postgresql;
use postgresql::{Database, connection, store};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::Value;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Fixture {
    database: Database,
    directory: tempfile::TempDir,
    config: PathBuf,
    socket: PathBuf,
    logs: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let directory = tempfile::tempdir_in("/tmp").unwrap();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let key = directory.path().join("key");
        fs::write(&key, URL_SAFE_NO_PAD.encode([31_u8; 32])).unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        let fixture = Self {
            database: Database::new_blocking(),
            config: directory.path().join("broker.toml"),
            socket: directory.path().join("override.sock"),
            logs: directory.path().join("broker.log"),
            directory,
        };
        fixture.write_config("configured-first.sock");
        let provision = store(
            &fixture.config,
            &["--local-socket", fixture.socket.to_str().unwrap(), "init"],
        );
        assert!(
            provision.status.success(),
            "{}",
            String::from_utf8_lossy(&provision.stderr)
        );
        fixture
    }

    fn write_config(&self, socket_name: &str) {
        let path = |name: &str| self.directory.path().join(name).display().to_string();
        fs::write(
            &self.config,
            format!(
                r#"
[deployment]
environment = "test"
[identity]
mode = "required"
authority = "managed"
[[identity.sources]]
name = "broker"
type = "broker_tokens"
header = "Authorization"
scheme = "Bearer"
[managed_store]
type = "postgresql"
deployment_id = "f191552a-ee59-44d6-81cf-d96be4b20214"
{database}
[broker_tokens]
hash_key_ref = {hash_key:?}
[credential_encryption]
active_key = "fixture"
[[credential_encryption.keys]]
id = "fixture"
provider = "file"
path = {key:?}
[policy]
authority = "toml"
default_decision = "deny"
[audit]
type = "jsonl"
path = {audit:?}
[limits]
upload_spool_dir = {spool:?}
[local_socket]
path = {configured_socket:?}
operations = ["identity_token"]
"#,
                database = connection(&self.database),
                hash_key = format!("file:{}", path("key")),
                key = path("key"),
                audit = path("audit.jsonl"),
                spool = path("spool"),
                configured_socket = path(socket_name)
            ),
        )
        .unwrap();
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_agent-access-broker"));
        command
            .arg("--config")
            .arg(&self.config)
            .args(["serve", "--listen", "127.0.0.1:0", "--local-socket"])
            .arg(&self.socket)
            .args(["--shutdown-timeout-ms", "1000"])
            .env("RUST_LOG", "info")
            .stdin(Stdio::null());
        command
    }

    fn read_refusal(&self) -> Value {
        let mut stream = UnixStream::connect(&self.socket).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        stream
            .write_all(b"POST /v1/local/identity-token HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        let (head, body) = response.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("HTTP/1.1 403 "));
        assert!(head.contains("Cache-Control: no-store"));
        serde_json::from_str(body).unwrap()
    }
}

struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn signal(process: &mut Process, name: &str) {
    assert!(process.0.try_wait().unwrap().is_none());
    assert!(
        Command::new("kill")
            .arg(name)
            .arg(process.0.id().to_string())
            .status()
            .unwrap()
            .success()
    );
}

fn await_condition(logs: &Path, mut check: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !check() {
        assert!(
            Instant::now() < deadline,
            "fixture deadline exceeded: {}",
            fs::read_to_string(logs).unwrap()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn cli_socket_override_is_served_and_survives_configuration_reload() {
    let fixture = Fixture::new();
    let mut process = Process(
        fixture
            .command()
            .stdout(Stdio::null())
            .stderr(fs::File::create(&fixture.logs).unwrap())
            .spawn()
            .unwrap(),
    );
    await_condition(&fixture.logs, || {
        assert!(
            process.0.try_wait().unwrap().is_none(),
            "{}",
            fs::read_to_string(&fixture.logs).unwrap()
        );
        fixture.socket.exists()
    });
    assert!(
        !fixture
            .directory
            .path()
            .join("configured-first.sock")
            .exists()
    );
    let inode = fs::metadata(&fixture.socket).unwrap().ino();
    assert_eq!(fixture.read_refusal()["error"], "os_account_refused");
    fixture.write_config("configured-after-reload.sock");
    signal(&mut process, "-USR2");
    await_condition(&fixture.logs, || {
        assert!(
            process.0.try_wait().unwrap().is_none(),
            "{}",
            fs::read_to_string(&fixture.logs).unwrap()
        );
        fs::read_to_string(&fixture.logs)
            .unwrap()
            .lines()
            .any(|line| {
                serde_json::from_str::<Value>(line).is_ok_and(|event| {
                    event["event"] == "config_reload_completed" && event["activeGeneration"] == 2
                })
            })
    });
    assert_eq!(fs::metadata(&fixture.socket).unwrap().ino(), inode);
    assert!(
        !fixture
            .directory
            .path()
            .join("configured-after-reload.sock")
            .exists()
    );
    assert_eq!(fixture.read_refusal()["error"], "os_account_refused");
    signal(&mut process, "-TERM");
    await_condition(&fixture.logs, || process.0.try_wait().unwrap().is_some());
    assert!(process.0.wait().unwrap().success());
    assert!(!fixture.socket.exists());
    let audits = fs::read_to_string(fixture.directory.path().join("audit.jsonl")).unwrap();
    let local = audits
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|record| record["action"] == "local.identity_token")
        .collect::<Vec<_>>();
    assert_eq!(local.len(), 2);
    for record in &local {
        assert_eq!(
            record["providerAudit"]["localOperation"]["outcome"],
            "os_account_refused"
        );
        assert!(record["providerAudit"]["localOperation"]["uid"].is_u64());
        assert_eq!(
            record["providerAudit"]["localOperation"]["principalId"],
            Value::Null
        );
    }
}

#[test]
fn stale_socket_startup_error_explains_safe_operator_recovery() {
    let fixture = Fixture::new();
    drop(UnixListener::bind(&fixture.socket).unwrap());
    let inode = fs::metadata(&fixture.socket).unwrap().ino();
    let stdout = fixture.directory.path().join("stdout");
    let mut process = Process(
        fixture
            .command()
            .stdout(fs::File::create(&stdout).unwrap())
            .stderr(fs::File::create(&fixture.logs).unwrap())
            .spawn()
            .unwrap(),
    );
    await_condition(&fixture.logs, || process.0.try_wait().unwrap().is_some());
    assert_eq!(process.0.wait().unwrap().code(), Some(1));
    assert!(fs::read(&stdout).unwrap().is_empty());
    let error = fs::read_to_string(&fixture.logs).unwrap();
    assert!(error.contains("verify no Broker is using this path"));
    assert!(error.contains("remove any stale socket left by a stopped Broker"));
    assert!(error.contains("never remove a live socket"));
    assert_eq!(fs::metadata(&fixture.socket).unwrap().ino(), inode);
}

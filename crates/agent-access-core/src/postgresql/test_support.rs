//! PostgreSQL fixtures. Every cluster belongs to its test and has a private
//! data directory, CA and login. No environment database URL is consulted.
//! Set `AGENT_ACCESS_TEST_PG_BIN` to the directory containing the server tools
//! if they are not on PATH. The executable tests also require OpenSSL.

#[path = "test_fixture.rs"]
mod fixture;
pub use fixture::{FixtureHandle, ManagedFixture};

use super::config::{PostgresqlConfig, PostgresqlTls};
use std::env;
use std::fs;
use std::io::Write;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use uuid::Uuid;

/// Connect directly to an isolated database using the production client's
/// TLS, authentication, admission and asynchronous protocol processing.
pub async fn test_client(config: &PostgresqlConfig) -> tokio_postgres::Client {
    let client = super::driver::test_client(config).await;
    // This helper connects only to private test postmasters, outside the
    // serving pools. Fixture queries use the product's trusted search path.
    client
        .batch_execute("SET search_path = pg_catalog,main,pg_temp")
        .await
        .expect("PostgreSQL test search path");
    client
}

pub struct Database {
    root: TempDir,
    config: PostgresqlConfig,
    child: Option<Child>,
}

fn available_port() -> u16 {
    TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[derive(Debug, PartialEq, Eq)]
enum StartupFailure {
    PortInUse,
    Permissions,
    Resources,
    Configuration,
    Other,
}

// The fixture always starts with the C locale. Classify the private log
// locally. It can contain server paths and values from prior test activity.
fn startup_failure(log: &str) -> StartupFailure {
    if log.lines().any(|line| {
        line.contains("could not bind IPv4 address") && line.contains("Address already in use")
    }) {
        StartupFailure::PortInUse
    } else if log.contains("Permission denied") {
        StartupFailure::Permissions
    } else if [
        "No space left on device",
        "Cannot allocate memory",
        "Too many open files",
        "Resource temporarily unavailable",
    ]
    .iter()
    .any(|message| log.contains(message))
    {
        StartupFailure::Resources
    } else if log.contains("configuration file")
        || log.contains("could not load server certificate")
    {
        StartupFailure::Configuration
    } else {
        StartupFailure::Other
    }
}

fn bin(name: &str) -> Command {
    let mut cmd = if let Some(dir) = env::var_os("AGENT_ACCESS_TEST_PG_BIN") {
        let dir = PathBuf::from(dir);
        let mut cmd = Command::new(dir.join(name));
        let lib = dir.join("../lib");
        if lib.is_dir() {
            cmd.env("LD_LIBRARY_PATH", lib);
        }
        cmd
    } else {
        Command::new(name)
    };
    for key in env::vars_os().map(|(k, _)| k) {
        if key.as_encoded_bytes().starts_with(b"PG") {
            cmd.env_remove(key);
        }
    }
    cmd.env("LC_ALL", "C").env("TZ", "UTC").stdin(Stdio::null());
    cmd
}

fn run(dir: &Path, cmd: &mut Command) {
    let result = cmd.current_dir(dir).output().unwrap_or_else(|err| {
        panic!("Cannot run {:?} in test database setup ({err}). Check AGENT_ACCESS_TEST_PG_BIN and OpenSSL.", cmd.get_program())
    });
    assert!(
        result.status.success(),
        "test fixture {:?} failed ({})",
        cmd.get_program(),
        result.status
    );
}

fn certificates(dir: &Path) {
    let key = [
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
    ];
    run(
        dir,
        Command::new("openssl")
            .args(["req", "-new", "-x509"])
            .args(key)
            .args([
                "-days",
                "2",
                "-subj",
                "/CN=Broker test CA",
                "-keyout",
                "ca.key",
                "-out",
                "ca.crt",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
            ]),
    );
    run(
        dir,
        Command::new("openssl")
            .args(["req", "-new"])
            .args(key)
            .args([
                "-subj",
                "/CN=Broker test server",
                "-keyout",
                "data/server.key",
                "-out",
                "server.csr",
            ]),
    );
    fs::write(dir.join("server.ext"),
        "basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n").unwrap();
    run(
        dir,
        Command::new("openssl").args([
            "x509",
            "-req",
            "-in",
            "server.csr",
            "-CA",
            "ca.crt",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-days",
            "2",
            "-extfile",
            "server.ext",
            "-out",
            "data/server.crt",
        ]),
    );
    fs::remove_file(dir.join("ca.key")).unwrap();
    private_file(&dir.join("data/server.key"));
}

fn private_file(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    #[cfg(not(unix))]
    let _ = path;
}

impl Database {
    pub async fn new() -> Self {
        tokio::task::spawn_blocking(Self::new_blocking)
            .await
            .unwrap()
    }

    /// Only call on an ordinary test thread or within `spawn_blocking`.
    pub fn new_blocking() -> Self {
        let root = tempfile::Builder::new()
            .prefix("broker-db-")
            .tempdir()
            .unwrap();
        let dir = root.path();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        run(
            dir,
            bin("initdb").args([
                "-D",
                "data",
                "--username=fixture_admin",
                "--encoding=UTF8",
                "--no-sync",
                "--locale=C",
                "--auth=reject",
                "--no-instructions",
            ]),
        );
        certificates(dir);
        let password_file = dir.join("password");
        let password = Uuid::new_v4().simple().to_string();
        fs::write(&password_file, &password).unwrap();
        private_file(&password_file);
        // Bootstrap offline. The administrator cannot log in over the network.
        // Never put the generated password in a command argument or a log.
        let mut bootstrap = bin("postgres")
            .args([
                "--single",
                "-D",
                "data",
                "-c",
                "password_encryption=scram-sha-256",
                "postgres",
            ])
            .current_dir(dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        writeln!(bootstrap.stdin.take().unwrap(), "CREATE ROLE broker LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD '{password}';\nCREATE ROLE broker_service LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD '{password}';\nCREATE DATABASE broker_test OWNER broker;").unwrap();
        let output = bootstrap.wait_with_output().unwrap();
        assert!(
            output.status.success() && !output.stderr.windows(6).any(|s| s == b"ERROR:"),
            "offline database setup failed"
        );
        fs::write(dir.join("data/pg_hba.conf"), "hostssl broker_test broker,broker_service 127.0.0.1/32 scram-sha-256\nhost all all all reject\nlocal all all reject\n").unwrap();
        let config = PostgresqlConfig {
            host: "127.0.0.1".into(),
            port: available_port(),
            database: "broker_test".into(),
            user: "broker".into(),
            tls: PostgresqlTls::Verify,
            ca_file: Some(dir.join("ca.crt")),
            client_cert_file: None,
            client_key_file: None,
            password_file: Some(password_file),
            request_snapshot_poll_interval: super::config::default_request_snapshot_poll_interval(),
            request_snapshot_refresh_interval:
                super::config::default_request_snapshot_refresh_interval(),
            request_snapshot_max_age: super::config::default_request_snapshot_max_age(),
            policy_max_age: None,
            max_data_connections: super::config::default_max_data_connections(),
            fixture: None,
        };
        let mut db = Self {
            root,
            config,
            child: None,
        };
        db.start_unpublished();
        db
    }

    // PostgreSQL binds its own socket. Another worker can claim the
    // chosen address between closing our listener and starting the child.
    // Only a new fixture can pick another port, never a published restart.
    fn start_unpublished(&mut self) {
        for _ in 0..3 {
            match self.try_start() {
                Ok(()) => return,
                Err(StartupFailure::PortInUse) => self.config.port = available_port(),
                Err(error) => panic!("private PostgreSQL server exited during startup ({error:?})"),
            }
        }
        self.start();
    }

    pub fn config(&self) -> &PostgresqlConfig {
        &self.config
    }

    /// Restart the same private server, preserving committed data and address.
    pub fn start(&mut self) {
        self.try_start()
            .expect("private PostgreSQL server exited during startup");
    }

    fn try_start(&mut self) -> Result<(), StartupFailure> {
        assert!(self.child.is_none());
        let dir = self.root.path();
        let log = fs::File::create(dir.join("postgres.log")).unwrap();
        let child = bin("postgres")
            .current_dir(dir)
            .args([
                "-D",
                "data",
                "-h",
                "127.0.0.1",
                "-p",
                &self.config.port.to_string(),
                "-c",
                "unix_socket_directories=",
                "-c",
                "ssl=on",
                "-c",
                "ssl_min_protocol_version=TLSv1.2",
                "-c",
                "shared_buffers=8MB",
                "-c",
                "log_statement=none",
                "-c",
                "log_min_error_statement=panic",
                "-c",
                "log_parameter_max_length_on_error=0",
            ])
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .unwrap();
        self.child = Some(child);
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let process = self.child.as_mut().unwrap();
            if process.try_wait().unwrap().is_some() {
                self.child = None;
                let log = fs::read_to_string(dir.join("postgres.log")).unwrap_or_default();
                return Err(startup_failure(&log));
            }
            if let Ok(pid) = fs::read_to_string(dir.join("data/postmaster.pid"))
                && pid.lines().next().and_then(|s| s.parse::<u32>().ok()) == Some(process.id())
                && pid.lines().nth(7).is_some_and(|s| s.trim() == "ready")
            {
                return Ok(());
            }
            assert!(
                Instant::now() < deadline,
                "private PostgreSQL server did not become ready"
            );
            std::thread::sleep(Duration::from_millis(15));
        }
    }

    pub fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            if matches!(child.try_wait(), Ok(None)) {
                let stopped = bin("pg_ctl")
                    .current_dir(self.root.path())
                    .args(["-D", "data", "-m", "fast", "-w", "-t", "10", "stop"])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
                if !stopped.is_ok_and(|s| s.success()) {
                    let _ = child.kill();
                }
            }
            let _ = child.wait();
        }
    }
}

impl Drop for Database {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
#[tokio::test]
async fn only_an_unpublished_fixture_reselects_a_contested_port() {
    let mut db = Database::new().await;
    db.stop();
    let contender = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = contender.local_addr().unwrap().port();
    db.config.port = port;
    // The same-address restart path reports the collision without moving.
    assert_eq!(db.try_start(), Err(StartupFailure::PortInUse));
    assert_eq!(db.config.port, port);
    // A newly allocated fixture can resolve it before exporting config.
    db.start_unpublished();
    assert_ne!(db.config.port, port);
    let client = test_client(db.config()).await;
    let bound: i32 = client
        .query_one("SELECT inet_server_port()", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(bound, i32::from(db.config.port));
    assert_eq!(
        startup_failure("server failed after listen"),
        StartupFailure::Other
    );
    assert_eq!(
        startup_failure("could not bind IPv4 address: Permission denied"),
        StartupFailure::Permissions
    );
}

#[cfg(test)]
#[tokio::test]
async fn fixture_restarts_on_the_same_private_address_and_cleans_up() {
    let mut db = Database::new().await;
    let config = db.config().clone();
    let directory = db.root.path().to_owned();
    db.stop();
    db.start();
    assert_eq!(&config, db.config());
    drop(db);
    assert!(!directory.exists());
}

#[cfg(test)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn independent_test_servers_can_use_the_same_names_concurrently() {
    use super::driver::{Class, Driver};
    use tokio_postgres::types::Type;

    async fn populate(driver: &Driver, tag: &str) {
        let tx = driver.begin(Class::Offline).await.unwrap();
        tx.execute_typed("CREATE TABLE public.marker (value text PRIMARY KEY)", &[])
            .await
            .unwrap();
        tx.execute_typed(
            "INSERT INTO public.marker VALUES ($1)",
            &[(&tag, Type::TEXT)],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    async fn read(driver: &Driver) -> String {
        let tx = driver.begin(Class::Read).await.unwrap();
        let row = tx
            .query_typed_one("SELECT value FROM public.marker", &[])
            .await
            .unwrap();
        tx.commit().await.unwrap();
        row.try_get(0).unwrap()
    }

    let (mut a, b) = tokio::join!(Database::new(), Database::new());
    assert_ne!(a.root.path(), b.root.path());
    assert_ne!(a.config().port, b.config().port);
    let first = Driver::new(a.config());
    let second = Driver::new(b.config());
    tokio::join!(populate(&first, "first"), populate(&second, "second"));
    assert_eq!(read(&first).await, "first");
    assert_eq!(read(&second).await, "second");
    let mut mismatched = a.config().clone();
    mismatched.port = b.config().port;
    assert!(Driver::new(&mismatched).probe().await.is_err());
    drop(first);
    a.stop();
    assert_eq!(read(&second).await, "second");
}

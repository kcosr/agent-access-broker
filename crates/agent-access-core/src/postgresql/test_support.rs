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
        let port = TcpListener::bind(("127.0.0.1", 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let config = PostgresqlConfig {
            host: "127.0.0.1".into(),
            port,
            database: "broker_test".into(),
            user: "broker".into(),
            tls: PostgresqlTls::Verify,
            ca_file: Some(dir.join("ca.crt")),
            client_cert_file: None,
            client_key_file: None,
            password_file: Some(password_file),
            fixture: None,
        };
        let mut db = Self {
            root,
            config,
            child: None,
        };
        db.start();
        db
    }

    pub fn config(&self) -> &PostgresqlConfig {
        &self.config
    }

    /// Restart the same private server, preserving committed data and address.
    pub fn start(&mut self) {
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
            assert!(
                process.try_wait().unwrap().is_none(),
                "private PostgreSQL server exited during startup"
            );
            if let Ok(pid) = fs::read_to_string(dir.join("data/postmaster.pid"))
                && pid.lines().next().and_then(|s| s.parse::<u32>().ok()) == Some(process.id())
                && pid.lines().nth(7).is_some_and(|s| s.trim() == "ready")
            {
                break;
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

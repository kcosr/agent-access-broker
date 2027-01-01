//! A physical client owns exactly one protocol task. Cancelling a checkout,
//! failing admission, or evicting the client also tears down that task.
use std::{
    ffi::OsString,
    fs::OpenOptions,
    future::poll_fn,
    io::Read,
    path::Path,
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant as StdInstant, SystemTime},
};

use rustls::{
    ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{self, WebPkiSupportedAlgorithms},
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpStream, lookup_host},
    sync::{OwnedSemaphorePermit, Semaphore},
    task::JoinHandle,
    time::{Instant, timeout_at},
};
use tokio_postgres::{
    Client, Config, Connection, NoTls,
    config::{ChannelBinding, SslMode},
    tls::MakeTlsConnect,
};
use tokio_postgres_rustls::MakeRustlsConnect;
use tokio_util::task::AbortOnDropHandle;
use zeroize::Zeroizing;

use super::{DriverError, Outcome, error::Fault};
use crate::postgresql::config::{PostgresqlConfig, PostgresqlTls};

pub(super) const CONNECT: Duration = Duration::from_secs(3);
const PASSWORD_BYTES: u64 = 64 * 1024;
const KEY_BYTES: u64 = 1024 * 1024;
const CERT_BYTES: u64 = 4 * 1024 * 1024;

pub(super) struct Physical {
    pub(super) client: Client,
    pub(super) task: AbortOnDropHandle<()>,
    pub(super) epoch: u64,
    pub(super) lifetime: Duration,
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) async fn test_client(config: &PostgresqlConfig) -> Client {
    let socket = tokio::time::timeout(
        CONNECT,
        Physical::connect(Arc::new(config.clone()), Arc::new(Semaphore::new(1)), 0),
    )
    .await
    .expect("PostgreSQL fixture connect timeout")
    .expect("PostgreSQL fixture connection");
    // Test callers need a raw connection to inspect durable state. The
    // normal protocol pump ends when the last client is dropped.
    drop(socket.task.detach());
    socket.client
}

fn pump<S, T>(mut connection: Connection<S, T>) -> JoinHandle<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        // Awaiting Connection directly logs server notices, which can include
        // arbitrary SQL values. No managed operation consumes async messages.
        while let Some(Ok(_)) = poll_fn(|cx| connection.poll_message(cx)).await {}
    })
}

async fn prepare_attempt(
    settings: Arc<PostgresqlConfig>,
    capacity: Arc<Semaphore>,
) -> Result<(Config, Option<MakeRustlsConnect>, OwnedSemaphorePermit), DriverError> {
    // If the async attempt times out during file I/O, retain its capacity
    // in the blocking worker until it actually exits.
    let permit = capacity
        .acquire_owned()
        .await
        .map_err(|_| DriverError::unavailable())?;
    tokio::task::spawn_blocking(move || prepare(&settings).map(|(cfg, tls)| (cfg, tls, permit)))
        .await
        .map_err(|_| DriverError::unavailable())?
}

fn connect_error() -> DriverError {
    DriverError::new(Outcome::Unavailable, Fault::Connect)
}

async fn probe_dial(
    deadline: Instant,
    dial: impl Future<Output = std::io::Result<TcpStream>>,
) -> Result<TcpStream, DriverError> {
    use std::io::ErrorKind;

    if Instant::now() >= deadline {
        return Err(connect_error());
    }
    match timeout_at(deadline, dial).await {
        Ok(Ok(socket)) => Ok(socket),
        Ok(Err(error))
            if !matches!(
                error.kind(),
                ErrorKind::ConnectionRefused
                    | ErrorKind::HostUnreachable
                    | ErrorKind::NetworkUnreachable
                    | ErrorKind::TimedOut
            ) =>
        {
            Err(connect_error())
        }
        _ => Err(DriverError::new(Outcome::Unavailable, Fault::ProbeDial)),
    }
}

#[cfg(test)]
#[tokio::test]
async fn only_tcp_refusal_unreachable_or_timeout_during_the_actual_dial_qualifies() {
    use std::{future, io::ErrorKind};
    for (kind, qualifies) in [
        (ErrorKind::ConnectionRefused, true),
        (ErrorKind::HostUnreachable, true),
        (ErrorKind::NetworkUnreachable, true),
        (ErrorKind::TimedOut, true),
        (ErrorKind::ConnectionReset, false),
        (ErrorKind::UnexpectedEof, false),
        (ErrorKind::PermissionDenied, false),
    ] {
        let error = probe_dial(Instant::now() + CONNECT, future::ready(Err(kind.into())))
            .await
            .unwrap_err();
        assert_eq!(error.is_probe_dial_failure(), qualifies, "{kind:?}");
        assert!(!error.is_connection_limit());
    }
    let expired = probe_dial(Instant::now(), future::pending())
        .await
        .unwrap_err();
    assert!(!expired.is_probe_dial_failure());
    let timed_out = probe_dial(
        Instant::now() + Duration::from_millis(30),
        future::pending(),
    )
    .await
    .unwrap_err();
    assert!(timed_out.is_probe_dial_failure());
}

impl Physical {
    pub(super) async fn connect(
        settings: Arc<PostgresqlConfig>,
        capacity: Arc<Semaphore>,
        epoch: u64,
    ) -> Result<Self, DriverError> {
        let (cfg, tls, _permit) = prepare_attempt(settings, capacity).await?;
        let (client, task) = match tls {
            Some(tls) => {
                let (client, conn) = cfg.connect(tls).await.map_err(DriverError::startup)?;
                (client, pump(conn))
            }
            None => {
                let (client, conn) = cfg.connect(NoTls).await.map_err(DriverError::startup)?;
                (client, pump(conn))
            }
        };
        Self::admit(client, task, epoch).await
    }

    // Config::connect combines the dial, TLS and login behind the same error
    // type. Keep the fresh probe's TCP phase explicit, using the same config,
    // TLS server name, admission checks and one deadline for the whole probe.
    pub(super) async fn probe(
        settings: Arc<PostgresqlConfig>,
        capacity: Arc<Semaphore>,
        epoch: u64,
    ) -> Result<Self, DriverError> {
        let deadline = Instant::now() + CONNECT;
        let (cfg, tls, _permit) = timeout_at(deadline, prepare_attempt(settings.clone(), capacity))
            .await
            .map_err(|_| connect_error())??;
        let addresses = timeout_at(
            deadline,
            lookup_host((settings.host.as_str(), settings.port)),
        )
        .await
        .map_err(|_| connect_error())?
        .map_err(|_| connect_error())?
        .collect::<Vec<_>>();
        let socket = probe_dial(deadline, TcpStream::connect(addresses.as_slice())).await?;
        socket.set_nodelay(true).map_err(|_| connect_error())?;
        let login = async {
            let (client, task) = match tls {
                Some(mut connector) => {
                    let tls = <MakeRustlsConnect as MakeTlsConnect<TcpStream>>::make_tls_connect(
                        &mut connector,
                        &settings.host,
                    )
                    .map_err(|_| cert_error())?;
                    let (client, conn) = cfg
                        .connect_raw(socket, tls)
                        .await
                        .map_err(DriverError::startup)?;
                    (client, pump(conn))
                }
                None => {
                    let (client, conn) = cfg
                        .connect_raw(socket, NoTls)
                        .await
                        .map_err(DriverError::startup)?;
                    (client, pump(conn))
                }
            };
            Self::admit(client, task, epoch).await
        };
        timeout_at(deadline, login)
            .await
            .map_err(|_| connect_error())?
    }

    async fn admit(client: Client, task: JoinHandle<()>, epoch: u64) -> Result<Self, DriverError> {
        let socket = Self {
            client,
            task: AbortOnDropHandle::new(task),
            epoch,
            lifetime: Duration::from_secs(300 - u64::from(rand::random::<u8>() % 31)),
        };
        let admission = socket
            .client
            .query_typed_one(
                "SELECT NOT pg_catalog.pg_is_in_recovery()
                AND pg_catalog.current_setting('transaction_read_only')='off',
              pg_catalog.current_setting('server_version_num')::integer >= 160000
                AND pg_catalog.current_setting('server_encoding')='UTF8'
                AND pg_catalog.current_setting('client_encoding')='UTF8'",
                &[],
            )
            .await
            .map_err(DriverError::connect)?;
        if !admission
            .try_get::<_, bool>(0)
            .map_err(DriverError::connect)?
        {
            return Err(DriverError::new(Outcome::Unavailable, Fault::Primary));
        }
        if !admission
            .try_get::<_, bool>(1)
            .map_err(DriverError::connect)?
        {
            return Err(DriverError::new(Outcome::Failed, Fault::Configuration));
        }
        Ok(socket)
    }
}

fn file_error() -> DriverError {
    DriverError::new(Outcome::Unavailable, Fault::CredentialFile)
}
fn cert_error() -> DriverError {
    DriverError::new(Outcome::Unavailable, Fault::Certificate)
}

fn read_file(path: &Path, limit: u64, secret: bool) -> Result<Zeroizing<Vec<u8>>, DriverError> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | if secret { libc::O_NOFOLLOW } else { 0 });
    }
    #[cfg(not(unix))]
    if secret
        && path
            .symlink_metadata()
            .map_err(|_| file_error())?
            .is_symlink()
    {
        return Err(file_error());
    }
    let file = options.open(path).map_err(|_| file_error())?;
    let metadata = file.metadata().map_err(|_| file_error())?;
    if !metadata.is_file() || metadata.len() > limit {
        return Err(file_error());
    }
    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid takes no arguments and has no preconditions.
        if metadata.uid() != unsafe { libc::geteuid() }
            || metadata.nlink() != 1
            || !matches!(metadata.mode() & 0o7777, 0o400 | 0o600)
        {
            return Err(file_error());
        }
    }
    read_bounded(file, limit)
}

fn read_bounded(reader: impl Read, limit: u64) -> Result<Zeroizing<Vec<u8>>, DriverError> {
    // A prior metadata check cannot bound growth after open.
    let mut bytes = Zeroizing::new(Vec::new());
    reader
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| file_error())?;
    if bytes.len() as u64 > limit {
        return Err(file_error());
    }
    Ok(bytes)
}

#[cfg(test)]
#[test]
fn an_input_growing_after_open_stops_at_limit_plus_one() {
    let mut input = std::io::Cursor::new(vec![0; 64]);
    assert!(read_bounded(&mut input, 10).is_err());
    assert_eq!(input.position(), 11);
    assert_eq!(read_bounded(&mut input, 53).unwrap().len(), 53);
}

fn certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>, DriverError> {
    let bytes = read_file(path, CERT_BYTES, false)?;
    let certs = CertificateDer::pem_slice_iter(&bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| cert_error())?;
    if certs.is_empty() {
        return Err(cert_error());
    }
    Ok(certs)
}

const NATIVE_ROOTS_TTL: Duration = Duration::from_secs(300);

#[derive(Clone, Debug, PartialEq, Eq)]
struct NativeRootKey {
    cert_file: Option<OsString>,
    cert_file_meta: Option<(u64, Option<SystemTime>)>,
    cert_dir: Option<OsString>,
}

impl NativeRootKey {
    fn current() -> Self {
        let cert_file = std::env::var_os("SSL_CERT_FILE");
        let cert_file_meta = cert_file.as_ref().and_then(|path| {
            std::fs::metadata(path)
                .ok()
                .map(|meta| (meta.len(), meta.modified().ok()))
        });
        let cert_dir = std::env::var_os("SSL_CERT_DIR");
        Self {
            cert_file,
            cert_file_meta,
            cert_dir,
        }
    }
}

struct CachedNativeRoots {
    key: NativeRootKey,
    loaded_at: StdInstant,
    store: Arc<RootCertStore>,
}

fn native_roots_cache() -> &'static Mutex<Option<CachedNativeRoots>> {
    static CACHE: OnceLock<Mutex<Option<CachedNativeRoots>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(None))
}

fn load_native_roots_cached(
    cache: &Mutex<Option<CachedNativeRoots>>,
    key: NativeRootKey,
    now: StdInstant,
    load: impl FnOnce() -> Result<(RootCertStore, bool), DriverError>,
) -> Result<Arc<RootCertStore>, DriverError> {
    {
        let guard = cache.lock().expect("native root certs cache");
        if let Some(entry) = guard.as_ref()
            && entry.key == key
            && now.saturating_duration_since(entry.loaded_at) < NATIVE_ROOTS_TTL
        {
            return Ok(Arc::clone(&entry.store));
        }
    }
    let (store, cacheable) = load()?;
    let loaded = Arc::new(store);
    if cacheable {
        let mut guard = cache.lock().expect("native root certs cache");
        *guard = Some(CachedNativeRoots {
            key,
            loaded_at: now,
            store: Arc::clone(&loaded),
        });
    }
    Ok(loaded)
}

fn roots(path: Option<&Path>) -> Result<Arc<RootCertStore>, DriverError> {
    if let Some(path) = path {
        // Explicit operator CA files are always read fresh on every connect so
        // CA rotation takes effect without a restart.
        let mut store = RootCertStore::empty();
        for cert in certificates(path)? {
            store.add(cert).map_err(|_| cert_error())?;
        }
        return Ok(Arc::new(store));
    }
    load_native_roots_cached(
        native_roots_cache(),
        NativeRootKey::current(),
        StdInstant::now(),
        || {
            let mut store = RootCertStore::empty();
            let native = rustls_native_certs::load_native_certs();
            let cacheable = native.errors.is_empty();
            store.add_parsable_certificates(native.certs);
            if store.is_empty() {
                return Err(cert_error());
            }
            // Partial loads that encountered transient I/O errors remain usable
            // for this attempt when non-empty, but are never cached so recovery
            // takes effect immediately on the next connection or probe.
            Ok((store, cacheable))
        },
    )
}

fn prepare(
    settings: &PostgresqlConfig,
) -> Result<(Config, Option<MakeRustlsConnect>), DriverError> {
    settings
        .validate(false)
        .map_err(|_| DriverError::new(Outcome::Failed, Fault::Configuration))?;
    let mut cfg = Config::new();
    cfg.host(&settings.host)
        .port(settings.port)
        .user(&settings.user)
        .dbname(&settings.database)
        .application_name("agent-access-broker")
        .connect_timeout(CONNECT)
        .channel_binding(ChannelBinding::Prefer)
        .keepalives(true)
        .keepalives_idle(Duration::from_secs(30))
        .keepalives_interval(Duration::from_secs(10))
        .keepalives_retries(3)
        .tcp_user_timeout(Duration::from_secs(15));
    if let Some(path) = &settings.password_file {
        let password = read_file(path, PASSWORD_BYTES, true)?;
        let bytes = password
            .strip_suffix(b"\r\n")
            .or_else(|| password.strip_suffix(b"\n"))
            .unwrap_or(&password);
        if bytes.is_empty() {
            return Err(file_error());
        }
        cfg.password(bytes);
    }
    if settings.tls == PostgresqlTls::Off {
        cfg.ssl_mode(SslMode::Disable);
        return Ok((cfg, None));
    }
    cfg.ssl_mode(SslMode::Require);
    let provider = Arc::new(crypto::ring::default_provider());
    let base = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|_| cert_error())?;
    let verifier = if settings.tls == PostgresqlTls::Verify {
        base.with_root_certificates(roots(settings.ca_file.as_deref())?)
    } else {
        base.dangerous()
            .with_custom_certificate_verifier(Arc::new(EncryptionOnly(
                provider.signature_verification_algorithms,
            )))
    };
    let client = match (&settings.client_cert_file, &settings.client_key_file) {
        (Some(cert), Some(key)) => {
            let bytes = read_file(key, KEY_BYTES, true)?;
            let mut keys = PrivateKeyDer::pem_slice_iter(&bytes);
            let Some(Ok(key)) = keys.next() else {
                return Err(cert_error());
            };
            if keys.next().is_some() {
                return Err(cert_error());
            }
            verifier
                .with_client_auth_cert(certificates(cert)?, key)
                .map_err(|_| cert_error())?
        }
        (None, None) => verifier.with_no_client_auth(),
        _ => return Err(cert_error()),
    };
    Ok((cfg, Some(MakeRustlsConnect::new(client))))
}

/// Isolated, explicitly unverified mode only. Require a valid handshake
/// signature with the key in the presented certificate on both TLS versions.
#[derive(Debug)]
struct EncryptionOnly(WebPkiSupportedAlgorithms);

impl ServerCertVerifier for EncryptionOnly {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        crypto::verify_tls12_signature(message, cert, dss, &self.0)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        crypto::verify_tls13_signature(message, cert, dss, &self.0)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_schemes()
    }
}

#[cfg(test)]
mod root_cache_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn native_roots_cache_reuses_store_until_key_or_ttl_changes_and_never_caches_errors() {
        let cache = Mutex::new(None);
        let loads = AtomicUsize::new(0);
        let t0 = StdInstant::now();
        let key_a = NativeRootKey {
            cert_file: None,
            cert_file_meta: None,
            cert_dir: None,
        };

        // Failed loads must never populate the cache.
        assert!(
            load_native_roots_cached(&cache, key_a.clone(), t0, || {
                loads.fetch_add(1, Ordering::Relaxed);
                Err(cert_error())
            })
            .is_err()
        );
        assert_eq!(loads.load(Ordering::Relaxed), 1);

        // Partial loads (transient I/O errors alongside some valid certs) return
        // a usable store for this attempt without poisoning the cache, so the
        // very next clean load recovers and caches immediately.
        let partial = load_native_roots_cached(&cache, key_a.clone(), t0, || {
            loads.fetch_add(1, Ordering::Relaxed);
            Ok((RootCertStore::empty(), false))
        })
        .unwrap();
        assert_eq!(loads.load(Ordering::Relaxed), 2);

        // First clean load populates the cache; repeat within TTL reuses Arc.
        let first = load_native_roots_cached(&cache, key_a.clone(), t0, || {
            loads.fetch_add(1, Ordering::Relaxed);
            Ok((RootCertStore::empty(), true))
        })
        .unwrap();
        assert!(!Arc::ptr_eq(&partial, &first));
        let second =
            load_native_roots_cached(&cache, key_a.clone(), t0 + Duration::from_secs(60), || {
                loads.fetch_add(1, Ordering::Relaxed);
                Ok((RootCertStore::empty(), true))
            })
            .unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(loads.load(Ordering::Relaxed), 3);

        // Key change (e.g. SSL_CERT_FILE change) reloads immediately.
        let key_b = NativeRootKey {
            cert_file: Some(OsString::from("/tmp/custom-ca.pem")),
            cert_file_meta: Some((123, None)),
            cert_dir: None,
        };
        let third =
            load_native_roots_cached(&cache, key_b.clone(), t0 + Duration::from_secs(61), || {
                loads.fetch_add(1, Ordering::Relaxed);
                Ok((RootCertStore::empty(), true))
            })
            .unwrap();
        assert!(!Arc::ptr_eq(&first, &third));
        assert_eq!(loads.load(Ordering::Relaxed), 4);

        // TTL expiry refreshes the platform bundle without restart.
        let fourth = load_native_roots_cached(
            &cache,
            key_b,
            t0 + Duration::from_secs(61) + NATIVE_ROOTS_TTL,
            || {
                loads.fetch_add(1, Ordering::Relaxed);
                Ok((RootCertStore::empty(), true))
            },
        )
        .unwrap();
        assert!(!Arc::ptr_eq(&third, &fourth));
        assert_eq!(loads.load(Ordering::Relaxed), 5);
    }

    #[test]
    fn explicit_ca_file_is_always_read_fresh_from_disk() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ca.pem");
        let key_path = dir.path().join("ca.key");
        let write_ca = |cn: &str| {
            let status = std::process::Command::new("openssl")
                .args([
                    "req",
                    "-x509",
                    "-newkey",
                    "ec",
                    "-pkeyopt",
                    "ec_paramgen_curve:prime256v1",
                    "-nodes",
                    "-days",
                    "2",
                    "-subj",
                    &format!("/CN={cn}"),
                    "-keyout",
                    key_path.to_str().unwrap(),
                    "-out",
                    path.to_str().unwrap(),
                ])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .expect("openssl available for TLS test");
            assert!(status.success());
        };
        write_ca("ca-one.test");
        let store1 = roots(Some(&path)).unwrap();
        let pem1 = std::fs::read(&path).unwrap();
        write_ca("ca-two.test");
        let pem2 = std::fs::read(&path).unwrap();
        let store2 = roots(Some(&path)).unwrap();
        assert_ne!(pem1, pem2);
        assert!(!Arc::ptr_eq(&store1, &store2));
        assert_eq!(store1.len(), 1);
        assert_eq!(store2.len(), 1);
    }
}

//! A physical client owns exactly one protocol task. Cancelling a checkout,
//! failing admission, or evicting the client also tears down that task.
use std::{fs::OpenOptions, future::poll_fn, io::Read, path::Path, sync::Arc, time::Duration};

use rustls::{
    ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{self, WebPkiSupportedAlgorithms},
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::Semaphore,
    task::JoinHandle,
};
use tokio_postgres::{
    Client, Config, Connection, NoTls,
    config::{ChannelBinding, SslMode},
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

impl Physical {
    pub(super) async fn connect(
        settings: Arc<PostgresqlConfig>,
        capacity: Arc<Semaphore>,
        epoch: u64,
    ) -> Result<Self, DriverError> {
        // If the async attempt times out during file I/O, retain its capacity
        // in the blocking worker until it actually exits.
        let permit = capacity
            .acquire_owned()
            .await
            .map_err(|_| DriverError::unavailable())?;
        let ((cfg, tls), _permit) = tokio::task::spawn_blocking(move || {
            prepare(&settings).map(|settings| (settings, permit))
        })
        .await
        .map_err(|_| DriverError::unavailable())??;
        let (client, task) = match tls {
            Some(tls) => {
                let (client, conn) = cfg.connect(tls).await.map_err(DriverError::connect)?;
                (client, pump(conn))
            }
            None => {
                let (client, conn) = cfg.connect(NoTls).await.map_err(DriverError::connect)?;
                (client, pump(conn))
            }
        };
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

fn roots(path: Option<&Path>) -> Result<RootCertStore, DriverError> {
    let mut store = RootCertStore::empty();
    if let Some(path) = path {
        for cert in certificates(path)? {
            store.add(cert).map_err(|_| cert_error())?;
        }
    } else {
        let native = rustls_native_certs::load_native_certs();
        store.add_parsable_certificates(native.certs);
        if store.is_empty() {
            return Err(cert_error());
        }
    }
    Ok(store)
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

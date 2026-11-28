//! Linux local operations authenticated exclusively by kernel peer credentials.
use crate::state::{ReloadableState, RuntimeSnapshot};
use agent_access_core::{AuditRecord, LocalIdentityToken, LocalSocketConfig, SourceContext};
use agent_access_provider::{Decision, ReasonCodeId, ResourceScopes};
use anyhow::{Context, Result};
use axum::body::Body;
use hyper::{Response, StatusCode};
use serde_json::json;
use std::ffi::{CStr, CString};
use std::future::Future;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::instrument::WithSubscriber;

const MAX_CONNECTIONS: usize = 32;
const MAX_ACCOUNT_LOOKUPS: usize = 4;
const MAX_HEADERS: usize = 32;
const MAX_REQUEST_BYTES: usize = 8192;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_ACCOUNT_BUFFER: usize = 1024 * 1024;

/// Owns precisely the socket inode created at startup. A pre-existing path is
/// never removed; replacement of our path is never removed during shutdown.
pub(crate) struct BoundLocalSocket {
    listener: UnixListener,
    path: SocketPath,
    config: LocalSocketConfig,
    broker_uid: u32,
    #[cfg(test)]
    accounts: Arc<dyn Accounts>,
}

struct SocketPath {
    path: PathBuf,
    device: u64,
    inode: u64,
}

impl Drop for SocketPath {
    fn drop(&mut self) {
        if let Ok(meta) = std::fs::symlink_metadata(&self.path)
            && meta.file_type().is_socket()
            && meta.dev() == self.device
            && meta.ino() == self.inode
        {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

impl BoundLocalSocket {
    pub(crate) fn bind(config: LocalSocketConfig) -> Result<Self> {
        anyhow::ensure!(
            config
                .operations
                .iter()
                .any(|operation| operation == "identity_token"),
            "local identity-token operation is not enabled"
        );
        let path = config
            .path
            .as_ref()
            .context("local socket path is missing")?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(std::path::Path::new("."));
        // SAFETY: geteuid has no preconditions and reads this process's UID.
        let broker_uid = unsafe { libc::geteuid() };
        validate_directory(parent, broker_uid)?;
        let listener = UnixListener::bind(path)
            .context("cannot bind local socket; its path must be unused")?;
        let meta = std::fs::symlink_metadata(path)?;
        let path = SocketPath {
            path: path.clone(),
            device: meta.dev(),
            inode: meta.ino(),
        };
        std::fs::set_permissions(&path.path, std::fs::Permissions::from_mode(0o666))?;
        Ok(Self {
            listener,
            path,
            config,
            broker_uid,
            #[cfg(test)]
            accounts: Arc::new(SystemAccounts),
        })
    }

    #[cfg(test)]
    pub(crate) fn with_test_broker_uid(mut self, uid: u32) -> Self {
        self.broker_uid = uid;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_test_accounts(mut self, accounts: Arc<dyn Accounts>) -> Self {
        self.accounts = accounts;
        self
    }

    pub(crate) async fn serve(
        self,
        state: Arc<ReloadableState>,
        shutdown: impl Future<Output = ()>,
        force: CancellationToken,
    ) -> Result<()> {
        let tasks = TaskTracker::new();
        let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        let lookups = Arc::new(Semaphore::new(MAX_ACCOUNT_LOOKUPS));
        let mut shutdown = std::pin::pin!(shutdown);
        let stop = force.child_token();
        let _cancel_on_drop = stop.clone().drop_guard();
        let mut failure = None;
        loop {
            let (stream, _) = tokio::select! {
                biased;
                () = &mut shutdown => break,
                () = stop.cancelled() => break,
                next = self.listener.accept() => match next {
                    Ok(connection) => connection,
                    Err(error) => { failure = Some(error); break; }
                },
            };
            let uid = stream.peer_cred().ok().map(|credentials| credentials.uid());
            let permit = connections.clone().try_acquire_owned().ok().map(Arc::new);
            let saturated = permit.is_none();
            let context = Arc::new(LocalContext {
                snapshot: state.active.load_full(),
                _lease: state.application_owners.register(),
                uid,
                broker_uid: self.broker_uid,
                #[cfg(test)]
                accounts: self.accounts.clone(),
                refused: self.config.refused_os_accounts.clone(),
                lookups: lookups.clone(),
                permit,
            });
            let work = serve_connection(stream, context, stop.clone());
            // Saturation is decided by this acquisition, not another task's
            // later permit count. Refusal work stays bounded by the accept task.
            if saturated {
                work.await;
            } else {
                tasks.spawn(work.with_current_subscriber());
            }
        }
        drop(self.listener);
        if failure.is_some() {
            stop.cancel();
        }
        tasks.close();
        tasks.wait().await;
        drop(self.path);
        match failure {
            Some(error) => Err(error.into()),
            None => Ok(()),
        }
    }
}

/// Trust the path before bind/stat/chmod: no symlink ancestors or writable
/// parents can redirect those operations. A root-owned sticky ancestor (such
/// as the system temporary directory) protects its owned child from replacement.
fn validate_directory(parent: &std::path::Path, broker_uid: u32) -> Result<()> {
    let parent = if parent.is_absolute() {
        parent.to_path_buf()
    } else {
        std::env::current_dir()?.join(parent)
    };
    let mut walked = PathBuf::new();
    let parts = parent.components().collect::<Vec<_>>();
    for (index, part) in parts.iter().enumerate() {
        anyhow::ensure!(
            !matches!(part, std::path::Component::ParentDir),
            "local socket directory may not contain parent traversal"
        );
        walked.push(part.as_os_str());
        let metadata =
            std::fs::symlink_metadata(&walked).context("local socket directory is unavailable")?;
        let trusted_sticky_ancestor =
            index + 1 != parts.len() && metadata.uid() == 0 && metadata.mode() & libc::S_ISVTX != 0;
        anyhow::ensure!(
            metadata.file_type().is_dir()
                && (metadata.uid() == 0 || metadata.uid() == broker_uid)
                && (metadata.mode() & 0o022 == 0 || trusted_sticky_ancestor),
            "local socket directory path must use directories owned by root or the Broker account, without symlinks or unsafe write permissions"
        );
    }
    Ok(())
}

#[derive(Clone)]
struct Peer {
    uid: Option<u32>,
    name: Option<String>,
    refusal: Option<&'static str>,
}

pub(crate) trait Accounts: Send + Sync {
    fn name(&self, uid: u32) -> Option<String>;
    fn uid(&self, name: &str) -> Option<u32>;
}

struct SystemAccounts;
impl Accounts for SystemAccounts {
    fn name(&self, uid: u32) -> Option<String> {
        account_lookup(|entry, buffer, length, result| {
            // SAFETY: all pointers designate writable buffers of the specified
            // lengths and remain alive until this synchronous call returns.
            unsafe { libc::getpwuid_r(uid, entry, buffer, length, result) }
        })
        .and_then(|(name, _)| name)
    }
    fn uid(&self, name: &str) -> Option<u32> {
        let name = CString::new(name).ok()?;
        account_lookup(|entry, buffer, length, result| {
            // SAFETY: the C string and the caller-owned output buffers remain
            // valid for this synchronous account-database call.
            unsafe { libc::getpwnam_r(name.as_ptr(), entry, buffer, length, result) }
        })
        .map(|(_, uid)| uid)
    }
}

fn account_lookup(
    lookup: impl Fn(*mut libc::passwd, *mut libc::c_char, usize, *mut *mut libc::passwd) -> i32,
) -> Option<(Option<String>, u32)> {
    let mut length = 1024;
    loop {
        let mut buffer = vec![0u8; length];
        let mut entry = std::mem::MaybeUninit::<libc::passwd>::uninit();
        let mut result = std::ptr::null_mut();
        let code = lookup(
            entry.as_mut_ptr(),
            buffer.as_mut_ptr().cast(),
            length,
            &mut result,
        );
        if code == libc::ERANGE && length < MAX_ACCOUNT_BUFFER {
            length *= 2;
            continue;
        }
        if code != 0 || result.is_null() {
            return None;
        }
        // SAFETY: successful getpw*_r initialized entry and its strings point
        // into buffer, which remains live while their bytes are copied here.
        let entry = unsafe { entry.assume_init() };
        let name = if entry.pw_name.is_null() {
            None
        } else {
            // Exact UTF-8 is required for the stored username comparison. No
            // lossy conversion, normalization or case folding is performed.
            unsafe { CStr::from_ptr(entry.pw_name) }
                .to_str()
                .ok()
                .map(str::to_owned)
        };
        return Some((name, entry.pw_uid));
    }
}

fn identify(
    uid: Option<u32>,
    broker_uid: u32,
    refused: &[String],
    accounts: &(impl Accounts + ?Sized),
) -> Peer {
    let Some(uid) = uid else {
        return Peer {
            uid: None,
            name: None,
            refusal: Some("os_account_unknown"),
        };
    };
    let name = accounts.name(uid);
    let refusal = if uid == 0 || uid == broker_uid {
        Some("os_account_refused")
    } else if let Some(name) = &name {
        if accounts.uid(name) != Some(uid) {
            Some("os_account_unknown")
        } else if refused
            .iter()
            .any(|account| account.as_bytes() == name.as_bytes())
        {
            Some("os_account_refused")
        } else {
            None
        }
    } else {
        Some("os_account_unknown")
    };
    Peer {
        uid: Some(uid),
        name,
        refusal,
    }
}

struct LocalContext {
    snapshot: Arc<RuntimeSnapshot>,
    _lease: crate::owner_drain::OwnerLease,
    uid: Option<u32>,
    broker_uid: u32,
    refused: Vec<String>,
    lookups: Arc<Semaphore>,
    #[cfg(test)]
    accounts: Arc<dyn Accounts>,
    // Held through every detached lookup and its required audit.
    permit: Option<Arc<OwnedSemaphorePermit>>,
}

impl LocalContext {
    async fn identify(&self) -> Peer {
        let fallback = Peer {
            uid: self.uid,
            name: None,
            refusal: Some("unavailable"),
        };
        if self.permit.is_none() {
            return fallback;
        }
        let Ok(permit) = self.lookups.clone().try_acquire_owned() else {
            return fallback;
        };
        let uid = self.uid;
        let broker_uid = self.broker_uid;
        let refused = self.refused.clone();
        #[cfg(test)]
        let accounts = self.accounts.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            #[cfg(test)]
            {
                identify(uid, broker_uid, &refused, accounts.as_ref())
            }
            #[cfg(not(test))]
            {
                identify(uid, broker_uid, &refused, &SystemAccounts)
            }
        })
        .await
        .unwrap_or(fallback)
    }

    fn own_request(self: Arc<Self>, malformed: bool) -> tokio::task::JoinHandle<Response<Body>> {
        // The context has held its shutdown lease since accept, including
        // header intake. The owner retains it and capacity through final audit.
        tokio::spawn(
            async move {
                let peer = self.identify().await;
                if malformed {
                    return finish(&self.snapshot, &peer, None, Err("request_invalid")).await;
                }
                if let Some(reason) = peer.refusal {
                    return finish(&self.snapshot, &peer, None, Err(reason)).await;
                }
                let name = peer
                    .name
                    .clone()
                    .expect("identified peer has an account name");
                let Some(ring) = self.snapshot.runtime.credential_key_ring().cloned() else {
                    return finish(&self.snapshot, &peer, None, Err("unavailable")).await;
                };
                let lookup = self
                    .snapshot
                    .managed_store_call(move |store| store.local_identity_token(&name, &ring))
                    .await;
                match lookup {
                    Ok(LocalIdentityToken::Found {
                        principal_id,
                        token,
                    }) => finish(&self.snapshot, &peer, Some(&principal_id), Ok(token)).await,
                    Ok(LocalIdentityToken::Refused {
                        principal_id,
                        reason,
                    }) => finish(&self.snapshot, &peer, principal_id.as_deref(), Err(reason)).await,
                    Err(_) => finish(&self.snapshot, &peer, None, Err("unavailable")).await,
                }
            }
            .with_current_subscriber(),
        )
    }
}

async fn serve_connection(
    mut stream: UnixStream,
    context: Arc<LocalContext>,
    stop: CancellationToken,
) {
    let valid = tokio::select! {
        result = tokio::time::timeout(REQUEST_TIMEOUT, read_request(&mut stream)) => matches!(result, Ok(Ok(true))),
        () = stop.cancelled() => false,
    };
    let owner = context.clone().own_request(!valid);
    let response = tokio::select! {
        result = owner => result.unwrap_or_else(|_| refusal("unavailable")),
        () = stop.cancelled() => return,
    };
    // A slow or disconnected reader cannot hold connection capacity forever.
    // The outcome has already been audited before any response bytes are sent.
    tokio::select! {
        _ = tokio::time::timeout(REQUEST_TIMEOUT, write_response(&mut stream, response)) => {},
        () = stop.cancelled() => {},
    }
}

async fn read_request(stream: &mut UnixStream) -> std::io::Result<bool> {
    let mut buffer = [0u8; MAX_REQUEST_BYTES];
    let mut used = 0;
    loop {
        if used == buffer.len() {
            return Ok(false);
        }
        let read = stream.read(&mut buffer[used..]).await?;
        if read == 0 {
            return Ok(false);
        }
        used += read;
        let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
        let mut request = httparse::Request::new(&mut headers);
        match request.parse(&buffer[..used]) {
            Ok(httparse::Status::Partial) => continue,
            Ok(httparse::Status::Complete(end)) => {
                return Ok(end == used
                    && request.method == Some("POST")
                    && request.path == Some("/v1/local/identity-token")
                    && matches!(request.version, Some(0 | 1))
                    && !request.headers.iter().any(|header| {
                        header.name.eq_ignore_ascii_case("transfer-encoding")
                            || (header.name.eq_ignore_ascii_case("content-length")
                                && header.value != b"0")
                    })
                    && request
                        .headers
                        .iter()
                        .filter(|header| header.name.eq_ignore_ascii_case("content-length"))
                        .count()
                        <= 1);
            }
            Err(_) => return Ok(false),
        }
    }
}

async fn write_response(stream: &mut UnixStream, response: Response<Body>) -> std::io::Result<()> {
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 16 * 1024)
        .await
        .map_err(std::io::Error::other)?;
    let headers = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        status.as_u16(),
        status.canonical_reason().unwrap_or("Response"),
        bytes.len()
    );
    stream.write_all(headers.as_bytes()).await?;
    stream.write_all(&bytes).await?;
    stream.shutdown().await
}

async fn finish(
    snapshot: &RuntimeSnapshot,
    peer: &Peer,
    principal: Option<&str>,
    result: Result<zeroize::Zeroizing<String>, &'static str>,
) -> Response<Body> {
    let outcome = result.as_ref().err().copied().unwrap_or("success");
    if snapshot.runtime.audit_store().is_none()
        || audit(snapshot, peer, principal, outcome).await.is_err()
    {
        tracing::error!(
            event = "local_operation_audit_failed",
            operation = "identity_token",
            outcome
        );
        return refusal("unavailable");
    }
    match result {
        Ok(token) => json_response(StatusCode::OK, json!({"identityToken": token.as_str()})),
        Err(reason) => refusal(reason),
    }
}

fn refusal(reason: &'static str) -> Response<Body> {
    let status = match reason {
        "request_invalid" => StatusCode::BAD_REQUEST,
        "unavailable" => StatusCode::SERVICE_UNAVAILABLE,
        _ => StatusCode::FORBIDDEN,
    };
    let message = match reason {
        "request_invalid" => "Send a bodyless POST to the local identity-token operation.",
        "unavailable" => "The local identity-token operation is unavailable.",
        "os_account_refused" => "This OS account may not use the local identity-token operation.",
        "os_account_unknown" => "The OS account could not be identified.",
        "no_matching_account" => "No human account has this OS account name.",
        "identity_token_unavailable" => "This account has no identity token.",
        _ => "This account is not eligible for identity access.",
    };
    json_response(status, json!({"error": reason, "message": message}))
}
fn json_response(status: StatusCode, value: serde_json::Value) -> Response<Body> {
    Response::builder()
        .status(status)
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .header(hyper::header::CACHE_CONTROL, "no-store")
        .header(hyper::header::CONNECTION, "close")
        .body(Body::from(
            serde_json::to_vec(&value).expect("local response serializes"),
        ))
        .unwrap()
}

async fn audit(
    snapshot: &RuntimeSnapshot,
    peer: &Peer,
    principal: Option<&str>,
    outcome: &'static str,
) -> Result<(), agent_access_core::RuntimeError> {
    let request_id = agent_access_core::new_broker_request_id();
    let record = AuditRecord {
        search_authorization: None,
        timestamp: chrono::Utc::now().to_rfc3339(),
        agent_request_id: request_id.clone(),
        broker_request_id: request_id,
        config_generation: Some(snapshot.generation),
        policy_generation: Some(snapshot.runtime.policy_generation()),
        principal: principal.unwrap_or("anonymous").into(),
        principal_subject: None,
        groups: vec![],
        service: "broker".into(),
        action: "local.identity_token".into(),
        resource_scopes: ResourceScopes::new(),
        matched_grant: None,
        credential_mode: None,
        credential_connection: None,
        decision: match outcome {
            "success" => Decision::Allow,
            "unavailable" => Decision::Error,
            _ => Decision::Deny,
        },
        reason_code: (outcome != "success")
            .then(|| ReasonCodeId::new(outcome).expect("constant reason")),
        upstream_status: None,
        upstream_duration_ms: None,
        object_ids: None,
        identity_source: None,
        caller_id: None,
        source: SourceContext {
            listener: "local".into(),
            remote: peer
                .uid
                .map(|uid| format!("uid:{uid}"))
                .unwrap_or_else(|| "unknown".into()),
            proxy_chain: vec![],
            agent_request_id_generated: Some(true),
        },
        execution_context: None,
        audit_inputs: vec![],
        provider_audit: Some(
            json!({"localOperation": {"uid": peer.uid, "accountName": peer.name, "principalId": principal, "outcome": outcome}}),
        ),
    };
    snapshot.runtime.append_audit_record(&record).await
}

#[cfg(test)]
pub(crate) fn test_process_account() -> (u32, String) {
    // SAFETY: geteuid reads the test process's UID and has no preconditions.
    let uid = unsafe { libc::geteuid() };
    (
        uid,
        SystemAccounts
            .name(uid)
            .expect("test process account exists"),
    )
}

#[cfg(test)]
#[path = "local_socket_tests.rs"]
mod tests;

use crate::BrokerBuildStatus;
use crate::ingress::guards::{IngressGuards, IngressPermit};
use crate::ingress::invocation_limits::InvocationLimiter;
use crate::ingress::source::SourceResolver;
use crate::ingress::spool::UploadSpoolBudgets;
use crate::listener_tls::{ListenerTlsFiles, ListenerTlsIdentities};
use crate::reload::ReloadAttemptSummary;
use agent_access_core::microsoft_oidc::renewal::TokenEndpointResponse;
use agent_access_core::microsoft_oidc::{
    MicrosoftOidcClock, MicrosoftOidcHttpClient, MicrosoftOidcProviderMetadata,
    MicrosoftOidcRuntimeConfig, SystemMicrosoftOidcClock,
};
use agent_access_core::{
    AuditRuntimeRegistry, BackendRegistry, BrokerRuntime, ManagedStore, ManagedStoreError,
    OidcProviderStateReconcileRequest, RuntimeError, StateLockSet,
};
use arc_swap::ArcSwap;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use openidconnect::{AsyncHttpClient, HttpRequest, HttpResponse};
use std::fmt;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex as TokioMutex, RwLock};
use tracing::{Instrument, instrument::WithSubscriber};

const READINESS_CACHE_TTL: Duration = Duration::from_secs(1);
const MICROSOFT_METADATA_MAX_AGE_SECONDS: i64 = 3600;
const MICROSOFT_REFRESH_THROTTLE_SECONDS: i64 = 30;
const MICROSOFT_EAGER_DISCOVERY_TIMEOUT: Duration = Duration::from_secs(2);

/// Child tasks retain the admitted generation until their own work finishes,
/// even if the response waiter disappears first.
pub(crate) fn spawn_with_permit<F>(future: F) -> tokio::task::JoinHandle<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    // Capturing tracing and task-local state can otherwise copy a large
    // operation future through every wrapper before Tokio sees the task.
    let future = Box::pin(future).in_current_span().with_current_subscriber();
    tokio::spawn(agent_access_core::postgresql::ownership::Permit::inherit(
        future,
    ))
}

#[derive(Clone)]
pub(crate) struct AppState {
    pub(crate) reloadable: Arc<ReloadableState>,
}

#[derive(Clone, Copy)]
pub(crate) enum CatalogBasis {
    /// Resolve the entire operation on the serialized active catalog.
    Current,
    /// Preserve an earlier client version or prepared candidate.
    Prepared,
}

pub(crate) struct ReloadableState {
    pub(crate) config_path: PathBuf,
    /// Listener paths are fixed at startup; reload rereads their contents.
    pub(crate) listener_tls_files: ListenerTlsFiles,
    /// The command-line path overrides the file at startup and every reload.
    pub(crate) local_socket_override: Option<PathBuf>,
    /// Backends this process links; every reload parses with them.
    pub(crate) backends: Arc<BackendRegistry>,
    /// The linking assembly's build status, served at `/v1/broker/status`.
    /// It never changes across reloads.
    pub(crate) build_status: Arc<BrokerBuildStatus>,
    pub(crate) active: Arc<ArcSwap<RuntimeSnapshot>>,
    /// Serializes caller-security publication against final attested admission.
    /// Acquire the publication fence before checking out managed storage.
    pub(crate) caller_security_publication: RwLock<()>,
    pub(crate) active_lock_set: ArcSwap<StateLockSet>,
    pub(crate) state_lock_history: Mutex<Vec<Weak<StateLockSet>>>,
    /// Shared so that a reload can hand its guard to the owner that finishes
    /// a published generation after the reload's waiter is gone.
    pub(crate) policy_mutation_lock: Arc<TokioMutex<()>>,
    /// Preserve each writer's turn while the observer catches up. A policy
    /// repair or deletion can absorb P while an import awaits that same P.
    pub(crate) portal_policy_publishers: TokioMutex<()>,
    pub(crate) portal_import_publishers: TokioMutex<()>,
    pub(crate) reload_lock: TokioMutex<()>,
    pub(crate) reload_in_progress: AtomicBool,
    pub(crate) shared_ingress: Arc<IngressGuards>,
    /// Independent, bounded service-detail control capacity.
    pub(crate) service_detail_ingress: Arc<IngressGuards>,
    /// The access key resolution route's own concurrency pool and
    /// per-caller rate windows.
    pub(crate) access_key_resolution_ingress: Arc<IngressGuards>,
    pub(crate) access_key_snapshot_ingress: Arc<IngressGuards>,
    /// Per-(principal, service) invocation windows; history survives reloads.
    pub(crate) shared_invocations: Arc<InvocationLimiter>,
    pub(crate) admission_owners: Arc<crate::admission::AdmissionRegistry>,
    /// Application token mint, revocation and reconciliation owners, drained
    /// through their audit before the audit writers close.
    pub(crate) application_owners: Arc<crate::owner_drain::OwnerDrain>,
    pub(crate) shared_spool: Arc<UploadSpoolBudgets>,
    pub(crate) operations: Arc<crate::operations::OperationRegistry>,
    pub(crate) body_hard_cap: usize,
    pub(crate) reload_timeout: Duration,
    pub(crate) shutdown_timeout: Duration,
    pub(crate) audit_registry: Arc<AuditRuntimeRegistry>,
    pub(crate) last_reload_attempt: Mutex<Option<ReloadAttemptSummary>>,
    /// The OAuth revocation worker, while serving.
    pub(crate) directory_refresh: crate::directory_refresh::DirectoryWorker,
    pub(crate) oauth_revocations: crate::oauth_revocations::RevocationWorkerSlot,
    /// Microsoft membership renewal flights, the provider throttle and their
    /// tracked tasks; every generation shares them.
    pub(crate) membership_renewals: Arc<crate::membership_renewal::MembershipRenewals>,
    /// Host tests' Microsoft OIDC transport and clock, which reloads keep.
    #[cfg(test)]
    pub(crate) before_oauth_activation: Mutex<Option<Arc<McpBlockingBarrier>>>,
    #[cfg(test)]
    pub(crate) microsoft_oidc_test_components: Mutex<Option<MicrosoftOidcTestComponents>>,
    #[cfg(test)]
    pub(crate) mcp_admission_barrier: Mutex<Option<Arc<McpAdmissionBarrier>>>,
    /// Holds the next reload's application-token reconciliation owner after
    /// publication, before its store work.
    #[cfg(test)]
    pub(crate) application_reconciliation_barrier: Mutex<Option<Arc<McpBlockingBarrier>>>,
    /// Blocks a sign-in's owner after its external or password work and
    /// before its fenced store completion.
    #[cfg(test)]
    pub(crate) sign_in_completion_barrier: Mutex<Option<Arc<McpBlockingBarrier>>>,
    #[cfg(test)]
    pub(crate) before_token_store_lock: Mutex<Option<Arc<McpAdmissionBarrier>>>,
    #[cfg(test)]
    pub(crate) before_writer_catch_up: Mutex<Option<Arc<McpAdmissionBarrier>>>,
    #[cfg(test)]
    pub(crate) before_import_commit: Mutex<Option<Arc<McpAdmissionBarrier>>>,
    /// Pauses an access key resolution's store lookup and reports when
    /// the task has released the route's capacity.
    #[cfg(test)]
    pub(crate) access_key_resolution_store_barrier: Mutex<Option<Arc<McpBlockingBarrier>>>,
    /// Replaces the resolution answer's size limit.
    #[cfg(test)]
    pub(crate) access_key_resolution_answer_cap: Mutex<Option<usize>>,
    /// Blocks an access key mint's owner before its fenced store call.
    #[cfg(test)]
    pub(crate) access_key_mint_barrier: Mutex<Option<Arc<McpBlockingBarrier>>>,
    /// Replaces the number of accounts one batch of the username fill
    /// examines.
    #[cfg(test)]
    pub(crate) account_username_fill_batch_size: Mutex<Option<usize>>,
    /// Blocks the username fill before each batch after its first.
    #[cfg(test)]
    pub(crate) account_username_fill_barrier: Mutex<Option<Arc<McpBlockingBarrier>>>,
    #[cfg(test)]
    pub(crate) gateway_dispatch_barrier:
        Mutex<Option<(GatewayDispatchPhase, Arc<McpAdmissionBarrier>)>>,
    #[cfg(test)]
    pub(crate) mcp_discovery_barrier: Mutex<Option<Arc<McpAdmissionBarrier>>>,
    #[cfg(test)]
    pub(crate) service_detail_limit_barrier: Mutex<Option<Arc<McpAdmissionBarrier>>>,
    #[cfg(test)]
    pub(crate) service_detail_context_barrier: Mutex<Option<Arc<McpBlockingBarrier>>>,
    #[cfg(test)]
    pub(crate) mcp_cleanup_completed: tokio::sync::Notify,
    #[cfg(test)]
    pub(crate) mcp_intake_barrier: Mutex<Option<Arc<McpBlockingBarrier>>>,
    #[cfg(test)]
    pub(crate) mcp_preprotocol_barrier:
        Mutex<Option<(crate::mcp::PreProtocolPhase, Arc<McpBlockingBarrier>)>>,
    /// Checks and expires the computed preprotocol budget after a test has
    /// observed its blocked worker in the intended phase.
    #[cfg(test)]
    pub(crate) mcp_preprotocol_expiry: Mutex<Option<tokio::sync::oneshot::Receiver<Duration>>>,
    #[cfg(test)]
    pub(crate) mcp_prune_barrier: Mutex<Option<Arc<McpBlockingBarrier>>>,
    #[cfg(test)]
    pub(crate) mcp_background_prune_barrier: Mutex<Option<(usize, Arc<McpBlockingBarrier>)>>,
    #[cfg(test)]
    pub(crate) mcp_prune_waiting: tokio::sync::Notify,
    #[cfg(test)]
    pub(crate) mcp_reap_completed: tokio::sync::Notify,
    #[cfg(test)]
    pub(crate) mcp_session_count: std::sync::atomic::AtomicUsize,
    /// Suspends the HTTP MCP endpoint's background session reaping and
    /// pruning.
    #[cfg(test)]
    pub(crate) mcp_cleanup_paused: std::sync::atomic::AtomicBool,
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GatewayDispatchPhase {
    BeforePrepare,
    AfterPrepare,
    BeforeSend,
    AfterIdentityRecheck,
    AfterMaterialRecheck,
}

#[cfg(test)]
pub(crate) struct McpAdmissionBarrier {
    pub(crate) reached: tokio::sync::Notify,
    pub(crate) release: tokio::sync::Semaphore,
}

#[cfg(test)]
#[derive(Default)]
pub(crate) struct McpBlockingBarrier {
    pub(crate) reached: tokio::sync::Notify,
    pub(crate) completed: tokio::sync::Notify,
    released: Mutex<bool>,
    changed: std::sync::Condvar,
}

#[cfg(test)]
impl McpBlockingBarrier {
    pub(crate) fn release(&self) {
        *self.released.lock().unwrap() = true;
        self.changed.notify_all();
    }

    pub(crate) async fn wait_async(self: &Arc<Self>) {
        let barrier = self.clone();
        tokio::task::spawn_blocking(move || barrier.wait())
            .await
            .expect("test barrier");
    }

    pub(crate) fn wait(&self) {
        self.reached.notify_one();
        let _released = self
            .changed
            .wait_while(self.released.lock().unwrap(), |released| !*released)
            .unwrap();
    }
}

/// Host tests' Microsoft OIDC transport and clock.
#[cfg(test)]
pub(crate) type MicrosoftOidcTestComponents =
    (Arc<dyn MicrosoftOidcTransport>, Arc<dyn MicrosoftOidcClock>);

#[derive(Clone)]
pub(crate) struct RuntimeSnapshot {
    pub(crate) prepared_spec: Arc<crate::handlers::spec::PreparedSpecConfig>,
    /// Cloned only for a managed edit. Every configuration publication,
    /// even a same-settings refresh, supersedes directory and writer reads.
    pub(crate) lifecycle: Arc<()>,
    pub(crate) generation: u64,
    pub(crate) caller_security_epoch: u64,
    pub(crate) loaded_at: String,
    pub(crate) config_hash: String,
    pub(crate) runtime: BrokerRuntime,
    pub(crate) source_resolver: Arc<SourceResolver>,
    pub(crate) readiness_cache: Arc<ReadinessCache>,
    pub(crate) state_locks: Arc<StateLockSet>,
    pub(crate) microsoft_oidc: Option<Arc<MicrosoftOidcProviderRuntime>>,
    /// Both listener identities publish at the same boundary as this runtime.
    pub(crate) listener_tls: ListenerTlsIdentities,
}

#[derive(Debug, Clone)]
pub(crate) struct MicrosoftOidcTransportError;

impl fmt::Display for MicrosoftOidcTransportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Microsoft OIDC transport is unavailable")
    }
}

impl std::error::Error for MicrosoftOidcTransportError {}

pub(crate) trait MicrosoftOidcTransport: Send + Sync {
    fn call<'a>(
        &'a self,
        request: HttpRequest,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<HttpResponse, MicrosoftOidcTransportError>>
                + Send
                + Sync
                + 'a,
        >,
    >;

    fn graph_request<'a>(
        &'a self,
        request: HttpRequest,
    ) -> Pin<Box<dyn Future<Output = TokenEndpointResponse> + Send + 'a>>;

    /// One membership-renewal token request. Its status and `Retry-After`
    /// survive a body that fails or exceeds its bound.
    fn token_request<'a>(
        &'a self,
        request: HttpRequest,
    ) -> Pin<Box<dyn Future<Output = TokenEndpointResponse> + Send + 'a>>;
}

mod microsoft_transport;
use microsoft_transport::{Authority as MicrosoftAuthority, DynamicMicrosoftOidcTransport};

#[derive(Clone)]
struct ProductionMicrosoftOidcTransport {
    client: MicrosoftOidcHttpClient,
    graph: Option<MicrosoftOidcHttpClient>,
}

impl MicrosoftOidcTransport for ProductionMicrosoftOidcTransport {
    fn graph_request<'a>(
        &'a self,
        request: HttpRequest,
    ) -> Pin<Box<dyn Future<Output = TokenEndpointResponse> + Send + 'a>> {
        Box::pin(async move {
            match &self.graph {
                Some(client) => client.send_token_request(request).await,
                None => TokenEndpointResponse::no_response(),
            }
        })
    }

    fn call<'a>(
        &'a self,
        request: HttpRequest,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<HttpResponse, MicrosoftOidcTransportError>>
                + Send
                + Sync
                + 'a,
        >,
    > {
        Box::pin(async move {
            self.client
                .call(request)
                .await
                .map_err(|_| MicrosoftOidcTransportError)
        })
    }

    fn token_request<'a>(
        &'a self,
        request: HttpRequest,
    ) -> Pin<Box<dyn Future<Output = TokenEndpointResponse> + Send + 'a>> {
        Box::pin(self.client.send_token_request(request))
    }
}

pub(crate) struct MicrosoftOidcProviderRuntime {
    config: MicrosoftOidcRuntimeConfig,
    transport: DynamicMicrosoftOidcTransport,
    clock: Arc<dyn MicrosoftOidcClock>,
    provider_generation: AtomicU64,
    metadata_available: AtomicBool,
    metadata: RwLock<Option<MicrosoftOidcProviderMetadata>>,
    pub(crate) directory: crate::microsoft_directory::MicrosoftDirectory,
    refresh_lock: TokioMutex<()>,
    last_discovery_attempt: Mutex<Option<DateTime<Utc>>>,
    last_unknown_key_refresh: Mutex<Option<UnknownKeyRefresh>>,
}

#[derive(Clone, Copy)]
struct UnknownKeyRefresh {
    metadata_loaded_at: DateTime<Utc>,
    attempted_at: DateTime<Utc>,
    succeeded: bool,
}

impl fmt::Debug for MicrosoftOidcProviderRuntime {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MicrosoftOidcProviderRuntime")
            .field("config", &self.config)
            .field("provider_generation", &self.provider_generation())
            .field("available", &self.available())
            .finish_non_exhaustive()
    }
}

impl MicrosoftOidcProviderRuntime {
    fn production(
        config: MicrosoftOidcRuntimeConfig,
        outbound_tls: &agent_access_core::PreparedOutboundTls,
        store: ManagedStore,
    ) -> Result<Arc<Self>, ManagedStoreError> {
        let client = MicrosoftOidcHttpClient::new(outbound_tls).map_err(|_| {
            ManagedStoreError::Unavailable(
                "Microsoft OIDC HTTP client configuration failed".to_string(),
            )
        })?;
        let graph = config
            .directory_enabled()
            .then(|| MicrosoftOidcHttpClient::for_graph(outbound_tls))
            .transpose()
            .map_err(|_| {
                ManagedStoreError::Unavailable(
                    "Microsoft Graph HTTP client configuration failed".into(),
                )
            })?;
        Ok(Self::with_components(
            config,
            Arc::new(ProductionMicrosoftOidcTransport { client, graph }),
            Arc::new(SystemMicrosoftOidcClock),
            MicrosoftAuthority::Serving(store),
        ))
    }

    /// Transport-only tests run on a virtual clock, without a database.
    #[cfg(test)]
    pub(crate) fn test_transport(
        config: MicrosoftOidcRuntimeConfig,
        transport: Arc<dyn MicrosoftOidcTransport>,
        clock: Arc<dyn MicrosoftOidcClock>,
    ) -> Arc<Self> {
        Self::with_components(config, transport, clock, MicrosoftAuthority::AdapterOnly)
    }

    fn with_components(
        config: MicrosoftOidcRuntimeConfig,
        transport: Arc<dyn MicrosoftOidcTransport>,
        clock: Arc<dyn MicrosoftOidcClock>,
        authority: MicrosoftAuthority,
    ) -> Arc<Self> {
        Arc::new(Self {
            config,
            transport: DynamicMicrosoftOidcTransport {
                backend: transport,
                authority,
            },
            clock,
            provider_generation: AtomicU64::new(0),
            metadata_available: AtomicBool::new(false),
            metadata: RwLock::new(None),
            directory: Default::default(),
            refresh_lock: TokioMutex::new(()),
            last_discovery_attempt: Mutex::new(None),
            last_unknown_key_refresh: Mutex::new(None),
        })
    }

    pub(crate) fn config(&self) -> &MicrosoftOidcRuntimeConfig {
        &self.config
    }

    pub(crate) fn clock(&self) -> &dyn MicrosoftOidcClock {
        self.clock.as_ref()
    }

    pub(crate) fn clock_arc(&self) -> Arc<dyn MicrosoftOidcClock> {
        Arc::clone(&self.clock)
    }

    pub(crate) fn http_client(&self) -> &DynamicMicrosoftOidcTransport {
        &self.transport
    }

    fn set_provider_generation(&self, generation: u64) {
        self.provider_generation
            .store(generation, Ordering::Release);
    }

    pub(crate) fn provider_generation(&self) -> u64 {
        self.provider_generation.load(Ordering::Acquire)
    }

    pub(crate) fn available(&self) -> bool {
        self.provider_generation() != 0 && self.metadata_available.load(Ordering::Acquire)
    }

    async fn initialize(&self) -> Result<(), MicrosoftOidcTransportError> {
        let discovery = DynamicMicrosoftOidcTransport {
            backend: self.transport.backend.clone(),
            authority: MicrosoftAuthority::Discovery,
        };
        self.ensure_metadata(false, &discovery).await.map(|_| ())
    }

    async fn initialize_best_effort(&self) -> bool {
        match tokio::time::timeout(MICROSOFT_EAGER_DISCOVERY_TIMEOUT, self.initialize()).await {
            Ok(Ok(())) => true,
            Ok(Err(_)) => false,
            Err(_) => {
                *self.last_discovery_attempt.lock().unwrap() = None;
                false
            }
        }
    }

    async fn ensure_metadata(
        &self,
        require_fresh: bool,
        transport: &DynamicMicrosoftOidcTransport,
    ) -> Result<MicrosoftOidcProviderMetadata, MicrosoftOidcTransportError> {
        let now = self.clock.now();
        if let Some(metadata) = self.metadata.read().await.clone()
            && (!require_fresh
                || now.signed_duration_since(metadata.loaded_at())
                    < ChronoDuration::seconds(MICROSOFT_METADATA_MAX_AGE_SECONDS))
        {
            return Ok(metadata);
        }

        let _guard = self.refresh_lock.lock().await;
        let now = self.clock.now();
        if let Some(metadata) = self.metadata.read().await.clone()
            && (!require_fresh
                || now.signed_duration_since(metadata.loaded_at())
                    < ChronoDuration::seconds(MICROSOFT_METADATA_MAX_AGE_SECONDS))
        {
            return Ok(metadata);
        }
        if self
            .last_discovery_attempt
            .lock()
            .unwrap()
            .is_some_and(|last| {
                now.signed_duration_since(last)
                    < ChronoDuration::seconds(MICROSOFT_REFRESH_THROTTLE_SECONDS)
            })
        {
            return Err(MicrosoftOidcTransportError);
        }
        *self.last_discovery_attempt.lock().unwrap() = Some(now);
        let discovered =
            MicrosoftOidcProviderMetadata::discover(self.config.tenant_id(), transport, now)
                .await
                .map_err(|_| {
                    if self
                        .metadata
                        .try_read()
                        .is_ok_and(|metadata| metadata.is_some())
                    {
                        self.metadata_available.store(false, Ordering::Release);
                    }
                    MicrosoftOidcTransportError
                })?;
        *self.metadata.write().await = Some(discovered.clone());
        self.metadata_available.store(true, Ordering::Release);
        Ok(discovered)
    }

    pub(crate) async fn metadata_for_start(
        &self,
    ) -> Result<MicrosoftOidcProviderMetadata, MicrosoftOidcTransportError> {
        self.ensure_metadata(false, &self.transport).await
    }

    pub(crate) async fn metadata_for_token_validation(
        &self,
    ) -> Result<MicrosoftOidcProviderMetadata, MicrosoftOidcTransportError> {
        self.ensure_metadata(true, &self.transport).await
    }

    pub(crate) async fn refresh_unknown_key(
        &self,
        current: &MicrosoftOidcProviderMetadata,
    ) -> Result<MicrosoftOidcProviderMetadata, MicrosoftOidcTransportError> {
        let _guard = self.refresh_lock.lock().await;
        let now = self.clock.now();
        if let Some(latest) = self.metadata.read().await.clone()
            && latest.loaded_at() > current.loaded_at()
        {
            return Ok(latest);
        }
        let last_refresh = *self.last_unknown_key_refresh.lock().unwrap();
        if let Some(last_refresh) = last_refresh
            && last_refresh.metadata_loaded_at == current.loaded_at()
            && now.signed_duration_since(last_refresh.attempted_at)
                < ChronoDuration::seconds(MICROSOFT_REFRESH_THROTTLE_SECONDS)
        {
            return if last_refresh.succeeded {
                self.metadata
                    .read()
                    .await
                    .clone()
                    .ok_or(MicrosoftOidcTransportError)
            } else {
                Err(MicrosoftOidcTransportError)
            };
        }
        *self.last_unknown_key_refresh.lock().unwrap() = Some(UnknownKeyRefresh {
            metadata_loaded_at: current.loaded_at(),
            attempted_at: now,
            succeeded: false,
        });
        let jwks = openidconnect::core::CoreJsonWebKeySet::fetch_async(
            current.metadata().jwks_uri(),
            &self.transport,
        )
        .await
        .map_err(|_| MicrosoftOidcTransportError)?;
        let refreshed = current
            .with_refreshed_jwks(jwks, now)
            .map_err(|_| MicrosoftOidcTransportError)?;
        *self.metadata.write().await = Some(refreshed.clone());
        *self.last_unknown_key_refresh.lock().unwrap() = Some(UnknownKeyRefresh {
            metadata_loaded_at: current.loaded_at(),
            attempted_at: now,
            succeeded: true,
        });
        Ok(refreshed)
    }
}

struct CachedReadiness {
    checked_at: Instant,
    result: Result<(), String>,
}

// A reload builds a new cache for its own settings and loaded keys. Only
// catalog edits clone this cache with the rest of the published snapshot.
pub(crate) struct ReadinessCache {
    ttl: Duration,
    state: Mutex<Option<CachedReadiness>>,
    integrity: Mutex<Option<VerifiedMaterial>>,
}

struct VerifiedMaterial {
    completed: agent_access_core::postgresql::ownership::Elapsed,
    term: Weak<agent_access_core::postgresql::ownership::Term>,
    generation: u64,
}

#[derive(Clone)]
pub(crate) struct RequestPermits {
    pub(crate) _global: IngressPermit,
    pub(crate) _principal: IngressPermit,
}

impl ReadinessCache {
    pub(crate) fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            state: Mutex::new(None),
            integrity: Mutex::new(None),
        }
    }

    pub(crate) async fn check(&self, runtime: BrokerRuntime) -> Result<(), String> {
        let now = Instant::now();
        if let Some(cached) = self.state.lock().unwrap().as_ref()
            && now.duration_since(cached.checked_at) < self.ttl
        {
            return cached.result.clone();
        }
        let result = runtime.readiness().await.map_err(|error| error.to_string());
        *self.state.lock().unwrap() = Some(CachedReadiness {
            checked_at: now,
            result: result.clone(),
        });
        result
    }
}

impl AsRef<BrokerRuntime> for RuntimeSnapshot {
    fn as_ref(&self) -> &BrokerRuntime {
        &self.runtime
    }
}

impl RuntimeSnapshot {
    /// Publish a completed check only for its original material generation.
    /// A candidate's result becomes visible with its own snapshot, never
    /// through the active runtime while reconciliation is still pending.
    pub(crate) async fn verify_managed_integrity(&self) -> Result<(), ManagedStoreError> {
        let store = self
            .runtime
            .managed_store()
            .ok_or(ManagedStoreError::StaleOwner)?;
        let generation = store.integrity_generation();
        store
            .check_ready(self.runtime.credential_key_ring())
            .await?;
        let mut record = self.readiness_cache.integrity.lock().unwrap();
        if !store.term().can_commit() || store.integrity_generation() != generation {
            return Err(ManagedStoreError::StaleOwner);
        }
        *record = Some(VerifiedMaterial {
            completed: agent_access_core::postgresql::ownership::Elapsed::now(),
            term: Arc::downgrade(store.term()),
            generation,
        });
        Ok(())
    }

    pub(crate) fn verified_material_at(
        &self,
    ) -> Option<agent_access_core::postgresql::ownership::Elapsed> {
        let store = self.runtime.managed_store()?;
        let record = self.readiness_cache.integrity.lock().unwrap();
        let proof = record.as_ref()?;
        (proof.term.ptr_eq(&Arc::downgrade(store.term()))
            && proof.generation == store.integrity_generation())
        .then_some(proof.completed)
    }

    pub(crate) fn clear_verified_material(&self) {
        self.readiness_cache.integrity.lock().unwrap().take();
    }

    /// Every background pass takes fresh admission. Waiting for the next
    /// tick keeps no work registered against the serving term.
    pub(crate) async fn worker_pass<F: Future>(&self, work: F) -> Option<F::Output> {
        let permit = self.runtime.admit_managed().ok()?;
        Some(match permit {
            Some(permit) => permit.scope(work).await,
            None => work.await,
        })
    }

    pub(crate) fn same_lifecycle(&self, other: &Self) -> bool {
        self.generation == other.generation
            && self.caller_security_epoch == other.caller_security_epoch
            && Arc::ptr_eq(&self.lifecycle, &other.lifecycle)
    }

    fn bind_decisions(&self, active: &Arc<ArcSwap<Self>>) {
        let active = Arc::downgrade(active);
        let lifecycle = Arc::downgrade(&self.lifecycle);
        let epoch = self.caller_security_epoch;
        let generation = self.generation;
        self.runtime.bind_managed_decisions(move || {
            let current = active.upgrade()?.load_full();
            (generation == current.generation
                && epoch == current.caller_security_epoch
                && lifecycle.ptr_eq(&Arc::downgrade(&current.lifecycle)))
            .then_some(current)
        });
    }

    pub(crate) fn resolve_execution_context(
        &self,
        headers: &axum::http::HeaderMap,
    ) -> Result<agent_access_core::ExecutionContext, agent_access_core::IdentityFailure> {
        self.runtime
            .admit_ingress(headers)?
            .execution_context()
            .map_err(|failure| match failure {
                agent_access_core::ExecutionContextFailure::Required => {
                    agent_access_core::IdentityFailure::ExecutionContextRequired
                }
                agent_access_core::ExecutionContextFailure::Invalid => {
                    agent_access_core::IdentityFailure::ExecutionContextInvalid
                }
            })
    }

    pub(crate) fn new(
        generation: u64,
        config_hash: String,
        runtime: BrokerRuntime,
        state_locks: Arc<StateLockSet>,
    ) -> Arc<Self> {
        runtime.retain_audit_lock(&state_locks);
        Arc::new(Self {
            prepared_spec: Arc::new(crate::handlers::spec::PreparedSpecConfig::new(
                runtime.config(),
            )),
            generation,
            lifecycle: Arc::new(()),
            caller_security_epoch: 1,
            loaded_at: Utc::now().to_rfc3339(),
            config_hash,
            source_resolver: Arc::new(SourceResolver::new(runtime.trusted_proxies())),
            readiness_cache: Arc::new(ReadinessCache::new(READINESS_CACHE_TTL)),
            runtime,
            state_locks,
            microsoft_oidc: None,
            listener_tls: ListenerTlsIdentities::default(),
        })
    }

    /// Keep the admitted runtime and its local audit and spool locks until
    /// the operation finishes, independently of the response waiter.
    fn spawn_store_write<R, F, Fut>(&self, operation: F) -> tokio::task::JoinHandle<R>
    where
        R: Send + 'static,
        F: FnOnce(BrokerRuntime) -> Fut + Send + 'static,
        Fut: Future<Output = R> + Send + 'static,
    {
        let runtime = self.runtime.clone();
        let state_locks = Arc::clone(&self.state_locks);
        spawn_with_permit(async move {
            let _state_locks = state_locks;
            operation(runtime).await
        })
    }

    /// Pass a handle to the admitted store. The operation acquires publication
    /// and mutation fences before it reserves any database capacity.
    pub(crate) async fn managed_store_call<T, F, Fut>(
        &self,
        operation: F,
    ) -> Result<T, ManagedStoreError>
    where
        T: Send + 'static,
        F: FnOnce(ManagedStore) -> Fut + Send + 'static,
        Fut: Future<Output = Result<T, ManagedStoreError>> + Send + 'static,
    {
        self.spawn_store_write(move |runtime| async move {
            let store = runtime.managed_store().cloned().ok_or_else(|| {
                ManagedStoreError::Unavailable("managed store is not configured".into())
            })?;
            operation(store).await
        })
        .await
        .map_err(|error| {
            ManagedStoreError::Unavailable(format!("managed store task failed: {error}"))
        })?
    }

    /// A managed administrator is an active human principal with the admin role.
    pub(crate) async fn system_attention(&self) -> Result<bool, ManagedStoreError> {
        if !self.runtime.config().management.enabled || self.runtime.managed_store().is_none() {
            return Ok(false);
        }
        self.managed_store_call(|store| async move {
            Ok(store.active_admin_principal_count().await? == 0)
        })
        .await
    }

    pub(crate) async fn warn_if_no_active_administrator(&self, trigger: &'static str) {
        match self.system_attention().await {
            Ok(true) => tracing::warn!(
                event = "microsoft_directory_no_active_administrator",
                trigger,
                "No active administrator. See Management bootstrap in the operator guide."
            ),
            Ok(false) => (),
            Err(error) => tracing::warn!(
                trigger,
                reasonCode = error.reason_code().as_str(),
                "Could not check for an active administrator"
            ),
        }
    }

    pub(crate) async fn new_microsoft_oidc_candidate(
        generation: u64,
        config_hash: String,
        runtime: BrokerRuntime,
        state_locks: Arc<StateLockSet>,
    ) -> Result<Arc<Self>, ManagedStoreError> {
        Self::new_microsoft_oidc_candidate_with_components(
            generation,
            config_hash,
            runtime,
            state_locks,
            None,
            None,
        )
        .await
    }

    pub(crate) async fn new_microsoft_oidc_candidate_with_components(
        generation: u64,
        config_hash: String,
        runtime: BrokerRuntime,
        state_locks: Arc<StateLockSet>,
        transport: Option<Arc<dyn MicrosoftOidcTransport>>,
        clock: Option<Arc<dyn MicrosoftOidcClock>>,
    ) -> Result<Arc<Self>, ManagedStoreError> {
        let microsoft_oidc = match runtime.microsoft_oidc().cloned() {
            Some(config) => {
                let store = runtime.managed_store().cloned().ok_or_else(|| {
                    ManagedStoreError::Unavailable(
                        "Microsoft sign-in requires managed storage".into(),
                    )
                })?;
                let provider = match (transport, clock) {
                    (Some(transport), Some(clock)) => {
                        MicrosoftOidcProviderRuntime::with_components(
                            config,
                            transport,
                            clock,
                            MicrosoftAuthority::Serving(store),
                        )
                    }
                    (None, None) => MicrosoftOidcProviderRuntime::production(
                        config,
                        runtime.outbound_tls(),
                        store,
                    )?,
                    _ => {
                        return Err(ManagedStoreError::Unavailable(
                            "Microsoft OIDC test components are incomplete".to_string(),
                        ));
                    }
                };
                if !provider.initialize_best_effort().await {
                    tracing::warn!(
                        event = "microsoft_oidc_unavailable",
                        configGeneration = generation,
                        "Microsoft OIDC discovery is temporarily unavailable"
                    );
                }
                Some(provider)
            }
            None => None,
        };
        // Startup and reload must attach the same writer-owned state lock,
        // including when Microsoft sign-in is disabled.
        let mut snapshot = Self::new(generation, config_hash, runtime, state_locks);
        Arc::make_mut(&mut snapshot).microsoft_oidc = microsoft_oidc;
        Ok(snapshot)
    }

    /// Ends the live application-minted tokens that this generation's
    /// registrations would no longer mint, so that an operator's narrowing
    /// takes effect when the generation is admitted. The caller holds the
    /// mutation fence (startup, or a reload before it publishes).
    pub(crate) async fn reconcile_application_tokens(
        &self,
    ) -> Result<Vec<agent_access_core::ApplicationTokenReconciliation>, ManagedStoreError> {
        if self.runtime.managed_store().is_none() {
            return Ok(Vec::new());
        }
        let applications = self.runtime.applications().clone();
        self.managed_store_call(move |store| async move {
            store
                .reconcile_application_tokens(
                    &|application_id| applications.registration(application_id),
                    &|client_id| applications.unlisted_client_id_remains_unlisted(client_id),
                )
                .await
        })
        .await
    }

    pub(crate) async fn reconcile_microsoft_oidc_provider(&self) -> Result<(), ManagedStoreError> {
        self.reconcile_microsoft_oidc_provider_with_fallback(None)
            .await
    }

    pub(crate) async fn reconcile_microsoft_oidc_provider_with_fallback(
        &self,
        previous_runtime: Option<&BrokerRuntime>,
    ) -> Result<(), ManagedStoreError> {
        let store = self.runtime.managed_store().or_else(|| {
            previous_runtime.and_then(|previous_runtime| previous_runtime.managed_store())
        });
        let Some(store) = store else {
            return if self.microsoft_oidc.is_some() {
                Err(ManagedStoreError::OidcProviderUnavailable)
            } else {
                Ok(())
            };
        };
        if let Some(provider) = self.microsoft_oidc.as_ref() {
            let config = provider.config();
            let state = store
                .reconcile_oidc_provider_state(OidcProviderStateReconcileRequest {
                    tenant_id: config.tenant_id().to_string(),
                    client_id: config.client_id().to_string(),
                    enabled: true,
                    config_fingerprint: config.config_fingerprint().to_string(),
                    external_membership_ttl_seconds: config.external_membership_ttl_seconds(),
                    membership_renewal: config.membership_renewal(),
                    invalidate_existing_evidence: false,
                    actor: "system".to_string(),
                })
                .await?;
            provider.set_provider_generation(state.config_generation);
            return Ok(());
        }
        let Some(existing) = store.oidc_provider_state().await? else {
            return Ok(());
        };
        if existing.enabled {
            store
                .reconcile_oidc_provider_state(OidcProviderStateReconcileRequest {
                    tenant_id: existing.tenant_id,
                    client_id: existing.client_id,
                    enabled: false,
                    config_fingerprint: existing.config_fingerprint,
                    external_membership_ttl_seconds: existing.external_membership_ttl_seconds,
                    membership_renewal: false,
                    invalidate_existing_evidence: false,
                    actor: "system".to_string(),
                })
                .await?;
        }
        Ok(())
    }
}

impl ReloadableState {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_snapshot(
        config_path: PathBuf,
        backends: Arc<BackendRegistry>,
        build_status: BrokerBuildStatus,
        snapshot: Arc<RuntimeSnapshot>,
        body_hard_cap: usize,
        reload_timeout: Duration,
        shutdown_timeout: Duration,
        audit_registry: Arc<AuditRuntimeRegistry>,
    ) -> Self {
        let active = Arc::new(ArcSwap::from(Arc::clone(&snapshot)));
        snapshot.bind_decisions(&active);
        Self {
            config_path,
            listener_tls_files: ListenerTlsFiles::default(),
            local_socket_override: None,
            backends,
            build_status: Arc::new(build_status),
            active,
            caller_security_publication: RwLock::new(()),
            active_lock_set: ArcSwap::from(Arc::clone(&snapshot.state_locks)),
            state_lock_history: Mutex::new(vec![Arc::downgrade(&snapshot.state_locks)]),
            policy_mutation_lock: Arc::new(TokioMutex::new(())),
            portal_policy_publishers: TokioMutex::new(()),
            portal_import_publishers: TokioMutex::new(()),
            reload_lock: TokioMutex::new(()),
            reload_in_progress: AtomicBool::new(false),
            shared_ingress: Arc::new(IngressGuards::new()),
            service_detail_ingress: Arc::new(IngressGuards::new()),
            access_key_resolution_ingress: Arc::new(IngressGuards::new()),
            access_key_snapshot_ingress: Arc::new(IngressGuards::new()),
            shared_invocations: Arc::new(InvocationLimiter::for_runtime(
                snapshot.runtime.shared_invocation_limits(),
            )),
            admission_owners: Arc::new(crate::admission::AdmissionRegistry::default()),
            application_owners: Arc::new(crate::owner_drain::OwnerDrain::default()),
            shared_spool: Arc::new(UploadSpoolBudgets::new()),
            operations: Arc::new(crate::operations::OperationRegistry::default()),
            body_hard_cap,
            reload_timeout,
            shutdown_timeout,
            audit_registry,
            last_reload_attempt: Mutex::new(None),
            directory_refresh: Default::default(),
            oauth_revocations: Default::default(),
            membership_renewals: Arc::new(crate::membership_renewal::MembershipRenewals::new()),
            #[cfg(test)]
            before_oauth_activation: Mutex::new(None),
            #[cfg(test)]
            microsoft_oidc_test_components: Mutex::new(None),
            #[cfg(test)]
            mcp_admission_barrier: Mutex::new(None),
            #[cfg(test)]
            application_reconciliation_barrier: Mutex::new(None),
            #[cfg(test)]
            sign_in_completion_barrier: Mutex::new(None),
            #[cfg(test)]
            before_token_store_lock: Mutex::new(None),
            #[cfg(test)]
            before_writer_catch_up: Mutex::new(None),
            #[cfg(test)]
            before_import_commit: Mutex::new(None),
            #[cfg(test)]
            access_key_resolution_store_barrier: Mutex::new(None),
            #[cfg(test)]
            access_key_resolution_answer_cap: Mutex::new(None),
            #[cfg(test)]
            access_key_mint_barrier: Mutex::new(None),
            #[cfg(test)]
            account_username_fill_batch_size: Mutex::new(None),
            #[cfg(test)]
            account_username_fill_barrier: Mutex::new(None),
            #[cfg(test)]
            gateway_dispatch_barrier: Mutex::new(None),
            #[cfg(test)]
            mcp_discovery_barrier: Mutex::new(None),
            #[cfg(test)]
            service_detail_limit_barrier: Mutex::new(None),
            #[cfg(test)]
            service_detail_context_barrier: Mutex::new(None),
            #[cfg(test)]
            mcp_cleanup_completed: tokio::sync::Notify::new(),
            #[cfg(test)]
            mcp_intake_barrier: Mutex::new(None),
            #[cfg(test)]
            mcp_preprotocol_barrier: Mutex::new(None),
            #[cfg(test)]
            mcp_preprotocol_expiry: Mutex::new(None),
            #[cfg(test)]
            mcp_prune_barrier: Mutex::new(None),
            #[cfg(test)]
            mcp_background_prune_barrier: Mutex::new(None),
            #[cfg(test)]
            mcp_prune_waiting: tokio::sync::Notify::new(),
            #[cfg(test)]
            mcp_reap_completed: tokio::sync::Notify::new(),
            #[cfg(test)]
            mcp_session_count: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            mcp_cleanup_paused: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Replaces the invocation limiter, for tests that control its clock.
    #[cfg(test)]
    pub(crate) fn with_invocation_limiter(mut self, mut limiter: InvocationLimiter) -> Self {
        limiter.initialize_runtime(self.current().runtime.shared_invocation_limits());
        self.shared_invocations = Arc::new(limiter);
        self
    }

    pub(crate) fn current(&self) -> Arc<RuntimeSnapshot> {
        self.active.load_full()
    }

    #[cfg(test)]
    pub(crate) async fn wait_gateway_dispatch_barrier(&self, phase: GatewayDispatchPhase) {
        let barrier = {
            let mut slot = self.gateway_dispatch_barrier.lock().unwrap();
            if slot
                .as_ref()
                .is_some_and(|(selected, _)| *selected == phase)
            {
                slot.take().map(|(_, barrier)| barrier)
            } else {
                None
            }
        };
        if let Some(barrier) = barrier {
            barrier.reached.notify_one();
            barrier.release.acquire().await.unwrap().forget();
        }
    }

    #[cfg(test)]
    pub(crate) async fn wait_mcp_admission_barrier(&self) {
        let barrier = self.mcp_admission_barrier.lock().unwrap().take();
        if let Some(barrier) = barrier {
            barrier.reached.notify_one();
            barrier.release.acquire().await.unwrap().forget();
        }
    }

    #[cfg(test)]
    pub(crate) async fn wait_mcp_discovery_barrier(&self) {
        let barrier = self.mcp_discovery_barrier.lock().unwrap().take();
        if let Some(barrier) = barrier {
            barrier.reached.notify_one();
            barrier.release.acquire().await.unwrap().forget();
        }
    }

    #[cfg(test)]
    pub(crate) async fn wait_mcp_intake_barrier(&self) -> Option<Arc<McpBlockingBarrier>> {
        let barrier = self.mcp_intake_barrier.lock().unwrap().take();
        if let Some(barrier) = &barrier {
            barrier.wait_async().await;
        }
        barrier
    }

    #[cfg(test)]
    pub(crate) async fn wait_mcp_prune_barrier(
        &self,
        background: bool,
        batch_size: usize,
    ) -> Option<Arc<McpBlockingBarrier>> {
        let barrier = if background {
            let mut pending = self.mcp_background_prune_barrier.lock().unwrap();
            if pending
                .as_ref()
                .is_some_and(|(expected, _)| *expected == batch_size)
            {
                pending.take().map(|(_, barrier)| barrier)
            } else {
                None
            }
        } else {
            None
        }
        .or_else(|| self.mcp_prune_barrier.lock().unwrap().take());
        if let Some(barrier) = &barrier {
            barrier.wait_async().await;
        }
        barrier
    }

    #[cfg(test)]
    pub(crate) async fn wait_mcp_preprotocol_barrier(&self, phase: crate::mcp::PreProtocolPhase) {
        let barrier = {
            let mut pending = self.mcp_preprotocol_barrier.lock().unwrap();
            if pending
                .as_ref()
                .is_some_and(|(expected, _)| *expected == phase)
            {
                pending.take().map(|(_, barrier)| barrier)
            } else {
                None
            }
        };
        if let Some(barrier) = barrier {
            barrier.wait_async().await;
        }
    }

    /// Publish the loaded caller contract and its process-local epoch together.
    /// Comparing loaded secrets, rather than secret references, prevents an ABA
    /// rotation from restoring an earlier session's authority.
    pub(crate) fn publish_snapshot_locked(
        &self,
        mut next: Arc<RuntimeSnapshot>,
        _publication: tokio::sync::RwLockWriteGuard<'_, ()>,
    ) -> Arc<RuntimeSnapshot> {
        let previous = self.current();
        let changed =
            previous.runtime.caller_security_binding() != next.runtime.caller_security_binding();
        Arc::make_mut(&mut next).lifecycle = Arc::new(());
        Arc::make_mut(&mut next).caller_security_epoch = if changed {
            previous
                .caller_security_epoch
                .checked_add(1)
                .expect("caller security epoch exhausted")
        } else {
            previous.caller_security_epoch
        };
        Arc::make_mut(&mut next)
            .runtime
            .replace_configured_decisions(&previous.runtime);
        next.bind_decisions(&self.active);
        self.shared_invocations
            .publish_configured(next.runtime.shared_invocation_limits(), |_| {
                next.runtime
                    .with_policy_publication(|| self.active.store(next.clone()));
            });
        next
    }

    #[cfg(test)]
    pub(crate) async fn publish_snapshot(
        &self,
        next: Arc<RuntimeSnapshot>,
    ) -> Arc<RuntimeSnapshot> {
        self.publish_snapshot_locked(next, self.caller_security_publication.write().await)
    }

    /// The caller check and authoritative store read share one publication
    /// fence. A successful closure is the attested identity admission point;
    /// an already admitted operation is independent of later reloads.
    pub(crate) async fn with_caller_security<T, F, Fut>(
        &self,
        expected_epoch: u64,
        stale: agent_access_core::IdentityFailure,
        check: F,
    ) -> Result<T, agent_access_core::IdentityFailure>
    where
        F: FnOnce(Arc<RuntimeSnapshot>) -> Fut + Send,
        Fut: Future<Output = Result<T, agent_access_core::IdentityFailure>> + Send,
    {
        self.with_current_caller_security(move |current| async move {
            if current.caller_security_epoch != expected_epoch {
                return Err(stale);
            }
            check(current).await
        })
        .await
    }

    /// Fence publication while the caller captures its authorized view.
    /// Always enter this section before checking out a database client.
    pub(crate) async fn with_current_caller_security<T, F, Fut>(
        &self,
        check: F,
    ) -> Result<T, agent_access_core::IdentityFailure>
    where
        F: FnOnce(Arc<RuntimeSnapshot>) -> Fut + Send,
        Fut: Future<Output = Result<T, agent_access_core::IdentityFailure>> + Send,
    {
        let _publication = self.caller_security_publication.read().await;
        check(self.current()).await
    }

    /// The broker's effective node ID. Reload never changes it.
    pub(crate) fn node_id(&self) -> String {
        self.current().runtime.node_id().to_string()
    }

    #[cfg(test)]
    pub(crate) async fn managed_policy_mutation<T, F, Fut>(
        &self,
        operation: F,
    ) -> Result<T, ManagedStoreError>
    where
        T: Send + 'static,
        F: FnOnce(BrokerRuntime) -> Fut + Send + 'static,
        Fut: Future<Output = Result<T, ManagedStoreError>> + Send + 'static,
    {
        let Ok(guard) = self.policy_mutation_lock.clone().try_lock_owned() else {
            return Err(ManagedStoreError::ReloadInProgress);
        };
        self.current()
            .spawn_store_write(move |runtime| async move {
                let _guard = guard;
                operation(runtime).await
            })
            .await
            .map_err(|error| {
                ManagedStoreError::Unavailable(format!(
                    "managed policy mutation task failed: {error}"
                ))
            })?
    }

    pub(crate) async fn managed_policy_mutation_from_snapshot<T, F, Fut>(
        self: &Arc<Self>,
        snapshot: Arc<RuntimeSnapshot>,
        operation: F,
    ) -> Result<T, ManagedStoreError>
    where
        T: Send + 'static,
        F: FnOnce(BrokerRuntime) -> Fut + Send + 'static,
        Fut: Future<Output = Result<T, ManagedStoreError>> + Send + 'static,
    {
        self.publish_mutation(snapshot, CatalogBasis::Current, move |runtime| async move {
            let result = operation(runtime.clone()).await?;
            Ok((runtime, result))
        })
        .await
    }

    pub(crate) async fn token_store_call_from_snapshot<T, F, Fut>(
        self: &Arc<Self>,
        snapshot: Arc<RuntimeSnapshot>,
        operation: F,
    ) -> Result<T, ManagedStoreError>
    where
        T: Send + 'static,
        F: FnOnce(BrokerRuntime) -> Fut + Send + 'static,
        Fut: Future<Output = Result<T, ManagedStoreError>> + Send + 'static,
    {
        let state = self.clone();
        // The owner survives cancellation of the HTTP response waiter. Never
        // release the reload fence until the guarded database operation is complete.
        spawn_with_permit(async move {
            #[cfg(test)]
            {
                let waiting = state.before_token_store_lock.lock().unwrap().take();
                if let Some(waiting) = waiting {
                    waiting.reached.notify_one();
                    waiting.release.acquire().await.unwrap().forget();
                }
            }
            let _guard = state.policy_mutation_lock.lock().await;
            let current = state.current();
            if !current.same_lifecycle(&snapshot) {
                return Err(ManagedStoreError::VersionConflict);
            }
            // Recompute the operation's environment from the serialized runtime.
            // Prepared credential writes still verify their exact contract in the store.
            current
                .spawn_store_write(operation)
                .await
                .map_err(|error| {
                    ManagedStoreError::Unavailable(format!(
                        "managed policy mutation task failed: {error}"
                    ))
                })?
        })
        .await
        .map_err(|error| {
            ManagedStoreError::Unavailable(format!("managed mutation owner failed: {error}"))
        })?
    }

    /// The mutation owner has validated the whole catalog and still holds
    /// policy_mutation_lock. The listener and caller contract are unchanged.
    pub(crate) fn publish_managed_catalog(
        &self,
        snapshot: &Arc<RuntimeSnapshot>,
        runtime: BrokerRuntime,
        observed: Option<agent_access_core::CatalogEvidence<'_>>,
    ) -> Option<Arc<RuntimeSnapshot>> {
        assert!(
            runtime.caller_security_binding() == snapshot.runtime.caller_security_binding(),
            "managed changes cannot replace the caller security binding"
        );
        let next = Arc::new(RuntimeSnapshot {
            runtime,
            ..(**snapshot).clone()
        });
        let (changed, retire) = snapshot.runtime.prepare_dispatch_retirement(&next.runtime);
        self.shared_invocations
            .publish_managed(next.runtime.shared_invocation_limits(), &changed, || {
                let install = || {
                    self.active.store(next.clone());
                    retire();
                };
                match observed {
                    Some(evidence) => evidence.try_publish(&next.runtime, install),
                    None => {
                        next.runtime.with_policy_publication(install);
                        true
                    }
                }
            })
            .then_some(next)
    }

    #[cfg(test)]
    pub(crate) async fn imported_service_mutation<T, F, Fut>(
        self: &Arc<Self>,
        snapshot: Arc<RuntimeSnapshot>,
        operation: F,
    ) -> Result<T, ManagedStoreError>
    where
        T: Send + 'static,
        F: FnOnce(BrokerRuntime) -> Fut + Send + 'static,
        Fut: Future<Output = Result<(BrokerRuntime, T), ManagedStoreError>> + Send + 'static,
    {
        self.publish_mutation(snapshot, CatalogBasis::Prepared, operation)
            .await
    }

    /// Own the complete DB commit and publication even when the HTTP waiter
    /// disappears. Prepared work still belongs to its original catalog.
    pub(crate) async fn publish_mutation<T, F, Fut>(
        self: &Arc<Self>,
        snapshot: Arc<RuntimeSnapshot>,
        basis: CatalogBasis,
        operation: F,
    ) -> Result<T, ManagedStoreError>
    where
        T: Send + 'static,
        F: FnOnce(BrokerRuntime) -> Fut + Send + 'static,
        Fut: Future<Output = Result<(BrokerRuntime, T), ManagedStoreError>> + Send + 'static,
    {
        self.publish_mutation_until(snapshot, basis, None, operation)
            .await
    }

    /// A portal writer may expire while waiting for its turn. After handoff
    /// the store owner must finish any possible commit and its publication.
    pub(crate) async fn publish_mutation_until<T, F, Fut>(
        self: &Arc<Self>,
        snapshot: Arc<RuntimeSnapshot>,
        basis: CatalogBasis,
        deadline: Option<tokio::time::Instant>,
        operation: F,
    ) -> Result<T, ManagedStoreError>
    where
        T: Send + 'static,
        F: FnOnce(BrokerRuntime) -> Fut + Send + 'static,
        Fut: Future<Output = Result<(BrokerRuntime, T), ManagedStoreError>> + Send + 'static,
    {
        let state = self.clone();
        spawn_with_permit(async move {
            let lock = state.policy_mutation_lock.lock();
            let _guard = if let Some(deadline) = deadline {
                let expired =
                    || ManagedStoreError::Unavailable("import publication wait expired".into());
                let guard = tokio::time::timeout_at(deadline, lock)
                    .await
                    .map_err(|_| expired())?;
                if tokio::time::Instant::now() >= deadline {
                    return Err(expired());
                }
                guard
            } else {
                lock.await
            };
            let current = state.current();
            if !current.same_lifecycle(&snapshot)
                || (matches!(basis, CatalogBasis::Prepared) && !Arc::ptr_eq(&current, &snapshot))
            {
                return Err(ManagedStoreError::VersionConflict);
            }
            let snapshot = current;
            // Keep publication covered across the owner-task join and
            // catalog swap. A panic or cancellation here could
            // leave durable edits behind an older imported catalog.
            struct PendingPublication<'a>(Option<&'a agent_access_core::ManagedStore>);
            impl Drop for PendingPublication<'_> {
                fn drop(&mut self) {
                    if let Some(store) = self.0 {
                        store.term().poison();
                    }
                }
            }
            let mut pending = PendingPublication(snapshot.runtime.managed_store());
            let (runtime, result) = match snapshot.spawn_store_write(operation).await {
                Ok(Ok(value)) => value,
                Ok(Err(error)) => {
                    // The storage guard already closes this term if an
                    // uncertain publication commit could not be read back.
                    pending.0 = None;
                    return Err(error);
                }
                Err(_) => {
                    return Err(ManagedStoreError::Unavailable(
                        "import mutation owner failed".into(),
                    ));
                }
            };
            if snapshot.runtime.shares_import_catalog(&runtime) {
                // In-place edits publish versions with the shared ArcSwap.
                pending.0 = None;
                return Ok(result);
            }
            let next = state
                .publish_managed_catalog(&snapshot, runtime, None)
                .expect("local catalog publication cannot be superseded");
            pending.0 = None;
            next.runtime.warn_aggregate_mcp_names();
            Ok(result)
        })
        .await
        .map_err(|_| ManagedStoreError::Unavailable("import publication owner failed".into()))?
    }

    pub(crate) fn last_reload_attempt(&self) -> Option<ReloadAttemptSummary> {
        self.last_reload_attempt.lock().unwrap().clone()
    }

    pub(crate) fn set_last_reload_attempt(&self, summary: ReloadAttemptSummary) {
        *self.last_reload_attempt.lock().unwrap() = Some(summary);
    }

    pub(crate) fn live_state_lock_sets(&self) -> Vec<Arc<StateLockSet>> {
        let active = self.active_lock_set.load_full();
        let mut history = self.state_lock_history.lock().unwrap();
        let mut live = vec![active];
        for lock_set in history.iter().filter_map(Weak::upgrade) {
            if !live.iter().any(|existing| Arc::ptr_eq(existing, &lock_set)) {
                live.push(lock_set);
            }
        }
        *history = live.iter().map(Arc::downgrade).collect();
        drop(history);
        // A retired writer may still be draining after all references to
        // its snapshot and the snapshot's other state locks have gone.
        live.extend(self.audit_registry.live_audit_locks());
        live
    }

    pub(crate) fn track_state_lock_set(&self, lock_set: &Arc<StateLockSet>) {
        let mut history = self.state_lock_history.lock().unwrap();
        let mut live = history.iter().filter_map(Weak::upgrade).collect::<Vec<_>>();
        if !live.iter().any(|existing| Arc::ptr_eq(existing, lock_set)) {
            live.push(Arc::clone(lock_set));
        }
        *history = live.iter().map(Arc::downgrade).collect();
    }

    pub(crate) async fn shutdown_operations(&self, timeout: Duration) -> usize {
        self.operations.shutdown(timeout).await
    }

    /// Closes the command registry every generation shares, kills each live
    /// command process group and waits up to `timeout` for the supervisors
    /// to reap them and return their permits. Returns how many have not.
    pub(crate) async fn shutdown_command_processes(&self, timeout: Duration) -> usize {
        self.current()
            .runtime
            .command_registry()
            .close_and_drain(timeout)
            .await
    }

    pub(crate) fn cancel_terminal_audits(&self) -> usize {
        self.audit_registry.cancel_terminal_audits()
    }

    pub(crate) async fn shutdown_audit(&self, timeout: Duration) -> Result<(), RuntimeError> {
        self.audit_registry.shutdown_and_drain(timeout).await
    }
}

#[cfg(test)]
mod execution_context_tests {
    use super::*;
    use agent_access_core::{EXECUTION_CONTEXT_HEADER, parse_broker_config_raw};
    use axum::http::{HeaderMap, HeaderValue};

    async fn runtime(execution_context: &str) -> BrokerRuntime {
        let spool = crate::tests::temp_path("spool");
        let config = parse_broker_config_raw(
            "state-execution-context-test.toml",
            &format!(
                r#"
                {execution_context}

                [identity]
                mode = "anonymous"
                authority = "toml"

                [policy]
                authority = "toml"
                default_decision = "deny"

                [limits]
                upload_spool_dir = {spool:?}
                "#,
                spool = spool.display().to_string()
            ),
            &std::sync::Arc::new(crate::backend_registry()),
        )
        .expect("test broker config is valid");
        BrokerRuntime::new(config)
            .await
            .expect("test runtime builds")
    }

    fn context_header(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            EXECUTION_CONTEXT_HEADER,
            HeaderValue::from_str(value).unwrap(),
        );
        headers
    }

    #[tokio::test]
    async fn snapshots_retain_generation_coherent_execution_context_resolvers() {
        let old = RuntimeSnapshot::new(
            1,
            "old".to_string(),
            runtime("").await,
            StateLockSet::empty(),
        );
        let candidate = RuntimeSnapshot::new(
            2,
            "candidate".to_string(),
            runtime(
                r#"
                [execution_context]
                allowed_values = ["internal"]
                "#,
            )
            .await,
            StateLockSet::empty(),
        );

        assert_eq!(
            old.resolve_execution_context(&HeaderMap::new())
                .unwrap()
                .as_str(),
            "default"
        );
        assert!(
            candidate
                .resolve_execution_context(&HeaderMap::new())
                .is_err()
        );
        assert!(
            candidate
                .resolve_execution_context(&context_header("internal"))
                .is_err()
        );

        // An in-flight request retaining the old snapshot retains the resolver
        // built from that snapshot's configuration.
        assert_eq!(
            old.resolve_execution_context(&HeaderMap::new())
                .unwrap()
                .as_str(),
            "default"
        );
    }
}

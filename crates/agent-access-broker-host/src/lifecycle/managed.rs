//! The public and gateway sockets, signal handlers and process-local storage
//! survive elections. Each activation installs one new business runtime.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use agent_access_core::{
    BrokerRuntime, BrokerTokenHasher, CredentialKeyRing, StorageScope,
    postgresql::{
        deployment::{BuildIdentity, LocalDeployment},
        driver::Driver,
        ownership::{Lifecycle, OwnershipError, RouteObserver, Supervisor, Term},
    },
};
use anyhow::{Context, Result};
use arc_swap::{ArcSwap, ArcSwapOption};
use async_trait::async_trait;
use futures_util::StreamExt;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::instrument::WithSubscriber;

use super::{
    DrainReport, Prepared, ReloadRequest, ReloadableState, Servers, ShutdownCause,
    ShutdownCoordinator, SignalSource, StartupHooks, bind_listeners, build_gateway_router,
    drain_runtime, public_router, start_workers,
};
use crate::reload::ConfigOperationResponse;

mod readiness;
mod router;

struct Published {
    term: Arc<Term>,
    state: Arc<ReloadableState>,
    public: axum::Router,
    gateway: Option<axum::Router>,
    checks: readiness::Checks,
    requests: Arc<crate::owner_drain::OwnerDrain>,
}

/// The listener, request and policy maintenance and integrity monitor are mandatory while active.
/// A worker can also disappear by panic, before the next join is polled.
pub(super) struct ActiveWorker {
    pub(super) shutdown: ShutdownCoordinator,
    pub(super) term: Arc<Term>,
}

impl Drop for ActiveWorker {
    fn drop(&mut self) {
        if !self.shutdown.is_shutdown() {
            self.term.withdraw();
        }
    }
}

struct Cycle {
    published: Arc<Published>,
    mcp: crate::mcp::Endpoint,
    shutdown: ShutdownCoordinator,
    tasks: Servers,
    #[cfg(target_os = "linux")]
    local: Option<crate::local_socket::BoundLocalSocket>,
}

#[derive(Clone)]
struct InterruptedReload {
    previous: std::sync::Weak<Prepared>,
    target: Arc<LocalDeployment>,
    driver: Driver,
}

struct Service {
    storage: Arc<StorageScope>,
    staged: ArcSwap<Prepared>,
    route: Option<Arc<RouteObserver>>,
    active: ArcSwapOption<Published>,
    cycle: Mutex<Option<Cycle>>,
    interrupted: Mutex<Option<InterruptedReload>>,
    #[cfg(any(test, feature = "test-support"))]
    startup: Mutex<StartupHooks>,
    #[cfg(test)]
    service: std::sync::Weak<Service>,
    drain: Mutex<DrainReport>,
}

fn measure(prepared: &Prepared) -> Result<LocalDeployment> {
    // These local files may have changed during standby. Never offer a
    // route or contend with an unreadable key or a missing static secret.
    if let Some(ring) = &prepared.config.credential_encryption {
        CredentialKeyRing::load(ring)?;
    }
    if let Some(tokens) = &prepared.config.broker_tokens {
        BrokerTokenHasher::load(tokens)?;
    }
    BrokerRuntime::check_local_credentials(&prepared.config)?;
    let build = BuildIdentity::measure(&prepared.build, &prepared.config)?;
    Ok(LocalDeployment::from_config(
        &prepared.config,
        build,
        &prepared.inputs,
    )?)
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) async fn initialize_test_service(
    composition: &super::BrokerComposition,
    identity: &super::AssemblyIdentity,
    options: &super::ServeOptions,
) -> Result<LocalDeployment> {
    use agent_access_core::postgresql::{deployment::DeploymentApproval, schema};

    let backends = composition.registry().clone();
    let status = identity.build_status(composition)?;
    let options = options.clone();
    let (driver, local) = tokio::task::spawn_blocking(move || -> Result<_> {
        let prepared = Prepared::read(options, backends, status, None)?;
        let local = measure(&prepared)?;
        let config = prepared
            .config
            .postgresql
            .as_ref()
            .context("a PostgreSQL test database is required")?;
        Ok((Driver::new(config), local))
    })
    .await??;
    schema::initialize(&driver, &DeploymentApproval::initial(&local)?).await?;
    Ok(local)
}

pub(super) async fn serve(
    prepared: Prepared,
    signals: SignalSource,
    #[cfg_attr(not(any(test, feature = "test-support")), allow(unused_mut))]
    mut startup: StartupHooks,
) -> Result<DrainReport> {
    let options = &prepared.options;
    let budget = options.shutdown_timeout;
    let audit = prepared.audit_registry.clone();
    let driver = Driver::new(
        prepared
            .config
            .postgresql
            .as_ref()
            .context("missing PostgreSQL endpoint")?,
    );
    let stop = CancellationToken::new();
    let mut supervisor = Supervisor::new(
        driver.clone(),
        prepared.node_id.clone(),
        stop.clone(),
        budget,
    )?;
    let route = prepared
        .config
        .deployment
        .route_check
        .as_ref()
        .map(|_| Arc::new(RouteObserver::default()));
    if let Some(route) = &route {
        supervisor = supervisor.with_route_observer(route.clone());
    }
    #[cfg(any(test, feature = "test-support"))]
    let listeners = match startup.listeners.take() {
        Some(prebound) => prebound.into_tokio()?,
        None => bind_listeners(options.listen, options.gateway_listen).await?,
    };
    #[cfg(not(any(test, feature = "test-support")))]
    let listeners = bind_listeners(options.listen, options.gateway_listen).await?;
    #[cfg(not(any(test, feature = "test-support")))]
    let _ = startup;
    let site = Arc::new_cyclic(|_service| Service {
        storage: Arc::new(StorageScope::new(driver)),
        staged: ArcSwap::from_pointee(prepared),
        route,
        active: ArcSwapOption::empty(),
        cycle: Mutex::new(None),
        interrupted: Mutex::new(None),
        #[cfg(any(test, feature = "test-support"))]
        startup: Mutex::new(startup),
        #[cfg(test)]
        service: _service.clone(),
        drain: Mutex::new(DrainReport::default()),
    });
    let coordinator = ShutdownCoordinator::new();
    let mut servers = Servers::new();
    site.listen(&mut servers, &coordinator, listeners.0, false)?;
    if let Some((_, gateway)) = listeners.1 {
        site.listen(&mut servers, &coordinator, gateway, true)?;
    }

    let standby = site.storage.clone();
    let stopped = coordinator.clone();
    servers.tasks.spawn(
        async move {
            tokio::select! {
                _ = stopped.wait() => Ok(()),
                _ = standby.preload_request_snapshots() => Ok(()),
            }
        }
        .with_current_subscriber(),
    );

    let SignalSource {
        mut shutdown,
        mut reload,
    } = signals;
    let mut changes = JoinSet::new();
    let mut reload_open = true;
    let mut listener_failed = false;
    let mut owner = Box::pin(supervisor.run(site.as_ref()));
    // A control request may already be waiting for PostgreSQL when stop
    // arrives. That wait and a final surrender share the service deadline.
    let deadline = async {
        coordinator.wait().await;
        if let Some(remaining) = super::remaining_shutdown_time(&coordinator, budget) {
            tokio::time::sleep(remaining).await;
        }
    };
    tokio::pin!(deadline);
    // Poll both signal sources before the first possible election. Keep
    // polling until in-flight control decisions and retirement have settled.
    let result = loop {
        tokio::select! {
            biased;
            _ = &mut deadline => break Err(OwnershipError::IncompleteDrain),
            cause = &mut shutdown, if !stop.is_cancelled() => {
                stop.cancel();
                coordinator.trigger(cause);
            }
            event = servers.tasks.join_next(), if !stop.is_cancelled() => {
                listener_failed = true;
                stop.cancel();
                coordinator.trigger(ShutdownCause::ListenerFinished);
                if !matches!(event, Some(Ok(Ok(())))) {
                    tracing::error!(event = "broker_listener_failed");
                }
            }
            request = reload.next(), if reload_open && !stop.is_cancelled() => {
                if let Some(request) = request {
                    let site = site.clone();
                    changes.spawn(async move { site.reload(request).await }.with_current_subscriber());
                } else {
                    reload_open = false;
                }
            }
            result = changes.join_next(), if !changes.is_empty() => {
                if !matches!(result, Some(Ok(()))) {
                    listener_failed = true;
                    stop.cancel();
                    coordinator.trigger(ShutdownCause::ListenerError("reload task failed".into()));
                }
            }
            result = &mut owner => break result,
        }
    };
    drop(owner);
    stop.cancel();
    coordinator.trigger(ShutdownCause::ListenerFinished);
    // The owner has already drained every admitted HTTP body. A client
    // still negotiating TLS or partway through its headers has no work in
    // that term. Allow buffered frames to flush, then close those idle
    // transports early enough to join their tasks within the same deadline.
    let remaining = super::remaining_shutdown_time(&coordinator, budget).unwrap_or_default();
    let flush = (remaining / 2).min(Duration::from_millis(100));
    let failed = match tokio::time::timeout(
        flush,
        super::drain_servers_until_deadline(&mut servers.tasks, &coordinator, budget),
    )
    .await
    {
        Ok(failed) => failed,
        Err(_) => {
            servers.force.cancel();
            super::drain_servers_until_deadline(&mut servers.tasks, &coordinator, budget).await
        }
    };
    if failed {
        servers.cut_off().await;
    }
    let reload_drain = async {
        while let Some(outcome) = changes.join_next().await {
            outcome?;
        }
        Ok::<_, tokio::task::JoinError>(())
    };
    let remaining = super::remaining_shutdown_time(&coordinator, budget).unwrap_or_default();
    let reloaded = tokio::time::timeout(remaining, reload_drain).await;
    // These receipts cannot grant access. They belong to the process, not
    // to an election cycle. Never delay release or a standby for their sake.
    let remaining = super::remaining_shutdown_time(&coordinator, budget).unwrap_or_default();
    let unfinished = site.storage.drain_oauth_returns(remaining).await;
    if unfinished != 0 {
        tracing::warn!(
            event = "broker_oauth_returns_unconfirmed",
            count = unfinished
        );
    }
    // The supervisor is finished. Even a fully spent service budget allows
    // the process-owned writers one short final drain after lease release.
    let remaining = super::remaining_shutdown_time(&coordinator, budget);
    if let Err(error) = audit
        .shutdown_and_drain(audit_drain_budget(remaining))
        .await
    {
        tracing::warn!(event = "audit_shutdown_failed", error = %error);
    }
    result?;
    anyhow::ensure!(
        !listener_failed && !failed && matches!(reloaded, Ok(Ok(()))),
        "managed service shutdown incomplete"
    );
    let report = site.drain.lock().unwrap().clone();
    Ok(report)
}

fn audit_drain_budget(remaining: Option<Duration>) -> Duration {
    super::audit_drain_budget(remaining).min(Duration::from_secs(1))
}

impl Service {
    async fn settle_reload(&self) -> RoleResult<()> {
        let Some(change) = self.interrupted.lock().unwrap().clone() else {
            return Ok(());
        };
        let prior = self.staged.load_full();
        if change.previous.ptr_eq(&Arc::downgrade(&prior))
            && Term::reload_was_approved(&change.driver, &change.target).await?
        {
            let previous = prior.clone();
            let next = tokio::task::spawn_blocking(move || -> Result<_> {
                let next = Prepared::read(
                    previous.options.clone(),
                    previous.backends.clone(),
                    previous.build.clone(),
                    Some(&previous),
                )?;
                anyhow::ensure!(measure(&next)? == *change.target, "reload files changed");
                Ok(Arc::new(next))
            })
            .await
            .map_err(|_| OwnershipError::Ineligible)?
            .map_err(|_| OwnershipError::Ineligible)?;
            // An explicit standby reload supersedes this recovery.
            self.staged.compare_and_swap(&prior, next);
        }
        self.interrupted.lock().unwrap().take();
        Ok(())
    }

    fn hooks(&self) -> StartupHooks {
        #[cfg(any(test, feature = "test-support"))]
        #[cfg_attr(not(test), allow(unused_mut))]
        let mut startup = self.startup.lock().unwrap();
        StartupHooks {
            #[cfg(any(test, feature = "test-support"))]
            provider_fixtures: startup.provider_fixtures.clone(),
            #[cfg(test)]
            microsoft_oidc: startup.microsoft_oidc.clone(),
            #[cfg(test)]
            invocation_limiter: startup.invocation_limiter.take(),
            #[cfg(test)]
            mcp_cleanup_paused: startup.mcp_cleanup_paused,
            ..StartupHooks::default()
        }
    }

    async fn reload(&self, request: ReloadRequest) {
        let response = match self.reload_approved().await {
            Ok(Some(response)) => response,
            Ok(None) => ConfigOperationResponse::signal_result(true),
            Err(_) => {
                tracing::warn!(event = "broker_approval_reload_rejected");
                ConfigOperationResponse::signal_result(false)
            }
        };
        #[cfg(any(test, feature = "test-support"))]
        if let Some(outcome) = request.outcome {
            let _ = outcome.send(response);
        }
        #[cfg(not(any(test, feature = "test-support")))]
        let _ = (request, response);
    }

    async fn reload_approved(&self) -> Result<Option<ConfigOperationResponse>> {
        let staged = self.staged.load_full();
        let owner = self.active.load_full();
        let permit = owner
            .as_ref()
            .map(|active| active.term.admit())
            .transpose()?;
        if let Some(path) = staged.options.release_approval.clone()
            && let Some(change) = tokio::task::spawn_blocking(move || {
                crate::application::read_release_approval(&path)
            })
            .await??
        {
            let active = owner.context("only the active owner may change release approval")?;
            let permit = permit.context("missing release admission")?;
            let snapshot = active.state.current();
            let driver = snapshot
                .runtime
                .managed_store()
                .context("missing managed store")?
                .driver();
            let approval = permit
                .scope(active.approve_release(driver, &change))
                .await?;
            tracing::info!(
                event = "broker_build_approval_applied",
                revision = approval.admission_revision
            );
            return Ok(None);
        }
        if let Some(active) = owner {
            let permit = permit.context("missing reload admission")?;
            return Ok(Some(permit.scope(active.state.reload_from_signal()).await));
        }
        // A standby can stage a measured candidate only. Its local files
        // never confer permission to change the database's approval record.
        let previous = staged.clone();
        let next = tokio::task::spawn_blocking(move || -> Result<_> {
            let next = Prepared::read(
                previous.options.clone(),
                previous.backends.clone(),
                previous.build.clone(),
                Some(&previous),
            )?;
            measure(&next)?;
            Ok(Arc::new(next))
        })
        .await??;
        let cycle = self.cycle.lock().unwrap();
        anyhow::ensure!(
            cycle.is_none() && self.active.load().is_none(),
            "activation in progress"
        );
        let prior = self.staged.compare_and_swap(&staged, next);
        anyhow::ensure!(Arc::ptr_eq(&prior, &staged), "staged snapshot changed");
        tracing::info!(event = "broker_standby_config_staged");
        Ok(None)
    }
}

type RoleResult<T> = std::result::Result<T, OwnershipError>;

#[async_trait]
impl Lifecycle for Service {
    async fn preflight(&self) -> RoleResult<Arc<LocalDeployment>> {
        self.settle_reload().await?;
        let staged = self.staged.load_full();
        let measured = tokio::task::spawn_blocking(move || {
            #[cfg(target_os = "linux")]
            if staged.config.local_socket.path.is_some() {
                crate::local_socket::BoundLocalSocket::preflight(&staged.config.local_socket)?;
            }
            measure(&staged)
        })
        .await
        .ok()
        .and_then(Result::ok)
        .map(Arc::new);
        self.storage.stage_request_snapshots(measured.clone());
        measured.ok_or(OwnershipError::Ineligible)
    }

    async fn activate(&self, term: Arc<Term>) -> RoleResult<()> {
        let staged = self.staged.load_full();
        let approved = self.preflight().await?;
        if approved != term.local() || !Arc::ptr_eq(&staged, &self.staged.load_full()) {
            return Err(OwnershipError::Ineligible);
        }
        let state = staged
            .as_ref()
            .clone()
            .activate(self.hooks(), Some(self.storage.bind(term.clone())))
            .await
            .map_err(|_| OwnershipError::Closed)?;
        let (public, mcp) = public_router(state.clone());
        let gateway = staged
            .options
            .gateway_listen
            .map(|_| build_gateway_router(state.clone()));
        let published = Arc::new(Published {
            term: term.clone(),
            state,
            public,
            gateway,
            checks: readiness::Checks::default(),
            requests: Arc::default(),
        });
        *self.cycle.lock().unwrap() = Some(Cycle {
            published: published.clone(),
            mcp,
            shutdown: ShutdownCoordinator::new(),
            tasks: Servers::new(),
            #[cfg(target_os = "linux")]
            local: None,
        });
        if !Arc::ptr_eq(&staged, &self.staged.load_full()) {
            return Err(OwnershipError::Closed);
        }
        #[cfg(target_os = "linux")]
        if staged.config.local_socket.path.is_some() {
            let config = staged.config.local_socket.clone();
            let local = tokio::task::spawn_blocking(move || {
                crate::local_socket::BoundLocalSocket::bind(config)
            })
            .await
            .map_err(|_| OwnershipError::Closed)?
            .map_err(|_| OwnershipError::Closed)?;
            self.cycle
                .lock()
                .unwrap()
                .as_mut()
                .ok_or(OwnershipError::Closed)?
                .local = Some(local);
        }
        published.verify().await?;
        let snapshot = published.state.current();
        if let Some(store) = snapshot.runtime.managed_store() {
            snapshot.runtime.publish_policy_versions();
            store.activate_request_snapshot().await;
        }
        Ok(())
    }

    async fn recover(&self, term: Arc<Term>) -> RoleResult<()> {
        let active = self.active.load_full().ok_or(OwnershipError::Closed)?;
        if !Arc::ptr_eq(&active.term, &term) {
            return Err(OwnershipError::Replaced);
        }
        // The supervisor has renewed this exact term under the writer guard.
        // Recheck contact and dependencies. Only a completed material scan of
        // this same published runtime can survive an admission change.
        active.verify().await
    }

    fn publish(&self, term: &Arc<Term>) -> RoleResult<()> {
        let staged = self.cycle.lock().unwrap();
        let cycle = staged.as_ref().ok_or(OwnershipError::Closed)?;
        if !Arc::ptr_eq(&cycle.published.term, term) {
            return Err(OwnershipError::Replaced);
        }
        cycle.published.state.audit_registry.resume_reveals();
        self.active.store(Some(cycle.published.clone()));
        Ok(())
    }

    fn started(&self, term: &Arc<Term>) -> RoleResult<()> {
        let mut running = self.cycle.lock().unwrap();
        let cycle = running.as_mut().ok_or(OwnershipError::Closed)?;
        let published = &cycle.published;
        let state = &published.state;
        if !Arc::ptr_eq(&published.term, term) || !term.serving() {
            return Err(OwnershipError::Closed);
        }
        start_workers(state);
        if let Some(store) = state.current().runtime.managed_store().cloned() {
            let current = state.clone();
            let shutdown = cycle.shutdown.clone();
            let worker = ActiveWorker {
                shutdown: shutdown.clone(),
                term: term.clone(),
            };
            cycle.tasks.tasks.spawn(
                async move {
                    let _worker = worker;
                    tokio::select! {
                        _ = shutdown.wait() => Ok(()),
                        _ = store.maintain_request_snapshots() => Ok(()),
                        _ = store.monitor_policy(
                            &current.policy_mutation_lock,
                            || current.current().runtime.clone(),
                            |runtime, evidence| {
                                let Some(next) = current.publish_managed_catalog(
                                    &current.current(), runtime, Some(evidence),
                                ) else {
                                    return false;
                                };
                                next.runtime.warn_aggregate_mcp_names();
                                true
                            },
                        ) => Ok(()),
                    }
                }
                .with_current_subscriber(),
            );
        }
        #[cfg(target_os = "linux")]
        if let Some(listener) = cycle.local.take() {
            cycle
                .tasks
                .serve_local(listener, state.clone(), cycle.shutdown.clone());
        }
        let active = published.clone();
        let shutdown = cycle.shutdown.clone();
        let worker = ActiveWorker {
            shutdown: shutdown.clone(),
            term: term.clone(),
        };
        cycle.tasks.tasks.spawn(
            async move {
                let _worker = worker;
                tokio::select! {
                    _ = shutdown.wait() => Ok(()),
                    _ = active.monitor() => Ok(()),
                }
            }
            .with_current_subscriber(),
        );
        #[cfg(any(test, feature = "test-support"))]
        if let Some(listener) = self.startup.lock().unwrap().listening.take() {
            let _ = listener.send(super::Listening {
                state: state.clone(),
                #[cfg(test)]
                public_app: self
                    .service
                    .upgrade()
                    .ok_or(OwnershipError::Closed)?
                    .router(false),
                #[cfg(test)]
                gateway_app: published
                    .gateway
                    .as_ref()
                    .map(|_| self.service.upgrade().unwrap().router(true)),
            });
        }
        Ok(())
    }

    async fn retire(&self, term: Arc<Term>) -> RoleResult<()> {
        let published = self.active.swap(None).is_some();
        let previous = self.staged.load_full();
        let Some(mut cycle) = self.cycle.lock().unwrap().take() else {
            return Ok(());
        };
        let state = cycle.published.state.clone();
        // An unpublished candidate may have failed even after installing a
        // cycle. Only the last published term can replace the parked writer.
        if published {
            state.current().runtime.park_audit();
        }
        cycle.shutdown.trigger(ShutdownCause::RoleChange);
        // Only wait for request bodies here. Detached work and subprocesses
        // have their own shutdown signals later in drain_runtime.
        let requests = cycle.published.requests.clone();
        requests.begin_shutdown();
        let budget = state.shutdown_timeout;
        cycle.tasks.tasks.spawn(async move {
            anyhow::ensure!(
                requests.drain(budget).await == 0,
                "HTTP requests still active"
            );
            Ok(())
        });
        let report = drain_runtime(
            state.clone(),
            cycle.mcp,
            cycle.shutdown,
            cycle.tasks,
            None,
            state.shutdown_timeout,
        )
        .await
        .map_err(|_| OwnershipError::IncompleteDrain)?;
        if !report.is_clean() {
            return Err(OwnershipError::IncompleteDrain);
        }
        let current = state.current();
        let mut staged = previous.as_ref().clone();
        staged.state_locks = current.state_locks.clone();
        staged.config = current.runtime.config().clone();
        staged.hash = current.config_hash.clone();
        staged.listener_tls = current.listener_tls.clone();
        staged.inputs = current.runtime.runtime_inputs().clone();
        let staged = Arc::new(staged);
        let prior = self.staged.compare_and_swap(&previous, staged.clone());
        if Arc::ptr_eq(&previous, &prior)
            && let Some(target) = term.interrupted_reload()
            && let Some(store) = current.runtime.managed_store()
        {
            *self.interrupted.lock().unwrap() = Some(InterruptedReload {
                previous: Arc::downgrade(&staged),
                target,
                driver: store.driver().clone(),
            });
        }
        *self.drain.lock().unwrap() = report;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{Duration, audit_drain_budget};

    #[test]
    fn managed_audit_drain_is_bounded_even_when_the_service_budget_is_spent() {
        let floor = super::super::SHUTDOWN_DRAIN_FLOOR;
        assert!(!floor.is_zero());
        assert_eq!(audit_drain_budget(None), floor);
        assert_eq!(audit_drain_budget(Some(Duration::ZERO)), floor);
        assert_eq!(audit_drain_budget(Some(Duration::from_millis(1))), floor);
        assert_eq!(
            audit_drain_budget(Some(Duration::from_millis(500))),
            Duration::from_millis(500)
        );
        assert_eq!(
            audit_drain_budget(Some(Duration::from_secs(10))),
            Duration::from_secs(1)
        );
    }
}

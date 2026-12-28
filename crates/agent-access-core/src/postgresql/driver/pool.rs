use super::{
    Class, DriverError, Fault, Outcome, PostgresqlConfig,
    connection::{CONNECT, Physical},
};
use deadpool::{
    Runtime,
    managed::{Manager, Metrics, Object, Pool, PoolError, RecycleError, RecycleResult, Timeouts},
};
use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    sync::Semaphore,
    task::AbortHandle,
    time::{Instant, timeout, timeout_at},
};
use tokio_postgres::Client;

const CHECKOUT: Duration = Duration::from_secs(1);

#[derive(Clone)]
struct Factory {
    config: Arc<PostgresqlConfig>,
    epoch: Arc<AtomicU64>,
    connecting: Arc<Semaphore>,
}

impl Manager for Factory {
    type Type = Physical;
    type Error = DriverError;

    async fn create(&self) -> Result<Physical, DriverError> {
        let epoch = self.epoch.load(Ordering::Acquire);
        // Deadpool carries creation and timeout state through every checkout.
        // Keep the much larger TLS handshake out of callers' futures, paying
        // one allocation only when we open a new physical connection.
        let connect = Box::pin(Physical::connect(
            self.config.clone(),
            self.connecting.clone(),
            epoch,
        ));
        // This budget also covers waiting for a dial permit and local file
        // reads. Exhausting it cannot establish loss of existing sessions.
        timeout(CONNECT, connect)
            .await
            .map_err(|_| DriverError::new(Outcome::Unavailable, Fault::Connect))?
    }

    async fn recycle(
        &self,
        socket: &mut Physical,
        metrics: &Metrics,
    ) -> RecycleResult<DriverError> {
        if socket.client.is_closed()
            || socket.epoch != self.epoch.load(Ordering::Acquire)
            || metrics.age() >= socket.lifetime
        {
            return Err(RecycleError::message("retired PostgreSQL connection"));
        }
        Ok(())
    }
}

pub(super) struct Pools {
    data: Pool<Factory>,
    control: Pool<Factory>,
    export: Pool<Factory>,
    integrity: Pool<Factory>,
    preload: Pool<Factory>,
    offer: Pool<Factory>,
}

impl super::Driver {
    /// Approximate local gauges. Excludes the dedicated pools, including preload.
    pub(crate) fn data_pool_status(&self) -> deadpool::Status {
        self.pools.data.status()
    }
}

fn build(factory: Factory, size: usize, wait: Duration) -> Pool<Factory> {
    Pool::builder(factory)
        .max_size(size)
        .runtime(Runtime::Tokio1)
        .wait_timeout(Some(wait))
        .build()
        .expect("pool timeouts configured with Tokio runtime")
}

impl Pools {
    pub(super) fn new(config: &PostgresqlConfig) -> Self {
        let data_size = usize::from(config.max_data_connections).clamp(
            usize::from(super::super::config::MIN_DATA_CONNECTIONS),
            usize::from(super::super::config::MAX_DATA_CONNECTIONS),
        );
        // Keep the default 3 concurrent dials for <= 8 connections and scale
        // smoothly up to 8 for larger data pools so failover recovery does not
        // serialize behind 3 handshakes without stampeding PostgreSQL.
        let dial_permits = data_size.div_ceil(3).clamp(3, 8);
        let shared = Factory {
            config: Arc::new(config.clone()),
            epoch: Arc::new(AtomicU64::new(0)),
            connecting: Arc::new(Semaphore::new(dial_permits)),
        };
        Self {
            data: build(shared.clone(), data_size, CHECKOUT),
            // Keep a connection and a replacement permit out of the data queue.
            // A renewal waiting behind control work can use its remaining
            // overall budget. checkout() enforces the earlier caller deadline.
            control: build(
                Factory {
                    connecting: Arc::new(Semaphore::new(1)),
                    ..shared.clone()
                },
                1,
                Class::Renewal.budget(),
            ),
            export: build(shared.clone(), 1, CHECKOUT),
            integrity: build(shared.clone(), 1, CHECKOUT),
            preload: build(shared.clone(), 1, CHECKOUT),
            offer: build(shared, 1, CHECKOUT),
        }
    }

    pub(super) async fn probe(&self) -> Result<(), DriverError> {
        let epoch = self.epoch();
        let factory = self.data.manager();
        Box::pin(Physical::probe(
            factory.config.clone(),
            factory.connecting.clone(),
            epoch,
        ))
        .await
        .map(drop)
        .inspect_err(|error| {
            if error.invalidates_pool() {
                self.invalidate(epoch);
            }
        })
    }

    fn lane(&self, class: Class) -> &Pool<Factory> {
        match class {
            Class::Control | Class::ControlRead | Class::Renewal => &self.control,
            Class::Offer => &self.offer,
            Class::Export => &self.export,
            Class::Integrity => &self.integrity,
            Class::Preload => &self.preload,
            _ => &self.data,
        }
    }

    pub(super) fn checkout(
        self: &Arc<Self>,
        class: Class,
        deadline: Instant,
    ) -> impl Future<Output = Result<Lease, DriverError>> {
        let pool = self.lane(class);
        self.checkout_with(pool, pool.timeouts(), deadline)
    }

    /// A delayed policy check may use spare data capacity but must never
    /// queue for a permit. Deadpool uses try_acquire for a zero wait.
    pub(super) fn try_checkout_data(
        self: &Arc<Self>,
        deadline: Instant,
    ) -> impl Future<Output = Result<Lease, DriverError>> {
        let mut timeouts = self.data.timeouts();
        timeouts.wait = Some(Duration::ZERO);
        self.checkout_with(&self.data, timeouts, deadline)
    }

    async fn checkout_with(
        self: &Arc<Self>,
        pool: &Pool<Factory>,
        timeouts: Timeouts,
        deadline: Instant,
    ) -> Result<Lease, DriverError> {
        if deadline <= Instant::now() {
            return Err(DriverError::unavailable());
        }
        let epoch = self.epoch();
        let result = timeout_at(deadline, pool.timeout_get(&timeouts)).await;
        let socket = match result {
            Ok(Ok(socket)) => socket,
            Ok(Err(PoolError::Backend(error))) => {
                if error.invalidates_pool() {
                    self.invalidate(epoch)
                }
                return Err(error);
            }
            _ => return Err(DriverError::unavailable()),
        };
        let lease = Lease {
            socket: Some(socket),
            pools: self.clone(),
        };
        if lease.current() && deadline > Instant::now() {
            Ok(lease)
        } else {
            Err(DriverError::unavailable())
        }
    }

    pub(super) fn epoch(&self) -> u64 {
        self.data.manager().epoch.load(Ordering::Acquire)
    }

    pub(super) fn config(&self) -> &PostgresqlConfig {
        &self.preload.manager().config
    }

    pub(super) fn invalidate(&self, epoch: u64) {
        // Only the first fault of an epoch purges idle sockets. A late fault
        // on another old socket cannot tear down its replacements.
        if self
            .data
            .manager()
            .epoch
            .compare_exchange(
                epoch,
                epoch.wrapping_add(1),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            for pool in [
                &self.data,
                &self.control,
                &self.export,
                &self.integrity,
                &self.preload,
                &self.offer,
            ] {
                drop(pool.retain(|client, _| client.epoch != epoch));
            }
        }
    }

    #[cfg(test)]
    pub(super) fn size(&self, class: Class) -> usize {
        self.lane(class).status().size
    }
}

/// Return a connection to the pool only after an acknowledged terminal
/// command. On cancellation the default path detaches and closes the socket.
pub(super) struct Lease {
    socket: Option<Object<Factory>>,
    pools: Arc<Pools>,
}

impl Drop for Lease {
    fn drop(&mut self) {
        if let Some(socket) = self.socket.take() {
            drop(Object::take(socket));
        }
    }
}

impl Lease {
    fn socket(&self) -> &Physical {
        self.socket.as_deref().expect("live PostgreSQL lease")
    }

    fn current(&self) -> bool {
        !self.socket().client.is_closed() && self.socket().epoch == self.pools.epoch()
    }

    pub(super) fn client(&self) -> &Client {
        &self.socket().client
    }
    pub(super) fn abort_handle(&self) -> AbortHandle {
        self.socket().task.abort_handle()
    }

    pub(super) fn invalidate(&self) {
        self.pools.invalidate(self.socket().epoch);
    }

    pub(super) fn return_idle(mut self) {
        if self.current() {
            drop(self.socket.take());
        }
    }
}

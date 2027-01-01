//! Break one private loopback socket without reading or faking PostgreSQL
//! messages. TLS is end-to-end. A separate connection checks actual effects.
use super::{Class, Database, Driver, Outcome, committed, deadline, fixture, insert};
use crate::postgresql::config::PostgresqlConfig;
use crate::postgresql::{ownership::OwnershipError, test_support::ManagedFixture};
use std::{
    future::pending,
    net::Ipv4Addr,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering::SeqCst},
    },
    time::Duration,
};
use tokio::{
    io::{self, AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Notify,
    task::{JoinHandle, JoinSet},
    time::{sleep, timeout},
};

const REQUESTS: u8 = 1;
const REPLIES: u8 = 2;
const DAMAGED_TLS: u8 = 3;

#[derive(Default)]
struct Pause {
    direction: AtomicU8,
    observed: Notify,
    resume: Notify,
}

pub(crate) struct Relay {
    pub(crate) driver: Driver,
    pause: Arc<Pause>,
    task: JoinHandle<()>,
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Relay {
    pub(crate) async fn new(db: &Database) -> Self {
        Self::for_config(db.config()).await
    }

    pub(crate) async fn for_config(config: &PostgresqlConfig) -> Self {
        Self::build(config, Class::Read).await
    }

    pub(crate) async fn control(db: &Database) -> Self {
        Self::build(db.config(), Class::ControlRead).await
    }

    async fn build(config: &PostgresqlConfig, class: Class) -> Self {
        assert_eq!(config.host, "127.0.0.1");
        let target = (Ipv4Addr::LOCALHOST, config.port);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let mut config = config.clone();
        config.port = listener.local_addr().unwrap().port();
        let pause = Arc::new(Pause::default());
        let task = tokio::spawn({
            let first = pause.clone();
            async move {
                let mut pause = Some(first);
                let mut tasks = JoinSet::new();
                loop {
                    let (mut client, _) = listener.accept().await.unwrap();
                    let intercept = pause.take();
                    tasks.spawn(async move {
                        let mut server = TcpStream::connect(target).await?;
                        client.set_nodelay(true)?;
                        server.set_nodelay(true)?;
                        if let Some(stop) = intercept {
                            relay(client, server, stop).await
                        } else {
                            io::copy_bidirectional(&mut client, &mut server)
                                .await
                                .map(|_| ())
                        }
                    });
                    while tasks.try_join_next().is_some() {}
                }
            }
        });
        let driver = Driver::new(&config);
        driver.begin(class).await.unwrap().commit().await.unwrap();
        Self {
            driver,
            pause,
            task,
        }
    }

    fn cut(&self, direction: u8) {
        assert_eq!(self.pause.direction.swap(direction, SeqCst), 0);
    }

    /// Suppress server replies on the first connection. Use begin_until
    /// with a short deadline. New connections remain independent.
    pub(crate) fn lose_commit_reply(&self) {
        self.cut(REPLIES);
    }

    pub(crate) async fn observed(&self) {
        timeout(Duration::from_secs(2), self.pause.observed.notified())
            .await
            .unwrap();
    }
}

async fn relay(mut source: TcpStream, mut target: TcpStream, pause: Arc<Pause>) -> io::Result<()> {
    let (mut client, mut to_client) = source.split();
    let (mut server, mut to_server) = target.split();
    let requests = async {
        let mut bytes = [0; 8192];
        let mut released = false;
        loop {
            let n = match client.read(&mut bytes).await {
                Ok(n) if n > 0 => n,
                // During a fault, suppress FIN so local eviction alone
                // cannot clean up the transaction at the server.
                _ if pause.direction.load(SeqCst) != 0 => return pending::<io::Result<()>>().await,
                Ok(_) => return Ok(()),
                Err(e) => return Err(e),
            };
            if pause.direction.load(SeqCst) == REQUESTS && !released {
                pause.observed.notify_one();
                pause.resume.notified().await;
                released = true;
            }
            to_server.write_all(&bytes[..n]).await?;
        }
    };
    let replies = async {
        let mut bytes = [0; 8192];
        loop {
            let n = server.read(&mut bytes).await?;
            if n == 0 {
                return Ok(());
            }
            match pause.direction.load(SeqCst) {
                REPLIES => pause.observed.notify_one(),
                DAMAGED_TLS => {
                    // Deliberately corrupt an encrypted record in transit.
                    bytes[0] ^= 0xff;
                    to_client.write_all(&bytes[..n]).await?;
                    pause.observed.notify_one();
                }
                0 => to_client.write_all(&bytes[..n]).await?,
                _ => {}
            }
        }
    };
    tokio::select! {r=requests=>r,r=replies=>r}
}

async fn unlocked(driver: &Driver) -> bool {
    let tx = driver.begin(Class::ControlRead).await.unwrap();
    let ok = tx
        .query_typed_one("SELECT pg_try_advisory_xact_lock(1094795856,1)", &[])
        .await
        .unwrap()
        .get(0);
    tx.rollback().await.unwrap();
    ok
}

#[tokio::test]
async fn dispatch_reaches_rollback_before_any_reply_and_cancellation_discards_the_socket() {
    let fixture = ManagedFixture::new().await;
    let store = fixture.store();
    let observer = store.pg_client().await;
    let route = Relay::for_config(&fixture.config()).await;
    let tx = route.driver.begin(Class::Read).await.unwrap();
    let pid: i32 = tx
        .query_typed_one("SELECT pg_backend_pid()", &[])
        .await
        .unwrap()
        .get(0);
    tx.commit().await.unwrap();
    route.cut(REPLIES);
    let permit = store.term().admit().unwrap();
    let request = tokio::spawn({
        let permit = permit.clone();
        let driver = route.driver.clone();
        async move { permit.authorize_dispatch(&driver).await }
    });
    route.observed().await;
    // The TLS relay is dropping every response, including BEGIN. PostgreSQL
    // must already have received the final command in that same flight.
    timeout(Duration::from_secs(3), async {
        loop {
            let finished: bool = observer
                .query_one(
                    "SELECT EXISTS (SELECT FROM pg_stat_activity WHERE pid=$1
                    AND state='idle' AND xact_start IS NULL AND query='ROLLBACK')",
                    &[&pid],
                )
                .await
                .unwrap()
                .get(0);
            if finished {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the read required an earlier response");
    assert!(!request.is_finished());
    request.abort();
    assert!(request.await.unwrap_err().is_cancelled());
    assert_eq!(route.driver.pools.size(Class::Read), 0);
    permit.authorize_dispatch(&route.driver).await.unwrap();
    assert_eq!(route.driver.pools.size(Class::Read), 1);
}

#[tokio::test]
async fn fixed_reads_reach_their_last_query_without_a_reply_and_discard_cancelled_sockets() {
    let fixture = ManagedFixture::new().await;
    let store = fixture.store();
    let observer = store.pg_client().await;
    for lookup in [
        Some(super::usage::TOKEN),
        Some(super::usage::PERSONAL),
        None,
    ] {
        let route = Relay::for_config(&fixture.config()).await;
        // The shared guard is always acknowledged before starting the pair.
        let tx = route.driver.begin(Class::Usage).await.unwrap();
        let pid: i32 = tx
            .query_typed_one("SELECT pg_backend_pid()", &[])
            .await
            .unwrap()
            .get(0);
        let tx = if lookup.is_some() {
            Some(tx)
        } else {
            tx.rollback().await.unwrap();
            None
        };
        let permit = store.term().admit().unwrap();
        route.cut(REPLIES);
        let request = tokio::spawn({
            let driver = route.driver.clone();
            async move {
                match lookup {
                    Some(lookup) => permit.checked_usage(tx.as_ref().unwrap(), lookup).await,
                    None => permit.service_limit(&driver, "example", "sample").await,
                }
            }
        });
        route.observed().await;
        // A sequential implementation would still be waiting for the
        // authority reply (or BEGIN for the standalone limit read).
        let last = lookup.map_or("ROLLBACK", |lookup| lookup.sql());
        let expected = if lookup.is_some() {
            "idle in transaction"
        } else {
            "idle"
        };
        timeout(Duration::from_secs(2), async {
            loop {
                let reached: bool = observer
                    .query_one(
                        "SELECT EXISTS (SELECT FROM pg_stat_activity
                       WHERE pid=$1 AND query=$2 AND state=$3)",
                        &[&pid, &last, &expected],
                    )
                    .await
                    .unwrap()
                    .get(0);
                if reached {
                    break;
                }
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the final query depended on an earlier reply");
        assert!(!request.is_finished());
        request.abort();
        assert!(request.await.unwrap_err().is_cancelled());
        assert_eq!(route.driver.pools.size(Class::Usage), 0);
        let next = route.driver.begin(Class::Read).await.unwrap();
        let fresh: i32 = next
            .query_typed_one("SELECT pg_backend_pid()", &[])
            .await
            .unwrap()
            .get(0);
        assert_ne!(fresh, pid);
        next.rollback().await.unwrap();
    }
}

#[tokio::test]
async fn admission_loss_while_fixed_reads_are_in_flight_withholds_both_projections() {
    for usage in [true, false] {
        let fixture = ManagedFixture::new().await;
        let store = fixture.store();
        store
            .pg_client()
            .await
            .batch_execute(super::usage::SEED)
            .await
            .unwrap();
        let route = Relay::for_config(&fixture.config()).await;
        let tx = if usage {
            Some(route.driver.begin(Class::Usage).await.unwrap())
        } else {
            None
        };
        let permit = store.term().admit().unwrap();
        route.cut(REQUESTS);
        let request = tokio::spawn({
            let driver = route.driver.clone();
            async move {
                if let Some(tx) = tx {
                    let result = permit.checked_usage(&tx, super::usage::TOKEN).await;
                    tx.rollback().await.unwrap();
                    result
                } else {
                    permit.service_limit(&driver, "example", "sample").await
                }
            }
        });
        route.observed().await;
        store.term().reconfirm();
        route.pause.direction.store(0, SeqCst);
        route.pause.resume.notify_one();
        assert!(matches!(
            request.await.unwrap(),
            Err(OwnershipError::Closed)
        ));
    }
}

#[tokio::test]
async fn stalled_new_handshake_does_not_retire_a_live_connection() {
    let db = Database::new().await;
    let mut config = db.config().clone();
    let target = (Ipv4Addr::LOCALHOST, config.port);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    config.port = listener.local_addr().unwrap().port();
    let driver = Driver::new(&config);
    // Forward just the first socket. Later handshakes have a TCP listener
    // but no PostgreSQL replies, even to the initial SSLRequest.
    let task = tokio::spawn(async move {
        let (mut client, _) = listener.accept().await.unwrap();
        let mut server = TcpStream::connect(target).await.unwrap();
        let _ = io::copy_bidirectional(&mut client, &mut server).await;
        drop(listener);
    });
    driver
        .begin(Class::Read)
        .await
        .unwrap()
        .rollback()
        .await
        .unwrap();
    let epoch = driver.pool_epoch();
    let error = driver.probe().await.unwrap_err();
    assert_eq!(error.outcome(), Outcome::Unavailable);
    assert!(error.transient_connection_failure());
    assert!(!error.is_connection_limit());
    assert!(!error.is_probe_dial_failure());
    assert_eq!(driver.pool_epoch(), epoch);
    assert_eq!(driver.pools.size(Class::Read), 1);
    driver
        .begin(Class::Read)
        .await
        .unwrap()
        .rollback()
        .await
        .unwrap();
    task.abort();
}

#[tokio::test]
async fn broken_dispatch_connection_rejects_the_send_without_revoking_a_valid_term() {
    let fixture = ManagedFixture::new().await;
    let store = fixture.store();
    let route = Relay::for_config(&fixture.config()).await;
    let permit = store.term().admit().unwrap();
    let epoch = route.driver.pool_epoch();
    route.cut(DAMAGED_TLS);
    let Err(OwnershipError::Driver(error)) = permit.authorize_dispatch(&route.driver).await else {
        panic!("expected the failed TLS channel to reject this send");
    };
    route.observed().await;
    assert_eq!(error.outcome(), Outcome::Unavailable);
    assert_ne!(route.driver.pool_epoch(), epoch);
    assert_eq!(route.driver.pools.size(Class::Read), 0);
    assert!(permit.can_dispatch());
    permit.authorize_dispatch(&route.driver).await.unwrap();
}

#[tokio::test]
async fn locally_closed_admission_wins_over_a_successful_dispatch_read() {
    let fixture = ManagedFixture::new().await;
    let store = fixture.store();
    let route = Relay::for_config(&fixture.config()).await;
    let permit = store.term().admit().unwrap();
    route.cut(REQUESTS);
    let request = tokio::spawn({
        let driver = route.driver.clone();
        async move { permit.authorize_dispatch(&driver).await }
    });
    route.observed().await;
    store.term().reconfirm();
    route.pause.direction.store(0, SeqCst);
    route.pause.resume.notify_one();
    assert!(matches!(
        request.await.unwrap(),
        Err(OwnershipError::Closed)
    ));
}

#[tokio::test]
async fn damaged_tls_channel_is_unavailable_before_commit_and_unknown_after_submit() {
    let (db, observer) = fixture().await;
    for submitted in [false, true] {
        let route = Relay::new(&db).await;
        let tx = route.driver.begin(Class::Exclusive).await.unwrap();
        insert(&tx, 1).await;
        route.cut(DAMAGED_TLS);
        let error = if submitted {
            tx.commit_if(|| true).await.unwrap_err()
        } else {
            tx.query_typed_one("SELECT 1", &[]).await.unwrap_err()
        };
        route.observed().await;
        assert_eq!(
            error.outcome(),
            if submitted {
                Outcome::Unknown
            } else {
                Outcome::Unavailable
            }
        );
        assert_eq!(route.driver.pools.size(Class::Exclusive), 0);
        assert_eq!(committed(&observer).await, i64::from(submitted));
    }
}

#[tokio::test]
async fn silent_idle_socket_does_not_poison_the_next_operation() {
    let (db, observer) = fixture().await;
    let route = Relay::new(&db).await;
    route.cut(REQUESTS);
    let (failed, ()) = tokio::join!(
        route.driver.begin_until(Class::Exclusive, deadline(300)),
        route.observed()
    );
    assert_eq!(failed.unwrap_err().outcome(), Outcome::NotApplied);
    assert_eq!(route.driver.pools.size(Class::Exclusive), 0);
    assert!(unlocked(&observer).await);
    let next = route.driver.begin(Class::Exclusive).await.unwrap();
    insert(&next, 1).await;
    next.commit_if(|| true).await.unwrap();
    assert_eq!(committed(&observer).await, 1);
}

#[tokio::test]
async fn timeout_before_submit_evicts_locally_but_server_lock_lasts_to_idle_timeout() {
    let (db, observer) = fixture().await;
    let route = Relay::new(&db).await;
    let tx = route
        .driver
        .begin_until(Class::Exclusive, deadline(500))
        .await
        .unwrap();
    let witness = tx.commit_witness();
    route.cut(REPLIES);
    let (failed, ()) = tokio::join!(
        tx.execute_typed("INSERT INTO event VALUES(1,'a')", &[]),
        route.observed()
    );
    assert_eq!(failed.unwrap_err().outcome(), Outcome::NotApplied);
    assert!(!witness.possibly_sent());
    assert_eq!(route.driver.pools.size(Class::Exclusive), 0);
    assert!(!unlocked(&observer).await);
    timeout(Duration::from_secs(4), async {
        while !unlocked(&observer).await {
            sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(committed(&observer).await, 0);
}

#[tokio::test]
async fn a_lost_read_only_commit_is_unavailable_and_a_new_read_can_recover() {
    let (db, _) = fixture().await;
    for class in [
        Class::Read,
        Class::ControlRead,
        Class::Snapshot,
        Class::Integrity,
        Class::Export,
        Class::Preload,
    ] {
        let route = Relay::build(db.config(), class).await;
        let driver = &route.driver;
        let tx = driver.begin_until(class, deadline(1000)).await.unwrap();
        let row = tx
            .query_typed_one("SELECT current_setting('transaction_read_only')", &[])
            .await
            .unwrap();
        assert_eq!(row.get::<_, &str>(0), "on");
        let epoch = driver.pool_epoch();
        let witness = tx.commit_witness();
        // Lose the whole reply on the material scan. Exercise transport
        // failure at the same boundary on the other read-only lanes.
        if class == Class::Integrity {
            route.lose_commit_reply();
        } else {
            route.cut(DAMAGED_TLS);
        }
        let error = tx.commit().await.unwrap_err();
        route.observed().await;
        assert!(witness.possibly_sent());
        assert_eq!(error.outcome(), Outcome::Unavailable);
        assert_ne!(driver.pool_epoch(), epoch);
        assert_eq!(driver.pools.size(class), 0);
        let replacement = driver.begin(class).await.unwrap();
        assert_eq!(super::count(&replacement).await, 0);
        replacement.commit().await.unwrap();
    }
}

#[tokio::test]
async fn lost_commit_reply_is_unknown_and_invalidates_idle_siblings_only() {
    let (db, observer) = fixture().await;
    let route = crate::postgresql::driver::FaultRelay::new(&db).await;
    let driver = &route.driver;
    let readiness = driver.clone();
    let epoch = readiness.pool_epoch();
    driver
        .begin(Class::ControlRead)
        .await
        .unwrap()
        .commit()
        .await
        .unwrap();
    let active = driver.begin(Class::Integrity).await.unwrap();
    let tx = driver
        .begin_until(Class::Exclusive, deadline(600))
        .await
        .unwrap();
    insert(&tx, 1).await;
    let witness = tx.commit_witness();
    assert_eq!(driver.pool_epoch(), epoch);
    route.lose_commit_reply();
    let completion = tokio::spawn(async move { tx.commit_if(|| true).await });
    route.observed().await;
    assert!(witness.possibly_sent());
    assert_eq!(committed(&observer).await, 1);
    assert_eq!(
        completion.await.unwrap().unwrap_err().outcome(),
        Outcome::Unknown
    );
    assert_ne!(readiness.pool_epoch(), epoch);
    assert_eq!(driver.pools.size(Class::ControlRead), 0);
    assert_eq!(driver.pools.size(Class::Exclusive), 0);
    assert_eq!(super::count(&active).await, 1);
    active.commit().await.unwrap();
    assert_eq!(driver.pools.size(Class::Integrity), 0);
    assert_eq!(committed(driver).await, 1);
}

#[tokio::test]
async fn cancelled_commit_may_land_after_the_waiter_disappears() {
    let (db, observer) = fixture().await;
    let route = Relay::new(&db).await;
    let tx = route.driver.begin(Class::Exclusive).await.unwrap();
    insert(&tx, 1).await;
    let witness = tx.commit_witness();
    route.cut(REQUESTS);
    let completion = tokio::spawn(async move { tx.commit_if(|| true).await });
    route.observed().await;
    completion.abort();
    assert!(completion.await.unwrap_err().is_cancelled());
    assert!(witness.possibly_sent());
    assert_eq!(route.driver.pools.size(Class::Exclusive), 0);
    assert_eq!(committed(&observer).await, 0);
    assert!(!unlocked(&observer).await);
    let readback = async {
        let tx = route.driver.begin(Class::Exclusive).await.unwrap();
        let n = super::count(&tx).await;
        tx.rollback().await.unwrap();
        n
    };
    let release = async {
        let inspect = observer.begin(Class::ControlRead).await.unwrap();
        timeout(Duration::from_millis(800), async {
            while !inspect
                .query_typed_one(
                    "SELECT EXISTS(SELECT FROM pg_locks WHERE locktype='advisory'
                AND classid=1094795856 AND objid=1 AND NOT granted)",
                    &[],
                )
                .await
                .unwrap()
                .get::<_, bool>(0)
            {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        route.pause.resume.notify_one();
        inspect.rollback().await.unwrap();
    };
    let (count, ()) = tokio::join!(readback, release);
    assert_eq!(count, 1);
}

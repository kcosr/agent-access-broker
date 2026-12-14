//! Optional real transaction-pool test. Point AGENT_ACCESS_TEST_PGBOUNCER_BIN
//! at a PgBouncer executable. No preexisting server or INI file is used.

use super::{Class, Database, Driver, Transaction, committed, fixture, insert};
use crate::postgresql::{
    config::PostgresqlConfig, ownership::OwnershipError, test_support::ManagedFixture,
};
use std::{
    env, fs,
    net::{Ipv4Addr, TcpListener},
    process::{Child, Command, Stdio},
    time::Duration,
};
use tokio::time::timeout;

struct Pooler(Child);

impl Drop for Pooler {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(settings: &PostgresqlConfig, max_clients: u16) -> (Pooler, Driver) {
    let mut config = settings.clone();
    let root = config.ca_file.as_ref().unwrap().parent().unwrap();
    let password = fs::read_to_string(config.password_file.as_ref().unwrap()).unwrap();
    let auth = root.join("pooler.users");
    fs::write(&auth, format!("\"broker\" \"{password}\"\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&auth, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    fs::write(
        root.join("pooler.ini"),
        format!(
            "[databases]
broker_test = host=127.0.0.1 port={} dbname=broker_test
[pgbouncer]
listen_addr=127.0.0.1
listen_port={port}
unix_socket_dir=
pool_mode=transaction
max_client_conn={max_clients}
max_prepared_statements=0
default_pool_size=2
auth_type=scram-sha-256
auth_file=pooler.users
client_tls_sslmode=require
client_tls_key_file=data/server.key
client_tls_cert_file=data/server.crt
server_tls_sslmode=verify-full
server_tls_ca_file=ca.crt
",
            config.port
        ),
    )
    .unwrap();
    let program =
        env::var_os("AGENT_ACCESS_TEST_PGBOUNCER_BIN").unwrap_or_else(|| "pgbouncer".into());
    let pooler = Pooler(
        Command::new(program)
            .arg("pooler.ini")
            .current_dir(root)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(fs::File::create(root.join("pooler.log")).unwrap())
            .spawn()
            .expect("start test PgBouncer"),
    );
    config.port = port;
    (pooler, Driver::new(&config))
}

async fn pid(tx: &Transaction) -> i32 {
    tx.query_typed_one("SELECT pg_backend_pid()", &[])
        .await
        .unwrap()
        .get(0)
}

async fn ready(config: &PostgresqlConfig) -> (Pooler, Driver) {
    let (mut pooler, driver) = start(config, 100);
    timeout(Duration::from_secs(10), async {
        loop {
            assert!(
                pooler.0.try_wait().unwrap().is_none(),
                "private PgBouncer exited"
            );
            if driver.probe().await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("transaction pool did not become available");
    (pooler, driver)
}

#[tokio::test]
#[ignore = "requires a local PgBouncer 1.25.1 executable"]
async fn ambiguous_startup_refusal_cannot_substitute_an_existing_session() {
    let db = Database::new().await;
    let (mut pooler, driver) = start(db.config(), 1);
    let held = timeout(Duration::from_secs(10), async {
        loop {
            assert!(pooler.0.try_wait().unwrap().is_none());
            if let Ok(tx) = driver.begin(Class::Read).await {
                break tx;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("first client connected");
    let backend = pid(&held).await;
    let error = driver.probe().await.unwrap_err();
    assert_eq!(error.code().map(|s| s.code()), Some("08P01"));
    assert!(!error.is_probe_dial_failure());
    assert!(!error.is_connection_limit());
    assert_eq!(pid(&held).await, backend);
    held.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires a local PgBouncer executable"]
async fn switches_postgresql_backends_on_the_same_connection() {
    let (db, observer) = fixture().await;
    let (_pooler, driver) = ready(db.config()).await;
    let writer = driver.begin(Class::Exclusive).await.unwrap();
    let backend = pid(&writer).await;
    insert(&writer, 1).await;
    writer.commit_if(|| true).await.unwrap();
    // Occupy the first server backend via a separate pool lane. The data
    // connection from the previous transaction has to get another backend.
    let pinned = driver.begin(Class::Integrity).await.unwrap();
    assert_eq!(pid(&pinned).await, backend);
    // A new data connection could not pass file admission. Success below
    // therefore also demonstrates frontend reuse across the backend swap.
    fs::remove_file(db.config().password_file.as_ref().unwrap()).unwrap();
    let writer = driver.begin(Class::Usage).await.unwrap();
    assert_ne!(pid(&writer).await, backend);
    assert_eq!(driver.pools.size(Class::Usage), 1);
    insert(&writer, 2).await;
    writer.commit_if(|| true).await.unwrap();
    assert_eq!(super::count(&pinned).await, 1);
    pinned.commit().await.unwrap();
    assert_eq!(committed(&observer).await, 2);
}

#[tokio::test]
#[ignore = "requires a local PgBouncer executable"]
async fn preload_streams_share_one_snapshot_after_a_backend_swap() {
    let (db, _) = fixture().await;
    let (_pooler, driver) = ready(db.config()).await;
    let initial = driver.begin(Class::Preload).await.unwrap();
    let first = pid(&initial).await;
    initial.rollback().await.unwrap();

    let writer = driver.begin(Class::Control).await.unwrap();
    assert_eq!(pid(&writer).await, first);
    insert(&writer, 1).await;
    // The reused preload frontend must get a different backend, and
    // must hold it until every stream in this transaction has finished.
    fs::remove_file(db.config().password_file.as_ref().unwrap()).unwrap();
    let preload = driver.begin(Class::Preload).await.unwrap();
    assert_ne!(pid(&preload).await, first);
    let values = async |tx: &Transaction| {
        let mut ids = Vec::new();
        tx.stream::<crate::postgresql::driver::DriverError>("SELECT id FROM event", |row| {
            ids.push(row.get::<_, i32>(0));
            Ok(())
        })
        .await
        .unwrap();
        ids
    };
    assert!(values(&preload).await.is_empty());
    writer.commit().await.unwrap();
    assert!(values(&preload).await.is_empty());
    preload.rollback().await.unwrap();
    let latest = driver.begin(Class::Preload).await.unwrap();
    assert_eq!(values(&latest).await, [1]);
    latest.rollback().await.unwrap();
    assert_eq!(driver.pools.size(Class::Preload), 1);
}

#[tokio::test]
#[ignore = "requires a local PgBouncer executable"]
async fn projected_reads_remain_scoped_to_the_current_transaction_after_a_backend_swap() {
    let fixture = ManagedFixture::new().await;
    let store = fixture.store();
    let observer = store.pg_client().await;
    observer.batch_execute(super::usage::SEED).await.unwrap();
    let permit = store.term().admit().unwrap();
    let config = fixture.config();
    let (_pooler, driver) = ready(&config).await;
    let tx = driver.begin(Class::Usage).await.unwrap();
    let first = pid(&tx).await;
    assert!(
        permit
            .checked_usage(&tx, super::usage::TOKEN)
            .await
            .unwrap()
            .is_some()
    );
    tx.rollback().await.unwrap();
    let pinned = driver.begin(Class::Integrity).await.unwrap();
    assert_eq!(pid(&pinned).await, first);
    fs::remove_file(config.password_file.unwrap()).unwrap();
    // One frontend, now on the second backend. The limit read must end
    // its snapshot so both of these later changes are visible.
    let limit = async || {
        permit
            .service_limit(&driver, "example", "sample")
            .await
            .unwrap()
            .unwrap()
            .get::<_, i64>("requests")
    };
    assert_eq!(limit().await, 42);
    observer
        .batch_execute(
            "UPDATE main.principal_service_limits SET requests=17;
         UPDATE main.broker_tokens SET last_used_at='later'",
        )
        .await
        .unwrap();
    assert_eq!(limit().await, 17);
    let tx = driver.begin(Class::Usage).await.unwrap();
    assert_ne!(pid(&tx).await, first);
    let row = permit
        .checked_usage(&tx, super::usage::TOKEN)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.get::<_, String>("last_used_at"), "later");
    tx.rollback().await.unwrap();
    pinned.rollback().await.unwrap();
    assert_eq!(driver.pools.size(Class::Usage), 1);
}

#[tokio::test]
#[ignore = "requires a local PgBouncer executable"]
async fn dispatch_observes_the_next_committed_term_across_a_backend_swap() {
    let fixture = ManagedFixture::new().await;
    let store = fixture.store();
    let observer = store.pg_client().await;
    let permit = store.term().admit().unwrap();
    let config = fixture.config();
    let (_pooler, driver) = ready(&config).await;
    permit.authorize_dispatch(&driver).await.unwrap();
    let first = driver.begin(Class::Read).await.unwrap();
    let backend = pid(&first).await;
    first.rollback().await.unwrap();
    let pinned = driver.begin(Class::Integrity).await.unwrap();
    assert_eq!(pid(&pinned).await, backend);
    // The authorized check must finish and release the second backend.
    // Reconnecting would be impossible with this password source gone.
    fs::remove_file(config.password_file.unwrap()).unwrap();
    permit.authorize_dispatch(&driver).await.unwrap();
    let next = driver.begin(Class::Read).await.unwrap();
    assert_ne!(pid(&next).await, backend);
    next.rollback().await.unwrap();
    pinned.rollback().await.unwrap();
    observer
        .batch_execute("UPDATE main.broker_ownership SET generation=generation+1")
        .await
        .unwrap();
    assert!(matches!(
        permit.authorize_dispatch(&driver).await,
        Err(OwnershipError::Replaced)
    ));
    assert_eq!(driver.pools.size(Class::Read), 1);
}

//! Optional real transaction-pool test. Point AGENT_ACCESS_TEST_PGBOUNCER_BIN
//! at a PgBouncer executable. No preexisting server or INI file is used.

use super::{Class, Database, Driver, Transaction, committed, fixture, insert};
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

fn start(db: &Database) -> (Pooler, Driver) {
    let mut config = db.config().clone();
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

#[tokio::test]
#[ignore = "requires a local PgBouncer executable"]
async fn switches_postgresql_backends_on_the_same_connection() {
    let (db, observer) = fixture().await;
    let (mut pooler, driver) = start(&db);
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

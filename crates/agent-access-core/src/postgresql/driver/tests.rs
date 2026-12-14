use std::{fs, time::Duration};

use tokio::time::{Instant, sleep, timeout};
use tokio_postgres::{error::SqlState, types::Type};

use super::{Class, Driver, Outcome, Transaction, sql};
use crate::postgresql::{config::PostgresqlTls, test_support::Database};

mod auth;
mod dispatch;
mod pgbouncer;
mod preload;
mod usage;
pub(crate) mod wire;

const SCHEMA: &str = "
    CREATE SCHEMA main;
    CREATE TABLE main.event(id integer PRIMARY KEY, value text);
    CREATE TABLE main.child(parent integer REFERENCES main.event(id)
                         DEFERRABLE INITIALLY DEFERRED);
    CREATE FUNCTION main.test_value() RETURNS text LANGUAGE plpgsql AS $body$
    BEGIN
       RETURN 'a;''b';
    END;
    $body$;
";

async fn fixture() -> (Database, Driver) {
    let database = Database::new().await;
    let driver = Driver::new(database.config());
    driver.probe().await.unwrap();
    let tx = driver.begin(Class::Offline).await.unwrap();
    tx.batch_execute(SCHEMA).await.unwrap();
    tx.commit().await.unwrap();
    (database, driver)
}

async fn insert(tx: &Transaction, id: i32) {
    assert_eq!(
        tx.execute_typed(
            "INSERT INTO event VALUES ($1,$2)",
            &[(&id, Type::INT4), (&"λ", Type::TEXT)]
        )
        .await
        .unwrap(),
        1
    );
}

async fn count(tx: &Transaction) -> i64 {
    tx.query_typed_one("SELECT count(*) FROM event", &[])
        .await
        .unwrap()
        .get(0)
}

async fn committed(driver: &Driver) -> i64 {
    let tx = driver.begin(Class::Snapshot).await.unwrap();
    let result = count(&tx).await;
    tx.commit().await.unwrap();
    result
}

fn deadline(ms: u64) -> Instant {
    Instant::now() + Duration::from_millis(ms)
}

#[test]
fn transaction_control_is_reserved_for_the_driver() {
    for keyword in [
        "COMMIT",
        "END",
        "ABORT",
        "rollback",
        "BEGIN",
        "START TRANSACTION",
        "SAVEPOINT foo",
        "PREPARE TRANSACTION 'x'",
        "SET ROLE other",
        "SET LOCAL ROLE other",
        "RELEASE SAVEPOINT broker_nested",
        "SET LOCAL transaction_read_only=off",
    ] {
        assert!(!sql::permitted(keyword));
        assert!(sql::batch(&format!("SELECT 1; /* a /* b */ c */ -- test\n {keyword}")).is_none());
    }
    assert_eq!(sql::batch(SCHEMA).unwrap().len(), 4);
    assert_eq!(
        sql::batch("SELECT 1;-- x;\r\nSELECT ';' as \"a;b\";")
            .unwrap()
            .len(),
        2
    );
    assert!(sql::batch("SELECT 1; /* broken").is_none());
    assert!(sql::batch("SELECT 'unterminated").is_none());
}

#[tokio::test]
async fn typed_calls_and_nested_refusals_require_confirmed_completion() {
    let (_db, driver) = fixture().await;
    let tx = driver.begin(Class::Exclusive).await.unwrap();
    assert_eq!(tx.class(), Class::Exclusive);
    insert(&tx, 1).await;
    tx.savepoint().await.unwrap();
    insert(&tx, 2).await;
    tx.savepoint().await.unwrap();
    let denied = tx
        .execute_typed(
            "INSERT INTO event VALUES (1,$1)",
            &[(&"private", Type::TEXT)],
        )
        .await
        .unwrap_err();
    assert_eq!(denied.outcome(), Outcome::Refused);
    assert_eq!(denied.code(), Some(&SqlState::UNIQUE_VIOLATION));
    assert_eq!(tx.query_typed("SELECT 1", &[]).await.unwrap_err(), denied);
    tx.rollback_to().await.unwrap();
    tx.release_savepoint().await.unwrap();
    tx.rollback_to().await.unwrap();
    tx.release_savepoint().await.unwrap();
    let witness = tx.commit_witness();
    assert!(!witness.possibly_sent());
    tx.commit_if(|| true).await.unwrap();
    assert!(witness.possibly_sent());
    let tx = driver.begin(Class::Read).await.unwrap();
    let row = tx
        .query_typed_one(
            "SELECT id,value,main.test_value(),$1::text FROM event",
            &[(&None::<String>, Type::TEXT)],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, i32>(0), 1);
    assert_eq!(row.get::<_, String>(1), "λ");
    assert_eq!(row.get::<_, String>(2), "a;'b");
    assert_eq!(row.get::<_, Option<String>>(3), None);
    assert!(
        tx.query_typed_opt("SELECT id FROM event WHERE id=2", &[])
            .await
            .unwrap()
            .is_none()
    );
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn caught_sql_error_and_denied_permit_cannot_appear_committed() {
    let (_db, driver) = fixture().await;
    let tx = driver.begin(Class::Exclusive).await.unwrap();
    insert(&tx, 1).await;
    let error = tx.execute_typed("SELECT 1/0", &[]).await.unwrap_err();
    assert_eq!(error.code(), Some(&SqlState::DIVISION_BY_ZERO));
    let witness = tx.commit_witness();
    assert_eq!(tx.commit_if(|| true).await.unwrap_err(), error);
    assert!(!witness.possibly_sent());
    for class in [Class::Usage, Class::Exclusive] {
        let tx = driver.begin(class).await.unwrap();
        insert(&tx, 1).await;
        let witness = tx.commit_witness();
        assert_eq!(
            tx.commit().await.unwrap_err().outcome(),
            Outcome::NotApplied
        );
        assert!(!witness.possibly_sent());
        let tx = driver.begin(class).await.unwrap();
        insert(&tx, 1).await;
        assert_eq!(
            tx.commit_if(|| false).await.unwrap_err().outcome(),
            Outcome::NotApplied
        );
    }
    let tx = driver.begin(Class::Control).await.unwrap();
    insert(&tx, 1).await;
    assert!(tx.batch_execute("SELECT 1; END;").await.is_err());
    assert!(tx.commit().await.is_err());
    let tx = driver.begin(Class::Control).await.unwrap();
    insert(&tx, 1).await;
    tx.batch_execute("INSERT INTO child VALUES (999)")
        .await
        .unwrap();
    let failure = tx.commit().await.unwrap_err();
    assert_eq!(failure.outcome(), Outcome::Refused);
    assert_eq!(failure.code(), Some(&SqlState::FOREIGN_KEY_VIOLATION));
    assert_eq!(committed(&driver).await, 0);
}

#[tokio::test]
async fn writer_reserves_both_connections_before_pinning_the_snapshot() {
    let (_db, driver) = fixture().await;
    let reader = driver.begin(Class::Export).await.unwrap();
    let tx = driver.begin(Class::Exclusive).await.unwrap();
    insert(&tx, 1).await;
    tx.commit_if(|| true).await.unwrap();
    let tx = driver.begin(Class::Exclusive).await.unwrap();
    assert_eq!(count(&reader).await, 1);
    insert(&tx, 2).await;
    tx.commit_if(|| true).await.unwrap();
    assert_eq!(count(&reader).await, 1);
    reader.commit().await.unwrap();
    assert_eq!(committed(&driver).await, 2);
    let snapshot = driver.begin(Class::Integrity).await.unwrap();
    let refused = snapshot
        .execute_typed("DELETE FROM event", &[])
        .await
        .unwrap_err();
    assert_eq!(refused.outcome(), Outcome::NotApplied);
    assert_eq!(refused.code(), Some(&SqlState::READ_ONLY_SQL_TRANSACTION));
    assert!(snapshot.commit().await.is_err());
    assert_eq!(driver.pools.size(Class::Integrity), 0);
    assert_eq!(committed(&driver).await, 2);
}

#[tokio::test]
async fn renewal_can_wait_past_the_ordinary_pool_checkout_deadline() {
    let (_db, driver) = fixture().await;
    let occupied = driver.begin(Class::ControlRead).await.unwrap();
    let release = async move {
        occupied
            .query_typed_one("SELECT pg_sleep(1.2)", &[])
            .await
            .unwrap();
        occupied.commit().await.unwrap();
    };
    let (renewal, ()) = tokio::join!(driver.begin(Class::Renewal), release);
    renewal.unwrap().commit().await.unwrap();
}

#[tokio::test]
async fn resource_and_system_faults_discard_sockets_and_preserve_commit_uncertainty() {
    let (_db, driver) = fixture().await;
    let setup = driver.begin(Class::Offline).await.unwrap();
    setup
        .batch_execute(
            "
        CREATE FUNCTION main.deny_write(code text) RETURNS void LANGUAGE plpgsql AS $fn$
          BEGIN RAISE EXCEPTION USING ERRCODE = code, MESSAGE = 'sensitive'; END;
        $fn$;
        CREATE FUNCTION main.deny_event() RETURNS trigger LANGUAGE plpgsql AS $fn$
          BEGIN PERFORM main.deny_write(NEW.value); RETURN NEW; END;
        $fn$;
        CREATE CONSTRAINT TRIGGER deferred_failure AFTER INSERT ON event
          DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION main.deny_event();
    ",
        )
        .await
        .unwrap();
    setup.commit().await.unwrap();
    for code in ["53100", "53300", "58030"] {
        let epoch = driver.pool_epoch();
        let tx = driver.begin(Class::Read).await.unwrap();
        let error = tx
            .query_typed_one("SELECT main.deny_write($1)", &[(&code, Type::TEXT)])
            .await
            .unwrap_err();
        assert_eq!(error.outcome(), Outcome::Unavailable);
        assert_eq!(error.code().unwrap().code(), code);
        assert!(!error.is_connection_limit());
        assert_ne!(driver.pool_epoch(), epoch);
        assert_eq!(driver.pools.size(Class::Read), 0);
        let epoch = driver.pool_epoch();
        let tx = driver.begin(Class::Exclusive).await.unwrap();
        tx.execute_typed("INSERT INTO event VALUES (1, $1)", &[(&code, Type::TEXT)])
            .await
            .unwrap();
        let error = tx.commit_if(|| true).await.unwrap_err();
        assert_eq!(error.outcome(), Outcome::Unknown);
        assert!(!error.is_connection_limit());
        assert_ne!(driver.pool_epoch(), epoch);
        assert_eq!(error.code().unwrap().code(), code);
        assert!(!format!("{error:?} {error}").contains("sensitive"));
        assert_eq!(driver.pools.size(Class::Exclusive), 0);
    }
    assert_eq!(committed(&driver).await, 0);
}

#[tokio::test]
async fn control_lane_is_independent_and_renewal_can_pass_stalled_usage() {
    let (_db, driver) = fixture().await;
    let mut busy = Vec::new();
    for _ in 0..8 {
        busy.push(driver.begin(Class::Usage).await.unwrap());
    }
    let full = driver
        .begin_until(Class::Read, deadline(40))
        .await
        .unwrap_err();
    assert_eq!(full.outcome(), Outcome::Unavailable);
    let renewal = driver.begin(Class::Renewal).await.unwrap();
    assert_eq!(
        driver
            .begin_until(Class::ControlRead, deadline(40))
            .await
            .unwrap_err()
            .outcome(),
        Outcome::Unavailable
    );
    driver
        .begin(Class::Offer)
        .await
        .unwrap()
        .rollback()
        .await
        .unwrap();
    renewal.commit().await.unwrap();
    let contention = driver.begin(Class::Control).await.unwrap_err();
    assert_eq!(contention.code(), Some(&SqlState::LOCK_NOT_AVAILABLE));
    assert_eq!(contention.outcome(), Outcome::NotApplied);
    for tx in busy {
        tx.rollback().await.unwrap();
    }
    driver
        .begin(Class::Control)
        .await
        .unwrap()
        .commit()
        .await
        .unwrap();
}

#[tokio::test]
async fn cancelled_query_or_expired_idle_owner_releases_local_capacity() {
    let (_db, driver) = fixture().await;
    let tx = driver.begin(Class::Exclusive).await.unwrap();
    insert(&tx, 1).await;
    let witness = tx.commit_witness();
    assert!(
        timeout(
            Duration::from_millis(80),
            tx.query_typed("SELECT pg_sleep(0.3)", &[])
        )
        .await
        .is_err()
    );
    assert_eq!(driver.pools.size(Class::Exclusive), 0);
    assert_eq!(
        tx.commit_if(|| true).await.unwrap_err().outcome(),
        Outcome::NotApplied
    );
    assert!(!witness.possibly_sent());
    let tx = driver.begin(Class::Control).await.unwrap();
    tx.rollback().await.unwrap();
    let until = deadline(200);
    let tx = driver.begin_until(Class::Control, until).await.unwrap();
    insert(&tx, 2).await;
    timeout(Duration::from_secs(2), async {
        while driver.pools.size(Class::Control) != 0 {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let witness = tx.commit_witness();
    assert_eq!(
        tx.commit().await.unwrap_err().outcome(),
        Outcome::NotApplied
    );
    assert!(!witness.possibly_sent());
    assert_eq!(committed(&driver).await, 0);
}

#[tokio::test]
async fn new_connection_refusals_preserve_established_control_and_data_sessions() {
    let (db, driver) = fixture().await;
    let admin = crate::postgresql::test_support::test_client(db.config()).await;
    let pid = async |class| {
        let tx = driver.begin(class).await.unwrap();
        let id: i32 = tx
            .query_typed_one("SELECT pg_backend_pid()", &[])
            .await
            .unwrap()
            .get(0);
        tx.rollback().await.unwrap();
        id
    };
    let data = pid(Class::Read).await;
    let control = pid(Class::ControlRead).await;
    assert_ne!(data, control);
    let epoch = driver.pool_epoch();
    // The disposable database owner is not a superuser. PostgreSQL refuses
    // all new sessions while existing ones may still do useful work.
    admin
        .batch_execute("ALTER DATABASE broker_test CONNECTION LIMIT 0")
        .await
        .unwrap();
    for probe in [true, false] {
        let error = if probe {
            driver.probe().await.unwrap_err()
        } else {
            driver.begin(Class::Integrity).await.unwrap_err()
        };
        assert_eq!(error.code(), Some(&SqlState::TOO_MANY_CONNECTIONS));
        assert_eq!(error.outcome(), Outcome::Unavailable);
        assert!(error.is_connection_limit());
        assert!(error.transient_connection_failure());
        assert_eq!(driver.pool_epoch(), epoch);
        assert_eq!(pid(Class::Renewal).await, control);
        assert_eq!(pid(Class::Read).await, data);
    }
    // A guard timeout during BEGIN must not force an otherwise healthy
    // session to log in again. Replacements are still refused here.
    admin
        .batch_execute("BEGIN; SELECT pg_advisory_xact_lock(1094795856, 1)")
        .await
        .unwrap();
    let (renewal, usage) = tokio::join!(driver.begin(Class::Renewal), driver.begin(Class::Usage));
    admin.batch_execute("ROLLBACK").await.unwrap();
    for rejected in [renewal, usage] {
        let error = rejected.unwrap_err();
        assert_eq!(error.code(), Some(&SqlState::LOCK_NOT_AVAILABLE));
        assert_eq!(error.outcome(), Outcome::NotApplied);
    }
    assert_eq!(pid(Class::Renewal).await, control);
    assert_eq!(pid(Class::Usage).await, data);
    assert_eq!(driver.pool_epoch(), epoch);
    admin
        .batch_execute("ALTER DATABASE broker_test CONNECTION LIMIT -1")
        .await
        .unwrap();
    driver.probe().await.unwrap();
    assert_ne!(pid(Class::Integrity).await, data);
    assert_eq!(driver.pool_epoch(), epoch);
}

#[tokio::test]
async fn insufficient_database_privileges_are_not_a_transient_connection_failure() {
    let (db, _) = fixture().await;
    let admin = crate::postgresql::test_support::test_client(db.config()).await;
    let mut config = db.config().clone();
    config.user = "broker_service".to_owned();
    let driver = Driver::new(&config);
    driver.probe().await.unwrap();
    admin
        .batch_execute("REVOKE CONNECT ON DATABASE broker_test FROM PUBLIC")
        .await
        .unwrap();
    let denied = driver.probe().await.unwrap_err();
    assert_eq!(denied.code(), Some(&SqlState::INSUFFICIENT_PRIVILEGE));
    assert!(!denied.transient_connection_failure());
    assert!(!denied.is_connection_limit());
    assert!(!denied.is_probe_dial_failure());
}

#[tokio::test]
async fn probe_reloads_files_and_reconnects_to_the_same_primary() {
    let (mut db, driver) = fixture().await;
    let mut config = db.config().clone();
    let path = config.password_file.clone().unwrap();
    let password = fs::read(&path).unwrap();
    let epoch = driver.pool_epoch();
    let mut missing = config.clone();
    missing.password_file = None;
    let absent = Driver::new(&missing).probe().await.unwrap_err();
    assert_eq!(absent.code(), None);
    assert!(!absent.transient_connection_failure());
    assert!(!absent.is_connection_limit());
    assert!(!absent.is_probe_dial_failure());
    fs::write(&path, b"synthetic-wrong-password\n").unwrap();
    let bad = driver.probe().await.unwrap_err();
    assert_eq!(bad.code(), Some(&SqlState::INVALID_PASSWORD));
    assert!(!bad.transient_connection_failure());
    assert!(!bad.is_connection_limit());
    assert!(!bad.is_probe_dial_failure());
    assert_eq!(driver.pool_epoch(), epoch);
    assert_eq!(bad.outcome(), Outcome::Unavailable);
    assert!(!format!("{bad:?} {bad} {driver:?}").contains("synthetic-wrong-password"));
    fs::write(&path, [password.as_slice(), b"\r\n"].concat()).unwrap();
    driver.probe().await.unwrap();
    config.ca_file = None;
    config.tls = PostgresqlTls::On;
    Driver::new(&config).probe().await.unwrap();
    config.tls = PostgresqlTls::Off;
    assert!(Driver::new(&config).probe().await.is_err());
    db.stop();
    let disconnected = driver.probe().await.unwrap_err();
    assert!(disconnected.transient_connection_failure());
    assert!(!disconnected.is_connection_limit());
    assert!(disconnected.is_probe_dial_failure());
    assert!(
        !driver
            .begin(Class::Integrity)
            .await
            .unwrap_err()
            .is_probe_dial_failure()
    );
    assert_eq!(driver.pool_epoch(), epoch);
    db.start();
    driver.probe().await.unwrap();
    assert_eq!(committed(&driver).await, 0);
}

#[tokio::test]
async fn read_only_errors_evict_the_connection_and_a_read_only_endpoint_fails_admission() {
    use std::io::Write;

    let (mut db, driver) = fixture().await;
    let epoch = driver.pool_epoch();
    let tx = driver.begin(Class::Read).await.unwrap();
    let denied = tx
        .execute_typed("INSERT INTO event VALUES(1,'a')", &[])
        .await
        .unwrap_err();
    assert_eq!(denied.code(), Some(&SqlState::READ_ONLY_SQL_TRANSACTION));
    assert_eq!(denied.outcome(), Outcome::NotApplied);
    assert!(!denied.transient_connection_failure());
    assert_ne!(driver.pool_epoch(), epoch);
    assert_eq!(driver.pools.size(Class::Read), 0);
    assert_eq!(committed(&driver).await, 0);

    db.stop();
    let root = db.config().ca_file.as_ref().unwrap().parent().unwrap();
    let mut file = fs::OpenOptions::new()
        .append(true)
        .open(root.join("data/postgresql.conf"))
        .unwrap();
    writeln!(file, "\ndefault_transaction_read_only=on").unwrap();
    db.start();
    let epoch = driver.pool_epoch();
    let denied = driver.probe().await.unwrap_err();
    assert_eq!(denied.outcome(), Outcome::Unavailable);
    assert!(!denied.transient_connection_failure());
    assert!(!denied.is_connection_limit());
    assert!(!denied.is_probe_dial_failure());
    assert_ne!(driver.pool_epoch(), epoch);
    assert_eq!(driver.pools.size(Class::Read), 0);
    assert_eq!(
        driver.begin(Class::Read).await.unwrap_err().outcome(),
        Outcome::Unavailable
    );
    db.stop();
    writeln!(file, "default_transaction_read_only=off").unwrap();
    db.start();
    assert_eq!(committed(&driver).await, 0);
}

//! Disposable client identities signed by an issuer trusted only by one test
//! postmaster. No private keys, passwords, or command output leave its directory.
use super::{Class, Database, Driver, Outcome, PostgresqlTls, Transaction};
use crate::postgresql::config::PostgresqlConfig;
use std::{fs, io::Write, path::Path, process::Command};

#[tokio::test]
async fn empty_and_oversized_credentials_are_rejected_before_authentication() {
    use crate::postgresql::driver::Fault;
    let db = Database::new().await;
    let password = db.config().password_file.as_ref().unwrap();
    let ca = db.config().ca_file.as_ref().unwrap();
    let valid = fs::read(password).unwrap();
    let driver = Driver::new(db.config());
    for bytes in [b"".as_slice(), b"\n", b"\r\n", &vec![b'x'; 65_537]] {
        fs::write(password, bytes).unwrap();
        assert_eq!(
            driver.probe().await.unwrap_err().fault_for_test(),
            Fault::CredentialFile
        );
    }
    // A space is a real password byte. PostgreSQL rejects this fixture's
    // changed password at login instead of accepting a trimmed value.
    fs::write(password, [valid.as_slice(), b" \n"].concat()).unwrap();
    assert_eq!(
        driver.probe().await.unwrap_err().fault_for_test(),
        Fault::Login
    );
    fs::write(password, valid).unwrap();
    driver.probe().await.unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(ca)
        .unwrap()
        .set_len(4 * 1024 * 1024 + 1)
        .unwrap();
    assert_eq!(
        driver.probe().await.unwrap_err().fault_for_test(),
        Fault::CredentialFile
    );
}

#[cfg(unix)]
#[tokio::test]
async fn private_key_and_password_file_permissions_are_checked_without_repair() {
    use crate::postgresql::driver::Fault;
    use std::os::unix::fs::{PermissionsExt, symlink};
    let (mut db, mut config) = tokio::task::spawn_blocking(fixture).await.unwrap();
    let key = config.client_key_file.as_ref().unwrap();
    let password = db.config().password_file.as_ref().unwrap();
    config.password_file = Some(password.clone());
    for path in [password, key] {
        let settings = Driver::new(&config);
        fs::set_permissions(path, fs::Permissions::from_mode(0o640)).unwrap();
        assert_eq!(
            settings.probe().await.unwrap_err().fault_for_test(),
            Fault::CredentialFile
        );
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o640);
        fs::set_permissions(path, fs::Permissions::from_mode(0o400)).unwrap();
        settings.probe().await.unwrap();
        let alias = path.with_extension("alias");
        fs::hard_link(path, &alias).unwrap();
        assert_eq!(
            settings.probe().await.unwrap_err().fault_for_test(),
            Fault::CredentialFile
        );
        fs::remove_file(&alias).unwrap();
        fs::rename(path, &alias).unwrap();
        symlink(&alias, path).unwrap();
        assert_eq!(
            settings.probe().await.unwrap_err().fault_for_test(),
            Fault::CredentialFile
        );
        fs::remove_file(path).unwrap();
        fs::rename(alias, path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    fs::OpenOptions::new()
        .write(true)
        .open(key)
        .unwrap()
        .set_len(1024 * 1024 + 1)
        .unwrap();
    assert_eq!(
        Driver::new(&config)
            .probe()
            .await
            .unwrap_err()
            .fault_for_test(),
        Fault::CredentialFile
    );
    db.stop();
}

fn openssl(root: &Path, args: &[&str]) {
    let result = Command::new("openssl")
        .current_dir(root)
        .args(args)
        .output()
        .unwrap();
    assert!(result.status.success(), "test identity generation failed");
}

fn client_identity(root: &Path, name: &str, serial: u8) {
    openssl(
        root,
        &[
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-subj",
            &format!("/CN={name}"),
            "-keyout",
            &format!("{serial}.key"),
            "-out",
            "client.csr",
        ],
    );
    openssl(
        root,
        &[
            "x509",
            "-req",
            "-in",
            "client.csr",
            "-CA",
            "data/issuer.crt",
            "-CAkey",
            "issuer.key",
            "-set_serial",
            &serial.to_string(),
            "-days",
            "2",
            "-extfile",
            "client.ext",
            "-out",
            &format!("{serial}.crt"),
        ],
    );
}

fn fixture() -> (Database, PostgresqlConfig) {
    let mut db = Database::new_blocking();
    db.stop();
    let mut config = db.config().clone();
    let root = config.ca_file.as_ref().unwrap().parent().unwrap();
    openssl(
        root,
        &[
            "req",
            "-new",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-subj",
            "/CN=Test client issuer",
            "-days",
            "2",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-keyout",
            "issuer.key",
            "-out",
            "data/issuer.crt",
        ],
    );
    fs::write(
        root.join("client.ext"),
        "basicConstraints=critical,CA:FALSE\nextendedKeyUsage=clientAuth\n",
    )
    .unwrap();
    client_identity(root, "mapped", 1);
    client_identity(root, "mapped", 2);
    client_identity(root, "broker", 3);
    fs::remove_file(root.join("issuer.key")).unwrap();
    let mut file = fs::OpenOptions::new()
        .append(true)
        .open(root.join("data/postgresql.conf"))
        .unwrap();
    writeln!(file, "\nssl_ca_file='issuer.crt'").unwrap();
    fs::write(root.join("data/pg_ident.conf"), "app mapped broker\n").unwrap();
    fs::write(root.join("data/pg_hba.conf"),
        "hostssl broker_test broker 127.0.0.1/32 cert map=app\nhost all all all reject\nlocal all all reject\n").unwrap();
    db.start();
    config.password_file = None;
    config.client_cert_file = Some(root.join("1.crt"));
    config.client_key_file = Some(root.join("1.key"));
    (db, config)
}

async fn serial(tx: &Transaction) -> i64 {
    tx.query_typed_one(
        "SELECT client_serial::bigint FROM pg_catalog.pg_stat_ssl WHERE pid = pg_catalog.pg_backend_pid()",
        &[],
    ).await.unwrap().get(0)
}

#[tokio::test]
async fn verified_client_certificate_mapping_and_same_path_rotation() {
    let (mut db, mut config) = tokio::task::spawn_blocking(fixture).await.unwrap();
    let root = config
        .ca_file
        .as_ref()
        .unwrap()
        .parent()
        .unwrap()
        .to_owned();
    let driver = Driver::new(&config);
    driver.probe().await.unwrap();
    // Neither an absent pair nor a signed certificate without a mapping works.
    assert!(Driver::new(db.config()).probe().await.is_err());
    let mut wrong = config.clone();
    wrong.client_cert_file = Some(root.join("3.crt"));
    wrong.client_key_file = Some(root.join("3.key"));
    assert!(Driver::new(&wrong).probe().await.is_err());
    let mut settings = config.clone();
    settings.ca_file = Some(root.join("1.crt"));
    let untrusted = Driver::new(&settings).probe().await.unwrap_err();
    assert!(!untrusted.transient_connection_failure());
    assert!(!untrusted.is_connection_limit());
    assert!(!untrusted.is_probe_dial_failure());
    settings.ca_file.clone_from(&config.ca_file);
    settings.host = "localhost".into(); // server certificate only contains the IP SAN
    assert!(Driver::new(&settings).probe().await.is_err());
    settings.tls = PostgresqlTls::On;
    settings.ca_file = None;
    Driver::new(&settings).probe().await.unwrap();

    let first = driver.begin(Class::Read).await.unwrap();
    assert_eq!(serial(&first).await, 1);
    fs::copy(root.join("2.crt"), root.join("1.crt")).unwrap();
    assert_eq!(
        driver.probe().await.unwrap_err().outcome(),
        Outcome::Unavailable
    );
    fs::copy(root.join("2.key"), root.join("1.key")).unwrap();
    driver.probe().await.unwrap();
    let second = driver.begin(Class::ControlRead).await.unwrap();
    assert_eq!(serial(&second).await, 2);
    second.commit().await.unwrap();
    assert_eq!(serial(&first).await, 1);
    first.commit().await.unwrap();
    drop(driver);

    // Require both SCRAM and a certificate with the exact role name.
    db.stop();
    fs::write(root.join("data/pg_hba.conf"),
        "hostssl broker_test broker 127.0.0.1/32 scram-sha-256 clientcert=verify-full\nhost all all all reject\nlocal all all reject\n").unwrap();
    db.start();
    assert!(Driver::new(db.config()).probe().await.is_err());
    assert!(Driver::new(&wrong).probe().await.is_err());
    config.password_file.clone_from(&db.config().password_file);
    assert!(Driver::new(&config).probe().await.is_err());
    wrong.password_file.clone_from(&db.config().password_file);
    Driver::new(&wrong).probe().await.unwrap();
}

#[tokio::test]
async fn plaintext_authentication_request_respects_the_explicit_transport_mode() {
    let mut db = Database::new().await;
    db.stop();
    let mut config = db.config().clone();
    let root = config.ca_file.as_ref().unwrap().parent().unwrap();
    fs::write(root.join("data/pg_hba.conf"),
        "host broker_test broker 127.0.0.1/32 password\nhost all all all reject\nlocal all all reject\n").unwrap();
    db.start();
    // The fixture login is random and private to this loopback postmaster.
    // A 'password' challenge sends it as-is over the selected transport.
    for mode in [PostgresqlTls::Verify, PostgresqlTls::On, PostgresqlTls::Off] {
        config.tls = mode;
        if mode != PostgresqlTls::Verify {
            config.ca_file = None;
            assert!(config.validate(true).is_err());
        }
        let connection = Driver::new(&config).begin(Class::Read).await.unwrap();
        let encrypted = connection
            .query_typed_one(
                "SELECT ssl FROM pg_catalog.pg_stat_ssl WHERE pid=pg_catalog.pg_backend_pid()",
                &[],
            )
            .await
            .unwrap()
            .get::<_, bool>(0);
        assert_eq!(encrypted, mode != PostgresqlTls::Off);
        connection.commit().await.unwrap();
    }
}

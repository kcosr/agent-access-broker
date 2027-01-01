//! Offline commands invoke the executable Cargo built against private stores.

#[path = "support/postgresql.rs"]
mod postgresql;
use agent_access_core::postgresql::import::create_test_source;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use postgresql::{Database, connection, store};
use serde_json::Value;
use std::{
    fs,
    path::{Path, PathBuf},
    process::Output,
};

const ID: &str = "00efbd76-cd68-4e6f-b914-586625b41dc4";

struct Files {
    root: tempfile::TempDir,
    config: PathBuf,
    key: PathBuf,
}

impl Files {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
        let config = root.path().join("broker.toml");
        let key = root.path().join("synthetic-private-key");
        private_key(&key, 19);
        Self { root, config, key }
    }

    fn write(&self, db: &Database, id: Option<&str>, revision: u16) {
        let deployment = id
            .map(|id| format!("deployment_id = {id:?}"))
            .unwrap_or_default();
        fs::write(
            &self.config,
            format!(
                r#"
[deployment]
environment = "test"

[identity]
mode = "anonymous"
authority = "toml"

[policy]
authority = "toml"
default_decision = "deny"

[limits]
upload_spool_dir = {spool:?}

[managed_store]
type = "postgresql"
configuration_revision = {revision}
{deployment}

[credential_encryption]
active_key = "fixture"
[[credential_encryption.keys]]
id = "fixture"
provider = "file"
path = {key:?}

{postgresql}
"#,
                spool = self.root.path().join("spool"),
                key = self.key,
                postgresql = connection(db)
            ),
        )
        .unwrap();
    }

    fn run(&self, args: &[&str], code: i32) -> Output {
        let output = store(&self.config, args);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        for forbidden in [
            "synthetic-private-key",
            "private-principal",
            "settings_digest",
            "executable_sha256",
            "password_file",
            "postgresql.host",
        ] {
            assert!(!stdout.contains(forbidden) && !stderr.contains(forbidden));
        }
        assert_eq!(output.status.code(), Some(code), "{stdout}\n{stderr}");
        output
    }
}

fn private_key(path: &Path, byte: u8) {
    fs::write(path, URL_SAFE_NO_PAD.encode([byte; 32])).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn private_json(path: &Path) -> Value {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o077, 0);
    }
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

#[test]
fn init_emits_a_stable_id_and_every_later_target_operation_requires_it() {
    let db = Database::new_blocking();
    let files = Files::new();
    files.write(&db, None, 1);
    files.run(&["verify"], 3);
    let initialized = files.run(&["init"], 0);
    let output = String::from_utf8(initialized.stdout).unwrap();
    let line = output.lines().next().unwrap();
    let id = line
        .strip_prefix("deployment_id = \"")
        .unwrap()
        .strip_suffix('"')
        .unwrap();
    assert_eq!(id.len(), 36);
    files.run(&["verify"], 3);
    files.write(&db, Some(ID), 1);
    files.run(&["verify"], 1);
    files.run(&["migrate"], 1);
    files.write(&db, Some(id), 1);
    files.run(&["init"], 1);
    files.run(&["verify"], 0);
    files.run(&["migrate"], 0);
    assert!(!files.root.path().join("spool").exists());
}

#[test]
fn store_measures_both_tls_modes_without_resolving_listener_paths() {
    let db = Database::new_blocking();
    let files = Files::new();
    files.write(&db, Some(ID), 1);
    files.run(
        &[
            "--gateway-listen",
            "127.0.0.1:0",
            "--tls-cert-chain",
            "public.pem",
            "--tls-private-key",
            "public.key",
            "--gateway-tls-cert-chain",
            "gateway.pem",
            "--gateway-tls-private-key",
            "gateway.key",
            "init",
        ],
        0,
    );
    let public = [
        "--tls-cert-chain-path-env",
        "UNSET_PUBLIC_CHAIN",
        "--tls-private-key-path-env",
        "UNSET_PUBLIC_KEY",
    ];
    let gateway = [
        "--gateway-tls-cert-chain-path-env",
        "UNSET_GATEWAY_CHAIN",
        "--gateway-tls-private-key-path-env",
        "UNSET_GATEWAY_KEY",
    ];
    for (main, additional, code) in [(true, true, 0), (true, false, 1), (false, true, 1)] {
        let mut args = vec!["--gateway-listen", "127.0.0.1:0"];
        if main {
            args.extend(public);
        }
        if additional {
            args.extend(gateway);
        }
        args.push("verify");
        files.run(&args, code);
    }
}

#[test]
fn source_preflight_runs_disconnected_and_import_preserves_the_source() {
    let mut db = Database::new_blocking();
    let files = Files::new();
    files.write(&db, Some(ID), 1);
    let sqlite = files.root.path().join("source.sqlite");
    create_test_source(&sqlite);
    let source = sqlite.to_str().unwrap();
    let report = files.root.path().join("source.json");
    let backup = fs::read(&sqlite).unwrap();
    db.stop();
    let args = [
        "verify",
        "--source",
        source,
        "--report",
        report.to_str().unwrap(),
    ];
    files.run(&args, 0);
    let expected = private_json(&report);
    assert_eq!(expected["rows"], 3);
    assert!(expected["schema"].is_null());
    files.run(&args, 1);
    assert_eq!(private_json(&report), expected);
    files.run(&["verify", "--source", source, "--candidate"], 2);
    db.start();
    files.run(&["verify"], 1);
    let copied = files.root.path().join("copied.json");
    files.run(
        &[
            "import-sqlite",
            "--source",
            source,
            "--report",
            report.to_str().unwrap(),
        ],
        1,
    );
    files.run(
        &[
            "import-sqlite",
            "--source",
            source,
            "--report",
            copied.to_str().unwrap(),
        ],
        0,
    );
    let actual = private_json(&copied);
    assert!(actual["schema"]["operationId"].is_string());
    assert_eq!(actual["tables"], expected["tables"]);
    assert_eq!(actual["counters"], expected["counters"]);
    files.run(&["verify"], 0);
    files.run(&["import-sqlite", "--source", source], 1);
    assert_eq!(fs::read(&sqlite).unwrap(), backup);
}

#[test]
fn candidate_advice_is_separate_from_the_protected_report_and_admission() {
    let db = Database::new_blocking();
    let files = Files::new();
    files.write(&db, Some(ID), 1);
    files.run(&["init"], 0);
    let inspect = |args: &[&str], name: &str| {
        let path = files.root.path().join(name);
        let mut command = args.to_vec();
        command.extend(["--report", path.to_str().unwrap()]);
        let output = files.run(&command, 0);
        let report = private_json(&path);
        assert_eq!(report.as_object().unwrap().len(), 2);
        assert_eq!(report["expected"]["configuration_revision"], 1);
        assert_eq!(report["candidate"]["configuration_revision"], 1);
        String::from_utf8(output.stdout).unwrap()
    };
    assert!(!inspect(&["verify"], "normal").contains("Verification only"));
    let matched = inspect(&["verify", "--candidate"], "matched");
    assert!(matched.contains("Matches current approval") && matched.contains("Secret bytes"));
    let existing = files.root.path().join("matched");
    let failed = files.run(
        &[
            "verify",
            "--candidate",
            "--report",
            existing.to_str().unwrap(),
        ],
        1,
    );
    assert!(!String::from_utf8_lossy(&failed.stdout).contains("Verification only"));
    let changed = inspect(
        &["--gateway-listen", "127.0.0.1:0", "verify", "--candidate"],
        "changed",
    );
    assert!(changed.contains("candidate admitted = false"));
    assert!(changed.contains("differ from approved revision 1"));
    assert!(changed.contains("set configuration_revision to 2"));
    files.run(&["verify"], 0);
}

#[test]
fn offline_approval_is_bound_to_both_the_predecessor_and_measured_candidate() {
    let db = Database::new_blocking();
    let files = Files::new();
    files.write(&db, Some(ID), 1);
    files.run(&["init"], 0);
    let plan = files.root.path().join("candidate.json");
    let report = plan.to_str().unwrap();
    let approve = ["approve", "--expected-approval", report];
    files.run(&approve, 1);
    files.write(&db, Some(ID), 2);
    files.run(&["verify"], 1);
    files.run(&["verify", "--candidate"], 2);
    let verified = files.run(&["verify", "--candidate", "--report", report], 0);
    assert!(String::from_utf8_lossy(&verified.stdout).contains("Passes the approval comparison"));
    let staged = private_json(&plan);
    assert_eq!(staged["expected"]["configuration_revision"], 1);
    assert_eq!(staged["candidate"]["configuration_revision"], 2);
    assert_eq!(staged["expected"]["deployment_id"], ID);
    files.write(&db, Some(ID), 3);
    files.run(&approve, 1);
    files.write(&db, Some(ID), 2);
    files.run(
        &[
            "--gateway-listen",
            "127.0.0.1:0",
            "approve",
            "--expected-approval",
            report,
        ],
        1,
    );
    files.run(&approve, 0);
    files.run(&approve, 1);
    files.run(&["verify"], 0);
    files.write(&db, Some(ID), 1);
    files.run(&["verify"], 1);
    assert_eq!(private_json(&plan), staged);
}

#[test]
fn emergency_abandonment_requires_confirmation_and_a_retained_inactive_key() {
    let db = Database::new_blocking();
    let files = Files::new();
    files.write(&db, Some(ID), 1);
    let old_key = files.root.path().join("retired");
    private_key(&old_key, 23);
    let mut config = fs::read_to_string(&files.config).unwrap();
    config.push_str(&format!(
        "\n[[credential_encryption.keys]]\nid = \"old\"\nprovider = \"file\"\npath = {old_key:?}\n"
    ));
    fs::write(&files.config, config).unwrap();
    files.run(&["init"], 0);
    let command = "abandon-oauth-returns";
    let flag = "--retired-key-id";
    let confirm = "--confirm-abandonment";
    files.run(&[command, flag, "old"], 2);
    for invalid in ["unknown", "fixture"] {
        files.run(&[command, flag, invalid, confirm], 1);
    }
    let clean = files.run(&[command, flag, "old", confirm], 0);
    assert!(String::from_utf8_lossy(&clean.stdout).contains("abandoned 0 OAuth return permits"));
    files.run(&["verify"], 0);
}

#[test]
fn verification_identifies_catalog_drift_before_reading_deployment_approval() {
    let db = Database::new_blocking();
    let files = Files::new();
    files.write(&db, Some(ID), 1);
    files.run(&["init"], 0);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let client = agent_access_core::postgresql::test_support::test_client(db.config()).await;
        client
            .batch_execute("CREATE TABLE main.synthetic_drift (id integer)")
            .await
            .unwrap();
    });
    for operation in ["verify", "migrate"] {
        let refusal = files.run(&[operation], 1);
        assert!(
            String::from_utf8_lossy(&refusal.stderr)
                .contains("managed schema differs from its installed definition")
        );
    }
}

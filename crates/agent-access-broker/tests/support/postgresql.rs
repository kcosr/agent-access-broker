//! One private TLS server and database per test. No process inherits the
//! address of a development or production database.
pub use agent_access_core::postgresql::test_support::Database;
use std::{
    path::Path,
    process::{Command, Output},
};

pub fn connection(database: &Database) -> String {
    let pg = database.config();
    format!(
        r#"[postgresql]
host = {:?}
port = {}
database = {:?}
user = {:?}
ca_file = {:?}
password_file = {:?}
"#,
        pg.host,
        pg.port,
        pg.database,
        pg.user,
        pg.ca_file.as_ref().unwrap(),
        pg.password_file.as_ref().unwrap()
    )
}

pub fn store(config: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_agent-access-broker"))
        .arg("--config")
        .arg(config)
        .arg("store")
        .args(args)
        .env_remove("RUST_LOG")
        .output()
        .unwrap()
}

//! Endpoint credentials are local to one process. The approved store UUID
//! travels separately so a failover can use another endpoint or login.
use std::{fmt, path::PathBuf};

use serde::Deserialize;

use crate::{
    AuditQueryLimits, ConfigError,
    postgresql::{
        config::{self, PostgresqlConfig, PostgresqlTls},
        driver::Driver,
    },
};

/// Connection settings for the audit destination. The login for the serving
/// process has SELECT and INSERT. Run DDL and retention under separate logins.
#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AuditPostgresqlConfig {
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    pub database: String,
    pub user: String,
    #[serde(default)]
    pub tls: PostgresqlTls,
    pub ca_file: Option<PathBuf>,
    pub client_cert_file: Option<PathBuf>,
    pub client_key_file: Option<PathBuf>,
    pub password_file: Option<PathBuf>,
}

const fn default_port() -> u16 {
    5432
}

impl fmt::Debug for AuditPostgresqlConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditPostgresqlConfig")
            .field("tls", &self.tls)
            .finish_non_exhaustive()
    }
}

impl AuditPostgresqlConfig {
    /// Configuration validation performs no I/O. The driver loads TLS and
    /// password files on connection and confines their errors to safe classes.
    pub fn validate(&self, production: bool) -> Result<(), ConfigError> {
        self.endpoint(1)
            .validate(production)
            .map_err(|err| ConfigError::Invalid {
                errors: err
                    .errors()
                    .iter()
                    .map(|error| format!("audit.{error}"))
                    .collect(),
            })
    }

    pub(super) fn endpoint(&self, max_data_connections: u16) -> PostgresqlConfig {
        PostgresqlConfig {
            host: self.host.clone(),
            port: self.port,
            database: self.database.clone(),
            user: self.user.clone(),
            tls: self.tls,
            ca_file: self.ca_file.clone(),
            client_cert_file: self.client_cert_file.clone(),
            client_key_file: self.client_key_file.clone(),
            password_file: self.password_file.clone(),
            max_data_connections,
            request_snapshot_poll_interval: config::default_request_snapshot_poll_interval(),
            request_snapshot_refresh_interval: config::default_request_snapshot_refresh_interval(),
            request_snapshot_max_age: config::default_request_snapshot_max_age(),
            policy_max_age: None,
            #[cfg(any(test, feature = "test-support"))]
            fixture: None,
        }
    }

    // Each call constructs a new driver, including its own pool epoch and
    // dial permits. Never clone the managed driver to obtain either one.
    pub(crate) fn writer_driver(&self) -> Driver {
        Driver::new(&self.endpoint(1))
    }

    pub(crate) fn reader_driver(&self) -> Driver {
        let readers = AuditQueryLimits::default().connections;
        Driver::new(&self.endpoint(readers.try_into().expect("fixed audit reader limit")))
    }
}

#[cfg(test)]
impl From<&PostgresqlConfig> for AuditPostgresqlConfig {
    fn from(config: &PostgresqlConfig) -> Self {
        Self {
            host: config.host.clone(),
            port: config.port,
            database: config.database.clone(),
            user: config.user.clone(),
            tls: config.tls,
            ca_file: config.ca_file.clone(),
            client_cert_file: config.client_cert_file.clone(),
            client_key_file: config.client_key_file.clone(),
            password_file: config.password_file.clone(),
        }
    }
}

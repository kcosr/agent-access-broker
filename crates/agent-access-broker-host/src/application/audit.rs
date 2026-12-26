//! Audit administration never starts a service, claims managed ownership,
//! loads managed credentials, or opens the managed database.
use std::{path::Path, time::Duration};

use agent_access_core::{
    AuditStoreType, load_broker_config,
    postgresql::{
        audit::{self, AuditError, AuditPostgresqlConfig},
        config::PostgresqlTls,
        driver::Outcome,
    },
    validate_broker_config,
};
use clap::Subcommand;
use uuid::Uuid;

use super::{
    BrokerApplication, BrokerExit, EXIT_CONFIG, EXIT_FAILURE, EXIT_SUCCESS, EXIT_USAGE,
    config_error, verify_locked_audit_database,
};

#[derive(Debug, Subcommand)]
pub(super) enum AuditCommand {
    /// Provision an empty PostgreSQL audit schema with the schema owner's login.
    Init,
    /// Check and apply supported migrations as the audit schema owner.
    Migrate,
    /// Check a stopped SQLite audit store or the PostgreSQL audit schema and identity.
    Verify,
    /// Remove up to 2,000 expired PostgreSQL audit records using a retention login.
    Prune,
}

impl BrokerApplication {
    pub(super) fn audit(&self, command: AuditCommand, path: &Path) -> BrokerExit {
        let Ok(config) = load_broker_config(path, self.composition.registry()) else {
            eprintln!("cannot load broker configuration. Check it with config validate");
            return BrokerExit::status(EXIT_CONFIG);
        };
        if let Err(error) = validate_broker_config(&config) {
            return config_error(&error);
        }
        let Some(audit) = &config.audit else {
            return command.unsupported();
        };
        match audit.kind {
            AuditStoreType::Sqlite if matches!(command, AuditCommand::Verify) => {
                match verify_locked_audit_database(
                    &config,
                    path,
                    &self.status,
                    Path::new(&audit.path),
                ) {
                    Ok(true) => {
                        println!("audit database verified");
                        BrokerExit::status(EXIT_SUCCESS)
                    }
                    Ok(false) => {
                        eprintln!("audit database verification found problems");
                        BrokerExit::status(EXIT_FAILURE)
                    }
                    Err(error) => BrokerExit::failed(error),
                }
            }
            AuditStoreType::Postgresql => {
                let (Some(pg), Some(id)) = (audit.postgresql.as_ref(), audit.store_id) else {
                    eprintln!("set audit.store_id and configure [audit.postgresql]");
                    return BrokerExit::status(EXIT_CONFIG);
                };
                match command.postgresql(pg, id, audit.retention_days) {
                    Ok(()) => BrokerExit::status(EXIT_SUCCESS),
                    Err(error) => BrokerExit::failed(error),
                }
            }
            _ => command.unsupported(),
        }
    }
}

impl AuditCommand {
    fn unsupported(&self) -> BrokerExit {
        match self {
            Self::Verify => {
                eprintln!("audit verify requires [audit] type = \"sqlite\" or \"postgresql\"")
            }
            _ => eprintln!("this operation requires [audit] type = \"postgresql\""),
        }
        BrokerExit::status(EXIT_USAGE)
    }

    fn postgresql(
        self,
        config: &AuditPostgresqlConfig,
        id: Uuid,
        retention_days: u32,
    ) -> anyhow::Result<()> {
        if config.tls != PostgresqlTls::Verify {
            eprintln!(
                "WARNING: PostgreSQL server identity is unverified. Use only on an isolated test network"
            );
            if config.tls == PostgresqlTls::Off {
                eprintln!(
                    "WARNING: PostgreSQL traffic and requested plaintext passwords are unencrypted"
                );
            }
        }
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| anyhow::anyhow!("cannot start the audit command runtime"))?;
        let result = runtime.block_on(async {
            match self {
                Self::Init => {
                    audit::init(config, id).await?;
                    println!("initialized PostgreSQL audit schema");
                }
                Self::Migrate => {
                    audit::migrate(config, id).await?;
                    println!("PostgreSQL audit schema is current");
                }
                Self::Verify => {
                    audit::verify(config, id).await?;
                    println!("PostgreSQL audit schema and store identity verified");
                }
                Self::Prune => {
                    let removed = audit::prune(config, id, retention_days).await?;
                    println!("removed {removed} expired audit records");
                }
            }
            Ok::<(), AuditError>(())
        });
        runtime.shutdown_timeout(Duration::from_secs(1));
        if let Err(AuditError::Driver(error)) = &result
            && error.outcome() == Outcome::Unknown
        {
            anyhow::bail!(
                "PostgreSQL audit commit could not be confirmed. Verify the store before proceeding"
            );
        }
        result.map_err(Into::into)
    }
}

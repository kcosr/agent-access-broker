//! Store commands run in their own process. They never start the listeners,
//! reconcile policy, claim serving ownership or load a historical live store.

use super::{
    BrokerApplication, BrokerExit, EXIT_CONFIG, EXIT_SUCCESS, EXIT_USAGE, ListenerArgs,
    reports::{self, Inspection, Output},
};
use agent_access_core::{
    BrokerConfig, CredentialKeyRing, ManagedStore, ManagedStoreError, load_broker_config,
    postgresql::{
        config::PostgresqlTls,
        deployment::{
            BuildIdentity, DeploymentApproval, DeploymentError, LocalDeployment, ReleaseAction,
            ReleaseApproval, RuntimeInputs,
        },
        driver::Driver,
        import::{self, ImportReport},
        schema,
    },
    validate_broker_config,
};
use anyhow::{Result, anyhow, ensure};
use clap::{Args, Subcommand, ValueEnum};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};

#[derive(Debug, Args)]
pub(super) struct StoreArgs {
    /// Pass the same listener settings as serve. No listener is started.
    #[command(flatten)]
    listeners: ListenerArgs,
    #[command(subcommand)]
    command: StoreCommand,
}

#[derive(Debug, Subcommand)]
enum StoreCommand {
    /// Initialize a new, empty deployment with all service starts inhibited.
    Init,
    /// Copy a stopped managed SQLite backup into an empty PostgreSQL database.
    ImportSqlite {
        #[arg(long)]
        source: PathBuf,
        /// New private JSON file for row counts and per-table fingerprints.
        #[arg(long)]
        report: Option<PathBuf>,
    },
    /// Verify the configured target, or check a SQLite backup without connecting.
    Verify {
        #[arg(long)]
        source: Option<PathBuf>,
        /// New private file for the deployment comparison or SQLite fingerprints.
        #[arg(long)]
        report: Option<PathBuf>,
        /// Stage an exact target for approval. Also accepts an unapproved candidate.
        #[arg(long, requires = "report", conflicts_with = "source")]
        candidate: bool,
    },
    /// Check and apply supported schema migrations while all Brokers are stopped.
    Migrate,
    /// Emergency only. Discard late OAuth returns protected by a retired key.
    AbandonOauthReturns {
        /// The old, non-active key still present in the approved key ring.
        #[arg(long)]
        retired_key_id: String,
        /// Acknowledge permanent loss of those returns and uncertain revocation.
        #[arg(long, required = true)]
        confirm_abandonment: bool,
    },
    /// Approve a measured replacement configuration while all Brokers are stopped.
    Approve {
        /// Private comparison from store verify --candidate --report.
        #[arg(long)]
        expected_approval: PathBuf,
    },
    /// Prepare a release request. Only a later active-owner reload can apply it.
    PlanRelease {
        /// Private comparison from the exact candidate executable.
        #[arg(long)]
        expected_approval: PathBuf,
        #[arg(long, value_enum)]
        action: Action,
        /// New private file to install at the active owner's --release-approval path.
        #[arg(long)]
        output: PathBuf,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Action {
    /// Attest that this specific patch pair was qualified in both directions.
    AdmitBidirectionalPatchV1,
    /// Allow only the current build after every host has been upgraded.
    RetireOtherBuild,
}

impl StoreCommand {
    fn provisions(&self) -> bool {
        matches!(self, Self::Init | Self::ImportSqlite { .. })
    }

    fn source_only(&self) -> bool {
        matches!(
            self,
            Self::Verify {
                source: Some(_),
                ..
            }
        )
    }
}

impl BrokerApplication {
    pub(super) fn store(&self, args: StoreArgs, path: &Path) -> BrokerExit {
        let Ok(mut config) = load_broker_config(path, self.composition.registry()) else {
            eprintln!("cannot load broker configuration. Check it with config validate");
            return BrokerExit::status(EXIT_CONFIG);
        };
        if !args.command.source_only() {
            if let Some(path) = &args.listeners.local_socket {
                config.local_socket.path = Some(path.clone());
            }
            if let Some(store) = config.managed_store.as_mut() {
                if args.command.provisions() {
                    store.provision_id();
                } else if store.deployment_id.is_none() {
                    eprintln!("set managed_store.deployment_id to the provisioned UUID");
                    return BrokerExit::status(EXIT_CONFIG);
                }
            }
            if validate_broker_config(&config).is_err() {
                eprintln!("invalid broker configuration. Check it with config validate");
                return BrokerExit::status(EXIT_CONFIG);
            }
            if config.managed_store.is_none() {
                eprintln!("this operation requires [managed_store] and [postgresql]");
                return BrokerExit::status(EXIT_USAGE);
            }
        }
        match self.run_store(config, args) {
            Ok(()) => BrokerExit::status(EXIT_SUCCESS),
            Err(error) => BrokerExit::failed(error),
        }
    }

    fn run_store(&self, config: BrokerConfig, args: StoreArgs) -> Result<()> {
        // File and environment resolution precedes the async driver. Never
        // forward raw key-file errors or database credentials to stderr.
        let keys = config
            .credential_encryption
            .as_ref()
            .map(CredentialKeyRing::load)
            .transpose()
            .map_err(|_| anyhow!("cannot load credential encryption keys"))?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|_| anyhow!("cannot start the store command runtime"))?;
        let result = self.dispatch(&runtime, config, args, keys);
        runtime.shutdown_timeout(Duration::from_secs(1));
        result
    }

    fn dispatch(
        &self,
        runtime: &tokio::runtime::Runtime,
        config: BrokerConfig,
        args: StoreArgs,
        keys: Option<CredentialKeyRing>,
    ) -> Result<()> {
        let StoreArgs { listeners, command } = args;
        if let StoreCommand::Verify {
            source: Some(path),
            report,
            ..
        } = command
        {
            let output = report.as_deref().map(Output::new).transpose()?;
            let checked = runtime.block_on(import::verify_source(path, keys))?;
            report_rows(output, &checked)
        } else {
            let target = self.measure(&config, listeners)?;
            let database = config
                .postgresql
                .as_ref()
                .ok_or_else(|| anyhow!("missing [postgresql]"))?;
            if database.tls != PostgresqlTls::Verify {
                eprintln!(
                    "WARNING: PostgreSQL server identity is unverified. Use only on an isolated test network"
                );
                if database.tls == PostgresqlTls::Off {
                    eprintln!(
                        "WARNING: PostgreSQL traffic and requested plaintext passwords are unencrypted"
                    );
                }
            }
            let driver = Driver::new(database);
            let pending = Pending::prepare(command, &target)?;
            let result = runtime.block_on(pending.execute(&driver, target, keys))?;
            result.finish()
        }
    }

    fn measure(&self, config: &BrokerConfig, args: ListenerArgs) -> Result<LocalDeployment> {
        if let Some(cap) = args.max_http_body_hard_cap_bytes {
            ensure!(
                cap != 0
                    && usize::try_from(cap).is_ok()
                    && cap >= config.limits.max_http_body_bytes,
                "invalid HTTP body hard cap for these settings"
            );
        }
        // Clap has checked both pairs. Measure the modes without reading any listener paths.
        let tls = args.tls;
        let inputs = RuntimeInputs::from_process(
            config,
            tls.tls_cert_chain.is_some() || tls.tls_cert_chain_path_env.is_some(),
            args.gateway_listen.map(|_| {
                tls.gateway_tls_cert_chain.is_some()
                    || tls.gateway_tls_cert_chain_path_env.is_some()
            }),
            config.local_socket.path.is_some(),
            args.max_http_body_hard_cap_bytes,
        )
        .map_err(|_| anyhow!("cannot prepare deployment trust and proxy settings"))?;
        let build = BuildIdentity::measure(&self.status, config)?;
        Ok(LocalDeployment::from_config(config, build, &inputs)?)
    }
}

enum Pending {
    Init,
    Import(PathBuf, Option<Output>),
    Verify {
        output: Option<Output>,
        candidate: bool,
    },
    Migrate,
    AbandonOauthReturns(String),
    Approve(DeploymentApproval),
    Plan(Box<ReleaseApproval>, Output),
}

impl Pending {
    fn prepare(command: StoreCommand, target: &LocalDeployment) -> Result<Self> {
        let expected = |path: &Path| -> Result<DeploymentApproval> {
            let report = reports::inspection(path)?;
            ensure!(
                report.candidate == *target,
                "current candidate differs from the measured target"
            );
            Ok(report.expected)
        };
        Ok(match command {
            StoreCommand::Init => Self::Init,
            StoreCommand::ImportSqlite { source, report } => {
                Self::Import(source, report.as_deref().map(Output::new).transpose()?)
            }
            StoreCommand::Verify {
                source: None,
                candidate,
                report,
            } => Self::Verify {
                output: report.as_deref().map(Output::new).transpose()?,
                candidate,
            },
            StoreCommand::Verify {
                source: Some(_), ..
            } => anyhow::bail!("unexpected PostgreSQL target"),
            StoreCommand::Migrate => Self::Migrate,
            StoreCommand::AbandonOauthReturns {
                retired_key_id,
                confirm_abandonment,
            } => {
                ensure!(confirm_abandonment, "explicit confirmation required");
                Self::AbandonOauthReturns(retired_key_id)
            }
            StoreCommand::Approve { expected_approval } => {
                Self::Approve(expected(&expected_approval)?)
            }
            StoreCommand::PlanRelease {
                expected_approval,
                action,
                output,
            } => {
                let request = ReleaseApproval {
                    expected: expected(&expected_approval)?,
                    candidate: target.clone(),
                    action: match action {
                        Action::AdmitBidirectionalPatchV1 => {
                            ReleaseAction::AdmitBidirectionalPatchV1
                        }
                        Action::RetireOtherBuild => ReleaseAction::RetireOtherBuild,
                    },
                };
                Self::Plan(Box::new(request), Output::new(&output)?)
            }
        })
    }

    async fn execute(
        self,
        driver: &Driver,
        target: LocalDeployment,
        keys: Option<CredentialKeyRing>,
    ) -> Result<Completed> {
        if matches!(self, Self::Init | Self::Import(..)) {
            // Retain the expected deployment ID even when a reply is lost.
            println!("deployment_id = \"{}\"", target.deployment_id);
            let approval = DeploymentApproval::initial(&target)?;
            if let Self::Import(path, output) = self {
                let copied = import::import_sqlite(driver, &approval, path, keys).await?;
                return Ok(Completed::Import(output, copied));
            }
            let info = schema::initialize(driver, &approval).await?;
            println!("initialized managed schema {}", info.version);
            return Ok(Completed::Done);
        }
        if matches!(self, Self::Migrate) {
            let info = schema::migrate(driver, target.deployment_id).await?;
            println!("verified managed schema {}", info.version);
            return Ok(Completed::Done);
        }
        // Preserve the specific schema diagnosis. The guarded approval read
        // below rejects drift too, but reports only an invalid approval.
        schema::verify(driver).await?;
        let current = DeploymentApproval::inspect(driver, target.deployment_id).await?;
        ManagedStore::verify_material(driver, keys.as_ref())
            .await
            .map_err(|_| anyhow!("cannot verify retained managed material"))?;
        ensure!(
            DeploymentApproval::inspect(driver, target.deployment_id).await? == current,
            "deployment approval changed during verification"
        );
        match self {
            Self::AbandonOauthReturns(retired_key_id) => {
                ensure!(
                    current.admits(&target) && !current.pending,
                    "requires approved settings and completed reconciliation"
                );
                let ring = keys
                    .as_ref()
                    .ok_or_else(|| anyhow!("missing credential key ring"))?;
                ensure!(
                    ring.active_key_id() != retired_key_id && ring.has_key(&retired_key_id),
                    "specify a retained non-active key"
                );
                let count = ManagedStore::abandon_oauth_returns(
                    driver,
                    &target,
                    ring,
                    &retired_key_id,
                )
                .await
                .map_err(|error| match error {
                    ManagedStoreError::OutcomeUnknown => anyhow!(
                        "abandonment outcome unknown. Inspect the deployment before repeating"
                    ),
                    _ => anyhow!(
                        "cannot abandon OAuth returns. Verify approval and stop all Brokers"
                    ),
                })?;
                println!("abandoned {count} OAuth return permits");
                Ok(Completed::Done)
            }
            Self::Verify { output, candidate } => {
                let admitted = current.admits(&target);
                ensure!(
                    admitted || candidate,
                    "candidate is not approved. Use store verify --candidate --report to stage a change"
                );
                println!(
                    "verified deployment {} at configuration revision {} and admission revision {}",
                    current.deployment_id,
                    current.configuration_revision,
                    current.admission_revision
                );
                println!(
                    "candidate admitted = {admitted}, reconciliation pending = {}",
                    current.pending
                );
                let Some(output) = output else {
                    return Ok(Completed::Done);
                };
                Ok(Completed::Inspection {
                    output,
                    report: Box::new(Inspection {
                        expected: current,
                        candidate: target,
                    }),
                    candidate,
                })
            }
            Self::Approve(expected) => {
                ensure!(
                    expected == current,
                    "deployment approval has changed. Verify before proceeding"
                );
                let updated = expected.approve_offline(driver, &target).await?;
                println!(
                    "approved deployment {} at configuration revision {}",
                    updated.deployment_id, updated.configuration_revision
                );
                Ok(Completed::Done)
            }
            Self::Plan(request, output) => {
                ensure!(
                    request.expected == current,
                    "deployment approval has changed. Verify before proceeding"
                );
                // For admission the only eligible owner is the existing
                // build. For retirement only the retained build may apply
                // the request. The active process checks its own identity.
                let mut required_owner = target;
                if request.action == ReleaseAction::AdmitBidirectionalPatchV1 {
                    required_owner.build = current
                        .allowed_builds
                        .first()
                        .ok_or_else(|| anyhow!("missing prior build approval"))?
                        .clone();
                }
                request.target(&required_owner)?;
                Ok(Completed::Plan(request, output))
            }
            _ => anyhow::bail!("unexpected store operation"),
        }
    }
}

enum Completed {
    Done,
    Import(Option<Output>, ImportReport),
    Inspection {
        output: Output,
        report: Box<Inspection>,
        candidate: bool,
    },
    Plan(Box<ReleaseApproval>, Output),
}

impl Completed {
    fn finish(self) -> Result<()> {
        match self {
            Self::Done => {}
            Self::Import(output, report) => report_rows(output, &report)?,
            Self::Inspection {
                output,
                report,
                candidate,
            } => {
                output.publish(&report)?;
                if candidate {
                    println!("Verification only. {}", candidate_advice(&report));
                }
            }
            Self::Plan(request, output) => {
                output.publish(&request)?;
                println!("release request prepared. Signal the active Broker to apply it");
            }
        }
        Ok(())
    }
}

fn candidate_advice(report: &Inspection) -> String {
    let current = &report.expected;
    let target = &report.candidate;
    if current.pending {
        return "Reconciliation is pending. Check the approved deployment before making changes."
            .into();
    }
    let admitted = current.admits(target);
    if current.allowed_builds.len() == 2 {
        let status = if admitted {
            "Matches current approval."
        } else {
            "Outside current approval."
        };
        return format!(
            "{status} Keep shared settings and keys fixed during the two-build rollout."
        );
    }
    if admitted {
        return "Matches current approval. Keep both revisions for local-only edits. \
                Secret bytes are not compared. Advance both revisions for shared secret rotation."
            .into();
    }
    match current.check_reload_change(target) {
        Ok(()) => format!(
            "Passes the approval comparison. Confirm the change is reloadable and based on revision {}. \
             Secret bytes are not compared. The owner rechecks on authorized reload.",
            current.configuration_revision
        ),
        Err(DeploymentError::Revision(mismatch)) => mismatch.to_string(),
        Err(_) => "Ineligible for a configuration reload. Check the build and key-set revision. \
                   For upgrades, follow the release or stopped approval procedure."
            .into(),
    }
}

fn report_rows(output: Option<Output>, report: &ImportReport) -> Result<()> {
    println!(
        "verified {} rows across {} managed tables",
        report.rows,
        report.tables.len()
    );
    if let Some(output) = output {
        output.publish(report)?;
    }
    Ok(())
}

#[test]
fn candidate_advice_distinguishes_pending_and_mixed_builds() {
    let candidate = LocalDeployment::fixture();
    let mut report = Inspection {
        expected: DeploymentApproval::initial(&candidate).unwrap(),
        candidate,
    };
    report.expected.pending = true;
    assert!(candidate_advice(&report).contains("Reconciliation is pending"));
    report.expected.pending = false;
    report
        .expected
        .allowed_builds
        .push(BuildIdentity::fixture(2));
    let matched = candidate_advice(&report);
    assert!(matched.contains("Matches current approval") && matched.contains("two-build rollout"));
    report.candidate.build = BuildIdentity::fixture(3);
    let unmatched = candidate_advice(&report);
    assert!(
        unmatched.contains("Outside current approval") && unmatched.contains("two-build rollout")
    );
    report.expected.allowed_builds.pop();
    assert!(candidate_advice(&report).contains("release or stopped approval"));
    report.candidate.build = report.expected.allowed_builds[0].clone();
    report.expected.key_set_revision = 2;
    assert!(candidate_advice(&report).contains("key-set revision"));
}

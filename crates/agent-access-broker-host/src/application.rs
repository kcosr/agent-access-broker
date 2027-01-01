//! Broker command parsing, configuration checks, store administration and
//! the `serve` process around [`crate::lifecycle`].
mod audit;
mod reports;
mod store;
pub(crate) use reports::read_release_approval;

use crate::BrokerBuildStatus;
use crate::composition::{BrokerComposition, CompositionError};
use crate::identity::AssemblyIdentity;
use crate::lifecycle::{self, ServeControl, ServeOptions};
use crate::listener_tls::{ListenerTlsFiles, TlsIdentityFiles};
use agent_access_core::{
    AuditVerifyReport, BrokerConfig, ConfigError, HostConfigError, RuntimeError, StateLockSet,
    resolve_node_id, validate_broker_config_file, verify_sqlite_audit_database,
};
use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand};
use std::ffi::OsString;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{ExitCode, Termination};
use std::time::Duration;

/// Names the configuration file when `--config` is absent.
const CONFIG_ENV: &str = "AGENT_ACCESS_BROKER_CONFIG";
/// The configuration file when neither `--config` nor [`CONFIG_ENV`] names one.
const DEFAULT_CONFIG_PATH: &str = "/etc/agent-access/broker.toml";
const DEFAULT_LISTEN: &str = "127.0.0.1:8787";
const DEFAULT_TIMEOUT_MS: u64 = 30_000;

const EXIT_SUCCESS: u8 = 0;
const EXIT_FAILURE: u8 = 1;
/// A command that does not apply to the configuration, or invalid arguments.
const EXIT_USAGE: u8 = 2;
/// An invalid configuration, composition or assembly identity.
const EXIT_CONFIG: u8 = 3;

/// A broker executable. It owns command parsing, logging, the async runtime,
/// configuration validation, offline audit verification, and serving with
/// state locks, readiness, reload and bounded shutdown.
#[derive(Debug)]
pub struct BrokerApplication {
    composition: BrokerComposition,
    identity: AssemblyIdentity,
    status: BrokerBuildStatus,
}

impl BrokerApplication {
    /// Checks `identity` against `composition`; a rejected identity, like a
    /// rejected composition, exits 3 when returned from `main`.
    pub fn new(
        composition: BrokerComposition,
        identity: AssemblyIdentity,
    ) -> Result<Self, CompositionError> {
        let status = identity.build_status(&composition)?;
        Ok(Self {
            composition,
            identity,
            status,
        })
    }

    /// The build status served at `/v1/broker/status`.
    pub fn status(&self) -> &BrokerBuildStatus {
        &self.status
    }

    /// Runs the command the process arguments name.
    pub fn run_from_env(&self) -> BrokerExit {
        self.run_from(std::env::args_os())
    }

    /// Runs the command `args` name; the first item is the program name.
    pub fn run_from<I, T>(&self, args: I) -> BrokerExit
    where
        I: IntoIterator<Item = T>,
        T: Into<OsString> + Clone,
    {
        let cli = match self.parse(args) {
            Ok(cli) => cli,
            Err(error) => {
                // Help goes to stdout and exits 0; argument errors go to
                // stderr and exit 2.
                let _ = error.print();
                return BrokerExit::status(u8::try_from(error.exit_code()).unwrap_or(EXIT_USAGE));
            }
        };
        let config_path = cli.config.unwrap_or_else(default_config_path);
        match cli.command.unwrap_or_default() {
            Command::Config {
                command: ConfigCommand::Validate,
            } => self.validate_config(&config_path),
            Command::Audit { command } => self.audit(command, &config_path),
            Command::Store(args) => self.store(*args, &config_path),
            Command::Serve(args) => match args.into_options(config_path) {
                Ok(options) => self.serve(options),
                Err(error) => BrokerExit::failed(error),
            },
        }
    }

    fn command(&self) -> clap::Command {
        let command = Cli::command().name(self.identity.name());
        match self.identity.about() {
            Some(about) => command.about(about),
            None => command,
        }
    }

    fn parse<I, T>(&self, args: I) -> Result<Cli, clap::Error>
    where
        I: IntoIterator<Item = T>,
        T: Into<OsString> + Clone,
    {
        let mut command = self.command();
        let matches = command.try_get_matches_from_mut(args)?;
        Cli::from_arg_matches(&matches).map_err(|error| error.format(&mut command))
    }

    fn validate_config(&self, config_path: &Path) -> BrokerExit {
        match validate_broker_config_file(config_path, self.composition.registry()) {
            Ok(warnings) => {
                for warning in warnings {
                    eprintln!("warning: {warning}");
                }
                println!("broker config valid: {}", config_path.display());
                BrokerExit::status(EXIT_SUCCESS)
            }
            Err(error) => config_error(&error),
        }
    }

    /// `serve` as a process: a multi-thread runtime running the lifecycle with
    /// process signals and the process-global log subscriber.
    fn serve(&self, options: ServeOptions) -> BrokerExit {
        let shutdown_timeout = options.shutdown_timeout;
        let runtime = match tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
        {
            Ok(runtime) => runtime,
            Err(error) => return BrokerExit::failed(error.into()),
        };
        let result = runtime.block_on(lifecycle::serve(
            self.composition.clone(),
            self.identity,
            options,
            ServeControl::process(),
        ));
        runtime.shutdown_timeout(shutdown_timeout);
        match result {
            Ok(report) if report.is_clean() => BrokerExit::status(EXIT_SUCCESS),
            Ok(_) => BrokerExit::failed(anyhow::anyhow!("broker shutdown did not drain cleanly")),
            Err(error) => BrokerExit::failed(error),
        }
    }
}

/// Prints each check of the database at `path`, holding the audit state lock
/// meanwhile, and returns whether every check passed.
fn verify_locked_audit_database(
    config: &BrokerConfig,
    config_path: &Path,
    status: &BrokerBuildStatus,
    path: &Path,
) -> anyhow::Result<bool> {
    let node_id = resolve_node_id(&config.deployment)?;
    let _lock =
        StateLockSet::acquire_audit_for_config(config, config_path, &status.lock_holder(&node_id))
            .map_err(|error| anyhow::anyhow!(error.operator_message()))?;
    let report = verify_sqlite_audit_database(path).map_err(anyhow::Error::msg)?;
    print_audit_verify_report(path, &report);
    Ok(report.is_ok())
}

fn print_audit_verify_report(path: &Path, report: &AuditVerifyReport) {
    println!("audit database: {}", path.display());
    if let Some(database_id) = &report.database_id {
        println!("database_id: {database_id}");
    }
    for check in &report.checks {
        if check.problems.is_empty() {
            println!("{}: ok", check.name);
        } else {
            println!("{}: {} problem(s)", check.name, check.problems.len());
            for problem in &check.problems {
                println!("  - {problem}");
            }
        }
    }
}

fn config_error(error: &ConfigError) -> BrokerExit {
    eprintln!("{error}");
    for item in error.errors() {
        eprintln!("- {item}");
    }
    BrokerExit::status(EXIT_CONFIG)
}

fn default_config_path() -> PathBuf {
    std::env::var_os(CONFIG_ENV)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH))
}

/// How a broker command ended. Returned from `main`, it reports a failure
/// that the command has not already printed and exits with the command's
/// status: 0 on success, 1 on failure, 2 for a usage error, and 3 when the
/// configuration, the composition or the assembly identity is invalid.
#[derive(Debug)]
#[must_use]
pub struct BrokerExit {
    code: u8,
    failure: Option<Failure>,
}

#[derive(Debug)]
enum Failure {
    Error(anyhow::Error),
    Composition(CompositionError),
}

impl BrokerExit {
    /// The process exit status.
    pub fn code(&self) -> u8 {
        self.code
    }

    fn status(code: u8) -> Self {
        Self {
            code,
            failure: None,
        }
    }

    /// Exits 3 when the configuration could not be read, parsed or
    /// validated, as `config validate` does, or the composition or assembly
    /// identity is invalid, and 1 for any other failure.
    fn failed(error: anyhow::Error) -> Self {
        let code = if is_configuration_error(&error) {
            EXIT_CONFIG
        } else {
            EXIT_FAILURE
        };
        Self {
            code,
            failure: Some(Failure::Error(error)),
        }
    }
}

/// Whether a configuration or composition error caused `error`, directly,
/// through its context or sources, or inside a core error that wraps it
/// transparently.
fn is_configuration_error(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause.is::<ConfigError>()
            || cause.is::<CompositionError>()
            || matches!(
                cause.downcast_ref::<RuntimeError>(),
                Some(RuntimeError::Config(_))
            )
            || matches!(
                cause.downcast_ref::<HostConfigError>(),
                Some(HostConfigError::Config(_))
            )
    })
}

impl From<CompositionError> for BrokerExit {
    fn from(error: CompositionError) -> Self {
        Self {
            code: EXIT_CONFIG,
            failure: Some(Failure::Composition(error)),
        }
    }
}

impl Termination for BrokerExit {
    fn report(self) -> ExitCode {
        match self.failure {
            Some(Failure::Error(error)) => eprintln!("Error: {error:?}"),
            Some(Failure::Composition(error)) => {
                eprintln!("{error}");
                for problem in error.problems() {
                    eprintln!("- {problem}");
                }
            }
            None => {}
        }
        ExitCode::from(self.code)
    }
}

#[derive(Debug, Parser)]
struct Cli {
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    /// Administer the configured SQLite or PostgreSQL audit database.
    Audit {
        #[command(subcommand)]
        command: audit::AuditCommand,
    },
    /// Provision and verify managed storage. Use the same listener flags as serve.
    Store(Box<store::StoreArgs>),
    Serve(Box<ServeArgs>),
}

/// Without a subcommand the broker serves with default settings.
impl Default for Command {
    fn default() -> Self {
        Self::Serve(Box::default())
    }
}

#[derive(Debug, Subcommand)]
enum ConfigCommand {
    Validate,
}

#[derive(Debug, Clone, PartialEq, Eq, Args)]
struct ListenerArgs {
    #[arg(long, default_value = DEFAULT_LISTEN)]
    listen: SocketAddr,
    #[arg(long)]
    gateway_listen: Option<SocketAddr>,
    /// Local peer-credential socket path; overrides [local_socket].path.
    #[arg(long)]
    local_socket: Option<PathBuf>,
    #[command(flatten)]
    tls: ListenerTlsArgs,
    #[arg(long)]
    max_http_body_hard_cap_bytes: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Args)]
struct ServeArgs {
    #[command(flatten)]
    listeners: ListenerArgs,
    /// Private release request to check on SIGUSR2 instead of reloading settings.
    /// If the file is absent, SIGUSR2 reloads settings normally.
    #[arg(long)]
    release_approval: Option<PathBuf>,
    #[arg(long, default_value_t = DEFAULT_TIMEOUT_MS)]
    reload_timeout_ms: u64,
    #[arg(long, default_value_t = DEFAULT_TIMEOUT_MS)]
    shutdown_timeout_ms: u64,
}

impl Default for ListenerArgs {
    fn default() -> Self {
        Self {
            listen: DEFAULT_LISTEN.parse().expect("default listen address"),
            gateway_listen: None,
            local_socket: None,
            tls: ListenerTlsArgs::default(),
            max_http_body_hard_cap_bytes: None,
        }
    }
}

impl Default for ServeArgs {
    fn default() -> Self {
        Self {
            listeners: ListenerArgs::default(),
            release_approval: None,
            reload_timeout_ms: DEFAULT_TIMEOUT_MS,
            shutdown_timeout_ms: DEFAULT_TIMEOUT_MS,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
struct ListenerTlsArgs {
    /// PEM server certificate chain for the public listener, leaf first.
    #[arg(long, group = "public_chain", requires = "public_key")]
    tls_cert_chain: Option<PathBuf>,
    /// Variable containing the public listener's certificate chain file path.
    #[arg(long, group = "public_chain", requires = "public_key", value_name = "NAME", value_parser = tls_path_env_name)]
    tls_cert_chain_path_env: Option<String>,
    /// PEM private key file for the public listener.
    #[arg(long, group = "public_key", requires = "public_chain")]
    tls_private_key: Option<PathBuf>,
    /// Variable containing the public listener's private key file path.
    #[arg(long, group = "public_key", requires = "public_chain", value_name = "NAME", value_parser = tls_path_env_name)]
    tls_private_key_path_env: Option<String>,
    /// PEM server certificate chain for the gateway listener, leaf first.
    #[arg(long, group = "gateway_chain", requires_all = ["gateway_listen", "gateway_key"])]
    gateway_tls_cert_chain: Option<PathBuf>,
    /// Variable containing the gateway listener's certificate chain file path.
    #[arg(long, group = "gateway_chain", requires_all = ["gateway_listen", "gateway_key"], value_name = "NAME", value_parser = tls_path_env_name)]
    gateway_tls_cert_chain_path_env: Option<String>,
    /// PEM private key file for the gateway listener.
    #[arg(long, group = "gateway_key", requires_all = ["gateway_listen", "gateway_chain"])]
    gateway_tls_private_key: Option<PathBuf>,
    /// Variable containing the gateway listener's private key file path.
    #[arg(long, group = "gateway_key", requires_all = ["gateway_listen", "gateway_chain"], value_name = "NAME", value_parser = tls_path_env_name)]
    gateway_tls_private_key_path_env: Option<String>,
}

fn tls_path_env_name(name: &str) -> Result<String, &'static str> {
    if agent_access_provider::is_env_name(name) {
        Ok(name.to_owned())
    } else {
        Err("expected a variable name matching [A-Z_][A-Z0-9_]*")
    }
}

impl ListenerTlsArgs {
    // Resolve only on serve. The runtime keeps the paths and reopens the files on reload.
    fn into_files(self) -> anyhow::Result<ListenerTlsFiles> {
        fn path(
            direct: Option<PathBuf>,
            variable: Option<String>,
        ) -> anyhow::Result<Option<PathBuf>> {
            let Some(name) = variable else {
                return Ok(direct);
            };
            let value = std::env::var_os(&name)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| {
                    anyhow::anyhow!("TLS path environment variable {name} is unset or empty")
                })?;
            Ok(Some(PathBuf::from(value)))
        }

        let public_chain = path(self.tls_cert_chain, self.tls_cert_chain_path_env)?;
        let public_key = path(self.tls_private_key, self.tls_private_key_path_env)?;
        let gateway_chain = path(
            self.gateway_tls_cert_chain,
            self.gateway_tls_cert_chain_path_env,
        )?;
        let gateway_key = path(
            self.gateway_tls_private_key,
            self.gateway_tls_private_key_path_env,
        )?;
        // Clap requires both members of each selected pair, with one source per path.
        let identity = |(cert_chain, private_key)| TlsIdentityFiles {
            cert_chain,
            private_key,
        };
        Ok(ListenerTlsFiles {
            public: public_chain.zip(public_key).map(identity),
            gateway: gateway_chain.zip(gateway_key).map(identity),
        })
    }
}

impl ServeArgs {
    fn into_options(self, config_path: PathBuf) -> anyhow::Result<ServeOptions> {
        let args = self.listeners;
        Ok(ServeOptions {
            config_path,
            release_approval: self.release_approval,
            listen: args.listen,
            gateway_listen: args.gateway_listen,
            local_socket: args.local_socket,
            listener_tls_files: args.tls.into_files()?,
            body_hard_cap: args.max_http_body_hard_cap_bytes,
            reload_timeout: Duration::from_millis(self.reload_timeout_ms),
            shutdown_timeout: Duration::from_millis(self.shutdown_timeout_ms),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend_registry;

    const IDENTITY: AssemblyIdentity =
        AssemblyIdentity::new("example-broker", "1.2.3").with_about("Example broker service");

    fn application() -> BrokerApplication {
        BrokerApplication::new(
            BrokerComposition::from_registry(backend_registry()),
            IDENTITY,
        )
        .unwrap()
    }

    fn run(args: &[&str]) -> u8 {
        application()
            .run_from(std::iter::once("example-broker").chain(args.iter().copied()))
            .code()
    }

    fn write_config(directory: &Path, body: &str) -> PathBuf {
        let path = directory.join("broker.toml");
        std::fs::write(&path, body).unwrap();
        path
    }

    const MINIMAL_CONFIG_WITHOUT_LIMITS: &str = r#"
[deployment]
environment = "development"

[identity]
mode = "anonymous"
authority = "toml"

[policy]
authority = "toml"
default_decision = "deny"
"#;

    /// A minimal configuration whose upload spool is in `directory`.
    fn minimal_config(directory: &Path) -> String {
        format!(
            "{MINIMAL_CONFIG_WITHOUT_LIMITS}\n[limits]\nupload_spool_dir = {:?}\n",
            directory.join("spool").display().to_string()
        )
    }

    #[test]
    fn serve_is_the_default_command_with_default_settings() {
        let application = application();
        let explicit = application
            .parse(["example-broker", "serve"])
            .unwrap()
            .command;
        let Some(Command::Serve(explicit)) = explicit else {
            panic!("expected serve command");
        };
        assert_eq!(*explicit, ServeArgs::default());
        assert_eq!(explicit.shutdown_timeout_ms, 30_000);
        assert!(
            application
                .parse(["example-broker"])
                .unwrap()
                .command
                .is_none()
        );
    }

    #[test]
    fn the_identity_names_and_describes_the_command() {
        let command = application().command();
        assert_eq!(command.get_name(), "example-broker");
        assert_eq!(
            command.get_about().map(ToString::to_string).as_deref(),
            Some("Example broker service")
        );
    }

    #[test]
    fn listener_tls_requires_complete_pairs_and_a_gateway_address() {
        for flags in [
            vec!["--tls-cert-chain", "server.pem"],
            vec!["--tls-private-key", "server.key"],
            vec![
                "--gateway-listen",
                "127.0.0.1:8788",
                "--gateway-tls-cert-chain",
                "server.pem",
            ],
            vec![
                "--gateway-listen",
                "127.0.0.1:8788",
                "--gateway-tls-private-key",
                "server.key",
            ],
            vec![
                "--gateway-tls-cert-chain",
                "server.pem",
                "--gateway-tls-private-key",
                "server.key",
            ],
        ] {
            let result = application().parse(["example-broker", "serve"].into_iter().chain(flags));
            assert!(
                result.is_err(),
                "incomplete listener TLS must be a usage error"
            );
        }
    }

    #[test]
    fn tls_path_sources_are_exclusive_and_require_their_peer() {
        for (prefix, address) in [
            ("--", vec![]),
            ("--gateway-", vec!["--gateway-listen", "127.0.0.1:8788"]),
        ] {
            for (field, peer) in [("cert-chain", "private-key"), ("private-key", "cert-chain")] {
                let direct = format!("{prefix}tls-{field}");
                let from_env = format!("{direct}-path-env");
                let other = format!("{prefix}tls-{peer}");
                let parse = |args: &[&str]| {
                    application().parse(
                        ["example-broker", "serve"]
                            .into_iter()
                            .chain(address.iter().copied())
                            .chain(args.iter().copied()),
                    )
                };
                assert!(parse(&[&from_env, "TLS_FILE", &other, "file.pem"]).is_ok());
                assert!(parse(&[&from_env, "TLS_FILE"]).is_err());
                assert!(parse(&[&from_env, "invalid-name", &other, "file.pem"]).is_err());
                assert!(
                    parse(&[
                        &from_env, "TLS_FILE", &direct, "same.pem", &other, "file.pem"
                    ])
                    .is_err()
                );
            }
        }
        assert!(
            application()
                .parse([
                    "example-broker",
                    "serve",
                    "--gateway-tls-cert-chain-path-env",
                    "CHAIN",
                    "--gateway-tls-private-key-path-env",
                    "KEY",
                ])
                .is_err()
        );
    }

    #[test]
    fn listener_tls_is_selected_independently_for_each_existing_address() {
        for public_tls in [false, true] {
            for gateway_tls in [false, true] {
                let mut args = vec![
                    "example-broker",
                    "serve",
                    "--listen",
                    "127.0.0.1:8787",
                    "--gateway-listen",
                    "127.0.0.1:8788",
                ];
                if public_tls {
                    args.extend([
                        "--tls-cert-chain",
                        "public.pem",
                        "--tls-private-key",
                        "public.key",
                    ]);
                }
                if gateway_tls {
                    args.extend([
                        "--gateway-tls-cert-chain",
                        "gateway.pem",
                        "--gateway-tls-private-key",
                        "gateway.key",
                    ]);
                }
                let Some(Command::Serve(args)) = application().parse(args).unwrap().command else {
                    panic!("expected serve command");
                };
                let options = args.into_options(PathBuf::from("broker.toml")).unwrap();
                assert_eq!(options.listen, "127.0.0.1:8787".parse().unwrap());
                assert_eq!(
                    options.gateway_listen,
                    Some("127.0.0.1:8788".parse().unwrap())
                );
                assert_eq!(options.listener_tls_files.public.is_some(), public_tls);
                assert_eq!(options.listener_tls_files.gateway.is_some(), gateway_tls);
                if let Some(files) = options.listener_tls_files.public {
                    assert_eq!(files.cert_chain, PathBuf::from("public.pem"));
                    assert_eq!(files.private_key, PathBuf::from("public.key"));
                }
                if let Some(files) = options.listener_tls_files.gateway {
                    assert_eq!(files.cert_chain, PathBuf::from("gateway.pem"));
                    assert_eq!(files.private_key, PathBuf::from("gateway.key"));
                }
            }
        }
    }

    #[test]
    fn help_exits_zero_and_argument_errors_exit_two() {
        assert_eq!(run(&["--help"]), 0);
        assert_eq!(run(&["no-such-command"]), 2);
        assert_eq!(run(&["serve", "--listen", "not-an-address"]), 2);
    }

    #[test]
    fn config_validate_exits_zero_for_valid_and_three_for_invalid_config() {
        let directory = tempfile::tempdir().unwrap();
        let valid = write_config(directory.path(), &minimal_config(directory.path()));
        assert_eq!(
            run(&["--config", valid.to_str().unwrap(), "config", "validate"]),
            0
        );
        let invalid = write_config(directory.path(), "[identity]\nmode = \"anonymous\"\n");
        assert_eq!(
            run(&["--config", invalid.to_str().unwrap(), "config", "validate"]),
            3
        );
        let without_spool = write_config(directory.path(), MINIMAL_CONFIG_WITHOUT_LIMITS);
        assert_eq!(
            run(&[
                "--config",
                without_spool.to_str().unwrap(),
                "config",
                "validate"
            ]),
            3
        );
        let missing = directory.path().join("missing.toml");
        assert_eq!(
            run(&["--config", missing.to_str().unwrap(), "config", "validate"]),
            3
        );
    }

    #[test]
    fn audit_verify_exits_two_without_queryable_audit_and_three_for_invalid_config() {
        let directory = tempfile::tempdir().unwrap();
        let disabled = write_config(directory.path(), &minimal_config(directory.path()));
        assert_eq!(
            run(&["--config", disabled.to_str().unwrap(), "audit", "verify"]),
            2
        );
        let invalid = write_config(directory.path(), "not toml =");
        assert_eq!(
            run(&["--config", invalid.to_str().unwrap(), "audit", "verify"]),
            3
        );
    }

    #[test]
    fn audit_postgresql_commands_use_the_audit_identity_and_separate_roles() {
        use agent_access_core::postgresql::test_support::{Database, test_client};
        use uuid::Uuid;

        let directory = tempfile::tempdir().unwrap();
        let config = write_config(directory.path(), &minimal_config(directory.path()));
        let run_audit = |name| run(&["--config", config.to_str().unwrap(), "audit", name]);
        for command in ["init", "migrate", "prune"] {
            assert_eq!(run_audit(command), EXIT_USAGE);
        }
        let db = Database::new_blocking();
        let endpoint = db.config();
        let write = |role: &str, id: Option<Uuid>| {
            let id = id
                .map(|id| format!("store_id = \"{id}\""))
                .unwrap_or_default();
            let raw = format!(
                r#"{base}
[audit]
type = "postgresql"
{id}

[audit.postgresql]
host = {host:?}
port = {port}
database = {database:?}
user = {role:?}
ca_file = {ca:?}
password_file = {password:?}
"#,
                base = minimal_config(directory.path()),
                host = endpoint.host,
                port = endpoint.port,
                database = endpoint.database,
                ca = endpoint.ca_file.as_ref().unwrap(),
                password = endpoint.password_file.as_ref().unwrap(),
            );
            write_config(directory.path(), &raw);
        };
        let id = Uuid::new_v4();
        write("broker", None);
        assert_eq!(run_audit("init"), EXIT_CONFIG);
        write("broker", Some(id));
        assert_eq!(run_audit("init"), EXIT_SUCCESS);
        assert_eq!(run_audit("init"), EXIT_FAILURE);
        assert_eq!(run_audit("migrate"), EXIT_SUCCESS);
        assert_eq!(run_audit("verify"), EXIT_SUCCESS);
        assert_eq!(run_audit("prune"), EXIT_FAILURE);
        write("broker", Some(Uuid::new_v4()));
        assert_eq!(run_audit("verify"), EXIT_FAILURE);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let client = runtime.block_on(test_client(endpoint));
        runtime
            .block_on(client.batch_execute(
                "GRANT USAGE ON SCHEMA broker_audit TO broker_service;
                 GRANT SELECT ON ALL TABLES IN SCHEMA broker_audit TO broker_service;
                 GRANT INSERT ON broker_audit.events TO broker_service",
            ))
            .unwrap();
        write("broker_service", Some(id));
        assert_eq!(run_audit("verify"), EXIT_SUCCESS);
        assert_eq!(run_audit("migrate"), EXIT_FAILURE);
        assert_eq!(run_audit("prune"), EXIT_FAILURE);
        runtime
            .block_on(client.batch_execute(
                "REVOKE INSERT ON broker_audit.events FROM broker_service;
                 GRANT DELETE ON broker_audit.events TO broker_service",
            ))
            .unwrap();
        assert_eq!(run_audit("prune"), EXIT_SUCCESS);
        assert!(!directory.path().join("spool").exists());
    }

    #[test]
    fn composition_errors_exit_three() {
        let error = BrokerComposition::builder()
            .native(&agent_access_fake::FAKE_BACKEND)
            .native(&agent_access_fake::FAKE_BACKEND)
            .build()
            .unwrap_err();
        assert_eq!(BrokerExit::from(error).code(), 3);
    }

    #[test]
    fn configuration_errors_exit_three_and_other_failures_exit_one() {
        use anyhow::Context as _;
        let invalid = || ConfigError::Invalid {
            errors: vec!["identity.mode is invalid".into()],
        };
        assert_eq!(BrokerExit::failed(invalid().into()).code(), 3);
        let wrapped = anyhow::Error::new(RuntimeError::Config(invalid())).context("details");
        assert_eq!(BrokerExit::failed(wrapped).code(), 3);
        let host = anyhow::Error::new(HostConfigError::Config(invalid()));
        assert_eq!(BrokerExit::failed(host).code(), 3);
        let secret = HostConfigError::MissingEnv {
            label: "credentials.service.fake".into(),
            name: "MISSING".into(),
        };
        assert_eq!(BrokerExit::failed(secret.into()).code(), 1);
        let nested = Err::<(), _>(invalid())
            .context("startup")
            .context("serve")
            .unwrap_err();
        assert_eq!(BrokerExit::failed(nested).code(), 3);
        let store = RuntimeError::ManagedStore {
            message: "unavailable".into(),
        };
        assert_eq!(BrokerExit::failed(store.into()).code(), 1);
        assert_eq!(
            BrokerExit::failed(anyhow::anyhow!("address in use")).code(),
            1
        );
    }

    #[test]
    fn an_invalid_identity_is_rejected_at_construction_and_exits_three() {
        static UNKNOWN: [crate::ModuleProvenance; 1] = [crate::ModuleProvenance::new(
            "acme-provider",
            "1.0.0",
            crate::SourceRevision::declared("0123456789abcdef0123456789abcdef01234567"),
        )];
        let error = BrokerApplication::new(
            BrokerComposition::from_registry(backend_registry()),
            IDENTITY.with_module_provenance(&UNKNOWN),
        )
        .unwrap_err();
        assert_eq!(error.to_string(), "broker assembly identity is invalid");
        assert_eq!(
            error.problems(),
            [
                "module provenance names \"acme-provider\" \"1.0.0\", which is not a registered module package"
            ]
        );
        assert_eq!(BrokerExit::from(error.clone()).code(), 3);
        assert_eq!(BrokerExit::failed(error.into()).code(), 3);
    }

    #[test]
    fn the_application_serves_the_identity_it_was_built_with() {
        let status = serde_json::to_value(application().status()).unwrap();
        assert_eq!(status["assembly"]["name"], "example-broker");
        assert_eq!(status["assembly"]["version"], "1.2.3");
        assert_eq!(
            status["catalogVersion"],
            agent_access_core::API_CATALOG_VERSION
        );
        assert_eq!(
            status["sendSchemaVersion"],
            agent_access_core::SEND_SCHEMA_VERSION
        );
    }
}

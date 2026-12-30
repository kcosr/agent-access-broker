//! Local MCP adapter. The SDK owns the wire protocol; the broker owns authorization.

mod discovery;
pub(crate) mod stdio;
pub(crate) mod tools;
mod transport;

use std::path::PathBuf;

use agent_access_core::mcp::{McpView, OutputSchemas};
use anyhow::{Context, Result};
use rmcp::{
    ErrorData, RoleServer, ServerHandler, ServiceExt,
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation,
        ListToolsResult, PaginatedRequestParams, ServerCapabilities, ServerConfig,
    },
    service::{QuitReason, RequestContext},
};
use serde_json::json;

const CONFIG_ERROR: &str = "Cannot resolve broker configuration or identity. Check agent-access config syntax, broker URL/TLS settings, and token sources. Use HTTPS when sending identity tokens to a non-local broker.";
const TRANSPORT_ERROR: &str = "Broker transport was rejected. Use a valid HTTPS broker URL and TLS configuration. Non-local HTTP with an identity token requires --allow-insecure-broker-http for development and is never allowed when AGENT_ACCESS_ENVIRONMENT=production.";

struct BrokerMcp {
    cli: crate::Cli,
    config: PathBuf,
    view: McpView,
    /// Selected at launch and fixed for the process lifetime, including
    /// across configuration and token rotation.
    output_schemas: OutputSchemas,
    include_text_copy: bool,
}

fn config_error(error: anyhow::Error) -> anyhow::Error {
    anyhow::anyhow!(
        error
            .downcast_ref::<agent_access_core::ConfigError>()
            .and_then(crate::retired_cli_default_message)
            .unwrap_or(CONFIG_ERROR)
    )
}

impl BrokerMcp {
    fn new(
        cli: crate::Cli,
        config: PathBuf,
        view: McpView,
        output_schemas: Option<OutputSchemas>,
        include_text_copy: Option<bool>,
    ) -> Result<Self> {
        let defaults = crate::load_config_or_default(&config, cli.config.is_some())
            .map_err(config_error)?
            .mcp;
        let server = Self {
            cli,
            config,
            view,
            output_schemas: output_schemas.unwrap_or(defaults.output_schemas),
            include_text_copy: include_text_copy.unwrap_or(defaults.include_text_copy),
        };
        server.settings()?;
        Ok(server)
    }

    fn settings(&self) -> Result<crate::ResolvedCliSettings> {
        // Resolve for every request: token files and config may rotate while the
        // client keeps this subprocess alive. Never cache an identity or grants.
        let settings =
            crate::resolve_cli_settings(&self.cli, &self.config).map_err(config_error)?;
        validate_broker_transport(&settings)?;
        Ok(settings)
    }
}

/// `--output-schemas`: exactly `on` or `off`, with a required value.
pub(crate) fn output_schemas_parser() -> impl clap::builder::TypedValueParser<Value = OutputSchemas>
{
    use clap::builder::TypedValueParser as _;
    clap::builder::PossibleValuesParser::new(["on", "off"])
        .map(|value| OutputSchemas::parse(&value).expect("possible value"))
}

pub(crate) fn parse_service(value: &str) -> Result<String, String> {
    if agent_access_provider::is_service_name(value) {
        Ok(value.to_owned())
    } else {
        Err("service must be one canonical service ID".into())
    }
}

fn validate_broker_transport(settings: &crate::ResolvedCliSettings) -> Result<()> {
    // Keep the CLI's transport policy, but expose a fixed actionable diagnostic:
    // neither an invalid URL nor any error chain may leak credential material.
    crate::validate_transport(settings).map_err(|_| anyhow::anyhow!(TRANSPORT_ERROR))
}

impl ServerHandler for BrokerMcp {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new(
                self.view.service().unwrap_or("agent-access").to_owned(),
                env!("CARGO_PKG_VERSION"),
            ))
            .with_instructions(format!(
                "For provider actions, put action fields in inputs (or supply requestFile instead), with supported options beside it; discovery helpers take their declared top-level arguments.\nUse your client's tool list or search to find its available capabilities and call each by its exact exposed name. Use canonical service/action IDs from discovery for action details.\n{}\nThe Broker rechecks current grants and credentials on every call. Local paths refer to the machine running this agent-access process.\nRefresh discovery after permissions or setup changes. Cancellation or connection loss does not prove rollback; inspect uncertain mutations before retrying.",
                match self.view.service() {
                    Some(service) => format!("This connection is limited to service {service}. Provider wire names retain the service's original names; discovery action IDs remain canonical."),
                    None => "This connection exposes the caller's aggregate Broker catalog.".into(),
                }
            ))
    }

    async fn list_tools(
        &self,
        request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let settings = self
            .settings()
            .map_err(|error| ErrorData::internal_error(error.to_string(), None))?;
        let cursor = request.and_then(|params| params.cursor);
        tokio::select! {
            biased;
            _ = context.ct.cancelled() => Err(ErrorData::internal_error("Request cancelled", None)),
            result = stdio::list(&settings, &self.view, self.output_schemas, cursor.as_deref()) => result,
        }
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let settings = match self.settings() {
            Ok(settings) => settings,
            Err(error) => return Ok(tool_error(error.to_string(), self.include_text_copy).into()),
        };
        let result = tokio::select! {
            biased;
            _ = context.ct.cancelled() => tool_error(
                "Request cancelled. An upstream mutation may already have completed; inspect its state before retrying.",
                self.include_text_copy,
            ),
            result = tools::call_tool(&settings, &self.view, self.output_schemas, &request.name, request.arguments.unwrap_or_default(), self.include_text_copy) => {
                match result {
                    Ok(result) => result,
                    Err(error) if error.is::<tools::UnknownToolError>() => {
                        return Err(ErrorData::invalid_params(error.to_string(), None));
                    }
                    Err(error) if error.is::<crate::output::ResponseContentFailure>() => {
                        let failure = error.downcast_ref::<crate::output::ResponseContentFailure>().expect("matched content failure");
                        tools::envelope_result(200, failure.details.clone(), true, self.include_text_copy)
                    }
                    Err(error) if error.is::<crate::output::LocalOutputFailure>() => {
                        let failure = error.downcast_ref::<crate::output::LocalOutputFailure>().expect("matched local output failure");
                        tools::envelope_result(200, failure.details.clone(), true, self.include_text_copy)
                    }
                    Err(error) => tool_error(error.to_string(), self.include_text_copy),
                }
            }
        };
        Ok(result.into())
    }
}

fn tool_error(message: impl Into<String>, include_text_copy: bool) -> CallToolResult {
    let message = message.into();
    let content = if include_text_copy {
        vec![ContentBlock::text(message.clone())]
    } else {
        Vec::new()
    };
    let mut result = CallToolResult::error(content);
    result.structured_content = Some(json!({"error":{"message":message}}));
    result
}

pub async fn serve(
    cli: crate::Cli,
    config: PathBuf,
    view: McpView,
    output_schemas: Option<OutputSchemas>,
    include_text_copy: Option<bool>,
) -> Result<()> {
    let server = crate::require_cli_input(BrokerMcp::new(
        cli,
        config,
        view,
        output_schemas,
        include_text_copy,
    ));
    // No CLI rendering or stdout logging is allowed here: stdout is exclusively
    // newline-delimited MCP JSON-RPC, including during authentication failures.
    let (input, oversized) = transport::BoundedStdioRead::new(tokio::io::stdin());
    let service = server
        .serve((input, tokio::io::stdout()))
        .await
        // SDK initialization errors may contain a client's raw message. Do not
        // echo arbitrary request bodies to stderr (they can contain secrets).
        .map_err(|_| anyhow::anyhow!("MCP stdio initialization failed"))?;
    if let QuitReason::JoinError(error) =
        service.waiting().await.context("MCP stdio task failed")?
    {
        return Err(error).context("MCP stdio service failed");
    }
    if oversized.load(std::sync::atomic::Ordering::Relaxed) {
        anyhow::bail!("MCP input frame exceeds 16 MiB; use requestFile for large action inputs");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use serde_json::json;

    pub(super) fn settings(server: &wiremock::MockServer) -> crate::ResolvedCliSettings {
        crate::ResolvedCliSettings {
            url: server.uri(),
            request_timeout_ms: 30_000,
            tls: Default::default(),
            token: Some("broker-secret".into()),
            token_from_literal_arg: false,
            identity_header: "X-Agent-Access-Identity-Token".into(),
            identity_scheme: "raw".into(),
            allow_insecure_broker_http: false,
            preferred_output_content_format: None,
        }
    }

    #[test]
    fn include_text_copy_is_an_explicit_strict_startup_boolean() {
        for (extra, expected) in [
            (vec![], None),
            (vec!["--include-text-copy=true"], Some(true)),
            (vec!["--include-text-copy=false"], Some(false)),
            (
                vec![
                    "--include-text-copy",
                    "false",
                    "--preferred-output-content-format",
                    "text",
                    "--output-schemas",
                    "on",
                ],
                Some(false),
            ),
        ] {
            let mut args = vec!["agent-access", "mcp", "serve"];
            args.extend(extra);
            let cli = crate::Cli::try_parse_from(args).unwrap();
            assert!(matches!(cli.command,
                crate::Command::Mcp { command: crate::McpCommand::Serve { include_text_copy, .. } }
                    if include_text_copy == expected));
        }
        for extra in [
            vec!["--include-text-copy"],
            vec!["--include-text-copy="],
            vec!["--include-text-copy=TRUE"],
            vec!["--include-text-copy=0"],
            vec!["--include-text-copy=yes"],
            vec!["--include-text-copy=false", "--include-text-copy=true"],
        ] {
            let mut args = vec!["agent-access", "mcp", "serve"];
            args.extend(extra);
            assert!(crate::Cli::try_parse_from(args).is_err());
        }
    }

    #[test]
    fn local_tool_errors_preserve_the_complete_message_without_a_text_copy() {
        let message = "Request cancelled. A mutation may already have completed.";
        for include_text_copy in [true, false] {
            let result = serde_json::to_value(tool_error(message, include_text_copy)).unwrap();
            assert_eq!(result["isError"], true);
            assert_eq!(
                result["structuredContent"],
                json!({"error":{"message":message}})
            );
            for definition in agent_access_core::mcp::helper_definitions(
                agent_access_core::mcp::ProjectionMode::Stdio,
                OutputSchemas::On,
            ) {
                let validator = jsonschema::validator_for(&definition["outputSchema"]).unwrap();
                assert!(
                    validator.is_valid(&result["structuredContent"]),
                    "{}: {result}",
                    definition["name"]
                );
            }
            assert_eq!(
                result["content"],
                if include_text_copy {
                    json!([{"type":"text","text":message}])
                } else {
                    json!([])
                }
            );
        }
    }

    #[tokio::test]
    async fn cancelled_handler_preserves_structured_warning_without_text_copy() {
        let config = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(config.path(), "[identity]\ndisabled=true\n").unwrap();
        let server = BrokerMcp {
            cli: crate::Cli::try_parse_from([
                "agent-access",
                "--url",
                "http://127.0.0.1:9",
                "mcp",
                "serve",
                "--include-text-copy=false",
            ])
            .unwrap(),
            config: config.path().to_path_buf(),
            view: McpView::Aggregate,
            output_schemas: OutputSchemas::On,
            include_text_copy: false,
        };
        // rmcp suppresses wire replies after notifications/cancelled. Call the
        // actual handler with its cancelled request context to inspect the
        // result it constructs before the SDK discards it.
        let (transport, _remote) = tokio::io::duplex(4096);
        let running = rmcp::service::serve_directly(server, transport, None);
        let context = RequestContext::new(
            rmcp::model::NumberOrString::Number(1),
            running.peer().clone(),
        );
        context.ct.cancel();
        let result = running
            .service()
            .call_tool(CallToolRequestParams::new("services_list"), context)
            .await
            .unwrap();
        let CallToolResponse::Complete(result) = result else {
            panic!("cancelled handler must return a complete tool result");
        };
        let result = serde_json::to_value(result).unwrap();
        assert_eq!(result["content"], json!([]));
        assert_eq!(result["isError"], true);
        assert_eq!(
            result["structuredContent"],
            json!({
                "error":{"message":"Request cancelled. An upstream mutation may already have completed; inspect its state before retrying."}
            })
        );
        let definition = agent_access_core::mcp::helper_definitions(
            agent_access_core::mcp::ProjectionMode::Stdio,
            OutputSchemas::On,
        )
        .into_iter()
        .find(|tool| tool["name"] == "services_list")
        .unwrap();
        assert!(
            jsonschema::validator_for(&definition["outputSchema"])
                .unwrap()
                .is_valid(&result["structuredContent"])
        );
        running.cancel().await.unwrap();
    }

    #[test]
    fn instructions_put_the_calling_rule_first_in_every_view() {
        for service in [None, Some("synthetic-service")] {
            let server = BrokerMcp {
                cli: crate::Cli::try_parse_from(["agent-access", "mcp", "serve"]).unwrap(),
                config: PathBuf::from("unused-initialize-config"),
                view: service.map_or(McpView::Aggregate, |service| {
                    McpView::Service(service.into())
                }),
                output_schemas: OutputSchemas::Off,
                include_text_copy: true,
            };
            let info = server.get_info();
            let instructions = info.instructions.unwrap();
            assert_eq!(
                instructions.lines().next(),
                Some(
                    "For provider actions, put action fields in inputs (or supply requestFile instead), with supported options beside it; discovery helpers take their declared top-level arguments."
                )
            );
            assert!(instructions.contains("call each by its exact exposed name"));
            assert!(instructions.contains("canonical service/action IDs"));
            if let Some(service) = service {
                assert!(instructions.contains(&format!("limited to service {service}")));
                assert_eq!(info.server_info.name, service);
            } else {
                assert!(instructions.contains("aggregate Broker catalog"));
                assert_eq!(info.server_info.name, "agent-access");
            }
        }
    }

    #[test]
    fn one_canonical_service_is_optional_and_immutable_in_cli_syntax() {
        for service in ["fake", "jira-team", "team_2"] {
            let cli =
                crate::Cli::try_parse_from(["agent-access", "mcp", "serve", "--service", service])
                    .unwrap();
            assert!(
                matches!(cli.command, crate::Command::Mcp { command: crate::McpCommand::Serve { service: Some(selected), .. } } if selected == service)
            );
        }
        for service in [
            "",
            "*",
            "fake,jira",
            "Fake",
            "fake/other",
            "fake%2Fother",
            "service.with.dots",
            &"a".repeat(64),
        ] {
            assert!(
                crate::Cli::try_parse_from(["agent-access", "mcp", "serve", "--service", service])
                    .is_err()
            );
        }
        assert!(
            crate::Cli::try_parse_from([
                "agent-access",
                "mcp",
                "serve",
                "--service",
                "fake",
                "--service",
                "jira"
            ])
            .is_err()
        );
        let cli = crate::Cli::try_parse_from(["agent-access", "mcp", "serve"]).unwrap();
        assert!(matches!(
            cli.command,
            crate::Command::Mcp {
                command: crate::McpCommand::Serve { service: None, .. }
            }
        ));
    }

    #[test]
    fn output_schema_selection_is_explicit_off_by_default_and_fixed_in_cli_syntax() {
        let selected = |arguments: &[&str]| {
            let mut command = vec!["agent-access", "mcp", "serve"];
            command.extend_from_slice(arguments);
            match crate::Cli::try_parse_from(command).map(|cli| cli.command) {
                Ok(crate::Command::Mcp {
                    command: crate::McpCommand::Serve { output_schemas, .. },
                }) => Some(output_schemas),
                Ok(_) => unreachable!("mcp serve parses as itself"),
                Err(_) => None,
            }
        };
        assert_eq!(selected(&[]), Some(None));
        assert_eq!(
            selected(&["--output-schemas", "on"]),
            Some(Some(OutputSchemas::On))
        );
        assert_eq!(
            selected(&["--output-schemas=off"]),
            Some(Some(OutputSchemas::Off))
        );
        assert_eq!(
            selected(&["--service", "fake", "--output-schemas", "on"]),
            Some(Some(OutputSchemas::On))
        );
        for invalid in [
            &["--output-schemas"][..],
            &["--output-schemas", ""],
            &["--output-schemas", "ON"],
            &["--output-schemas", "true"],
            &["--output-schemas", "auto"],
            &["--output-schemas", "on", "--output-schemas", "off"],
        ] {
            assert_eq!(selected(invalid), None, "{invalid:?}");
        }
        let help = crate::Cli::try_parse_from(["agent-access", "mcp", "serve", "--help"])
            .unwrap_err()
            .to_string();
        assert!(help.contains("--output-schemas <MODE>"), "{help}");
        assert!(help.contains("client [mcp].output_schemas"), "{help}");
        assert!(help.contains("[possible values: on, off]"), "{help}");
    }

    #[test]
    fn invalid_configuration_does_not_echo_secret_source_text() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), "private-secret-marker = [ invalid TOML").unwrap();
        let cli = crate::Cli::try_parse_from([
            "agent-access",
            "--config",
            file.path().to_str().unwrap(),
            "mcp",
            "serve",
        ])
        .unwrap();
        let server = BrokerMcp {
            cli,
            config: file.path().to_path_buf(),
            view: McpView::Aggregate,
            output_schemas: OutputSchemas::Off,
            include_text_copy: true,
        };
        let error = server.settings().unwrap_err();
        assert_eq!(format!("{error:#}"), CONFIG_ERROR);
    }

    #[test]
    fn rejected_transport_explains_https_and_development_override_without_secrets() {
        let settings = crate::ResolvedCliSettings {
            url: "http://broker.example.test".into(),
            request_timeout_ms: 30_000,
            tls: Default::default(),
            token: Some("private-token-marker".into()),
            token_from_literal_arg: false,
            identity_header: "X-Agent-Access-Identity-Token".into(),
            identity_scheme: "raw".into(),
            allow_insecure_broker_http: false,
            preferred_output_content_format: None,
        };
        // Rejected regardless of the ambient production setting; no process
        // environment mutation is needed to exercise the transport policy.
        let error = validate_broker_transport(&settings).unwrap_err();
        let message = format!("{error:#}");
        assert_eq!(message, TRANSPORT_ERROR);
        assert!(message.contains("HTTPS"));
        assert!(message.contains("--allow-insecure-broker-http"));
        assert!(message.contains("AGENT_ACCESS_ENVIRONMENT=production"));
        assert!(!message.contains("private-token-marker"));
        assert!(!message.contains("broker.example.test"));
    }
    #[test]
    fn mcp_defaults_resolve_flags_over_toml_and_pin_until_restart() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("client.toml");
        for configured in [
            None,
            Some((OutputSchemas::Off, true)),
            Some((OutputSchemas::On, false)),
        ] {
            let source = match configured {
                None => "[identity]\ndisabled=true\n".to_string(),
                Some((schemas, copy)) => format!(
                    "[identity]\ndisabled=true\n[mcp]\noutput_schemas={:?}\ninclude_text_copy={copy}\n",
                    schemas.as_str()
                ),
            };
            for schema_flag in [None, Some(OutputSchemas::Off), Some(OutputSchemas::On)] {
                for copy_flag in [None, Some(true), Some(false)] {
                    std::fs::write(&path, &source).unwrap();
                    let cli = crate::Cli::try_parse_from([
                        "agent-access",
                        "--config",
                        path.to_str().unwrap(),
                        "mcp",
                        "serve",
                    ])
                    .unwrap();
                    let server = BrokerMcp::new(
                        cli,
                        path.clone(),
                        McpView::Aggregate,
                        schema_flag,
                        copy_flag,
                    )
                    .unwrap();
                    let (schemas, copy) = configured.unwrap_or((OutputSchemas::Off, true));
                    let expected = (schema_flag.unwrap_or(schemas), copy_flag.unwrap_or(copy));
                    assert_eq!((server.output_schemas, server.include_text_copy), expected);
                    std::fs::write(&path, "[identity]\ndisabled=true\n[mcp]\noutput_schemas=\"on\"\ninclude_text_copy=false\n").unwrap();
                    server.settings().unwrap();
                    assert_eq!((server.output_schemas, server.include_text_copy), expected);
                    std::fs::write(
                        &path,
                        "[mcp]\ninclude_text_copy=\"private-invalid-value\"\n",
                    )
                    .unwrap();
                    assert_eq!(server.settings().unwrap_err().to_string(), CONFIG_ERROR);
                    assert_eq!((server.output_schemas, server.include_text_copy), expected);
                }
            }
        }
    }

    #[test]
    fn content_preferences_reload_and_process_override_stays_authoritative() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("client.toml");
        let source = |format: &str| {
            format!(
                "[identity]\ndisabled=true\n[defaults]\npreferred_output_content_format={format:?}\n"
            )
        };
        std::fs::write(&path, source("text")).unwrap();
        let make = |extra: &[&str]| {
            let mut args = vec![
                "agent-access",
                "--config",
                path.to_str().unwrap(),
                "mcp",
                "serve",
            ];
            args.extend_from_slice(extra);
            BrokerMcp {
                cli: crate::Cli::try_parse_from(args).unwrap(),
                config: path.clone(),
                view: McpView::Aggregate,
                output_schemas: OutputSchemas::Off,
                include_text_copy: true,
            }
        };
        let ambient = make(&[]);
        let pinned = make(&["--preferred-output-content-format", "storage"]);
        use agent_access_provider::presentation::OutputContentFormat;
        assert_eq!(
            ambient.settings().unwrap().preferred_output_content_format,
            Some(OutputContentFormat::Text)
        );
        std::fs::write(&path, source("adf")).unwrap();
        assert_eq!(
            ambient.settings().unwrap().preferred_output_content_format,
            Some(OutputContentFormat::Adf)
        );
        assert_eq!(
            pinned.settings().unwrap().preferred_output_content_format,
            Some(OutputContentFormat::Storage)
        );
        std::fs::write(&path, "[defaults]\nread_content_format=\"native\"").unwrap();
        let retired = ambient.settings().unwrap_err().to_string();
        assert!(retired.contains("[defaults].read_content_format"));
        assert!(retired.contains("[defaults].preferred_output_content_format"));
        // An invalid live configuration does not destroy the process or its override.
        std::fs::write(&path, source("markdown")).unwrap();
        assert_eq!(
            ambient.settings().unwrap().preferred_output_content_format,
            Some(OutputContentFormat::Markdown)
        );
        assert_eq!(
            pinned.settings().unwrap().preferred_output_content_format,
            Some(OutputContentFormat::Storage)
        );
    }
}

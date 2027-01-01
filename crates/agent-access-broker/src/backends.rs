//! The modules this broker distribution links.
use agent_access_atlassian::ATLASSIAN_OAUTH_DIALECT;
use agent_access_broker_host::ImportedAdapterRegistration;
use agent_access_broker_host::{BrokerComposition, CompositionError};
use agent_access_cloudbees_ci::CLOUDBEES_CI_BACKEND;
use agent_access_confluence::CONFLUENCE_BACKEND;
use agent_access_fake::{FAKE_BACKEND, OAUTH_STUB_BACKEND, STUB_OAUTH_DIALECT};
use agent_access_gitlab::{GITLAB_BACKEND, GITLAB_OAUTH_DIALECT};
use agent_access_gmail::{GMAIL_BACKEND, GOOGLE_OAUTH_DIALECT};
use agent_access_jira::JIRA_BACKEND;
use agent_access_provider::{BackendRegistration, OAuthDialectRegistration};
use agent_access_sonarqube::SONARQUBE_BACKEND;
use agent_access_teams::TEAMS_BACKEND;

/// Native providers, in resource-type listing order. The development
/// `oauth_stub` records backend comes last, so its resource type keeps the
/// bundled listing order.
static NATIVES: [&BackendRegistration; 9] = [
    &JIRA_BACKEND,
    &CONFLUENCE_BACKEND,
    &GITLAB_BACKEND,
    &CLOUDBEES_CI_BACKEND,
    &FAKE_BACKEND,
    &GMAIL_BACKEND,
    &TEAMS_BACKEND,
    &SONARQUBE_BACKEND,
    &OAUTH_STUB_BACKEND,
];
/// OAuth dialects selected on their own. The MCP import selection
/// contributes its `mcp_oauth` companion, so it is not listed here.
static OAUTH_DIALECTS: [&OAuthDialectRegistration; 4] = [
    &GOOGLE_OAUTH_DIALECT,
    &GITLAB_OAUTH_DIALECT,
    &ATLASSIAN_OAUTH_DIALECT,
    &STUB_OAUTH_DIALECT,
];

/// Shipped import adapters, selected through their registrations.
fn import_adapters() -> [ImportedAdapterRegistration; 4] {
    [
        agent_access_mcp_upstream::registration(),
        agent_access_openapi_upstream::registration(),
        agent_access_openapi_gateway_import::registration(),
        agent_access_command_import::registration(),
    ]
}

/// Every module this broker can configure. The development fixtures
/// (`fake`, `oauth_stub` and the `stub` dialect) are selected but stay
/// unusable unless a non-production deployment enables fake services.
pub fn composition() -> Result<BrokerComposition, CompositionError> {
    let mut builder = BrokerComposition::builder();
    for native in NATIVES {
        builder = builder.native(native);
    }
    for dialect in OAUTH_DIALECTS {
        builder = builder.oauth(dialect);
    }
    for adapter in import_adapters() {
        builder = builder.import_adapter(adapter);
    }
    builder
        .gateway(&agent_access_git_http::GIT_HTTP_GATEWAY)
        .gateway(agent_access_openapi_gateway::registration())
        .build()
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_access_broker_host::BrokerApplication;
    use agent_access_core::McpConfig;
    use agent_access_core::mcp::{
        McpView, OutputSchemas, ProjectionMode, ToolRegistry, action_eligible,
        evaluate_scoped_mcp_readiness,
    };
    use std::collections::BTreeSet;

    #[test]
    fn the_composition_selects_every_linked_module() {
        let composition = composition().unwrap();
        assert_eq!(
            composition.native_kinds().collect::<Vec<_>>(),
            [
                "jira",
                "confluence",
                "gitlab",
                "cloudbees_ci",
                "fake",
                "gmail",
                "teams",
                "sonarqube",
                "oauth_stub"
            ]
        );
        assert_eq!(
            composition.gateway_kinds().collect::<Vec<_>>(),
            ["git_http", "openapi_gateway"]
        );
        assert!(composition.oauth_dialect_ids().any(|id| id == "google"));
        assert!(composition.oauth_dialect_ids().any(|id| id == "gitlab"));
        assert!(composition.oauth_dialect_ids().any(|id| id == "atlassian"));
        assert!(composition.oauth_dialect_ids().any(|id| id == "mcp_oauth"));
        assert!(composition.oauth_dialect_ids().any(|id| id == "stub"));
        assert_eq!(
            composition.import_kinds().collect::<Vec<_>>(),
            ["mcp_http", "openapi_http", "openapi_gateway", "command"]
        );
        assert_eq!(
            composition
                .resource_types()
                .ids()
                .last()
                .map(|id| id.as_str()),
            Some("oauth_collection")
        );
    }

    #[test]
    fn registrations_name_their_declaring_packages() {
        // The build status inventories each registered role under the
        // package its registration names, including the MCP selection's
        // companion dialect.
        let application =
            BrokerApplication::new(composition().unwrap(), crate::build_identity()).unwrap();
        let status = serde_json::to_value(application.status()).unwrap();
        let packages = status["modules"]
            .as_array()
            .unwrap()
            .iter()
            .map(|module| {
                assert_eq!(module["version"], env!("CARGO_PKG_VERSION"), "{module}");
                let roles = module["roles"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|role| {
                        format!(
                            "{} {}",
                            role["role"].as_str().unwrap(),
                            role["id"].as_str().unwrap()
                        )
                    })
                    .collect::<Vec<_>>();
                format!(
                    "{}: {}",
                    module["crate"].as_str().unwrap(),
                    roles.join(", ")
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(
            packages,
            [
                "agent-access-atlassian: oauth atlassian",
                "agent-access-cloudbees-ci: native cloudbees_ci",
                "agent-access-command-import: import command",
                "agent-access-confluence: native confluence",
                "agent-access-fake: native fake, native oauth_stub, oauth stub",
                "agent-access-git-http: gateway git_http",
                "agent-access-gitlab: native gitlab, oauth gitlab",
                "agent-access-gmail: native gmail, oauth google",
                "agent-access-jira: native jira",
                "agent-access-mcp-upstream: oauth mcp_oauth, import mcp_http",
                "agent-access-openapi-gateway: gateway openapi_gateway",
                "agent-access-openapi-gateway-import: import openapi_gateway",
                "agent-access-openapi-upstream: import openapi_http",
                "agent-access-sonarqube: native sonarqube",
                "agent-access-teams: native teams",
            ]
        );
    }

    #[test]
    fn every_compiled_builtin_has_readable_aggregate_and_ready_scoped_mcp_names() {
        // Exercise the actual registered configuration parsers and descriptors.
        // Parsing and projection do not resolve credentials or contact providers.
        let raw = format!(
            "{}\n[providers.gmail]\n[providers.teams]\nallowed_upstream_hosts = []\n[providers.cloudbees_ci]\ncontrollers = {{}}\n[providers.fake]\n[providers.sonarqube]\nbase_url = \"https://sonar.example.test/sonarqube\"\nallowed_upstream_hosts = [\"https://sonar.example.test/sonarqube/api/**\"]\n[providers.oauth_stub]\nbase_url = \"http://127.0.0.1:8099\"\n",
            include_str!("../../../agent-access-broker.sample.toml")
                .replace("[deployment]", "[deployment]\nenable_fake_service = true")
        );
        let descriptors = composition()
            .unwrap()
            .configured_service_descriptors(&raw)
            .unwrap();
        // The sample keeps the default MCP catalog budget.
        let max_catalog_bytes = McpConfig::default().max_catalog_bytes;
        let mut tested = BTreeSet::new();
        let mut combined = agent_access_core::empty_catalog(serde_json::json!({}));
        for descriptor in descriptors {
            descriptor.validate_builtin_mcp_names().unwrap();
            let readiness = evaluate_scoped_mcp_readiness(&descriptor, max_catalog_bytes);
            assert!(readiness.ready, "{}: {readiness:?}", descriptor.service);
            let mut catalog = agent_access_core::empty_catalog(serde_json::json!({}));
            let service = agent_access_core::api_service_spec(&descriptor, true).unwrap();
            assert!(service.actions.iter().all(|action| action.scoped_mcp_name.as_deref() == Some(action.action.as_str())));
            catalog.services.push(service);
            for mode in [ProjectionMode::Http, ProjectionMode::Stdio] {
                for output_schemas in [OutputSchemas::On, OutputSchemas::Off] {
                    ToolRegistry::build(
                        &catalog,
                        &McpView::Service(descriptor.service.clone()),
                        mode,
                        output_schemas,
                        max_catalog_bytes,
                    )
                    .unwrap();
                }
            }
            combined.services.extend(catalog.services);
            tested.insert(descriptor.service);
        }
        for mode in [ProjectionMode::Http, ProjectionMode::Stdio] {
            let registry = ToolRegistry::build(
                &combined,
                &McpView::Aggregate,
                mode,
                OutputSchemas::On,
                max_catalog_bytes,
            )
            .unwrap();
            // Without advertisement, the same tools carry no output schema.
            let schema_free = ToolRegistry::build(
                &combined,
                &McpView::Aggregate,
                mode,
                OutputSchemas::Off,
                max_catalog_bytes,
            )
            .unwrap()
            .definitions();
            assert!(
                schema_free
                    .iter()
                    .all(|tool| tool.get("outputSchema").is_none())
            );
            let expected = combined
                .services
                .iter()
                .flat_map(|service| &service.actions)
                .filter(|action| action_eligible(action, mode))
                .count();
            let definitions = registry.definitions();
            let helpers = agent_access_core::mcp::helper_definitions(mode, OutputSchemas::Off);
            assert_eq!(definitions.len(), expected + helpers.len(), "{mode:?}");
            assert!(
                definitions
                    .iter()
                    .any(|tool| tool["name"] == "broker_whoami")
            );
            assert_eq!(
                schema_free
                    .iter()
                    .map(|tool| &tool["name"])
                    .collect::<Vec<_>>(),
                definitions
                    .iter()
                    .map(|tool| &tool["name"])
                    .collect::<Vec<_>>()
            );
            assert!(
                definitions
                    .iter()
                    .all(|tool| tool.get("outputSchema").is_some())
            );
            // Every advertised output schema is self-contained and within the
            // per-tool budget.
            for tool in &definitions {
                let Some(schema) = tool.get("outputSchema") else {
                    continue;
                };
                let encoded = serde_json::to_string(schema).unwrap();
                assert!(
                    encoded.len() <= agent_access_core::output_schema::MAX_OUTPUT_SCHEMA_BYTES,
                    "{} {mode:?}: {} bytes",
                    tool["name"],
                    encoded.len()
                );
                assert!(!encoded.contains("\"$ref\""), "{}", tool["name"]);
            }
            assert!(
                definitions
                    .iter()
                    .all(|tool| tool["name"].as_str().unwrap().len() <= 64)
            );
            assert!(
                definitions
                    .iter()
                    .any(|tool| tool["name"] == "cloudbees_ci_build_log_read")
            );
            assert!(
                definitions
                    .iter()
                    .any(|tool| tool["name"] == "jira_issue_view")
            );
        }
        assert_eq!(
            tested,
            [
                "jira",
                "confluence",
                "gitlab",
                "cloudbees_ci",
                "fake",
                "gmail",
                "teams",
                "sonarqube",
                "oauth_stub"
            ]
            .into_iter()
            .map(str::to_owned)
            .collect()
        );
    }
}

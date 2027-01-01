use super::*;
use agent_access_cloudbees_ci::*;
use agent_access_fake::*;
use agent_access_provider::{
    ActionDescriptor, ActionIo, BackendRegistration, GIT_REPOSITORY_RESOURCE, LookupRequirement,
    ReasonCode, ResourceType, ScopedMcpNameSource, parse_backend_config,
};
use base64::Engine as _;

pub(crate) use agent_access_provider::test_support::TEST_CERT_PEM;

/// Outbound TLS trust in only the core fixture CA
/// (`tests/fixtures/outbound-tls/ca-a.pem`).
pub(crate) fn test_outbound_tls() -> PreparedOutboundTls {
    PreparedOutboundTls::custom_from_pem(include_bytes!("../tests/fixtures/outbound-tls/ca-a.pem"))
        .expect("test CA is valid")
}

/// The backends core tests configure, in the broker binary's order: the
/// development records backend comes last, with its `stub` OAuth dialect.
pub(crate) fn test_backend_registry() -> std::sync::Arc<BackendRegistry> {
    std::sync::Arc::new(
        BackendRegistry::new([
            &agent_access_jira::JIRA_BACKEND,
            &agent_access_confluence::CONFLUENCE_BACKEND,
            &agent_access_gitlab::GITLAB_BACKEND,
            &CLOUDBEES_CI_BACKEND,
            &FAKE_BACKEND,
            &OAUTH_STUB_BACKEND,
        ])
        .expect("core backends register consistently")
        .with_oauth_dialects([&STUB_OAUTH_DIALECT])
        .expect("core OAuth dialects register consistently")
        .with_gateways([&agent_access_git_http::GIT_HTTP_GATEWAY])
        .expect("core gateway modules register consistently"),
    )
}

pub(crate) fn test_resource_types() -> ResourceTypeRegistry {
    test_backend_registry().resource_types().clone()
}

/// Parses a broker configuration with every core backend registered.
pub(crate) fn parse_test_config(raw: &str) -> Result<BrokerConfig, ConfigError> {
    parse_broker_config_raw("test.toml", raw, &test_backend_registry())
}

fn select_resources(
    config: &mut BrokerConfig,
    resource_type: ResourceType,
    selectors: &[ResourceSelector],
) -> ResourceSelection {
    let contexts = config
        .execution_context
        .as_ref()
        .map(|c| c.allowed_values.clone())
        .unwrap_or_else(|| vec!["default".to_string()]);
    let mut resource_ids = Vec::new();
    for selector in selectors {
        let id = if let Some(existing) = config
            .policy
            .resources
            .iter_mut()
            .find(|r| r.resource_type == resource_type && r.selector == *selector)
        {
            existing.allowed_execution_contexts = contexts.clone();
            existing.id.clone()
        } else {
            let id = format!("test-resource-{}", config.policy.resources.len());
            config.policy.resources.push(ResourceDefinition {
                id: id.clone(),
                display_name: None,
                browser_url: None,
                resource_type: resource_type.clone(),
                selector: selector.clone(),
                allowed_execution_contexts: contexts.clone(),
                enabled: true,
            });
            id
        };
        resource_ids.push(id);
    }
    ResourceSelection {
        resource_ids,
        resource_group_ids: Vec::new(),
    }
}

fn exact(value: &str) -> ResourceSelector {
    ResourceSelector::Exact {
        value: value.to_string(),
    }
}
fn namespace(value: &str) -> ResourceSelector {
    ResourceSelector::Namespace {
        value: value.to_string(),
    }
}

#[test]
fn configured_execution_context_registry_is_validated_and_preserves_order() {
    let absent = ConfiguredExecutionContexts::from_config(None).unwrap();
    assert_eq!(absent.allowed_values(), &["default"]);
    assert_eq!(absent.default_context(), Some("default"));
    assert!(!absent.context_required());
    assert!(absent.contains("default"));
    assert!(!absent.contains("external"));

    let config = ExecutionContextConfig {
        allowed_values: vec!["sandbox".into(), "production".into()],
        default_context: None,
    };
    let ordered = ConfiguredExecutionContexts::from_config(Some(&config)).unwrap();
    assert_eq!(
        ordered.iter().collect::<Vec<_>>(),
        ["sandbox", "production"]
    );
    assert!(ordered.context_required());
    assert_eq!(ordered.default_context(), None);
    let mut reordered = config.clone();
    reordered.allowed_values.reverse();
    reordered.default_context = Some("production".into());
    let reordered = ConfiguredExecutionContexts::from_config(Some(&reordered)).unwrap();
    assert!(ordered.has_same_membership(&reordered));
    assert!(!ordered.has_same_membership(&absent));

    for invalid in [
        ExecutionContextConfig {
            allowed_values: vec![],
            default_context: None,
        },
        ExecutionContextConfig {
            allowed_values: vec!["UPPERCASE".into()],
            default_context: None,
        },
        ExecutionContextConfig {
            allowed_values: vec!["repeat".into(), "repeat".into()],
            default_context: None,
        },
        ExecutionContextConfig {
            allowed_values: vec!["known".into()],
            default_context: Some("missing".into()),
        },
        ExecutionContextConfig {
            allowed_values: (0..65).map(|i| format!("context-{i}")).collect(),
            default_context: None,
        },
    ] {
        assert!(ConfiguredExecutionContexts::from_config(Some(&invalid)).is_err());
    }
}

#[test]
fn home_expansion_helper_expands_only_current_user_forms() {
    let home = Path::new("home-dir");

    assert_eq!(
        expand_home_with("~", Some(home), "identity.token_file").unwrap(),
        PathBuf::from("home-dir")
    );
    assert_eq!(
        expand_home_with("~/agent-access/token", Some(home), "identity.token_file").unwrap(),
        PathBuf::from("home-dir").join("agent-access").join("token")
    );
    assert_eq!(
        expand_home_with(
            "~user/agent-access/token",
            Some(home),
            "identity.token_file"
        )
        .unwrap(),
        PathBuf::from("~user/agent-access/token")
    );
    assert_eq!(
        expand_home_with("relative/path", Some(home), "identity.token_file").unwrap(),
        PathBuf::from("relative/path")
    );
    assert_eq!(
        expand_home_with("./~/literal", Some(home), "identity.token_file").unwrap(),
        PathBuf::from("./~/literal")
    );
}

#[test]
fn home_expansion_helper_fails_when_home_is_missing() {
    let error = expand_home_with("~/token", None, "AGENT_ACCESS_TOKEN_FILE").unwrap_err();
    assert_eq!(error.label(), "AGENT_ACCESS_TOKEN_FILE");
    assert_eq!(
        error.to_string(),
        "AGENT_ACCESS_TOKEN_FILE uses '~' but the current user's home directory is unavailable"
    );

    assert_eq!(
        expand_home_with("relative/token", None, "identity.token_file").unwrap(),
        PathBuf::from("relative/token")
    );
}

#[test]
fn cli_request_timeout_defaults_and_configured_values() {
    assert_eq!(CliConfig::default().service.request_timeout_ms, 30_000);
    for source in ["", "[service]\nurl = 'http://127.0.0.1:8787'"] {
        let config: CliConfig = toml::from_str(source).unwrap();
        assert_eq!(config.service.request_timeout_ms, 30_000);
        validate_cli_config(&config).unwrap();
    }
    for timeout in [1, 45_000, 120_000] {
        let config: CliConfig =
            toml::from_str(&format!("[service]\nrequest_timeout_ms = {timeout}")).unwrap();
        assert_eq!(config.service.request_timeout_ms, timeout);
        validate_cli_config(&config).unwrap();
    }
}

#[test]
fn cli_request_timeout_rejects_zero_and_invalid_values() {
    let config: CliConfig = toml::from_str("[service]\nrequest_timeout_ms = 0").unwrap();
    assert_contains(
        &validation_errors(validate_cli_config(&config)),
        "service.request_timeout_ms must be non-zero",
    );
    for value in ["-1", "1.5", "'30s'", "18446744073709551616"] {
        assert!(
            toml::from_str::<CliConfig>(&format!("[service]\nrequest_timeout_ms = {value}"))
                .is_err(),
            "accepted {value}"
        );
    }
    assert!(toml::from_str::<CliConfig>("[service]\nrequest_timeout = 30000").is_err());
}

#[test]
fn cli_tls_config_defaults_to_verified_default_roots() {
    let config: CliConfig = toml::from_str(
        r#"
            [service]
            url = "https://broker.example"
            "#,
    )
    .unwrap();
    assert!(config.service.tls.verify_certificates);
    assert!(config.service.tls.additional_ca_cert_files.is_empty());
    assert_eq!(config.defaults.preferred_output_content_format, None);
}

#[test]
fn cli_defaults_parse_content_preferences_and_reject_retired_values() {
    for format in ["markdown", "text", "adf", "storage"] {
        let config: CliConfig = toml::from_str(&format!(
            "[defaults]\npreferred_output_content_format = {format:?}"
        ))
        .unwrap();
        assert_eq!(
            config
                .defaults
                .preferred_output_content_format
                .unwrap()
                .as_str(),
            format
        );
    }
    for format in ["native", "plain_text", "json", "html"] {
        assert!(
            toml::from_str::<CliConfig>(&format!(
                "[defaults]\npreferred_output_content_format = {format:?}"
            ))
            .is_err()
        );
    }
    for retired in ["read_content_format", "output_format"] {
        let error = toml::from_str::<CliConfig>(&format!("[defaults]\n{retired} = \"markdown\""))
            .unwrap_err()
            .to_string();
        assert!(error.contains(retired));
        assert!(error.contains("preferred_output_content_format"));
    }
}

#[test]
fn cli_tls_config_rejects_empty_certificate_paths_in_both_modes() {
    for verify_certificates in [true, false] {
        let config = CliConfig {
            service: CliServiceConfig {
                url: "https://broker.example".to_string(),
                request_timeout_ms: 30_000,
                tls: CliTlsConfig {
                    verify_certificates,
                    additional_ca_cert_files: vec!["  ".to_string()],
                },
            },
            identity: CliIdentityConfig::default(),
            defaults: CliDefaultsConfig::default(),
            mcp: CliMcpConfig::default(),
        };
        let errors = validation_errors(validate_cli_config(&config));
        assert_contains(
            &errors,
            "service.tls.additional_ca_cert_files[0] must not be empty",
        );
    }
}

#[test]
fn cli_tls_certificate_loader_ignores_missing_paths() {
    let dir = tempfile::tempdir().unwrap();
    let config = tls_config(
        true,
        &[dir.path().join("missing-ca.pem").display().to_string()],
    );

    let certificates = load_cli_tls_certificates(&config).unwrap();
    assert!(certificates.is_empty());
}

#[test]
fn cli_tls_certificate_loader_parses_valid_multi_pem_files() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bundle.pem");
    std::fs::write(&path, format!("{TEST_CERT_PEM}\n{TEST_CERT_PEM}")).unwrap();
    let config = tls_config(true, &[path.display().to_string()]);

    let certificates = load_cli_tls_certificates(&config).unwrap();
    assert_eq!(certificates.len(), 2);
}

#[test]
fn cli_tls_certificate_loader_rejects_bad_existing_paths_and_bundles() {
    let dir = tempfile::tempdir().unwrap();
    let cases = [
        (
            "empty.pem",
            "",
            "must contain at least one CERTIFICATE PEM block",
        ),
        (
            "not-pem.pem",
            "not a PEM bundle",
            "contains text outside PEM blocks",
        ),
        (
            "private-key.pem",
            "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n",
            "must contain only CERTIFICATE PEM blocks",
        ),
        (
            "malformed.pem",
            "-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----\n",
            "certificate parse failed",
        ),
        (
            "trailing-junk.pem",
            "-----BEGIN CERTIFICATE-----\nMIIBgDCCASegAwIBAgIUPHDUu9WL36yvTmFeNFZVe/qhClcwCgYIKoZIzj0EAwIw\nHTEbMBkGA1UEAwwSUnVzdGxzIFJvYnVzdCBSb290MCAXDTc1MDEwMTAwMDAwMFoY\nDzQwOTYwMTAxMDAwMDAwWjAdMRswGQYDVQQDDBJSdXN0bHMgUm9idXN0IFJvb3Qw\nWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASW/VkDFs5iGDQvH8jaXYT4jMx66jo+\n5CWKyMt4OlTDdBfKfnmQ9LYeK/PsYfJ8wVizuSlPzXi9je8SnyYejGP3o0MwQTAP\nBgNVHQ8BAf8EBQMDB4QAMB0GA1UdDgQWBBRqY/oMENJbNo7y39iL6GW3tDs0rzAP\nBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0cAMEQCIEUbrmSUjANju9nNpFop\nPAl9Wh8tBxI5IY+BPh466+aUAiA1/9+prypt6s3Doo0GDsnoFGJi1UBivUg1qdik\ncy4eNw==\n-----END CERTIFICATE-----\njunk",
            "contains text outside PEM blocks",
        ),
    ];

    for (file_name, contents, needle) in cases {
        let path = dir.path().join(file_name);
        std::fs::write(&path, contents).unwrap();
        let errors = config_error_messages(load_cli_tls_certificates(&tls_config(
            true,
            &[path.display().to_string()],
        )));
        assert_contains(&errors, needle);
    }

    let errors = config_error_messages(load_cli_tls_certificates(&tls_config(
        true,
        &[dir.path().display().to_string()],
    )));
    assert_contains(&errors, "must be a file, not a directory");
}

#[test]
fn cli_tls_certificate_loader_expands_current_user_home_only_when_verifying() {
    let home = tempfile::tempdir().unwrap();
    std::fs::write(home.path().join("broker-ca.pem"), TEST_CERT_PEM).unwrap();
    let config = tls_config(true, &["~/broker-ca.pem".to_string()]);

    let certificates = load_cli_tls_certificates_with_home(&config, Some(home.path())).unwrap();
    assert_eq!(certificates.len(), 1);

    let errors = config_error_messages(load_cli_tls_certificates_with_home(&config, None));
    assert_contains(
        &errors,
        "uses '~' but the current user's home directory is unavailable",
    );

    let verify_off = tls_config(false, &["~/invalid-ca.pem".to_string()]);
    let certificates = load_cli_tls_certificates_with_home(&verify_off, None).unwrap();
    assert!(certificates.is_empty());
}

#[test]
fn cli_config_validate_parses_existing_tls_files_only_when_verifying() {
    let dir = tempfile::tempdir().unwrap();
    let invalid = dir.path().join("invalid.pem");
    let missing = dir.path().join("missing.pem");
    std::fs::write(&invalid, "not a PEM bundle").unwrap();

    let verify_on = dir.path().join("verify-on.toml");
    std::fs::write(
        &verify_on,
        format!(
            r#"
                [service]
                url = "https://broker.example"

                [service.tls]
                verify_certificates = true
                additional_ca_cert_files = ["{}", "{}"]
                "#,
            missing.display(),
            invalid.display()
        ),
    )
    .unwrap();
    let errors = validation_errors(validate_cli_config_file(&verify_on));
    assert_contains(&errors, "contains text outside PEM blocks");

    let verify_off = dir.path().join("verify-off.toml");
    std::fs::write(
        &verify_off,
        format!(
            r#"
                [service]
                url = "https://broker.example"

                [service.tls]
                verify_certificates = false
                additional_ca_cert_files = ["{}"]
                "#,
            invalid.display()
        ),
    )
    .unwrap();
    validate_cli_config_file(&verify_off).unwrap();
}

#[test]
fn reason_codes_have_expected_statuses() {
    for code in ReasonCode::all() {
        assert!(code.http_status() >= 400);
    }
    assert_eq!(ReasonCode::VerificationMismatch.http_status(), 409);
    assert_eq!(ReasonCode::MutationVerificationFailed.http_status(), 409);
    assert_eq!(ReasonCode::WebhookDestinationDenied.http_status(), 403);
    assert_eq!(
        ReasonCode::WebhookDestinationDenied.as_str(),
        "webhook_destination_denied"
    );
    assert!(
        ReasonCode::all().contains(&ReasonCode::WebhookDestinationDenied),
        "webhook destination denial must remain in the published reason-code set"
    );
    assert_eq!(
        ReasonCode::MutationVerificationFailed.as_str(),
        "mutation_verification_failed"
    );
    assert_eq!(
        serde_json::to_value(ReasonCode::MutationVerificationFailed).unwrap(),
        serde_json::json!("mutation_verification_failed")
    );
    assert!(
        ReasonCode::all().contains(&ReasonCode::MutationVerificationFailed),
        "mutation verification failure must remain in the published reason-code set"
    );
    assert_eq!(ReasonCode::BrokerTokenPaused.http_status(), 401);
    assert_eq!(ReasonCode::BrokerTokenStateConflict.http_status(), 409);
    assert_eq!(
        ReasonCode::BrokerTokenPaused.as_str(),
        "broker_token_paused"
    );
    assert_eq!(
        ReasonCode::BrokerTokenStateConflict.as_str(),
        "broker_token_state_conflict"
    );
    assert_eq!(ReasonCode::BodyFormatUnsupported.http_status(), 415);
    assert_eq!(ReasonCode::ResponseFormatUnsupported.http_status(), 415);
    assert_eq!(
        ReasonCode::ResponseFormatUnsupported.as_str(),
        "response_format_unsupported"
    );
    assert_eq!(ReasonCode::BodySizeDenied.http_status(), 413);
    assert_eq!(ReasonCode::CursorSigningUnavailable.http_status(), 503);
    assert_eq!(ReasonCode::BodySizeDenied.as_str(), "body_size_denied");
    assert_eq!(
        serde_json::to_value(ReasonCode::BodySizeDenied).unwrap(),
        serde_json::json!("body_size_denied")
    );
    assert_eq!(ReasonCode::UpstreamConnectionFailed.http_status(), 502);
    assert_eq!(ReasonCode::UpstreamRateLimited.http_status(), 429);
    assert_eq!(
        ReasonCode::UpstreamRateLimited.as_str(),
        "upstream_rate_limited"
    );
    assert_eq!(
        serde_json::to_value(ReasonCode::UpstreamRateLimited).unwrap(),
        serde_json::json!("upstream_rate_limited")
    );
    assert!(
        ReasonCode::all().contains(&ReasonCode::UpstreamRateLimited),
        "upstream throttling must remain in the published reason-code set"
    );
    let execution_context_codes = [
        (
            ReasonCode::ExecutionContextRequired,
            "execution_context_required",
        ),
        (
            ReasonCode::ExecutionContextInvalid,
            "execution_context_invalid",
        ),
        (
            ReasonCode::ExecutionContextDenied,
            "execution_context_denied",
        ),
    ];
    for (code, encoded) in execution_context_codes {
        assert!(ReasonCode::all().contains(&code));
        assert_eq!(code.as_str(), encoded);
        assert_eq!(code.http_status(), 403);
        assert_eq!(
            serde_json::to_value(code).unwrap(),
            serde_json::json!(encoded)
        );
    }
    for (code, encoded, status) in [
        (
            ReasonCode::AuditQueryUnavailable,
            "audit_query_unavailable",
            404,
        ),
        (
            ReasonCode::AuditRequestNotFound,
            "audit_request_not_found",
            404,
        ),
        (ReasonCode::AuditQueryTimeout, "audit_query_timeout", 503),
    ] {
        assert!(ReasonCode::all().contains(&code));
        assert_eq!(code.as_str(), encoded);
        assert_eq!(code.http_status(), status);
        assert_eq!(
            serde_json::to_value(code).unwrap(),
            serde_json::json!(encoded)
        );
    }
    let oidc_codes = [
        (
            ReasonCode::DirectoryUnavailable,
            "directory_unavailable",
            503,
        ),
        (
            ReasonCode::DirectoryObjectNotFound,
            "directory_object_not_found",
            404,
        ),
        (
            ReasonCode::DirectoryNotSecurityGroup,
            "directory_not_security_group",
            400,
        ),
        (ReasonCode::DirectoryTooLarge, "directory_too_large", 400),
        (
            ReasonCode::MicrosoftObjectIdRequired,
            "microsoft_object_id_required",
            400,
        ),
        (
            ReasonCode::GroupMembershipManagedByMicrosoft,
            "group_membership_managed_by_microsoft",
            409,
        ),
        (
            ReasonCode::PrincipalBlockedByMicrosoft,
            "principal_blocked_by_microsoft",
            409,
        ),
        (ReasonCode::OidcUnavailable, "oidc_unavailable", 503),
        (ReasonCode::OidcFlowInvalid, "oidc_flow_invalid", 400),
        (ReasonCode::OidcFlowExpired, "oidc_flow_expired", 400),
        (ReasonCode::OidcProviderDenied, "oidc_provider_denied", 401),
        (
            ReasonCode::OidcIdentityInvalid,
            "oidc_identity_invalid",
            401,
        ),
        (
            ReasonCode::OidcGroupClaimsIncomplete,
            "oidc_group_claims_incomplete",
            403,
        ),
        (
            ReasonCode::OidcAdmissionDenied,
            "oidc_admission_denied",
            403,
        ),
        (
            ReasonCode::OidcLoginMethodConflict,
            "oidc_login_method_conflict",
            409,
        ),
        (ReasonCode::OidcSignInRequired, "oidc_sign_in_required", 401),
        (ReasonCode::OidcClientRejected, "oidc_client_rejected", 503),
        (
            ReasonCode::ExternalGroupBindingNotFound,
            "external_group_binding_not_found",
            404,
        ),
        (
            ReasonCode::ExternalGroupBindingConflict,
            "external_group_binding_conflict",
            409,
        ),
    ];
    for (code, encoded, status) in oidc_codes {
        assert!(ReasonCode::all().contains(&code));
        assert_eq!(code.as_str(), encoded);
        assert_eq!(code.http_status(), status);
        assert_eq!(
            serde_json::to_value(code).unwrap(),
            serde_json::json!(encoded)
        );
    }
}

#[test]
fn response_envelope_skips_absent_reason_code_and_includes_reason() {
    let envelope = ResponseEnvelope::<serde_json::Value> {
        agent_request_id: "agent-1".to_string(),
        broker_request_id: "broker-1".to_string(),
        decision: Decision::Deny,
        service: "jira".to_string(),
        action: "issue.view".to_string(),
        resource_scopes: ResourceScopes::new(),
        reason_code: None,
        reason: Some("policy denied".to_string()),
        result: None,
        error: Some(ErrorBody {
            message: "denied".to_string(),
        }),
    };
    let value = serde_json::to_value(envelope).unwrap();
    assert!(value.get("reasonCode").is_none());
    assert_eq!(value["reason"], "policy denied");
}

#[test]
fn outbound_tls_config_defaults_and_rejects_invalid_contracts() {
    let network: NetworkConfig = toml::from_str("").unwrap();
    assert_eq!(network.outbound_tls.trust, OutboundTlsTrustMode::System);
    assert!(network.outbound_tls.ca_certificate.is_none());
    for raw in [
        "[outbound_tls]\ntrust = 'insecure'",
        "[outbound_tls]\ntrust = 'system'\nunknown = true",
    ] {
        assert!(toml::from_str::<NetworkConfig>(raw).is_err());
    }
    for raw in [
        "[outbound_tls]\ntrust = 'system'\nca_certificate = '/tmp/roots.pem'",
        "[outbound_tls]\ntrust = 'custom'",
        "[outbound_tls]\ntrust = 'system_plus_custom'",
        "[outbound_tls]\ntrust = 'custom'\nca_certificate = ''",
        "[outbound_tls]\ntrust = 'custom'\nca_certificate = 'relative.pem'",
    ] {
        let network: NetworkConfig = toml::from_str(raw).unwrap();
        let mut errors = Vec::new();
        validate_network(&network, &mut errors);
        assert!(!errors.is_empty(), "accepted {raw}");
    }
}

#[test]
fn broker_file_validation_loads_outbound_ca_bundle() {
    let directory = tempfile::tempdir().unwrap();
    let bundle = directory.path().join("roots.pem");
    let config_path = directory.path().join("broker.toml");
    let fixture =
        std::fs::read_to_string(workspace_root().join("tests/fixtures/fake-broker.toml")).unwrap();
    let mut document: toml::Value = toml::from_str(&fixture).unwrap();
    document.as_table_mut().unwrap().insert(
        "network".into(),
        toml::toml! {
            [outbound_tls]
            trust = "custom"
            ca_certificate = "placeholder"
        }
        .into(),
    );
    document["network"]["outbound_tls"]["ca_certificate"] =
        toml::Value::String(bundle.display().to_string());
    std::fs::write(&config_path, toml::to_string(&document).unwrap()).unwrap();
    // Structural validation stays free of filesystem I/O.
    validate_broker_config(&load_broker_config(&config_path, &test_backend_registry()).unwrap())
        .unwrap();
    assert!(validate_broker_config_file(&config_path, &test_backend_registry()).is_err());
    std::fs::write(&bundle, TEST_CERT_PEM).unwrap();
    validate_broker_config_file(&config_path, &test_backend_registry()).unwrap();
    std::fs::write(&bundle, "not a certificate").unwrap();
    assert!(validate_broker_config_file(&config_path, &test_backend_registry()).is_err());
}

#[test]
fn sample_configs_validate() {
    let root = workspace_root();
    validate_broker_config_file(
        root.join("agent-access-broker.sample.toml"),
        &test_backend_registry(),
    )
    .unwrap();
    validate_broker_config_file(
        root.join("agent-access-broker.production.sample.toml"),
        &test_backend_registry(),
    )
    .unwrap();
    validate_broker_config_file(
        root.join("tests/fixtures/fake-broker.toml"),
        &test_backend_registry(),
    )
    .unwrap();
    validate_cli_config_file(root.join("agent-access.sample.toml")).unwrap();
}

/// The production sample with one registered application.
fn application_config() -> BrokerConfig {
    let raw =
        fs::read_to_string(workspace_root().join("agent-access-broker.production.sample.toml"))
            .unwrap();
    let raw = format!(
        "{raw}\n[applications.example-runner]\n\
         display_name = \"Example Runner\"\n\
         client_secret_ref = \"file:/etc/agent-access-broker/secrets/example-runner-client-secret\"\n\
         redirect_uris = [\"https://runner.example.test/auth/broker/callback\"]\n\
         connect = \"read_write\"\n\
         allowed_execution_contexts = [\"default\"]\n"
    );
    parse_test_config(&raw).unwrap()
}

#[test]
fn applications_validate_their_registration_and_prerequisites() {
    let config = application_config();
    validate_broker_config(&config).unwrap();
    let application = &config.applications["example-runner"];
    assert_eq!(application.connect, ApplicationConnectLevel::ReadWrite);
    assert_eq!(application.client_type, ApplicationClientType::Confidential);
    assert_eq!(application.access_token_ttl, "8h");
    assert_eq!(application.refresh_idle_ttl, "90d");
    assert!(application.allowed_services.is_none());

    let invalid = |change: &dyn Fn(&mut BrokerConfig), expected: &str| {
        let mut changed = config.clone();
        change(&mut changed);
        assert_contains(
            &validation_errors(validate_broker_config(&changed)),
            expected,
        );
    };
    fn app(config: &mut BrokerConfig) -> &mut ApplicationConfig {
        config.applications.get_mut("example-runner").unwrap()
    }
    invalid(
        &|config| config.identity.authority = "toml".into(),
        "applications requires managed identity, managed_store, broker_tokens and a broker_tokens identity source",
    );
    invalid(
        &|config| config.identity.sources.clear(),
        "applications requires managed identity",
    );
    invalid(
        &|config| config.browser_auth.public_origin = None,
        "applications requires browser_auth.enabled and browser_auth.public_origin",
    );
    invalid(
        &|config| config.management.enabled = false,
        "applications requires management.enabled",
    );
    for redirect in [
        "http://runner.example.test/callback",
        "https://runner.example.test/callback#fragment",
        "https://user:password@runner.example.test/callback",
        "/callback",
    ] {
        invalid(
            &|config| app(config).redirect_uris = Some(vec![redirect.into()]),
            "redirect_uris entries must be absolute https URIs",
        );
    }
    invalid(
        &|config| app(config).redirect_uris = Some(Vec::new()),
        "redirect_uris must list 1 to 16 URIs",
    );
    invalid(
        &|config| app(config).redirect_uris = None,
        "redirect_uris is required",
    );
    invalid(
        &|config| {
            let redirects = app(config).redirect_uris.as_mut().unwrap();
            redirects.push(redirects[0].clone());
        },
        "redirect_uris must not repeat a URI",
    );
    invalid(
        &|config| app(config).display_name = " ".into(),
        "display_name must be 1 to 128 bytes",
    );
    invalid(
        &|config| app(config).client_secret_ref = Some(String::new()),
        "client_secret_ref is required",
    );
    invalid(
        &|config| app(config).client_secret_ref = None,
        "client_secret_ref is required",
    );
    invalid(
        &|config| {
            app(config).client_id_url = Some("https://runner.example.test/oauth/client.json".into())
        },
        "client_id_url is only allowed for public clients",
    );
    invalid(
        &|config| app(config).allowed_execution_contexts = vec!["unconfigured".into()],
        "invalid, duplicate, or unconfigured execution context",
    );
    invalid(
        &|config| app(config).allowed_execution_contexts.clear(),
        "allowed_execution_contexts must not be empty",
    );
    invalid(
        &|config| app(config).allowed_services = Some(Vec::new()),
        "allowed_services must list distinct service names when set",
    );
    invalid(
        &|config| app(config).access_token_ttl = "31d".into(),
        "access_token_ttl must not exceed broker_tokens.max_self_issued_agent_invoke_ttl",
    );
    invalid(
        &|config| app(config).access_token_ttl = "soon".into(),
        "access_token_ttl must be a duration",
    );
    invalid(
        &|config| app(config).refresh_idle_ttl = "0d".into(),
        "refresh_idle_ttl must be a duration",
    );
    invalid(
        &|config| {
            let application = app(config).clone();
            config.applications.insert("bad:id".into(), application);
        },
        "applications.bad:id has an invalid application ID",
    );
    // An unknown field or level is a parse error, never ignored.
    for extra in [
        "scope = \"all\"",
        "connect = \"admin\"",
        "client_type = \"unknown\"",
    ] {
        let raw = format!(
            "[applications.example-runner]\ndisplay_name = \"Example Runner\"\n\
             client_secret_ref = \"env:SECRET\"\nredirect_uris = []\n\
             allowed_execution_contexts = []\n{extra}\n"
        );
        assert!(toml::from_str::<toml::Table>(&raw).is_ok());
        let mut complete =
            fs::read_to_string(workspace_root().join("agent-access-broker.production.sample.toml"))
                .unwrap();
        complete.push_str(&raw);
        assert!(parse_test_config(&complete).is_err(), "{extra}");
    }
}

#[test]
fn applications_validate_access_key_types_and_reserved_ids() {
    let mut config = application_config();
    assert!(
        config.applications["example-runner"]
            .access_key_types
            .is_none()
    );
    let key_type = access_key_config().access_key_types["inference"].clone();
    for index in 0..17 {
        config
            .access_key_types
            .insert(format!("type-{index}"), key_type.clone());
    }
    config
        .applications
        .get_mut("example-runner")
        .unwrap()
        .access_key_types = Some((0..16).map(|index| format!("type-{index}")).collect());
    validate_broker_config(&config).unwrap();
    for types in [
        (0..17).map(|index| format!("type-{index}")).collect(),
        vec!["type-0".into(), "type-0".into()],
        vec!["unknown".into()],
    ] {
        let mut invalid = config.clone();
        invalid
            .applications
            .get_mut("example-runner")
            .unwrap()
            .access_key_types = Some(types);
        assert_contains(
            &validation_errors(validate_broker_config(&invalid)),
            "access_key_types must list at most 16 distinct configured access key types",
        );
    }
    let application = config.applications.remove("example-runner").unwrap();
    config
        .applications
        .insert("aab_reserved".into(), application);
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(&errors, "application IDs must not begin with aab_");
    assert!(!errors.iter().any(|error| error.contains("aab_reserved")));
}

fn installed_application_config() -> BrokerConfig {
    let raw =
        fs::read_to_string(workspace_root().join("agent-access-broker.production.sample.toml"))
            .unwrap();
    let raw = format!(
        "{raw}\n[applications.example-editor]\n\
         display_name = \"Example Editor\"\n\
         client_type = \"public\"\n\
         redirect_uris = [\"http://127.0.0.1/callback\", \"http://[::1]/callback\", \"http://localhost/callback\", \"https://editor.example/callback\"]\n\
         connect = \"read_write\"\n\
         allowed_execution_contexts = [\"default\"]\n"
    );
    parse_test_config(&raw).unwrap()
}

#[test]
fn installed_applications_validate_fields_and_client_addresses() {
    let mut config = installed_application_config();
    config.browser_auth.public_origin = Some("https://broker.example.test".into());
    config.mcp.public_url = Some("https://tools.example.test/mcp".into());
    validate_broker_config(&config).unwrap();
    let invalid = |change: &dyn Fn(&mut ApplicationConfig), expected: &str| {
        let mut changed = config.clone();
        change(changed.applications.get_mut("example-editor").unwrap());
        assert_contains(
            &validation_errors(validate_broker_config(&changed)),
            expected,
        );
    };
    invalid(
        &|application| application.client_secret_ref = Some(String::new()),
        "client_secret_ref is not allowed for public clients",
    );
    invalid(
        &|application| application.access_key_types = Some(Vec::new()),
        "access_key_types is not allowed for public clients",
    );
    invalid(
        &|application| application.redirect_uris = Some(Vec::new()),
        "redirect_uris must list 1 to 16 URIs",
    );
    invalid(
        &|application| {
            application.redirect_uris = Some(
                (0..17)
                    .map(|index| format!("https://editor.example/callback/{index}"))
                    .collect(),
            )
        },
        "redirect_uris must list 1 to 16 URIs",
    );
    invalid(
        &|application| {
            let redirects = application.redirect_uris.as_mut().unwrap();
            redirects.push(redirects[0].clone());
        },
        "redirect_uris must not repeat a URI",
    );
    for redirect in [
        "custom://callback",
        "http://maker.example/callback",
        "https://editor.example/callback#",
        "https://@editor.example/callback",
        "https://user:secret@editor.example/callback",
        "https:///editor.example/callback",
        "//editor.example/callback",
        "http://127.1/callback",
    ] {
        invalid(
            &|application| application.redirect_uris = Some(vec![redirect.into()]),
            "redirect_uris entries must be local http or absolute https URIs",
        );
    }

    let prefix = "https://editor.example/";
    let boundary = format!("{prefix}{}", "x".repeat(512 - prefix.len()));
    let too_long = format!("{boundary}x");
    for address in [
        "https://editor.example/oauth/client.json",
        "https://editor.example:8443/oauth/client.json?variant=one",
        "https://broker.example.test:8443/oauth/client.json",
        &boundary,
    ] {
        let mut listed = config.clone();
        listed
            .applications
            .get_mut("example-editor")
            .unwrap()
            .client_id_url = Some(address.into());
        validate_broker_config(&listed).unwrap();
    }
    for address in [
        "",
        "http://editor.example/oauth/client.json",
        "HTTPS://editor.example/oauth/client.json",
        "https://editor.example/",
        "https://editor.example/?variant=one",
        "https://EDITOR.example/oauth/client.json",
        "https://editor.example:443/oauth/client.json",
        "https://editor.example/a/../oauth/client.json",
        "https://editor.example/a/%2e%2e/oauth/client.json",
        "https://editor.example\\oauth/client.json",
        "https://editor.example/oauth/client.json#",
        "https://@editor.example/oauth/client.json",
        "https://user@editor.example/oauth/client.json",
        "https://bad_host.example/oauth/client.json",
        "https://127.0.0.1/oauth/client.json",
        "https://[::1]/oauth/client.json",
        "https://editor.example./oauth/client.json",
        "https://broker.example.test/oauth/client.json",
        "https://broker.example.test./oauth/client.json",
        "https://tools.example.test/oauth/client.json",
        "https://tools.example.test./oauth/client.json",
        &too_long,
    ] {
        invalid(
            &|application| application.client_id_url = Some(address.into()),
            "client_id_url must be a normalized HTTPS address",
        );
    }

    let mut config = config;
    let application = config.applications.get_mut("example-editor").unwrap();
    application.client_id_url = Some("https://editor.example/oauth/client.json".into());
    let mut duplicate = application.clone();
    duplicate.connect = ApplicationConnectLevel::None;
    config.applications.insert("other-editor".into(), duplicate);
    assert_contains(
        &validation_errors(validate_broker_config(&config)),
        "client_id_url must be distinct across applications",
    );
}

#[test]
fn listed_installed_clients_resolve_only_their_configured_client_id() {
    let mut config = installed_application_config();
    let mut addressed = config.applications["example-editor"].clone();
    let address = "https://assistant.example/oauth/client.json";
    addressed.display_name = "Example Assistant".into();
    addressed.client_id_url = Some(address.into());
    addressed.connect = ApplicationConnectLevel::None;
    config
        .applications
        .insert("example-assistant".into(), addressed);
    validate_broker_config(&config).unwrap();
    let listed = RegisteredApplications::load(&config, &[]).unwrap();
    let editor = listed.resolve_client_id("example-editor").unwrap();
    assert_eq!(editor.client_type(), ApplicationClientType::Public);
    assert_eq!(editor.registration().client_id(), "example-editor");
    let assistant = listed.resolve_client_id(address).unwrap();
    assert_eq!(assistant.id(), "example-assistant");
    assert_eq!(assistant.registration().client_id(), address);
    assert!(assistant.terms().is_none());
    for refused in [
        "example-assistant",
        "https://ASSISTANT.example/oauth/client.json",
        "https://assistant.example:443/oauth/client.json",
        "https://assistant.example/oauth/client.json?variant=one",
        "https://other.example/oauth/client.json",
    ] {
        assert!(listed.resolve_client_id(refused).is_none(), "{refused}");
    }
    assert!(listed.authenticate("example-editor", "").is_none());
    assert!(
        listed
            .authenticate("example-assistant", "example-secret")
            .is_none()
    );
    assert!(listed.authenticate(address, "example-secret").is_none());
}

#[test]
fn unlisted_applications_validate_their_own_values_and_require_prerequisites_only_when_enabled() {
    let fixture =
        fs::read_to_string(workspace_root().join("tests/fixtures/fake-broker.toml")).unwrap();
    let parse =
        |table| parse_test_config(&format!("{fixture}\n[unlisted_applications]\n{table}\n"));
    let absent = parse_test_config(&fixture).unwrap();
    validate_broker_config(&absent).unwrap();
    let disabled = parse(
        "enabled = false\nconnect = 'read_write'\nallowed_execution_contexts = ['default']\n\
         access_token_ttl = '15m'\nrefresh_idle_ttl = '1d'\n\
         [unlisted_applications.mcp]\noutput_schemas = 'on'\ninclude_text_copy = false",
    )
    .unwrap();
    validate_broker_config(&disabled).unwrap();
    for config in [absent, disabled] {
        let registry = RegisteredApplications::load(&config, &[]).unwrap();
        assert!(registry.is_empty());
        assert!(registry.resolve_client_id("example-program").is_none());
        assert!(registry.unlisted_client_id_remains_unlisted("example-program"));
        let shared = registry.get(UNLISTED_APPLICATION_ID).unwrap();
        assert_eq!(shared.client_type(), ApplicationClientType::Public);
        assert_eq!(shared.display_name(), "Unlisted applications");
        assert_eq!(shared.connect(), ApplicationConnectLevel::None);
        assert_eq!(shared.access_token_ttl_seconds(), 8 * 60 * 60);
        assert!(
            registry
                .registration(UNLISTED_APPLICATION_ID)
                .unwrap()
                .terms
                .is_none()
        );
        assert!(
            !registry
                .refresh_idle_ttls()
                .contains_key(UNLISTED_APPLICATION_ID)
        );
        assert!(registry.mcp_defaults(UNLISTED_APPLICATION_ID).is_none());
        assert!(!registry.has_mcp_defaults());
    }

    let missing = parse("enabled = true").unwrap();
    let errors = validation_errors(validate_broker_config(&missing));
    for error in [
        "unlisted_applications requires managed identity",
        "unlisted_applications requires browser_auth.enabled and browser_auth.public_origin",
        "unlisted_applications requires management.enabled",
        "unlisted_applications.connect is required when enabled",
        "unlisted_applications.allowed_execution_contexts is required when enabled",
    ] {
        assert_contains(&errors, error);
    }
    for (value, error) in [
        (
            "connect = 'none'",
            "unlisted_applications.connect must be read_only or read_write",
        ),
        (
            "allowed_execution_contexts = []",
            "allowed_execution_contexts must not be empty",
        ),
        (
            "allowed_execution_contexts = ['other']",
            "invalid, duplicate, or unconfigured execution context",
        ),
        (
            "allowed_services = ['fake', 'fake']",
            "allowed_services must list distinct service names",
        ),
        (
            "access_token_ttl = 'soon'",
            "access_token_ttl must be a duration",
        ),
        (
            "refresh_idle_ttl = '3651d'",
            "refresh_idle_ttl must be a duration of at most 3650d",
        ),
    ] {
        let config = parse(value).unwrap();
        assert_contains(&validation_errors(validate_broker_config(&config)), error);
    }
    assert!(parse("client_secret_ref = 'env:CLIENT_SECRET'").is_err());
    assert!(parse("redirect_uris = []").is_err());
    assert!(parse("[unlisted_applications.mcp]\noutput_schemas = 'bad'").is_err());
}

#[test]
fn inactive_unlisted_defaults_do_not_constrain_broker_wide_token_lifetimes() {
    let mut config = installed_application_config();
    config.applications.clear();
    config
        .broker_tokens
        .as_mut()
        .unwrap()
        .max_self_issued_agent_invoke_ttl = Some("1h".into());
    let mut errors = Vec::new();
    applications_config::validate(&config, &mut errors);
    assert!(errors.is_empty(), "{errors:?}");
    config.unlisted_applications = UnlistedApplicationsConfig {
        enabled: true,
        connect: Some(ApplicationConnectLevel::ReadOnly),
        allowed_execution_contexts: Some(vec!["default".into()]),
        ..Default::default()
    };
    applications_config::validate(&config, &mut errors);
    assert_contains(
        &errors,
        "unlisted_applications.access_token_ttl must not exceed",
    );
    config.unlisted_applications.access_token_ttl = Some("1h".into());
    errors.clear();
    applications_config::validate(&config, &mut errors);
    assert!(errors.is_empty(), "{errors:?}");
}

#[test]
fn unlisted_client_resolution_reserves_both_forms_of_listed_ids() {
    let mut config = installed_application_config();
    config.browser_auth.public_origin = Some("https://broker.example.test".into());
    config.mcp.public_url = Some("https://tools.example.test/mcp".into());
    config.unlisted_applications = toml::from_str(
        "enabled = true\nconnect = 'read_only'\nallowed_execution_contexts = ['default']\n\
         allowed_services = ['fake']\n[ mcp ]\noutput_schemas = 'on'",
    )
    .unwrap();
    let listed = config.applications["example-editor"].clone();
    let listed_address = "https://assistant.example.test/oauth/client.json";
    let mut addressed = listed.clone();
    addressed.client_id_url = Some(listed_address.into());
    addressed.connect = ApplicationConnectLevel::None;
    config
        .applications
        .insert("listed-assistant".into(), addressed);
    config
        .applications
        .insert("aac_listed_fixture".into(), listed);
    validate_broker_config(&config).unwrap();
    let registry = RegisteredApplications::load(&config, &[]).unwrap();
    assert_eq!(
        registry.resolve_client_id("example-editor").unwrap().id(),
        "example-editor"
    );
    assert_eq!(
        registry
            .resolve_client_id("aac_listed_fixture")
            .unwrap()
            .id(),
        "aac_listed_fixture"
    );
    let blocked = registry.resolve_client_id(listed_address).unwrap();
    assert_eq!(blocked.id(), "listed-assistant");
    assert!(blocked.terms().is_none());
    assert!(registry.resolve_client_id("listed-assistant").is_none());
    for reserved in [
        "example-editor",
        "aac_listed_fixture",
        "listed-assistant",
        listed_address,
    ] {
        assert!(registry.is_listed_client_id(reserved), "{reserved}");
        assert!(
            !registry.unlisted_client_id_remains_unlisted(reserved),
            "{reserved}"
        );
    }

    let maximum = "x".repeat(APPLICATION_ID_MAX_BYTES);
    for client_id in [
        "Example_Program.2",
        "https://maker.example.test/client.json?variant=one",
        &maximum,
    ] {
        assert!(registry.unlisted_client_id_remains_unlisted(client_id));
        let shared = registry.resolve_client_id(client_id).unwrap();
        assert!(shared.is_unlisted());
        let registration = shared.registration_for_client(client_id);
        assert_eq!(registration.application_id, UNLISTED_APPLICATION_ID);
        assert_eq!(registration.client_id(), client_id);
        assert!(
            registration.accepts_redirect_uri("http://localhost:49213/return/path?layout=wide")
        );
        assert!(!registration.accepts_redirect_uri("https://maker.example.test/callback"));
        let terms = registration.terms.unwrap();
        assert!(terms.read_only);
        assert_eq!(terms.allowed_execution_contexts, ["default"]);
        assert_eq!(terms.allowed_services.unwrap(), ["fake"]);
        assert_eq!(terms.access_token_ttl_seconds, 8 * 60 * 60);
        assert_eq!(terms.refresh_idle_ttl_seconds, 90 * 24 * 60 * 60);
    }
    assert!(registry.has_mcp_defaults());
    assert_eq!(
        registry
            .mcp_defaults(UNLISTED_APPLICATION_ID)
            .unwrap()
            .output_schemas,
        Some(mcp::OutputSchemas::On)
    );
    assert_eq!(
        registry.refresh_idle_ttls()[UNLISTED_APPLICATION_ID],
        90 * 24 * 60 * 60
    );
    assert!(
        registry
            .refresh_idle_ttls()
            .contains_key("listed-assistant")
    );
    let too_long = format!("{maximum}x");
    for unknown in [
        UNLISTED_APPLICATION_ID,
        "",
        "typed client",
        "not:typed",
        &too_long,
        "aac_synthetic_code",
        "aar_synthetic_refresh_token",
        "aab_ai_synthetic_broker_token",
        "https://MAKER.example.test/client.json",
        "https://maker.example.test/",
        "https://127.0.0.1/client.json",
        "https://broker.example.test/client.json",
        "https://tools.example.test/client.json",
    ] {
        assert!(registry.resolve_client_id(unknown).is_none(), "{unknown}");
        assert!(
            !registry.unlisted_client_id_remains_unlisted(unknown),
            "{unknown}"
        );
    }
}

#[test]
fn listed_public_without_redirect_uris_uses_the_same_local_address_rule() {
    let mut config = installed_application_config();
    config
        .applications
        .get_mut("example-editor")
        .unwrap()
        .redirect_uris = None;
    validate_broker_config(&config).unwrap();
    let registry = RegisteredApplications::load(&config, &[]).unwrap();
    let application = registry.resolve_client_id("example-editor").unwrap();
    let registration = application.registration();
    for accepted in [
        "http://127.0.0.1:49211/any?x=1",
        "http://[::1]/other",
        "http://localhost:49213?x=2",
    ] {
        assert!(application.accepts_redirect_uri(accepted), "{accepted}");
        assert!(registration.accepts_redirect_uri(accepted), "{accepted}");
    }
    for refused in [
        "https://editor.example/callback",
        "http://foreign.example/callback",
        "http://127.1/callback",
        "http://localhost/callback#",
        "http://name@localhost/callback",
    ] {
        assert!(!application.accepts_redirect_uri(refused), "{refused}");
        assert!(!registration.accepts_redirect_uri(refused), "{refused}");
    }
}

#[test]
fn application_mcp_presentation_tables_use_the_existing_typed_settings() {
    let settings: ApplicationMcpConfig = toml::from_str(
        "output_schemas = 'on'\ninclude_text_copy = false\npreferred_output_content_format = 'adf'",
    )
    .unwrap();
    assert_eq!(settings.output_schemas, Some(mcp::OutputSchemas::On));
    assert_eq!(settings.include_text_copy, Some(false));
    assert_eq!(
        settings.preferred_output_content_format,
        Some(OutputContentFormat::Adf)
    );
    assert_eq!(
        toml::from_str::<ApplicationMcpConfig>("").unwrap(),
        ApplicationMcpConfig::default()
    );
    for invalid in [
        "output_schemas = true",
        "output_schemas = 'ON'",
        "include_text_copy = 'false'",
        "preferred_output_content_format = 'plain'",
        "unknown = 'off'",
    ] {
        assert!(
            toml::from_str::<ApplicationMcpConfig>(invalid).is_err(),
            "{invalid}"
        );
    }

    let mut config = installed_application_config();
    config.applications.get_mut("example-editor").unwrap().mcp = Some(settings.clone());
    validate_broker_config(&config).unwrap();
    let registry = RegisteredApplications::load(&config, &[]).unwrap();
    assert!(registry.has_mcp_defaults());
    assert_eq!(registry.mcp_defaults("example-editor"), Some(&settings));
    assert!(registry.mcp_defaults("unknown").is_none());
    assert!(registry.mcp_defaults(UNLISTED_APPLICATION_ID).is_none());

    // A configured listed table makes HTTP MCP check the issuing application.
    // Shared tokens are reconciled when disabled, so exercise selection directly.
    config.unlisted_applications.mcp = Some(settings.clone());
    validate_broker_config(&config).unwrap();
    let registry = RegisteredApplications::load(&config, &[]).unwrap();
    assert!(registry.has_mcp_defaults());
    assert_eq!(registry.mcp_defaults("example-editor"), Some(&settings));
    assert!(registry.mcp_defaults(UNLISTED_APPLICATION_ID).is_none());

    let mut confidential = application_config();
    confidential
        .applications
        .get_mut("example-runner")
        .unwrap()
        .mcp = Some(settings);
    validate_broker_config(&confidential).unwrap();
}

/// The production sample with one access key type and username settings.
fn access_key_config() -> BrokerConfig {
    let raw =
        fs::read_to_string(workspace_root().join("agent-access-broker.production.sample.toml"))
            .unwrap();
    let raw = format!(
        "{raw}\n[access_key_types.inference]\n\
         display_name = \"Model inference\"\n\
         lifetime_options = [\"30d\"]\n\
         default_lifetime = \"30d\"\n\
         \n[usernames]\n\
         email_domains = [\"example.com\"]\n\
         reserved_names = [\"root\"]\n\
         existing_usernames = [\"alice\"]\n"
    );
    parse_test_config(&raw).unwrap()
}

#[test]
fn access_key_types_and_account_usernames_validate_their_settings_and_prerequisites() {
    let config = access_key_config();
    validate_broker_config(&config).unwrap();
    let parsed = &config.access_key_types["inference"];
    assert!(!parsed.self_service);
    let loaded = AccessKeyTypes::from_config(&config).unwrap();
    let current = loaded.get("inference").unwrap();
    assert_eq!(current.lifetime_options, ["30d"]);
    assert_eq!(current.default_lifetime, "30d");
    assert_eq!(current.description, None);
    assert_eq!(loaded.iter().count(), 1);
    let policy = AccountUsernamePolicy::from_config(&config).unwrap();
    assert!(policy.is_reserved("root"));
    assert!(policy.requires_confirmation("alice"));
    assert_eq!(policy.candidate(Some("Bob@example.com")).unwrap(), "bob");
    // Without the tables nothing is derived, reserved or awaiting.
    let empty = parse_test_config(
        &fs::read_to_string(workspace_root().join("agent-access-broker.production.sample.toml"))
            .unwrap(),
    )
    .unwrap();
    assert!(AccessKeyTypes::from_config(&empty).unwrap().is_empty());
    assert_eq!(
        AccountUsernamePolicy::from_config(&empty).unwrap(),
        AccountUsernamePolicy::default()
    );

    let invalid = |change: &dyn Fn(&mut BrokerConfig), expected: &str| {
        let mut changed = config.clone();
        change(&mut changed);
        assert_contains(
            &validation_errors(validate_broker_config(&changed)),
            expected,
        );
    };
    fn inference(config: &mut BrokerConfig) -> &mut AccessKeyTypeConfig {
        config.access_key_types.get_mut("inference").unwrap()
    }
    // Each configured feature names its own missing prerequisites.
    invalid(
        &|config| config.identity.authority = "toml".into(),
        "access_key_types requires identity.authority = \"managed\"",
    );
    invalid(
        &|config| config.identity.authority = "toml".into(),
        "usernames requires identity.authority = \"managed\"",
    );
    invalid(
        &disable_test_managed_store,
        "access_key_types requires [managed_store]",
    );
    invalid(
        &disable_test_managed_store,
        "usernames requires [managed_store]",
    );
    invalid(
        &|config| config.broker_tokens = None,
        "access_key_types requires [broker_tokens]",
    );
    let mut names_only = config.clone();
    names_only.access_key_types.clear();
    names_only.broker_tokens = None;
    names_only.identity.sources.clear();
    names_only.identity.mode = "anonymous".into();
    names_only.deployment.allow_production_anonymous = true;
    names_only.browser_auth.enabled = false;
    names_only.browser_auth.local_password.enabled = false;
    names_only.portal.enabled = false;
    validate_broker_config(&names_only).unwrap();
    for id in ["Inference", "9lives", "has.dot", ""] {
        invalid(
            &|config| {
                let copy = inference(config).clone();
                config.access_key_types.insert(id.into(), copy);
            },
            "has an invalid access key type ID",
        );
    }
    for name in ["", " Padded", "line\nbreak"] {
        invalid(
            &|config| inference(config).display_name = name.into(),
            "access_key_types.inference.display_name must be 1 to 128 bytes",
        );
    }
    // A description is optional plain text for people, bounded like the
    // display name but longer.
    for description in ["", " Padded", "line\nbreak", "tab\there"]
        .map(String::from)
        .into_iter()
        .chain(["d".repeat(1025)])
    {
        invalid(
            &|config| inference(config).description = Some(description.clone()),
            "access_key_types.inference.description must be 1 to 1024 bytes without control characters or surrounding whitespace",
        );
    }
    let mut described = config.clone();
    let text = "Point your tool at https://gateway.example.com/v1.";
    inference(&mut described).description = Some(text.into());
    validate_broker_config(&described).unwrap();
    assert_eq!(
        AccessKeyTypes::from_config(&described)
            .unwrap()
            .get("inference")
            .unwrap()
            .description
            .as_deref(),
        Some(text)
    );
    inference(&mut described).description = Some("d".repeat(1024));
    validate_broker_config(&described).unwrap();
    for lifetime in ["", "0s", "forever", "3651d"] {
        invalid(
            &|config| inference(config).lifetime_options = vec![lifetime.into()],
            "access_key_types.inference.lifetime_options entries must be positive durations of at most 3650d",
        );
    }
    for domains in [
        vec!["Example.com"],
        vec!["example.com", "example.com"],
        vec!["@example.com"],
        vec![""],
    ] {
        invalid(
            &|config| {
                config.usernames.email_domains =
                    domains.iter().map(|domain| (*domain).into()).collect();
            },
            "usernames.email_domains must list distinct lower-case domain names",
        );
    }
    invalid(
        &|config| config.usernames.reserved_names = vec!["has/slash".into()],
        "usernames.reserved_names must list distinct usernames",
    );
    invalid(
        &|config| config.usernames.existing_usernames = vec!["bob".into(), "bob".into()],
        "usernames.existing_usernames must list distinct usernames",
    );
    invalid(
        &|config| config.usernames.existing_usernames = vec!["root".into()],
        "usernames.existing_usernames must not repeat a name in usernames.reserved_names",
    );
    // An unknown key is a parse error, never ignored.
    for extra in [
        "[access_key_types.inference]\ndisplay_name = \"Model inference\"\nlifetime_options = [\"1d\"]\ndefault_lifetime = \"1d\"\nscope = \"all\"\n",
        // A type names no contexts: the key is unknown, never ignored.
        "[access_key_types.inference]\ndisplay_name = \"Model inference\"\nexecution_contexts = [\"default\"]\nlifetime_options = [\"1d\"]\ndefault_lifetime = \"1d\"\n",
        // Who may hold a type is each account's access key type setting; a
        // group list in configuration is not read.
        "[access_key_types.inference]\ndisplay_name = \"Model inference\"\nlifetime_options = [\"1d\"]\ndefault_lifetime = \"1d\"\ngroups = [\"platform\"]\n",
        "[access_key_types.inference]\ndisplay_name = \"Model inference\"\n",
        "[usernames]\nderive = true\n",
        // An access key type is a table: its values in order are not one.
        "[access_key_types]\ninference = [\"Model inference\", \"Runs models\", \"1d\", true]\n",
    ] {
        let mut complete =
            fs::read_to_string(workspace_root().join("agent-access-broker.production.sample.toml"))
                .unwrap();
        complete.push_str(extra);
        assert!(parse_test_config(&complete).is_err(), "{extra}");
    }
}

#[test]
fn access_key_type_and_account_username_tables_are_never_read_from_arrays() {
    #[derive(Debug, Deserialize)]
    struct Tables {
        #[serde(default)]
        access_key_types: BTreeMap<String, AccessKeyTypeConfig>,
        #[serde(default)]
        usernames: AccountUsernamesConfig,
    }
    let tables: Tables = toml::from_str(
        "[access_key_types.inference]\ndisplay_name = \"Model inference\"\ndescription = \"Runs models\"\nlifetime_options = [\"1d\"]\ndefault_lifetime = \"1d\"\nself_service = true\n\n[usernames]\nemail_domains = [\"example.com\"]\nreserved_names = [\"root\"]\n",
    )
    .unwrap();
    assert!(tables.access_key_types["inference"].self_service);
    assert_eq!(
        tables.access_key_types["inference"].description.as_deref(),
        Some("Runs models")
    );
    assert_eq!(tables.usernames.email_domains, ["example.com"]);
    assert_eq!(tables.usernames.reserved_names, ["root"]);
    // The same values by position, which a derived reader would take as the
    // keys in order.
    for positional in [
        "[access_key_types]\ninference = [\"Model inference\", \"Runs models\", \"1d\", true]\n",
        "[access_key_types]\ninference = [\"Model inference\", \"Runs models\", \"1d\"]\n",
        "usernames = [[\"example.com\"], [\"root\"], []]\n",
        "usernames = [[\"example.com\"]]\n",
        "usernames = []\n",
    ] {
        assert!(
            toml::from_str::<Tables>(positional).is_err(),
            "{positional}"
        );
    }
}

/// The largest answer the limits admit fits the answer limit, so no
/// configuration is refused for the size of its answers. The answer here is
/// written out independently of the sizing in the store.
#[test]
fn the_largest_resolution_answer_the_limits_admit_fits() {
    const TIME: &str = "2026-12-31T23:59:59.999999999Z";
    let largest = |kind: &str, origin: &str, expiry: Option<&str>, valid_until: Option<&str>| {
        serde_json::to_vec(&serde_json::json!({
            "active": true,
            "subject": {"kind": kind, "id": "s".repeat(256)},
            "usernameIncarnation": "n".repeat(64),
            "groups": vec!["g".repeat(128); 256],
            "types": (0..16)
                .map(|index| serde_json::json!({
                    "name": format!("{}{index:02}", "t".repeat(62)),
                    "validUntil": valid_until,
                }))
                .collect::<Vec<_>>(),
            "origin": origin,
            "application": (origin == "application").then(|| "a".repeat(64)),
            "keyId": format!("ak_{}", "k".repeat(60)),
            "expiresAt": expiry,
        }))
        .unwrap()
        .len()
    };
    // The application ID makes a person's application key the largest answer.
    let written = largest("user", "application", Some(TIME), Some(TIME));
    assert!(written > largest("service_account", "administrator", Some(TIME), Some(TIME)));
    assert!(written > largest("user", "administrator", Some(TIME), Some(TIME)));
    assert!(written > largest("user", "portal", Some(TIME), Some(TIME)));
    assert_eq!(largest_access_key_resolution_answer_bytes(), written);
    assert_eq!(written, 36_126);
    assert!(written <= ACCESS_KEY_RESOLUTION_MAX_ANSWER_BYTES);
    // Both permitted null-expiry forms are smaller than the finite bound.
    assert!(largest("service_account", "administrator", None, Some(TIME)) < written);
    assert!(largest("service_account", "administrator", None, None) < written);
    // Any number of access key types with the longest IDs is accepted: a key
    // carries at most sixteen of them.
    let mut config = access_key_config();
    let template = config.access_key_types.remove("inference").unwrap();
    for index in 0..40 {
        config
            .access_key_types
            .insert(format!("{}{index:02}", "t".repeat(62)), template.clone());
    }
    validate_broker_config(&config).unwrap();
    assert_eq!(
        AccessKeyTypes::from_config(&config).unwrap().iter().count(),
        40
    );
}

#[test]
fn access_key_resolution_capability_and_limits_validate() {
    let mut config = access_key_config();
    config.identity.trusted_callers.insert(
        "proxy".into(),
        TrustedCallerConfig {
            credential_ref: "file:/etc/agent-access-broker/secrets/proxy-caller".into(),
            credential_transport: TrustedCallerCredentialTransport::CallerAuthorization,
            username_namespace: None,
            context_mode: TrustedCallerContextMode::Fixed,
            execution_context: Some("default".into()),
            allowed_execution_contexts: None,
            allow_forwarded_identity: false,
            allow_access_key_resolution: true,
            access_key_snapshot_types: Vec::new(),
            allow_identity_token_resolution: false,
        },
    );
    validate_broker_config(&config).unwrap();
    let invalid = |change: &dyn Fn(&mut BrokerConfig), expected: &str| {
        let mut changed = config.clone();
        change(&mut changed);
        assert_contains(
            &validation_errors(validate_broker_config(&changed)),
            expected,
        );
    };
    fn proxy(config: &mut BrokerConfig) -> &mut TrustedCallerConfig {
        config.identity.trusted_callers.get_mut("proxy").unwrap()
    }
    invalid(
        &|config| {
            let caller = proxy(config);
            caller.credential_transport = TrustedCallerCredentialTransport::AuthorizationUser;
            caller.username_namespace = Some("linux".into());
        },
        "identity.trusted_callers.proxy.allow_access_key_resolution requires credential_transport = \"caller_authorization\"",
    );
    invalid(
        &|config| proxy(config).access_key_snapshot_types = vec!["missing".into()],
        "access_key_snapshot_types contains an invalid or undefined type",
    );
    invalid(
        &|config| proxy(config).access_key_snapshot_types = vec!["inference".into(); 2],
        "access_key_snapshot_types contains a duplicate type",
    );
    invalid(
        &|config| {
            let caller = proxy(config);
            caller.allow_access_key_resolution = false;
            caller.access_key_snapshot_types = vec!["inference".into()];
            config.broker_tokens = None;
        },
        "access_key_snapshot_types requires [broker_tokens]",
    );
    invalid(
        &|config| config.limits.access_key_snapshots.max_bytes = 0,
        "limits.access_key_snapshots.max_bytes must be non-zero",
    );
    // A caller is granted access key resolution only under managed identity
    // authority, with the store and token key the tokens need.
    invalid(
        &|config| config.identity.authority = "toml".into(),
        "identity.trusted_callers.proxy.allow_access_key_resolution requires identity.authority = \"managed\"",
    );
    invalid(
        &|config| config.broker_tokens = None,
        "identity.trusted_callers.proxy.allow_access_key_resolution requires [broker_tokens]",
    );
    invalid(
        &disable_test_managed_store,
        "identity.trusted_callers.proxy.allow_access_key_resolution requires [managed_store]",
    );
    invalid(
        &|config| config.limits.max_concurrent_access_key_resolutions = 0,
        "limits.max_concurrent_access_key_resolutions must be non-zero",
    );
    invalid(
        &|config| config.limits.access_key_resolutions_per_caller_per_minute = 0,
        "limits.access_key_resolutions_per_caller_per_minute must be non-zero",
    );
    invalid(
        &|config| {
            config
                .limits
                .max_concurrent_access_key_resolutions_per_caller = 0
        },
        "limits.max_concurrent_access_key_resolutions_per_caller must be non-zero",
    );
    // One caller's share is never more than the pool.
    invalid(
        &|config| {
            config
                .limits
                .max_concurrent_access_key_resolutions_per_caller = 33
        },
        "limits.max_concurrent_access_key_resolutions_per_caller (33) must not exceed limits.max_concurrent_access_key_resolutions (32)",
    );
    invalid(
        &|config| config.limits.max_concurrent_access_key_resolutions = 16,
        "limits.max_concurrent_access_key_resolutions_per_caller (24) must not exceed limits.max_concurrent_access_key_resolutions (16)",
    );
    // The one resolving caller of a configuration may be given the whole
    // pool; where a second one resolves, neither may.
    let whole_pool = |config: &mut BrokerConfig| {
        config
            .limits
            .max_concurrent_access_key_resolutions_per_caller =
            config.limits.max_concurrent_access_key_resolutions;
    };
    let mut alone = config.clone();
    whole_pool(&mut alone);
    validate_broker_config(&alone).unwrap();
    invalid(
        &|config| {
            whole_pool(config);
            let second = proxy(config).clone();
            config
                .identity
                .trusted_callers
                .insert("second".into(), second);
        },
        "limits.max_concurrent_access_key_resolutions_per_caller (32) must be less than limits.max_concurrent_access_key_resolutions (32) when more than one trusted caller has a resolution capability: no caller may be able to hold the whole pool",
    );
    assert_eq!(config.limits.max_concurrent_access_key_resolutions, 32);
    assert_eq!(
        config
            .limits
            .max_concurrent_access_key_resolutions_per_caller,
        24
    );
    assert_eq!(
        config.limits.access_key_resolutions_per_caller_per_minute,
        6000
    );
    // The capability is a strictly parsed Boolean that defaults to off.
    let raw = |extra: &str| {
        let mut complete =
            fs::read_to_string(workspace_root().join("agent-access-broker.production.sample.toml"))
                .unwrap();
        complete.push_str(&format!(
            "\n[identity.trusted_callers.proxy]\ncredential_ref = \"env:PROXY_CALLER\"\ncontext_mode = \"fixed\"\nexecution_context = \"default\"\n{extra}\n"
        ));
        parse_test_config(&complete)
    };
    assert!(!raw("").unwrap().identity.trusted_callers["proxy"].allow_access_key_resolution);
    assert!(
        raw("allow_access_key_resolution = true")
            .unwrap()
            .identity
            .trusted_callers["proxy"]
            .allow_access_key_resolution
    );
    assert!(raw("allow_access_key_resolution = \"yes\"").is_err());
    assert!(raw("allow_resolution = true").is_err());
}

#[test]
fn identity_token_resolution_and_username_prerequisites_are_independent_of_broker_tokens() {
    let mut base = access_key_config();
    base.access_key_types.clear();
    base.broker_tokens = None;
    base.identity.sources.clear();
    base.identity.mode = "anonymous".into();
    base.deployment.allow_production_anonymous = true;
    base.browser_auth.enabled = false;
    base.browser_auth.local_password.enabled = false;
    base.portal.enabled = false;
    base.identity.trusted_callers.insert(
        "lookup".into(),
        TrustedCallerConfig {
            credential_ref: "file:/run/secrets/lookup-caller".into(),
            credential_transport: TrustedCallerCredentialTransport::CallerAuthorization,
            username_namespace: None,
            context_mode: TrustedCallerContextMode::Fixed,
            execution_context: Some("default".into()),
            allowed_execution_contexts: None,
            allow_forwarded_identity: false,
            allow_access_key_resolution: false,
            access_key_snapshot_types: Vec::new(),
            allow_identity_token_resolution: true,
        },
    );
    validate_broker_config(&base).unwrap();
    for managed in [false, true] {
        for store in [false, true] {
            for encryption in [false, true] {
                let mut config = base.clone();
                if !managed {
                    config.identity.authority = "toml".into();
                }
                if !store {
                    disable_test_managed_store(&mut config);
                }
                if !encryption {
                    config.credential_encryption = None;
                }
                let errors = match validate_broker_config(&config) {
                    Ok(()) => Vec::new(),
                    result => validation_errors(result),
                };
                let capability_errors: Vec<_> = errors
                    .iter()
                    .filter(|message| message.contains("allow_identity_token_resolution"))
                    .collect();
                assert_eq!(
                    capability_errors.is_empty(),
                    managed && store && encryption,
                    "managed={managed}, store={store}, encryption={encryption}: {errors:?}"
                );
                let names_errors: Vec<_> = errors
                    .iter()
                    .filter(|message| message.starts_with("usernames requires"))
                    .collect();
                assert_eq!(
                    names_errors.is_empty(),
                    managed && store,
                    "managed={managed}, store={store}, encryption={encryption}: {errors:?}"
                );
            }
        }
    }
    let mut wrong_transport = base.clone();
    let caller = wrong_transport
        .identity
        .trusted_callers
        .get_mut("lookup")
        .unwrap();
    caller.credential_transport = TrustedCallerCredentialTransport::AuthorizationUser;
    caller.username_namespace = Some("example".into());
    assert_contains(
        &validation_errors(validate_broker_config(&wrong_transport)),
        "identity.trusted_callers.lookup.allow_identity_token_resolution requires credential_transport = \"caller_authorization\"",
    );
    let mut key_capability = base.clone();
    key_capability
        .identity
        .trusted_callers
        .get_mut("lookup")
        .unwrap()
        .allow_access_key_resolution = true;
    assert!(
        validation_errors(validate_broker_config(&key_capability))
            .iter()
            .any(|error| error.contains("allow_access_key_resolution")
                && error.contains("broker_tokens"))
    );
    let mut second_caller = base.clone();
    second_caller
        .limits
        .max_concurrent_access_key_resolutions_per_caller =
        second_caller.limits.max_concurrent_access_key_resolutions;
    second_caller.identity.trusted_callers.insert(
        "second".into(),
        base.identity.trusted_callers["lookup"].clone(),
    );
    assert!(validation_errors(validate_broker_config(&second_caller)).iter()
        .any(|error| error.contains("more than one trusted caller has a resolution capability")));
}

#[test]
fn local_socket_configuration_validates_prerequisites_and_effective_path() {
    let mut base = access_key_config();
    base.access_key_types.clear();
    base.identity.sources.clear();
    base.identity.mode = "anonymous".into();
    base.deployment.allow_production_anonymous = true;
    base.browser_auth.enabled = false;
    base.browser_auth.local_password.enabled = false;
    base.portal.enabled = false;
    base.local_socket = LocalSocketConfig {
        path: Some("/run/agent-access-broker/local.sock".into()),
        operations: vec!["identity_token".into()],
        refused_os_accounts: vec!["automation".into()],
    };
    for managed in [false, true] {
        for store in [false, true] {
            for encryption in [false, true] {
                for broker_tokens in [false, true] {
                    let mut config = base.clone();
                    if !managed {
                        config.identity.authority = "toml".into();
                    }
                    if !store {
                        disable_test_managed_store(&mut config);
                    }
                    if !encryption {
                        config.credential_encryption = None;
                    }
                    if !broker_tokens {
                        config.broker_tokens = None;
                    }
                    let errors = match validate_broker_config(&config) {
                        Ok(()) => Vec::new(),
                        result => validation_errors(result),
                    };
                    for (present, prerequisite) in [
                        (managed, "identity.authority = \"managed\""),
                        (store, "[managed_store]"),
                        (encryption, "[credential_encryption]"),
                    ] {
                        assert_eq!(
                            errors.contains(&format!(
                                "local_socket.operations identity_token requires {prerequisite}"
                            )),
                            !present,
                            "managed={managed}, store={store}, encryption={encryption}, broker_tokens={broker_tokens}: {errors:?}"
                        );
                    }
                    assert!(!errors.iter().any(|error| error.starts_with("local_socket")
                        && error.contains("broker_tokens")));
                    if managed && store && encryption && cfg!(target_os = "linux") {
                        assert!(errors.is_empty(), "{errors:?}");
                    }
                }
            }
        }
    }
    // The operator may leave the path for serve --local-socket to supply.
    base.local_socket.path = None;
    validate_broker_config(&base).unwrap();
    let mut missing_operation = base.clone();
    missing_operation.local_socket.path = Some("local.sock".into());
    missing_operation.local_socket.operations.clear();
    assert_contains(
        &validation_errors(validate_broker_config(&missing_operation)),
        "local_socket.operations must be nonempty when a socket path is set",
    );
    for operation in ["", "IdentityToken", "unknown"] {
        let mut invalid = base.clone();
        invalid.local_socket.operations = vec![operation.into()];
        assert_contains(
            &validation_errors(validate_broker_config(&invalid)),
            "local_socket.operations accepts only identity_token",
        );
    }
    for path in ["", "local\0.sock"] {
        let mut invalid = base.clone();
        invalid.local_socket.path = Some(path.into());
        assert_contains(
            &validation_errors(validate_broker_config(&invalid)),
            "local_socket.path must be a nonempty path without NUL",
        );
    }
}

#[test]
fn local_socket_configuration_is_an_object_with_no_aliases() {
    use serde_json::json;
    let default: LocalSocketConfig = serde_json::from_value(json!({})).unwrap();
    assert_eq!(default, LocalSocketConfig::default());
    let configured: LocalSocketConfig = serde_json::from_value(json!({
        "path": "/run/agent-access-broker/local.sock", "operations": ["identity_token"],
        "refused_os_accounts": ["automation"]
    }))
    .unwrap();
    assert_eq!(configured.operations, ["identity_token"]);
    assert_eq!(configured.refused_os_accounts, ["automation"]);
    for value in [
        json!(["local.sock", ["identity_token"], []]),
        json!(null),
        json!({"local_operations": ["identity_token"]}),
        json!({"operations": "identity_token"}),
        json!({"refused_os_accounts": "automation"}),
        json!({"unknown": false}),
    ] {
        assert!(serde_json::from_value::<LocalSocketConfig>(value).is_err());
    }
}

#[tokio::test]
async fn runtime_usernames_and_identity_token_resolution_work_without_broker_tokens() {
    use sha2::Digest as _;
    let temp = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }
    let key_path = temp.path().join("encryption.key");
    fs::write(
        &key_path,
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([17_u8; 32]),
    )
    .unwrap();
    let caller_path = temp.path().join("caller.key");
    fs::write(&caller_path, "synthetic-lookup-caller-credential").unwrap();
    let raw = format!(
        r#"
[identity]
mode = "anonymous"
authority = "managed"
[identity.trusted_callers.lookup]
credential_ref = "file:{}"
context_mode = "fixed"
execution_context = "default"
allow_identity_token_resolution = true
[credential_encryption]
active_key = "fixture"
[[credential_encryption.keys]]
id = "fixture"
provider = "file"
path = "{}"
[usernames]
email_domains = ["example.com"]
existing_usernames = ["alice"]
[local_socket]
operations = ["identity_token"]
[policy]
authority = "toml"
default_decision = "deny"
[limits]
upload_spool_dir = "{}"
"#,
        caller_path.display(),
        key_path.display(),
        temp.path().join("spool").display()
    );
    let mut config = parse_test_config(&raw).unwrap();
    postgresql::test_support::ManagedFixture::new()
        .await
        .configure(&mut config, false);
    let runtime = BrokerRuntime::new(config).await.unwrap();
    assert!(runtime.broker_token_hasher().is_none());
    let store = runtime.managed_store().unwrap();
    let create = async |id: &str, email: &str| {
        store
            .create_principal(
                PrincipalWriteRequest {
                    principal_id: id.into(),
                    kind: "user".into(),
                    display_name: None,
                    email: Some(email.into()),
                    external_subject: None,
                    created_by: "admin".into(),
                    role: PrincipalRole::User,
                    self_service_enabled: Some(false),
                    agent_token_issuance: PrincipalAgentTokenIssuanceSetting::new(
                        PrincipalAgentTokenIssuance::Disabled,
                        vec![],
                    )
                    .unwrap(),
                },
                runtime.execution_context_registry(),
            )
            .await
            .unwrap();
    };
    create("usr-alice", "alice@example.com").await;
    let name = store
        .principal_account_username("usr-alice")
        .await
        .unwrap()
        .name
        .unwrap();
    assert_eq!(name.account_username, "alice");
    assert!(!name.is_usable());
    store
        .confirm_account_username("usr-alice", "alice", "admin")
        .await
        .unwrap()
        .unwrap();
    assert!(
        store
            .principal_account_username("usr-alice")
            .await
            .unwrap()
            .name
            .unwrap()
            .is_usable()
    );
    // A stored person predating the policy is filled after it becomes configured.
    store.configure_account_usernames(AccountUsernamePolicy::default());
    create("usr-bob", "bob@example.com").await;
    store
        .configure_account_usernames(AccountUsernamePolicy::from_config(runtime.config()).unwrap());
    store
        .fill_missing_account_usernames(None, 10, "system")
        .await
        .unwrap();
    assert_eq!(
        store
            .principal_account_username("usr-bob")
            .await
            .unwrap()
            .name
            .unwrap()
            .account_username,
        "bob"
    );
    store
        .set_account_username_setting(
            "usr-bob",
            &AccountUsernameSetting::ManualName("robert".into()),
            "admin",
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        store
            .principal_account_username("usr-bob")
            .await
            .unwrap()
            .name
            .unwrap()
            .account_username,
        "robert"
    );
    let token = "synthetic-identity-token-0123456789abcdef";
    store
        .set_identity_token("usr-alice", token, runtime.credential_key_ring().unwrap())
        .await
        .unwrap();
    let fingerprint = format!("sha256:{:x}", sha2::Sha256::digest(token.as_bytes()));
    let IdentityTokenResolution::Active(facts) = runtime
        .resolve_identity_token_fingerprint(&fingerprint)
        .await
        .unwrap()
    else {
        panic!("stored identity token must resolve without a Broker-token key")
    };
    assert_eq!(facts.subject.id, "alice");
    assert_eq!(facts.principal_id, "usr-alice");
}

#[test]
fn application_client_secrets_follow_the_caller_credential_rules() {
    let directory = tempfile::tempdir().unwrap();
    let secret = |name: &str, value: &str| {
        let path = directory.path().join(name);
        fs::write(&path, value).unwrap();
        format!("file:{}", path.display())
    };
    let mut config = application_config();
    config
        .applications
        .get_mut("example-runner")
        .unwrap()
        .client_secret_ref = Some(secret("one", "example-runner-client-secret-0123456789\n"));
    let loaded = RegisteredApplications::load(&config, &[]).unwrap();
    let application = loaded.get("example-runner").unwrap();
    assert_eq!(application.display_name(), "Example Runner");
    assert!(application.accepts_redirect_uri("https://runner.example.test/auth/broker/callback"));
    assert!(!application.accepts_redirect_uri("https://runner.example.test/auth/broker/callback/"));
    let terms = application.terms().unwrap();
    assert_eq!(
        (
            terms.read_only,
            terms.access_token_ttl_seconds,
            terms.refresh_idle_ttl_seconds
        ),
        (false, 8 * 60 * 60, 90 * 24 * 60 * 60)
    );
    assert!(
        loaded
            .authenticate("example-runner", "example-runner-client-secret-0123456789")
            .is_some()
    );
    assert!(
        loaded
            .authenticate("example-runner", "another-secret-0123456789")
            .is_none()
    );
    assert!(
        loaded
            .authenticate(
                "another-application",
                "example-runner-client-secret-0123456789"
            )
            .is_none()
    );
    // The secret never reaches Debug output.
    assert!(!format!("{loaded:?}").contains("client-secret"));

    let refused = |config: &BrokerConfig, others: &[&str], expected: &str| {
        let error = match RegisteredApplications::load(config, others).unwrap_err() {
            HostConfigError::Config(error) => error.errors().join("; "),
            other => other.to_string(),
        };
        assert!(error.contains(expected), "{error}");
        assert!(!error.contains("0123456789"), "{error}");
    };
    // Distinct from trusted caller credentials.
    refused(
        &config,
        &["example-runner-client-secret-0123456789"],
        "must be distinct",
    );
    let mut second = config.clone();
    let mut other = second.applications["example-runner"].clone();
    other.client_secret_ref = Some(secret("two", "example-runner-client-secret-0123456789"));
    second.applications.insert("second-runner".into(), other);
    refused(&second, &[], "must be distinct");
    for (value, expected) in [
        ("too-short", "16 to 1024 visible ASCII bytes"),
        (
            "contains a space 0123456789",
            "16 to 1024 visible ASCII bytes",
        ),
        (
            "aab_ai_0123456789abcdef",
            "reserved managed-token namespace",
        ),
    ] {
        let mut changed = config.clone();
        changed
            .applications
            .get_mut("example-runner")
            .unwrap()
            .client_secret_ref = Some(secret("bad", value));
        refused(&changed, &[], expected);
    }
    // Level none has no terms.
    let mut none = config.clone();
    none.applications.get_mut("example-runner").unwrap().connect = ApplicationConnectLevel::None;
    assert!(
        RegisteredApplications::load(&none, &[])
            .unwrap()
            .get("example-runner")
            .unwrap()
            .terms()
            .is_none()
    );
}

#[test]
fn rejects_provider_tenant_hosts_that_are_not_bare_hosts() {
    for invalid in [
        "Example.atlassian.net",
        "example.atlassian.net:443",
        "example.atlassian.net?x=1",
        "example.atlassian.net#fragment",
        " example.atlassian.net",
        "example.atlassian.net ",
        "example.atlassian.net\\path",
    ] {
        let mut config = sample_broker();
        config
            .providers
            .get_mut::<agent_access_jira::JiraProviderConfig>()
            .unwrap()
            .tenant_host = invalid.to_string();
        config
            .providers
            .get_mut::<agent_access_confluence::ConfluenceProviderConfig>()
            .unwrap()
            .tenant_host = invalid.to_string();
        let errors = validation_errors(validate_broker_config(&config));
        assert_contains(
            &errors,
            "providers.jira.tenant_host must be a lowercase, normalized bare host name",
        );
        assert_contains(
            &errors,
            "providers.confluence.tenant_host must be a lowercase, normalized bare host name",
        );
    }
}

#[test]
fn initial_admin_rejects_only_the_known_sample_password_placeholders() {
    let mut config = microsoft_oidc_broker();
    config.management.initial_admin.mode = "create_if_empty".to_string();
    config.management.initial_admin.principal_id = Some("bootstrap-admin".to_string());
    for password in [
        "change-me-on-first-login",
        "<insert-a-unique-generated-password>",
    ] {
        config.management.initial_admin.initial_password = Some(password.to_string());
        let errors = validation_errors(validate_broker_config(&config));
        assert_contains(
            &errors,
            "management.initial_admin.initial_password must replace the sample placeholder",
        );
        assert!(errors.iter().all(|error| !error.contains(password)));
    }

    // The check rejects exact documented sentinels, not a general password pattern.
    for password in [
        "generated-bootstrap-fixture-password",
        "Change-me-on-first-login",
        "prefix-change-me-on-first-login",
        "<insert-a-unique-generated-password>-suffix",
    ] {
        config.management.initial_admin.initial_password = Some(password.to_string());
        validate_broker_config(&config).unwrap();
    }
}

#[test]
fn browser_session_lifetime_is_bounded_independently_of_other_durations() {
    let mut config = microsoft_oidc_broker();
    assert_eq!(config.browser_auth.session_ttl, "8h");
    config.browser_auth.local_password.lockout_ttl = "1m".into();
    config.browser_auth.oidc.microsoft.flow_ttl = "2m".into();
    for ttl in [
        "300s", "5m", " 007d ", "7d", "2160h", "129600m", "90d", "7776000s",
    ] {
        config.browser_auth.session_ttl = ttl.into();
        validate_broker_config(&config).unwrap();
    }
    for ttl in [
        "0s",
        "299s",
        "4m",
        "7776001s",
        "91d",
        "18446744073709551615d",
        "",
        "never",
        "300",
        "7D",
        "-1h",
        "0.5h",
        "1h30m",
        "7 d",
    ] {
        config.browser_auth.session_ttl = ttl.into();
        let errors = validation_errors(validate_broker_config(&config));
        assert_contains(&errors, "browser_auth.session_ttl");
    }

    config.browser_auth.session_ttl = "7d".into();
    config
        .browser_auth
        .oidc
        .microsoft
        .directory_refresh_interval = "7d".into();
    config.browser_auth.oidc.microsoft.external_membership_ttl = "7d".into();
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(
        &errors,
        "browser_auth.oidc.microsoft.directory_refresh_interval",
    );
    assert_contains(
        &errors,
        "browser_auth.oidc.microsoft.external_membership_ttl",
    );
}

#[test]
fn browser_auth_validation_requires_backing_store_and_secret_refs() {
    let mut config = sample_broker();
    config.browser_auth.enabled = true;
    let errors = validate_broker_config(&config)
        .unwrap_err()
        .errors()
        .to_vec();
    assert_contains(&errors, "browser_auth.enabled requires managed_store");
    assert_contains(&errors, "browser_auth.enabled requires management.enabled");
    assert_contains(&errors, "browser_auth.enabled requires broker_tokens");
    assert_contains(
        &errors,
        "browser_auth.csrf_key_ref is required when browser_auth.enabled is true",
    );
    assert_contains(
        &errors,
        "browser_auth.local_password.enabled must be true when browser_auth.enabled is true",
    );

    enable_test_managed_store(&mut config);
    config
        .managed_store
        .as_mut()
        .unwrap()
        .require_registered_principal_for_invocation = true;
    config.management.enabled = true;
    config.broker_tokens = Some(BrokerTokensConfig {
        hash_key_ref: "env:AGENT_ACCESS_BROKER_TOKEN_HASH_KEY".to_string(),
        default_agent_invoke_ttl: Some("30d".to_string()),
        default_user_manage_ttl: Some("2h".to_string()),
        default_admin_ttl: Some("2h".to_string()),
        max_self_issued_agent_invoke_ttl: Some("30d".to_string()),
        ..Default::default()
    });
    config.browser_auth.csrf_key_ref = Some("env:AGENT_ACCESS_BROWSER_CSRF_KEY".to_string());
    config.browser_auth.local_password.enabled = true;
    config.browser_auth.local_password.pepper_ref =
        Some("env:AGENT_ACCESS_LOCAL_PASSWORD_PEPPER".to_string());

    validate_broker_config(&config).unwrap();

    let mut bad_cookie = config.clone();
    bad_cookie.browser_auth.session_cookie_name = "__host-aab_session".to_string();
    let errors = validate_broker_config(&bad_cookie)
        .unwrap_err()
        .errors()
        .to_vec();
    assert_contains(
        &errors,
        "browser_auth.session_cookie_name must not use __Host- or __Secure- prefixes",
    );

    let mut bad_return_path = config.clone();
    bad_return_path.browser_auth.allowed_return_paths = vec!["/ui/%2e%2e".to_string()];
    let errors = validate_broker_config(&bad_return_path)
        .unwrap_err()
        .errors()
        .to_vec();
    assert_contains(
        &errors,
        "browser_auth.allowed_return_paths entry \"/ui/%2e%2e\" must be a literal path without encoded characters",
    );

    let mut reserved_csrf_header = config.clone();
    reserved_csrf_header.browser_auth.csrf_header = "x-agent-access-context".to_string();
    let errors = validation_errors(validate_broker_config(&reserved_csrf_header));
    assert_contains(
        &errors,
        "browser_auth.csrf_header must not use reserved header X-Agent-Access-Context",
    );

    let mut production = config.clone();
    production.deployment.environment = "production".to_string();
    production.deployment.allow_production_anonymous = true;
    let errors = validate_broker_config(&production)
        .unwrap_err()
        .errors()
        .to_vec();
    assert_contains(
        &errors,
        "browser_auth.public_origin is required when browser_auth.enabled is true in production",
    );
    production.browser_auth.public_origin = Some("https://broker.example".to_string());
    validate_broker_config(&production).unwrap();
}

#[test]
fn microsoft_oidc_defaults_are_disabled_and_bounded() {
    let microsoft = MicrosoftOidcConfig::default();
    assert!(!microsoft.enabled);
    assert_eq!(microsoft.tenant_id, None);
    assert_eq!(microsoft.client_id, None);
    assert_eq!(microsoft.client_secret_ref, None);
    assert_eq!(microsoft.flow_key_ref, None);
    assert_eq!(microsoft.flow_ttl, "10m");
    assert_eq!(microsoft.max_pending_flows, 10_000);
    assert!(microsoft.jit_provisioning);
    assert_eq!(microsoft.external_membership_ttl, "8h");
}

#[test]
fn microsoft_oidc_accepts_the_strict_single_provider_configuration() {
    let config = microsoft_oidc_broker();
    validate_broker_config(&config).unwrap();
}

#[test]
fn microsoft_directory_config_checks_prerequisite_and_interval() {
    let mut config = microsoft_oidc_broker();
    for interval in ["5m", "1h", "24h"] {
        config
            .browser_auth
            .oidc
            .microsoft
            .directory_refresh_interval = interval.to_owned();
        validate_broker_config(&config).unwrap();
    }
    for interval in ["299s", "86401s", "never"] {
        config
            .browser_auth
            .oidc
            .microsoft
            .directory_refresh_interval = interval.to_owned();
        assert!(
            validation_errors(validate_broker_config(&config))
                .iter()
                .any(|message| message.contains("directory_refresh_interval"))
        );
    }
    config.browser_auth.oidc.microsoft.directory_enabled = true;
    config.browser_auth.oidc.microsoft.enabled = false;
    assert!(
        validation_errors(validate_broker_config(&config))
            .iter()
            .any(|message| message.contains("directory_enabled requires"))
    );
}

#[test]
fn microsoft_oidc_requires_managed_browser_auth_backing() {
    let mut config = microsoft_oidc_broker();
    config.browser_auth.enabled = false;
    config.identity.authority = "toml".to_string();
    disable_test_managed_store(&mut config);
    config.broker_tokens = None;
    config.management.enabled = false;
    config.browser_auth.local_password.enabled = false;

    let errors = validation_errors(validate_broker_config(&config));
    for expected in [
        "requires browser_auth.enabled",
        "requires identity.authority = managed",
        "requires managed_store",
        "requires broker_tokens",
        "requires management.enabled",
        "requires browser_auth.local_password.enabled",
    ] {
        assert_contains(&errors, expected);
    }
}

#[test]
fn microsoft_oidc_requires_canonical_tenant_and_client_uuids() {
    for invalid in [
        "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE",
        "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}",
        "aaaaaaaabbbbccccddddeeeeeeeeeeee",
        "not-a-uuid",
        " aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
    ] {
        let mut tenant = microsoft_oidc_broker();
        tenant.browser_auth.oidc.microsoft.tenant_id = Some(invalid.to_string());
        let errors = validation_errors(validate_broker_config(&tenant));
        assert_contains(
            &errors,
            "browser_auth.oidc.microsoft.tenant_id must be a canonical lowercase hyphenated UUID",
        );

        let mut client = microsoft_oidc_broker();
        client.browser_auth.oidc.microsoft.client_id = Some(invalid.to_string());
        let errors = validation_errors(validate_broker_config(&client));
        assert_contains(
            &errors,
            "browser_auth.oidc.microsoft.client_id must be a canonical lowercase hyphenated UUID",
        );
    }

    let mut missing = microsoft_oidc_broker();
    missing.browser_auth.oidc.microsoft.tenant_id = None;
    missing.browser_auth.oidc.microsoft.client_id = None;
    let errors = validation_errors(validate_broker_config(&missing));
    assert_contains(&errors, "browser_auth.oidc.microsoft.tenant_id is required");
    assert_contains(&errors, "browser_auth.oidc.microsoft.client_id is required");
}

#[test]
fn microsoft_oidc_validates_secret_reference_shapes() {
    for invalid in ["", "secret", "env:lowercase", "file:relative"] {
        let mut client_secret = microsoft_oidc_broker();
        client_secret.browser_auth.oidc.microsoft.client_secret_ref = Some(invalid.to_string());
        let errors = validation_errors(validate_broker_config(&client_secret));
        assert_contains(
            &errors,
            "browser_auth.oidc.microsoft.client_secret_ref must be env:NAME or file:/absolute/path",
        );

        let mut flow_key = microsoft_oidc_broker();
        flow_key.browser_auth.oidc.microsoft.flow_key_ref = Some(invalid.to_string());
        let errors = validation_errors(validate_broker_config(&flow_key));
        assert_contains(
            &errors,
            "browser_auth.oidc.microsoft.flow_key_ref must be env:NAME or file:/absolute/path",
        );
    }

    let mut missing = microsoft_oidc_broker();
    missing.browser_auth.oidc.microsoft.client_secret_ref = None;
    missing.browser_auth.oidc.microsoft.flow_key_ref = None;
    let errors = validation_errors(validate_broker_config(&missing));
    assert_contains(
        &errors,
        "browser_auth.oidc.microsoft.client_secret_ref is required",
    );
    assert_contains(
        &errors,
        "browser_auth.oidc.microsoft.flow_key_ref is required",
    );
}

#[test]
fn microsoft_oidc_resolves_renewal_only_for_finite_lifetimes() {
    for (value, expected) in [
        ("", (Some(28_800), true)),
        ("membership_renewal = false", (Some(28_800), false)),
        ("external_membership_ttl = ' 015m '", (Some(900), true)),
        (
            "external_membership_ttl = '24h'\nmembership_renewal = true",
            (Some(86_400), true),
        ),
        (
            "external_membership_ttl = '1d'\nmembership_renewal = false",
            (Some(86_400), false),
        ),
        ("external_membership_ttl = 'never'", (None, false)),
        (
            "external_membership_ttl = 'never'\nmembership_renewal = false",
            (None, false),
        ),
    ] {
        let config: MicrosoftOidcConfig = toml::from_str(value).unwrap();
        assert_eq!(config.membership_settings().unwrap(), expected, "{value}");
    }
    for directory_enabled in [true, false] {
        let mut config = microsoft_oidc_broker();
        let microsoft = &mut config.browser_auth.oidc.microsoft;
        microsoft.external_membership_ttl = "never".into();
        microsoft.membership_renewal = Some(true);
        microsoft.directory_enabled = directory_enabled;
        let errors = validation_errors(validate_broker_config(&config));
        assert_contains(&errors, "Remove membership_renewal or set it to false");
    }
}

#[test]
fn microsoft_oidc_enforces_flow_and_membership_bounds() {
    for ttl in ["2m", "15m"] {
        let mut config = microsoft_oidc_broker();
        config.browser_auth.oidc.microsoft.flow_ttl = ttl.to_string();
        validate_broker_config(&config).unwrap();
    }
    for ttl in ["119s", "16m", "never", "0m"] {
        let mut config = microsoft_oidc_broker();
        config.browser_auth.oidc.microsoft.flow_ttl = ttl.to_string();
        let errors = validation_errors(validate_broker_config(&config));
        assert_contains(&errors, "browser_auth.oidc.microsoft.flow_ttl");
    }

    for ttl in ["15m", "24h", "never"] {
        let mut config = microsoft_oidc_broker();
        config.browser_auth.oidc.microsoft.external_membership_ttl = ttl.to_string();
        validate_broker_config(&config).unwrap();
    }
    for ttl in ["899s", "25h", "NEVER", "0h"] {
        let mut config = microsoft_oidc_broker();
        config.browser_auth.oidc.microsoft.external_membership_ttl = ttl.to_string();
        let errors = validation_errors(validate_broker_config(&config));
        assert_contains(
            &errors,
            "browser_auth.oidc.microsoft.external_membership_ttl",
        );
    }

    for cap in [100, 100_000] {
        let mut config = microsoft_oidc_broker();
        config.browser_auth.oidc.microsoft.max_pending_flows = cap;
        validate_broker_config(&config).unwrap();
    }
    for cap in [0, 99, 100_001, u32::MAX] {
        let mut config = microsoft_oidc_broker();
        config.browser_auth.oidc.microsoft.max_pending_flows = cap;
        let errors = validation_errors(validate_broker_config(&config));
        assert_contains(
            &errors,
            "browser_auth.oidc.microsoft.max_pending_flows must be between 100 and 100000",
        );
    }
}

#[test]
fn microsoft_oidc_requires_https_except_loopback_development_and_test() {
    for environment in ["development", "test"] {
        for host in ["localhost", "127.0.0.1", "[::1]"] {
            let mut config = microsoft_oidc_broker();
            config.deployment.environment = environment.to_string();
            config.browser_auth.public_origin = Some(format!("http://{host}:8080"));
            validate_broker_config(&config).unwrap();
        }
    }

    for (environment, origin) in [
        ("production", "http://127.0.0.1:8080"),
        ("production", "http://[::1]:8080"),
        ("staging", "http://localhost:8080"),
        ("staging", "http://[::1]:8080"),
        ("development", "http://broker.example"),
        ("development", "http://127.0.0.2:8080"),
        ("development", "http://[::ffff:127.0.0.1]:8080"),
        ("development", "http://[2001:db8::1]:8080"),
    ] {
        let mut config = microsoft_oidc_broker();
        config.deployment.environment = environment.to_string();
        config.deployment.allow_production_anonymous = environment == "production";
        config.browser_auth.public_origin = Some(origin.to_string());
        let errors = validation_errors(validate_broker_config(&config));
        assert_contains(
            &errors,
            "browser_auth.public_origin must use https when Microsoft OIDC is enabled",
        );
    }

    let mut missing = microsoft_oidc_broker();
    missing.browser_auth.public_origin = None;
    let errors = validation_errors(validate_broker_config(&missing));
    assert_contains(
        &errors,
        "browser_auth.public_origin is required when Microsoft OIDC is enabled",
    );
}

#[test]
fn microsoft_directory_enabled_requires_microsoft_sign_in() {
    let mut config = microsoft_oidc_broker();
    config.browser_auth.oidc.microsoft.directory_enabled = true;
    assert!(validate_broker_config(&config).is_ok());
    config.browser_auth.oidc.microsoft.enabled = false;
    assert_contains(
        &validation_errors(validate_broker_config(&config)),
        "browser_auth.oidc.microsoft.directory_enabled requires Microsoft sign-in",
    );
}

#[test]
fn disabled_microsoft_oidc_does_not_require_provider_fields_or_secrets() {
    let mut config = sample_broker();
    config.browser_auth.oidc.microsoft = MicrosoftOidcConfig {
        enabled: false,
        tenant_id: Some("not-a-uuid".to_string()),
        client_id: None,
        client_secret_ref: Some("file:/definitely/missing".to_string()),
        flow_key_ref: None,
        flow_ttl: "invalid".to_string(),
        max_pending_flows: 0,
        jit_provisioning: true,
        external_membership_ttl: "invalid".to_string(),
        directory_enabled: false,
        directory_refresh_interval: "1h".to_owned(),
        membership_renewal: None,
    };
    validate_broker_config(&config).unwrap();
}

#[test]
fn microsoft_oidc_toml_rejects_generic_and_legacy_fields() {
    let sample =
        std::fs::read_to_string(workspace_root().join("agent-access-broker.sample.toml")).unwrap();
    for field in [
        "issuer = \"https://login.microsoftonline.com/common/v2.0\"",
        "redirect_path = \"/callback\"",
        "scopes = [\"openid\"]",
        "providers = []",
        "require_mapped_group = true",
    ] {
        let raw = format!("{sample}\n[browser_auth.oidc.microsoft]\nenabled = false\n{field}\n");
        let error = parse_test_config(&raw).unwrap_err();
        assert!(
            error.to_string().contains("unknown field"),
            "expected unknown-field error for {field:?}, got {error}"
        );
    }
}

#[test]
fn accepts_egress_proxy_config_at_global_and_service_scopes() {
    let mut config = sample_broker();
    config.network.egress_proxy = Some(EgressProxyConfig {
        url: "http://proxy.example:8080".to_string(),
        username_ref: None,
        password_ref: None,
    });
    config
        .providers
        .get_mut::<agent_access_jira::JiraProviderConfig>()
        .unwrap()
        .egress_proxy = Some(EgressProxyConfig {
        url: "https://jira-proxy.example:8443".to_string(),
        username_ref: Some("env:PROXY_USER".to_string()),
        password_ref: Some("file:/run/agent-access/proxy-password".to_string()),
    });
    config
        .providers
        .get_mut::<agent_access_confluence::ConfluenceProviderConfig>()
        .unwrap()
        .egress_proxy = Some(EgressProxyConfig {
        url: "http://confluence-proxy.example:8080".to_string(),
        username_ref: None,
        password_ref: None,
    });

    validate_broker_config(&config).unwrap();
}

#[test]
fn credential_input_schema_describes_required_basic_and_bearer_fields() {
    let basic = credential_input_schema("jira", "Jira", "atlassian-api-token", "basic_api_token")
        .expect("basic schema");
    assert_eq!(basic.connection, "jira");
    assert_eq!(basic.profile, "atlassian-api-token");
    assert_eq!(basic.credential_kind, "basic_api_token");
    assert_eq!(basic.fields.len(), 2);
    assert_eq!(basic.fields[0].name, "username");
    assert!(basic.fields[0].required);
    assert!(!basic.fields[0].secret);
    assert_eq!(basic.fields[0].prompt, "Jira username");
    assert_eq!(basic.fields[1].name, "token");
    assert!(basic.fields[1].required);
    assert!(basic.fields[1].secret);
    assert_eq!(basic.fields[1].prompt, "Jira API token");

    let cloudbees = credential_input_schema(
        "cloudbees_ci",
        "CloudBees CI",
        "cloudbees-ci-api-token",
        "basic_api_token",
    )
    .expect("CloudBees CI schema");
    assert_eq!(cloudbees.fields[0].prompt, "CloudBees CI username");
    assert_eq!(cloudbees.fields[1].prompt, "CloudBees CI API token");
    assert!(cloudbees.fields[1].secret);

    let bearer = credential_input_schema("github", "github", "http-bearer-token", "bearer_token")
        .expect("bearer schema");
    assert_eq!(bearer.fields.len(), 1);
    assert_eq!(bearer.fields[0].name, "token");
    assert!(bearer.fields[0].secret);
    assert_eq!(bearer.fields[0].prompt, "github bearer token");

    assert!(credential_input_schema("jira", "Jira", "unknown", "unknown").is_none());
}

#[test]
fn cloudbees_ci_config_requires_normalized_allowlisted_controller_roots() {
    let mut config = sample_cloudbees_config();
    validate_broker_config(&config).unwrap();

    let controller = config
        .providers
        .get_mut::<agent_access_cloudbees_ci::CloudbeesCiProviderConfig>()
        .unwrap()
        .controllers
        .get_mut("team-ci")
        .unwrap();
    controller.base_url = "https://ci.example.com/team-ci".into();
    assert_contains(
        &validation_errors(validate_broker_config(&config)),
        "must be a normalized URL ending in /",
    );

    let mut config = sample_cloudbees_config();
    config
        .providers
        .get_mut::<agent_access_cloudbees_ci::CloudbeesCiProviderConfig>()
        .unwrap()
        .allowed_upstream_hosts = vec!["https://other.example.com/**".into()];
    assert_contains(
        &validation_errors(validate_broker_config(&config)),
        "is not covered by providers.cloudbees_ci.allowed_upstream_hosts",
    );

    let mut config = sample_cloudbees_config();
    let controller = config
        .providers
        .get_mut::<agent_access_cloudbees_ci::CloudbeesCiProviderConfig>()
        .unwrap()
        .controllers
        .remove("team-ci")
        .unwrap();
    config
        .providers
        .get_mut::<agent_access_cloudbees_ci::CloudbeesCiProviderConfig>()
        .unwrap()
        .controllers
        .insert("Team CI".into(), controller);
    assert_contains(
        &validation_errors(validate_broker_config(&config)),
        "has an invalid alias",
    );
}

#[test]
fn cloudbees_log_scan_budget_is_bounded_by_global_response_limit() {
    let mut config = sample_cloudbees_config();
    let cap = config.limits.max_upstream_response_bytes;
    for budget in [0, cap + 1] {
        config
            .providers
            .get_mut::<CloudbeesCiProviderConfig>()
            .unwrap()
            .max_log_scan_bytes = budget;
        assert_contains(
            &validation_errors(validate_broker_config(&config)),
            "max_log_scan_bytes must be positive and no larger than limits.max_upstream_response_bytes",
        );
    }
    config
        .providers
        .get_mut::<CloudbeesCiProviderConfig>()
        .unwrap()
        .max_log_scan_bytes = cap;
    validate_broker_config(&config).unwrap();
}

#[test]
fn gitlab_log_scan_budget_is_bounded_by_global_response_limit() {
    let mut config = sample_broker();
    let cap = config.limits.max_upstream_response_bytes;
    for budget in [None, Some(cap), Some(0), Some(cap + 1)] {
        config
            .providers
            .get_mut::<agent_access_gitlab::GitlabProviderConfig>()
            .unwrap()
            .content
            .max_log_scan_bytes = budget;
        let validation = validate_broker_config(&config);
        if budget.is_some_and(|value| !(1..=cap).contains(&value)) {
            assert_contains(&validation_errors(validation), "max_log_scan_bytes");
        } else {
            validation.unwrap();
        }
    }
}

#[test]
fn jira_create_field_allowlist_is_bounded_and_canonical() {
    let mut config = sample_broker();
    for invalid_ids in [
        (1..=101).map(|id| format!("customfield_{id}")).collect(),
        vec!["customfield_1".into(), "customfield_1".into()],
        vec!["customfield_01".into()],
        vec![format!("customfield_{}", "1".repeat(117))],
    ] {
        config
            .providers
            .get_mut::<agent_access_jira::JiraProviderConfig>()
            .unwrap()
            .custom_fields
            .create_allowed_field_ids = invalid_ids;
        assert_contains(
            &validation_errors(validate_broker_config(&config)),
            "create_allowed_field_ids",
        );
    }
    config
        .providers
        .get_mut::<agent_access_jira::JiraProviderConfig>()
        .unwrap()
        .custom_fields
        .create_allowed_field_ids = vec![format!("customfield_{}", "1".repeat(116))];
    validate_broker_config(&config).unwrap();
}

#[test]
fn cloudbees_ci_credentials_and_actions_use_job_scope() {
    let mut config = sample_cloudbees_config();
    config.credentials.service.insert(
        "cloudbees_ci".into(),
        CredentialConfig {
            kind: "basic_api_token".into(),
            username_ref: Some("env:CLOUDBEES_CI_USERNAME".into()),
            token_ref: Some("env:CLOUDBEES_CI_API_TOKEN".into()),
            provider: None,
            path: None,
            read_only: None,
            connection: None,
            profile: None,
        },
    );
    let resources = select_resources(
        &mut config,
        CLOUDBEES_CI_JOB_RESOURCE.id().clone(),
        &[namespace("team-ci/payments")],
    );
    config.policy.grants.push(PolicyGrantConfig {
        subjects: vec!["group:anonymous".into()],
        service: "cloudbees_ci".into(),
        actions: vec!["build.artifact.download".into(), "build.trigger".into()],
        resources,
        execution_contexts: Some(vec!["default".into()]),
        credential_mode: "service".into(),
        priority: None,
    });
    validate_broker_config(&config).unwrap();
    let service = &configured_service_descriptors(&config)["cloudbees_ci"];
    assert_eq!(service.scope_types(), ["job".to_string()].into());
    for action in &service.actions {
        assert_eq!(action.required_scope_types(), ["job"]);
    }
    assert_eq!(
        service
            .action("build.artifact.download")
            .unwrap()
            .required_scope_types(),
        ["job"]
    );
    assert_eq!(
        profile_kind(&config, "cloudbees_ci", "cloudbees-ci-api-token"),
        Some("basic_api_token")
    );

    config
        .credentials
        .service
        .get_mut("cloudbees_ci")
        .unwrap()
        .kind = "bearer_token".into();
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(
        &errors,
        "credentials.service.cloudbees_ci.type must be basic_api_token",
    );
}

#[test]
fn rejects_invalid_egress_proxy_config_shapes() {
    let mut userinfo = sample_broker();
    userinfo.network.egress_proxy = Some(EgressProxyConfig {
        url: "https://user:pass@proxy.example".to_string(),
        username_ref: None,
        password_ref: None,
    });
    let errors = validation_errors(validate_broker_config(&userinfo));
    assert_contains(&errors, "must not include username or password");

    let mut path = sample_broker();
    path.network.egress_proxy = Some(EgressProxyConfig {
        url: "http://proxy.example/path".to_string(),
        username_ref: None,
        password_ref: None,
    });
    let errors = validation_errors(validate_broker_config(&path));
    assert_contains(&errors, "must be a proxy origin without a path");

    let mut cleartext_credentials = sample_broker();
    cleartext_credentials.network.egress_proxy = Some(EgressProxyConfig {
        url: "http://proxy.example".to_string(),
        username_ref: Some("env:PROXY_USER".to_string()),
        password_ref: Some("env:PROXY_PASSWORD".to_string()),
    });
    let errors = validation_errors(validate_broker_config(&cleartext_credentials));
    assert_contains(&errors, "require an https proxy URL");

    let mut half_credentials = sample_broker();
    half_credentials.network.egress_proxy = Some(EgressProxyConfig {
        url: "https://proxy.example".to_string(),
        username_ref: Some("env:PROXY_USER".to_string()),
        password_ref: None,
    });
    let errors = validation_errors(validate_broker_config(&half_credentials));
    assert_contains(&errors, "password_ref is required");

    let mut bad_secret_ref = sample_broker();
    bad_secret_ref.network.egress_proxy = Some(EgressProxyConfig {
        url: "https://proxy.example".to_string(),
        username_ref: Some("PROXY_USER".to_string()),
        password_ref: Some("env:PROXY_PASSWORD".to_string()),
    });
    let errors = validation_errors(validate_broker_config(&bad_secret_ref));
    assert_contains(
        &errors,
        "username_ref must use env:NAME or file:/absolute/path",
    );

    let mut query_fragment = sample_broker();
    query_fragment.network.egress_proxy = Some(EgressProxyConfig {
        url: "http://proxy.example?x=1#fragment".to_string(),
        username_ref: None,
        password_ref: None,
    });
    let errors = validation_errors(validate_broker_config(&query_fragment));
    assert_contains(&errors, "must not include a query");
    assert_contains(&errors, "must not include a fragment");
}

#[test]
fn egress_proxy_debug_redacts_url_userinfo_and_refs() {
    let config = EgressProxyConfig {
        url: "https://alice:s3cr3t@proxy.example:8443/path?x=1#fragment".to_string(),
        username_ref: Some("env:EGRESS_ACCOUNT".to_string()),
        password_ref: Some("env:EGRESS_SECRET".to_string()),
    };

    let debug = format!("{config:?}");
    assert!(debug.contains("https://proxy.example:8443"));
    assert!(debug.contains("<redacted>"));
    assert!(!debug.contains("alice"));
    assert!(!debug.contains("s3cr3t"));
    assert!(!debug.contains("EGRESS_ACCOUNT"));
    assert!(!debug.contains("EGRESS_SECRET"));
}

#[test]
fn rejects_unknown_config_fields() {
    let top_level = r#"
unknown = true

[identity]
mode = "anonymous"

[policy]
default_decision = "deny"

[limits]
upload_spool_dir = "upload-spool"
"#;
    assert!(parse_test_config(top_level).is_err());

    let nested = r#"
[identity]
mode = "anonymous"
legacy_header = "X-Old"

[policy]
default_decision = "deny"

[limits]
upload_spool_dir = "upload-spool"
"#;
    assert!(parse_test_config(nested).is_err());
}

#[test]
fn rejects_non_anonymous_identity_without_sources() {
    let mut config = sample_broker();
    config.identity.mode = "required".to_string();
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(&errors, "requires at least one identity source");
}

#[test]
fn rejects_removed_jwt_jwks_identity_source_type() {
    let mut config = sample_broker();
    config.identity.mode = "required".to_string();
    config.identity.sources = vec![IdentitySourceConfig {
        name: "primary".to_string(),
        kind: "jwt_jwks".to_string(),
        header: "Authorization".to_string(),
        scheme: "Bearer".to_string(),
        principals: vec![],
    }];

    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(
        &errors,
        "identity.sources.primary.type jwt_jwks has been removed",
    );
}

#[test]
fn identity_sources_reject_ambiguous_header_schemes() {
    let mut mixed_scheme = sample_broker();
    mixed_scheme.identity.mode = "required".to_string();
    mixed_scheme.identity.sources = vec![
        static_source(
            "raw-local",
            "Authorization",
            "raw",
            "alice",
            vec!["file:/run/agent-access/alice.token".to_string()],
        ),
        static_source(
            "bearer-local",
            "authorization",
            "Bearer",
            "bob",
            vec!["file:/run/agent-access/bob.token".to_string()],
        ),
    ];
    let errors = validation_errors(validate_broker_config(&mixed_scheme));
    assert_contains(&errors, "already configured with scheme raw");
}

#[test]
fn identity_sources_reject_duplicate_static_principals_and_missing_managed_store() {
    let mut duplicate_principal = sample_broker();
    duplicate_principal.identity.mode = "required".to_string();
    duplicate_principal.identity.sources = vec![
        static_source(
            "local-a",
            "Authorization",
            "Bearer",
            "alice",
            vec!["file:/run/agent-access/alice-a.token".to_string()],
        ),
        static_source(
            "local-b",
            "Authorization",
            "Bearer",
            "alice",
            vec!["file:/run/agent-access/alice-b.token".to_string()],
        ),
    ];
    let errors = validation_errors(validate_broker_config(&duplicate_principal));
    assert_contains(&errors, "principal alice is duplicated");

    let mut anonymous_principal = sample_broker();
    anonymous_principal.identity.mode = "required".to_string();
    anonymous_principal.identity.sources = vec![static_source(
        "local",
        "Authorization",
        "Bearer",
        "anonymous",
        vec!["file:/run/agent-access/anonymous.token".to_string()],
    )];
    let errors = validation_errors(validate_broker_config(&anonymous_principal));
    assert_contains(&errors, "principal anonymous is invalid");

    let mut broker_tokens = sample_broker();
    broker_tokens.identity.mode = "required".to_string();
    broker_tokens.identity.authority = "managed".to_string();
    broker_tokens.identity.sources = vec![IdentitySourceConfig {
        name: "broker".to_string(),
        kind: "broker_tokens".to_string(),
        header: "Authorization".to_string(),
        scheme: "Bearer".to_string(),
        principals: vec![],
    }];
    let errors = validation_errors(validate_broker_config(&broker_tokens));
    assert_contains(
        &errors,
        "broker_tokens is required when an identity source uses broker_tokens",
    );
    assert_contains(
        &errors,
        "managed_store is required when an identity source uses broker_tokens",
    );

    let mut token_ttl = sample_broker();
    token_ttl.broker_tokens = Some(BrokerTokensConfig {
        hash_key_ref: "env:AGENT_ACCESS_BROKER_TOKEN_HASH_KEY".to_string(),
        default_agent_invoke_ttl: Some("31d".to_string()),
        default_user_manage_ttl: Some("2h".to_string()),
        default_admin_ttl: Some("8h".to_string()),
        max_self_issued_agent_invoke_ttl: Some("30d".to_string()),
        ..Default::default()
    });
    let errors = validation_errors(validate_broker_config(&token_ttl));
    assert_contains(
        &errors,
        "broker_tokens.default_agent_invoke_ttl must not exceed broker_tokens.max_self_issued_agent_invoke_ttl",
    );
}

#[test]
fn broker_token_ttl_options_are_typed_ordered_and_validated() {
    let mut config = sample_broker();
    config.broker_tokens = Some(BrokerTokensConfig {
        hash_key_ref: "env:AGENT_ACCESS_BROKER_TOKEN_HASH_KEY".to_string(),
        default_agent_invoke_ttl: Some("37m".to_string()),
        default_user_manage_ttl: Some("41m".to_string()),
        default_admin_ttl: Some("43m".to_string()),
        max_self_issued_agent_invoke_ttl: Some("5h".to_string()),
        self_agent_invoke_ttl_options: vec![
            BrokerTokenTtlOption::Ttl("37m".to_string()),
            BrokerTokenTtlOption::Ttl("5h".to_string()),
            BrokerTokenTtlOption::Never,
        ],
        admin_agent_invoke_ttl_options: vec![
            BrokerTokenTtlOption::Ttl("37m".to_string()),
            BrokerTokenTtlOption::Never,
        ],
        user_manage_ttl_options: vec![BrokerTokenTtlOption::Ttl("41m".to_string())],
        admin_ttl_options: vec![BrokerTokenTtlOption::Ttl("43m".to_string())],
    });

    validate_broker_config(&config).unwrap();
    assert_eq!(
        config
            .broker_tokens
            .as_ref()
            .unwrap()
            .self_agent_invoke_ttl_options
            .iter()
            .map(BrokerTokenTtlOption::as_str)
            .collect::<Vec<_>>(),
        vec!["37m", "5h", "never"]
    );

    let tokens = config.broker_tokens.as_mut().unwrap();
    tokens.user_manage_ttl_options = vec![BrokerTokenTtlOption::Never];
    tokens.default_agent_invoke_ttl = Some("1h".to_string());
    tokens.self_agent_invoke_ttl_options = vec![
        BrokerTokenTtlOption::Ttl("37m".to_string()),
        BrokerTokenTtlOption::Ttl("5h".to_string()),
        BrokerTokenTtlOption::Ttl("300m".to_string()),
        BrokerTokenTtlOption::Ttl("6h".to_string()),
    ];
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(
        &errors,
        "broker_tokens.user_manage_ttl_options must not contain never",
    );
    assert_contains(&errors, "contains duplicate duration option \"300m\"");
    assert_contains(
        &errors,
        "option \"6h\" exceeds broker_tokens.max_self_issued_agent_invoke_ttl",
    );
    assert_contains(
        &errors,
        "effective broker_tokens.default_agent_invoke_ttl must appear",
    );
}

#[test]
fn identity_sources_reject_authority_mismatches() {
    let mut managed_static = sample_broker();
    managed_static.identity.mode = "required".to_string();
    managed_static.identity.authority = "managed".to_string();
    managed_static.identity.sources = vec![static_source(
        "local",
        "Authorization",
        "Bearer",
        "alice",
        vec!["file:/run/agent-access/alice.token".to_string()],
    )];
    let errors = validation_errors(validate_broker_config(&managed_static));
    assert_contains(
        &errors,
        "identity.sources.local.type static_principals is only valid when identity.authority = toml",
    );

    let mut toml_broker_tokens = sample_broker();
    toml_broker_tokens.identity.mode = "required".to_string();
    toml_broker_tokens.identity.sources = vec![IdentitySourceConfig {
        name: "broker".to_string(),
        kind: "broker_tokens".to_string(),
        header: "Authorization".to_string(),
        scheme: "Bearer".to_string(),
        principals: vec![],
    }];
    let errors = validation_errors(validate_broker_config(&toml_broker_tokens));
    assert_contains(
        &errors,
        "identity.sources.broker.type broker_tokens is only valid when identity.authority = managed",
    );
}

#[test]
fn managed_policy_authority_requires_managed_store_and_rejects_toml_grants() {
    let mut config = sample_broker();
    config.identity.authority = "managed".to_string();
    config.identity.groups.clear();
    config.policy.authority = "managed".to_string();

    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(&errors, "identity.authority managed requires managed_store");
    assert_contains(&errors, "policy.authority managed requires managed_store");
    assert_contains(
        &errors,
        "policy.grants must be empty when policy.authority = managed",
    );

    enable_test_managed_store(&mut config);
    config.policy.grants.clear();
    config.policy.resources.clear();
    config.policy.resource_groups.clear();
    validate_broker_config(&config).unwrap();
}

#[test]
fn policy_grant_subjects_accept_multiple_and_reject_invalid_shapes() {
    let mut config = sample_broker();
    config.policy.grants[0].subjects =
        vec!["group:anonymous".to_string(), "user:anonymous".to_string()];
    validate_broker_config(&config).unwrap();

    let mut empty_subjects = sample_broker();
    empty_subjects.policy.grants[0].subjects.clear();
    let errors = validation_errors(validate_broker_config(&empty_subjects));
    assert_contains(&errors, "policy.grants[0].subjects must not be empty");

    let mut duplicate_subjects = sample_broker();
    duplicate_subjects.policy.grants[0].subjects =
        vec!["group:anonymous".to_string(), "group:anonymous".to_string()];
    let errors = validation_errors(validate_broker_config(&duplicate_subjects));
    assert_contains(
        &errors,
        "policy.grants[0].subjects[1] duplicates an earlier subject",
    );

    let mut too_many_subjects = sample_broker();
    too_many_subjects.identity.groups = (0..=POLICY_GRANT_MAX_SUBJECTS)
        .map(|index| IdentityGroupConfig {
            id: format!("subject-group-{index}"),
            status: "active".to_string(),
            members: Vec::new(),
        })
        .collect();
    too_many_subjects.policy.grants[0].subjects = (0..=POLICY_GRANT_MAX_SUBJECTS)
        .map(|index| format!("group:subject-group-{index}"))
        .collect();
    let errors = validation_errors(validate_broker_config(&too_many_subjects));
    assert_contains(
        &errors,
        "policy.grants[0].subjects must contain at most 256 entries",
    );
}

#[test]
fn execution_context_value_type_enforces_canonical_safe_slugs() {
    for value in ["a", "default", "workstation-1", "internal_v2"] {
        let context = ExecutionContext::new(value).unwrap();
        assert_eq!(context.as_str(), value);
        assert_eq!(serde_json::to_value(&context).unwrap(), value);
        assert_eq!(
            serde_json::from_value::<ExecutionContext>(serde_json::json!(value)).unwrap(),
            context
        );
    }
    for value in [
        "",
        "External",
        " external",
        "external ",
        "1internal",
        "internal.external",
        "internal,external",
        "*",
        "éxternal",
    ] {
        assert!(ExecutionContext::new(value).is_err(), "accepted {value:?}");
    }
    assert!(ExecutionContext::new("a".repeat(EXECUTION_CONTEXT_MAX_LENGTH + 1)).is_err());
}

#[test]
fn agent_invoke_caveats_require_an_explicit_boolean_read_only_ceiling() {
    for read_only in [false, true] {
        let scopes = serde_json::json!({
            "readOnly": read_only,
            "allowedExecutionContexts": ["default"]
        });
        for parsed in [
            AgentInvokeTokenCaveats::parse_stored(&scopes),
            AgentInvokeTokenCaveats::parse_issuance(&scopes, None),
        ] {
            let parsed = parsed.unwrap();
            assert_eq!(parsed.read_only, read_only);
            assert_eq!(parsed.to_scopes_value(), scopes);
        }
    }
    for invalid in [
        serde_json::json!({"allowedExecutionContexts": ["default"]}),
        serde_json::json!({"allowedExecutionContexts": ["default"], "readOnly": null}),
        serde_json::json!({"allowedExecutionContexts": ["default"], "readOnly": 0}),
        serde_json::json!({"allowedExecutionContexts": ["default"], "readOnly": "true"}),
        serde_json::json!({"allowedExecutionContexts": ["default"], "read_only": true}),
    ] {
        assert!(
            AgentInvokeTokenCaveats::parse_stored(&invalid).is_err(),
            "{invalid}"
        );
        assert!(
            AgentInvokeTokenCaveats::parse_issuance(&invalid, None).is_err(),
            "{invalid}"
        );
    }
}

#[test]
fn agent_invoke_caveats_and_their_restrictions_are_objects_only() {
    let restrictions = |restriction| {
        serde_json::json!({"readOnly": true, "allowedServices": ["fake"],
            "allowedExecutionContexts": ["default"],
            "serviceRestrictions": {"fake": restriction}})
    };
    assert!(
        AgentInvokeTokenCaveats::parse_stored(&restrictions(
            serde_json::json!({"actions": ["read"], "resources": {"resourceIds": ["item"]}})
        ))
        .is_ok()
    );
    for positional in [
        serde_json::json!([true, ["fake"], ["default"]]),
        restrictions(serde_json::json!([["read"]])),
        restrictions(serde_json::json!({"actions": ["read"], "resources": [["item"]]})),
    ] {
        assert!(
            AgentInvokeTokenCaveats::parse_stored(&positional).is_err(),
            "{positional}"
        );
        assert!(
            AgentInvokeTokenCaveats::parse_issuance(&positional, None).is_err(),
            "{positional}"
        );
    }
}

#[test]
fn stored_agent_invoke_caveats_require_context_binding() {
    assert!(
        AgentInvokeTokenCaveats::parse_stored(
            &serde_json::json!({"readOnly":false,"allowedServices":["jira"]})
        )
        .is_err()
    );
    let valid = AgentInvokeTokenCaveats::parse_stored(&serde_json::json!({
        "allowedServices":["jira"], "readOnly": false, "allowedExecutionContexts":["internal"]
    }))
    .unwrap();
    assert_eq!(valid.allowed_services, Some(vec!["jira".to_string()]));
    assert!(valid.service_restrictions.is_none());
    for malformed in [
        serde_json::json!({"readOnly": false, "allowedExecutionContexts":null}),
        serde_json::json!({"readOnly": false, "allowedExecutionContexts":[]}),
        serde_json::json!({"readOnly": false, "allowedExecutionContexts":"internal"}),
        serde_json::json!({"readOnly": false, "allowedExecutionContexts":["internal","internal"]}),
        serde_json::json!({"readOnly": false, "allowedExecutionContexts":["Internal"]}),
        serde_json::json!({"allowedServices":null,"readOnly": false, "allowedExecutionContexts":["internal"]}),
        serde_json::json!({"allowedServices":[],"readOnly": false, "allowedExecutionContexts":["internal"]}),
        serde_json::json!({"allowedServices":["jira","jira"],"readOnly": false, "allowedExecutionContexts":["internal"]}),
        serde_json::json!({"allowedServices":["not a service"],"readOnly": false, "allowedExecutionContexts":["internal"]}),
        serde_json::json!({"serviceRestrictions":null,"readOnly": false, "allowedExecutionContexts":["internal"]}),
        serde_json::json!({"futureSecurityBoundary":true,"readOnly": false, "allowedExecutionContexts":["internal"]}),
    ] {
        assert!(
            AgentInvokeTokenCaveats::parse_stored(&malformed).is_err(),
            "accepted {malformed}"
        );
    }
}

#[test]
fn agent_invoke_service_restrictions_round_trip_canonically() {
    let caveats = AgentInvokeTokenCaveats::parse_stored(&serde_json::json!({
        "allowedServices":["confluence","gitlab"], "readOnly": false, "allowedExecutionContexts":["internal"],
        "serviceRestrictions":{
            "gitlab":{"actions":["project.view","commit.view"],"resources":{"resourceIds":["payments"],"resourceGroupIds":["engineering"]}},
            "confluence":{"actions":["search","page.view"],"resources":{"resourceIds":[],"resourceGroupIds":[]}}
        }
    })).unwrap();
    assert_eq!(
        caveats.to_scopes_value(),
        serde_json::json!({
            "allowedServices":["confluence","gitlab"], "readOnly": false, "allowedExecutionContexts":["internal"],
            "serviceRestrictions":{
                "gitlab":{"actions":["commit.view","project.view"],"resources":{"resourceIds":["payments"],"resourceGroupIds":["engineering"]}},
                "confluence":{"actions":["page.view","search"],"resources":{"resourceIds":[],"resourceGroupIds":[]}}
            }
        })
    );
    let follow = AgentInvokeTokenCaveats::parse_stored(&serde_json::json!({
        "allowedServices":["jira"], "readOnly": false, "allowedExecutionContexts":["internal"],
        "serviceRestrictions":{"jira":{"actions":["issue.view"]}}
    }))
    .unwrap();
    assert!(
        follow.service_restrictions.unwrap()["jira"]
            .resources
            .is_none()
    );
    assert!(
        caveats.service_restrictions.unwrap()["confluence"]
            .resources
            .is_some()
    );
}

#[test]
fn agent_invoke_service_restrictions_reject_invalid_structure() {
    for restriction in [
        serde_json::json!({"actions":[]}),
        serde_json::json!({"actions":["issue.view","issue.view"]}),
        serde_json::json!({"actions":["jira.issue.view"]}),
        serde_json::json!({"actions":["Issue View"]}),
        serde_json::json!({"actions":["issue.view"],"resources":null}),
        serde_json::json!({"actions":["issue.view"],"resources":{"resourceIds":["same","same"]}}),
        serde_json::json!({"actions":["issue.view"],"resources":{"resourceGroupIds":["same","same"]}}),
        serde_json::json!({"actions":["issue.view"],"resources":{"resourceIds":["*"]}}),
        serde_json::json!({"actions":["issue.view"],"resources":{"resourceIds":["not an id"]}}),
        serde_json::json!({"actions":["issue.view"],"resources":{"resourceIds":null}}),
        serde_json::json!({"actions":["issue.view"],"resources":{"project":["ENG"]}}),
        serde_json::json!({"actions":["issue.view"],"resourceScopes":{"project":["ENG"]}}),
        serde_json::json!({"actions":["issue.view"],"resources":{},"futureBoundary":true}),
    ] {
        let malformed = serde_json::json!({"allowedServices":["jira"],"readOnly": false, "allowedExecutionContexts":["internal"],"serviceRestrictions":{"jira":restriction}});
        assert!(
            AgentInvokeTokenCaveats::parse_stored(&malformed).is_err(),
            "accepted {malformed}"
        );
    }
    for malformed in [
        serde_json::json!({"allowedServices":["jira"],"readOnly": false, "allowedExecutionContexts":["internal"],"serviceRestrictions":{}}),
        serde_json::json!({"readOnly": false, "allowedExecutionContexts":["internal"],"serviceRestrictions":{"jira":{"actions":["issue.view"]}}}),
        serde_json::json!({"allowedServices":["jira"],"readOnly": false, "allowedExecutionContexts":["internal"],"serviceRestrictions":{"confluence":{"actions":["page.view"]}}}),
        serde_json::json!({"allowedServices":["jira"],"readOnly": false, "allowedExecutionContexts":["internal"],"serviceRestrictions":{"not a service":{"actions":["issue.view"]}}}),
    ] {
        assert!(
            AgentInvokeTokenCaveats::parse_stored(&malformed).is_err(),
            "accepted {malformed}"
        );
    }
}

#[test]
fn new_agent_invoke_caveats_are_finite_and_configured() {
    let configured = ExecutionContextConfig {
        allowed_values: vec!["workstation".to_string(), "external".to_string()],
        default_context: None,
    };
    let issued = AgentInvokeTokenCaveats::parse_issuance(
        &serde_json::json!({
            "allowedServices": ["jira", "confluence"],
            "readOnly": false, "allowedExecutionContexts": ["workstation", "external"]
        }),
        Some(&configured),
    )
    .unwrap();
    assert_eq!(
        issued.to_scopes_value(),
        serde_json::json!({
            "allowedServices": ["jira", "confluence"],
            "readOnly": false, "allowedExecutionContexts": ["workstation", "external"]
        })
    );

    assert!(matches!(
        AgentInvokeTokenCaveats::parse_issuance(
            &serde_json::json!({"readOnly":false,"allowedServices": ["jira"]}),
            Some(&configured),
        ),
        Err(AgentInvokeTokenCaveatError::ExecutionContextsRequired)
    ));
    assert!(matches!(
        AgentInvokeTokenCaveats::parse_issuance(
            &serde_json::json!({"readOnly": false, "allowedExecutionContexts": ["internal"]}),
            Some(&configured),
        ),
        Err(AgentInvokeTokenCaveatError::ExecutionContextNotConfigured { context })
            if context == "internal"
    ));
    AgentInvokeTokenCaveats::parse_issuance(
        &serde_json::json!({
            "readOnly": false, "allowedExecutionContexts": ["workstation", "external"]
        }),
        Some(&configured),
    )
    .unwrap();
    AgentInvokeTokenCaveats::parse_issuance(
        &serde_json::json!({"readOnly": false, "allowedExecutionContexts": ["external"]}),
        Some(&configured),
    )
    .unwrap();

    AgentInvokeTokenCaveats::parse_issuance(
        &serde_json::json!({"readOnly": false, "allowedExecutionContexts": ["default"]}),
        None,
    )
    .unwrap();
    assert!(matches!(
        AgentInvokeTokenCaveats::parse_issuance(
            &serde_json::json!({"readOnly": false, "allowedExecutionContexts": ["external"]}),
            None,
        ),
        Err(AgentInvokeTokenCaveatError::ExecutionContextNotConfigured { context })
            if context == "external"
    ));
}

#[test]
fn execution_context_config_validates_registry_and_fixed_header_contract() {
    let mut valid = sample_broker();
    configure_execution_contexts(
        &mut valid,
        &["default", "workstation", "internal", "external"],
        Some("default"),
        "default",
    );
    validate_broker_config(&valid).unwrap();

    let mut invalid = valid.clone();
    invalid.execution_context = Some(ExecutionContextConfig {
        allowed_values: vec![
            "External".to_string(),
            "internal".to_string(),
            "internal".to_string(),
        ],
        default_context: Some("missing".to_string()),
    });
    let errors = validation_errors(validate_broker_config(&invalid));
    assert_contains(
        &errors,
        "execution_context.allowed_values[0] must match ^[a-z][a-z0-9_-]{0,63}$",
    );
    assert_contains(
        &errors,
        "execution_context.allowed_values[2] duplicates an earlier value",
    );
    assert_contains(
        &errors,
        "execution_context.default_context must appear in execution_context.allowed_values",
    );

    let mut empty = sample_broker();
    empty.execution_context = Some(ExecutionContextConfig {
        allowed_values: Vec::new(),
        default_context: None,
    });
    let errors = validation_errors(validate_broker_config(&empty));
    assert_contains(
        &errors,
        "execution_context.allowed_values must not be empty",
    );

    let mut too_many = sample_broker();
    too_many.execution_context = Some(ExecutionContextConfig {
        allowed_values: (0..=EXECUTION_CONTEXT_MAX_VALUES)
            .map(|index| format!("context-{index}"))
            .collect(),
        default_context: None,
    });
    let errors = validation_errors(validate_broker_config(&too_many));
    assert_contains(
        &errors,
        "execution_context.allowed_values must contain at most 64 entries",
    );

    let raw = r#"
            [execution_context]
            header = "X-Other-Context"
            allowed_values = ["default"]

            [identity]
            mode = "anonymous"
            authority = "toml"

            [policy]
            authority = "toml"

            [limits]
            upload_spool_dir = "upload-spool"
        "#;
    let error = parse_test_config(raw).unwrap_err();
    assert!(error.to_string().contains("unknown field `header`"));
}

#[test]
fn execution_context_header_is_reserved_for_identity_sources() {
    let mut config = sample_broker();
    config.identity.mode = "required".to_string();
    config.identity.sources = vec![static_source(
        "reserved",
        "x-agent-access-context",
        "raw",
        "alice",
        vec!["file:/run/agent-access/alice.token".to_string()],
    )];

    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(
        &errors,
        "identity.sources.reserved.header must not use reserved header X-Agent-Access-Context",
    );
}

#[test]
fn browser_session_name_is_reserved_for_identity_sources() {
    for name in ["browser-session", "Browser-Session"] {
        let mut config = sample_broker();
        config.identity.mode = "required".to_string();
        config.identity.authority = "managed".to_string();
        config.identity.sources = vec![IdentitySourceConfig {
            name: name.to_string(),
            kind: "broker_tokens".to_string(),
            header: "Authorization".to_string(),
            scheme: "Bearer".to_string(),
            principals: vec![],
        }];
        let errors = validation_errors(validate_broker_config(&config));
        assert_contains(
            &errors,
            &format!(
                "identity.sources.{name}.name browser-session is reserved for portal browser sessions"
            ),
        );
    }

    let mut config = sample_broker();
    config.identity.mode = "required".to_string();
    config.identity.sources = vec![static_source(
        "browser-sessions",
        "Authorization",
        "Bearer",
        "alice",
        vec!["file:/run/agent-access/alice.token".to_string()],
    )];
    assert!(validate_broker_config(&config).is_ok());
}

#[test]
fn toml_grant_context_omission_is_compatibility_only() {
    let parsed = parse_test_config(
        r#"
                [execution_context]
                allowed_values = ["internal", "external"]

                [identity]
                mode = "anonymous"
                authority = "toml"

                [policy]
                authority = "toml"

                [[policy.grants]]
                subjects = ["group:anonymous"]
                service = "fake"
                execution_contexts = ["external"]
                credential_mode = "service"

                [limits]
                upload_spool_dir = "upload-spool"
            "#,
    )
    .unwrap();
    assert_eq!(
        parsed.policy.grants[0].execution_contexts.as_deref(),
        Some(["external".to_string()].as_slice())
    );

    let mut compatibility = sample_broker();
    compatibility.execution_context = None;
    for resource in &mut compatibility.policy.resources {
        resource.allowed_execution_contexts = vec!["default".to_string()];
    }
    for grant in &mut compatibility.policy.grants {
        grant.execution_contexts = None;
    }
    assert!(compatibility.execution_context.is_none());
    assert!(
        compatibility
            .policy
            .grants
            .iter()
            .all(|grant| grant.execution_contexts.is_none())
    );
    validate_broker_config(&compatibility).unwrap();

    let mut configured = compatibility.clone();
    configured.execution_context = Some(ExecutionContextConfig {
        allowed_values: vec!["default".to_string(), "external".to_string()],
        default_context: Some("default".to_string()),
    });
    let errors = validation_errors(validate_broker_config(&configured));
    assert_contains(
        &errors,
        "policy.grants[0].execution_contexts is required when execution_context is configured",
    );

    for grant in &mut configured.policy.grants {
        grant.execution_contexts = Some(vec!["default".to_string()]);
    }
    validate_broker_config(&configured).unwrap();
}

#[test]
fn toml_grant_execution_contexts_reject_invalid_lists() {
    let mut config = sample_broker();
    configure_execution_contexts(&mut config, &["internal", "external"], None, "internal");
    config.policy.grants[0].execution_contexts = Some(Vec::new());
    config.policy.grants[1].execution_contexts = Some(vec![
        "external".to_string(),
        "external".to_string(),
        "External".to_string(),
        "unknown".to_string(),
    ]);

    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(
        &errors,
        "policy.grants[0].execution_contexts must not be empty",
    );
    assert_contains(
        &errors,
        "policy.grants[1].execution_contexts[1] duplicates an earlier value",
    );
    assert_contains(
        &errors,
        "policy.grants[1].execution_contexts[2] must match ^[a-z][a-z0-9_-]{0,63}$",
    );
    assert_contains(
        &errors,
        "policy.grants[1].execution_contexts[3] references unconfigured execution context unknown",
    );
}

#[test]
fn disjoint_execution_contexts_remove_static_and_containment_ambiguity() {
    let mut config = sample_broker();
    config.credentials.per_user.insert(
        "jira".to_string(),
        jira_per_user_credential("/etc/agent-access/jira-user-credentials.json"),
    );
    configure_execution_contexts(
        &mut config,
        &["internal", "external", "workstation"],
        None,
        "internal",
    );
    config.policy.grants[0].actions = vec!["search".to_string()];
    config.policy.grants[0].resources = select_resources(
        &mut config,
        agent_access_jira::JIRA_PROJECT_RESOURCE.id().clone(),
        &[ResourceSelector::All],
    );
    config.policy.grants[0].execution_contexts = Some(vec!["external".to_string()]);

    let mut per_user = config.policy.grants[0].clone();
    per_user.credential_mode = "per_user".to_string();
    per_user.execution_contexts = Some(vec!["internal".to_string()]);
    config.policy.grants.push(per_user.clone());
    validate_broker_config(&config).unwrap();

    config.policy.grants[0].execution_contexts =
        Some(vec!["external".to_string(), "workstation".to_string()]);
    config.policy.grants.last_mut().unwrap().execution_contexts =
        Some(vec!["internal".to_string(), "workstation".to_string()]);
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(&errors, "ambiguous credential mode precedence");
    assert_contains(&errors, "overlapping project scope values");
}

#[test]
fn policy_grant_toml_requires_subjects_and_rejects_singular_subject() {
    let missing_subjects = r#"
[identity]
mode = "anonymous"
authority = "toml"

[policy]
authority = "toml"
default_decision = "deny"

[[policy.grants]]
service = "jira"
actions = ["issue.view"]
resources = { resource_ids = [] }
credential_mode = "service"

[limits]
upload_spool_dir = "upload-spool"
"#;
    let error = parse_test_config(missing_subjects).unwrap_err();
    assert!(error.to_string().contains("missing field `subjects`"));

    let singular_subject = r#"
[identity]
mode = "anonymous"
authority = "toml"

[policy]
authority = "toml"
default_decision = "deny"

[[policy.grants]]
subject = "group:anonymous"
service = "jira"
actions = ["issue.view"]
resources = { resource_ids = [] }
credential_mode = "service"

[limits]
upload_spool_dir = "upload-spool"
"#;
    let error = parse_test_config(singular_subject).unwrap_err();
    assert!(error.to_string().contains("unknown field `subject`"));
}

#[test]
fn old_accepted_tokens_and_verifiers_shape_is_rejected() {
    let legacy = r#"
[identity]
mode = "required"

[[identity.accepted_tokens]]
name = "raw"
header = "X-Agent-Access-Identity-Token"
scheme = "raw"
verifier = "local"

[identity.verifiers.local]
type = "static_token"
token_ref = "file:/run/agent-access/alice.token"
subject = "alice"

[policy]
default_decision = "deny"

[limits]
upload_spool_dir = "upload-spool"
"#;
    assert!(parse_test_config(legacy).is_err());
}

#[test]
fn rejects_redundant_service_prefixed_actions() {
    let mut config = sample_broker();
    config.policy.grants[0].actions = vec!["jira.issue.view".to_string()];
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(&errors, "must not repeat service prefix");
}

#[test]
fn rejects_unknown_jira_action_grant() {
    let mut config = sample_broker();
    for action in ["transition.run", "issue.custom_field.set"] {
        config.policy.grants[0].actions = vec![action.to_string()];
        let errors = validation_errors(validate_broker_config(&config));
        assert_contains(
            &errors,
            &format!("action {action} is unknown for service jira"),
        );
    }
}

/// A cloud ID gives Jira its gateway route and with it the scoped API token
/// and bearer profiles, whatever the allowlist says. A look-alike gateway
/// host does not cover that route, so gateway credentials then fail
/// validation naming the uncovered base.
#[test]
fn atlassian_gateway_profiles_follow_the_cloud_id_and_need_the_exact_gateway_host() {
    let mut config = sample_broker();
    let jira = config
        .providers
        .get_mut::<agent_access_jira::JiraProviderConfig>()
        .unwrap();
    jira.cloud_id = None;
    for profile in ["atlassian-scoped-api-token", "atlassian-bearer-token"] {
        assert_eq!(profile_kind(&config, "jira", profile), None, "{profile}");
    }

    let jira = config
        .providers
        .get_mut::<agent_access_jira::JiraProviderConfig>()
        .unwrap();
    jira.cloud_id = Some("11111111-2222-4333-8444-555555555555".to_string());
    jira.allowed_upstream_hosts = vec![
        "https://example.atlassian.net/rest/api/3/**".to_string(),
        "https://api.atlassian.com.example.net/ex/jira/**".to_string(),
    ];
    assert_eq!(
        profile_kind(&config, "jira", "atlassian-scoped-api-token"),
        Some("basic_api_token")
    );
    assert_eq!(
        profile_kind(&config, "jira", "atlassian-bearer-token"),
        Some("bearer_token")
    );
    use_bearer_service_and_lookup_credentials(&mut config, "jira");
    let errors = validation_errors(validate_broker_config(&config));
    for source in ["credentials.service.jira", "credentials.lookup.jira"] {
        assert_contains(
            &errors,
            &format!(
                "{source} (type bearer_token) takes the Atlassian gateway route, but providers.jira.allowed_upstream_hosts does not cover https://api.atlassian.com/ex/jira/11111111-2222-4333-8444-555555555555/rest/api/3/"
            ),
        );
    }
}

#[test]
fn validates_jira_comment_config_limits_and_prefixes() {
    let mut config = sample_broker();
    let comments = &mut config
        .providers
        .get_mut::<agent_access_jira::JiraProviderConfig>()
        .unwrap()
        .comments;
    comments.max_results = 0;
    comments.max_property_value_bytes = 32_769;
    comments.allowed_property_key_prefixes = vec![
        "".to_string(),
        "jira.".to_string(),
        "agent-access.".to_string(),
        "agent-access.".to_string(),
        "bad prefix".to_string(),
        "bad/prefix".to_string(),
    ];

    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(
        &errors,
        "providers.jira.comments.max_results must be non-zero",
    );
    assert_contains(
        &errors,
        "providers.jira.comments.max_property_value_bytes must not exceed 32768",
    );
    assert_contains(&errors, "contains invalid prefix");
    assert_contains(&errors, "contains reserved prefix jira.");
    assert_contains(&errors, "contains duplicate prefix agent-access.");
}

#[test]
fn validates_jira_issue_link_config_and_exposes_project_scope_only() {
    let mut config = sample_broker();
    let issue_links = &mut config
        .providers
        .get_mut::<agent_access_jira::JiraProviderConfig>()
        .unwrap()
        .issue_links;
    issue_links.dependency_link_type = String::new();
    issue_links.dependency_outward = "blocks\nsecret".to_string();
    issue_links.dependency_inward = "   ".to_string();

    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(
        &errors,
        "providers.jira.issue_links.dependency_link_type must not be empty",
    );
    assert_contains(
        &errors,
        "providers.jira.issue_links.dependency_outward must not contain control characters",
    );
    assert_contains(
        &errors,
        "providers.jira.issue_links.dependency_inward must not be empty",
    );

    let valid_config = sample_broker();
    let capabilities = agent_access_jira::jira_descriptor(
        valid_config
            .providers
            .get::<agent_access_jira::JiraProviderConfig>()
            .unwrap(),
    );
    assert!(!capabilities.resource_scopes.contains_key("issue"));
    assert_eq!(
        capabilities.resource_scopes["project"]
            .as_scalar()
            .unwrap()
            .0,
        agent_access_jira::JIRA_PROJECT_RESOURCE.id()
    );
}

#[test]
fn validates_jira_comment_visibility_allowlist_shapes() {
    let mut config = sample_broker();
    config
        .providers
        .get_mut::<agent_access_jira::JiraProviderConfig>()
        .unwrap()
        .comments
        .allowed_visibility = vec![
        agent_access_jira::JiraCommentVisibilityConfig {
            visibility_type: "group".to_string(),
            value: None,
            identifier: None,
        },
        agent_access_jira::JiraCommentVisibilityConfig {
            visibility_type: "role".to_string(),
            value: None,
            identifier: None,
        },
        agent_access_jira::JiraCommentVisibilityConfig {
            visibility_type: "team".to_string(),
            value: Some("Developers".to_string()),
            identifier: None,
        },
        agent_access_jira::JiraCommentVisibilityConfig {
            visibility_type: "role".to_string(),
            value: Some("Developers".to_string()),
            identifier: None,
        },
        agent_access_jira::JiraCommentVisibilityConfig {
            visibility_type: "role".to_string(),
            value: Some("Developers".to_string()),
            identifier: None,
        },
        agent_access_jira::JiraCommentVisibilityConfig {
            visibility_type: "group".to_string(),
            value: Some("Developers".to_string()),
            identifier: Some("group-id".to_string()),
        },
        agent_access_jira::JiraCommentVisibilityConfig {
            visibility_type: "group".to_string(),
            value: Some("Engineering".to_string()),
            identifier: Some("group-id".to_string()),
        },
    ];

    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(
        &errors,
        "providers.jira.comments.allowed_visibility group entries require identifier",
    );
    assert_contains(
        &errors,
        "providers.jira.comments.allowed_visibility role entries require value",
    );
    assert_contains(
        &errors,
        "providers.jira.comments.allowed_visibility type must be role or group",
    );
    assert_contains(
        &errors,
        "providers.jira.comments.allowed_visibility contains duplicate entry",
    );
}

#[test]
fn rejects_lookup_credentials_without_read_only_proof() {
    let mut config = sample_broker();
    config.credentials.lookup.get_mut("jira").unwrap().read_only = None;
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(&errors, "read_only must be true");
}

#[test]
fn rejects_jira_scope_lookup_actions_without_lookup_credentials() {
    let mut config = sample_broker();
    config.credentials.lookup.remove("jira");
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(&errors, "requires credentials.lookup.jira");
}

#[test]
fn rejects_confluence_scope_lookup_actions_without_lookup_credentials() {
    let mut config = sample_broker();
    config.credentials.lookup.remove("confluence");
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(&errors, "requires credentials.lookup.confluence");
}

#[test]
fn rejects_confluence_draft_grants_without_stable_broker_token_hash_key() {
    let mut config = sample_broker();
    let confluence_grant = config
        .policy
        .grants
        .iter_mut()
        .find(|grant| grant.service == "confluence")
        .unwrap();
    confluence_grant.actions = vec!["page.draft.create".to_string()];

    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(
        &errors,
        "policy grants for confluence.page.draft.create issue durable handles and require broker_tokens.hash_key_ref",
    );

    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("broker-token-hash-key");
    std::fs::write(
        &key_path,
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7_u8; 32]),
    )
    .unwrap();
    config.broker_tokens = Some(BrokerTokensConfig {
        hash_key_ref: format!("file:{}", key_path.display()),
        default_agent_invoke_ttl: None,
        default_user_manage_ttl: None,
        default_admin_ttl: None,
        max_self_issued_agent_invoke_ttl: None,
        ..Default::default()
    });

    validate_broker_config(&config).unwrap();
}

#[test]
fn rejects_non_https_credentialed_upstream() {
    let mut config = sample_broker();
    config
        .providers
        .get_mut::<agent_access_jira::JiraProviderConfig>()
        .unwrap()
        .allowed_upstream_hosts = vec!["http://example.atlassian.net/rest/api/3/**".to_string()];
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(&errors, "must use https");
}

/// Classic service and lookup credentials take the site route beside the
/// gateway: the sample allowlists both routes and its classic credentials
/// validate.
#[test]
fn accepts_classic_service_and_lookup_credentials_beside_the_gateway() {
    let config = sample_broker();
    let jira = config
        .providers
        .get::<agent_access_jira::JiraProviderConfig>()
        .unwrap();
    assert!(
        jira.allowed_upstream_hosts
            .iter()
            .any(|pattern| pattern.starts_with("https://api.atlassian.com/"))
    );
    for credentials in [&config.credentials.service, &config.credentials.lookup] {
        assert_eq!(credentials["jira"].kind, "basic_api_token");
        assert_eq!(credentials["confluence"].kind, "basic_api_token");
    }
    validate_broker_config(&config).unwrap();
}

#[test]
fn accepts_jira_per_user_grants_when_configured() {
    let mut config = sample_broker();
    config.credentials.per_user.insert(
        "jira".to_string(),
        jira_per_user_credential("/etc/agent-access/jira-user-credentials.json"),
    );
    config.policy.grants[0].credential_mode = "per_user".to_string();

    validate_broker_config(&config).unwrap();
}

#[test]
fn rejects_the_removed_per_user_credential_types_and_fields() {
    // `credential_name` is no longer a credential field.
    let raw = format!(
        "{MINIMAL_BROKER_CONFIG}\n[credentials.per_user.jira]\ntype = \"connection\"\nconnection = \"jira\"\ncredential_name = \"default\"\n"
    );
    assert!(parse_test_config(&raw).is_err());
    // `profile` names only a shared credential's token profile.
    let mut config = sample_broker();
    enable_test_managed_store(&mut config);
    let mut credential = connection_per_user_credential("jira");
    credential.profile = Some("atlassian-api-token".to_string());
    use_connection(
        &mut config,
        "jira",
        token_connection("atlassian-api-token"),
        &["jira"],
    );
    config
        .credentials
        .per_user
        .insert("jira".to_string(), credential);
    assert_contains(
        &validation_errors(validate_broker_config(&config)),
        "credentials.per_user.jira.profile is supported only for credentials.service and credentials.lookup entries of type basic_api_token or bearer_token",
    );
    // The per-user `managed_store` and `oauth` types are gone.
    for kind in ["managed_store", "oauth"] {
        let mut config = sample_broker();
        enable_test_managed_store(&mut config);
        let mut credential = connection_per_user_credential("jira");
        credential.kind = kind.to_string();
        credential.connection = None;
        config
            .credentials
            .per_user
            .insert("jira".to_string(), credential);
        let errors = validation_errors(validate_broker_config(&config));
        assert_contains(
            &errors,
            "credentials.per_user.jira.type must be connection or secret_store for per_user credentials",
        );
        assert_contains(
            &errors,
            &format!(
                "credentials.per_user.jira.type {kind} is unsupported; expected basic_api_token, bearer_token, secret_store, or connection"
            ),
        );
    }
}

#[test]
fn rejects_static_per_user_credentials() {
    for service in ["jira", "confluence"] {
        for credential in [
            CredentialConfig {
                kind: "basic_api_token".to_string(),
                username_ref: Some(format!("env:{service}_ALICE_USERNAME")),
                token_ref: Some(format!("env:{service}_ALICE_API_TOKEN")),
                provider: None,
                path: None,
                read_only: None,
                connection: None,
                profile: None,
            },
            CredentialConfig {
                kind: "bearer_token".to_string(),
                username_ref: None,
                token_ref: Some(format!("env:{service}_ALICE_BEARER_TOKEN")),
                provider: None,
                path: None,
                read_only: None,
                connection: None,
                profile: None,
            },
        ] {
            let mut config = sample_broker();
            config
                .credentials
                .per_user
                .insert(service.to_string(), credential);

            let errors = validation_errors(validate_broker_config(&config));
            assert_contains(
                &errors,
                &format!(
                    "credentials.per_user.{service}.type must be connection or secret_store for per_user credentials"
                ),
            );
        }
    }
}

#[test]
fn rejects_jira_per_user_grants_when_mode_is_unconfigured() {
    let mut config = sample_broker();
    config.policy.grants[0].credential_mode = "per_user".to_string();

    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(
        &errors,
        "uses per_user credentials for jira but they are not configured",
    );
}

#[test]
fn accepts_jira_finite_per_user_lookup_actions_without_lookup_credentials() {
    let mut config = sample_broker();
    config.credentials.per_user.insert(
        "jira".to_string(),
        jira_per_user_credential("/etc/agent-access/jira-user-credentials.json"),
    );
    config.credentials.lookup.remove("jira");
    config.policy.grants[0].actions = vec!["issue.view".to_string()];
    config.policy.grants[0].credential_mode = "per_user".to_string();

    validate_broker_config(&config).unwrap();
}

#[test]
fn accepts_confluence_finite_per_user_lookup_actions_without_lookup_credentials() {
    let mut config = sample_broker();
    config.credentials.per_user.insert(
        "confluence".to_string(),
        jira_per_user_credential("/etc/agent-access/confluence-user-credentials.json"),
    );
    config.credentials.lookup.remove("confluence");
    config.policy.grants[1].actions = vec!["page.view".to_string()];
    config.policy.grants[1].credential_mode = "per_user".to_string();

    validate_broker_config(&config).unwrap();
}

#[test]
fn jira_comment_formats_allow_an_empty_disabled_set() {
    let mut config = sample_broker();
    config
        .providers
        .get_mut::<agent_access_jira::JiraProviderConfig>()
        .unwrap()
        .content
        .comment_formats = vec![];

    assert_format_disabled_actions_are_unavailable(config, &["jira.comment.add"]);
}

/// Disabling every write format hides the gated actions from the service
/// descriptor, so grants naming them are rejected until they are removed.
fn assert_format_disabled_actions_are_unavailable(mut config: BrokerConfig, expected: &[&str]) {
    if !expected.is_empty() {
        let errors = validation_errors(validate_broker_config(&config));
        for action in expected {
            let (service, action) = action.split_once('.').unwrap();
            assert_contains(
                &errors,
                &format!("action {action} is unknown for service {service}"),
            );
        }
    }
    let descriptors = configured_service_descriptors(&config);
    for grant in &mut config.policy.grants {
        let Some(descriptor) = descriptors.get(&grant.service) else {
            continue;
        };
        grant
            .actions
            .retain(|action| descriptor.action(action).is_some());
    }
    config
        .policy
        .grants
        .retain(|grant| !grant.actions.is_empty());
    validate_broker_config(&config).unwrap();
}

#[test]
fn jira_comment_formats_still_reject_unsupported_and_duplicate_values() {
    let mut config = sample_broker();
    config
        .providers
        .get_mut::<agent_access_jira::JiraProviderConfig>()
        .unwrap()
        .content
        .comment_formats = vec!["storage".to_string(), "adf".to_string(), "adf".to_string()];

    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(
        &errors,
        "providers.jira.content.comment_formats contains unsupported format storage",
    );
    assert_contains(
        &errors,
        "providers.jira.content.comment_formats contains duplicate format adf",
    );
}

#[test]
fn confluence_content_formats_allow_empty_disabled_sets() {
    let mut config = sample_broker();
    config
        .providers
        .get_mut::<agent_access_confluence::ConfluenceProviderConfig>()
        .unwrap()
        .content
        .page_formats = vec![];
    assert_format_disabled_actions_are_unavailable(config, &[]);

    let mut config = sample_broker();
    config
        .providers
        .get_mut::<agent_access_confluence::ConfluenceProviderConfig>()
        .unwrap()
        .content
        .blog_formats = vec![];
    assert_format_disabled_actions_are_unavailable(config, &[]);

    let mut config = sample_broker();
    config
        .providers
        .get_mut::<agent_access_confluence::ConfluenceProviderConfig>()
        .unwrap()
        .content
        .comment_formats = vec![];
    assert_format_disabled_actions_are_unavailable(config, &[]);
}

#[test]
fn confluence_content_formats_still_reject_unsupported_and_duplicate_values() {
    let mut config = sample_broker();
    let content = &mut config
        .providers
        .get_mut::<agent_access_confluence::ConfluenceProviderConfig>()
        .unwrap()
        .content;
    content.page_formats = vec![
        "unsupported".to_string(),
        "storage".to_string(),
        "storage".to_string(),
    ];
    content.blog_formats = vec![
        "atlas_doc_format".to_string(),
        "storage".to_string(),
        "storage".to_string(),
    ];
    content.comment_formats = vec![
        "atlas_doc_format".to_string(),
        "storage".to_string(),
        "storage".to_string(),
    ];
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(
        &errors,
        "providers.confluence.content.page_formats contains unsupported format unsupported",
    );
    assert_contains(
        &errors,
        "providers.confluence.content.page_formats contains duplicate format storage",
    );
    assert_contains(
        &errors,
        "providers.confluence.content.blog_formats contains unsupported format atlas_doc_format",
    );
    assert_contains(
        &errors,
        "providers.confluence.content.blog_formats contains duplicate format storage",
    );
    assert_contains(
        &errors,
        "providers.confluence.content.comment_formats contains unsupported format atlas_doc_format",
    );
    assert_contains(
        &errors,
        "providers.confluence.content.comment_formats contains duplicate format storage",
    );
}

#[test]
fn service_mode_confluence_comment_actions_require_lookup_credentials() {
    let mut config = sample_broker();
    config.credentials.lookup.remove("confluence");
    config.policy.grants[1].actions = vec!["page.footer_comment.view".to_string()];
    config.policy.grants[1].credential_mode = "service".to_string();
    config.policy.grants[1].resources = select_resources(
        &mut config,
        agent_access_confluence::CONFLUENCE_SPACE_RESOURCE
            .id()
            .clone(),
        &[exact("ENG")],
    );

    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(&errors, "requires credentials.lookup.confluence");
}

#[test]
fn accepts_wildcard_per_user_lookup_actions_without_lookup_credentials() {
    let mut config = sample_broker();
    config.credentials.per_user.insert(
        "jira".to_string(),
        jira_per_user_credential("/etc/agent-access/jira-user-credentials.json"),
    );
    config.credentials.lookup.remove("jira");
    config.policy.grants[0].actions = vec!["issue.view".to_string()];
    config.policy.grants[0].credential_mode = "per_user".to_string();
    config.policy.grants[0].resources = select_resources(
        &mut config,
        agent_access_jira::JIRA_PROJECT_RESOURCE.id().clone(),
        &[ResourceSelector::All],
    );
    validate_broker_config(&config).unwrap();

    let mut config = sample_broker();
    config.credentials.per_user.insert(
        "confluence".to_string(),
        jira_per_user_credential("/etc/agent-access/confluence-user-credentials.json"),
    );
    config.credentials.lookup.remove("confluence");
    config.policy.grants[1].actions = vec!["page.view".to_string()];
    config.policy.grants[1].credential_mode = "per_user".to_string();
    config.policy.grants[1].resources = select_resources(
        &mut config,
        agent_access_confluence::CONFLUENCE_SPACE_RESOURCE
            .id()
            .clone(),
        &[ResourceSelector::All],
    );
    validate_broker_config(&config).unwrap();
}

#[test]
fn rejects_shadowed_service_lookup_grant_without_lookup_credentials() {
    let mut config = sample_broker();
    config.credentials.per_user.insert(
        "jira".to_string(),
        jira_per_user_credential("/etc/agent-access/jira-user-credentials.json"),
    );
    config.credentials.lookup.remove("jira");
    config.policy.grants[0].actions = vec!["issue.view".to_string()];
    config.policy.grants[0].credential_mode = "per_user".to_string();
    config.policy.grants[0].priority = Some(100);
    config.policy.grants[0].resources = select_resources(
        &mut config,
        agent_access_jira::JIRA_PROJECT_RESOURCE.id().clone(),
        &[ResourceSelector::All],
    );

    let mut service_grant = config.policy.grants[0].clone();
    service_grant.credential_mode = "service".to_string();
    service_grant.priority = Some(10);
    service_grant.resources = select_resources(
        &mut config,
        agent_access_jira::JIRA_PROJECT_RESOURCE.id().clone(),
        &[exact("PROJ")],
    );
    config.policy.grants.push(service_grant);

    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(&errors, "requires credentials.lookup.jira");
}

#[test]
fn rejects_lookup_backed_both_wildcard_mixed_modes() {
    let mut config = sample_broker();
    config.credentials.per_user.insert(
        "jira".to_string(),
        jira_per_user_credential("/etc/agent-access/jira-user-credentials.json"),
    );
    config.policy.grants[0].actions = vec!["issue.view".to_string()];
    config.policy.grants[0].resources = select_resources(
        &mut config,
        agent_access_jira::JIRA_PROJECT_RESOURCE.id().clone(),
        &[ResourceSelector::All],
    );

    let mut per_user = config.policy.grants[0].clone();
    per_user.credential_mode = "per_user".to_string();
    config.policy.grants.push(per_user);

    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(&errors, "ambiguous credential mode precedence");
    assert_contains(&errors, "overlapping project scope values");
}

#[test]
fn accepts_jira_per_user_search_without_lookup_credentials() {
    let mut config = sample_broker();
    config.credentials.per_user.insert(
        "jira".to_string(),
        jira_per_user_credential("/etc/agent-access/jira-user-credentials.json"),
    );
    config.credentials.lookup.remove("jira");
    config.policy.grants[0].actions = vec!["search".to_string()];
    config.policy.grants[0].credential_mode = "per_user".to_string();

    validate_broker_config(&config).unwrap();
}

#[test]
fn accepts_disjoint_mixed_lookup_grants_when_lookup_is_configured() {
    let mut config = sample_broker();
    config.credentials.per_user.insert(
        "jira".to_string(),
        jira_per_user_credential("/etc/agent-access/jira-user-credentials.json"),
    );
    config.policy.grants[0].actions = vec!["issue.view".to_string()];
    config.policy.grants[0].credential_mode = "service".to_string();
    config.policy.grants[0].resources = select_resources(
        &mut config,
        agent_access_jira::JIRA_PROJECT_RESOURCE.id().clone(),
        &[exact("PROJ")],
    );

    let mut per_user = config.policy.grants[0].clone();
    per_user.credential_mode = "per_user".to_string();
    per_user.resources = select_resources(
        &mut config,
        agent_access_jira::JIRA_PROJECT_RESOURCE.id().clone(),
        &[exact("OPS")],
    );
    config.policy.grants.push(per_user);

    validate_broker_config(&config).unwrap();
}

#[test]
fn accepts_priority_resolved_jira_service_and_per_user_grants() {
    for (first_mode, first_priority, second_mode, second_priority) in [
        ("service", Some(10), "per_user", Some(20)),
        ("per_user", Some(20), "service", Some(10)),
    ] {
        let mut config = sample_broker();
        config.credentials.per_user.insert(
            "jira".to_string(),
            jira_per_user_credential("/etc/agent-access/jira-user-credentials.json"),
        );
        config.policy.grants[0].actions = vec!["search".to_string()];
        config.policy.grants[0].credential_mode = first_mode.to_string();
        config.policy.grants[0].priority = first_priority;

        let mut duplicate = config.policy.grants[0].clone();
        duplicate.credential_mode = second_mode.to_string();
        duplicate.priority = second_priority;
        config.policy.grants.push(duplicate);

        validate_broker_config(&config).unwrap();
    }
}

#[test]
fn accepts_typed_containment_wildcard_scopes() {
    let mut config = sample_broker();
    config.policy.grants[0].actions = vec!["search".to_string()];
    config.policy.grants[0].resources = select_resources(
        &mut config,
        agent_access_jira::JIRA_PROJECT_RESOURCE.id().clone(),
        &[ResourceSelector::All],
    );
    validate_broker_config(&config).unwrap();

    let mut config = sample_broker();
    config.policy.grants[1].actions = vec!["search".to_string()];
    config.policy.grants[1].resources = select_resources(
        &mut config,
        agent_access_confluence::CONFLUENCE_SPACE_RESOURCE
            .id()
            .clone(),
        &[ResourceSelector::All],
    );
    validate_broker_config(&config).unwrap();
}

#[test]
fn validates_resource_selectors_and_rejects_retired_child_scope_types() {
    let mut config = sample_broker();
    config.policy.grants[0].resources = select_resources(
        &mut config,
        agent_access_jira::JIRA_PROJECT_RESOURCE.id().clone(),
        &[ResourceSelector::All, exact("PROJ")],
    );
    validate_broker_config(&config).unwrap();

    for key in ["eng", "TeamDocs", "7Ops", "A"] {
        let mut config = sample_broker();
        config.policy.grants[1].resources = select_resources(
            &mut config,
            agent_access_confluence::CONFLUENCE_SPACE_RESOURCE
                .id()
                .clone(),
            &[exact(key)],
        );
        validate_broker_config(&config).unwrap();
    }

    let mut config = sample_broker();
    config.policy.grants[1].resources = select_resources(
        &mut config,
        agent_access_confluence::CONFLUENCE_SPACE_RESOURCE
            .id()
            .clone(),
        &[exact("eng/ops")],
    );
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(&errors, "selector is invalid for confluence_space");

    for resource_type in ["jira_issue", "confluence_page"] {
        let mut config = sample_broker();
        config.policy.grants[0].resources = select_resources(
            &mut config,
            ResourceType::new(resource_type).unwrap(),
            &[ResourceSelector::All],
        );
        let errors = validation_errors(validate_broker_config(&config));
        assert!(
            errors.iter().any(|error| error
                .ends_with(&format!("uses unregistered resource type {resource_type}"))),
            "{errors:?}"
        );
    }
    assert!(serde_json::from_value::<ResourceType>(serde_json::json!("Jira-Issue")).is_err());
    assert!(
        serde_json::from_value::<ResourceSelector>(serde_json::json!({"kind":"all","value":"*"}))
            .is_err()
    );
}

#[test]
fn rejects_ambiguous_wildcard_and_finite_credential_mode_overlap() {
    let mut config = sample_broker();
    config.credentials.per_user.insert(
        "jira".to_string(),
        jira_per_user_credential("/etc/agent-access/jira-user-credentials.json"),
    );
    config.policy.grants[0].actions = vec!["search".to_string()];
    config.policy.grants[0].resources = select_resources(
        &mut config,
        agent_access_jira::JIRA_PROJECT_RESOURCE.id().clone(),
        &[ResourceSelector::All],
    );

    let mut duplicate = config.policy.grants[0].clone();
    duplicate.credential_mode = "per_user".to_string();
    duplicate.resources = select_resources(
        &mut config,
        agent_access_jira::JIRA_PROJECT_RESOURCE.id().clone(),
        &[exact("PROJ")],
    );
    config.policy.grants.push(duplicate);

    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(&errors, "ambiguous credential mode precedence");
    assert_contains(&errors, "overlapping project scope values");
}

/// An allowlist that also covers the gateway needs no gateway credential:
/// coverage is checked per configured credential source.
#[test]
fn accepts_the_gateway_allowlisted_without_gateway_credentials() {
    let mut config = sample_broker();
    config.credentials.service.remove("jira");
    config.credentials.per_user.remove("jira");
    let errors = match validate_broker_config(&config) {
        Ok(()) => Vec::new(),
        Err(ConfigError::Invalid { errors }) => errors,
        Err(error) => panic!("unexpected error: {error}"),
    };
    assert!(
        !errors
            .iter()
            .any(|error| error.starts_with("providers.jira") || error.contains("gateway")),
        "{errors:?}"
    );
}

/// Each credential source must reach the route its token type takes: a
/// bearer service credential with an allowlist covering only the tenant
/// names the uncovered gateway base, and classic credentials with an
/// allowlist covering only the gateway name the uncovered tenant base.
#[test]
fn rejects_atlassian_credentials_whose_route_is_not_covered() {
    let mut config = sample_broker();
    config
        .providers
        .get_mut::<agent_access_jira::JiraProviderConfig>()
        .unwrap()
        .allowed_upstream_hosts = vec!["https://example.atlassian.net/rest/api/3/**".to_string()];
    let credential = config.credentials.service.get_mut("jira").unwrap();
    credential.kind = "bearer_token".to_string();
    credential.username_ref = None;
    assert_eq!(
        validation_errors(validate_broker_config(&config)),
        [
            "credentials.service.jira (type bearer_token) takes the Atlassian gateway route, but providers.jira.allowed_upstream_hosts does not cover https://api.atlassian.com/ex/jira/00000000-0000-0000-0000-000000000000/rest/api/3/"
        ]
    );

    let mut config = sample_broker();
    config
        .providers
        .get_mut::<agent_access_jira::JiraProviderConfig>()
        .unwrap()
        .allowed_upstream_hosts = vec!["https://api.atlassian.com/ex/jira/**".to_string()];
    assert_eq!(
        validation_errors(validate_broker_config(&config)),
        [
            "credentials.service.jira (type basic_api_token) takes the site route, but providers.jira.allowed_upstream_hosts does not cover https://example.atlassian.net/rest/api/3/",
            "credentials.lookup.jira (type basic_api_token) takes the site route, but providers.jira.allowed_upstream_hosts does not cover https://example.atlassian.net/rest/api/3/",
        ]
    );
}

/// Gateway credentials need a cloud ID, and a cloud ID must be a UUID
/// whenever it is set, even where only classic tokens take the site route.
#[test]
fn rejects_atlassian_cloud_ids_that_are_missing_or_not_uuids() {
    let mut config = sample_broker();
    config
        .providers
        .get_mut::<agent_access_jira::JiraProviderConfig>()
        .unwrap()
        .cloud_id = None;
    let credential = config.credentials.service.get_mut("jira").unwrap();
    credential.kind = "bearer_token".to_string();
    credential.username_ref = None;
    assert_eq!(
        validation_errors(validate_broker_config(&config)),
        [
            "credentials.service.jira (type bearer_token) takes the Atlassian gateway route, which requires providers.jira.cloud_id"
        ]
    );

    let mut config = sample_broker();
    for cloud_id in ["not-a-uuid", "00000000-0000-0000-0000-00000000000"] {
        config
            .providers
            .get_mut::<agent_access_jira::JiraProviderConfig>()
            .unwrap()
            .cloud_id = Some(cloud_id.to_string());
        assert_eq!(
            validation_errors(validate_broker_config(&config)),
            ["providers.jira.cloud_id must be a valid Atlassian cloud UUID"],
            "{cloud_id}"
        );
    }
}

/// `credentials.service` and `credentials.lookup` entries of a static type
/// may name a token profile their service declares with that kind; no
/// other entry names one.
#[test]
fn shared_credentials_name_a_declared_token_profile_of_their_kind() {
    let base = sample_broker();
    let errors_with = |edit: &dyn Fn(&mut BrokerConfig)| {
        let mut config = base.clone();
        edit(&mut config);
        match validate_broker_config(&config) {
            Ok(()) => Vec::new(),
            Err(ConfigError::Invalid { errors }) => errors,
            Err(error) => panic!("unexpected error: {error}"),
        }
    };
    let set = |config: &mut BrokerConfig, mode: &str, service: &str, profile: &str| {
        let entries = match mode {
            "service" => &mut config.credentials.service,
            "lookup" => &mut config.credentials.lookup,
            _ => &mut config.credentials.per_user,
        };
        entries.get_mut(service).unwrap().profile = Some(profile.to_string());
    };
    let baseline = errors_with(&|_| {});
    let added = |edit: &dyn Fn(&mut BrokerConfig)| {
        errors_with(edit)
            .into_iter()
            .filter(|error| !baseline.contains(error))
            .collect::<Vec<_>>()
    };

    assert_eq!(
        added(&|config| set(config, "service", "jira", "atlassian-api-token")),
        Vec::<String>::new()
    );
    assert_eq!(
        added(&|config| set(config, "lookup", "gitlab", "gitlab-access-token")),
        Vec::<String>::new()
    );
    assert_eq!(
        added(&|config| set(config, "service", "gitlab", "atlassian-api-token")),
        [
            "credentials.service.gitlab.profile atlassian-api-token is not a token profile gitlab declares"
        ]
    );
    assert_eq!(
        added(&|config| set(config, "lookup", "jira", "gitlab-access-token")),
        [
            "credentials.lookup.jira.profile gitlab-access-token is not a token profile jira declares"
        ]
    );
    let mismatch = added(&|config| {
        let credential = config.credentials.lookup.get_mut("gitlab").unwrap();
        credential.kind = "basic_api_token".to_string();
        credential.username_ref = Some("env:GITLAB_USERNAME".to_string());
        set(config, "lookup", "gitlab", "gitlab-access-token");
    });
    assert!(
        mismatch.contains(
            &"credentials.lookup.gitlab.profile gitlab-access-token stores bearer_token, not basic_api_token"
                .to_string()
        ),
        "{mismatch:?}"
    );
    let per_user = added(&|config| {
        config.credentials.per_user.insert(
            "jira".to_string(),
            jira_per_user_credential("/etc/agent-access/jira.json"),
        );
        set(config, "per_user", "jira", "atlassian-api-token");
    });
    assert!(
        per_user.contains(
            &"credentials.per_user.jira.profile is supported only for credentials.service and credentials.lookup entries of type basic_api_token or bearer_token"
                .to_string()
        ),
        "{per_user:?}"
    );

    // Backend validation sees the profile beside the kind.
    let mut config = base.clone();
    set(&mut config, "service", "jira", "atlassian-api-token");
    let jira = configured_provider_descriptors(&config)
        .into_iter()
        .find(|descriptor| descriptor.service == "jira")
        .unwrap();
    let sources = BackendCredentials::new(&config.credentials, "jira", &jira);
    assert_eq!(
        sources.kinds().service,
        Some(CredentialSource::static_profile(
            "basic_api_token",
            "atlassian-api-token"
        ))
    );
    assert_eq!(
        sources.kinds().lookup,
        Some(CredentialSource::static_kind("basic_api_token"))
    );
}

#[test]
fn backend_validation_sees_static_kinds_and_secret_stores() {
    let mut config = sample_broker();
    let jira = configured_provider_descriptors(&config)
        .into_iter()
        .find(|descriptor| descriptor.service == "jira")
        .unwrap();
    config.credentials.per_user.insert(
        "jira".to_string(),
        jira_per_user_credential("/etc/agent-access/jira.json"),
    );
    let sources = BackendCredentials::new(&config.credentials, "jira", &jira);
    let kinds = sources.kinds();
    assert!(kinds.per_user_secret_store);
    assert!(kinds.per_user_profiles.is_empty() && !kinds.per_user_delegated);
    assert_eq!(
        kinds.service,
        Some(CredentialSource::static_kind("basic_api_token"))
    );
}

#[test]
fn accepts_a_shared_gitlab_connection_for_rest_and_the_git_gateway() {
    let mut config = sample_broker();
    enable_test_managed_store(&mut config);
    let mut gateway = git_http_gateway_config();
    gateway.credential_modes = vec!["per_user".to_string()];
    config.gateways.insert("gitlab_git".to_string(), gateway);
    use_connection(
        &mut config,
        "gitlab",
        ConnectionConfig {
            display_name: Some("GitLab".to_string()),
            ..token_connection("gitlab-access-token")
        },
        &["gitlab", "gitlab_git"],
    );

    validate_broker_config(&config).unwrap();
    assert_eq!(
        config
            .credentials
            .connection_consumers("gitlab")
            .collect::<Vec<_>>(),
        ["gitlab", "gitlab_git"]
    );
    let connection = config
        .credentials
        .personal_connection("gitlab_git")
        .unwrap();
    assert_eq!(connection.id, "gitlab");
    assert_eq!(
        connection.select(Some(crate::PrincipalKind::User)),
        crate::Selection::Token(&["gitlab-access-token".to_string()])
    );
    assert!(config.credentials.personal_connection("jira").is_none());
}

/// The configured credentials as backend validation and the runtime see
/// them, with each connection's implicit type resolved.
fn effective_credentials(config: &BrokerConfig) -> CredentialsConfig {
    let services = configured_service_descriptors(config);
    crate::connections::validate_connections(config, &services, &mut Vec::new())
}

/// GitLab REST declares one token profile, which the Git gateway can
/// present, so a connection they share needs no list: everyone stores a
/// GitLab access token, and backend validation sees it.
#[test]
fn the_implicit_type_serves_gitlab_rest_and_its_git_gateway() {
    let mut config = sample_broker();
    enable_test_managed_store(&mut config);
    let mut gateway = git_http_gateway_config();
    gateway.credential_modes = vec!["per_user".to_string()];
    config.gateways.insert("gitlab_git".to_string(), gateway);
    use_connection(
        &mut config,
        "gitlab",
        implicit_connection(),
        &["gitlab", "gitlab_git"],
    );

    validate_broker_config(&config).unwrap();
    let effective = effective_credentials(&config);
    let access = ["gitlab-access-token".to_string()];
    assert_eq!(
        effective.connections["gitlab"].token_profiles.as_deref(),
        Some(&access[..])
    );
    // The configuration itself is unchanged.
    assert_eq!(
        config.credentials.connections["gitlab"],
        implicit_connection()
    );
    for service in ["gitlab", "gitlab_git"] {
        let connection = effective.personal_connection(service).unwrap();
        for kind in [
            crate::PrincipalKind::User,
            crate::PrincipalKind::ServiceAccount,
            crate::PrincipalKind::System,
        ] {
            assert_eq!(
                connection.select(Some(kind)),
                crate::Selection::Token(&access),
                "{service} {kind:?}"
            );
        }
    }
    let descriptors = configured_service_descriptors(&config);
    assert_eq!(
        BackendCredentials::new(&effective, "gitlab", &descriptors["gitlab"])
            .per_user_profiles
            .iter()
            .map(|profile| (profile.name.as_str(), profile.kind))
            .collect::<Vec<_>>(),
        [("gitlab-access-token", "bearer_token")]
    );
}

/// Without a cloud ID, Jira and Confluence declare only the classic API
/// token, so a connection they share implies it; backend validation then
/// checks its site route.
#[test]
fn the_implicit_type_is_the_classic_atlassian_token_without_a_cloud_id() {
    let mut config = sample_broker();
    enable_test_managed_store(&mut config);
    config
        .providers
        .get_mut::<agent_access_jira::JiraProviderConfig>()
        .unwrap()
        .cloud_id = None;
    config
        .providers
        .get_mut::<agent_access_confluence::ConfluenceProviderConfig>()
        .unwrap()
        .cloud_id = None;
    use_connection(
        &mut config,
        "atlassian",
        implicit_connection(),
        &["jira", "confluence"],
    );
    config.policy.grants[0].credential_mode = "per_user".to_string();

    validate_broker_config(&config).unwrap();
    let effective = effective_credentials(&config);
    assert_eq!(
        effective.connections["atlassian"].token_profiles,
        Some(vec!["atlassian-api-token".to_string()])
    );
    let descriptors = configured_service_descriptors(&config);
    for service in ["jira", "confluence"] {
        assert_eq!(
            BackendCredentials::new(&effective, service, &descriptors[service])
                .per_user_profiles
                .iter()
                .map(|profile| profile.name.as_str())
                .collect::<Vec<_>>(),
            ["atlassian-api-token"],
            "{service}"
        );
    }

    // Backend validation sees the implied type: an allowlist that does not
    // cover its site route fails.
    config
        .providers
        .get_mut::<agent_access_jira::JiraProviderConfig>()
        .unwrap()
        .allowed_upstream_hosts = vec!["https://api.atlassian.com/**".to_string()];
    let errors = validation_errors(validate_broker_config(&config));
    assert!(
        errors.iter().any(|error| error.starts_with(
            "credentials.per_user.jira (profile atlassian-api-token) takes the site route, but"
        )),
        "{errors:?}"
    );
}

/// With a cloud ID, Jira and Confluence declare three Atlassian token
/// types, so a connection without OAuth must list the ones it accepts.
#[test]
fn an_atlassian_connection_with_a_cloud_id_must_list_its_token_types() {
    let mut config = sample_broker();
    enable_test_managed_store(&mut config);
    use_connection(
        &mut config,
        "atlassian",
        implicit_connection(),
        &["jira", "confluence"],
    );

    let errors = validation_errors(validate_broker_config(&config));
    assert_eq!(
        errors
            .iter()
            .filter(|error| error.starts_with("credentials.connections.atlassian"))
            .collect::<Vec<_>>(),
        [
            "credentials.connections.atlassian must set token_profiles: its consumers accept several token profiles (atlassian-api-token, atlassian-scoped-api-token, atlassian-bearer-token)"
        ]
    );
    // The effective connection keeps no list, so it selects nothing.
    let effective = effective_credentials(&config);
    assert_eq!(effective.connections["atlassian"], implicit_connection());

    use_connection(
        &mut config,
        "atlassian",
        token_connection("atlassian-scoped-api-token"),
        &["jira", "confluence"],
    );
    validate_broker_config(&config).unwrap();
}

/// A connection with no OAuth and no list whose consumers share no token
/// profile they could all accept has no method.
#[test]
fn a_connection_with_no_possible_token_type_has_no_method() {
    let mut gateway = git_http_gateway_config();
    gateway.credential_modes = vec!["per_user".to_string()];
    gateway.upstream_base_url = "https://example.atlassian.net".to_string();
    gateway.allowed_upstream_hosts = vec!["https://example.atlassian.net/**".to_string()];
    // Jira and GitLab declare different profiles; Jira's are route-bound,
    // which a Git gateway cannot present.
    for consumers in [&["jira", "gitlab"][..], &["jira", "atlassian_git"]] {
        let mut config = sample_broker();
        enable_test_managed_store(&mut config);
        config
            .providers
            .get_mut::<agent_access_jira::JiraProviderConfig>()
            .unwrap()
            .cloud_id = None;
        config
            .gateways
            .insert("atlassian_git".to_string(), gateway.clone());
        use_connection(&mut config, "shared", implicit_connection(), consumers);

        let errors = validation_errors(validate_broker_config(&config));
        assert_eq!(
            errors
                .iter()
                .filter(|error| error.starts_with("credentials.connections.shared"))
                .collect::<Vec<_>>(),
            [
                "credentials.connections.shared has no method: set oauth or token_profiles; its consumers declare no token profile it could accept"
            ],
            "{consumers:?}"
        );
    }
}

#[test]
fn rejects_a_shared_token_connection_across_different_upstreams_offline() {
    let mut config = sample_broker();
    enable_test_managed_store(&mut config);
    let mut gateway = git_http_gateway_config();
    gateway.credential_modes = vec!["per_user".to_string()];
    gateway.upstream_base_url = "https://git.other.example".to_string();
    gateway.allowed_upstream_hosts = vec!["https://git.other.example/**".to_string()];
    config.gateways.insert("gitlab_git".to_string(), gateway);
    use_connection(
        &mut config,
        "gitlab",
        token_connection("gitlab-access-token"),
        &["gitlab", "gitlab_git"],
    );

    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(
        &errors,
        "credentials.connections.gitlab: gitlab acts on https://gitlab.example.com but gitlab_git acts on https://git.other.example; a token connection's consumers must act on one upstream",
    );
}

/// One `atlassian` connection with the classic API token profile serves
/// Jira and Confluence on one site: both consumers name it, a person stores
/// one token for both, and backend validation sees a basic credential for
/// each, which routes to the site.
#[test]
fn accepts_one_atlassian_connection_for_jira_and_confluence_on_the_site_route() {
    let mut config = sample_broker();
    enable_test_managed_store(&mut config);
    use_connection(
        &mut config,
        "atlassian",
        ConnectionConfig {
            display_name: Some("Atlassian".to_string()),
            ..token_connection("atlassian-api-token")
        },
        &["jira", "confluence"],
    );
    config.policy.grants[0].credential_mode = "per_user".to_string();

    validate_broker_config(&config).unwrap();
    assert_eq!(
        config
            .credentials
            .connection_consumers("atlassian")
            .collect::<BTreeSet<_>>(),
        BTreeSet::from(["confluence", "jira"])
    );
    let descriptors = configured_service_descriptors(&config);
    for service in ["jira", "confluence"] {
        let connection = config.credentials.personal_connection(service).unwrap();
        assert_eq!(connection.id, "atlassian", "{service}");
        for kind in [
            crate::PrincipalKind::User,
            crate::PrincipalKind::ServiceAccount,
        ] {
            assert_eq!(
                connection.select(Some(kind)),
                crate::Selection::Token(&["atlassian-api-token".to_string()]),
                "{service}"
            );
        }
        assert_eq!(
            per_user_profile_kinds(&config, service, &descriptors[service]),
            ["basic_api_token"],
            "{service}"
        );
    }
}

/// Deployments that keep a connection per product use the same vendor
/// profile under each.
#[test]
fn accepts_separate_jira_and_confluence_connections_on_the_vendor_profile() {
    let mut config = sample_broker();
    enable_test_managed_store(&mut config);
    for service in ["jira", "confluence"] {
        use_connection(
            &mut config,
            service,
            token_connection("atlassian-api-token"),
            &[service],
        );
    }
    config.policy.grants[0].credential_mode = "per_user".to_string();

    validate_broker_config(&config).unwrap();
}

/// The product-level Atlassian profiles are no longer token profiles: a
/// connection naming one fails validation and names the vendor-level
/// profiles each consumer accepts instead.
#[test]
fn rejects_retired_atlassian_product_profiles() {
    for retired in ["jira-cloud-api-token", "confluence-cloud-api-token"] {
        let mut config = sample_broker();
        enable_test_managed_store(&mut config);
        use_connection(
            &mut config,
            "atlassian",
            token_connection(retired),
            &["jira", "confluence"],
        );
        let errors = validation_errors(validate_broker_config(&config));
        for service in ["jira", "confluence"] {
            assert_contains(
                &errors,
                &format!(
                    "credentials.connections.atlassian.token_profiles profile {retired} is unsupported for service {service}, which accepts atlassian-api-token, atlassian-scoped-api-token, atlassian-bearer-token"
                ),
            );
        }
    }

    // The bearer profiles are retired alike.
    for (service, retired) in [
        ("jira", "jira-bearer-token"),
        ("confluence", "confluence-bearer-token"),
    ] {
        let mut config = sample_broker();
        enable_test_managed_store(&mut config);
        route_both_atlassian_products_through_the_gateway(&mut config);
        use_connection(&mut config, service, token_connection(retired), &[service]);
        let errors = validation_errors(validate_broker_config(&config));
        assert_contains(
            &errors,
            &format!(
                "credentials.connections.{service}.token_profiles profile {retired} is unsupported for service {service}, which accepts atlassian-api-token, atlassian-scoped-api-token, atlassian-bearer-token"
            ),
        );
    }
}

/// A connection must still be declared by every consumer: the gateway
/// profiles exist only where a cloud ID gives the site its gateway route.
/// A consumer without the cloud ID also acts on another instance.
#[test]
fn rejects_a_shared_gateway_connection_when_a_consumer_has_no_cloud_id() {
    let mut config = sample_broker();
    enable_test_managed_store(&mut config);
    config
        .providers
        .get_mut::<agent_access_confluence::ConfluenceProviderConfig>()
        .unwrap()
        .cloud_id = None;
    use_connection(
        &mut config,
        "atlassian",
        token_connection("atlassian-bearer-token"),
        &["jira", "confluence"],
    );

    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(
        &errors,
        "credentials.connections.atlassian.token_profiles profile atlassian-bearer-token is unsupported for service confluence, which accepts atlassian-api-token",
    );
    assert!(
        !errors
            .iter()
            .any(|error| error.contains("unsupported for service jira")),
        "{errors:?}"
    );
    assert_contains(
        &errors,
        "credentials.connections.atlassian: confluence acts on https://example.atlassian.net but jira acts on https://example.atlassian.net (tenant 00000000-0000-0000-0000-000000000000, gateway https://api.atlassian.com); a token connection's consumers must act on one upstream",
    );
}

/// Jira and Confluence on one tenant host share a token connection only
/// when they name the same cloud ID, whichever token types it accepts: with
/// different cloud IDs one stored credential would reach two gateway
/// tenants. Equivalent UUID spellings name the same cloud ID.
#[test]
fn shared_atlassian_token_connections_need_one_cloud_id() {
    for profile in [
        "atlassian-api-token",
        "atlassian-scoped-api-token",
        "atlassian-bearer-token",
    ] {
        let mut config = sample_broker();
        enable_test_managed_store(&mut config);
        use_connection(
            &mut config,
            "atlassian",
            token_connection(profile),
            &["jira", "confluence"],
        );
        config.policy.grants[0].credential_mode = "per_user".to_string();
        let confluence = |config: &mut BrokerConfig, cloud_id: &str| {
            config
                .providers
                .get_mut::<agent_access_confluence::ConfluenceProviderConfig>()
                .unwrap()
                .cloud_id = Some(cloud_id.to_string());
        };
        validate_broker_config(&config).unwrap();
        confluence(&mut config, "{00000000-0000-0000-0000-000000000000}");
        validate_broker_config(&config).unwrap();
        confluence(&mut config, "11111111-2222-4333-8444-555555555555");
        let errors = validation_errors(validate_broker_config(&config));
        assert_contains(
            &errors,
            "credentials.connections.atlassian: confluence acts on https://example.atlassian.net (tenant 11111111-2222-4333-8444-555555555555, gateway https://api.atlassian.com) but jira acts on https://example.atlassian.net (tenant 00000000-0000-0000-0000-000000000000, gateway https://api.atlassian.com); a token connection's consumers must act on one upstream",
        );
    }
}

/// Every Atlassian profile is route-bound: the Atlassian provider decides
/// where it goes, so a Git gateway can never consume a connection listing
/// one, even on the tenant's own origin.
#[test]
fn rejects_a_git_gateway_on_a_connection_listing_an_atlassian_profile() {
    for profile in [
        "atlassian-api-token",
        "atlassian-scoped-api-token",
        "atlassian-bearer-token",
    ] {
        let mut config = sample_broker();
        enable_test_managed_store(&mut config);
        let mut gateway = git_http_gateway_config();
        gateway.credential_modes = vec!["per_user".to_string()];
        gateway.upstream_base_url = "https://example.atlassian.net".to_string();
        gateway.allowed_upstream_hosts = vec!["https://example.atlassian.net/**".to_string()];
        config.gateways.insert("atlassian_git".to_string(), gateway);
        use_connection(
            &mut config,
            "atlassian",
            token_connection(profile),
            &["jira", "atlassian_git"],
        );
        let errors = validation_errors(validate_broker_config(&config));
        assert_contains(
            &errors,
            &format!(
                "credentials.connections.atlassian.token_profiles profile {profile} is route-bound: only the provider declaring it may present it, so the gateway atlassian_git cannot consume this connection"
            ),
        );
    }
}

/// Service accounts' scoped tokens use per-product bearer connections
/// through the gateway, beside bearer service credentials.
#[test]
fn accepts_per_product_bearer_connections_through_the_gateway() {
    let mut config = sample_broker();
    enable_test_managed_store(&mut config);
    route_both_atlassian_products_through_the_gateway(&mut config);
    for service in ["jira", "confluence"] {
        use_connection(
            &mut config,
            service,
            token_connection("atlassian-bearer-token"),
            &[service],
        );
    }
    config.policy.grants[0].credential_mode = "per_user".to_string();

    validate_broker_config(&config).unwrap();
    let descriptors = configured_service_descriptors(&config);
    for service in ["jira", "confluence"] {
        assert_eq!(
            per_user_profile_kinds(&config, service, &descriptors[service]),
            ["bearer_token"],
            "{service}"
        );
    }
}

#[test]
fn rejects_a_gateway_connection_profile_it_cannot_present() {
    let mut config = sample_broker();
    enable_test_managed_store(&mut config);
    let mut gateway = git_http_gateway_config();
    gateway.credential_modes = vec!["per_user".to_string()];
    config.gateways.insert("gitlab_git".to_string(), gateway);
    use_connection(
        &mut config,
        "repositories",
        token_connection("not-declared-anywhere"),
        &["gitlab_git"],
    );

    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(
        &errors,
        "credentials.connections.repositories.token_profiles profile not-declared-anywhere is not a token or basic profile the gateway gitlab_git can present",
    );
}

/// Connection validation reads every declaration of a profile: a
/// route-bound declaration repeated after an unrestricted one still keeps a
/// Git gateway off the connection. (Descriptor validation rejects the
/// repeat itself.)
#[test]
fn a_repeated_route_bound_declaration_keeps_a_git_gateway_off_its_connection() {
    let mut config = sample_broker();
    enable_test_managed_store(&mut config);
    let mut gateway = git_http_gateway_config();
    gateway.credential_modes = vec!["per_user".to_string()];
    config.gateways.insert("gitlab_git".to_string(), gateway);
    use_connection(
        &mut config,
        "repositories",
        token_connection("routed-token"),
        &["routed", "gitlab_git"],
    );
    let mut services = configured_service_descriptors(&config);
    let shadowed = ServiceDescriptor::new("routed", "Routed").with_credentials(
        CredentialDescriptor::default()
            .profile("routed-token", "bearer_token")
            .with_profile(
                agent_access_provider::CredentialProfile::new("routed-token", "bearer_token")
                    .route_bound(),
            ),
    );
    assert_eq!(
        shadowed.validate().unwrap_err(),
        ["service routed declares token profile routed-token more than once"]
    );
    services.insert("routed".to_string(), Arc::new(shadowed));
    let mut errors = Vec::new();
    crate::connections::validate_connections(&config, &services, &mut errors);
    assert_contains(
        &errors,
        "credentials.connections.repositories.token_profiles profile routed-token is route-bound: only the provider declaring it may present it, so the gateway gitlab_git cannot consume this connection",
    );
}

#[test]
fn rejects_connections_without_a_method_or_with_dangling_references() {
    let mut config = sample_broker();
    enable_test_managed_store(&mut config);
    use_connection(
        &mut config,
        "empty",
        ConnectionConfig {
            display_name: Some(" ".to_string()),
            token_profiles: None,
            service_account_token_profiles: None,
            oauth: None,
        },
        &[],
    );
    config.credentials.per_user.insert(
        "jira".to_string(),
        connection_per_user_credential("missing"),
    );
    config.credentials.per_user.insert(
        "unconfigured".to_string(),
        connection_per_user_credential("empty"),
    );
    let mut service_entry = connection_per_user_credential("empty");
    service_entry.token_ref = Some("env:TOKEN".to_string());
    config
        .credentials
        .service
        .insert("gitlab".to_string(), service_entry);
    let mut stray = jira_per_user_credential("/etc/agent-access/confluence.json");
    stray.connection = Some("empty".to_string());
    config
        .credentials
        .per_user
        .insert("confluence".to_string(), stray);

    let errors = validation_errors(validate_broker_config(&config));
    for needle in [
        "credentials.connections.empty has no method: set oauth or token_profiles; its consumers declare no token profile it could accept",
        "credentials.connections.empty.display_name must not be empty",
        "credentials.per_user.jira.connection missing must name a configured credentials.connections entry",
        "credentials.per_user.unconfigured uses a credential connection, but unconfigured is not a configured service",
        "credentials.service.gitlab.type connection is supported only for credentials.per_user",
        "credentials.service.gitlab.type connection sets only connection",
        "credentials.per_user.confluence.connection is supported only for type connection",
    ] {
        assert_contains(&errors, needle);
    }
}

/// A connection's token lists: each is non-empty without duplicates, and
/// every entry follows the per-profile rules once, beside OAuth too.
#[test]
fn connection_token_lists_are_checked_entry_by_entry() {
    let mut config = sample_broker();
    enable_test_managed_store(&mut config);
    use_connection(
        &mut config,
        "jira",
        ConnectionConfig {
            token_profiles: Some(vec![
                "atlassian-api-token".to_string(),
                "unknown-token".to_string(),
                "atlassian-api-token".to_string(),
            ]),
            oauth: Some(connection_oauth("atlassian")),
            ..implicit_connection()
        },
        &["jira"],
    );
    use_connection(
        &mut config,
        "confluence",
        ConnectionConfig {
            token_profiles: Some(vec!["atlassian-api-token".to_string()]),
            service_account_token_profiles: Some(vec![]),
            ..implicit_connection()
        },
        &["confluence"],
    );
    use_connection(
        &mut config,
        "gitlab",
        ConnectionConfig {
            service_account_token_profiles: Some(vec!["unknown-token".to_string()]),
            ..token_connection("unknown-token")
        },
        &["gitlab"],
    );
    let errors = validation_errors(validate_broker_config(&config));
    for needle in [
        "credentials.connections.jira.token_profiles lists atlassian-api-token more than once",
        "credentials.connections.jira.token_profiles profile unknown-token is unsupported for service jira, which accepts atlassian-api-token",
        "credentials.connections.confluence.service_account_token_profiles must not be empty",
    ] {
        assert_contains(&errors, needle);
    }
    // A profile in both lists is checked once, under the first.
    assert_eq!(
        errors
            .iter()
            .filter(|error| error.contains("unsupported for service gitlab"))
            .collect::<Vec<_>>(),
        [
            "credentials.connections.gitlab.token_profiles profile unknown-token is unsupported for service gitlab, which accepts gitlab-access-token"
        ]
    );
}

/// The valid combinations of a connection's keys are nothing (the implicit
/// type), `token_profiles`, `token_profiles` with
/// `service_account_token_profiles`, `oauth`, and `oauth` with
/// `token_profiles`; each selects per the method table. The override needs
/// `token_profiles` and is rejected beside `oauth`. The keys of earlier
/// releases are unknown fields.
#[test]
fn connection_keys_accept_only_the_valid_combinations() {
    use crate::PrincipalKind::{ServiceAccount, System, User};
    use crate::Selection::{OAuth, Token, Unavailable};
    let access = vec!["gitlab-access-token".to_string()];
    let both = vec![
        "gitlab-access-token".to_string(),
        "unused-token".to_string(),
    ];
    let oauth = connection_oauth("gitlab");
    let check = |connection: ConnectionConfig| {
        let mut config = sample_broker();
        enable_test_managed_store(&mut config);
        use_connection(&mut config, "gitlab", connection, &["gitlab"]);
        let services = configured_service_descriptors(&config);
        let mut errors = Vec::new();
        let effective = crate::connections::validate_connections(&config, &services, &mut errors);
        // The sample configures no OAuth registration, and `unused-token`
        // stands for a second type GitLab does not declare.
        errors.retain(|error| {
            !error.contains("configured registration") && !error.contains("unused-token")
        });
        (effective.connections["gitlab"].clone(), errors)
    };
    let selections = |connection: &ConnectionConfig| {
        [Some(User), Some(ServiceAccount), Some(System), None]
            .map(|kind| format!("{:?}", crate::select(connection, kind)))
    };
    let expect = |selections: [crate::Selection<'_>; 4]| selections.map(|s| format!("{s:?}"));

    // Nothing: GitLab declares one token profile, which everyone uses.
    let (effective, errors) = check(implicit_connection());
    assert_eq!(errors, Vec::<String>::new());
    assert_eq!(effective.token_profiles.as_ref(), Some(&access));
    assert_eq!(
        selections(&effective),
        expect([Token(&access), Token(&access), Token(&access), Unavailable])
    );
    // `token_profiles` alone serves everyone.
    let (effective, errors) = check(token_connection("gitlab-access-token"));
    assert_eq!(errors, Vec::<String>::new());
    assert_eq!(
        selections(&effective),
        expect([Token(&access), Token(&access), Token(&access), Unavailable])
    );
    // The override serves service accounts and system principals only.
    let (effective, errors) = check(ConnectionConfig {
        service_account_token_profiles: Some(both.clone()),
        ..token_connection("gitlab-access-token")
    });
    assert_eq!(errors, Vec::<String>::new());
    assert_eq!(
        selections(&effective),
        expect([Token(&access), Token(&both), Token(&both), Unavailable])
    );
    // `oauth` alone: people use OAuth; nothing is implied for service
    // accounts and system principals, who have no method.
    let (effective, errors) = check(ConnectionConfig {
        oauth: Some(oauth.clone()),
        ..implicit_connection()
    });
    assert_eq!(errors, Vec::<String>::new());
    assert_eq!(effective.token_profiles, None);
    assert_eq!(
        selections(&effective),
        expect([OAuth(&oauth), Unavailable, Unavailable, Unavailable])
    );
    // `oauth` with `token_profiles`: service accounts and system principals
    // use those types.
    let (effective, errors) = check(ConnectionConfig {
        oauth: Some(oauth.clone()),
        token_profiles: Some(both.clone()),
        ..implicit_connection()
    });
    assert_eq!(errors, Vec::<String>::new());
    assert_eq!(
        selections(&effective),
        expect([OAuth(&oauth), Token(&both), Token(&both), Unavailable])
    );

    // Every other combination fails with the remedy.
    let beside_oauth = "credentials.connections.gitlab.service_account_token_profiles cannot be set beside oauth: there token_profiles applies only to service accounts and system principals";
    for (connection, error) in [
        (
            ConnectionConfig {
                service_account_token_profiles: Some(access.clone()),
                ..implicit_connection()
            },
            "credentials.connections.gitlab.service_account_token_profiles requires token_profiles, which it overrides for service accounts and system principals",
        ),
        (
            ConnectionConfig {
                service_account_token_profiles: Some(access.clone()),
                oauth: Some(oauth.clone()),
                ..implicit_connection()
            },
            beside_oauth,
        ),
        (
            ConnectionConfig {
                service_account_token_profiles: Some(access.clone()),
                oauth: Some(oauth.clone()),
                ..token_connection("gitlab-access-token")
            },
            beside_oauth,
        ),
    ] {
        assert_eq!(check(connection.clone()).1, [error], "{connection:?}");
    }
    for removed in [
        "user_token_profiles = [\"gitlab-access-token\"]",
        "token_profile = \"gitlab-access-token\"",
    ] {
        let raw = format!("{MINIMAL_BROKER_CONFIG}\n[credentials.connections.gitlab]\n{removed}\n");
        let error = parse_test_config(&raw).unwrap_err().to_string();
        assert!(error.contains("unknown field"), "{removed}: {error}");
    }
}

/// A Git gateway accepts a list mixing basic and bearer profiles, so service
/// accounts may store either type for one connection.
#[test]
fn accepts_a_git_gateway_connection_mixing_token_kinds() {
    let mut config = sample_broker();
    enable_test_managed_store(&mut config);
    let mut gateway = git_http_gateway_config();
    gateway.credential_modes = vec!["per_user".to_string()];
    config.gateways.insert("gitlab_git".to_string(), gateway);
    use_connection(
        &mut config,
        "repositories",
        ConnectionConfig {
            display_name: None,
            token_profiles: Some(vec!["git-bearer-token".to_string()]),
            service_account_token_profiles: Some(vec![
                "git-bearer-token".to_string(),
                "git-basic-api-token".to_string(),
            ]),
            oauth: None,
        },
        &["gitlab_git"],
    );

    validate_broker_config(&config).unwrap();
    let connection = config
        .credentials
        .personal_connection("gitlab_git")
        .unwrap();
    assert_eq!(
        connection.select(Some(crate::PrincipalKind::System)),
        crate::Selection::Token(&[
            "git-bearer-token".to_string(),
            "git-basic-api-token".to_string()
        ])
    );
}

/// The shared-upstream check applies to the implicit type as to a list.
#[test]
fn rejects_an_implicit_token_connection_across_upstreams() {
    let mut config = sample_broker();
    enable_test_managed_store(&mut config);
    let mut gateway = git_http_gateway_config();
    gateway.credential_modes = vec!["per_user".to_string()];
    gateway.upstream_base_url = "https://git.other.example".to_string();
    gateway.allowed_upstream_hosts = vec!["https://git.other.example/**".to_string()];
    config.gateways.insert("gitlab_git".to_string(), gateway);
    use_connection(
        &mut config,
        "gitlab",
        implicit_connection(),
        &["gitlab", "gitlab_git"],
    );

    let errors = validation_errors(validate_broker_config(&config));
    assert_eq!(
        errors
            .iter()
            .filter(|error| error.starts_with("credentials.connections.gitlab"))
            .collect::<Vec<_>>(),
        [
            "credentials.connections.gitlab: gitlab acts on https://gitlab.example.com but gitlab_git acts on https://git.other.example; a token connection's consumers must act on one upstream"
        ]
    );
}

#[test]
fn connection_ids_share_the_service_namespace_with_their_consumers_only() {
    let mut config = sample_broker();
    enable_test_managed_store(&mut config);
    use_connection(
        &mut config,
        "confluence",
        token_connection("atlassian-api-token"),
        &["jira"],
    );
    use_connection(
        &mut config,
        "broker",
        token_connection("gitlab-access-token"),
        &["gitlab"],
    );

    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(
        &errors,
        "credentials.connections.confluence collides with the configured service confluence, which does not consume it",
    );
    assert_contains(
        &errors,
        "credentials.connections.broker uses an invalid connection ID",
    );

    let mut config = sample_broker();
    enable_test_managed_store(&mut config);
    let mut gateway = git_http_gateway_config();
    gateway.credential_modes = vec!["per_user".to_string()];
    config.gateways.insert("gitlab_git".to_string(), gateway);
    use_connection(
        &mut config,
        "gitlab_git",
        token_connection("gitlab-access-token"),
        &["gitlab"],
    );
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(
        &errors,
        "credentials.connections.gitlab_git collides with the configured service gitlab_git, which does not consume it",
    );
}

#[test]
fn rejects_oauth_connections_consumers_cannot_use() {
    let mut config = sample_broker();
    enable_test_managed_store(&mut config);
    let mut gateway = git_http_gateway_config();
    gateway.credential_modes = vec!["per_user".to_string()];
    config.gateways.insert("gitlab_git".to_string(), gateway);
    let oauth = |profile: &str| ConnectionOAuthConfig {
        registration: "gitlab".to_string(),
        profile: profile.to_string(),
    };
    use_connection(
        &mut config,
        "gitlab",
        ConnectionConfig {
            display_name: None,
            token_profiles: Some(vec!["gitlab-access-token".to_string()]),
            service_account_token_profiles: None,
            oauth: Some(oauth("default")),
        },
        &["gitlab", "gitlab_git"],
    );
    use_connection(
        &mut config,
        "gitlab_projects",
        ConnectionConfig {
            display_name: None,
            token_profiles: None,
            service_account_token_profiles: None,
            oauth: Some(oauth("projects")),
        },
        &[],
    );

    let errors = validation_errors(validate_broker_config(&config));
    for needle in [
        "credentials.connections.gitlab.oauth must name a configured registration and permission profile",
        "credential connections gitlab and gitlab_projects share OAuth registration gitlab with different permission profiles (default and projects); connections sharing a registration must use the same profile",
    ] {
        assert_contains(&errors, needle);
    }
    // GitLab REST and a per_user Git gateway both accept delegated access.
    assert!(
        !errors
            .iter()
            .any(|error| error.contains("requires every consumer to accept delegated credentials")),
        "{errors:#?}"
    );
}

#[test]
fn connections_require_the_managed_store_and_credential_encryption() {
    let mut config = sample_broker();
    config.credential_encryption = None;
    use_connection(
        &mut config,
        "jira",
        token_connection("atlassian-api-token"),
        &["jira"],
    );

    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(&errors, "credentials.connections requires managed_store");
    assert_contains(
        &errors,
        "credentials.connections requires credential_encryption",
    );
}

#[test]
fn backend_validation_resolves_connection_token_profiles() {
    let mut config = sample_broker();
    let jira = configured_provider_descriptors(&config)
        .into_iter()
        .find(|descriptor| descriptor.service == "jira")
        .unwrap();
    config
        .credentials
        .connections
        .insert("jira".to_string(), token_connection("atlassian-api-token"));
    config.credentials.connections.insert(
        "both".to_string(),
        ConnectionConfig {
            oauth: Some(connection_oauth("atlassian")),
            ..token_connection("atlassian-api-token")
        },
    );
    config.credentials.connections.insert(
        "oauth_only".to_string(),
        ConnectionConfig {
            display_name: None,
            token_profiles: None,
            service_account_token_profiles: None,
            oauth: Some(ConnectionOAuthConfig {
                registration: "atlassian".to_string(),
                profile: "default".to_string(),
            }),
        },
    );
    config
        .credentials
        .connections
        .insert("unknown_profile".to_string(), token_connection("unknown"));
    let resolve = |connection: &str| {
        let mut config = config.clone();
        config.credentials.per_user.insert(
            "jira".to_string(),
            connection_per_user_credential(connection),
        );
        let sources = BackendCredentials::new(&config.credentials, "jira", &jira);
        let kinds = sources.kinds();
        (
            kinds
                .per_user_profiles
                .iter()
                .map(|profile| (profile.name.clone(), profile.kind))
                .collect::<Vec<_>>(),
            kinds.per_user_delegated,
        )
    };
    let api_token = || vec![("atlassian-api-token".to_string(), "basic_api_token")];

    assert_eq!(resolve("jira"), (api_token(), false));
    // The token profiles, even when OAuth is also configured.
    assert_eq!(resolve("both"), (api_token(), true));
    assert_eq!(resolve("oauth_only"), (vec![], true));
    assert_eq!(resolve("unknown_profile"), (vec![], false));
    assert_eq!(resolve("missing"), (vec![], false));
}

#[test]
fn backend_validation_reports_delegated_access_beside_a_token_profile() {
    let mut config = sample_broker();
    enable_test_managed_store(&mut config);
    use_atlassian_gateway_for_jira(&mut config);
    use_connection(
        &mut config,
        "jira",
        ConnectionConfig {
            oauth: Some(connection_oauth("atlassian")),
            ..token_connection("atlassian-bearer-token")
        },
        &["jira"],
    );

    let errors = validation_errors(validate_broker_config(&config));
    // The backend sees the bearer token profile and the delegated access
    // beside it, which the Atlassian gateway accepts together.
    assert!(
        !errors
            .iter()
            .any(|error| error.starts_with("providers.jira")
                || error.starts_with("credentials.per_user.jira")),
        "{errors:?}"
    );

    // People on OAuth through the gateway beside service accounts' classic
    // tokens on the site and service-account tokens on the gateway.
    config
        .credentials
        .connections
        .get_mut("jira")
        .unwrap()
        .token_profiles = Some(vec![
        "atlassian-api-token".to_string(),
        "atlassian-bearer-token".to_string(),
    ]);
    let errors = validation_errors(validate_broker_config(&config));
    assert!(
        !errors
            .iter()
            .any(|error| error.starts_with("providers.jira")
                || error.starts_with("credentials.per_user.jira")),
        "{errors:?}"
    );
}

#[test]
fn accepts_atlassian_gateway_with_bearer_connection_per_user_credentials() {
    let mut config = sample_broker();
    enable_test_managed_store(&mut config);
    use_atlassian_gateway_for_jira(&mut config);
    use_connection(
        &mut config,
        "jira",
        token_connection("atlassian-bearer-token"),
        &["jira"],
    );
    config.policy.grants[0].credential_mode = "per_user".to_string();

    validate_broker_config(&config).unwrap();
}

/// Classic connection tokens take the site route beside gateway service
/// and lookup credentials.
#[test]
fn accepts_classic_connection_tokens_beside_gateway_credentials() {
    let mut config = sample_broker();
    enable_test_managed_store(&mut config);
    use_atlassian_gateway_for_jira(&mut config);
    use_connection(
        &mut config,
        "jira",
        token_connection("atlassian-api-token"),
        &["jira"],
    );
    config.policy.grants[0].credential_mode = "per_user".to_string();

    validate_broker_config(&config).unwrap();
}

#[test]
fn accepts_confluence_gateway_with_bearer_connection_per_user_credentials() {
    let mut config = sample_broker();
    enable_test_managed_store(&mut config);
    use_atlassian_gateway_for_confluence(&mut config);
    use_connection(
        &mut config,
        "confluence",
        token_connection("atlassian-bearer-token"),
        &["confluence"],
    );

    validate_broker_config(&config).unwrap();
}

/// Sets `service`'s allowlist to `patterns`.
fn set_atlassian_allowlist(config: &mut BrokerConfig, service: &str, patterns: &[&str]) {
    let patterns = patterns.iter().map(|pattern| pattern.to_string()).collect();
    match service {
        "jira" => {
            config
                .providers
                .get_mut::<agent_access_jira::JiraProviderConfig>()
                .unwrap()
                .allowed_upstream_hosts = patterns;
        }
        _ => {
            config
                .providers
                .get_mut::<agent_access_confluence::ConfluenceProviderConfig>()
                .unwrap()
                .allowed_upstream_hosts = patterns;
        }
    }
}

/// The shared lookup credential takes the route its own token type
/// selects, independently of the execution credentials: a classic lookup
/// credential beside gateway credentials, a bearer one beside classic
/// credentials and a scoped one naming its profile all validate when the
/// allowlist covers both routes. An uncovered route is reported for the
/// lookup credential.
#[test]
fn atlassian_lookup_credentials_take_their_own_route() {
    for (service, tenant, gateway_bases) in [
        (
            "jira",
            "https://example.atlassian.net/rest/api/3/**",
            "https://api.atlassian.com/ex/jira/00000000-0000-0000-0000-000000000000/rest/api/3/",
        ),
        (
            "confluence",
            "https://example.atlassian.net/wiki/**",
            "https://api.atlassian.com/ex/confluence/00000000-0000-0000-0000-000000000000/wiki/rest/api/ and https://api.atlassian.com/ex/confluence/00000000-0000-0000-0000-000000000000/wiki/api/v2/",
        ),
    ] {
        // Classic lookup credentials beside gateway service credentials.
        let mut config = sample_broker();
        route_both_atlassian_products_through_the_gateway(&mut config);
        validate_broker_config(&config).unwrap();
        let lookup = config.credentials.lookup.get_mut(service).unwrap();
        lookup.kind = "basic_api_token".to_string();
        lookup.username_ref = Some(format!("env:{}_LOOKUP_USERNAME", service.to_uppercase()));
        validate_broker_config(&config).unwrap();

        // A bearer lookup credential beside classic execution credentials,
        // and a scoped one naming its profile.
        let mut config = sample_broker();
        let lookup = config.credentials.lookup.get_mut(service).unwrap();
        lookup.kind = "bearer_token".to_string();
        lookup.username_ref = None;
        validate_broker_config(&config).unwrap();
        let lookup = config.credentials.lookup.get_mut(service).unwrap();
        lookup.kind = "basic_api_token".to_string();
        lookup.username_ref = Some(format!("env:{}_LOOKUP_USERNAME", service.to_uppercase()));
        lookup.profile = Some("atlassian-scoped-api-token".to_string());
        validate_broker_config(&config).unwrap();

        // The tenant alone does not cover the scoped lookup credential.
        set_atlassian_allowlist(&mut config, service, &[tenant]);
        assert_eq!(
            validation_errors(validate_broker_config(&config)),
            [format!(
                "credentials.lookup.{service} (profile atlassian-scoped-api-token) takes the Atlassian gateway route, but providers.{service}.allowed_upstream_hosts does not cover {gateway_bases}"
            )],
            "{service}"
        );
    }
}

/// A secret store's records route by their own kind at run time; offline,
/// only the site route is checked, so a secret store validates beside the
/// gateway and fails only when the tenant is not covered.
#[test]
fn secret_store_per_user_credentials_are_checked_on_the_site_route() {
    let mut config = sample_broker();
    use_atlassian_gateway_for_jira(&mut config);
    config.credentials.per_user.insert(
        "jira".to_string(),
        jira_per_user_credential("/etc/agent-access/jira-user-credentials.json"),
    );
    config.policy.grants[0].credential_mode = "per_user".to_string();
    validate_broker_config(&config).unwrap();

    set_atlassian_allowlist(
        &mut config,
        "jira",
        &["https://api.atlassian.com/ex/jira/**"],
    );
    assert_eq!(
        validation_errors(validate_broker_config(&config)),
        [
            "credentials.per_user.jira (secret_store) takes the site route its basic_api_token records take, but providers.jira.allowed_upstream_hosts does not cover https://example.atlassian.net/rest/api/3/"
        ]
    );
}

#[test]
fn rejects_invalid_allowlist_wildcards() {
    let mut config = sample_broker();
    config
        .providers
        .get_mut::<agent_access_jira::JiraProviderConfig>()
        .unwrap()
        .allowed_upstream_hosts = vec!["https://*.atlassian.net/rest/api/3/**".to_string()];
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(&errors, "must not wildcard the host");

    let mut config = sample_broker();
    config
        .providers
        .get_mut::<agent_access_jira::JiraProviderConfig>()
        .unwrap()
        .allowed_upstream_hosts =
        vec!["https://example.atlassian.net/rest/api/3/*issue".to_string()];
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(&errors, "invalid wildcard path segment");
}

#[test]
fn rejects_raw_secret_values() {
    let mut config = sample_broker();
    config
        .credentials
        .service
        .get_mut("jira")
        .unwrap()
        .token_ref = Some("literal-secret".to_string());
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(&errors, "must use env:NAME or file:/absolute/path");
}

#[test]
fn rejects_secret_store_outside_per_user_and_relative_store_paths() {
    let mut config = sample_broker();
    config.credentials.service.get_mut("jira").unwrap().kind = "secret_store".to_string();
    config.credentials.service.get_mut("jira").unwrap().provider = Some("local_file".to_string());
    config.credentials.service.get_mut("jira").unwrap().path =
        Some("/etc/agent-access/jira-users.json".to_string());
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(
        &errors,
        "secret_store is supported only for credentials.per_user",
    );

    let mut config = sample_broker();
    config.credentials.per_user.insert(
        "jira".to_string(),
        CredentialConfig {
            kind: "secret_store".to_string(),
            username_ref: None,
            token_ref: None,
            provider: Some("local_file".to_string()),
            path: Some("relative-users.json".to_string()),
            read_only: None,
            connection: None,
            profile: None,
        },
    );
    config.policy.grants[0].credential_mode = "per_user".to_string();
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(&errors, "path must be absolute for secret_store");
}

#[test]
fn managed_storage_rejects_sqlite_and_literal_credentials_without_echoing_values() {
    for (setting, diagnostic) in [
        (
            "[managed_store]\ntype='sqlite'\npath='/SENSITIVE/old.db'",
            "store import-sqlite",
        ),
        (
            "[managed_store]\ntype='postgresql'\nauto_migrate=true",
            "store import-sqlite",
        ),
        ("[postgresql]\npassword='SENSITIVE'", "password_file"),
        (
            "[postgresql]\nurl='postgresql://u:SENSITIVE@db'",
            "password_file",
        ),
        ("[postgresql]\noptions='SENSITIVE'", "password_file"),
    ] {
        let errors = config_error_messages(parse_test_config(setting));
        assert_contains(&errors, diagnostic);
        assert!(errors.iter().all(|error| !error.contains("SENSITIVE")));
    }
}

#[test]
fn managed_storage_requires_both_sections_and_valid_revisions() {
    let mut config = sample_broker();
    enable_test_managed_store(&mut config);
    validate_broker_config(&config).unwrap();
    let mut invalid = config.clone();
    invalid.postgresql = None;
    assert_contains(
        &validation_errors(validate_broker_config(&invalid)),
        "managed_store requires [postgresql]",
    );
    let mut invalid = config.clone();
    invalid.managed_store = None;
    assert_contains(
        &validation_errors(validate_broker_config(&invalid)),
        "postgresql requires [managed_store]",
    );
    for (configuration, keys) in [(0, 1), (1, -1)] {
        let mut invalid = config.clone();
        let store = invalid.managed_store.as_mut().unwrap();
        store.configuration_revision = configuration;
        store.key_set_revision = keys;
        assert_contains(
            &validation_errors(validate_broker_config(&invalid)),
            "key_set_revision must be positive",
        );
    }
    for id in [None, Some(uuid::Uuid::nil())] {
        config.managed_store.as_mut().unwrap().deployment_id = id;
        assert_contains(
            &validation_errors(validate_broker_config(&config)),
            "managed_store.deployment_id",
        );
    }
    config.managed_store.as_mut().unwrap().kind = "sqlite".into();
    assert_contains(
        &validation_errors(validate_broker_config(&config)),
        "managed_store.type must be postgresql",
    );
    disable_test_managed_store(&mut config);
    config.deployment.route_check = Some(postgresql::config::RouteCheckConfig {
        proxy_peers: vec!["192.0.2.8".parse().unwrap()],
    });
    assert_contains(
        &validation_errors(validate_broker_config(&config)),
        "deployment.route_check requires [managed_store]",
    );
}

#[test]
fn accepts_short_absolute_file_secret_refs() {
    assert!(is_secret_ref("file:/x"));
}

#[test]
fn rejects_trust_all_proxy_and_invalid_proxy_entries() {
    let mut config = sample_broker();
    config.network.trusted_proxies = vec!["*".to_string()];
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(&errors, "cannot trust all sources");

    let mut config = sample_broker();
    config.network.trusted_proxies = vec!["::/0".to_string()];
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(&errors, "cannot trust all sources");

    let mut config = sample_broker();
    config.deployment.environment = "production".to_string();
    config.deployment.allow_production_anonymous = true;
    config.network.trusted_proxies = vec!["0.0.0.0/0".to_string()];
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(&errors, "cannot trust all sources");

    let mut config = sample_broker();
    config.network.trusted_proxies = vec!["not-an-ip".to_string()];
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(&errors, "must be an IP address or CIDR");
}

#[test]
fn management_defaults_do_not_allow_classless_admin_identities() {
    let management = ManagementConfig::default();

    assert!(!management.allow_classless_admin_identities);
    assert!(!management.allow_classless_user_management);
}

#[test]
fn management_enabled_without_store_requires_classless_admin_bootstrap() {
    let mut config = sample_broker();
    config.management.enabled = true;
    disable_test_managed_store(&mut config);

    let errors = validation_errors(validate_broker_config(&config));

    assert_contains(&errors, "management.enabled without managed_store requires");
}

#[test]
fn management_enabled_without_store_allows_explicit_classless_admin_bootstrap() {
    let mut config = sample_broker();
    config.management.enabled = true;
    config.management.allow_classless_admin_identities = true;
    config.management.admin_principals = vec!["admin".to_string()];
    disable_test_managed_store(&mut config);

    validate_broker_config(&config).unwrap();
}

#[test]
fn management_deserialization_defaults_do_not_allow_classless_admin_identities() {
    let raw = r#"
[deployment]
environment = "development"

[identity]
mode = "required"
authority = "toml"

[management]
enabled = false

[policy]
authority = "toml"
default_decision = "deny"

[limits]
upload_spool_dir = "upload-spool"
"#;
    let config = parse_test_config(raw).unwrap();

    assert!(!config.management.allow_classless_admin_identities);
    assert!(!config.management.allow_classless_user_management);
}

#[test]
fn deployment_defaults_do_not_enable_fake_service() {
    let deployment = DeploymentConfig::default();

    assert!(!deployment.enable_fake_service);
}

#[test]
fn fake_service_requires_explicit_non_production_enablement() {
    let mut config = sample_broker();
    config.credentials.service.insert(
        "fake".to_string(),
        CredentialConfig {
            kind: "bearer_token".to_string(),
            username_ref: None,
            token_ref: Some("env:FAKE_SERVICE_TOKEN".to_string()),
            provider: None,
            path: None,
            read_only: None,
            connection: None,
            profile: None,
        },
    );
    config.policy.grants[0].service = "fake".to_string();
    config.policy.grants[0].actions = vec!["echo".to_string()];
    config.policy.grants[0].resources = select_resources(
        &mut config,
        FAKE_PROJECT_RESOURCE.id().clone(),
        &[exact("TEST")],
    );

    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(&errors, "references unknown service fake");

    config.deployment.enable_fake_service = true;
    config.providers.insert(FakeProviderConfig::default());
    validate_broker_config(&config).unwrap();

    config.deployment.environment = "production".to_string();
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(
        &errors,
        "deployment.enable_fake_service is not allowed in production",
    );
}

#[test]
fn attribution_globs_validate_against_configured_provider_capabilities() {
    let mut config = sample_broker();
    config.attribution.actions.insert(
        "jira".to_string(),
        vec!["comment.*".to_string(), "issue.update".to_string()],
    );
    validate_broker_config(&config).unwrap();

    config
        .attribution
        .actions
        .insert("jira".to_string(), vec!["issue.delete".to_string()]);
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(
        &errors,
        "attribution.actions.jira[0] must match at least one attribution-capable jira action enabled by the current configuration",
    );

    for pattern in [
        "issue[.*",
        "issue].*",
        "issue{.*",
        "issue}.*",
        r"issue\.*",
        "issue/*",
    ] {
        config
            .attribution
            .actions
            .insert("jira".to_string(), vec![pattern.to_string()]);
        let errors = validation_errors(validate_broker_config(&config));
        assert_contains(
            &errors,
            "attribution.actions.jira[0] contains unsupported glob characters",
        );
    }
}

#[test]
fn attribution_patterns_match_only_actions_enabled_by_format_settings() {
    let mut config = sample_broker();
    config
        .attribution
        .actions
        .insert("jira".to_string(), vec!["comment.*".to_string()]);
    validate_broker_config(&config).unwrap();

    config
        .providers
        .get_mut::<agent_access_jira::JiraProviderConfig>()
        .unwrap()
        .content
        .comment_formats = vec![];
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(
        &errors,
        "attribution.actions.jira[0] must match at least one attribution-capable jira action enabled by the current configuration",
    );
}

#[test]
fn attribution_globs_for_unconfigured_services_are_rejected() {
    let raw = r#"
[identity]
mode = "anonymous"
authority = "toml"

[policy]
authority = "toml"
default_decision = "deny"

[attribution.actions]
gitlab = ["does.not.match"]
bitbucket = ["*"]

[limits]
upload_spool_dir = "upload-spool"
"#;
    let config = parse_test_config(raw).unwrap();

    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(
        &errors,
        "attribution.actions.gitlab names a service that is not configured",
    );
    assert_contains(
        &errors,
        "attribution.actions.bitbucket names a service that is not configured",
    );
}

#[test]
fn git_http_gateway_accepts_typed_repository_resources_and_exposes_capabilities() {
    let mut config = sample_broker();
    config.credentials.service.insert(
        "gitlab_git".to_string(),
        fake_service_credential("env:GITLAB_SERVICE_TOKEN"),
    );
    config
        .gateways
        .insert("gitlab_git".to_string(), git_http_gateway_config());
    let resources = select_resources(
        &mut config,
        GIT_REPOSITORY_RESOURCE.id().clone(),
        &[
            exact("sip/service"),
            exact("platform/tool"),
            namespace("sip/platform"),
        ],
    );
    config.policy.grants.push(PolicyGrantConfig {
        subjects: vec!["group:anonymous".to_string()],
        service: "gitlab_git".to_string(),
        actions: vec!["repo.fetch".to_string(), "repo.push".to_string()],
        resources,
        execution_contexts: Some(vec!["default".to_string()]),
        credential_mode: "service".to_string(),
        priority: None,
    });
    validate_broker_config(&config).unwrap();
    let catalog = configured_service_descriptors(&config);
    let gitlab = catalog.get("gitlab_git").unwrap();
    assert_eq!(gitlab.scope_types(), ["repository".to_string()].into());
    assert_eq!(
        gitlab.action("repo.fetch").unwrap().required_scope_types(),
        vec!["repository"]
    );
    assert_eq!(
        gitlab.action("repo.push").unwrap().credential_modes,
        vec!["service"]
    );
}

#[test]
fn gitlab_rest_provider_accepts_exact_namespace_and_all_resources() {
    let mut config = sample_broker();
    let resources = select_resources(
        &mut config,
        GIT_REPOSITORY_RESOURCE.id().clone(),
        &[
            exact("sip/service"),
            exact("platform/tool"),
            namespace("ops/platform"),
        ],
    );
    config
        .policy
        .grants
        .iter_mut()
        .find(|g| g.service == "gitlab")
        .unwrap()
        .resources = resources;
    validate_broker_config(&config).unwrap();
    let catalog = configured_service_descriptors(&config);
    let gitlab = catalog.get("gitlab").unwrap();
    assert_eq!(gitlab.scope_types(), ["repository".to_string()].into());
    let capabilities = agent_access_gitlab::gitlab_descriptor(
        config
            .providers
            .get::<agent_access_gitlab::GitlabProviderConfig>()
            .unwrap(),
    );
    assert_eq!(
        capabilities.resource_scopes["repository"]
            .as_scalar()
            .unwrap()
            .0,
        GIT_REPOSITORY_RESOURCE.id()
    );
    assert!(
        capabilities.resource_scopes["repository"]
            .as_scalar()
            .unwrap()
            .1
            .contains(&"all".to_string())
    );
    assert_eq!(
        gitlab
            .action("project.view")
            .unwrap()
            .required_scope_types(),
        vec!["repository"]
    );
    assert_eq!(
        gitlab
            .action("project.upload")
            .unwrap()
            .required_scope_types(),
        vec!["repository"]
    );
    assert_eq!(
        gitlab.action("project.upload").unwrap().credential_modes,
        vec!["service", "per_user"]
    );
    assert_eq!(
        gitlab
            .actions
            .iter()
            .map(|action| action.action.clone())
            .collect::<BTreeSet<_>>(),
        capabilities
            .actions
            .iter()
            .map(|a| a.action.clone())
            .collect::<BTreeSet<_>>()
    );
    assert_eq!(
        gitlab.action("commit.view").unwrap().credential_modes,
        vec!["service", "per_user"]
    );

    let resources = select_resources(
        &mut config,
        GIT_REPOSITORY_RESOURCE.id().clone(),
        &[ResourceSelector::All],
    );
    config
        .policy
        .grants
        .iter_mut()
        .find(|g| g.service == "gitlab")
        .unwrap()
        .resources = resources;
    validate_broker_config(&config).unwrap();

    config.credentials.per_user.insert(
        "gitlab".to_string(),
        jira_per_user_credential("/tmp/gitlab-user-credentials.json"),
    );
    let resources = select_resources(
        &mut config,
        GIT_REPOSITORY_RESOURCE.id().clone(),
        &[ResourceSelector::All],
    );
    config.policy.grants.push(PolicyGrantConfig {
        subjects: vec!["group:anonymous".to_string()],
        service: "gitlab".to_string(),
        actions: vec!["project.view".to_string()],
        resources,
        execution_contexts: Some(vec!["default".to_string()]),
        credential_mode: "per_user".to_string(),
        priority: None,
    });
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(&errors, "overlapping repository scope values");
}

#[test]
fn gitlab_rest_provider_validates_page_limit_and_project_allowlist() {
    let mut config = sample_broker();
    let gitlab = config
        .providers
        .get_mut::<agent_access_gitlab::GitlabProviderConfig>()
        .unwrap();
    gitlab.search.max_results = 101;
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(
        &errors,
        "providers.gitlab.search.max_results must be less than or equal to 100",
    );

    let mut config = sample_broker();
    let gitlab = config
        .providers
        .get_mut::<agent_access_gitlab::GitlabProviderConfig>()
        .unwrap();
    gitlab.allowed_upstream_hosts = vec!["https://gitlab.example.com/api/v4/user".to_string()];
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(
        &errors,
        "providers.gitlab.allowed_upstream_hosts must include providers.gitlab.api_base_url path prefix",
    );

    let mut config = sample_broker();
    let gitlab = config
        .providers
        .get_mut::<agent_access_gitlab::GitlabProviderConfig>()
        .unwrap();
    gitlab.content.max_body_bytes = 0;
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(
        &errors,
        "providers.gitlab.content.max_body_bytes must be non-zero",
    );

    let mut config = sample_broker();
    config.limits.max_http_body_bytes = 1024;
    let gitlab = config
        .providers
        .get_mut::<agent_access_gitlab::GitlabProviderConfig>()
        .unwrap();
    gitlab.content.max_body_bytes = 1025;
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(
        &errors,
        "providers.gitlab.content.max_body_bytes must be less than or equal to limits.max_http_body_bytes",
    );

    let mut config = sample_broker();
    let gitlab = config
        .providers
        .get_mut::<agent_access_gitlab::GitlabProviderConfig>()
        .unwrap();
    gitlab.content.max_commit_actions = 0;
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(
        &errors,
        "providers.gitlab.content.max_commit_actions must be non-zero",
    );

    let mut config = sample_broker();
    let gitlab = config
        .providers
        .get_mut::<agent_access_gitlab::GitlabProviderConfig>()
        .unwrap();
    gitlab.content.max_commit_actions = 101;
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(
        &errors,
        "providers.gitlab.content.max_commit_actions must be less than or equal to 100",
    );

    let mut config = sample_broker();
    let gitlab = config
        .providers
        .get_mut::<agent_access_gitlab::GitlabProviderConfig>()
        .unwrap();
    gitlab.content.max_file_bytes = 0;
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(
        &errors,
        "providers.gitlab.content.max_file_bytes must be non-zero",
    );

    let mut config = sample_broker();
    config.limits.max_http_body_bytes = 1024;
    let gitlab = config
        .providers
        .get_mut::<agent_access_gitlab::GitlabProviderConfig>()
        .unwrap();
    gitlab.content.max_file_bytes = 1025;
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(
        &errors,
        "providers.gitlab.content.max_file_bytes must be less than or equal to limits.max_http_body_bytes",
    );

    let mut config = sample_broker();
    let gitlab = config
        .providers
        .get_mut::<agent_access_gitlab::GitlabProviderConfig>()
        .unwrap();
    gitlab.content.max_raw_download_bytes = 0;
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(
        &errors,
        "providers.gitlab.content.max_raw_download_bytes must be non-zero",
    );

    let mut config = sample_broker();
    config.limits.max_download_bytes = 1024;
    let gitlab = config
        .providers
        .get_mut::<agent_access_gitlab::GitlabProviderConfig>()
        .unwrap();
    gitlab.content.max_raw_download_bytes = 1025;
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(
        &errors,
        "providers.gitlab.content.max_raw_download_bytes must be less than or equal to limits.max_download_bytes",
    );
}

#[test]
fn gitlab_webhook_destination_policy_is_optional_and_strictly_validated() {
    let config = sample_broker();
    assert!(
        config
            .providers
            .get::<agent_access_gitlab::GitlabProviderConfig>()
            .unwrap()
            .webhooks
            .allowed_destinations
            .is_empty()
    );
    validate_broker_config(&config).unwrap();

    let mut config = sample_broker();
    config
        .providers
        .get_mut::<agent_access_gitlab::GitlabProviderConfig>()
        .unwrap()
        .webhooks
        .allowed_destinations = vec![
        "https://hooks.example.com/gitlab/**".to_string(),
        "http://hooks.internal.example/**".to_string(),
        // Distinct nondefault ports are distinct destinations.
        "https://hooks.example.com:8443/gitlab/**".to_string(),
        "https://hooks.example.com:9443/gitlab/**".to_string(),
    ];
    validate_broker_config(&config).unwrap();

    let mut config = sample_broker();
    config
        .providers
        .get_mut::<agent_access_gitlab::GitlabProviderConfig>()
        .unwrap()
        .webhooks
        .allowed_destinations = vec![
        "ftp://hooks.example.com/**".to_string(),
        "https://*.example.com/**".to_string(),
        "https://user:pass@hooks.example.com/**".to_string(),
        "https://hooks.example.com/**?tenant=one".to_string(),
        "https://hooks.example.com/**#fragment".to_string(),
        "https://hooks.example.com/git*lab".to_string(),
    ];
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(&errors, "must use http or https");
    assert_contains(&errors, "must not wildcard the host");
    assert_contains(&errors, "must not include credentials");
    assert_contains(&errors, "must not include a query");
    assert_contains(&errors, "must not include a fragment");
    assert_contains(&errors, "has invalid wildcard path segment git*lab");

    let mut config = sample_broker();
    config
        .providers
        .get_mut::<agent_access_gitlab::GitlabProviderConfig>()
        .unwrap()
        .webhooks
        .allowed_destinations = vec![
        "https://HOOKS.example.com:443/gitlab/**".to_string(),
        "https://hooks.example.com/gitlab/**".to_string(),
    ];
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(&errors, "contains duplicate normalized entry");
}

#[test]
fn policy_toml_supports_typed_resource_catalog_and_references() {
    let raw = r#"
[deployment]
environment = "development"
[identity]
mode = "anonymous"
authority = "toml"
[credentials.service.gitlab_git]
type = "bearer_token"
token_ref = "env:GITLAB_SERVICE_TOKEN"
[gateways.gitlab_git]
kind = "git_http"
display_name = "GitLab Git"
broker_hosts = ["git.example.test"]
upstream_base_url = "https://gitlab.example.com"
allowed_upstream_hosts = ["https://gitlab.example.com/**"]
auth_modes = ["basic_broker_token"]
credential_modes = ["service"]
[gateways.gitlab_git.git]
allow_fetch = true
allow_push = true
deny_ref_patterns = ["refs/heads/main"]
[policy]
authority = "toml"
default_decision = "deny"
[[policy.resources]]
id = "repository"
resource_type = "git_repository"
selector = { kind = "exact", value = "sip/service" }
allowed_execution_contexts = ["default"]
[[policy.resources]]
id = "namespace"
resource_type = "git_repository"
selector = { kind = "namespace", value = "sip/platform" }
allowed_execution_contexts = ["default"]
[[policy.resource_groups]]
id = "repositories"
name = "Repositories"
included_resource_ids = ["repository", "namespace"]
[[policy.grants]]
subjects = ["group:anonymous"]
service = "gitlab_git"
actions = ["repo.fetch", "repo.push"]
credential_mode = "service"
resources = { resource_group_ids = ["repositories"] }

[limits]
upload_spool_dir = "upload-spool"
"#;
    let config: BrokerConfig = parse_test_config(raw).unwrap();
    validate_broker_config(&config).unwrap();
    assert_eq!(
        config.gateways["gitlab_git"].protocol_fields["git"]["allow_push"].as_bool(),
        Some(true)
    );
    assert_eq!(
        config.policy.grants[0].resources.resource_group_ids,
        vec!["repositories"]
    );
    assert_eq!(config.policy.resources[0].selector, exact("sip/service"));
    assert_eq!(
        config.policy.resources[1].selector,
        namespace("sip/platform")
    );
    assert!(config.policy.resources[0].display_name.is_none());
    assert!(
        parse_test_config(&raw.replace(
            "resources = { resource_group_ids = [\"repositories\"] }",
            "resource_scopes = { repository = [\"sip/service\"] }"
        ))
        .is_err()
    );
}

#[test]
fn git_http_gateway_rejects_invalid_gateway_and_selector_shapes() {
    let with_gateway = |gateway: GatewayConfig| {
        let mut config = sample_broker();
        config.credentials.service.insert(
            "gitlab_git".to_string(),
            fake_service_credential("env:GITLAB_SERVICE_TOKEN"),
        );
        config.gateways.insert("gitlab_git".to_string(), gateway);
        let resources = select_resources(
            &mut config,
            GIT_REPOSITORY_RESOURCE.id().clone(),
            &[exact("sip/service")],
        );
        config.policy.grants.push(PolicyGrantConfig {
            subjects: vec!["group:anonymous".to_string()],
            service: "gitlab_git".to_string(),
            actions: vec!["repo.fetch".to_string()],
            resources,
            execution_contexts: Some(vec!["default".to_string()]),
            credential_mode: "service".to_string(),
            priority: None,
        });
        config
    };
    let mut gateway = git_http_gateway_config();
    gateway.broker_hosts = vec!["*.example.test".to_string()];
    let errors = validation_errors(validate_broker_config(&with_gateway(gateway)));
    assert_contains(&errors, "must be an exact DNS host");
    let mut gateway = git_http_gateway_config();
    gateway.protocol_fields.remove("git");
    let errors = validation_errors(validate_broker_config(&with_gateway(gateway)));
    assert_contains(&errors, "gateways.gitlab_git.git is required");

    let mut config = with_gateway(git_http_gateway_config());
    let last = config.policy.grants.len() - 1;
    config.policy.grants[last].resources = select_resources(
        &mut config,
        GIT_REPOSITORY_RESOURCE.id().clone(),
        &[exact("sip%65/service")],
    );
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(&errors, "selector is invalid for git_repository");
    assert!(
        serde_json::from_value::<ResourceSelector>(
            serde_json::json!({"kind":"namespace","value":"sip","repository":"sip/service"})
        )
        .is_err()
    );
}

/// The sample configuration with `gateway` as `gitlab_git`, its service
/// credential and a `repo.fetch` grant in the `default` context.
fn config_with_git_gateway(gateway: GatewayConfig) -> BrokerConfig {
    let mut config = sample_broker();
    config.credentials.service.insert(
        "gitlab_git".to_string(),
        fake_service_credential("env:GITLAB_SERVICE_TOKEN"),
    );
    config.gateways.insert("gitlab_git".to_string(), gateway);
    let resources = select_resources(
        &mut config,
        GIT_REPOSITORY_RESOURCE.id().clone(),
        &[exact("sip/service")],
    );
    config.policy.grants.push(PolicyGrantConfig {
        subjects: vec!["group:anonymous".to_string()],
        service: "gitlab_git".to_string(),
        actions: vec!["repo.fetch".to_string()],
        resources,
        execution_contexts: Some(vec!["default".to_string()]),
        credential_mode: "service".to_string(),
        priority: None,
    });
    config
}

#[test]
fn git_http_gateway_rejects_invalid_gateway_options() {
    let config_with_gateway = config_with_git_gateway;

    let mut config = config_with_gateway(git_http_gateway_config());
    let mut duplicate = git_http_gateway_config();
    duplicate.display_name = "Duplicate Git".to_string();
    duplicate.upstream_base_url = "https://duplicate.example.com".to_string();
    duplicate.allowed_upstream_hosts = vec!["https://duplicate.example.com/**".to_string()];
    config.credentials.service.insert(
        "duplicate_git".to_string(),
        fake_service_credential("env:DUPLICATE_GIT_SERVICE_TOKEN"),
    );
    config
        .gateways
        .insert("duplicate_git".to_string(), duplicate);
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(&errors, "host git.example.test is already used");

    let mut gateway = git_http_gateway_config();
    gateway.redirect_policy = "follow".to_string();
    let errors = validation_errors(validate_broker_config(&config_with_gateway(gateway)));
    assert_contains(&errors, "redirect_policy must be none");

    let mut gateway = git_http_gateway_config();
    gateway.auth_modes = vec![];
    let errors = validation_errors(validate_broker_config(&config_with_gateway(gateway)));
    assert_contains(&errors, "auth_modes must not be empty");

    let mut gateway = git_http_gateway_config();
    gateway.auth_modes = vec!["bearer_broker_token".to_string()];
    let errors = validation_errors(validate_broker_config(&config_with_gateway(gateway)));
    assert_contains(
        &errors,
        "auth_modes contains unsupported mode bearer_broker_token",
    );

    let mut gateway = git_http_gateway_config();
    gateway.credential_modes = vec!["service".to_string(), "service".to_string()];
    let errors = validation_errors(validate_broker_config(&config_with_gateway(gateway)));
    assert_contains(&errors, "credential_modes contains duplicate mode service");

    let mut gateway = git_http_gateway_config();
    gateway.credential_modes = vec!["lookup".to_string()];
    let errors = validation_errors(validate_broker_config(&config_with_gateway(gateway)));
    assert_contains(&errors, "credential_modes contains unsupported mode lookup");

    let mut gateway = git_http_gateway_config();
    gateway.request_body_max_bytes = Some(0);
    let errors = validation_errors(validate_broker_config(&config_with_gateway(gateway)));
    assert_contains(&errors, "request_body_max_bytes must be non-zero");

    let mut config = config_with_gateway(git_http_gateway_config());
    config
        .gateways
        .get_mut("gitlab_git")
        .unwrap()
        .request_body_max_bytes = Some(config.limits.max_http_body_bytes + 1);
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(
        &errors,
        "request_body_max_bytes must not exceed limits.max_http_body_bytes",
    );

    let mut config = config_with_gateway(git_http_gateway_config());
    config
        .gateways
        .get_mut("gitlab_git")
        .unwrap()
        .response_body_max_bytes = Some(config.limits.max_upstream_response_bytes + 1);
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(
        &errors,
        "response_body_max_bytes must not exceed limits.max_upstream_response_bytes",
    );

    let mut gateway = git_http_gateway_config();
    gateway.protocol_fields.get_mut("git").unwrap()["receive_pack_prefix_max_bytes"] =
        toml::Value::Integer(0);
    let errors = validation_errors(validate_broker_config(&config_with_gateway(gateway)));
    assert_contains(&errors, "receive_pack_prefix_max_bytes must be non-zero");
}

/// `upstream_token_auth` has one table shape: `scheme` is required, and
/// `username` is required for `basic` and rejected for `bearer`.
#[test]
fn git_http_gateway_upstream_token_auth_is_one_table_shape() {
    let sample =
        std::fs::read_to_string(workspace_root().join("agent-access-broker.sample.toml")).unwrap();
    let document = |token_auth: &str| {
        format!(
            "{sample}\n[gateways.gitlab_git]\nkind = \"git_http\"\ndisplay_name = \"GitLab Git\"\nupstream_base_url = \"https://gitlab.example.com\"\n{token_auth}\n"
        )
    };
    let parsed = |token_auth: &str| {
        parse_test_config(&document(token_auth))
            .unwrap()
            .gateways
            .remove("gitlab_git")
            .unwrap()
            .upstream_token_auth
    };
    let oauth2 = GatewayUpstreamTokenAuth::Basic {
        username: "oauth2".to_string(),
    };
    assert_eq!(parsed(""), GatewayUpstreamTokenAuth::Bearer {});
    assert_eq!(
        parsed("upstream_token_auth = { scheme = \"bearer\" }"),
        GatewayUpstreamTokenAuth::Bearer {}
    );
    assert_eq!(
        parsed("upstream_token_auth = { scheme = \"basic\", username = \"oauth2\" }"),
        oauth2
    );
    assert_eq!(
        parsed(
            "[gateways.gitlab_git.upstream_token_auth]\nscheme = \"basic\"\nusername = \"oauth2\""
        ),
        oauth2
    );
    for (token_auth, expected) in [
        (
            "upstream_token_auth = { scheme = \"basic\" }",
            "missing field `username`",
        ),
        (
            "upstream_token_auth = { scheme = \"bearer\", username = \"oauth2\" }",
            "unknown field `username`",
        ),
        (
            "upstream_token_auth = { username = \"oauth2\" }",
            "missing field `scheme`",
        ),
        (
            "upstream_token_auth = { scheme = \"digest\" }",
            "unknown variant `digest`, expected `bearer` or `basic`",
        ),
        (
            "upstream_token_auth = { scheme = \"basic\", username = \"oauth2\", password = \"secret\" }",
            "unknown field `password`",
        ),
        ("upstream_token_auth = \"basic\"", "invalid type: string"),
    ] {
        let error = parse_test_config(&document(token_auth)).unwrap_err();
        assert!(
            error.to_string().contains(expected),
            "{token_auth}: expected {expected:?}, got {error}"
        );
    }
}

#[test]
fn git_http_gateway_upstream_token_auth_validates_the_basic_username() {
    let with_username = |username: &str| {
        let mut gateway = git_http_gateway_config();
        gateway.upstream_token_auth = GatewayUpstreamTokenAuth::Basic {
            username: username.to_string(),
        };
        config_with_git_gateway(gateway)
    };
    let longest = "~".repeat(64);
    for valid in ["oauth2", "service account", longest.as_str()] {
        validate_broker_config(&with_username(valid))
            .unwrap_or_else(|error| panic!("{valid:?}: {error}"));
    }
    validate_broker_config(&config_with_git_gateway(git_http_gateway_config())).unwrap();

    let too_long = "a".repeat(65);
    for (username, problem) in [
        ("", "must not be empty"),
        ("oauth:2", "must not contain a colon"),
        ("tab\tname", "must not contain control characters"),
        ("line\nbreak", "must not contain control characters"),
        ("\u{7f}", "must not contain control characters"),
        ("uni\u{e9}code", "must be printable ASCII"),
        (too_long.as_str(), "must be at most 64 characters"),
    ] {
        let errors = validation_errors(validate_broker_config(&with_username(username)));
        assert_contains(
            &errors,
            &format!("gateways.gitlab_git.upstream_token_auth.username {problem}"),
        );
    }
}

#[test]
fn managed_store_provisions_an_identity_only_on_explicit_request() {
    let mut config: ManagedStoreConfig = toml::from_str("type = 'postgresql'").unwrap();
    assert!(config.deployment_id.is_none());
    assert_eq!(
        (config.configuration_revision, config.key_set_revision),
        (1, 1)
    );
    let id = config.provision_id();
    assert!(!id.is_nil());
    assert_eq!(config.provision_id(), id);
    assert_eq!(config.deployment_id, Some(id));
}

#[test]
fn authentication_rate_limits_default_independently_of_invocation_limits() {
    let limits: LimitsConfig = toml::from_str(
        "upload_spool_dir = \"spool\"\n[invocations]\ndefault = { requests = 7, window = \"30s\" }\n",
    )
    .unwrap();
    assert_eq!(
        limits.invocations.default,
        Some(InvocationLimitConfig {
            requests: 7,
            window: "30s".into(),
            max_wait: None,
        })
    );
    assert_eq!(limits.auth_requests_per_principal_per_minute, 100);
    assert_eq!(limits.auth_requests_per_source_per_minute, 300);
    let configured: LimitsConfig = toml::from_str(
        "upload_spool_dir = \"spool\"\nauth_requests_per_principal_per_minute = 4\nauth_requests_per_source_per_minute = 8\n",
    )
    .unwrap();
    assert_eq!(configured.auth_requests_per_principal_per_minute, 4);
    assert_eq!(configured.auth_requests_per_source_per_minute, 8);
    assert!(configured.invocations.default.is_none());
}

/// A minimal broker configuration without a `[limits]` table.
const LIMITS_TEST_CONFIG_PREFIX: &str = r#"
[identity]
mode = "anonymous"
authority = "toml"

[policy]
authority = "toml"
default_decision = "deny"
"#;

#[test]
fn upload_spool_dir_is_required_and_other_limits_keep_their_defaults() {
    let config = parse_test_config(&format!(
        "{LIMITS_TEST_CONFIG_PREFIX}\n[limits]\nupload_spool_dir = \"relative/spool\"\n"
    ))
    .unwrap();
    validate_broker_config(&config).unwrap();
    // A relative path is kept as written; the runtime resolves it against
    // the working directory.
    assert_eq!(config.limits.upload_spool_dir, "relative/spool");
    assert_eq!(
        format!("{:?}", config.limits),
        format!("{:?}", LimitsConfig::new("relative/spool"))
    );
    let limits = LimitsConfig::new("spool");
    assert_eq!(limits.auth_requests_per_principal_per_minute, 100);
    assert_eq!(limits.auth_requests_per_source_per_minute, 300);
    assert_eq!(limits.max_concurrent_requests, 100);
    assert_eq!(limits.max_concurrent_requests_per_principal, 10);
    assert_eq!(limits.max_http_body_bytes, 512 * 1024 * 1024);
    assert_eq!(limits.max_download_bytes, 100 * 1024 * 1024);
    assert_eq!(limits.max_upstream_response_bytes, 512 * 1024 * 1024);
    assert_eq!(limits.request_timeout_ms, 30_000);
    assert_eq!(limits.request_body_timeout_ms, 300_000);
    assert_eq!(limits.streaming_idle_timeout_ms, 30_000);
    assert_eq!(limits.upload_spool_max_bytes, 2 * 1024 * 1024 * 1024);
    assert!(limits.invocations.default.is_none());
}

#[test]
fn omitted_upload_spool_dir_fails_to_parse_naming_the_field() {
    // The `[limits]` table without the setting.
    let error = parse_test_config(&format!(
        "{LIMITS_TEST_CONFIG_PREFIX}\n[limits]\nmax_concurrent_requests = 5\n"
    ))
    .unwrap_err();
    assert!(matches!(error, ConfigError::Parse { .. }), "{error:?}");
    let message = error.to_string();
    assert!(
        message.contains("missing field `upload_spool_dir`"),
        "{message}"
    );
    assert!(message.contains("[limits]"), "{message}");

    // The whole `[limits]` table, including when only nested tables are set.
    for raw in [
        LIMITS_TEST_CONFIG_PREFIX.to_string(),
        format!(
            "{LIMITS_TEST_CONFIG_PREFIX}\n[limits.invocations]\ndefault = {{ requests = 7, window = \"30s\" }}\n"
        ),
    ] {
        let error = parse_test_config(&raw).unwrap_err();
        assert!(matches!(error, ConfigError::Parse { .. }), "{error:?}");
        let message = error.to_string();
        assert!(
            message.contains("missing field `upload_spool_dir`"),
            "{raw}: {message}"
        );
    }
    let error = parse_test_config(LIMITS_TEST_CONFIG_PREFIX).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("missing field `upload_spool_dir` in table `[limits]`"),
        "{error}"
    );
}

#[test]
fn empty_upload_spool_dir_parses_but_fails_validation() {
    for value in ["", " "] {
        let config = parse_test_config(&format!(
            "{LIMITS_TEST_CONFIG_PREFIX}\n[limits]\nupload_spool_dir = {value:?}\n"
        ))
        .unwrap();
        let errors = validation_errors(validate_broker_config(&config));
        assert_contains(&errors, "limits.upload_spool_dir must be non-empty");
    }
}

#[test]
fn removed_minute_budgets_and_unknown_invocation_fields_fail_to_parse() {
    for removed in [
        "requests_per_principal_per_minute = 100\n",
        "requests_per_source_per_minute = 300\n",
        "[invocations]\nburst = 5\n",
        "[invocations]\ndefault = { requests = 5, window = \"1m\", burst = 1 }\n",
        "[invocations.services.jira]\nrequests = 5\nwindow = \"1m\"\nper = \"principal\"\n",
        "[[invocations.principal_overrides]]\nprincipal = \"alice\"\nservice = \"jira\"\nrequests = 1\nwindow = \"1m\"\ntoken = \"x\"\n",
    ] {
        let error = toml::from_str::<LimitsConfig>(removed).unwrap_err();
        assert!(
            error.to_string().contains("unknown field"),
            "{removed}: {error}"
        );
    }
}

#[test]
fn invocation_limits_validate_values_services_and_overrides() {
    let mut config = sample_broker();
    config.identity.sources = vec![static_source(
        "local",
        "Authorization",
        "Bearer",
        "alice",
        vec!["env:ALICE_TOKEN".into()],
    )];
    config.identity.mode = "required".into();
    let limit = |requests: u64, window: &str| InvocationLimitConfig {
        requests,
        window: window.into(),
        max_wait: None,
    };
    let entry = |principal: &str, service: &str| PrincipalInvocationLimitConfig {
        principal: principal.into(),
        service: service.into(),
        requests: 5,
        window: "1m".into(),
    };
    config.limits.invocations = InvocationLimitsConfig {
        default: Some(limit(10, "2h")),
        services: BTreeMap::from([("jira".into(), limit(20, "1m"))]),
        aggregate: BTreeMap::from([(
            "jira".into(),
            AggregateInvocationLimitConfig {
                requests: 200,
                window: "5m".into(),
            },
        )]),
        principal_overrides: vec![entry("alice", "jira"), entry("anonymous", "gitlab")],
    };
    validate_broker_config(&config).unwrap();
    let resolved = ConfiguredInvocationLimits::from_config(&config);
    assert_eq!(
        resolved.service_limit("jira"),
        InvocationLimit::parse(20, "1m").unwrap()
    );
    assert_eq!(
        resolved.service_limit("confluence"),
        InvocationLimit::parse(10, "2h").unwrap()
    );
    assert_eq!(
        resolved.principal_override("alice", "jira"),
        Some(InvocationLimit::parse(5, "1m").unwrap())
    );
    assert_eq!(resolved.principal_override("alice", "gitlab"), None);
    assert_eq!(
        resolved.aggregate_limit("jira"),
        Some(InvocationLimit::parse(200, "5m").unwrap())
    );
    assert_eq!(resolved.aggregate_limit("confluence"), None);
    assert_eq!(resolved.aggregate_limits().len(), 1);
    assert_eq!(
        resolved.aggregate_limit("jira"),
        resolved.aggregate_limits().get("jira").copied()
    );
    let high_override = InvocationLimit::parse(1_000, "30s").unwrap();
    assert_eq!(
        resolved.effective("jira", Some(high_override)).limit(),
        high_override,
        "personal policy and the shared cap remain independent constraints"
    );
    assert_eq!(
        resolved.aggregate_limit("jira"),
        Some(InvocationLimit::parse(200, "5m").unwrap())
    );
    assert_eq!(
        ConfiguredInvocationLimits::from_config(&sample_broker()).service_limit("gitlab"),
        InvocationLimit::parse(100, "1m").unwrap()
    );

    let mut invalid = config.clone();
    invalid.limits.invocations = InvocationLimitsConfig {
        default: Some(limit(0, "1m")),
        services: BTreeMap::from([
            ("jira".into(), limit(1_000_001, "1m")),
            ("confluence".into(), limit(1, "2d")),
            ("gitlab".into(), limit(1, "soon")),
            ("missing".into(), limit(1, "1m")),
        ]),
        aggregate: BTreeMap::from(
            [
                ("jira", 0, "1m"),
                ("confluence", 1_000_001, "1m"),
                ("gitlab", 1, "2d"),
                ("fake", 1, "soon"),
                ("missing", 1, "1m"),
            ]
            .map(|(service, requests, window)| {
                (
                    service.into(),
                    AggregateInvocationLimitConfig {
                        requests,
                        window: window.into(),
                    },
                )
            }),
        ),
        principal_overrides: vec![
            entry("alice", "jira"),
            entry("alice", "jira"),
            entry("mallory", "jira"),
            entry("alice", "missing"),
            PrincipalInvocationLimitConfig {
                window: "0s".into(),
                ..entry("anonymous", "jira")
            },
        ],
    };
    let errors = validation_errors(validate_broker_config(&invalid));
    for needle in [
        "limits.invocations.default: requests must be an integer from 1 to 1000000",
        "limits.invocations.services.jira: requests must be an integer from 1 to 1000000",
        "limits.invocations.services.confluence: window must be between 1s and 1d",
        "limits.invocations.services.gitlab: window must use the s, m, h, or d duration syntax",
        "limits.invocations.services.missing references unknown service missing",
        "limits.invocations.aggregate.jira: requests must be an integer from 1 to 1000000",
        "limits.invocations.aggregate.confluence: requests must be an integer from 1 to 1000000",
        "limits.invocations.aggregate.gitlab: window must be between 1s and 1d",
        "limits.invocations.aggregate.fake: window must use the s, m, h, or d duration syntax",
        "limits.invocations.aggregate.missing references unknown service missing",
        "limits.invocations.principal_overrides[1] duplicates the override for principal alice and service jira",
        "limits.invocations.principal_overrides[2] references unknown principal mallory",
        "limits.invocations.principal_overrides[3] references unknown service missing",
        "limits.invocations.principal_overrides[4]: window must use the s, m, h, or d duration syntax",
    ] {
        assert_contains(&errors, needle);
    }

    let mut managed = microsoft_oidc_broker();
    managed.limits.invocations.principal_overrides = vec![entry("alice", "jira")];
    managed.limits.invocations.services = BTreeMap::from([("jira".into(), limit(5, "1m"))]);
    let errors = validation_errors(validate_broker_config(&managed));
    assert_contains(
        &errors,
        "limits.invocations.principal_overrides is only valid when identity.authority = toml",
    );
    assert!(
        !errors
            .iter()
            .any(|error| error.contains("limits.invocations.services")),
        "{errors:#?}"
    );
}

#[test]
fn rejects_invalid_limits() {
    let mut config = sample_broker();
    config.limits.auth_requests_per_principal_per_minute = 0;
    config.limits.auth_requests_per_source_per_minute = 0;
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(
        &errors,
        "limits.auth_requests_per_principal_per_minute must be non-zero",
    );
    assert_contains(
        &errors,
        "limits.auth_requests_per_source_per_minute must be non-zero",
    );

    let mut config = sample_broker();
    config.limits.max_http_body_bytes = 0;
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(&errors, "limits.max_http_body_bytes must be non-zero");

    let mut config = sample_broker();
    config.limits.request_body_timeout_ms = 0;
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(&errors, "limits.request_body_timeout_ms must be non-zero");

    let mut config = sample_broker();
    config.limits.upload_spool_dir = " ".to_string();
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(&errors, "limits.upload_spool_dir must be non-empty");

    let mut config = sample_broker();
    config.limits.upload_spool_max_bytes = 0;
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(&errors, "limits.upload_spool_max_bytes must be non-zero");

    let mut config = sample_broker();
    config
        .providers
        .get_mut::<agent_access_jira::JiraProviderConfig>()
        .unwrap()
        .attachments
        .max_bytes = config.limits.max_http_body_bytes + 1;
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(&errors, "attachments.max_bytes must not exceed");
}

fn parse_atlassian_attachment_settings(
    provider: &str,
    settings: &str,
) -> Result<BrokerConfig, ConfigError> {
    let raw =
        std::fs::read_to_string(workspace_root().join("agent-access-broker.sample.toml")).unwrap();
    let mut document: toml::Value = toml::from_str(&raw).unwrap();
    document["providers"][provider]["attachments"] = toml::from_str(settings).unwrap();
    parse_test_config(&toml::to_string(&document).unwrap())
}

fn atlassian_attachment_settings<'a>(
    config: &'a BrokerConfig,
    provider: &str,
) -> &'a agent_access_provider::AttachmentLimitsConfig {
    match provider {
        "jira" => {
            &config
                .providers
                .get::<agent_access_jira::JiraProviderConfig>()
                .unwrap()
                .attachments
        }
        "confluence" => {
            &config
                .providers
                .get::<agent_access_confluence::ConfluenceProviderConfig>()
                .unwrap()
                .attachments
        }
        _ => unreachable!("known Atlassian provider"),
    }
}

#[test]
fn atlassian_attachment_media_defaults_and_directional_settings_are_independent() {
    for provider in ["jira", "confluence"] {
        for (settings, uploads, allow, deny) in [
            ("", vec![], vec!["*/*"], vec![]),
            (
                "upload_media_types = ['application/pdf']",
                vec!["application/pdf"],
                vec!["*/*"],
                vec![],
            ),
            ("[download_media_types]\nallow = []", vec![], vec![], vec![]),
            (
                "[download_media_types]\ndeny = ['application/x-msdownload']",
                vec![],
                vec!["*/*"],
                vec!["application/x-msdownload"],
            ),
            (
                "upload_media_types = ['application/pdf']\n\
                 [download_media_types]\nallow = ['IMAGE/*', 'application/json']\n\
                 deny = ['image/svg+xml']",
                vec!["application/pdf"],
                vec!["IMAGE/*", "application/json"],
                vec!["image/svg+xml"],
            ),
        ] {
            let parsed = parse_atlassian_attachment_settings(provider, settings).unwrap();
            let attachments = atlassian_attachment_settings(&parsed, provider);
            assert_eq!(attachments.upload_media_types, uploads, "{provider}");
            assert_eq!(attachments.download_media_types.allow, allow, "{provider}");
            assert_eq!(attachments.download_media_types.deny, deny, "{provider}");
            let mut config = sample_broker();
            config.providers = parsed.providers;
            validate_broker_config(&config)
                .unwrap_or_else(|error| panic!("{provider} settings {settings}: {error}"));
        }
    }
}

#[test]
fn atlassian_attachment_media_rejects_the_removed_shared_key() {
    for provider in ["jira", "confluence"] {
        for settings in [
            "media_types = []",
            "media_types = ['text/plain']\nupload_media_types = ['text/plain']",
        ] {
            let error = parse_atlassian_attachment_settings(provider, settings).unwrap_err();
            assert!(
                error.to_string().contains("unknown field `media_types`"),
                "{provider}: {error}"
            );
        }
    }
}

#[test]
fn atlassian_attachment_media_validates_download_patterns_and_exact_upload_types() {
    for provider in ["jira", "confluence"] {
        for field in ["allow", "deny"] {
            for pattern in [
                "*",
                "*/json",
                "application/*+json",
                "text/pl*ain",
                "text/plain; charset=utf-8",
                " text/plain",
            ] {
                let parsed = parse_atlassian_attachment_settings(
                    provider,
                    &format!("[download_media_types]\n{field} = ['{pattern}']"),
                )
                .unwrap();
                let mut config = sample_broker();
                config.providers = parsed.providers;
                let errors = validation_errors(validate_broker_config(&config));
                assert_contains(
                    &errors,
                    &format!("providers.{provider}.attachments.download_media_types.{field}"),
                );
            }
        }
        for pattern in ["*/*", "image/*", "image/p*g", "invalid"] {
            let parsed = parse_atlassian_attachment_settings(
                provider,
                &format!("upload_media_types = ['{pattern}']"),
            )
            .unwrap();
            let mut config = sample_broker();
            config.providers = parsed.providers;
            let errors = validation_errors(validate_broker_config(&config));
            assert_contains(
                &errors,
                &format!("providers.{provider}.attachments.upload_media_types"),
            );
        }
    }
}

#[test]
fn validates_gitlab_attachment_limits() {
    for (field, value, expected) in [
        ("max_bytes", 0, "max_bytes must be non-zero"),
        ("max_total_bytes", 0, "max_total_bytes must be non-zero"),
        (
            "max_bytes",
            60 * 1024 * 1024,
            "max_bytes must not exceed providers.gitlab.attachments.max_total_bytes",
        ),
        (
            "max_total_bytes",
            513 * 1024 * 1024,
            "max_total_bytes must not exceed limits.max_http_body_bytes",
        ),
    ] {
        let mut config = sample_broker();
        let attachments = &mut config
            .providers
            .get_mut::<agent_access_gitlab::GitlabProviderConfig>()
            .unwrap()
            .attachments;
        match field {
            "max_bytes" => attachments.max_bytes = value,
            "max_total_bytes" => attachments.max_total_bytes = value,
            _ => unreachable!(),
        }
        let errors = validation_errors(validate_broker_config(&config));
        assert_contains(&errors, &format!("providers.gitlab.attachments.{expected}"));
    }
    let mut config = sample_broker();
    config
        .providers
        .get_mut::<agent_access_gitlab::GitlabProviderConfig>()
        .unwrap()
        .attachments
        .media_types = vec!["text/html".into()];
    assert!(validate_broker_config(&config).is_ok());
    config
        .providers
        .get_mut::<agent_access_gitlab::GitlabProviderConfig>()
        .unwrap()
        .attachments
        .media_types = vec!["invalid".into()];
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(
        &errors,
        "providers.gitlab.attachments.media_types contains invalid media type",
    );
}

#[test]
fn gitlab_upload_limits_do_not_impose_an_attachment_download_cap() {
    let mut config = sample_broker();
    config.providers.remove("jira");
    config.providers.remove("confluence");
    config.limits.invocations.services.remove("jira");
    config
        .policy
        .grants
        .retain(|grant| grant.service == "gitlab");
    config.limits.max_download_bytes = 1024;
    config
        .providers
        .get_mut::<agent_access_gitlab::GitlabProviderConfig>()
        .unwrap()
        .content
        .max_raw_download_bytes = 1024;
    assert!(validate_broker_config(&config).is_ok());
}

#[test]
fn gitlab_upload_limits_reject_unused_download_setting() {
    let raw = r#"
api_base_url = "https://gitlab.example.com/api/v4"
web_base_url = "https://gitlab.example.com"
[attachments]
max_download_bytes = 1024
"#;
    let error = toml::from_str::<agent_access_gitlab::GitlabProviderConfig>(raw).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("unknown field `max_download_bytes`")
    );
}

#[test]
fn validates_audit_writer_queue_settings() {
    let mut config = sample_broker();
    config.audit.as_mut().unwrap().queue_capacity = 0;
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(&errors, "audit.queue_capacity must be non-zero");

    let mut config = sample_broker();
    config.audit.as_mut().unwrap().terminal_queue_capacity = Some(0);
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(
        &errors,
        "audit.terminal_queue_capacity must be non-zero when set",
    );

    for kind in [AuditStoreType::Jsonl, AuditStoreType::Sqlite] {
        let mut config = sample_broker();
        config.limits.max_concurrent_requests = 4;
        config.audit = Some(AuditConfig {
            terminal_queue_capacity: Some(3),
            ..AuditConfig::new(kind, "target/audit-capacity/audit")
        });
        validate_broker_config(&config).unwrap();
    }

    let mut config = sample_broker();
    config.limits.max_concurrent_requests = 4;
    config.audit.as_mut().unwrap().terminal_queue_capacity = None;
    assert_eq!(
        config
            .audit
            .as_ref()
            .unwrap()
            .effective_terminal_queue_capacity(&config.limits),
        4
    );
    validate_broker_config(&config).unwrap();

    // Without [audit] there is no writer, so no terminal capacity rule.
    let mut config = sample_broker();
    config.audit = None;
    validate_broker_config(&config).unwrap();
}

const AUDIT_TEST_CONFIG_PREFIX: &str = r#"
[deployment]
environment = "development"

[identity]
mode = "anonymous"
authority = "toml"

[policy]
authority = "toml"
default_decision = "deny"

[limits]
upload_spool_dir = "upload-spool"
"#;

fn parse_audit_test_config(audit: &str) -> Result<BrokerConfig, ConfigError> {
    parse_test_config(&format!("{AUDIT_TEST_CONFIG_PREFIX}\n{audit}"))
}

#[test]
fn local_audit_tables_require_type_and_path() {
    let config = parse_audit_test_config("").unwrap();
    assert!(config.audit.is_none());

    let config = parse_audit_test_config(
        r#"
[audit]
type = "sqlite"
path = "/var/lib/agent-access-broker/audit/audit.sqlite"
retention_days = 7
"#,
    )
    .unwrap();
    let audit = config.audit.as_ref().unwrap();
    assert_eq!(audit.kind, AuditStoreType::Sqlite);
    assert_eq!(
        audit.path,
        "/var/lib/agent-access-broker/audit/audit.sqlite"
    );
    assert_eq!(audit.retention_days, 7);
    assert_eq!(audit.rotate_bytes, None);
    assert_eq!(audit.queue_capacity, 1024);
    assert!(
        toml::from_str::<AuditConfig>("type = 'jsonl'\npath = 'log'\nenqueue_timeout_ms = 1")
            .is_err()
    );
    assert_eq!(audit.durability, AuditDurability::Write);
    validate_broker_config(&config).unwrap();

    let config = parse_audit_test_config(
        r#"
[audit]
type = "jsonl"
path = "relative/audit.jsonl"
"#,
    )
    .unwrap();
    let audit = config.audit.as_ref().unwrap();
    assert_eq!(audit.kind, AuditStoreType::Jsonl);
    assert_eq!(audit.effective_rotate_bytes(), 100 * 1024 * 1024);
    validate_broker_config(&config).unwrap();

    for (audit, expected) in [
        ("[audit]\npath = \"audit.jsonl\"\n", "missing field `type`"),
        ("[audit]\ntype = \"jsonl\"\n", "missing field `path`"),
        (
            "[audit]\ntype = \"postgres\"\npath = \"audit\"\n",
            "unknown variant `postgres`",
        ),
        (
            "[audit]\ntype = \"jsonl\"\npath = \"audit.jsonl\"\nunexpected = true\n",
            "unknown field `unexpected`",
        ),
    ] {
        let error = parse_audit_test_config(audit).unwrap_err().to_string();
        assert!(error.contains(expected), "{audit}: {error}");
    }
}

#[test]
fn postgresql_audit_requires_its_own_endpoint_and_store_id_without_file_settings() {
    let id = "store_id = 'f51d97a9-1569-44b8-a885-ed41f382a410'";
    let endpoint = r#"
[audit.postgresql]
host = "db.example.test"
database = "events"
user = "audit_writer"
password_file = "/test/audit-password"
"#;
    let header = "[audit]\ntype = 'postgresql'";
    let config = parse_audit_test_config(&format!("{header}\n{id}\n{endpoint}")).unwrap();
    validate_broker_config(&config).unwrap();
    assert!(config.managed_store.is_none());
    let audit = config.audit.as_ref().unwrap();
    assert_eq!(audit.kind, AuditStoreType::Postgresql);
    assert_eq!(audit.kind.as_str(), "postgresql");
    assert!(audit.path.is_empty());
    assert_eq!(audit.postgresql.as_ref().unwrap().port, 5432);
    assert_eq!(
        audit.store_id.unwrap().to_string(),
        "f51d97a9-1569-44b8-a885-ed41f382a410"
    );

    for field in [
        "path = ''",
        "path = 'log'",
        "rotate_bytes = 12",
        "durability = 'write'",
    ] {
        let error = parse_audit_test_config(&format!("{header}\n{id}\n{field}\n{endpoint}"))
            .unwrap_err()
            .to_string();
        assert!(error.contains(POSTGRESQL_LOCAL_AUDIT_FIELDS), "{error}");
    }
    for invalid_id in ["", "store_id = '00000000-0000-0000-0000-000000000000'"] {
        let error = parse_audit_test_config(&format!("{header}\n{invalid_id}\n{endpoint}"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("non-nil audit.store_id"), "{error}");
    }
    assert!(parse_audit_test_config(&format!("{header}\nstore_id = 'abc'\n{endpoint}")).is_err());
    let error = parse_audit_test_config(&format!("{header}\n{id}"))
        .unwrap_err()
        .to_string();
    assert!(error.contains("requires [audit.postgresql]"), "{error}");
    for kind in ["sqlite", "jsonl"] {
        for field in [id, endpoint] {
            let error = parse_audit_test_config(&format!(
                "[audit]\ntype = '{kind}'\npath = 'log'\n{field}"
            ))
            .unwrap_err()
            .to_string();
            assert!(
                error.contains("require audit.type = \"postgresql\""),
                "{error}"
            );
        }
    }
    for field in ["password", "url", "options"] {
        let errors = config_error_messages(parse_audit_test_config(&format!(
            "{header}\n{id}\n{endpoint}\n{field} = 'PRIVATE_VALUE'"
        )));
        assert_contains(
            &errors,
            "audit.postgresql requires individual connection fields",
        );
        assert!(!errors.join(" ").contains("PRIVATE_VALUE"));
    }
}

#[test]
fn postgresql_audit_validates_production_tls_and_requires_distinct_server_roles() {
    fn endpoint(c: &mut BrokerConfig) -> &mut postgresql::audit::AuditPostgresqlConfig {
        c.audit.as_mut().unwrap().postgresql.as_mut().unwrap()
    }

    let mut config = sample_broker();
    enable_test_managed_store(&mut config);
    config.audit = Some(
        toml::from_str(
            r#"
type = "postgresql"
store_id = "f51d97a9-1569-44b8-a885-ed41f382a410"
[postgresql]
host = "DB.EXAMPLE.TEST."
database = "events"
user = "broker"
"#,
        )
        .unwrap(),
    );
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(
        &errors,
        "audit.postgresql.user must differ from postgresql.user",
    );
    endpoint(&mut config).port = 6432;
    validate_broker_config(&config).unwrap();
    endpoint(&mut config).port = 5432;
    config.postgresql.as_mut().unwrap().host = "192.0.2.10".into();
    endpoint(&mut config).host = "::ffff:192.0.2.10".into();
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(
        &errors,
        "audit.postgresql.user must differ from postgresql.user",
    );
    endpoint(&mut config).user = "audit_writer".into();
    endpoint(&mut config).tls = postgresql::config::PostgresqlTls::Off;
    config.deployment.environment = "development".into();
    validate_broker_config(&config).unwrap();
    config.deployment.environment = "production".into();
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(&errors, "audit.postgresql.tls must be verify in production");
}

#[test]
fn removed_audit_file_setting_is_an_unknown_field() {
    for audit in [
        "[audit]\nfile = \"audit.jsonl\"\n",
        "[audit]\ntype = \"jsonl\"\npath = \"audit.jsonl\"\nfile = \"audit.jsonl\"\n",
    ] {
        let error = parse_audit_test_config(audit).unwrap_err().to_string();
        assert!(error.contains("unknown field `file`"), "{error}");
    }
}

#[test]
fn audit_rotate_bytes_is_jsonl_only() {
    let config = parse_audit_test_config(
        r#"
[audit]
type = "sqlite"
path = "audit.sqlite"
rotate_bytes = 1048576
"#,
    )
    .unwrap();
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(
        &errors,
        "audit.rotate_bytes is valid only with audit.type = \"jsonl\"",
    );

    let config = parse_audit_test_config(
        r#"
[audit]
type = "jsonl"
path = "audit.jsonl"
rotate_bytes = 1048576
"#,
    )
    .unwrap();
    assert_eq!(
        config.audit.as_ref().unwrap().effective_rotate_bytes(),
        1048576
    );
    validate_broker_config(&config).unwrap();

    let mut config = config;
    config.audit.as_mut().unwrap().rotate_bytes = Some(0);
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(&errors, "audit.rotate_bytes must be non-zero");
}

#[test]
fn local_audit_remains_separate_from_managed_postgresql() {
    let temp = tempfile::TempDir::new().unwrap();
    let local = temp.path().join("audit.sqlite");
    for kind in [AuditStoreType::Sqlite, AuditStoreType::Jsonl] {
        let mut config = sample_broker();
        enable_test_managed_store(&mut config);
        config.audit = Some(AuditConfig::new(kind, local.display().to_string()));
        validate_broker_config(&config).unwrap();
        assert!(
            !local.exists(),
            "offline validation must not open local state"
        );
    }

    let mut config = sample_broker();
    config.audit = Some(AuditConfig::new(AuditStoreType::Jsonl, "   "));
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(&errors, "audit.path must be non-empty");
}

#[test]
fn deployment_node_id_is_optional_and_validated_offline() {
    let config = parse_test_config(
        r#"
[deployment]
environment = "development"
node_id = "broker-prod-1"

[identity]
mode = "anonymous"
authority = "toml"

[policy]
authority = "toml"
default_decision = "deny"

[limits]
upload_spool_dir = "upload-spool"
"#,
    )
    .unwrap();
    assert_eq!(config.deployment.node_id.as_deref(), Some("broker-prod-1"));
    validate_broker_config(&config).unwrap();

    let config = parse_audit_test_config("").unwrap();
    assert_eq!(config.deployment.node_id, None);
    validate_broker_config(&config).unwrap();

    for invalid in ["", "-broker", "broker 1", "broker/1", &"a".repeat(129)] {
        let mut config = sample_broker();
        config.deployment.node_id = Some(invalid.to_string());
        let errors = validation_errors(validate_broker_config(&config));
        assert_contains(
            &errors,
            "deployment.node_id must be 1 to 128 characters matching ^[A-Za-z0-9][A-Za-z0-9._-]*$",
        );
    }
}

#[test]
fn rejects_invalid_audit_durability_value() {
    let raw = r#"
[deployment]
environment = "development"

[identity]
mode = "anonymous"

[policy]
default_decision = "deny"

[audit]
type = "jsonl"
path = "audit.jsonl"
durability = "flush_eventually"

[limits]
upload_spool_dir = "upload-spool"
"#;

    let error = parse_test_config(raw).unwrap_err();

    assert!(error.to_string().contains("unknown variant"));
    assert!(error.to_string().contains("flush_eventually"));
}

#[test]
fn rejects_invalid_service_and_action_names() {
    let mut config = sample_broker();
    config.policy.grants[0].service = "Jira".to_string();
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(&errors, "service is invalid");

    let mut config = sample_broker();
    config.policy.grants[0].actions = vec!["Issue View".to_string()];
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(&errors, "action Issue View is invalid");
}

#[test]
fn rejects_static_ambiguous_grant_precedence() {
    let mut config = sample_broker();
    config.credentials.per_user.insert(
        "jira".to_string(),
        jira_per_user_credential("/etc/agent-access/jira-user-credentials.json"),
    );
    let mut duplicate = config.policy.grants[0].clone();
    duplicate.credential_mode = "per_user".to_string();
    config.policy.grants.push(duplicate);
    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(&errors, "ambiguous credential mode precedence");
}

#[test]
fn rejects_static_ambiguous_grant_precedence_with_default_and_zero_priority() {
    let mut config = sample_broker();
    config.credentials.per_user.insert(
        "jira".to_string(),
        jira_per_user_credential("/etc/agent-access/jira-user-credentials.json"),
    );
    config.policy.grants[0].actions = vec!["search".to_string()];
    config.policy.grants[0].priority = None;

    let mut duplicate = config.policy.grants[0].clone();
    duplicate.credential_mode = "per_user".to_string();
    duplicate.priority = Some(0);
    config.policy.grants.push(duplicate);

    let errors = validation_errors(validate_broker_config(&config));
    assert_contains(&errors, "ambiguous credential mode precedence");
}

#[test]
fn retired_generic_http_configuration_is_rejected() {
    let raw = r#"
[identity]
mode = "anonymous"
authority = "toml"
[policy]
authority = "toml"
[http_services.github]
display_name = "GitHub"
base_url = "https://api.github.com"

[limits]
upload_spool_dir = "upload-spool"
"#;
    let error = parse_test_config(raw).unwrap_err();
    assert!(error.to_string().contains("http_services"));
}

#[test]
fn provider_read_only_metadata_is_conservative_across_action_families() {
    let services = configured_service_descriptors(&sample_broker());
    for (service, reads, mutations) in [
        (
            "jira",
            vec![
                "project.list",
                "issue_type.fields.list",
                "issue.view",
                "search",
                "comment.view",
                "comment.property.get",
                "attachment.download",
                "verify",
            ],
            vec![
                "issue.create",
                "comment.add",
                "comment.property.set",
                "attachment.add",
            ],
        ),
        (
            "confluence",
            vec![
                "page.view",
                "search",
                "blog.view",
                "page.draft.view",
                "blog.draft.verify",
                "page.footer_comment.reply.list",
                "blog.inline_comment.view",
                "page.draft.attachment.download",
            ],
            vec![
                "page.create",
                "page.draft.publish",
                "page.draft.stage",
                "page.footer_comment.reply.add",
                "attachment.add",
            ],
        ),
        (
            "gitlab",
            vec![
                "project.view",
                "project.list",
                "project.search",
                "search.issues",
                "search.merge_requests",
                "search.code",
                "search.commits",
                "search.wiki",
                "search.comments",
                "issue.search",
                "merge_request.draft_note.view",
                "protected_branch.verify",
                "file.raw.download",
                "job.trace.read",
                "job.trace.download",
                "webhook.event.list",
                "project.access_token.view",
                "service_account.token.list",
            ],
            vec![
                "issue.create",
                "merge_request.draft_note.publish",
                "job.play",
                "webhook.test",
                "project.upload",
                "project.access_token.create",
                "service_account.member.set",
            ],
        ),
    ] {
        let descriptor = &services[service];
        for name in reads {
            assert!(
                descriptor
                    .action(name)
                    .unwrap_or_else(|| panic!("missing {service}.{name}"))
                    .read_only,
                "read {service}.{name}"
            );
        }
        for name in mutations {
            assert!(
                !descriptor
                    .action(name)
                    .unwrap_or_else(|| panic!("missing {service}.{name}"))
                    .read_only,
                "mutation {service}.{name}"
            );
        }
        for action in &descriptor.actions {
            if matches!(action.io, ActionIo::MultipartUpload { .. })
                || action
                    .sensitive_output_pointers
                    .iter()
                    .any(|pointer| pointer == "/result/issuedToken")
            {
                assert!(
                    !action.read_only,
                    "upload/secret export {}.{}",
                    service, action.action
                );
            }
        }
        if service == "gitlab" {
            for name in [
                "project.list",
                "project.search",
                "search.issues",
                "search.merge_requests",
                "search.code",
                "search.commits",
                "search.wiki",
                "search.comments",
            ] {
                let action = descriptor.action(name).unwrap();
                assert!(
                    action
                        .sensitive_output_pointers
                        .contains(&"/result/items".into())
                );
                assert!(
                    action
                        .sensitive_output_pointers
                        .contains(&"/result/nextPageToken".into())
                );
            }
        }
    }
    let services = configured_service_descriptors(&sample_cloudbees_config());
    for action in &services["cloudbees_ci"].actions {
        assert_eq!(
            action.read_only,
            action.action != "build.trigger",
            "CloudBees {}",
            action.action
        );
    }
}

#[test]
fn configured_service_descriptors_are_valid() {
    let config = sample_broker();
    let services = configured_service_descriptors(&config);
    for service in ["jira", "confluence", "gitlab"] {
        assert!(services.contains_key(service), "{service} is configured");
    }
    for descriptor in services.values() {
        descriptor.validate().unwrap();
    }
}

#[test]
fn cli_identity_http_and_browser_origins_accept_only_exact_local_hosts() {
    let mut config = CliConfig::default();
    for host in ["localhost", "127.0.0.1", "[::1]"] {
        config.service.url = format!("http://{host}:8787");
        validate_cli_config(&config).unwrap();
        let mut errors = Vec::new();
        validate_public_origin(
            "browser_auth.public_origin",
            &config.service.url,
            &mut errors,
        );
        assert!(errors.is_empty(), "{}: {errors:?}", config.service.url);
    }
    for host in [
        "127.0.0.2",
        "[::ffff:127.0.0.1]",
        "[::2]",
        "[2001:db8::1]",
        "localhost.example",
        "broker.example",
    ] {
        config.service.url = format!("http://{host}:8787");
        let errors = validation_errors(validate_cli_config(&config));
        assert_contains(&errors, "must use https for non-local broker URLs");
        let mut errors = Vec::new();
        validate_public_origin(
            "browser_auth.public_origin",
            &config.service.url,
            &mut errors,
        );
        assert_contains(&errors, "must use https for non-local origins");
    }
}

fn sample_broker() -> BrokerConfig {
    let mut config = load_broker_config(
        workspace_root().join("agent-access-broker.sample.toml"),
        &test_backend_registry(),
    )
    .unwrap();
    config.credential_encryption = Some(CredentialEncryptionConfig {
        active_key: "fixture".into(),
        keys: vec![CredentialEncryptionKeyConfig {
            id: "fixture".into(),
            provider: "env".into(),
            env: Some("TEST_CREDENTIAL_KEY".into()),
            path: None,
        }],
    });
    config
}

fn sample_cloudbees_config() -> BrokerConfig {
    let mut config = sample_broker();
    config.providers.insert(CloudbeesCiProviderConfig {
        listing: Default::default(),
        max_log_scan_bytes: 16 * 1024 * 1024,
        controllers: BTreeMap::from([(
            "team-ci".into(),
            CloudbeesCiControllerConfig {
                base_url: "https://ci.example.com/team-ci/".into(),
                web_base_url: Some("https://ci-public.example.com/team-ci/".into()),
            },
        )]),
        egress_proxy: None,
        allowed_upstream_hosts: vec!["https://ci.example.com/team-ci/**".into()],
    });
    config
}

fn configure_execution_contexts(
    config: &mut BrokerConfig,
    allowed_values: &[&str],
    default_context: Option<&str>,
    grant_context: &str,
) {
    config.execution_context = Some(ExecutionContextConfig {
        allowed_values: allowed_values
            .iter()
            .map(|value| (*value).to_string())
            .collect(),
        default_context: default_context.map(ToString::to_string),
    });
    for grant in &mut config.policy.grants {
        grant.execution_contexts = Some(vec![grant_context.to_string()]);
    }
    for resource in &mut config.policy.resources {
        resource.allowed_execution_contexts =
            allowed_values.iter().map(|v| (*v).to_string()).collect();
    }
}

fn microsoft_oidc_broker() -> BrokerConfig {
    let mut config = sample_broker();
    config.identity.authority = "managed".to_string();
    config.identity.groups.clear();
    enable_test_managed_store(&mut config);
    config
        .managed_store
        .as_mut()
        .unwrap()
        .require_registered_principal_for_invocation = true;
    config.management.enabled = true;
    config.broker_tokens = Some(BrokerTokensConfig {
        hash_key_ref: "env:AGENT_ACCESS_BROKER_TOKEN_HASH_KEY".to_string(),
        default_agent_invoke_ttl: Some("30d".to_string()),
        default_user_manage_ttl: Some("2h".to_string()),
        default_admin_ttl: Some("2h".to_string()),
        max_self_issued_agent_invoke_ttl: Some("30d".to_string()),
        ..Default::default()
    });
    config.browser_auth.enabled = true;
    config.browser_auth.public_origin = Some("https://broker.example".to_string());
    config.browser_auth.csrf_key_ref = Some("env:AGENT_ACCESS_BROWSER_CSRF_KEY".to_string());
    config.browser_auth.local_password.enabled = true;
    config.browser_auth.local_password.pepper_ref =
        Some("env:AGENT_ACCESS_LOCAL_PASSWORD_PEPPER".to_string());
    config.browser_auth.oidc.microsoft = MicrosoftOidcConfig {
        enabled: true,
        tenant_id: Some("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".to_string()),
        client_id: Some("11111111-2222-3333-4444-555555555555".to_string()),
        client_secret_ref: Some("env:AGENT_ACCESS_MICROSOFT_OIDC_CLIENT_SECRET".to_string()),
        flow_key_ref: Some("env:AGENT_ACCESS_MICROSOFT_OIDC_FLOW_KEY".to_string()),
        ..Default::default()
    };
    config
}

fn git_http_gateway_config() -> GatewayConfig {
    GatewayConfig {
        allow_forwarded_identity: false,
        kind: "git_http".to_string(),
        display_name: "GitLab Git".to_string(),
        broker_hosts: vec!["git.example.test".to_string()],
        upstream_base_url: "https://gitlab.example.com".to_string(),
        allowed_upstream_hosts: vec!["https://gitlab.example.com/**".to_string()],
        egress_proxy: None,
        auth_modes: vec!["basic_broker_token".to_string()],
        basic_broker_token_username: "agent-access".to_string(),
        credential_modes: vec!["service".to_string()],
        upstream_token_auth: Default::default(),
        redirect_policy: "none".to_string(),
        request_body_max_bytes: None,
        response_body_max_bytes: None,
        streaming_idle_timeout_ms: None,
        correlation_headers: true,
        protocol_fields: toml::from_str(
            r#"[git]
allow_fetch = true
allow_push = true
deny_ref_patterns = ["refs/heads/main"]
deny_delete_refs = true
receive_pack_prefix_max_bytes = 65536
"#,
        )
        .unwrap(),
    }
}

fn connection_per_user_credential(connection: &str) -> CredentialConfig {
    CredentialConfig {
        kind: "connection".to_string(),
        username_ref: None,
        token_ref: None,
        provider: None,
        path: None,
        read_only: None,
        connection: Some(connection.to_string()),
        profile: None,
    }
}

/// The kinds of the per-user token profiles backend validation sees for
/// `service`.
fn per_user_profile_kinds(
    config: &BrokerConfig,
    service: &str,
    descriptor: &ServiceDescriptor,
) -> Vec<&'static str> {
    BackendCredentials::new(&config.credentials, service, descriptor)
        .per_user_profiles
        .iter()
        .map(|profile| profile.kind)
        .collect()
}

/// A connection accepting `profile` from everyone who uses tokens: people
/// and service accounts alike, or service accounts only beside OAuth.
fn token_connection(profile: &str) -> ConnectionConfig {
    ConnectionConfig {
        token_profiles: Some(vec![profile.to_string()]),
        ..implicit_connection()
    }
}

/// A connection with neither OAuth nor a token list: its implicit type.
fn implicit_connection() -> ConnectionConfig {
    ConnectionConfig {
        display_name: None,
        token_profiles: None,
        service_account_token_profiles: None,
        oauth: None,
    }
}

/// The OAuth binding of a connection to the `registration` registration's
/// default permission profile.
fn connection_oauth(registration: &str) -> ConnectionOAuthConfig {
    ConnectionOAuthConfig {
        registration: registration.to_string(),
        profile: "default".to_string(),
    }
}

/// Configures `connection` and points each consumer's per-user entry at it.
fn use_connection(
    config: &mut BrokerConfig,
    id: &str,
    connection: ConnectionConfig,
    consumers: &[&str],
) {
    config
        .credentials
        .connections
        .insert(id.to_string(), connection);
    for consumer in consumers {
        config
            .credentials
            .per_user
            .insert((*consumer).to_string(), connection_per_user_credential(id));
    }
}

fn enable_test_managed_store(config: &mut BrokerConfig) {
    // Validation-only fixtures never contact this endpoint. Runtime tests
    // provision an isolated PostgreSQL server with ManagedFixture instead.
    let mut store: ManagedStoreConfig = toml::from_str("type='postgresql'").unwrap();
    store.provision_id();
    config.managed_store = Some(store);
    config.postgresql =
        Some(toml::from_str("host='db.example.test'\ndatabase='managed'\nuser='broker'").unwrap());
}

fn disable_test_managed_store(config: &mut BrokerConfig) {
    config.managed_store = None;
    config.postgresql = None;
}

/// Makes the sample's static `service` credential and shared lookup
/// credential bearer tokens, which take the Atlassian gateway route.
fn use_bearer_service_and_lookup_credentials(config: &mut BrokerConfig, service: &str) {
    for credentials in [
        &mut config.credentials.service,
        &mut config.credentials.lookup,
    ] {
        let credential = credentials.get_mut(service).unwrap();
        credential.kind = "bearer_token".to_string();
        credential.username_ref = None;
    }
}

/// Gives the sample Jira service static bearer service and lookup
/// credentials, which take the Atlassian gateway route the sample's
/// allowlist covers.
fn use_atlassian_gateway_for_jira(config: &mut BrokerConfig) {
    use_bearer_service_and_lookup_credentials(config, "jira");
}

/// Gives the sample Confluence service static bearer service and lookup
/// credentials, which take the Atlassian gateway route the sample's
/// allowlist covers.
fn use_atlassian_gateway_for_confluence(config: &mut BrokerConfig) {
    use_bearer_service_and_lookup_credentials(config, "confluence");
}

/// Gives the sample Jira and Confluence services static bearer service and
/// lookup credentials on the Atlassian gateway route.
fn route_both_atlassian_products_through_the_gateway(config: &mut BrokerConfig) {
    use_atlassian_gateway_for_jira(config);
    use_atlassian_gateway_for_confluence(config);
}

fn jira_per_user_credential(path: &str) -> CredentialConfig {
    CredentialConfig {
        kind: "secret_store".to_string(),
        username_ref: None,
        token_ref: None,
        provider: Some("local_file".to_string()),
        path: Some(path.to_string()),
        read_only: None,
        connection: None,
        profile: None,
    }
}

fn static_source(
    name: &str,
    header: &str,
    scheme: &str,
    principal: &str,
    token_refs: Vec<String>,
) -> IdentitySourceConfig {
    IdentitySourceConfig {
        name: name.to_string(),
        kind: "static_principals".to_string(),
        header: header.to_string(),
        scheme: scheme.to_string(),
        principals: vec![StaticPrincipalConfig {
            principal: principal.to_string(),
            token_refs,
        }],
    }
}

fn profile_kind(config: &BrokerConfig, service: &str, profile: &str) -> Option<&'static str> {
    configured_service_descriptors(config)
        .get(service)
        .and_then(|descriptor| descriptor.credential_profile_kind(profile))
}

fn workspace_root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .unwrap()
        .to_path_buf()
}

fn tls_config(verify_certificates: bool, paths: &[String]) -> CliTlsConfig {
    CliTlsConfig {
        verify_certificates,
        additional_ca_cert_files: paths.to_vec(),
    }
}

fn validation_errors(result: Result<(), ConfigError>) -> Vec<String> {
    match result {
        Ok(()) => panic!("expected validation failure"),
        Err(ConfigError::Invalid { errors }) => errors,
        Err(err) => panic!("unexpected error: {err}"),
    }
}

fn config_error_messages<T>(result: Result<T, ConfigError>) -> Vec<String> {
    match result {
        Ok(_) => panic!("expected validation failure"),
        Err(ConfigError::Invalid { errors }) => errors,
        Err(err) => panic!("unexpected error: {err}"),
    }
}

fn assert_contains(errors: &[String], needle: &str) {
    assert!(
        errors.iter().any(|error| error.contains(needle)),
        "expected error containing {needle:?}, got {errors:#?}"
    );
}

#[test]
fn resource_scopes_must_bind_registered_types_and_supported_selectors() {
    let registry = crate::tests::test_resource_types();
    let mut descriptor = agent_access_fake::fake_descriptor();
    assert!(descriptor.validate_resource_types(&registry).is_empty());

    descriptor.resource_scopes.insert(
        "issue".into(),
        agent_access_provider::ResourceScopeCapabilities::new(
            agent_access_provider::ResourceType::new("jira_issue").unwrap(),
            vec!["exact".into()],
        ),
    );
    let agent_access_provider::ResourceScopeCapabilities::Scalar { selectors, .. } =
        descriptor.resource_scopes.get_mut("project").unwrap()
    else {
        panic!("fake project scope must remain scalar");
    };
    selectors.push("namespace".into());
    assert_eq!(
        descriptor.validate_resource_types(&registry),
        [
            "service fake scope issue uses unregistered resource type jira_issue",
            "service fake scalar scope project offers unsupported selector namespace for resource type fake_project",
        ]
    );
}

const MINIMAL_BROKER_CONFIG: &str = r#"
[deployment]
environment = "development"

[identity]
mode = "anonymous"
authority = "toml"

[policy]
authority = "toml"
default_decision = "deny"

[limits]
upload_spool_dir = "upload-spool"
"#;

#[test]
fn sonarqube_accepts_grants_for_configured_credential_modes_offline() {
    let registry =
        Arc::new(BackendRegistry::new([&agent_access_sonarqube::SONARQUBE_BACKEND]).unwrap());
    let base = r#"
[identity]
mode = "required"
authority = "managed"
[[identity.sources]]
name = "broker"
type = "broker_tokens"
header = "Authorization"
scheme = "Bearer"

[broker_tokens]
hash_key_ref = "env:TEST_BROKER_TOKEN_HASH_KEY"

[managed_store]
type = "postgresql"
deployment_id = "fe152eed-5a51-4fef-8f2d-dd7050765e81"

[postgresql]
host = "db.example.test"
user = "broker"
database = "broker"

[credential_encryption]
active_key = "fixture"
[[credential_encryption.keys]]
id = "fixture"
provider = "env"
env = "TEST_BROKER_CREDENTIAL_KEY"

[providers.sonarqube]
base_url = "https://sonar.example.test/sq"
allowed_upstream_hosts = ["https://sonar.example.test/sq/api/**"]

[policy]
authority = "toml"
default_decision = "deny"
[[policy.resources]]
id = "payments"
resource_type = "sonarqube_project"
selector = { kind = "exact", value = "payments-api" }
allowed_execution_contexts = ["default"]

[limits]
upload_spool_dir = "upload-spool"
"#;
    let shared = r#"
[credentials.service.sonarqube]
type = "bearer_token"
token_ref = "env:TEST_SONARQUBE_USER_TOKEN"
"#;
    let personal = r#"
[credentials.per_user.sonarqube]
type = "connection"
connection = "sonarqube"
[credentials.connections.sonarqube]
display_name = "SonarQube"
"#;
    let grant = |principal: &str, mode: &str| {
        format!(
            r#"
[[policy.grants]]
subjects = ["user:{principal}"]
service = "sonarqube"
actions = ["project.view", "issue.comment.add"]
resources = {{ resource_ids = ["payments"] }}
credential_mode = "{mode}"
"#
        )
    };
    let service_grant = grant("shared-reader", "service");
    let personal_grant = grant("personal-reader", "per_user");
    for suffix in [
        format!("{shared}{service_grant}"),
        format!("{personal}{personal_grant}"),
        format!(
            "{shared}profile = \"sonarqube-user-token\"\n{personal}token_profiles = [\"sonarqube-user-token\"]\n{service_grant}{personal_grant}"
        ),
    ] {
        let config =
            parse_broker_config_raw("sonarqube.toml", &format!("{base}{suffix}"), &registry)
                .unwrap();
        validate_broker_config(&config).unwrap();
    }

    let config = parse_broker_config_raw(
        "sonarqube.toml",
        &format!("{base}{shared}{personal_grant}"),
        &registry,
    )
    .unwrap();
    assert_contains(
        validate_broker_config(&config).unwrap_err().errors(),
        "uses per_user credentials for sonarqube but they are not configured",
    );
}

#[test]
fn provider_tables_for_unregistered_backends_fail_to_parse_with_their_position() {
    let raw = format!("{MINIMAL_BROKER_CONFIG}\n[providers.outlook]\ntenant = \"example\"\n");
    let error = parse_test_config(&raw).unwrap_err().to_string();
    assert!(
        error.contains(
            "unknown provider `outlook`, expected one of `jira`, `confluence`, `gitlab`, `cloudbees_ci`, `fake`, `oauth_stub`"
        ),
        "{error}"
    );
    assert!(error.contains("TOML parse error at line"), "{error}");
    assert!(error.contains("| [providers.outlook]"), "{error}");
}

#[test]
fn provider_table_fields_are_parsed_strictly_with_their_position() {
    let raw = format!(
        "{MINIMAL_BROKER_CONFIG}\n[providers.jira]\ntenant_host = \"example.atlassian.net\"\nallowed_upstream_hosts = [\"https://example.atlassian.net/rest/api/3/**\"]\nunexpected = true\n"
    );
    let error = parse_test_config(&raw).unwrap_err().to_string();
    assert!(error.contains("unknown field `unexpected`"), "{error}");
    assert!(error.contains("| unexpected = true"), "{error}");

    let error = parse_test_config(&format!("providers = 1\n{MINIMAL_BROKER_CONFIG}"))
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("a table of provider configurations"),
        "{error}"
    );
}

#[test]
fn parsed_provider_tables_resolve_to_their_backend_configs() {
    let raw = format!(
        "{MINIMAL_BROKER_CONFIG}\n[providers.jira]\ntenant_host = \"example.atlassian.net\"\nallowed_upstream_hosts = [\"https://example.atlassian.net/rest/api/3/**\"]\n"
    );
    let mut config = parse_test_config(&raw).unwrap();
    assert_eq!(
        config
            .providers
            .iter()
            .map(|backend| backend.kind())
            .collect::<Vec<_>>(),
        ["jira"]
    );
    let shared = config.clone();
    config
        .providers
        .get_mut::<agent_access_jira::JiraProviderConfig>()
        .unwrap()
        .tenant_host = "other.atlassian.net".to_string();
    assert_eq!(
        config
            .providers
            .get::<agent_access_jira::JiraProviderConfig>()
            .unwrap()
            .tenant_host,
        "other.atlassian.net"
    );
    assert_eq!(
        shared
            .providers
            .get::<agent_access_jira::JiraProviderConfig>()
            .unwrap()
            .tenant_host,
        "example.atlassian.net",
        "mutating one configuration must not change its clones"
    );
}

#[test]
fn development_backends_require_the_fake_service_opt_in() {
    let raw = format!("{MINIMAL_BROKER_CONFIG}\n[providers.fake]\n");
    let config = parse_test_config(&raw).unwrap();
    assert_contains(
        validate_broker_config(&config).unwrap_err().errors(),
        "providers.fake is a development backend and requires deployment.enable_fake_service",
    );

    let enabled = raw.replace(
        "environment = \"development\"",
        "environment = \"development\"\nenable_fake_service = true",
    );
    validate_broker_config(&parse_test_config(&enabled).unwrap()).unwrap();
}

#[test]
fn the_oauth_records_fixture_is_configured_explicitly_and_only_in_development() {
    let enabled = MINIMAL_BROKER_CONFIG.replace(
        "environment = \"development\"",
        "environment = \"development\"\nenable_fake_service = true",
    );
    // A delegated binding alone no longer creates the records service.
    let binding = "\n[credentials.connections.oauth_stub]\noauth = { registration = \"stub\", profile = \"read\" }\n[credentials.per_user.oauth_stub]\ntype = \"connection\"\nconnection = \"oauth_stub\"\n";
    let config = parse_test_config(&format!("{enabled}{binding}")).unwrap();
    assert!(!configured_service_descriptors(&config).contains_key("oauth_stub"));
    assert_contains(
        validate_broker_config(&config).unwrap_err().errors(),
        "credentials.per_user.oauth_stub uses a credential connection, but oauth_stub is not a configured service",
    );

    let table = "\n[providers.oauth_stub]\nbase_url = \"http://127.0.0.1:8099\"\n";
    let config = parse_test_config(&format!("{enabled}{table}")).unwrap();
    validate_broker_config(&config).unwrap();
    let descriptor = &configured_service_descriptors(&config)["oauth_stub"];
    assert!(descriptor.credentials.delegated.is_some());

    let disabled = parse_test_config(&format!("{MINIMAL_BROKER_CONFIG}{table}")).unwrap();
    assert_contains(
        validate_broker_config(&disabled).unwrap_err().errors(),
        "providers.oauth_stub is a development backend and requires deployment.enable_fake_service",
    );
    let mut production = config.clone();
    production.deployment.environment = "production".into();
    assert_contains(
        validate_broker_config(&production).unwrap_err().errors(),
        "deployment.enable_fake_service is not allowed in production",
    );

    let named = table.replace("127.0.0.1", "localhost");
    let config = parse_test_config(&format!("{enabled}{named}")).unwrap();
    assert_contains(
        validate_broker_config(&config).unwrap_err().errors(),
        "providers.oauth_stub.base_url must be an http or https literal-IP loopback URL",
    );
    let unknown = format!("{enabled}{table}allow_insecure_loopback = true\n");
    assert!(parse_test_config(&unknown).is_err());
    assert!(parse_test_config(&format!("{enabled}\n[providers.oauth_stub]\n")).is_err());
}

#[test]
fn programmatic_provider_configs_must_name_registered_backends() {
    let mut config = parse_test_config(MINIMAL_BROKER_CONFIG).unwrap();
    config.providers = ProvidersConfig::default().with(FakeProviderConfig::default());
    config.deployment.enable_fake_service = true;
    assert_contains(
        validate_broker_config(&config).unwrap_err().errors(),
        "providers.fake is not a backend this broker supports",
    );
}

#[test]
fn backend_registries_reject_conflicting_registrations() {
    static SHADOW_FAKE: BackendRegistration = BackendRegistration::new(
        agent_access_provider::module_metadata!(),
        "fake",
        parse_backend_config::<FakeProviderConfig>,
    )
    .development_only();
    static SECOND_JIRA_TYPES: BackendRegistration = BackendRegistration::new(
        agent_access_provider::module_metadata!(),
        "jira_mirror",
        parse_backend_config::<agent_access_jira::JiraProviderConfig>,
    )
    .with_resource_types(&[&agent_access_jira::JIRA_PROJECT_RESOURCE]);
    let errors = BackendRegistry::new([&FAKE_BACKEND, &SHADOW_FAKE]).unwrap_err();
    assert_eq!(errors, ["backend kind fake is registered more than once"]);
    let errors =
        BackendRegistry::new([&agent_access_jira::JIRA_BACKEND, &SECOND_JIRA_TYPES]).unwrap_err();
    assert_eq!(
        errors,
        ["resource type jira_project is registered more than once"]
    );
}

#[test]
fn backend_registries_give_each_domain_reason_one_owner() {
    // A second module whose kind normalizes to the CloudBees prefix may
    // register its own codes, but never one CloudBees already owns.
    static SAME_PREFIX_CODE: agent_access_provider::ProviderReasonDefinition =
        agent_access_provider::ProviderReasonDefinition::deny(
            "cloudbees_ci_log_chunk_exceeded",
            agent_access_provider::ProviderFailureStatus::ContentTooLarge,
        );
    static OWN_CODE: agent_access_provider::ProviderReasonDefinition =
        agent_access_provider::ProviderReasonDefinition::error(
            "cloudbees_ci_queue_frozen",
            agent_access_provider::ProviderFailureStatus::ServiceUnavailable,
        );
    static SAME_PREFIX: BackendRegistration = BackendRegistration::new(
        agent_access_provider::module_metadata!(),
        "cloudbees-ci",
        parse_backend_config::<FakeProviderConfig>,
    )
    .with_domain_reasons(&[&OWN_CODE]);
    static CONFLICTING: BackendRegistration = BackendRegistration::new(
        agent_access_provider::module_metadata!(),
        "cloudbees-ci",
        parse_backend_config::<FakeProviderConfig>,
    )
    .with_domain_reasons(&[&SAME_PREFIX_CODE]);
    let registry = BackendRegistry::new([&CLOUDBEES_CI_BACKEND, &SAME_PREFIX]).unwrap();
    let cloudbees = registry.get("cloudbees_ci").unwrap();
    assert!(cloudbees.declares_domain_reason(&CLOUDBEES_CI_LOG_CHUNK_EXCEEDED));
    assert!(cloudbees.declares_domain_reason(&SAME_PREFIX_CODE));
    assert!(!cloudbees.declares_domain_reason(&OWN_CODE));
    assert!(!cloudbees.declares_domain_reason(
        &agent_access_provider::ProviderReasonDefinition::error(
            "cloudbees_ci_log_chunk_exceeded",
            agent_access_provider::ProviderFailureStatus::ContentTooLarge,
        )
    ));
    assert_eq!(
        BackendRegistry::new([&CLOUDBEES_CI_BACKEND, &CONFLICTING]).unwrap_err(),
        [
            "domain reason cloudbees_ci_log_chunk_exceeded is declared by backend kinds \
             cloudbees_ci and cloudbees-ci"
        ]
    );
}

#[test]
fn cloudbees_log_limits_are_its_own_deny_413_reasons() {
    assert_eq!(
        CLOUDBEES_CI_BACKEND
            .domain_reasons()
            .iter()
            .map(|reason| (
                reason.code(),
                reason.decision(),
                reason.status().as_u16(),
                cli_exit_code_for_http_status(reason.status().as_u16()),
            ))
            .collect::<Vec<_>>(),
        [
            ("cloudbees_ci_log_chunk_exceeded", Decision::Deny, 413, 2),
            ("cloudbees_ci_log_scan_exceeded", Decision::Deny, 413, 2),
        ]
    );
    for reason in CLOUDBEES_CI_BACKEND.domain_reasons() {
        assert!(
            ReasonCodeId::new(reason.code())
                .unwrap()
                .standard()
                .is_none()
        );
    }
}

#[test]
fn resource_types_follow_backend_registration_order() {
    let ids = test_resource_types()
        .ids()
        .map(|id| id.as_str().to_string())
        .collect::<Vec<_>>();
    assert_eq!(
        ids,
        [
            "git_repository",
            "jira_project",
            "confluence_space",
            "confluence_content",
            "cloudbees_ci_job",
            "fake_project",
            "oauth_collection",
        ]
    );
}

#[test]
fn provider_values_that_are_not_tables_are_rejected_with_their_position() {
    for (raw, needle) in [
        (
            format!("providers = 2024-01-01\n{MINIMAL_BROKER_CONFIG}"),
            "expected a table of provider configurations",
        ),
        (
            format!("providers = 07:30:00\n{MINIMAL_BROKER_CONFIG}"),
            "expected a table of provider configurations",
        ),
        (
            format!("{MINIMAL_BROKER_CONFIG}\n[[providers.fake]]\n"),
            "a provider configuration table",
        ),
        (
            format!("{MINIMAL_BROKER_CONFIG}\n[providers]\nfake = 2024-01-01\n"),
            "expected a provider configuration table",
        ),
        (
            format!("{MINIMAL_BROKER_CONFIG}\n[providers]\njira = [1, \"x\"]\n"),
            "a provider configuration table",
        ),
    ] {
        let error = parse_test_config(&raw).unwrap_err().to_string();
        assert!(error.contains(needle), "{raw}\n{error}");
        assert!(error.contains("TOML parse error at line"), "{error}");
    }
}

#[test]
fn inline_and_dotted_provider_tables_parse_like_table_headers() {
    let enabled = MINIMAL_BROKER_CONFIG.replace(
        "environment = \"development\"",
        "environment = \"development\"\nenable_fake_service = true",
    );
    for raw in [
        format!("{enabled}\n[providers]\nfake = {{}}\n"),
        format!("providers.fake = {{}}\n{enabled}"),
    ] {
        let config = parse_test_config(&raw).unwrap();
        assert!(
            config.providers.get::<FakeProviderConfig>().is_some(),
            "{raw}"
        );
        validate_broker_config(&config).unwrap();
    }
}

#[test]
fn backend_kinds_must_be_service_names() {
    static INVALID_KIND: BackendRegistration = BackendRegistration::new(
        agent_access_provider::module_metadata!(),
        "Not A Service",
        parse_backend_config::<FakeProviderConfig>,
    )
    .development_only();
    assert_eq!(
        BackendRegistry::new([&INVALID_KIND]).unwrap_err(),
        ["backend kind Not A Service is not a valid service name"]
    );
}

#[test]
fn the_fake_service_opt_in_alone_configures_no_fake_backend() {
    let enabled = MINIMAL_BROKER_CONFIG.replace(
        "environment = \"development\"",
        "environment = \"development\"\nenable_fake_service = true",
    );
    let config = parse_test_config(&enabled).unwrap();
    assert!(config.providers.is_empty());
    assert!(!configured_service_descriptors(&config).contains_key("fake"));
}

#[test]
fn every_selected_native_kind_stays_reserved_for_gateways() {
    let gateway = |service: &str| {
        format!(
            "{MINIMAL_BROKER_CONFIG}\n[gateways.{service}]\nkind = \"git_http\"\ndisplay_name = \"Gateway\"\nbroker_hosts = [\"git.example.com\"]\nupstream_base_url = \"https://gitlab.example.com\"\nallowed_upstream_hosts = [\"https://gitlab.example.com/**\"]\n"
        )
    };
    // Development and production kinds alike, with no provider table.
    for service in ["fake", "jira", "cloudbees_ci", "oauth_stub"] {
        let config = parse_test_config(&gateway(service)).unwrap();
        assert!(config.providers.get_kind(service).is_none());
        assert_contains(
            validate_broker_config(&config).unwrap_err().errors(),
            &format!(
                "gateways.{service} collides with the selected native provider kind {service}"
            ),
        );
    }
    // A kind this build does not select stays available to a gateway.
    let config = parse_test_config(&gateway("source")).unwrap();
    assert!(validate_broker_config(&config).err().is_none_or(|error| {
        !error
            .errors()
            .iter()
            .any(|error| error.contains("collides"))
    }));
}

#[test]
fn the_broker_namespace_is_reserved_even_for_an_unconfigured_native_kind() {
    static BROKER_KIND: BackendRegistration = BackendRegistration::new(
        agent_access_provider::module_metadata!(),
        "broker",
        parse_backend_config::<FakeProviderConfig>,
    );
    assert_eq!(
        BackendRegistry::new([&FAKE_BACKEND, &BROKER_KIND]).unwrap_err(),
        ["backend kind broker is reserved for the Broker control-plane namespace"]
    );
}

#[test]
fn oauth_connections_need_consumers_that_accept_delegation() {
    let mut config = sample_broker();
    config.credentials.connections.insert(
        "records".to_string(),
        ConnectionConfig {
            display_name: None,
            token_profiles: None,
            service_account_token_profiles: None,
            oauth: Some(ConnectionOAuthConfig {
                registration: "missing".to_string(),
                profile: "read".to_string(),
            }),
        },
    );
    config.credentials.per_user.insert(
        "records".to_string(),
        connection_per_user_credential("records"),
    );
    let delegated = |actions: Vec<ActionDescriptor>| {
        ServiceDescriptor::new("records", "Records")
            .with_actions(actions)
            .with_credentials(CredentialDescriptor::default().delegated("Read records."))
    };
    let action = |name: &str| {
        ActionDescriptor::new(name, "Read", serde_json::json!({"type": "object"}))
            .credential_modes(["per_user", "service"])
    };
    let errors = |descriptor: ServiceDescriptor| {
        let services = BTreeMap::from([("records".to_string(), Arc::new(descriptor))]);
        let mut errors = Vec::new();
        crate::connections::validate_connections(&config, &services, &mut errors);
        errors
            .into_iter()
            .filter(|error| !error.contains("configured registration"))
            .collect::<Vec<_>>()
    };

    assert!(errors(delegated(vec![action("read")])).is_empty());
    let mut static_only = delegated(vec![action("read")]);
    static_only.credentials = CredentialDescriptor::default();
    assert_eq!(
        errors(static_only),
        [
            "credentials.connections.records.oauth requires every consumer to accept delegated credentials, which records does not"
        ]
    );
    // The OAuth connection serves per-user lookups through the operation's
    // delegated lease.
    let lookups = errors(delegated(vec![
        action("read").lookup(LookupRequirement::Execution),
        action("locate").lookup(LookupRequirement::ScopeResolution),
        action("service_read")
            .lookup(LookupRequirement::ScopeResolution)
            .credential_modes(["service"]),
    ]));
    assert!(lookups.is_empty(), "{lookups:?}");
    // A connection is only ever a per-user credential.
    let services = BTreeMap::from([(
        "records".to_string(),
        Arc::new(delegated(vec![action("read")])),
    )]);
    let mut errors = Vec::new();
    validate_credential(
        &config,
        &services,
        "credentials.service",
        "records",
        &connection_per_user_credential("records"),
        &mut errors,
    );
    assert_eq!(
        errors,
        ["credentials.service.records.type connection is supported only for credentials.per_user"]
    );
}

#[test]
fn builtin_descriptor_validation_rejects_imported_naming_origin() {
    let mut action =
        ActionDescriptor::new("inspect", "Inspect", serde_json::json!({"type":"object"}));
    action.scoped_mcp_name_source = ScopedMcpNameSource::Imported {
        name: Some("upstream_inspect".into()),
    };
    let descriptor = ServiceDescriptor::new("fake", "Fake").with_actions(vec![action]);
    let services = BTreeMap::from([("fake".into(), Arc::new(descriptor))]);
    let mut errors = Vec::new();
    validate_service_descriptors(&services, &test_resource_types(), &mut errors);
    assert!(
        errors
            .iter()
            .any(|error| error.contains("canonical built-in MCP naming")),
        "{errors:?}"
    );
}

#[test]
fn trusted_caller_configuration_is_strict_and_context_only_callers_need_no_store() {
    let valid = format!(
        r#"{MINIMAL_BROKER_CONFIG}
[identity.trusted_callers.dispatch]
credential_ref = "file:/operator/dispatch.token"
context_mode = "asserted"
allowed_execution_contexts = ["default"]
"#
    );
    let config = parse_test_config(&valid).unwrap();
    validate_broker_config(&config).unwrap();
    for extra in ["execution_context = \"default\"", "unknown = true"] {
        let raw = format!("{valid}\n{extra}");
        assert!(
            parse_test_config(&raw)
                .and_then(|config| validate_broker_config(&config))
                .is_err()
        );
    }
    for replacement in [
        "[]",
        "[\"default\", \"default\"]",
        "[\"external\"]",
        "[\"INVALID\"]",
    ] {
        let raw = valid.replace("[\"default\"]", replacement);
        assert!(
            parse_test_config(&raw)
                .and_then(|config| validate_broker_config(&config))
                .is_err()
        );
    }
    let forwarding = format!("{valid}\nallow_forwarded_identity = true");
    assert!(validate_broker_config(&parse_test_config(&forwarding).unwrap()).is_err());
    let old = format!(
        "{MINIMAL_BROKER_CONFIG}\n[identity.managed_proxy]\ncredential_ref = \"file:/old\""
    );
    assert!(parse_test_config(&old).is_err());
    let fixed = valid.replace(
        "context_mode = \"asserted\"\nallowed_execution_contexts = [\"default\"]",
        "context_mode = \"fixed\"\nexecution_context = \"default\"",
    );
    validate_broker_config(&parse_test_config(&fixed).unwrap()).unwrap();
    let irrelevant_empty = format!("{fixed}\nallowed_execution_contexts = []");
    assert!(validate_broker_config(&parse_test_config(&irrelevant_empty).unwrap()).is_err());
    let mut required = config.clone();
    required.identity.mode = "required".into();
    required.identity.sources.clear();
    assert!(validate_broker_config(&required).is_err());
}

#[test]
fn broker_service_namespace_is_reserved_for_host_admission() {
    let mut config = parse_test_config(MINIMAL_BROKER_CONFIG).unwrap();
    config
        .gateways
        .insert("broker".into(), git_http_gateway_config());
    assert!(validate_broker_config(&config).is_err());
    let mut descriptor = agent_access_fake::fake_descriptor();
    descriptor.service = "broker".into();
    assert!(descriptor.validate().is_err());
}

#[test]
fn trusted_user_configuration_enforces_transport_namespace_and_context_contract() {
    let mut config = parse_test_config(MINIMAL_BROKER_CONFIG).unwrap();
    config.identity.authority = "managed".into();
    config.identity.mode = "required".into();
    enable_test_managed_store(&mut config);
    config.credential_encryption = Some(CredentialEncryptionConfig {
        active_key: "identity".into(),
        keys: vec![CredentialEncryptionKeyConfig {
            id: "identity".into(),
            provider: "file".into(),
            env: None,
            path: Some("/operator/identity.key".into()),
        }],
    });
    let direct: TrustedCallerConfig = toml::from_str(
        r#"
credential_ref = "file:/operator/direct.token"
credential_transport = "authorization_user"
username_namespace = "managed_linux"
context_mode = "fixed"
execution_context = "default"
"#,
    )
    .unwrap();
    config
        .identity
        .trusted_callers
        .insert("direct".into(), direct.clone());
    validate_broker_config(&config).unwrap();
    for (mutated, expected) in [
        (
            TrustedCallerConfig {
                username_namespace: None,
                ..direct.clone()
            },
            "requires username_namespace",
        ),
        (
            TrustedCallerConfig {
                username_namespace: Some("invalid namespace".into()),
                ..direct.clone()
            },
            "safe configuration identifier",
        ),
        (
            TrustedCallerConfig {
                context_mode: TrustedCallerContextMode::Asserted,
                execution_context: None,
                allowed_execution_contexts: Some(vec!["default".into()]),
                ..direct.clone()
            },
            "requires fixed context_mode",
        ),
        (
            TrustedCallerConfig {
                allow_forwarded_identity: true,
                allow_access_key_resolution: false,
                access_key_snapshot_types: Vec::new(),
                allow_identity_token_resolution: false,
                ..direct.clone()
            },
            "forbids allow_forwarded_identity",
        ),
    ] {
        let mut invalid = config.clone();
        invalid
            .identity
            .trusted_callers
            .insert("direct".into(), mutated);
        assert_contains(
            &validation_errors(validate_broker_config(&invalid)),
            expected,
        );
    }
    let mut unmanaged = config.clone();
    unmanaged.identity.authority = "toml".into();
    assert_contains(
        &validation_errors(validate_broker_config(&unmanaged)),
        "requires managed identity and managed_store",
    );
    let mut no_store = config;
    disable_test_managed_store(&mut no_store);
    assert_contains(
        &validation_errors(validate_broker_config(&no_store)),
        "requires managed identity and managed_store",
    );
    assert!(
        toml::from_str::<TrustedCallerConfig>(
            r#"
credential_ref = "file:/operator/token"
credential_transport = "both"
context_mode = "fixed"
execution_context = "default"
"#
        )
        .is_err()
    );
    let legacy: TrustedCallerConfig = toml::from_str(
        r#"
credential_ref = "file:/operator/token"
context_mode = "fixed"
execution_context = "default"
"#,
    )
    .unwrap();
    assert_eq!(
        legacy.credential_transport,
        TrustedCallerCredentialTransport::CallerAuthorization
    );
    assert!(legacy.username_namespace.is_none());
}

#[test]
fn trusted_user_header_is_reserved_and_username_grammar_is_exact() {
    for name in [
        "Alice",
        "1001",
        "anonymous",
        "a.b_c-d+e@example",
        &"a".repeat(128),
    ] {
        assert!(is_valid_identity_username(name), "valid name rejected");
    }
    for name in [
        "",
        " Alice",
        "Alice ",
        "alice,bob",
        "a/b",
        "a%2Eb",
        "a:b",
        "álîce",
        &"a".repeat(129),
    ] {
        assert!(!is_valid_identity_username(name), "invalid name accepted");
    }
    for header in ["X-Agent-Access-User", "x-agent-access-user"] {
        let mut config = parse_test_config(MINIMAL_BROKER_CONFIG).unwrap();
        config.identity.sources.push(IdentitySourceConfig {
            name: "reserved".into(),
            kind: "static_principals".into(),
            header: header.into(),
            scheme: "raw".into(),
            principals: vec![],
        });
        assert_contains(
            &validation_errors(validate_broker_config(&config)),
            "must not use reserved header x-agent-access-user",
        );
        config.identity.sources.clear();
        config.browser_auth.enabled = true;
        config.browser_auth.csrf_header = header.into();
        assert_contains(
            &validation_errors(validate_broker_config(&config)),
            "must not use reserved header x-agent-access-user",
        );
    }
}

#[test]
fn git_public_configuration_matches_the_frozen_common_contract() {
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../agent-access-git-http/tests/fixtures/git-config-descriptor-baseline.json"
    ))
    .unwrap();
    let registry = test_backend_registry();
    for case in fixture["cases"].as_array().unwrap() {
        let gateway: GatewayConfig = toml::from_str(case["gatewayToml"].as_str().unwrap()).unwrap();
        assert_eq!(
            git_baseline_common_projection(&gateway),
            case["common"],
            "{}",
            case["name"]
        );
        assert_eq!(
            gateway
                .protocol_fields
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["git"]
        );
        let module = gateway.module_config(&registry).unwrap();
        let mut errors = Vec::new();
        module.validate(
            &gateway.service_context(case["service"].as_str().unwrap()),
            &mut errors,
        );
        assert!(errors.is_empty(), "{}: {errors:?}", case["name"]);
    }
}

fn git_baseline_common_projection(config: &GatewayConfig) -> serde_json::Value {
    let token_auth = match &config.upstream_token_auth {
        GatewayUpstreamTokenAuth::Bearer {} => serde_json::json!({"scheme": "bearer"}),
        GatewayUpstreamTokenAuth::Basic { username } => {
            serde_json::json!({"scheme": "basic", "username": username})
        }
    };
    serde_json::json!({
        "allowForwardedIdentity": config.allow_forwarded_identity,
        "kind": config.kind, "displayName": config.display_name,
        "brokerHosts": config.broker_hosts, "upstreamBaseUrl": config.upstream_base_url,
        "allowedUpstreamHosts": config.allowed_upstream_hosts,
        "hasEgressProxy": config.egress_proxy.is_some(), "authModes": config.auth_modes,
        "basicBrokerTokenUsername": config.basic_broker_token_username,
        "credentialModes": config.credential_modes, "upstreamTokenAuth": token_auth,
        "redirectPolicy": config.redirect_policy, "requestBodyMaxBytes": config.request_body_max_bytes,
        "responseBodyMaxBytes": config.response_body_max_bytes,
        "streamingIdleTimeoutMs": config.streaming_idle_timeout_ms,
        "correlationHeaders": config.correlation_headers,
    })
}

#[test]
fn access_key_resolution_config_uses_objects_and_string_enums_only() {
    use serde_json::json;
    let caller = json!({"credential_ref":"file:caller", "context_mode":"fixed", "execution_context":"default", "allow_access_key_resolution":true});
    assert!(
        serde_json::from_value::<TrustedCallerConfig>(caller.clone())
            .unwrap()
            .allow_access_key_resolution
    );
    let positional = json!([
        "file:caller",
        "caller_authorization",
        null,
        "fixed",
        "default",
        null,
        false,
        true
    ]);
    assert!(serde_json::from_value::<TrustedCallerConfig>(positional).is_err());
    for (field, value) in [
        ("context_mode", json!({"fixed":null})),
        ("credential_transport", json!({"caller_authorization":null})),
    ] {
        let mut bad = caller.clone();
        bad[field] = value;
        assert!(serde_json::from_value::<TrustedCallerConfig>(bad).is_err());
    }
    for spelling in ["caller_authorization", "authorization_user"] {
        assert!(
            serde_json::from_value::<TrustedCallerCredentialTransport>(json!(spelling)).is_ok()
        );
    }
    for spelling in ["fixed", "asserted"] {
        assert!(serde_json::from_value::<TrustedCallerContextMode>(json!(spelling)).is_ok());
    }
    assert!(serde_json::from_value::<LimitsConfig>(json!({"upload_spool_dir":"spool"})).is_ok());
    assert!(
        serde_json::from_value::<LimitsConfig>(json!([
            {},
            120,
            240,
            64,
            16,
            32,
            8,
            6000,
            1024,
            1024,
            1024,
            1000,
            1000,
            1000,
            "spool",
            1024
        ]))
        .is_err()
    );
    assert!(serde_json::from_value::<LimitsConfig>(json!(null)).is_err());
    #[derive(Deserialize)]
    struct Tables {
        caller: TrustedCallerConfig,
        limits: LimitsConfig,
    }
    let valid: Tables = toml::from_str("[caller]\ncredential_ref='file:caller'\ncontext_mode='fixed'\nallow_access_key_resolution=true\n[limits]\nupload_spool_dir='spool'\n").unwrap();
    assert!(valid.caller.allow_access_key_resolution);
    assert_eq!(valid.limits.upload_spool_dir, "spool");
    assert!(toml::from_str::<Tables>("caller=['file:caller','caller_authorization','users','fixed','default',[],false,true]\n[limits]\nupload_spool_dir='spool'\n").is_err());
    assert!(toml::from_str::<Tables>("[caller]\ncredential_ref='file:caller'\ncontext_mode={fixed={}}\n[limits]\nupload_spool_dir='spool'\n").is_err());
}

#[test]
fn access_key_lifetime_options_require_distinct_bounded_choices_and_an_offered_default() {
    let baseline = access_key_config();
    let configured = |choices: &[&str], default: &str| {
        let mut config = baseline.clone();
        let kind = config.access_key_types.get_mut("inference").unwrap();
        kind.lifetime_options = choices.iter().map(|value| (*value).into()).collect();
        kind.default_lifetime = default.into();
        config
    };
    for (choices, default) in [
        (vec![], "1h"),
        (vec!["0s"], "0s"),
        (vec!["3651d"], "3651d"),
        (vec!["1h", "60m"], "1h"),
        (vec!["never", "never"], "never"),
        (vec!["1h"], "2h"),
        (vec!["never"], "1h"),
        (vec!["Never"], "Never"),
        (vec![" never "], "never"),
        (vec!["1 h"], "1 h"),
        (vec!["+1h"], "+1h"),
        (vec!["18446744073709551615d"], "1h"),
    ] {
        assert!(
            AccessKeyTypes::from_config(&configured(&choices, default)).is_err(),
            "{choices:?} / {default}"
        );
    }
    let seventeen = (1..=17).map(|n| format!("{n}h")).collect::<Vec<_>>();
    let seventeen_refs = seventeen.iter().map(String::as_str).collect::<Vec<_>>();
    assert!(AccessKeyTypes::from_config(&configured(&seventeen_refs, "1h")).is_err());
    assert!(AccessKeyTypes::from_config(&configured(&seventeen_refs[..16], "1h")).is_ok());
    let config = configured(&["never", "01h", "3650d", "30m"], "60m");
    let types = AccessKeyTypes::from_config(&config).unwrap();
    let kind = types.get("inference").unwrap();
    assert_eq!(kind.lifetime_options, ["never", "01h", "3650d", "30m"]);
    assert_eq!(kind.default_lifetime, "60m");
    assert_eq!(kind.maximum_lifetime_seconds(), None);
    let finite = AccessKeyTypes::from_config(&configured(&["30m", "3650d", "1h"], "60m")).unwrap();
    assert_eq!(
        finite.get("inference").unwrap().maximum_lifetime_seconds(),
        Some(3650 * 24 * 3600)
    );
    let projection = serde_json::to_value(kind).unwrap();
    assert_eq!(
        projection["lifetimeOptions"],
        serde_json::json!(["never", "01h", "3650d", "30m"])
    );
    assert_eq!(projection["defaultLifetime"], "60m");
    assert!(projection.get("maxKeyLifetimeSeconds").is_none());
    // Every required member stands alone; no obsolete field is an alias.
    for raw in [
        "display_name = 'Inference'\nlifetime_options = ['1h']",
        "display_name = 'Inference'\ndefault_lifetime = '1h'",
        "display_name = 'Inference'\nlifetime_options = []\ndefault_lifetime = '1h'\nmax_key_lifetime = '1h'",
        "display_name = 'Inference'\nlifetime_options = [3600]\ndefault_lifetime = '1h'",
        "display_name = 'Inference'\nlifetime_options = ['1h']\ndefault_lifetime = 3600",
    ] {
        assert!(toml::from_str::<AccessKeyTypeConfig>(raw).is_err(), "{raw}");
    }
}

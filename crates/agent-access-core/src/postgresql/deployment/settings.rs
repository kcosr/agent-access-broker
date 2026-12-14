//! Projection of the validated configuration, before any database-derived
//! imports, policies or overrides are added. Classification is exhaustive.
//! Every secret slot is identified by the surrounding map key or list index
//! and its field name. Only presence, never material or a reference, enters
//! this projection. Shared rotations advance the separate key-set revision.

use std::collections::BTreeMap;

use agent_access_provider::{EgressProxyConfig, OAuthRegistrationConfig};
use serde_json::{Value, json};

use super::DeploymentError;
use crate::{network::EgressProxyEnvironment, *};

#[derive(Clone)]
pub struct RuntimeInputs {
    pub public_tls: bool,
    /// None means disabled. Some(false) means a plaintext listener.
    pub gateway_tls: Option<bool>,
    pub local_socket: bool,
    pub body_hard_cap: Option<u64>,
    pub proxies: EgressProxyEnvironment,
    pub outbound_tls: PreparedOutboundTls,
}

impl RuntimeInputs {
    /// Build the non-secret deployment comparison after validation, before
    /// merging any database-managed overrides into the configuration.
    pub fn settings_digest(
        &self,
        config: &BrokerConfig,
        key_set_revision: i64,
    ) -> Result<[u8; 32], DeploymentError> {
        digest(config, self, key_set_revision)
    }

    /// Load on a blocking worker before admission. Use the same proxy
    /// environment and prepared trust set for the activated runtime.
    pub fn from_process(
        config: &BrokerConfig,
        public_tls: bool,
        gateway_tls: Option<bool>,
        local_socket: bool,
        body_hard_cap: Option<u64>,
    ) -> Result<Self, ConfigError> {
        Ok(Self {
            public_tls,
            gateway_tls,
            local_socket,
            body_hard_cap,
            proxies: EgressProxyEnvironment::from_process_env()?,
            outbound_tls: PreparedOutboundTls::load(&config.network.outbound_tls)?,
        })
    }

    pub fn reload(&self, config: &BrokerConfig) -> Result<Self, ConfigError> {
        Ok(Self {
            outbound_tls: PreparedOutboundTls::load(&config.network.outbound_tls)?,
            ..self.clone()
        })
    }
}

// The pattern has no rest. New fields must either be projected as a
// non-secret typed value or be deliberately classified as local/derived.
macro_rules! project {
    ($value:expr, $ty:ident { $($name:ident $(=> $transform:expr)?),* $(,)? }
        $(omit { $($local:ident),* $(,)? })?) => {{
        let $ty { $($name,)* $($($local: _,)*)? } = $value;
        let mut obj = serde_json::Map::new();
        $(obj.insert(stringify!($name).to_owned(), project!(@value $name $(=> $transform)?));)*
        Value::Object(obj)
    }};
    (@value $name:ident) => { json!($name) };
    (@value $name:ident => $transform:expr) => { json!($transform) };
}

fn by_name<T>(map: &BTreeMap<String, T>, project: impl Fn(&T) -> Value) -> Value {
    Value::Object(
        map.iter()
            .map(|(name, v)| (name.clone(), project(v)))
            .collect(),
    )
}

fn list<T>(items: &[T], project: impl Fn(&T) -> Value) -> Value {
    Value::Array(items.iter().map(project).collect())
}

fn proxy(config: &EgressProxyConfig) -> Value {
    project!(config, EgressProxyConfig {
        // Validation forbids credentials and query strings on configured proxies.
        url, username_ref => username_ref.is_some(), password_ref => password_ref.is_some()
    })
}

fn network_settings(network: &NetworkConfig) -> Value {
    project!(network, NetworkConfig {
        trusted_proxies, egress_proxy => egress_proxy.as_ref().map(proxy),
        outbound_tls => project!(outbound_tls, OutboundTlsConfig {
            trust => match trust {
                OutboundTlsTrustMode::System => "system",
                OutboundTlsTrustMode::Custom => "custom",
                OutboundTlsTrustMode::SystemPlusCustom => "system_plus_custom",
            }
        } omit { ca_certificate })
    })
}

fn caller(c: &TrustedCallerConfig) -> Value {
    project!(c, TrustedCallerConfig {
        credential_ref => !credential_ref.is_empty(),
        credential_transport => credential_transport.as_str(),
        username_namespace, context_mode => match context_mode {
            TrustedCallerContextMode::Fixed => "fixed",
            TrustedCallerContextMode::Asserted => "asserted",
        },
        execution_context, allowed_execution_contexts, allow_forwarded_identity,
        allow_access_key_resolution, access_key_snapshot_types, allow_identity_token_resolution,
    })
}

fn identity_settings(c: &IdentityConfig) -> Value {
    project!(c, IdentityConfig {
        mode, authority, trusted_callers => by_name(trusted_callers, caller),
        sources => list(sources, |s| project!(s, IdentitySourceConfig {
            name, kind, header, scheme,
            principals => list(principals, |p| project!(p, StaticPrincipalConfig {
                principal, token_refs => token_refs.len(),
            })),
        })),
        groups => list(groups, |g| project!(g, IdentityGroupConfig { id, status, members })),
    })
}

fn credential(config: &CredentialConfig) -> Value {
    project!(config, CredentialConfig {
        kind, username_ref => username_ref.is_some(), token_ref => token_ref.is_some(),
        provider, path => path.is_some(), read_only, connection, profile,
    })
}

fn credentials_settings(c: &CredentialsConfig) -> Value {
    project!(c, CredentialsConfig {
        connections => by_name(connections, |config| project!(config, ConnectionConfig {
            display_name, token_profiles, service_account_token_profiles,
            oauth => oauth.as_ref().map(|o| project!(o, ConnectionOAuthConfig { registration, profile })),
        })),
        service => by_name(service, credential),
        per_user => by_name(per_user, credential),
        lookup => by_name(lookup, credential),
    } omit { imported_modes })
}

fn encryption(c: &CredentialEncryptionConfig) -> Value {
    project!(c, CredentialEncryptionConfig {
        active_key,
        keys => list(keys, |key| project!(key, CredentialEncryptionKeyConfig {
            id
        } omit { provider, env, path })),
    })
}

fn management_settings(c: &ManagementConfig) -> Value {
    project!(c, ManagementConfig {
        enabled, admin_principals, admin_groups, allow_classless_admin_identities,
        allow_classless_user_management,
        initial_admin => project!(initial_admin, InitialAdminConfig {
            mode, principal_id, initial_password => initial_password.is_some()
        }),
    })
}

fn broker_token_settings(c: &BrokerTokensConfig) -> Value {
    fn ttls(values: &[BrokerTokenTtlOption]) -> Vec<&str> {
        values.iter().map(BrokerTokenTtlOption::as_str).collect()
    }
    project!(c, BrokerTokensConfig {
        hash_key_ref => !hash_key_ref.is_empty(),
        default_agent_invoke_ttl, default_user_manage_ttl, default_admin_ttl,
        max_self_issued_agent_invoke_ttl,
        self_agent_invoke_ttl_options => ttls(self_agent_invoke_ttl_options),
        admin_agent_invoke_ttl_options => ttls(admin_agent_invoke_ttl_options),
        user_manage_ttl_options => ttls(user_manage_ttl_options),
        admin_ttl_options => ttls(admin_ttl_options),
    })
}

fn browser_settings(c: &BrowserAuthConfig) -> Value {
    project!(c, BrowserAuthConfig {
        enabled, public_origin, session_cookie_name, csrf_header,
        csrf_key_ref => csrf_key_ref.is_some(), session_ttl, allowed_return_paths,
        local_password => project!(local_password, LocalPasswordConfig {
            enabled, pepper_ref => pepper_ref.is_some(), min_password_length,
            max_failed_attempts, lockout_ttl,
        }),
        oidc => project!(oidc, OidcConfig {
            microsoft => project!(microsoft, MicrosoftOidcConfig {
                enabled, tenant_id, client_id, client_secret_ref => client_secret_ref.is_some(),
                flow_key_ref => flow_key_ref.is_some(), flow_ttl, max_pending_flows,
                jit_provisioning, external_membership_ttl,
                membership_renewal => membership_renewal.unwrap_or(external_membership_ttl != "never"),
                directory_enabled, directory_refresh_interval,
            })
        }),
    })
}

fn oauth_settings(c: &OAuthConfig) -> Value {
    project!(c, OAuthConfig {
        registrations => by_name(registrations, |config| project!(config, OAuthRegistrationConfig {
            adapter, base_url, redirect_uri, client_id,
            client_secret_ref => !client_secret_ref.is_empty(),
            adapter_settings, client_auth, encoding, rotation, allow_insecure_loopback,
            permission_profiles, login_binding,
        }))
    })
}

fn application_mcp(c: &ApplicationMcpConfig) -> Value {
    project!(
        c,
        ApplicationMcpConfig {
            output_schemas,
            include_text_copy,
            preferred_output_content_format
        }
    )
}

fn application(c: &ApplicationConfig) -> Value {
    project!(c, ApplicationConfig {
        display_name, client_type, client_id_url,
        client_secret_ref => client_secret_ref.is_some(), redirect_uris, connect,
        allowed_execution_contexts, allowed_services, access_key_types, access_token_ttl,
        refresh_idle_ttl, mcp => mcp.as_ref().map(application_mcp),
    })
}

fn unlisted(c: &UnlistedApplicationsConfig) -> Value {
    project!(c, UnlistedApplicationsConfig {
        enabled, connect, allowed_execution_contexts, allowed_services, access_token_ttl,
        refresh_idle_ttl, mcp => mcp.as_ref().map(application_mcp),
    })
}

fn command(c: &CommandImportConfig) -> Value {
    project!(c, CommandImportConfig {
        timeout, max_output_bytes, max_download_bytes, max_concurrent,
        network => network.as_str(), log_stderr, env
    } omit { path, working_dir })
}

fn import_settings(c: &ImportsConfig) -> Value {
    project!(c, ImportsConfig {
        enabled, allowed_kinds, allowed_endpoints, disabled_services,
        gateway_bindings => by_name(gateway_bindings, |binding| project!(binding, ImportedGatewayBinding {
            endpoint, broker_hosts, auth_modes, allow_forwarded_identity, basic_broker_token_username,
            egress_proxy => egress_proxy.as_ref().map(proxy),
            redirect_policy, request_body_max_bytes, response_body_max_bytes,
            streaming_idle_timeout_ms, correlation_headers,
        })),
    })
}

fn gateways_settings(
    gateways: &BTreeMap<String, GatewayConfig>,
    registry: &BackendRegistry,
) -> Result<Value, DeploymentError> {
    let mut bindings = serde_json::Map::new();
    for (name, gateway) in gateways {
        let protocol = gateway
            .module_config(registry)
            .map_err(|_| DeploymentError::Invalid)?
            .deployment_settings();
        if !protocol.is_object() {
            return Err(DeploymentError::Invalid);
        }
        let common = project!(gateway, GatewayConfig {
            allow_forwarded_identity, kind, display_name, broker_hosts, upstream_base_url,
            allowed_upstream_hosts, egress_proxy => egress_proxy.as_ref().map(proxy), auth_modes,
            basic_broker_token_username, credential_modes,
            upstream_token_auth => match upstream_token_auth {
                GatewayUpstreamTokenAuth::Bearer {} => json!({"scheme":"bearer"}),
                GatewayUpstreamTokenAuth::Basic { username } => json!({"scheme":"basic","username":username}),
            },
            redirect_policy, request_body_max_bytes, response_body_max_bytes,
            streaming_idle_timeout_ms, correlation_headers,
        } omit { protocol_fields });
        bindings.insert(name.clone(), json!({"common":common, "protocol":protocol}));
    }
    Ok(Value::Object(bindings))
}

fn provider_settings(providers: &ProvidersConfig) -> Result<Value, DeploymentError> {
    let mut values = serde_json::Map::new();
    for provider in providers.iter() {
        let shared = provider.deployment_settings();
        if !shared.is_object() || providers.registry().get(provider.kind()).is_none() {
            return Err(DeploymentError::Invalid);
        }
        let proxies: BTreeMap<_, _> = provider
            .egress_proxies()
            .into_iter()
            .map(|(id, config)| (id, proxy(config)))
            .collect();
        values.insert(
            provider.kind().to_owned(),
            json!({"settings":shared, "proxies":proxies}),
        );
    }
    Ok(Value::Object(values))
}

fn invocation_limits(c: &InvocationLimitsConfig) -> Value {
    fn limit(c: &InvocationLimitConfig) -> Value {
        project!(
            c,
            InvocationLimitConfig {
                requests,
                window,
                max_wait
            }
        )
    }
    project!(c, InvocationLimitsConfig {
        default => default.as_ref().map(limit),
        services => by_name(services, limit),
        aggregate => by_name(aggregate, |v| project!(v, AggregateInvocationLimitConfig { requests, window })),
        principal_overrides => list(principal_overrides, |v| project!(v, PrincipalInvocationLimitConfig {
            principal, service, requests, window
        })),
    })
}

fn limits_settings(c: &LimitsConfig) -> Value {
    project!(c, LimitsConfig {
        invocations => invocation_limits(invocations), auth_requests_per_principal_per_minute,
        auth_requests_per_source_per_minute, max_concurrent_requests,
        max_concurrent_requests_per_principal,
        access_key_snapshots => project!(access_key_snapshots, AccessKeySnapshotBudgets {
            max_concurrent, max_concurrent_per_caller, per_caller_per_minute,
            max_entries, max_bytes, max_candidates, timeout_ms
        }),
        max_concurrent_access_key_resolutions, max_concurrent_access_key_resolutions_per_caller,
        access_key_resolutions_per_caller_per_minute, max_http_body_bytes, max_download_bytes,
        max_upstream_response_bytes, request_timeout_ms, request_body_timeout_ms,
        streaming_idle_timeout_ms, upload_spool_max_bytes,
    } omit { upload_spool_dir })
}

fn audit_settings(c: &AuditConfig) -> Value {
    project!(c, AuditConfig {
        kind => kind.as_str(), rotate_bytes, retention_days, queue_capacity,
        terminal_queue_capacity, enqueue_timeout_ms, durability => match durability {
            AuditDurability::Write => "write",
            AuditDurability::SyncData => "sync_data",
            AuditDurability::SyncAll => "sync_all",
        }
    } omit { path })
}

fn mcp_settings(c: &McpConfig) -> Value {
    project!(
        c,
        McpConfig {
            enabled,
            output_schemas,
            include_text_copy,
            public_url,
            allowed_origins,
            max_request_bytes,
            max_response_bytes,
            max_catalog_bytes,
            operation_timeout_ms,
            protocol_timeout_ms,
            max_sessions,
            max_sessions_per_principal,
            session_idle_timeout_ms,
            session_max_lifetime_ms,
            max_control_requests,
            max_control_requests_per_principal,
        }
    )
}

fn policy_settings(c: &PolicyConfig) -> Value {
    project!(c, PolicyConfig {
        authority, default_decision, resources, resource_groups,
        grants => list(grants, |grant| project!(grant, PolicyGrantConfig {
            subjects, service, actions, resources, execution_contexts, credential_mode, priority
        }))
    })
}

fn runtime_settings(runtime: &RuntimeInputs) -> Value {
    project!(runtime, RuntimeInputs {
        public_tls, gateway_tls, local_socket, body_hard_cap,
        proxies => proxies.deployment_routes(),
        outbound_tls => outbound_tls.trust_set,
    })
}

fn contracts(registry: &BackendRegistry) -> Value {
    // These describe supported *semantics*, separately from exact release
    // admission. Change the corresponding ID on incompatible behavior.
    json!({
        "schema": "broker-postgresql-v1",
        "ownership": "broker-lease-v1",
        "storage": "broker-managed-formats-v1",
        "providers": "broker-provider-contract-v1",
        "commands": "agent-access-command/1",
        "portal": "broker-portal-v1",
        "catalog": API_CATALOG_VERSION,
        "send_schema": SEND_SCHEMA_VERSION,
        "native": registry.registrations().map(|r| r.kind()).collect::<Vec<_>>(),
        "gateways": registry.gateway_registrations().map(|r| r.kind()).collect::<Vec<_>>(),
        "imports": registry.imported_adapter_kinds().collect::<Vec<_>>(),
        "oauth": registry.oauth_dialect_ids().collect::<Vec<_>>(),
    })
}

fn configured_contexts(value: Option<&ExecutionContextConfig>) -> Result<Value, DeploymentError> {
    let registry =
        ConfiguredExecutionContexts::from_config(value).map_err(|_| DeploymentError::Invalid)?;
    Ok(json!({
        "allowed_values": registry.allowed_values(),
        "default_context": registry.default_context(),
    }))
}

fn shared_settings(config: &BrokerConfig) -> Result<Value, DeploymentError> {
    Ok(project!(config, BrokerConfig {
        deployment => project!(deployment, DeploymentConfig {
            environment, allow_production_anonymous, enable_fake_service
        } omit { node_id }),
        network => network_settings(network),
        execution_context => configured_contexts(execution_context.as_ref())?,
        identity => identity_settings(identity),
        credentials => credentials_settings(credentials),
        imports => import_settings(imports),
        command_imports => by_name(command_imports, command),
        oauth => oauth_settings(oauth),
        applications => by_name(applications, application),
        unlisted_applications => unlisted(unlisted_applications),
        access_key_types => by_name(access_key_types, |access| project!(access, AccessKeyTypeConfig {
            display_name, description, lifetime_options, default_lifetime, self_service
        })),
        usernames => project!(usernames, AccountUsernamesConfig {
            email_domains, reserved_names, existing_usernames
        }),
        local_socket => project!(local_socket, LocalSocketConfig {
            operations, refused_os_accounts
        } omit { path }),
        managed_store => managed_store.as_ref().map(|m| m.require_registered_principal_for_invocation),
        credential_encryption => credential_encryption.as_ref().map(encryption),
        management => management_settings(management),
        broker_tokens => broker_tokens.as_ref().map(broker_token_settings),
        browser_auth => browser_settings(browser_auth),
        portal => project!(portal, PortalConfig { enabled, mount_path } omit { static_dir }),
        mcp => mcp_settings(mcp),
        policy => policy_settings(policy),
        attribution => project!(attribution, AttributionConfig { actions }),
        providers => provider_settings(providers)?,
        gateways => gateways_settings(gateways, config.providers.registry())?,
        limits => limits_settings(limits),
        audit => audit.as_ref().map(audit_settings),
    }))
}

pub(super) fn digest(
    config: &BrokerConfig,
    runtime: &RuntimeInputs,
    key_set_revision: i64,
) -> Result<[u8; 32], DeploymentError> {
    if key_set_revision < 1 || !config.credentials.imported_modes.is_empty() {
        return Err(DeploymentError::Invalid);
    }
    let projection = json!({
        "settings": shared_settings(config)?,
        "runtime": runtime_settings(runtime),
        "contracts": contracts(config.providers.registry()),
        "key_set_revision": key_set_revision,
    });
    super::encoding::fingerprint(b"broker-settings-v1", &projection)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> BrokerConfig {
        crate::tests::parse_test_config(
            r#"
[identity]
mode = "required"
authority = "toml"
[[identity.sources]]
name = "requests"
type = "static_principals"
header = "Authorization"
[[identity.sources.principals]]
principal = "dev"
token_refs = ["env:PRIVATE_TOKEN"]
[policy]
authority = "toml"
[limits]
upload_spool_dir = "/tmp/test-spool"
[audit]
type = "sqlite"
path = "/tmp/test-audit"
[providers.gitlab]
api_base_url = "https://git.example.test/api/v4"
web_base_url = "https://git.example.test/"
[providers.gitlab.egress_proxy]
url = "https://proxy.example.test/"
username_ref = "env:PRIVATE_PROXY_USERNAME"
password_ref = "env:PRIVATE_PROXY_PASSWORD"
[credential_encryption]
active_key = "primary"
[[credential_encryption.keys]]
id = "primary"
provider = "file"
path = "/tmp/PRIVATE_ENCRYPTION"
[management.initial_admin]
initial_password = "PRIVATE_BOOTSTRAP"
"#,
        )
        .unwrap()
    }

    fn runtime() -> RuntimeInputs {
        RuntimeInputs {
            public_tls: true,
            gateway_tls: None,
            local_socket: false,
            body_hard_cap: None,
            proxies: EgressProxyEnvironment::empty(),
            outbound_tls: crate::tests::test_outbound_tls(),
        }
    }

    #[test]
    fn local_files_and_secret_material_do_not_enter_approval() {
        let mut config = config();
        let runtime = runtime();
        let expected = digest(&config, &runtime, 1).unwrap();
        assert!(
            !shared_settings(&config)
                .unwrap()
                .to_string()
                .contains("PRIVATE_")
        );
        config.deployment.node_id = Some("second".into());
        config.audit.as_mut().unwrap().path = "/elsewhere/audit".into();
        config.limits.upload_spool_dir = "/elsewhere/spool".into();
        config.identity.sources[0].principals[0].token_refs = vec!["env:DIFFERENT".into()];
        config.management.initial_admin.initial_password = Some("another-secret".into());
        config.credential_encryption.as_mut().unwrap().keys[0].path = Some("/elsewhere/key".into());
        let git = config
            .providers
            .get_mut::<agent_access_gitlab::GitlabProviderConfig>()
            .unwrap();
        git.egress_proxy.as_mut().unwrap().password_ref = Some("env:SECOND_PASSWORD".into());
        assert_eq!(expected, digest(&config, &runtime, 1).unwrap());
        assert_ne!(expected, digest(&config, &runtime, 2).unwrap());
        config
            .providers
            .get_mut::<agent_access_gitlab::GitlabProviderConfig>()
            .unwrap()
            .webhooks
            .allow_disable_ssl_verification = true;
        assert_ne!(expected, digest(&config, &runtime, 1).unwrap());
    }

    #[test]
    fn proxy_credentials_are_private_but_route_trust_and_bypass_affect_approval() {
        let config = config();
        let mut runtime = runtime();
        let baseline = digest(&config, &runtime, 1).unwrap();
        let environment = |token: &str, host: &str, bypass: &str| {
            EgressProxyEnvironment::from_lookup(|key| {
                Ok(match key {
                    "HTTPS_PROXY" => Some(format!("https://user:{token}@{host}")),
                    "NO_PROXY" => Some(bypass.to_owned()),
                    _ => None,
                })
            })
            .unwrap()
        };
        runtime.proxies = environment("PRIVATE_TOKEN", "proxy.example.test", "example.org");
        let actual = digest(&config, &runtime, 1).unwrap();
        assert_ne!(baseline, actual);
        assert!(
            !runtime_settings(&runtime)
                .to_string()
                .contains("PRIVATE_TOKEN")
        );
        runtime.proxies = environment("replaced", "proxy.example.test", "example.org");
        assert_eq!(actual, digest(&config, &runtime, 1).unwrap());
        runtime.proxies = environment("replaced", "proxy.example.test", "example.net");
        assert_ne!(actual, digest(&config, &runtime, 1).unwrap());
        runtime.proxies = environment("replaced", "another.example.test", "example.org");
        assert_ne!(actual, digest(&config, &runtime, 1).unwrap());
        runtime.proxies = EgressProxyEnvironment::empty();
        runtime.outbound_tls = PreparedOutboundTls::custom_from_pem(include_bytes!(
            "../../../tests/fixtures/outbound-tls/ca-b.pem"
        ))
        .unwrap();
        assert_ne!(baseline, digest(&config, &runtime, 1).unwrap());
    }

    #[test]
    fn effective_defaults_match_while_authority_and_listener_changes_differ() {
        let mut config = config();
        let mut runtime = runtime();
        let expected = digest(&config, &runtime, 1).unwrap();
        config.execution_context = Some(ExecutionContextConfig {
            allowed_values: vec!["default".into()],
            default_context: Some("default".into()),
        });
        assert_eq!(expected, digest(&config, &runtime, 1).unwrap());
        runtime.gateway_tls = Some(false);
        assert_ne!(expected, digest(&config, &runtime, 1).unwrap());
        runtime.gateway_tls = None;
        config.network.trusted_proxies.push("192.0.2.8/32".into());
        assert_ne!(expected, digest(&config, &runtime, 1).unwrap());
        config.network.trusted_proxies.clear();
        config.identity.sources[0].principals[0].principal = "other".to_owned();
        assert_ne!(expected, digest(&config, &runtime, 1).unwrap());
    }
}

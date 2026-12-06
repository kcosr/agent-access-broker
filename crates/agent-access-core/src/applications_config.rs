//! `[applications.<id>]`: operator-approved client applications that obtain
//! short-lived agent tokens for a person who approved them in the portal.
use crate::{
    BrokerConfig, DEFAULT_EXECUTION_CONTEXT, DEFAULT_MAX_SELF_ISSUED_AGENT_INVOKE_TTL_SECONDS,
    HostConfigError, is_safe_identifier, is_valid_execution_context_value, load_secret_ref_value,
    mcp::OutputSchemas, parse_ttl_seconds,
};
use agent_access_provider::presentation::OutputContentFormat;
use agent_access_provider::{is_loopback_or_localhost, is_service_name};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use subtle::ConstantTimeEq;
use url::{Host, Origin, Url};

/// `[applications]`, keyed by application ID.
pub type ApplicationsConfig = BTreeMap<String, ApplicationConfig>;

pub const APPLICATION_ID_MAX_BYTES: usize = 64;
/// The shared access for clients not listed in the configuration.
pub const UNLISTED_APPLICATION_ID: &str = "~unlisted";
/// Refresh target for a key presented to a resolving service.
pub const APPLICATION_ACCESS_KEY_RESOURCE: &str = "urn:agent-access-broker:access-key";
/// Refresh target for a key whose fingerprint may also be forwarded to the Broker.
pub const APPLICATION_ACCESS_KEY_BROKER_TOOLS_RESOURCE: &str =
    "urn:agent-access-broker:access-key:broker-tools";
pub const APPLICATION_REDIRECT_URI_MAX_BYTES: usize = 2048;
const APPLICATION_CLIENT_ID_URL_MAX_BYTES: usize = 512;
const APPLICATION_MAX_REDIRECT_URIS: usize = 16;
const APPLICATION_DISPLAY_NAME_MAX_BYTES: usize = 128;
const APPLICATION_SECRET_MIN_BYTES: usize = 16;
const APPLICATION_SECRET_MAX_BYTES: usize = 1024;
const APPLICATION_DEFAULT_ACCESS_TOKEN_TTL: &str = "8h";
const APPLICATION_DEFAULT_REFRESH_IDLE_TTL: &str = "90d";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplicationConfig {
    pub display_name: String,
    #[serde(default)]
    pub client_type: ApplicationClientType,
    pub client_id_url: Option<String>,
    pub client_secret_ref: Option<String>,
    pub redirect_uris: Option<Vec<String>>,
    pub connect: ApplicationConnectLevel,
    pub allowed_execution_contexts: Vec<String>,
    pub allowed_services: Option<Vec<String>>,
    /// Types assigned to application keys from the current registration.
    pub access_key_types: Option<Vec<String>>,
    #[serde(default = "default_access_token_ttl")]
    pub access_token_ttl: String,
    #[serde(default = "default_refresh_idle_ttl")]
    pub refresh_idle_ttl: String,
    pub mcp: Option<ApplicationMcpConfig>,
}

impl ApplicationConfig {
    fn access_key_types(&self) -> &[String] {
        self.access_key_types.as_deref().unwrap_or_default()
    }
}

/// `[unlisted_applications]`: one set of terms for all unlisted clients.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UnlistedApplicationsConfig {
    pub enabled: bool,
    pub connect: Option<ApplicationConnectLevel>,
    pub allowed_execution_contexts: Option<Vec<String>>,
    pub allowed_services: Option<Vec<String>>,
    pub access_token_ttl: Option<String>,
    pub refresh_idle_ttl: Option<String>,
    pub mcp: Option<ApplicationMcpConfig>,
}

/// Optional HTTP MCP presentation defaults for Broker tokens issued through
/// an application. A request's query takes precedence per field.
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ApplicationMcpConfig {
    pub output_schemas: Option<OutputSchemas>,
    pub include_text_copy: Option<bool>,
    pub preferred_output_content_format: Option<OutputContentFormat>,
}

#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ApplicationClientType {
    #[default]
    Confidential,
    Public,
}

impl ApplicationClientType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Confidential => "confidential",
            Self::Public => "public",
        }
    }
}

pub fn default_access_token_ttl() -> String {
    APPLICATION_DEFAULT_ACCESS_TOKEN_TTL.to_string()
}

pub fn default_refresh_idle_ttl() -> String {
    APPLICATION_DEFAULT_REFRESH_IDLE_TTL.to_string()
}

/// What every person who connects the application receives. The person does
/// not choose; `none` connects nobody and ends existing access at reload.
#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ApplicationConnectLevel {
    None,
    ReadOnly,
    ReadWrite,
}

impl ApplicationConnectLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::ReadOnly => "read_only",
            Self::ReadWrite => "read_write",
        }
    }
}

fn max_access_token_ttl_seconds(config: &BrokerConfig) -> u64 {
    config
        .broker_tokens
        .as_ref()
        .and_then(|tokens| tokens.max_self_issued_agent_invoke_ttl.as_deref())
        .and_then(parse_ttl_seconds)
        .unwrap_or(DEFAULT_MAX_SELF_ISSUED_AGENT_INVOKE_TTL_SECONDS)
}

/// Whether `value` may be registered as a redirect URI: absolute `https`
/// (plain `http` only for a loopback host), without fragment or credentials.
pub fn is_valid_application_redirect_uri(value: &str) -> bool {
    if value.is_empty()
        || value.len() > APPLICATION_REDIRECT_URI_MAX_BYTES
        || !value.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return false;
    }
    let Ok(url) = Url::parse(value) else {
        return false;
    };
    url.host().is_some()
        && url.fragment().is_none()
        && !value.contains('#')
        && url.username().is_empty()
        && url.password().is_none()
        && match url.scheme() {
            "https" => true,
            "http" => is_loopback_or_localhost(url.host()),
            _ => false,
        }
}

struct HttpAddress<'a> {
    url: Url,
    authority: &'a str,
    path_and_query: &'a str,
}

impl<'a> HttpAddress<'a> {
    fn parse(value: &'a str, max_bytes: usize) -> Option<Self> {
        if value.len() > max_bytes
            || !value.bytes().all(|byte| byte.is_ascii_graphic())
            || value.contains(['#', '\\'])
        {
            return None;
        }
        let (scheme, rest) = value.split_once("://")?;
        if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
            return None;
        }
        let (authority, path_and_query) =
            rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
        if authority.is_empty() || authority.contains('@') {
            return None;
        }
        let url = Url::parse(value).ok()?;
        url.host()?;
        Some(Self {
            url,
            authority,
            path_and_query,
        })
    }

    /// Compare the local host forms before URL normalization can collapse
    /// alternate spellings such as abbreviated IPv4 addresses.
    fn local_host(&self) -> Option<&'static str> {
        if self.url.scheme() != "http" {
            return None;
        }
        let host_end = if self.authority.starts_with('[') {
            self.authority.find(']')? + 1
        } else {
            self.authority.find(':').unwrap_or(self.authority.len())
        };
        let (host, port) = self.authority.split_at(host_end);
        if !port.is_empty()
            && !port.strip_prefix(':').is_some_and(|digits| {
                !digits.is_empty() && digits.bytes().all(|digit| digit.is_ascii_digit())
            })
        {
            return None;
        }
        ["127.0.0.1", "[::1]", "localhost"]
            .into_iter()
            .find(|candidate| candidate.eq_ignore_ascii_case(host))
    }
}

/// A local return address for an installed application.
pub fn is_application_local_redirect_uri(value: &str) -> bool {
    HttpAddress::parse(value, APPLICATION_REDIRECT_URI_MAX_BYTES)
        .is_some_and(|address| address.local_host().is_some())
}

fn is_valid_public_redirect_uri(value: &str) -> bool {
    HttpAddress::parse(value, APPLICATION_REDIRECT_URI_MAX_BYTES)
        .is_some_and(|address| address.url.scheme() == "https" || address.local_host().is_some())
}

fn accepts_redirect_uri(
    client_type: ApplicationClientType,
    registered: Option<&[String]>,
    requested: &str,
) -> bool {
    let Some(registered) = registered else {
        return client_type == ApplicationClientType::Public
            && is_application_local_redirect_uri(requested);
    };
    if client_type == ApplicationClientType::Confidential {
        return registered.iter().any(|uri| uri == requested);
    }
    let Some(request) = HttpAddress::parse(requested, APPLICATION_REDIRECT_URI_MAX_BYTES) else {
        return false;
    };
    if request.url.scheme() == "https" {
        return registered.iter().any(|uri| uri == requested);
    }
    let Some(host) = request.local_host() else {
        return false;
    };
    registered.iter().any(|uri| {
        HttpAddress::parse(uri, APPLICATION_REDIRECT_URI_MAX_BYTES).is_some_and(|address| {
            address.local_host() == Some(host) && address.path_and_query == request.path_and_query
        })
    })
}

fn is_dns_name(host: &str) -> bool {
    // A trailing dot would change the URL origin, so reject empty labels.
    host.len() <= 253
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

/// Whether an HTTPS client address is in normal form on a separate origin.
pub fn is_valid_application_client_id_url(config: &BrokerConfig, value: &str) -> bool {
    valid_client_id_url(value, &excluded_client_origins(config))
}

fn excluded_client_origins(config: &BrokerConfig) -> Vec<Origin> {
    [
        config.browser_auth.public_origin.as_deref(),
        config.mcp.public_url.as_deref(),
    ]
    .into_iter()
    .flatten()
    .filter_map(|value| Url::parse(value).ok().map(|url| url.origin()))
    .collect()
}

fn valid_client_id_url(value: &str, excluded_origins: &[Origin]) -> bool {
    let Some(address) = HttpAddress::parse(value, APPLICATION_CLIENT_ID_URL_MAX_BYTES) else {
        return false;
    };
    let url = address.url;
    if url.scheme() != "https"
        || url.as_str() != value
        || url.path() == "/"
        || !matches!(url.host(), Some(Host::Domain(host)) if is_dns_name(host))
    {
        return false;
    }
    !excluded_origins.contains(&url.origin())
}

fn valid_application_id_syntax(value: &str) -> bool {
    value.len() <= APPLICATION_ID_MAX_BYTES && is_safe_identifier(value) && !value.contains(':')
}

fn valid_unlisted_client_id(value: &str, excluded_origins: &[Origin]) -> bool {
    if value.starts_with("https://") {
        return valid_client_id_url(value, excluded_origins);
    }
    !crate::has_broker_secret_prefix(value)
        && !value.starts_with("aac_")
        && !value.starts_with("aar_")
        && valid_application_id_syntax(value)
}

fn validate_prerequisites(config: &BrokerConfig, label: &str, errors: &mut Vec<String>) {
    if config.identity.authority != "managed"
        || config.managed_store.is_none()
        || config.broker_tokens.is_none()
        || !config
            .identity
            .sources
            .iter()
            .any(|source| source.kind == "broker_tokens")
    {
        errors.push(format!(
            "{label} requires managed identity, managed_store, broker_tokens and a broker_tokens identity source"
        ));
    }
    if !config.browser_auth.enabled || config.browser_auth.public_origin.is_none() {
        errors.push(format!(
            "{label} requires browser_auth.enabled and browser_auth.public_origin"
        ));
    }
    if !config.management.enabled {
        errors.push(format!("{label} requires management.enabled"));
    }
}

pub(crate) fn validate(config: &BrokerConfig, errors: &mut Vec<String>) {
    if !config.applications.is_empty() {
        validate_prerequisites(config, "applications", errors);
    }
    validate_unlisted_applications(config, errors);
    let mut client_addresses = BTreeSet::new();
    for (id, application) in &config.applications {
        let label = format!("applications.{id}");
        if crate::has_broker_secret_prefix(id) {
            errors.push("applications: application IDs must not begin with aab_".to_string());
        } else if !valid_application_id_syntax(id) {
            errors.push(format!(
                "{label} has an invalid application ID; use at most {APPLICATION_ID_MAX_BYTES} safe identifier characters"
            ));
        }
        let name = application.display_name.as_str();
        if name.trim().is_empty()
            || name.trim() != name
            || name.len() > APPLICATION_DISPLAY_NAME_MAX_BYTES
            || name.chars().any(char::is_control)
        {
            errors.push(format!(
                "{label}.display_name must be 1 to {APPLICATION_DISPLAY_NAME_MAX_BYTES} bytes without control characters or surrounding whitespace"
            ));
        }
        match application.client_type {
            ApplicationClientType::Confidential => {
                if application
                    .client_secret_ref
                    .as_deref()
                    .is_none_or(|reference| reference.trim().is_empty())
                {
                    errors.push(format!("{label}.client_secret_ref is required"));
                }
                if application.client_id_url.is_some() {
                    errors.push(format!(
                        "{label}.client_id_url is only allowed for public clients"
                    ));
                }
            }
            ApplicationClientType::Public => {
                if application.client_secret_ref.is_some() {
                    errors.push(format!(
                        "{label}.client_secret_ref is not allowed for public clients"
                    ));
                }
                if application.access_key_types.is_some() {
                    errors.push(format!(
                        "{label}.access_key_types is not allowed for public clients"
                    ));
                }
                if let Some(address) = application.client_id_url.as_deref() {
                    if !is_valid_application_client_id_url(config, address) {
                        errors.push(format!("{label}.client_id_url must be a normalized HTTPS address with a DNS host and non-root path, without credentials or fragments, on an origin distinct from the portal and MCP origins"));
                    } else if !client_addresses.insert(address) {
                        errors.push(format!(
                            "{label}.client_id_url must be distinct across applications"
                        ));
                    }
                }
            }
        }
        validate_redirect_uris(application, &label, errors);
        validate_access_limits(
            config,
            &label,
            Some(&application.allowed_execution_contexts),
            application.allowed_services.as_deref(),
            Some(&application.access_token_ttl),
            Some(&application.refresh_idle_ttl),
            errors,
        );
        let mut seen = BTreeSet::new();
        if application.access_key_types().len() > crate::ACCESS_KEY_MAX_TYPES
            || application
                .access_key_types()
                .iter()
                .any(|id| !seen.insert(id) || !config.access_key_types.contains_key(id))
        {
            errors.push(format!(
                "{label}.access_key_types must list at most {} distinct configured access key types",
                crate::ACCESS_KEY_MAX_TYPES
            ));
        }
    }
}

fn validate_redirect_uris(application: &ApplicationConfig, label: &str, errors: &mut Vec<String>) {
    let Some(redirect_uris) = application.redirect_uris.as_ref() else {
        if application.client_type == ApplicationClientType::Confidential {
            errors.push(format!("{label}.redirect_uris is required"));
        }
        return;
    };
    if redirect_uris.is_empty() || redirect_uris.len() > APPLICATION_MAX_REDIRECT_URIS {
        errors.push(format!(
            "{label}.redirect_uris must list 1 to {APPLICATION_MAX_REDIRECT_URIS} URIs"
        ));
    }
    let mut seen = BTreeSet::new();
    for uri in redirect_uris {
        match application.client_type {
            ApplicationClientType::Confidential if !is_valid_application_redirect_uri(uri) => errors.push(format!(
                "{label}.redirect_uris entries must be absolute https URIs (http only for loopback hosts) without fragment or credentials"
            )),
            ApplicationClientType::Public if !is_valid_public_redirect_uri(uri) => errors.push(format!(
                "{label}.redirect_uris entries must be local http or absolute https URIs without fragment or credentials"
            )),
            _ => {}
        }
        if !seen.insert(uri) {
            errors.push(format!("{label}.redirect_uris must not repeat a URI"));
        }
    }
}

fn validate_unlisted_applications(config: &BrokerConfig, errors: &mut Vec<String>) {
    let application = &config.unlisted_applications;
    let label = "unlisted_applications";
    if application.enabled {
        validate_prerequisites(config, label, errors);
        if application.connect.is_none() {
            errors.push(format!("{label}.connect is required when enabled"));
        }
        if application.allowed_execution_contexts.is_none() {
            errors.push(format!(
                "{label}.allowed_execution_contexts is required when enabled"
            ));
        }
    }
    if application.connect == Some(ApplicationConnectLevel::None) {
        errors.push(format!("{label}.connect must be read_only or read_write"));
    }
    validate_access_limits(
        config,
        label,
        application.allowed_execution_contexts.as_deref(),
        application.allowed_services.as_deref(),
        application.access_token_ttl.as_deref().or(application
            .enabled
            .then_some(APPLICATION_DEFAULT_ACCESS_TOKEN_TTL)),
        application.refresh_idle_ttl.as_deref().or(application
            .enabled
            .then_some(APPLICATION_DEFAULT_REFRESH_IDLE_TTL)),
        errors,
    );
}

fn validate_access_limits(
    config: &BrokerConfig,
    label: &str,
    allowed_execution_contexts: Option<&[String]>,
    allowed_services: Option<&[String]>,
    access_token_ttl: Option<&str>,
    refresh_idle_ttl: Option<&str>,
    errors: &mut Vec<String>,
) {
    if let Some(contexts) = allowed_execution_contexts {
        if contexts.is_empty() {
            errors.push(format!(
                "{label}.allowed_execution_contexts must not be empty"
            ));
        }
        let mut seen = BTreeSet::new();
        for context in contexts {
            if !is_valid_execution_context_value(context)
                || !seen.insert(context)
                || !config
                    .execution_context
                    .as_ref()
                    .map_or(context == DEFAULT_EXECUTION_CONTEXT, |configured| {
                        configured.allowed_values.contains(context)
                    })
            {
                errors.push(format!(
                    "{label} has an invalid, duplicate, or unconfigured execution context"
                ));
            }
        }
    }
    if let Some(services) = allowed_services {
        let mut seen = BTreeSet::new();
        if services.is_empty()
            || services
                .iter()
                .any(|service| !is_service_name(service) || !seen.insert(service))
        {
            errors.push(format!(
                "{label}.allowed_services must list distinct service names when set"
            ));
        }
    }
    if let Some(ttl) = access_token_ttl {
        match parse_ttl_seconds(ttl) {
            Some(seconds) if seconds <= max_access_token_ttl_seconds(config) => {}
            Some(_) => errors.push(format!(
                "{label}.access_token_ttl must not exceed broker_tokens.max_self_issued_agent_invoke_ttl"
            )),
            None => errors.push(format!(
                "{label}.access_token_ttl must be a duration such as 30m, 8h, or 1d"
            )),
        }
    }
    if refresh_idle_ttl.is_some_and(|ttl| {
        parse_ttl_seconds(ttl).is_none_or(|seconds| seconds > 3650 * 24 * 60 * 60)
    }) {
        errors.push(format!(
            "{label}.refresh_idle_ttl must be a duration of at most 3650d, such as 90d"
        ));
    }
}

/// What a connected person's tokens receive from the application's current
/// registration. Built only for an application whose level is not `none`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationAccessTerms {
    pub application_id: String,
    /// The application's level is `read_only`.
    pub read_only: bool,
    pub allowed_execution_contexts: Vec<String>,
    pub allowed_services: Option<Vec<String>>,
    pub access_key_types: Vec<String>,
    pub access_token_ttl_seconds: u64,
    pub refresh_idle_ttl_seconds: u64,
}

/// One application's current registration as the store checks it: where it
/// may be returned to and what it may mint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationRegistration {
    pub application_id: String,
    pub client_type: ApplicationClientType,
    /// A listed client address or the exact ID of an unlisted client.
    pub client_id: Option<String>,
    pub redirect_uris: Option<Vec<String>>,
    /// `None` while the application's level is `none`.
    pub terms: Option<ApplicationAccessTerms>,
}

impl ApplicationRegistration {
    pub fn client_id(&self) -> &str {
        self.client_id.as_deref().unwrap_or(&self.application_id)
    }

    pub fn accepts_redirect_uri(&self, redirect_uri: &str) -> bool {
        accepts_redirect_uri(
            self.client_type,
            self.redirect_uris.as_deref(),
            redirect_uri,
        )
    }
}

/// One loaded application: its registration and client secret.
#[derive(Clone)]
pub struct RegisteredApplication {
    id: String,
    config: ApplicationConfig,
    secret: Option<Arc<str>>,
    access_token_ttl_seconds: u64,
    refresh_idle_ttl_seconds: u64,
}

impl std::fmt::Debug for RegisteredApplication {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegisteredApplication")
            .field("id", &self.id)
            .field("secret", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl RegisteredApplication {
    fn load(
        id: &str,
        config: ApplicationConfig,
        secret: Option<Arc<str>>,
    ) -> Result<Self, HostConfigError> {
        let ttl = |value: &str| {
            parse_ttl_seconds(value).ok_or_else(|| {
                HostConfigError::invalid(format!("application {id} has an invalid duration"))
            })
        };
        Ok(Self {
            id: id.to_string(),
            access_token_ttl_seconds: ttl(&config.access_token_ttl)?,
            refresh_idle_ttl_seconds: ttl(&config.refresh_idle_ttl)?,
            config,
            secret,
        })
    }

    fn unlisted(config: &UnlistedApplicationsConfig) -> Result<Self, HostConfigError> {
        let disabled = UnlistedApplicationsConfig::default();
        let config = if config.enabled { config } else { &disabled };
        Self::load(
            UNLISTED_APPLICATION_ID,
            ApplicationConfig {
                display_name: "Unlisted applications".into(),
                client_type: ApplicationClientType::Public,
                client_id_url: None,
                client_secret_ref: None,
                redirect_uris: None,
                connect: config.connect.unwrap_or(ApplicationConnectLevel::None),
                allowed_execution_contexts: config
                    .allowed_execution_contexts
                    .clone()
                    .unwrap_or_default(),
                allowed_services: config.allowed_services.clone(),
                access_key_types: None,
                access_token_ttl: config
                    .access_token_ttl
                    .clone()
                    .unwrap_or_else(default_access_token_ttl),
                refresh_idle_ttl: config
                    .refresh_idle_ttl
                    .clone()
                    .unwrap_or_else(default_refresh_idle_ttl),
                mcp: config.mcp.clone(),
            },
            None,
        )
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn display_name(&self) -> &str {
        &self.config.display_name
    }

    pub fn connect(&self) -> ApplicationConnectLevel {
        self.config.connect
    }

    pub fn client_type(&self) -> ApplicationClientType {
        self.config.client_type
    }

    pub fn is_unlisted(&self) -> bool {
        self.id == UNLISTED_APPLICATION_ID
    }

    pub fn client_id_url(&self) -> Option<&str> {
        self.config.client_id_url.as_deref()
    }

    pub fn access_key_types(&self) -> &[String] {
        self.config.access_key_types()
    }

    pub fn accepts_redirect_uri(&self, redirect_uri: &str) -> bool {
        accepts_redirect_uri(
            self.client_type(),
            self.config.redirect_uris.as_deref(),
            redirect_uri,
        )
    }

    pub fn access_token_ttl_seconds(&self) -> u64 {
        self.access_token_ttl_seconds
    }

    /// What the store checks pending requests, codes and tokens against.
    pub fn registration(&self) -> ApplicationRegistration {
        ApplicationRegistration {
            application_id: self.id.clone(),
            client_type: self.client_type(),
            client_id: self.config.client_id_url.clone(),
            redirect_uris: self.config.redirect_uris.clone(),
            terms: self.terms(),
        }
    }

    /// Binds the shared application's registration to a client ID that the
    /// registry has resolved to this application.
    pub fn registration_for_client(&self, client_id: &str) -> ApplicationRegistration {
        let mut registration = self.registration();
        if self.is_unlisted() {
            registration.client_id = Some(client_id.to_string());
        }
        registration
    }

    /// The terms of this registration, or `None` while its level is `none`.
    pub fn terms(&self) -> Option<ApplicationAccessTerms> {
        (self.config.connect != ApplicationConnectLevel::None).then(|| ApplicationAccessTerms {
            application_id: self.id.clone(),
            read_only: self.config.connect == ApplicationConnectLevel::ReadOnly,
            allowed_execution_contexts: self.config.allowed_execution_contexts.clone(),
            allowed_services: self.config.allowed_services.clone(),
            access_key_types: self.access_key_types().to_vec(),
            access_token_ttl_seconds: self.access_token_ttl_seconds,
            refresh_idle_ttl_seconds: self.refresh_idle_ttl_seconds,
        })
    }
}

/// The applications of one runtime generation.
#[derive(Debug, Clone)]
pub struct RegisteredApplications {
    applications: BTreeMap<String, RegisteredApplication>,
    client_addresses: BTreeMap<String, String>,
    unlisted: RegisteredApplication,
    excluded_client_origins: Vec<Origin>,
}

impl Default for RegisteredApplications {
    fn default() -> Self {
        Self {
            applications: BTreeMap::new(),
            client_addresses: BTreeMap::new(),
            unlisted: RegisteredApplication::unlisted(&UnlistedApplicationsConfig::default())
                .expect("valid built-in application durations"),
            excluded_client_origins: Vec::new(),
        }
    }
}

impl RegisteredApplications {
    /// Loads every client secret. A secret has 16 to 1024 visible ASCII
    /// bytes, is distinct from every other application's and from
    /// `other_secrets` (the trusted caller credentials), and stays out of the
    /// managed-token namespace.
    pub fn load(config: &BrokerConfig, other_secrets: &[&str]) -> Result<Self, HostConfigError> {
        let mut applications = BTreeMap::<String, RegisteredApplication>::new();
        let mut client_addresses = BTreeMap::new();
        for (id, application) in &config.applications {
            let secret = if application.client_type == ApplicationClientType::Confidential {
                let label = format!("applications.{id}.client_secret_ref");
                let reference = application
                    .client_secret_ref
                    .as_deref()
                    .ok_or_else(|| HostConfigError::invalid(format!("{label} is required")))?;
                let secret = load_secret_ref_value(&label, reference)?;
                if secret.len() < APPLICATION_SECRET_MIN_BYTES
                    || secret.len() > APPLICATION_SECRET_MAX_BYTES
                    || !secret.bytes().all(|byte| byte.is_ascii_graphic())
                {
                    return Err(HostConfigError::invalid(format!(
                        "application {id} client secret must contain {APPLICATION_SECRET_MIN_BYTES} to {APPLICATION_SECRET_MAX_BYTES} visible ASCII bytes"
                    )));
                }
                if secret.starts_with("aab_") {
                    return Err(HostConfigError::invalid(format!(
                        "application {id} client secret uses the reserved managed-token namespace"
                    )));
                }
                let equals = |other: &str| bool::from(secret.as_bytes().ct_eq(other.as_bytes()));
                if applications
                    .values()
                    .filter_map(|other| other.secret.as_deref())
                    .any(equals)
                    || other_secrets.iter().any(|other| equals(other))
                {
                    return Err(HostConfigError::invalid(
                        "application client secrets must be distinct from each other and from trusted caller credentials",
                    ));
                }
                Some(Arc::from(secret))
            } else {
                None
            };
            if let Some(address) = &application.client_id_url
                && client_addresses
                    .insert(address.clone(), id.clone())
                    .is_some()
            {
                return Err(HostConfigError::invalid(format!(
                    "applications.{id}.client_id_url must be distinct across applications"
                )));
            }
            applications.insert(
                id.clone(),
                RegisteredApplication::load(id, application.clone(), secret)?,
            );
        }
        Ok(Self {
            applications,
            client_addresses,
            unlisted: RegisteredApplication::unlisted(&config.unlisted_applications)?,
            excluded_client_origins: excluded_client_origins(config),
        })
    }

    fn unlisted_enabled(&self) -> bool {
        self.unlisted.connect() != ApplicationConnectLevel::None
    }

    /// Whether there are no registrations and the shared application is disabled.
    pub fn is_empty(&self) -> bool {
        self.applications.is_empty() && !self.unlisted_enabled()
    }

    pub fn get(&self, id: &str) -> Option<&RegisteredApplication> {
        if id == UNLISTED_APPLICATION_ID {
            return Some(&self.unlisted);
        }
        self.applications.get(id)
    }

    pub(crate) fn refresh_idle_ttls(&self) -> BTreeMap<String, u64> {
        self.applications
            .values()
            .chain(self.unlisted_enabled().then_some(&self.unlisted))
            .map(|application| (application.id.clone(), application.refresh_idle_ttl_seconds))
            .collect()
    }

    /// Resolves the exact OAuth client ID. Registrations reserve both their
    /// ID and their client address, even when they do not accept a sign-in.
    pub fn resolve_client_id(&self, client_id: &str) -> Option<&RegisteredApplication> {
        if let Some(application_id) = self.client_addresses.get(client_id) {
            return self.applications.get(application_id);
        }
        if let Some(application) = self.applications.get(client_id) {
            return application.client_id_url().is_none().then_some(application);
        }
        (self.unlisted_enabled() && self.unlisted_client_id_remains_unlisted(client_id))
            .then_some(&self.unlisted)
    }

    pub fn is_listed_client_id(&self, client_id: &str) -> bool {
        self.applications.contains_key(client_id) || self.client_addresses.contains_key(client_id)
    }

    /// Whether an unlisted client ID still belongs to the shared
    /// application, even while connecting through it is switched off.
    pub fn unlisted_client_id_remains_unlisted(&self, client_id: &str) -> bool {
        !self.is_listed_client_id(client_id)
            && valid_unlisted_client_id(client_id, &self.excluded_client_origins)
    }

    /// The current registration of `id`, including the shared application's
    /// display and connecting state when it is switched off.
    pub fn registration(&self, id: &str) -> Option<ApplicationRegistration> {
        self.get(id).map(RegisteredApplication::registration)
    }

    pub fn mcp_defaults(&self, id: &str) -> Option<&ApplicationMcpConfig> {
        self.get(id)?.config.mcp.as_ref()
    }

    /// Whether a request could use an application's HTTP MCP defaults.
    pub fn has_mcp_defaults(&self) -> bool {
        self.unlisted.config.mcp.is_some()
            || self
                .applications
                .values()
                .any(|app| app.config.mcp.is_some())
    }

    /// The application `client_id` names when `client_secret` is its secret.
    /// Every confidential registration is compared, so timing does not
    /// reveal which IDs exist.
    pub fn authenticate(
        &self,
        client_id: &str,
        client_secret: &str,
    ) -> Option<&RegisteredApplication> {
        let mut matched = None;
        for application in self.applications.values() {
            let Some(secret) = application.secret.as_deref() else {
                continue;
            };
            let secret_matches = bool::from(client_secret.as_bytes().ct_eq(secret.as_bytes()));
            if secret_matches && application.id == client_id {
                matched = Some(application);
            }
        }
        matched
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_uris_require_https_or_loopback_http_without_fragment_or_credentials() {
        for accepted in [
            "https://runner.example.test/auth/broker/callback",
            "https://runner.example.test:8443/callback?tenant=a",
            "http://localhost:3000/callback",
            "http://127.0.0.1/callback",
            "http://[::1]:8080/callback",
        ] {
            assert!(is_valid_application_redirect_uri(accepted), "{accepted}");
        }
        for refused in [
            "",
            "/callback",
            "http://runner.example.test/callback",
            "https://runner.example.test/callback#fragment",
            "https://runner.example.test/callback#",
            "https://user:secret@runner.example.test/callback",
            "https://user@runner.example.test/callback",
            "custom://callback",
            "https://runner.example.test/call back",
        ] {
            assert!(!is_valid_application_redirect_uri(refused), "{refused}");
        }
    }

    #[test]
    fn installed_local_redirects_ignore_only_the_port() {
        for host in ["127.0.0.1", "[::1]", "localhost"] {
            let registered = [format!("http://{host}:3100/callback?flow=one")];
            let accepts = |requested: &str| {
                accepts_redirect_uri(ApplicationClientType::Public, Some(&registered), requested)
            };
            for port in ["", ":80", ":4200", ":65535"] {
                assert!(accepts(&format!("http://{host}{port}/callback?flow=one")));
            }
            assert!(!accepts(&format!("http://{host}:/callback?flow=one")));
            assert!(!accepts(&format!("http://{host}:4200/other?flow=one")));
            assert!(!accepts(&format!(
                "http://{host}:4200/a/../callback?flow=one"
            )));
            assert!(!accepts(&format!("http://{host}:4200/callback?flow=two")));
            for other in ["127.0.0.1", "[::1]", "localhost"] {
                if other != host {
                    assert!(!accepts(&format!("http://{other}:4200/callback?flow=one")));
                }
            }
        }
        for malformed in [
            "http://127.1/callback",
            "http://127.0.0.2/callback",
            "http://[0:0:0:0:0:0:0:1]/callback",
            "http://localhost./callback",
            "http://editor.example/callback",
            "custom://localhost/callback",
            "http://localhost/callback#",
            "http://@localhost/callback",
            "http://localhost:65536/callback",
        ] {
            assert!(!is_application_local_redirect_uri(malformed), "{malformed}");
        }
    }

    #[test]
    fn installed_https_and_confidential_redirects_match_exactly() {
        let address = "https://editor.example/callback?flow=one";
        let registered = [address.to_string()];
        let accepts = |requested: &str| {
            accepts_redirect_uri(ApplicationClientType::Public, Some(&registered), requested)
        };
        assert!(accepts(address));
        for different in [
            "http://editor.example/callback?flow=one",
            "https://EDITOR.example/callback?flow=one",
            "https://editor.example:443/callback?flow=one",
            "https://editor.example/callback/",
            "https://editor.example/callback?flow=two",
            "https://editor.example/callback?flow=one#",
        ] {
            assert!(!accepts(different), "{different}");
        }
        assert!(!accepts_redirect_uri(
            ApplicationClientType::Confidential,
            Some(&["http://localhost:3100/callback".into()]),
            "http://localhost:4200/callback",
        ));
    }
}

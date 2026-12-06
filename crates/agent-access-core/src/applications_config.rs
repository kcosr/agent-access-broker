//! `[applications.<id>]`: operator-approved client applications that obtain
//! short-lived agent tokens for a person who approved them in the portal.
use crate::{
    BrokerConfig, DEFAULT_EXECUTION_CONTEXT, DEFAULT_MAX_SELF_ISSUED_AGENT_INVOKE_TTL_SECONDS,
    HostConfigError, is_safe_identifier, is_valid_execution_context_value, load_secret_ref_value,
    parse_ttl_seconds,
};
use agent_access_provider::{is_loopback_or_localhost, is_service_name};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use subtle::ConstantTimeEq;
use url::{Host, Url};

/// `[applications]`, keyed by application ID.
pub type ApplicationsConfig = BTreeMap<String, ApplicationConfig>;

pub const APPLICATION_ID_MAX_BYTES: usize = 64;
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

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplicationConfig {
    pub display_name: String,
    #[serde(default)]
    pub client_type: ApplicationClientType,
    pub client_id_url: Option<String>,
    pub client_secret_ref: Option<String>,
    pub redirect_uris: Vec<String>,
    pub connect: ApplicationConnectLevel,
    pub allowed_execution_contexts: Vec<String>,
    pub allowed_services: Option<Vec<String>>,
    /// Types assigned to application keys from the current registration.
    pub access_key_types: Option<Vec<String>>,
    #[serde(default = "default_access_token_ttl")]
    pub access_token_ttl: String,
    #[serde(default = "default_refresh_idle_ttl")]
    pub refresh_idle_ttl: String,
}

impl ApplicationConfig {
    fn access_key_types(&self) -> &[String] {
        self.access_key_types.as_deref().unwrap_or_default()
    }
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
    "8h".to_string()
}

pub fn default_refresh_idle_ttl() -> String {
    "90d".to_string()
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
    registered: &[String],
    requested: &str,
) -> bool {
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
    let origin = url.origin();
    ![
        config.browser_auth.public_origin.as_deref(),
        config.mcp.public_url.as_deref(),
    ]
    .into_iter()
    .flatten()
    .filter_map(|value| Url::parse(value).ok())
    .any(|url| url.origin() == origin)
}

pub(crate) fn validate(config: &BrokerConfig, errors: &mut Vec<String>) {
    if config.applications.is_empty() {
        return;
    }
    if config.identity.authority != "managed"
        || config.managed_store.is_none()
        || config.broker_tokens.is_none()
        || !config
            .identity
            .sources
            .iter()
            .any(|source| source.kind == "broker_tokens")
    {
        errors.push(
            "applications requires managed identity, managed_store, broker_tokens and a broker_tokens identity source"
                .to_string(),
        );
    }
    if !config.browser_auth.enabled || config.browser_auth.public_origin.is_none() {
        errors.push(
            "applications requires browser_auth.enabled and browser_auth.public_origin".to_string(),
        );
    }
    if !config.management.enabled {
        errors.push("applications requires management.enabled".to_string());
    }
    let max_ttl = max_access_token_ttl_seconds(config);
    let mut client_addresses = BTreeSet::new();
    for (id, application) in &config.applications {
        let label = format!("applications.{id}");
        if crate::has_broker_secret_prefix(id) {
            errors.push("applications: application IDs must not begin with aab_".to_string());
        } else if !is_safe_identifier(id) || id.len() > APPLICATION_ID_MAX_BYTES || id.contains(':')
        {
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
        if application.redirect_uris.is_empty()
            || application.redirect_uris.len() > APPLICATION_MAX_REDIRECT_URIS
        {
            errors.push(format!(
                "{label}.redirect_uris must list 1 to {APPLICATION_MAX_REDIRECT_URIS} URIs"
            ));
        }
        let mut seen = BTreeSet::new();
        for uri in &application.redirect_uris {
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
        if application.allowed_execution_contexts.is_empty() {
            errors.push(format!(
                "{label}.allowed_execution_contexts must not be empty"
            ));
        }
        let mut seen = BTreeSet::new();
        for context in &application.allowed_execution_contexts {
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
        if let Some(services) = &application.allowed_services {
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
        match parse_ttl_seconds(&application.access_token_ttl) {
            Some(seconds) if seconds <= max_ttl => {}
            Some(_) => errors.push(format!(
                "{label}.access_token_ttl must not exceed broker_tokens.max_self_issued_agent_invoke_ttl"
            )),
            None => errors.push(format!(
                "{label}.access_token_ttl must be a duration such as 30m, 8h, or 1d"
            )),
        }
        if parse_ttl_seconds(&application.refresh_idle_ttl)
            .is_none_or(|seconds| seconds > 3650 * 24 * 60 * 60)
        {
            errors.push(format!(
                "{label}.refresh_idle_ttl must be a duration of at most 3650d, such as 90d"
            ));
        }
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
    pub client_id_url: Option<String>,
    pub redirect_uris: Vec<String>,
    /// `None` while the application's level is `none`.
    pub terms: Option<ApplicationAccessTerms>,
}

impl ApplicationRegistration {
    pub fn client_id(&self) -> &str {
        self.client_id_url
            .as_deref()
            .unwrap_or(&self.application_id)
    }

    pub fn accepts_redirect_uri(&self, redirect_uri: &str) -> bool {
        accepts_redirect_uri(self.client_type, &self.redirect_uris, redirect_uri)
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

    pub fn client_id_url(&self) -> Option<&str> {
        self.config.client_id_url.as_deref()
    }

    pub fn access_key_types(&self) -> &[String] {
        self.config.access_key_types()
    }

    pub fn accepts_redirect_uri(&self, redirect_uri: &str) -> bool {
        accepts_redirect_uri(self.client_type(), &self.config.redirect_uris, redirect_uri)
    }

    pub fn access_token_ttl_seconds(&self) -> u64 {
        self.access_token_ttl_seconds
    }

    /// What the store checks pending requests, codes and tokens against.
    pub fn registration(&self) -> ApplicationRegistration {
        ApplicationRegistration {
            application_id: self.id.clone(),
            client_type: self.client_type(),
            client_id_url: self.config.client_id_url.clone(),
            redirect_uris: self.config.redirect_uris.clone(),
            terms: self.terms(),
        }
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
#[derive(Debug, Clone, Default)]
pub struct RegisteredApplications {
    applications: BTreeMap<String, RegisteredApplication>,
    client_addresses: BTreeMap<String, String>,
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
            let ttl = |value: &str| {
                parse_ttl_seconds(value).ok_or_else(|| {
                    HostConfigError::invalid(format!("application {id} has an invalid duration"))
                })
            };
            applications.insert(
                id.clone(),
                RegisteredApplication {
                    id: id.clone(),
                    access_token_ttl_seconds: ttl(&application.access_token_ttl)?,
                    refresh_idle_ttl_seconds: ttl(&application.refresh_idle_ttl)?,
                    config: application.clone(),
                    secret,
                },
            );
        }
        Ok(Self {
            applications,
            client_addresses,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.applications.is_empty()
    }

    pub fn get(&self, id: &str) -> Option<&RegisteredApplication> {
        self.applications.get(id)
    }

    pub(crate) fn refresh_idle_ttls(&self) -> BTreeMap<String, u64> {
        self.applications
            .iter()
            .map(|(id, application)| (id.clone(), application.refresh_idle_ttl_seconds))
            .collect()
    }

    /// Resolves the exact OAuth client ID of a listed application. A
    /// registration with a client address is identified only by that address.
    pub fn resolve_client_id(&self, client_id: &str) -> Option<&RegisteredApplication> {
        if client_id.starts_with("https://") {
            return self.get(self.client_addresses.get(client_id)?);
        }
        self.get(client_id)
            .filter(|application| application.client_id_url().is_none())
    }

    /// The current registration of `id`, or `None` when it is not registered.
    pub fn registration(&self, id: &str) -> Option<ApplicationRegistration> {
        self.get(id).map(RegisteredApplication::registration)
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
                accepts_redirect_uri(ApplicationClientType::Public, &registered, requested)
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
            accepts_redirect_uri(ApplicationClientType::Public, &registered, requested)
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
            &["http://localhost:3100/callback".into()],
            "http://localhost:4200/callback",
        ));
    }
}

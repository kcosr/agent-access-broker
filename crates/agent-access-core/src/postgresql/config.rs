//! Connection settings for a single PostgreSQL endpoint. The driver reads the
//! files at connection time so that rotating them needs no configuration change.

use std::{fmt, net::IpAddr, path::PathBuf, time::Duration};

use serde::Deserialize;

use crate::ConfigError;

/// Optional readiness feedback on a protected backend path. The serving
/// proxy must strip this header from every incoming client request.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RouteCheckConfig {
    pub proxy_peers: Vec<IpAddr>,
}

impl RouteCheckConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        let mut seen = std::collections::BTreeSet::new();
        if self.proxy_peers.is_empty()
            || self.proxy_peers.iter().any(|peer| {
                let ip = peer.to_canonical();
                ip.is_unspecified()
                    || ip.is_multicast()
                    || ip == std::net::Ipv4Addr::BROADCAST
                    || !seen.insert(ip)
            })
        {
            return Err(ConfigError::Invalid { errors: vec![
                "deployment.route_check.proxy_peers requires distinct unicast proxy IP addresses".into(),
            ] });
        }
        Ok(())
    }

    /// Only call on the public readiness GET with the socket address.
    /// Forwarded client headers and ordinary probe traffic are irrelevant.
    pub fn accepts(&self, peer: IpAddr, headers: &http::HeaderMap) -> bool {
        let mut values = headers.get_all("x-broker-route-check").iter();
        values
            .next()
            .is_some_and(|value| value.as_bytes() == b"confirmed")
            && values.next().is_none()
            && self
                .proxy_peers
                .iter()
                .any(|ip| ip.to_canonical() == peer.to_canonical())
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum PostgresqlTls {
    #[default]
    Verify,
    On,
    Off,
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PostgresqlConfig {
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
    /// Local cadence for checking the request snapshot revision on active
    /// and standby instances. Compare the effective duration on reload.
    #[serde(
        default = "default_request_snapshot_poll_interval",
        deserialize_with = "deserialize_interval"
    )]
    pub request_snapshot_poll_interval: Duration,
    #[serde(
        default = "default_request_snapshot_refresh_interval",
        deserialize_with = "deserialize_interval"
    )]
    pub request_snapshot_refresh_interval: Duration,
    #[serde(
        default = "default_request_snapshot_max_age",
        deserialize_with = "deserialize_interval"
    )]
    pub request_snapshot_max_age: Duration,
    /// Omit for observation only on the sole serving owner.
    #[serde(default, deserialize_with = "deserialize_policy_age")]
    pub policy_max_age: Option<Duration>,
    /// Maximum number of concurrent PostgreSQL connections in this instance's
    /// ordinary data pool. Dedicated control, preload, export, integrity, and
    /// route-offer lanes remain isolated at one connection each.
    #[serde(default = "default_max_data_connections")]
    pub max_data_connections: u16,
    #[cfg(any(test, feature = "test-support"))]
    #[serde(skip)]
    pub fixture: Option<super::test_support::ManagedFixture>,
}

impl fmt::Debug for PostgresqlConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PostgresqlConfig")
            .field("tls", &self.tls)
            .finish_non_exhaustive()
    }
}

const fn default_port() -> u16 {
    5432
}

pub(super) const fn default_request_snapshot_poll_interval() -> Duration {
    Duration::from_secs(5)
}

pub(super) const fn default_request_snapshot_refresh_interval() -> Duration {
    Duration::from_secs(240)
}

pub(super) const fn default_request_snapshot_max_age() -> Duration {
    Duration::from_secs(300)
}

pub(super) const fn default_max_data_connections() -> u16 {
    8
}

pub(super) const MIN_DATA_CONNECTIONS: u16 = 1;
pub(super) const MAX_DATA_CONNECTIONS: u16 = 64;

const MAX_DATA_CONNECTIONS_ERROR: &str = "postgresql.max_data_connections must be between 1 and 64";

// Both the scheduler and status JSON use milliseconds. Keep that conversion
// exact with a stable limit independent of the host's current clock.
fn valid_interval(interval: Duration) -> bool {
    !interval.is_zero() && interval.subsec_nanos() == 0 && interval.as_millis() < (1 << 53)
}

fn deserialize_interval<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Duration, D::Error> {
    let value = String::deserialize(deserializer)?;
    crate::parse_ttl_seconds(&value)
        .map(Duration::from_secs)
        .filter(|interval| valid_interval(*interval))
        .ok_or_else(|| {
            serde::de::Error::custom(
                "expected a positive, representable whole-second duration using s, m, h or d",
            )
        })
}

fn deserialize_policy_age<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Duration>, D::Error> {
    deserialize_interval(deserializer).map(Some)
}

fn valid_host(host: &str) -> bool {
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }
    let host = host.strip_suffix('.').unwrap_or(host);
    host.len() <= 253
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

impl PostgresqlConfig {
    /// Offline shape validation. No DNS, database connection, or file access.
    pub fn validate(&self, production: bool) -> Result<(), ConfigError> {
        let mut errors = Vec::new();
        if !valid_host(&self.host) {
            errors.push("postgresql.host must be one DNS hostname or IP address".into());
        }
        if self.port == 0 {
            errors.push("postgresql.port must be between 1 and 65535".into());
        }
        for (field, value) in [
            (
                "request_snapshot_poll_interval",
                Some(self.request_snapshot_poll_interval),
            ),
            (
                "request_snapshot_refresh_interval",
                Some(self.request_snapshot_refresh_interval),
            ),
            (
                "request_snapshot_max_age",
                Some(self.request_snapshot_max_age),
            ),
            ("policy_max_age", self.policy_max_age),
        ] {
            if value.is_some_and(|interval| !valid_interval(interval)) {
                errors.push(format!(
                    "postgresql.{field} must be a positive, representable whole-second duration"
                ));
            }
        }
        if self.request_snapshot_refresh_interval >= self.request_snapshot_max_age {
            errors.push("postgresql.request_snapshot_refresh_interval must be shorter than request_snapshot_max_age".into());
        }
        if let Some(age) = self.policy_max_age
            && age / 2 < self.request_snapshot_poll_interval
        {
            errors.push(
                "postgresql.policy_max_age must be at least twice request_snapshot_poll_interval"
                    .into(),
            );
        }
        if !(MIN_DATA_CONNECTIONS..=MAX_DATA_CONNECTIONS).contains(&self.max_data_connections) {
            errors.push(MAX_DATA_CONNECTIONS_ERROR.into());
        }
        for (field, value) in [("database", &self.database), ("user", &self.user)] {
            if value.trim().is_empty() || value.contains(char::is_control) {
                errors.push(format!(
                    "postgresql.{field} must be a nonempty name without control characters"
                ));
            }
        }
        if production && self.tls != PostgresqlTls::Verify {
            errors.push("postgresql.tls must be verify in production".into());
        }
        if self.ca_file.is_some() && self.tls != PostgresqlTls::Verify {
            errors.push("postgresql.ca_file requires tls = \"verify\"".into());
        }
        match (&self.client_cert_file, &self.client_key_file) {
            (None, None) => {}
            (Some(_), Some(_)) if self.tls != PostgresqlTls::Off => {}
            (Some(_), Some(_)) => {
                errors.push("postgresql.client_cert_file and client_key_file require TLS".into())
            }
            _ => errors.push(
                "postgresql.client_cert_file and client_key_file must be specified together".into(),
            ),
        }
        for (field, path) in [
            ("ca_file", &self.ca_file),
            ("client_cert_file", &self.client_cert_file),
            ("client_key_file", &self.client_key_file),
            ("password_file", &self.password_file),
        ] {
            if let Some(path) = path
                && (path.as_os_str().is_empty() || path.as_os_str().as_encoded_bytes().contains(&0))
            {
                errors.push(format!(
                    "postgresql.{field} must be a nonempty path without NUL"
                ));
            }
        }
        crate::finish_validation(errors)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "host='db.example.test'\ndatabase='managed'\nuser='service'\n";
    const PAIR: &str = "client_cert_file='client.pem'\nclient_key_file='client-key.pem'\n";

    #[test]
    fn route_confirmation_requires_one_exact_marker_and_a_trusted_socket_peer() {
        let check: RouteCheckConfig = toml::from_str("proxy_peers=['192.0.2.8']").unwrap();
        check.validate().unwrap();
        let mut headers = http::HeaderMap::new();
        let peer = "192.0.2.8".parse().unwrap();
        assert!(!check.accepts(peer, &headers));
        headers.insert("x-forwarded-for", "192.0.2.8".parse().unwrap());
        headers.insert("x-broker-route-check", "Confirmed".parse().unwrap());
        assert!(!check.accepts(peer, &headers));
        headers.insert("x-broker-route-check", "confirmed".parse().unwrap());
        assert!(!check.accepts("192.0.2.7".parse().unwrap(), &headers));
        assert!(check.accepts(peer, &headers));
        headers.append("x-broker-route-check", "confirmed".parse().unwrap());
        assert!(!check.accepts(peer, &headers));
        for peers in [
            "[]",
            "['0.0.0.0']",
            "['::']",
            "['224.0.0.1']",
            "['192.0.2.8','::ffff:192.0.2.8']",
        ] {
            let config: RouteCheckConfig = toml::from_str(&format!("proxy_peers={peers}")).unwrap();
            assert!(config.validate().is_err());
        }
        assert!(toml::from_str::<RouteCheckConfig>("proxy_peers=['192.0.2.0/24']").is_err());
    }

    fn config(extra: &str) -> PostgresqlConfig {
        toml::from_str(&format!("{BASE}{extra}")).unwrap()
    }

    #[test]
    fn request_snapshot_poll_interval_uses_effective_seconds() {
        let setting = |value: &str| config(&format!("request_snapshot_poll_interval='{value}'"));
        assert_eq!(config(""), setting("5s"));
        assert_eq!(setting("60s"), setting("1m"));
        assert_ne!(setting("1s"), setting("5s"));
        setting("9007199254740s").validate(true).unwrap();
        for (value, seconds) in [("1s", 1), ("5s", 5), ("59s", 59), ("60s", 60), ("1m", 60)] {
            let cfg = setting(value);
            cfg.validate(true).unwrap();
            assert_eq!(
                cfg.request_snapshot_poll_interval,
                Duration::from_secs(seconds)
            );
        }
    }

    #[test]
    fn request_snapshot_poll_interval_rejects_non_durations_and_out_of_range_values() {
        for value in [
            "5",
            "5.0",
            "true",
            "''",
            "'5'",
            "'0s'",
            "'-1s'",
            "'+1s'",
            "'1.5s'",
            "'1000ms'",
            "'1 s'",
            "'1S'",
            "'1s1s'",
            "'9007199254741s'",
            "'18446744073709551615s'",
            "'18446744073709551615d'",
        ] {
            let raw = format!("{BASE}request_snapshot_poll_interval={value}");
            let error = toml::from_str::<PostgresqlConfig>(&raw).unwrap_err();
            assert!(
                error.to_string().contains("request_snapshot_poll_interval"),
                "{value}"
            );
        }
        let mut cfg = config("");
        for interval in [Duration::ZERO, Duration::from_millis(1500), Duration::MAX] {
            cfg.request_snapshot_poll_interval = interval;
            assert!(cfg.validate(false).is_err());
        }
    }

    #[test]
    fn snapshot_timings_validate_pairs_after_defaults() {
        assert_eq!(
            config(""),
            config("request_snapshot_refresh_interval='4m'\nrequest_snapshot_max_age='300s'")
        );
        assert_eq!(config("").policy_max_age, None);
        let slow = config(
            "request_snapshot_poll_interval='20m'\nrequest_snapshot_refresh_interval='1h'\nrequest_snapshot_max_age='90m'\npolicy_max_age='45m'",
        );
        slow.validate(true).unwrap();
        assert_eq!(slow.policy_max_age, Some(Duration::from_secs(2700)));
        config("policy_max_age='10s'").validate(true).unwrap();
        for bad in [
            "policy_max_age='9s'",
            "request_snapshot_poll_interval='20m'\npolicy_max_age='39m'",
            "request_snapshot_refresh_interval='5m'",
            "request_snapshot_max_age='239s'",
        ] {
            assert!(config(bad).validate(true).is_err(), "{bad}");
        }
        for key in [
            "request_snapshot_refresh_interval",
            "request_snapshot_max_age",
            "policy_max_age",
        ] {
            for value in ["0s", "1.5s", "18446744073709551615s"] {
                assert!(
                    toml::from_str::<PostgresqlConfig>(&format!("{BASE}{key}='{value}'")).is_err()
                );
            }
        }
    }

    #[test]
    fn max_data_connections_defaults_and_bounds() {
        let default_cfg = config("");
        assert_eq!(default_cfg.max_data_connections, 8);
        default_cfg.validate(true).unwrap();

        for valid in [1u16, 8, 16, 64] {
            let cfg = config(&format!("max_data_connections={valid}"));
            assert_eq!(cfg.max_data_connections, valid);
            cfg.validate(true).unwrap();
        }
        for invalid in ["0", "65", "1000"] {
            let cfg = config(&format!("max_data_connections={invalid}"));
            let error = cfg.validate(false).unwrap_err();
            assert!(
                format!("{error:?}").contains("max_data_connections"),
                "{invalid}: {error:?}"
            );
        }
        for bad_type in ["-1", "'8'", "true"] {
            assert!(
                toml::from_str::<PostgresqlConfig>(&format!(
                    "{BASE}max_data_connections={bad_type}"
                ))
                .is_err()
            );
        }
    }

    #[test]
    fn defaults_are_verified_and_debug_omits_endpoints_and_paths() {
        let cfg = config("password_file='sensitive-name'");
        assert_eq!(cfg.port, 5432);
        assert_eq!(cfg.tls, PostgresqlTls::Verify);
        cfg.validate(true).unwrap();
        let debug = format!("{cfg:?}");
        for private in ["db.example.test", "service", "managed", "sensitive-name"] {
            assert!(!debug.contains(private));
        }
    }

    #[test]
    fn only_one_host_and_no_option_strings_or_inline_passwords() {
        for host in ["db", "db.example.test.", "192.0.2.4", "2001:db8::5", "::1"] {
            assert!(valid_host(host));
        }
        for host in [
            "",
            ".",
            "/tmp",
            "host=foo",
            "host:123",
            "postgresql://db",
            "a,b",
            "a..b",
            "-db",
            "db-",
            "db name",
            "name\0",
            "user@host",
        ] {
            assert!(!valid_host(host));
        }
        for extra in [
            "password='secret'",
            "options='-c test'",
            "url='postgresql://db'",
            "tls='prefer'",
            "port=65536",
            "port=-1",
        ] {
            assert!(toml::from_str::<PostgresqlConfig>(&format!("{BASE}{extra}")).is_err());
        }
        for extra in [
            "port=0",
            "password_file=''",
            "ca_file=''",
            "client_cert_file='c'",
            "client_key_file='k'",
        ] {
            assert!(config(extra).validate(false).is_err());
        }
        for field in ["database", "user", "host"] {
            let missing = BASE
                .lines()
                .filter(|line| !line.starts_with(field))
                .collect::<Vec<_>>()
                .join("\n");
            assert!(toml::from_str::<PostgresqlConfig>(&missing).is_err());
        }
    }

    #[test]
    fn verify_only_in_production_and_reject_inapplicable_tls_files() {
        for (tls, production, client, ca) in [
            ("verify", true, true, true),
            ("on", false, true, false),
            ("off", false, false, false),
        ] {
            let mode = format!("tls='{tls}'\npassword_file='pw'\n");
            let plain = config(&mode);
            plain.validate(false).unwrap();
            assert_eq!(plain.validate(true).is_ok(), production);
            assert_eq!(
                config(&(mode.clone() + PAIR)).validate(false).is_ok(),
                client
            );
            assert_eq!(
                config(&(mode + "ca_file='roots'")).validate(false).is_ok(),
                ca
            );
        }
    }
}

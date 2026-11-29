//! Configuration for local operations authenticated by kernel peer credentials.
use crate::BrokerConfig;
use serde::Deserialize;
use std::path::PathBuf;

/// `[local_socket]`: a Linux peer-credential listener. All fields require a
/// restart to change; `serve --local-socket` may override only the path.
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct LocalSocketConfig {
    #[serde(default)]
    pub path: Option<PathBuf>,
    /// Explicitly enabled operations. The supported operation is
    /// `identity_token`; an empty list never enables a listener.
    #[serde(default)]
    pub operations: Vec<String>,
    /// OS account names compared exactly, in addition to the always-refused
    /// root and Broker process UIDs.
    #[serde(default)]
    pub refused_os_accounts: Vec<String>,
}

crate::deserialize_object_only!(LocalSocketConfig);

pub(crate) fn validate(config: &BrokerConfig, errors: &mut Vec<String>) {
    let local = &config.local_socket;
    if let Some(path) = &local.path {
        if path.as_os_str().is_empty() || path.as_os_str().as_encoded_bytes().contains(&0) {
            errors.push("local_socket.path must be a nonempty path without NUL".into());
        }
        if !cfg!(target_os = "linux") {
            errors.push("local_socket.path requires Linux peer credentials".into());
        }
        if local.operations.is_empty() {
            errors
                .push("local_socket.operations must be nonempty when a socket path is set".into());
        }
    }
    if local
        .operations
        .iter()
        .any(|operation| operation != "identity_token")
    {
        errors.push("local_socket.operations accepts only identity_token".into());
    }
    if local
        .operations
        .iter()
        .any(|operation| operation == "identity_token")
    {
        validate_identity_token_prerequisites(
            config,
            "local_socket.operations identity_token",
            errors,
        );
    }
}

pub(crate) fn validate_identity_token_prerequisites(
    config: &BrokerConfig,
    feature: &str,
    errors: &mut Vec<String>,
) {
    if config.identity.authority != "managed" {
        errors.push(format!(
            "{feature} requires identity.authority = \"managed\""
        ));
    }
    if config.managed_store.is_none() {
        errors.push(format!("{feature} requires [managed_store]"));
    }
    if config.credential_encryption.is_none() {
        errors.push(format!("{feature} requires [credential_encryption]"));
    }
}

//! Caller-visible access observations. These are never authorization inputs.
use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};

pub const REMINDER_WINDOW: TimeDelta = TimeDelta::days(7);
pub const MAX_ITEMS: usize = 20;
pub const MAX_OWNER_NOTICES: usize = 100;
pub const MAX_SERVICES: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialKind {
    Token,
    Oauth,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialState {
    Available,
    Unavailable,
    Unknown,
    SetupRequired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Expiration {
    Unknown,
    Never,
    Scheduled,
    ExpiringSoon,
    Expired,
    Managed,
    NotApplicable,
}

impl Expiration {
    pub(crate) fn at(deadline: DateTime<Utc>, now: DateTime<Utc>) -> Self {
        if deadline <= now {
            Self::Expired
        } else if deadline - now <= REMINDER_WINDOW {
            Self::ExpiringSoon
        } else {
            Self::Scheduled
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PersonalCredential {
    pub kind: CredentialKind,
    pub state: CredentialState,
    pub expiration: Expiration,
    #[serde(deserialize_with = "Option::deserialize")]
    pub expires_at: Option<String>,
}

pub fn timestamp(instant: DateTime<Utc>) -> String {
    instant.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true)
}

impl PersonalCredential {
    pub fn from_deadline(
        mut state: CredentialState,
        deadline: Option<DateTime<Utc>>,
        never: bool,
        now: DateTime<Utc>,
    ) -> Self {
        let expiration = match deadline {
            _ if state == CredentialState::SetupRequired => Expiration::NotApplicable,
            Some(at) => Expiration::at(at, now),
            None if never => Expiration::Never,
            None => Expiration::Unknown,
        };
        if expiration == Expiration::Expired {
            state = CredentialState::Unavailable;
        }
        Self {
            kind: CredentialKind::Token,
            state,
            expiration,
            expires_at: deadline
                .filter(|_| expiration != Expiration::NotApplicable)
                .map(timestamp),
        }
    }

    pub fn oauth(state: CredentialState) -> Self {
        Self {
            kind: CredentialKind::Oauth,
            state,
            expiration: if state == CredentialState::SetupRequired {
                Expiration::NotApplicable
            } else {
                Expiration::Managed
            },
            expires_at: None,
        }
    }
}

/// A single selected binding before deduplication. The key and version are
/// private inputs to occurrence identity. Never log or serialize this record.
#[derive(Clone)]
pub struct UpstreamFact {
    pub key: String,
    pub generation: String,
    pub service: String,
    pub credential: PersonalCredential,
    pub invalid: bool,
    pub reconnect: bool,
    pub label: String,
    pub owner_href: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessScope {
    Account,
    Caller,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Authentication {
    BrowserSession,
    AgentToken,
    ApplicationToken,
    Attested,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccessProfile {
    pub principal: String,
    pub authentication: Authentication,
    #[serde(deserialize_with = "Option::deserialize")]
    pub read_only: Option<bool>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub expires_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_idle_deadline: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessStatus {
    Complete,
    Partial,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessSource {
    Context,
    Authentication,
    Credentials,
    AgentTokens,
    AccessKeys,
    Applications,
    Membership,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AvailabilityCounts {
    pub available: usize,
    pub unavailable: usize,
    pub unknown: usize,
    pub setup_required: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpirationCounts {
    pub unknown: usize,
    pub never: usize,
    pub scheduled: usize,
    pub expiring_soon: usize,
    pub expired: usize,
    pub managed: usize,
    pub not_applicable: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CredentialSummary {
    pub total: usize,
    pub availability: AvailabilityCounts,
    pub expiration: ExpirationCounts,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CredentialDetail {
    pub kind: CredentialKind,
    pub state: CredentialState,
    pub expiration: Expiration,
    #[serde(deserialize_with = "Option::deserialize")]
    pub expires_at: Option<String>,
    pub services: Vec<String>,
    pub services_truncated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationCode {
    CredentialExpiring,
    CredentialExpired,
    CredentialInvalid,
    AgentTokenExpiring,
    AccessKeyExpiring,
    KeyTypeExpiring,
    ApplicationRenewalDue,
    ApplicationRenewalLapsed,
    ReconnectRequired,
    SignInRequired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Error,
    Warning,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessAction {
    pub label: String,
    pub href: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Notification {
    pub id: String,
    pub code: NotificationCode,
    pub severity: Severity,
    pub message: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub deadline: Option<String>,
    pub services: Vec<String>,
    pub services_truncated: bool,
    #[serde(deserialize_with = "Option::deserialize")]
    pub action: Option<AccessAction>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccessSummary {
    pub as_of: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub next_change_at: Option<String>,
    pub status: AccessStatus,
    pub incomplete_sources: Vec<AccessSource>,
    pub scope: AccessScope,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    pub profile: AccessProfile,
    pub credential_summary: CredentialSummary,
    pub credentials: Vec<CredentialDetail>,
    pub notification_count: usize,
    pub notifications: Vec<Notification>,
}

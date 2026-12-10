//! A person's approval of a client application: pending browser
//! authorization requests, one-use codes and grants with the credentials
//! minted through them. Raw request IDs, codes, verifiers and refresh
//! tokens are never stored and never reach errors or `Debug` output.
use super::*;
use crate::{
    AccessKeyTypes, AccountUsernamePolicy, ApplicationClientType, ApplicationRegistration,
    UNLISTED_APPLICATION_ID,
};
use sha2::Digest;

#[path = "application_refresh.rs"]
mod application_refresh;
#[path = "application_token_status.rs"]
mod token_status;
pub use token_status::*;

/// How long a pending authorization request can be approved.
pub const APPLICATION_AUTHORIZATION_REQUEST_TTL_SECONDS: i64 = 10 * 60;
/// How long a confidential authorization code can be exchanged.
pub const APPLICATION_AUTHORIZATION_CODE_TTL_SECONDS: i64 = 60;
/// How long an installed application's authorization code can be exchanged.
pub const APPLICATION_PUBLIC_CODE_TTL_SECONDS: i64 = 5 * 60;
/// Pending authorization requests the store holds at once.
pub const APPLICATION_AUTHORIZATION_MAX_PENDING: u64 = 1000;
/// Unexpired, unrevoked agent tokens one application access may hold.
pub const APPLICATION_ACCESS_MAX_LIVE_TOKENS: u64 = 256;
/// Grants retained for an installed application's access.
pub const APPLICATION_ACCESS_MAX_GRANTS: i64 = 64;
/// How long an expired or revoked application-minted token row is kept.
pub const APPLICATION_TOKEN_RETENTION_SECONDS: i64 = 7 * 24 * 60 * 60;

const REFRESH_TOKEN_PREFIX: &str = "aar_";
const AUTHORIZATION_CODE_PREFIX: &str = "aac_";
const REQUEST_PAYLOAD_KEY_CONTEXT: &[u8] = b"agent-access/application-authorization/payload/v1";
const REFRESH_HANDLE_KEY_CONTEXT: &[u8] = b"agent-access/application-refresh/handle/v1";
const REFRESH_HANDLE_BYTES: usize = 16;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ApplicationAccessRecord {
    pub access_id: String,
    pub principal_id: String,
    pub application_id: String,
    pub enabled: bool,
    pub read_only: bool,
    pub version: i64,
    /// Whether the access has a grant that still counts as connected.
    pub connected: bool,
    pub created_at: String,
    pub connected_at: String,
    pub updated_at: String,
    pub updated_by: String,
    pub last_used_at: Option<String>,
    /// Unexpired, unrevoked Broker tokens and application keys minted through this access.
    pub live_token_count: u64,
    /// The access's counting grants, as projected by management reads.
    pub grants: Vec<ApplicationGrantRecord>,
}

/// A sign-in and the credentials that still count toward its live token total.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ApplicationGrantRecord {
    pub grant_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    pub created_at: String,
    pub last_used_at: String,
    pub lapsed: bool,
    pub live_token_count: u64,
    /// The grant's original client type, for management of removed registrations.
    #[serde(skip)]
    pub rotates: bool,
}

/// The prior access and the committed effects of removing one grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationGrantRemoval {
    pub access: ApplicationAccessRecord,
    pub revoked_tokens: u64,
    pub disconnected: bool,
    pub row_removed: bool,
}

/// A change to an application access's settings; absent fields keep their value.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ApplicationAccessUpdate {
    pub enabled: Option<bool>,
    pub read_only: Option<bool>,
}

/// Why a person may not connect an application.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ApplicationConnectDenial {
    /// The application's level is `none`.
    ConnectingDisabled,
    /// An administrator disabled this person's access to the application.
    AccessDisabled,
    /// Only human accounts connect applications.
    NotHuman,
    AccountDisabled,
}

impl ApplicationConnectDenial {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ConnectingDisabled => "connecting_disabled",
            Self::AccessDisabled => "access_disabled",
            Self::NotHuman => "not_human",
            Self::AccountDisabled => "account_disabled",
        }
    }
}

/// The validated authorization request an application sent the browser with.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApplicationAuthorizationParameters {
    pub redirect_uri: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    pub code_challenge: String,
    /// The approved MCP resource address, without its query.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
}

impl std::fmt::Debug for ApplicationAuthorizationParameters {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ApplicationAuthorizationParameters([redacted])")
    }
}

/// A pending authorization request, read with its raw ID.
#[derive(Clone, PartialEq, Eq)]
pub struct PendingApplicationAuthorization {
    pub application_id: String,
    pub client_id: String,
    pub client_type: ApplicationClientType,
    pub parameters: ApplicationAuthorizationParameters,
    pub expires_at: String,
}

impl PendingApplicationAuthorization {
    pub fn matches_registration(&self, registration: &ApplicationRegistration) -> bool {
        self.application_id == registration.application_id
            && self.client_id == registration.client_id()
            && self.client_type == registration.client_type
            && registration.accepts_redirect_uri(&self.parameters.redirect_uri)
    }
}

impl std::fmt::Debug for PendingApplicationAuthorization {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingApplicationAuthorization")
            .field("application_id", &self.application_id)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// The outcome of a person's decision: where the browser returns, with the
/// one-use code of an approval.
#[derive(Clone)]
pub struct ApplicationAuthorizationDecision {
    pub application_id: String,
    pub client_id: Option<String>,
    pub parameters: ApplicationAuthorizationParameters,
    /// `Some` for an approval.
    pub code: Option<String>,
    pub access: Option<ApplicationAccessRecord>,
}

impl std::fmt::Debug for ApplicationAuthorizationDecision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApplicationAuthorizationDecision")
            .field("application_id", &self.application_id)
            .field("approved", &self.code.is_some())
            .finish_non_exhaustive()
    }
}

/// What an application presents at the token endpoint.
#[derive(Clone, Copy)]
pub enum ApplicationGrant<'a> {
    AuthorizationCode {
        code: &'a str,
        redirect_uri: Option<&'a str>,
        code_verifier: &'a str,
    },
    RefreshToken {
        refresh_token: &'a str,
        target: ApplicationTokenTarget,
    },
    RotatingRefreshToken {
        refresh_token: &'a str,
        resource_valid: bool,
    },
}

/// The token selected by an application's refresh request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplicationTokenTarget {
    Broker,
    AccessKey { broker_tools: bool },
}

impl ApplicationGrant<'_> {
    pub const fn grant_type(&self) -> &'static str {
        match self {
            Self::AuthorizationCode { .. } => "authorization_code",
            Self::RefreshToken { .. } | Self::RotatingRefreshToken { .. } => "refresh_token",
        }
    }
}

/// Why a grant mints nothing. Key target, standing and cap refusals are
/// distinct from an invalid refresh token or access.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ApplicationGrantRefusal {
    /// The code or refresh token is unknown, used, expired, or was issued to
    /// another client, redirect URI or verifier.
    GrantInvalid,
    ResourceInvalid,
    /// A previously used installed refresh token ended its grant.
    RefreshTokenReuse,
    /// The application is no longer registered or its level is `none`.
    ApplicationUnavailable,
    AccessDisabled,
    /// The person is disabled or not a human account.
    PrincipalUnavailable,
    RefreshTokenIdle,
    /// The access already holds the most live tokens it may.
    TokenLimit,
    AccessKeyTypesMissing,
    AccessKeyStanding,
    AccessKeyNotEligible,
    AccessKeyLimit,
}

impl ApplicationGrantRefusal {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GrantInvalid => "grant_invalid",
            Self::ResourceInvalid => "resource_invalid",
            Self::RefreshTokenReuse => "refresh_token_reuse",
            Self::ApplicationUnavailable => "application_unavailable",
            Self::AccessDisabled => "access_disabled",
            Self::PrincipalUnavailable => "principal_unavailable",
            Self::RefreshTokenIdle => "refresh_token_idle",
            Self::TokenLimit => "token_limit",
            Self::AccessKeyTypesMissing => "access_key_types_missing",
            Self::AccessKeyStanding => "access_key_standing",
            Self::AccessKeyNotEligible => "access_key_not_eligible",
            Self::AccessKeyLimit => "access_key_limit",
        }
    }
}

/// A refused grant, with the access it named when one was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationGrantRefused {
    pub refusal: ApplicationGrantRefusal,
    pub principal_id: Option<String>,
    pub access_id: Option<String>,
    pub ended_grant: Option<ApplicationGrantEviction>,
}

/// A newly minted agent token and any refresh token returned with it.
#[derive(Clone)]
pub struct ApplicationTokenMint {
    pub token: String,
    pub record: BrokerTokenRecord,
    pub refresh_token: Option<String>,
    pub access: ApplicationAccessRecord,
    pub grant_id: String,
    pub client_id: Option<String>,
    pub principal_name: String,
    pub read_only: bool,
    pub expires_in_seconds: u64,
    /// Earlier tokens of the access that a code exchange ended.
    pub replaced_tokens: u64,
    /// An earlier grant removed to make room for this sign-in.
    pub evicted_grant: Option<ApplicationGrantEviction>,
    /// This mint made room by ending its grant's oldest live Broker token.
    pub ended_oldest_broker_token: bool,
    /// This installed-client retry returned the current refresh token again.
    pub refresh_retry: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationGrantEviction {
    pub grant_id: String,
    pub client_id: Option<String>,
    pub revoked_tokens: u64,
}

/// One refresh-minted application key. Its types are read from registration,
/// never persisted as key type links.
#[derive(Debug, Clone)]
pub struct ApplicationAccessKeyMint {
    pub issued: IssuedAccessKey,
    pub access: ApplicationAccessRecord,
    pub grant_id: String,
    pub expires_in_seconds: u64,
}

#[derive(Debug, Clone)]
pub enum ApplicationMint {
    Broker(ApplicationTokenMint),
    AccessKey(ApplicationAccessKeyMint),
}

impl std::fmt::Debug for ApplicationTokenMint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApplicationTokenMint")
            .field("token_id", &self.record.token_id)
            .field("access_id", &self.access.access_id)
            .finish_non_exhaustive()
    }
}

/// What a revocation request ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplicationRevocation {
    /// The token was not one this application may revoke; nothing changed.
    Unknown,
    AccessToken {
        principal_id: String,
        access_id: String,
        token_id: String,
    },
    AccessKey {
        principal_id: String,
        access_id: String,
        key_id: String,
    },
    /// A confidential refresh token ends its grant and credentials. The
    /// last grant's removal disconnects the access under its retention rules.
    Access {
        access: ApplicationAccessRecord,
        grant_id: String,
        revoked_tokens: u64,
        row_removed: bool,
    },
    /// A refresh handle ended one installed application's grant.
    InstalledGrant {
        principal_id: String,
        access_id: String,
        grant_id: String,
        revoked_tokens: u64,
    },
}

/// Live tokens a startup or reload ended because the application's current
/// registration would no longer mint them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationTokenReconciliation {
    pub application_id: String,
    pub reason: ApplicationTokenReconciliationReason,
    /// Broker tokens and application access keys ended in this transaction.
    pub revoked_tokens: u64,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ApplicationTokenReconciliationReason {
    /// The application is no longer registered.
    RegistrationRemoved,
    /// The application's level is `none`.
    ConnectingDisabled,
    /// The level became `read_only`, or the contexts or services changed.
    RegistrationNarrowed,
    /// The grant's client type or declared client address no longer matches.
    ClientChanged,
}

fn generate_application_secret(prefix: &str) -> String {
    let mut bytes = [0_u8; 32];
    OsRng.fill_bytes(&mut bytes);
    format!("{prefix}{}", URL_SAFE_NO_PAD.encode(bytes))
}

fn valid_application_secret(prefix: &str, value: &str) -> bool {
    value.strip_prefix(prefix).is_some_and(valid_request_id)
}

fn valid_request_id(value: &str) -> bool {
    value.len() == 43
        && URL_SAFE_NO_PAD
            .decode(value)
            .is_ok_and(|bytes| bytes.len() == 32)
}

/// Whether `value` is an S256 PKCE challenge: an unpadded base64url SHA-256.
pub fn is_valid_application_code_challenge(value: &str) -> bool {
    valid_request_id(value)
}

fn valid_code_verifier(value: &str) -> bool {
    (43..=128).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._~".contains(&byte))
}

pub fn is_valid_application_state(client_type: ApplicationClientType, state: &str) -> bool {
    let max_bytes = match client_type {
        ApplicationClientType::Confidential => 512,
        ApplicationClientType::Public => 1024,
    };
    !state.is_empty()
        && state.len() <= max_bytes
        && state.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
}

fn validate_parameters(
    client_type: ApplicationClientType,
    parameters: &ApplicationAuthorizationParameters,
) -> Result<(), ManagedStoreError> {
    if !crate::is_valid_application_redirect_uri(&parameters.redirect_uri)
        || !parameters
            .state
            .as_deref()
            .map_or(client_type == ApplicationClientType::Public, |state| {
                is_valid_application_state(client_type, state)
            })
        || !is_valid_application_code_challenge(&parameters.code_challenge)
    {
        return Err(input_invalid(
            "application authorization request is invalid",
        ));
    }
    Ok(())
}

fn validate_application_id(application_id: &str) -> Result<(), ManagedStoreError> {
    if application_id == UNLISTED_APPLICATION_ID
        || (is_safe_identifier(application_id)
            && application_id.len() <= crate::APPLICATION_ID_MAX_BYTES
            && !application_id.contains(':'))
    {
        Ok(())
    } else {
        Err(input_invalid("application ID is invalid"))
    }
}

fn request_hash(request_id: &str) -> Vec<u8> {
    Sha256::digest(request_id.as_bytes()).to_vec()
}

/// The request payload's key exists only while the raw request ID is
/// presented: the store keeps the ID's hash, never the ID.
fn request_payload_cipher(
    hasher: &BrokerTokenHasher,
    request_id: &str,
) -> Result<Aes256Gcm, ManagedStoreError> {
    let key = URL_SAFE_NO_PAD
        .decode(hasher.hmac_base64url(REQUEST_PAYLOAD_KEY_CONTEXT, request_id.as_bytes())?)
        .map_err(|_| ManagedStoreError::CredentialEncryptFailed)?;
    Aes256Gcm::new_from_slice(&key).map_err(|_| ManagedStoreError::CredentialEncryptFailed)
}

fn access_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ApplicationAccessRecord> {
    let live: i64 = row.get(12)?;
    Ok(ApplicationAccessRecord {
        access_id: row.get(0)?,
        principal_id: row.get(1)?,
        application_id: row.get(2)?,
        enabled: row.get(3)?,
        read_only: row.get(4)?,
        version: row.get(5)?,
        connected: row.get(6)?,
        created_at: row.get(7)?,
        connected_at: row.get(8)?,
        updated_at: row.get(9)?,
        updated_by: row.get(10)?,
        last_used_at: row.get(11)?,
        live_token_count: live.max(0) as u64,
        grants: Vec::new(),
    })
}

const ACCESS_COLUMNS: &str =
    "a.access_id, a.principal_id, a.application_id, a.enabled, a.read_only,
    a.version, EXISTS (SELECT 1 FROM application_grants g WHERE g.access_id = a.access_id),
    a.created_at, a.connected_at, a.updated_at,
    a.updated_by, a.last_used_at,
    (SELECT COUNT(1) FROM broker_tokens t WHERE t.application_access_id = a.access_id
       AND t.revoked_at IS NULL AND (t.expires_at IS NULL OR t.expires_at > ?1))
    + (SELECT COUNT(1) FROM access_keys k WHERE k.application_access_id = a.access_id
       AND k.origin = 'application' AND k.revoked_at IS NULL
       AND (k.expires_at IS NULL OR k.expires_at > ?1))";

fn access_by(
    conn: &Connection,
    condition: &str,
    value: &str,
    now: &str,
) -> Result<Option<ApplicationAccessRecord>, ManagedStoreError> {
    conn.query_row(
        &format!("SELECT {ACCESS_COLUMNS} FROM application_access a WHERE {condition} = ?2"),
        params![now, value],
        access_from_row,
    )
    .optional()
    .map_err(sql_unavailable)
}

fn access_for_principal(
    conn: &Connection,
    principal: &str,
    access_id: &str,
    now: &str,
) -> Result<ApplicationAccessRecord, ManagedStoreError> {
    access_by(conn, "a.access_id", access_id, now)?
        .filter(|access| access.principal_id == principal)
        .ok_or(ManagedStoreError::ApplicationAccessNotFound)
}

/// The access and its settings, provided the key's grant still belongs to it.
/// The key keeps both links after the access or grant is removed.
pub(super) fn key_access(
    conn: &Connection,
    key_id: &str,
    now: &str,
) -> Result<Option<ApplicationAccessRecord>, ManagedStoreError> {
    conn.query_row(
        &format!(
            "SELECT {ACCESS_COLUMNS} FROM application_access a
             JOIN access_keys k ON k.application_access_id = a.access_id
             JOIN application_grants g ON g.grant_id = k.application_grant_id
               AND g.access_id = a.access_id
             WHERE k.key_id = ?2 AND g.rotates = 0 AND g.client_id IS NULL"
        ),
        params![now, key_id],
        access_from_row,
    )
    .optional()
    .map_err(sql_unavailable)
}

/// Ends the grants and every live credential of the access.
fn end_access_grants(
    conn: &Connection,
    access_id: &str,
    actor: &str,
    now: &str,
) -> Result<u64, ManagedStoreError> {
    let ended = revoke_linked_credentials(conn, "application_access_id", access_id, actor, now)?;
    conn.execute(
        "DELETE FROM application_grants WHERE access_id = ?1",
        [access_id],
    )
    .map_err(sql_unavailable)?;
    Ok(ended)
}

fn end_grant(
    conn: &Connection,
    grant_id: &str,
    actor: &str,
    now: &str,
) -> Result<u64, ManagedStoreError> {
    let ended = revoke_linked_credentials(conn, "application_grant_id", grant_id, actor, now)?;
    conn.execute(
        "DELETE FROM application_grants WHERE grant_id = ?1",
        [grant_id],
    )
    .map_err(sql_unavailable)?;
    Ok(ended)
}

struct ConfidentialGrant {
    grant_id: String,
    access_id: String,
    last_used_at: String,
}

fn confidential_grant_by_hash(
    conn: &Connection,
    token_hash: &str,
) -> Result<Option<ConfidentialGrant>, ManagedStoreError> {
    conn.query_row(
        "SELECT grant_id, access_id, last_used_at FROM application_grants
         WHERE refresh_token_hash = ?1 AND rotates = 0",
        [token_hash],
        |row| {
            Ok(ConfidentialGrant {
                grant_id: row.get(0)?,
                access_id: row.get(1)?,
                last_used_at: row.get(2)?,
            })
        },
    )
    .optional()
    .map_err(sql_unavailable)
}

fn record_refresh_use(
    conn: &Connection,
    grant_id: &str,
    access_id: &str,
    grant_time: &str,
    access_time: &str,
) -> Result<(), ManagedStoreError> {
    conn.execute(
        "UPDATE application_grants SET last_used_at = ?2 WHERE grant_id = ?1",
        params![grant_id, grant_time],
    )
    .map_err(sql_unavailable)?;
    conn.execute(
        "UPDATE application_access SET last_used_at = ?2 WHERE access_id = ?1",
        params![access_id, access_time],
    )
    .map_err(sql_unavailable)?;
    Ok(())
}

fn revoke_linked_credentials(
    conn: &Connection,
    link_column: &str,
    id: &str,
    actor: &str,
    now: &str,
) -> Result<u64, ManagedStoreError> {
    let tokens = revoke_linked(conn, "broker_tokens", link_column, id, actor, now)?;
    let keys = revoke_linked(conn, "access_keys", link_column, id, actor, now)?;
    Ok(tokens + keys)
}

fn revoke_linked(
    conn: &Connection,
    table: &str,
    link_column: &str,
    id: &str,
    actor: &str,
    now: &str,
) -> Result<u64, ManagedStoreError> {
    conn.execute(
        &format!(
            "UPDATE {table} SET revoked_at = ?2, revoked_by = ?3
             WHERE {link_column} = ?1 AND revoked_at IS NULL
               AND (expires_at IS NULL OR expires_at > ?2)"
        ),
        params![id, now, actor],
    )
    .map(|count| count as u64)
    .map_err(sql_unavailable)
}

fn refresh_idle_cutoff(now: DateTime<Utc>, idle_ttl_seconds: u64) -> Option<DateTime<Utc>> {
    let idle = Duration::try_seconds(i64::try_from(idle_ttl_seconds).ok()?)?;
    now.checked_sub_signed(idle)
}

fn rotating_grant_lapsed(
    last_used_at: &str,
    now: DateTime<Utc>,
    idle_ttl_seconds: u64,
) -> Result<bool, ManagedStoreError> {
    let last_used_at = DateTime::parse_from_rfc3339(last_used_at)
        .map_err(|_| ManagedStoreError::SchemaInvalid("application grant is invalid".into()))?;
    Ok(refresh_idle_cutoff(now, idle_ttl_seconds).is_some_and(|cutoff| last_used_at < cutoff))
}

const GRANT_HAS_LIVE_BROKER_TOKEN: &str =
    "EXISTS(SELECT 1 FROM broker_tokens t WHERE t.application_grant_id = g.grant_id
      AND t.revoked_at IS NULL AND (t.expires_at IS NULL OR t.expires_at > ?1))";

fn grant_has_live_broker_token(
    conn: &Connection,
    grant_id: &str,
    current: &str,
) -> Result<bool, ManagedStoreError> {
    conn.query_row(
        &format!(
            "SELECT {GRANT_HAS_LIVE_BROKER_TOKEN} FROM application_grants g
             WHERE g.grant_id = ?2"
        ),
        params![current, grant_id],
        |row| row.get(0),
    )
    .map_err(sql_unavailable)
}

fn project_access_grants(
    conn: &Connection,
    access: &mut ApplicationAccessRecord,
    now: DateTime<Utc>,
    idle_ttls: &BTreeMap<String, u64>,
) -> Result<(), ManagedStoreError> {
    if !access.connected {
        return Ok(());
    }
    let idle_ttl = idle_ttls.get(&access.application_id).copied();
    let current = normalized_timestamp(now);
    let mut grants = conn
        .prepare_cached(
            "SELECT g.grant_id, g.rotates, g.client_id, g.resource, g.created_at, g.last_used_at,
                (SELECT COUNT(*) FROM broker_tokens t WHERE t.application_grant_id = g.grant_id
                   AND t.revoked_at IS NULL AND (t.expires_at IS NULL OR t.expires_at > ?1)),
                (SELECT COUNT(*) FROM access_keys k WHERE k.application_grant_id = g.grant_id
                   AND k.origin = 'application' AND k.revoked_at IS NULL
                   AND (k.expires_at IS NULL OR k.expires_at > ?1))
             FROM application_grants g WHERE g.access_id = ?2
             ORDER BY RTRIM(g.created_at, 'Z'), g.grant_id",
        )
        .map_err(sql_unavailable)?;
    let mut rows = grants
        .query(params![current, access.access_id])
        .map_err(sql_unavailable)?;
    while let Some(row) = rows.next().map_err(sql_unavailable)? {
        let rotates: bool = row.get(1).map_err(sql_unavailable)?;
        let last_used_at: String = row.get(5).map_err(sql_unavailable)?;
        let live_broker_tokens = row.get::<_, i64>(6).map_err(sql_unavailable)?.max(0) as u64;
        let lapsed = if let (true, Some(ttl)) = (rotates, idle_ttl) {
            rotating_grant_lapsed(&last_used_at, now, ttl)?
        } else {
            false
        };
        if lapsed && live_broker_tokens == 0 {
            continue;
        }
        let live_keys = row.get::<_, i64>(7).map_err(sql_unavailable)?.max(0) as u64;
        access.grants.push(ApplicationGrantRecord {
            grant_id: row.get(0).map_err(sql_unavailable)?,
            rotates,
            client_id: row.get(2).map_err(sql_unavailable)?,
            resource: row.get(3).map_err(sql_unavailable)?,
            created_at: row.get(4).map_err(sql_unavailable)?,
            last_used_at,
            lapsed,
            live_token_count: live_broker_tokens + live_keys,
        });
    }
    access.connected = !access.grants.is_empty();
    Ok(())
}

fn purge_lapsed_grants(
    conn: &Connection,
    now: DateTime<Utc>,
    idle_ttls: &BTreeMap<String, u64>,
) -> Result<(), ManagedStoreError> {
    let Some(latest_cutoff) = idle_ttls
        .values()
        .copied()
        .min()
        .and_then(|ttl| refresh_idle_cutoff(now, ttl))
    else {
        return Ok(());
    };
    let current = normalized_timestamp(now);
    let candidates = {
        let mut statement = conn
            .prepare_cached(&format!(
                "SELECT g.grant_id, a.application_id, g.last_used_at
                 FROM application_grants g
                 JOIN application_access a ON a.access_id = g.access_id
                 WHERE g.rotates = 1 AND substr(g.last_used_at, 1, 19) <= ?2
                   AND NOT {GRANT_HAS_LIVE_BROKER_TOKEN}"
            ))
            .map_err(sql_unavailable)?;
        // Include the cutoff second, then compare full timestamp precision.
        let cutoff_second = latest_cutoff.format("%Y-%m-%dT%H:%M:%S").to_string();
        collect_rows(
            statement
                .query_map(params![current, cutoff_second], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                })
                .map_err(sql_unavailable)?,
        )?
    };
    let mut delete = conn
        .prepare("DELETE FROM application_grants WHERE grant_id = ?1")
        .map_err(sql_unavailable)?;
    for (grant_id, application_id, last_used_at) in candidates {
        if let Some(&idle_ttl) = idle_ttls.get(&application_id)
            && rotating_grant_lapsed(&last_used_at, now, idle_ttl)?
        {
            delete.execute([grant_id]).map_err(sql_unavailable)?;
        }
    }
    Ok(())
}

/// Retention: used or expired requests and codes go at once, and
/// application-minted tokens once expired or revoked for the retention time.
fn purge(
    conn: &Connection,
    now: DateTime<Utc>,
    idle_ttls: &BTreeMap<String, u64>,
) -> Result<(), ManagedStoreError> {
    let current = normalized_timestamp(now);
    let cutoff = normalized_timestamp(now - Duration::seconds(APPLICATION_TOKEN_RETENTION_SECONDS));
    conn.execute(
        "DELETE FROM application_authorization_requests WHERE expires_at <= ?1 OR consumed_at IS NOT NULL",
        params![current],
    )
    .map_err(sql_unavailable)?;
    conn.execute(
        "DELETE FROM application_authorization_codes WHERE expires_at <= ?1",
        params![current],
    )
    .map_err(sql_unavailable)?;
    application_refresh::purge_retired_tokens(conn, now)?;
    purge_lapsed_grants(conn, now, idle_ttls)?;
    // An access that is neither connected, awaiting its code exchange nor
    // restricted by an administrator records nothing.
    conn.execute(
        "DELETE FROM application_access
         WHERE enabled = 1 AND read_only = 0
           AND NOT EXISTS (SELECT 1 FROM application_grants g
             WHERE g.access_id = application_access.access_id)
           AND NOT EXISTS (SELECT 1 FROM application_authorization_codes c
             WHERE c.access_id = application_access.access_id)
           AND NOT EXISTS (SELECT 1 FROM broker_tokens t
             WHERE t.application_access_id = application_access.access_id
               AND t.revoked_at IS NULL AND (t.expires_at IS NULL OR t.expires_at > ?1))
           AND NOT EXISTS (SELECT 1 FROM access_keys k
             WHERE k.application_access_id = application_access.access_id
               AND k.revoked_at IS NULL AND (k.expires_at IS NULL OR k.expires_at > ?1))",
        params![current],
    )
    .map_err(sql_unavailable)?;
    conn.execute(
        "DELETE FROM broker_tokens WHERE application_access_id IS NOT NULL
           AND ((revoked_at IS NOT NULL AND revoked_at <= ?1)
             OR (expires_at IS NOT NULL AND expires_at <= ?1))",
        params![cutoff],
    )
    .map_err(sql_unavailable)?;
    conn.execute(
        "DELETE FROM access_keys WHERE origin = 'application'
           AND ((revoked_at IS NOT NULL AND revoked_at <= ?1)
             OR (expires_at IS NOT NULL AND expires_at <= ?1))",
        params![cutoff],
    )
    .map_err(sql_unavailable)?;
    Ok(())
}

/// Why `principal` may not connect an application whose registration is
/// `connectable`, or `None` when they may.
fn connect_denial(
    conn: &Connection,
    principal: &str,
    application_id: &str,
    connectable: bool,
    now: &str,
) -> Result<Option<ApplicationConnectDenial>, ManagedStoreError> {
    let record = principal_by_id_without_groups(conn, principal)?;
    if record.kind != "user" {
        return Ok(Some(ApplicationConnectDenial::NotHuman));
    }
    if record.status != "active" {
        return Ok(Some(ApplicationConnectDenial::AccountDisabled));
    }
    if !connectable {
        return Ok(Some(ApplicationConnectDenial::ConnectingDisabled));
    }
    let existing = existing_access(conn, principal, application_id, now)?;
    Ok(existing
        .filter(|access| !access.enabled)
        .map(|_| ApplicationConnectDenial::AccessDisabled))
}

fn existing_access(
    conn: &Connection,
    principal: &str,
    application_id: &str,
    now: &str,
) -> Result<Option<ApplicationAccessRecord>, ManagedStoreError> {
    conn.query_row(
        &format!(
            "SELECT {ACCESS_COLUMNS} FROM application_access a
             WHERE a.principal_id = ?2 AND a.application_id = ?3"
        ),
        params![now, principal, application_id],
        access_from_row,
    )
    .optional()
    .map_err(sql_unavailable)
}

impl ManagedStore {
    pub(crate) fn with_application_idle_ttls(mut self, idle_ttls: BTreeMap<String, u64>) -> Self {
        self.application_idle_ttls = Arc::new(idle_ttls);
        self
    }

    /// Finds the issuing application of an already authenticated Broker
    /// token. This lookup is for presentation and performs no admission.
    pub fn broker_token_application(
        &self,
        token_id: &str,
    ) -> Result<Option<String>, ManagedStoreError> {
        self.connection
            .lock()
            .unwrap()
            .query_row(
                "SELECT a.application_id FROM broker_tokens t
                 JOIN application_access a ON a.access_id = t.application_access_id
                 WHERE t.token_id = ?1 AND t.token_class = 'agent_invoke'",
                [token_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(sql_unavailable)
    }

    /// Stores a pending authorization request and returns its raw ID, which
    /// only the browser holds.
    pub fn create_application_authorization_request(
        &self,
        hasher: &BrokerTokenHasher,
        registration: &ApplicationRegistration,
        parameters: &ApplicationAuthorizationParameters,
    ) -> Result<String, ManagedStoreError> {
        validate_application_id(&registration.application_id)?;
        validate_parameters(registration.client_type, parameters)?;
        if !registration.accepts_redirect_uri(&parameters.redirect_uri) {
            return Err(input_invalid(
                "application authorization request is invalid",
            ));
        }
        let request_id = generate_application_secret("");
        let hash = request_hash(&request_id);
        let plaintext = serde_json::to_vec(parameters)
            .map_err(|_| ManagedStoreError::CredentialEncryptFailed)?;
        let mut nonce = [0_u8; 12];
        OsRng.fill_bytes(&mut nonce);
        let ciphertext = request_payload_cipher(hasher, &request_id)?
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &plaintext,
                    aad: &hash,
                },
            )
            .map_err(|_| ManagedStoreError::CredentialEncryptFailed)?;
        let now = Utc::now();
        let created_at = normalized_timestamp(now);
        let expires_at = normalized_timestamp(
            now + Duration::seconds(APPLICATION_AUTHORIZATION_REQUEST_TTL_SECONDS),
        );
        let mut conn = self.connection.lock().unwrap();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_unavailable)?;
        // A browser authorization can finish under an old configuration
        // snapshot. Only a fenced token exchange purges by configured TTLs.
        purge(&tx, now, &BTreeMap::new())?;
        let pending: i64 = tx
            .query_row(
                "SELECT COUNT(1) FROM application_authorization_requests",
                [],
                |row| row.get(0),
            )
            .map_err(sql_unavailable)?;
        if pending as u64 >= APPLICATION_AUTHORIZATION_MAX_PENDING {
            tx.commit().map_err(sql_unavailable)?;
            return Err(ManagedStoreError::ApplicationAuthorizationCapacity);
        }
        tx.execute(
            "INSERT INTO application_authorization_requests
             (request_hash, application_id, client_id, client_type, encrypted_payload,
              encryption_nonce, created_at, expires_at, consumed_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL)",
            params![
                hash,
                registration.application_id,
                registration.client_id(),
                registration.client_type.as_str(),
                ciphertext,
                nonce.as_slice(),
                created_at,
                expires_at
            ],
        )
        .map_err(sql_unavailable)?;
        tx.commit().map_err(sql_unavailable)?;
        Ok(request_id)
    }

    /// The pending request `request_id` names. An unknown, used or expired
    /// request is one error.
    pub fn application_authorization_request(
        &self,
        hasher: &BrokerTokenHasher,
        request_id: &str,
    ) -> Result<PendingApplicationAuthorization, ManagedStoreError> {
        let conn = self.connection.lock().unwrap();
        pending_request(&conn, hasher, request_id, &normalized_now_string())
    }

    /// Why `principal` may not connect `application_id`, or `None` when they
    /// may. `connectable` is whether the registration's level permits it.
    pub fn application_connect_denial(
        &self,
        principal: &str,
        application_id: &str,
        connectable: bool,
    ) -> Result<Option<ApplicationConnectDenial>, ManagedStoreError> {
        validate_principal_id(principal)?;
        validate_application_id(application_id)?;
        let mut conn = self.connection.lock().unwrap();
        let tx = conn.transaction().map_err(sql_unavailable)?;
        let denial = connect_denial(
            &tx,
            principal,
            application_id,
            connectable,
            &normalized_now_string(),
        )?;
        tx.commit().map_err(sql_unavailable)?;
        Ok(denial)
    }

    /// Consumes the pending request. `registration` resolves the request's
    /// client ID against the current registrations. Both approval and
    /// cancellation require the same client and an allowed redirect URI.
    /// An approval only issues the one-use
    /// code, for the person's existing access or, for a first approval, a
    /// placeholder that is not yet connected. A working consent is untouched
    /// until that code is exchanged, so an approval the application never
    /// redeems changes nothing and expires with its code. A refused approval
    /// changes nothing either, so the person can still return to the
    /// application.
    pub fn decide_application_authorization(
        &self,
        hasher: &BrokerTokenHasher,
        request_id: &str,
        principal: &str,
        registration: &dyn Fn(&str) -> Option<ApplicationRegistration>,
        approve: bool,
    ) -> Result<ApplicationAuthorizationDecision, ManagedStoreError> {
        validate_principal_id(principal)?;
        let now = Utc::now();
        let current = normalized_timestamp(now);
        let mut conn = self.connection.lock().unwrap();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_unavailable)?;
        let pending = pending_request(&tx, hasher, request_id, &current)?;
        let registration = registration(&pending.client_id)
            .filter(|registration| pending.matches_registration(registration))
            .ok_or(ManagedStoreError::ApplicationAuthorizationInvalid)?;
        let consumed = tx
            .execute(
                "UPDATE application_authorization_requests SET consumed_at = ?2
                 WHERE request_hash = ?1 AND consumed_at IS NULL AND expires_at > ?2",
                params![request_hash(request_id), current],
            )
            .map_err(sql_unavailable)?;
        if consumed != 1 {
            return Err(ManagedStoreError::ApplicationAuthorizationInvalid);
        }
        let mut decision = ApplicationAuthorizationDecision {
            application_id: pending.application_id.clone(),
            client_id: registration.client_id.clone(),
            parameters: pending.parameters,
            code: None,
            access: None,
        };
        if !approve {
            tx.commit().map_err(sql_unavailable)?;
            return Ok(decision);
        }
        if let Some(denial) = connect_denial(
            &tx,
            principal,
            &pending.application_id,
            registration.terms.is_some(),
            &current,
        )? {
            return Err(ManagedStoreError::ApplicationAccessDenied(denial));
        }
        let access_id = match existing_access(&tx, principal, &pending.application_id, &current)? {
            // The existing consent, its tokens and its settings stay as
            // they are until the code is exchanged.
            Some(existing) => existing.access_id,
            None => {
                let access_id = Uuid::new_v4().to_string();
                tx.execute(
                    "INSERT INTO application_access
                     (access_id, principal_id, application_id, enabled, read_only, version,
                      created_at, connected_at, updated_at, updated_by, last_used_at)
                     VALUES (?1, ?2, ?3, 1, 0, 1, ?4, ?4, ?4, ?2, NULL)",
                    params![access_id, principal, pending.application_id, current],
                )
                .map_err(sql_unavailable)?;
                access_id
            }
        };
        let code = generate_application_secret(AUTHORIZATION_CODE_PREFIX);
        let code_ttl = match pending.client_type {
            ApplicationClientType::Confidential => APPLICATION_AUTHORIZATION_CODE_TTL_SECONDS,
            ApplicationClientType::Public => APPLICATION_PUBLIC_CODE_TTL_SECONDS,
        };
        tx.execute(
            "INSERT INTO application_authorization_codes
             (code_hash, access_id, application_id, client_id, client_type, redirect_uri,
              code_challenge, resource, created_at, expires_at, consumed_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL)",
            params![
                hasher.hash(&code)?,
                access_id,
                pending.application_id,
                pending.client_id,
                pending.client_type.as_str(),
                decision.parameters.redirect_uri,
                decision.parameters.code_challenge,
                decision.parameters.resource,
                current,
                normalized_timestamp(now + Duration::seconds(code_ttl)),
            ],
        )
        .map_err(sql_unavailable)?;
        decision.access = Some(access_for_principal(&tx, principal, &access_id, &current)?);
        decision.code = Some(code);
        tx.commit().map_err(sql_unavailable)?;
        Ok(decision)
    }

    /// Exchanges a code or refresh token of `application_id` for a new agent
    /// token. `registration` is the application's current registration, or
    /// `None` when it is not registered; every condition is checked again in
    /// this transaction, including that a code's redirect URI is still
    /// registered. The client that owns a code spends it on its first
    /// presentation, whatever the outcome.
    pub fn mint_application_token(
        &self,
        hasher: &BrokerTokenHasher,
        application_id: &str,
        registration: Option<&ApplicationRegistration>,
        access_key_types: &AccessKeyTypes,
        grant: ApplicationGrant<'_>,
    ) -> Result<Result<ApplicationMint, ApplicationGrantRefused>, ManagedStoreError> {
        validate_application_id(application_id)?;
        let now = Utc::now();
        let usernames = self.account_username_policy();
        let mut conn = self.connection.lock().unwrap();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_unavailable)?;
        let rotating_refresh = matches!(grant, ApplicationGrant::RotatingRefreshToken { .. });
        let now = if rotating_refresh || application_id == UNLISTED_APPLICATION_ID {
            // The refresh or shared code must match its owner before
            // any retention work can change unrelated state.
            Utc::now()
        } else {
            purge(&tx, now, &self.application_idle_ttls)?;
            now
        };
        let registration =
            registration.filter(|registration| registration.application_id == application_id);
        let outcome = mint_tx(
            self.microsoft_directory,
            &tx,
            hasher,
            application_id,
            MintConfig {
                registration,
                access_key_types,
                usernames: &usernames,
                installed_idle_ttl: registration.and_then(|r| self.installed_idle_ttl(r)),
                idle_ttls: &self.application_idle_ttls,
            },
            grant,
            now,
        )?;
        if rotating_refresh && outcome.is_ok() {
            purge(&tx, now, &self.application_idle_ttls)?;
        }
        // A refusal can still commit retention, code consumption or reuse handling.
        tx.commit().map_err(sql_unavailable)?;
        Ok(outcome)
    }

    /// RFC 7009 revocation by a confidential client: one of its credentials,
    /// or its refresh token, which ends that grant and its live credentials.
    pub fn revoke_application_token(
        &self,
        hasher: &BrokerTokenHasher,
        application_id: &str,
        token: &str,
    ) -> Result<ApplicationRevocation, ManagedStoreError> {
        validate_application_id(application_id)?;
        let token_hash = hasher.hash(token)?;
        let now = normalized_now_string();
        let actor = format!("application:{application_id}");
        let mut conn = self.connection.lock().unwrap();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_unavailable)?;
        let minted: Option<(String, String, String)> = tx
            .query_row(
                "SELECT t.token_id, t.principal_id, a.access_id FROM broker_tokens t
                 JOIN application_access a ON a.access_id = t.application_access_id
                 WHERE t.token_hash = ?1 AND a.application_id = ?2",
                params![token_hash, application_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(sql_unavailable)?;
        let outcome = if let Some((token_id, principal_id, access_id)) = minted {
            tx.execute(
                "UPDATE broker_tokens SET revoked_at = COALESCE(revoked_at, ?2),
                 revoked_by = COALESCE(revoked_by, ?3) WHERE token_id = ?1",
                params![token_id, now, actor],
            )
            .map_err(sql_unavailable)?;
            ApplicationRevocation::AccessToken {
                principal_id,
                access_id,
                token_id,
            }
        } else if let Some((key_id, principal_id, access_id)) = tx
            .query_row(
                "SELECT k.key_id, k.principal_id, a.access_id FROM access_keys k
             JOIN application_access a ON a.access_id = k.application_access_id
             WHERE k.key_hash = ?1 AND k.origin = 'application' AND a.application_id = ?2",
                params![token_hash, application_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                },
            )
            .optional()
            .map_err(sql_unavailable)?
        {
            tx.execute(
                "UPDATE access_keys SET revoked_at = COALESCE(revoked_at, ?2),
                 revoked_by = COALESCE(revoked_by, ?3) WHERE key_id = ?1",
                params![key_id, now, actor],
            )
            .map_err(sql_unavailable)?;
            ApplicationRevocation::AccessKey {
                principal_id,
                access_id,
                key_id,
            }
        } else if let Some(grant) = confidential_grant_by_hash(&tx, &token_hash)?
            && let Some(access) = access_by(&tx, "a.access_id", &grant.access_id, &now)?
                .filter(|access| access.application_id == application_id)
        {
            let has_other_grants: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM application_grants
                      WHERE access_id = ?1 AND grant_id <> ?2)",
                    params![grant.access_id, grant.grant_id],
                    |row| row.get(0),
                )
                .map_err(sql_unavailable)?;
            let (revoked_tokens, row_removed) = if has_other_grants {
                (end_grant(&tx, &grant.grant_id, &actor, &now)?, false)
            } else {
                disconnect_access(&tx, &access, &actor, &now)?
            };
            ApplicationRevocation::Access {
                access,
                grant_id: grant.grant_id,
                revoked_tokens,
                row_removed,
            }
        } else {
            ApplicationRevocation::Unknown
        };
        tx.commit().map_err(sql_unavailable)?;
        Ok(outcome)
    }

    pub fn list_application_access(
        &self,
        principal: &str,
    ) -> Result<Vec<ApplicationAccessRecord>, ManagedStoreError> {
        validate_principal_id(principal)?;
        let mut conn = self.connection.lock().unwrap();
        let tx = conn.transaction().map_err(sql_unavailable)?;
        principal_by_id_without_groups(&tx, principal)?;
        let now = Utc::now();
        let mut records = {
            let mut statement = tx
                .prepare(&format!(
                    "SELECT {ACCESS_COLUMNS} FROM application_access a
                     WHERE a.principal_id = ?2 ORDER BY a.application_id, a.access_id"
                ))
                .map_err(sql_unavailable)?;
            collect_rows(
                statement
                    .query_map(
                        params![normalized_timestamp(now), principal],
                        access_from_row,
                    )
                    .map_err(sql_unavailable)?,
            )?
        };
        for access in &mut records {
            project_access_grants(&tx, access, now, &self.application_idle_ttls)?;
        }
        tx.commit().map_err(sql_unavailable)?;
        Ok(records)
    }

    /// Applies an actual settings change with one version increment and ends
    /// the access's Broker tokens. Keys end only when the update disables the
    /// access. Writes nothing when the requested settings already hold.
    /// Returns the access before and after, read in the transaction.
    pub fn update_application_access(
        &self,
        principal: &str,
        access_id: &str,
        update: ApplicationAccessUpdate,
        expected_version: i64,
        updated_by: &str,
    ) -> Result<(ApplicationAccessRecord, ApplicationAccessRecord), ManagedStoreError> {
        validate_principal_id(principal)?;
        validate_canonical_uuid(access_id, "application access ID")?;
        validate_actor(updated_by)?;
        if expected_version < 1 {
            return Err(input_invalid("expectedVersion must be positive"));
        }
        if update.enabled.is_none() && update.read_only.is_none() {
            return Err(input_invalid(
                "application access update requires enabled or readOnly",
            ));
        }
        let observed_at = Utc::now();
        let now = normalized_timestamp(observed_at);
        let mut conn = self.connection.lock().unwrap();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_unavailable)?;
        principal_by_id_without_groups(&tx, principal)?;
        let mut before = access_for_principal(&tx, principal, access_id, &now)?;
        project_access_grants(&tx, &mut before, observed_at, &self.application_idle_ttls)?;
        if before.version != expected_version {
            return Err(ManagedStoreError::VersionConflict);
        }
        let enabled = update.enabled.unwrap_or(before.enabled);
        let read_only = update.read_only.unwrap_or(before.read_only);
        if (enabled, read_only) != (before.enabled, before.read_only) {
            tx.execute(
                "UPDATE application_access SET enabled = ?2, read_only = ?3,
                 version = version + 1, updated_at = ?4, updated_by = ?5 WHERE access_id = ?1",
                params![access_id, enabled, read_only, now, updated_by],
            )
            .map_err(sql_unavailable)?;
            revoke_linked(
                &tx,
                "broker_tokens",
                "application_access_id",
                access_id,
                updated_by,
                &now,
            )?;
            if !enabled {
                revoke_linked(
                    &tx,
                    "access_keys",
                    "application_access_id",
                    access_id,
                    updated_by,
                    &now,
                )?;
            }
        }
        let mut after = access_for_principal(&tx, principal, access_id, &now)?;
        project_access_grants(&tx, &mut after, observed_at, &self.application_idle_ttls)?;
        tx.commit().map_err(sql_unavailable)?;
        Ok((before, after))
    }

    /// The person ends their own consent: the refresh token and live tokens
    /// end. Returns the access as it was and whether its row was removed; a
    /// row carrying an administrator's restriction is kept, disconnected, so
    /// that removing and approving again cannot lift the restriction. An
    /// access that is not connected is not found.
    pub fn disconnect_application_access(
        &self,
        principal: &str,
        access_id: &str,
        actor: &str,
    ) -> Result<(ApplicationAccessRecord, bool), ManagedStoreError> {
        validate_principal_id(principal)?;
        validate_canonical_uuid(access_id, "application access ID")?;
        validate_actor(actor)?;
        let observed_at = Utc::now();
        let now = normalized_timestamp(observed_at);
        let mut conn = self.connection.lock().unwrap();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_unavailable)?;
        principal_by_id_without_groups(&tx, principal)?;
        let mut previous = access_for_principal(&tx, principal, access_id, &now)?;
        project_access_grants(&tx, &mut previous, observed_at, &self.application_idle_ttls)?;
        if !previous.connected {
            return Err(ManagedStoreError::ApplicationAccessNotFound);
        }
        let (_, row_removed) = disconnect_access(&tx, &previous, actor, &now)?;
        tx.commit().map_err(sql_unavailable)?;
        Ok((previous, row_removed))
    }

    /// Ends a listed grant with its live credentials. Ending the last
    /// listed grant disconnects the access and cancels its pending codes.
    pub fn remove_application_grant(
        &self,
        principal: &str,
        access_id: &str,
        grant_id: &str,
        actor: &str,
    ) -> Result<ApplicationGrantRemoval, ManagedStoreError> {
        validate_principal_id(principal)?;
        validate_canonical_uuid(access_id, "application access ID")?;
        validate_canonical_uuid(grant_id, "application grant ID")?;
        validate_actor(actor)?;
        let mut conn = self.connection.lock().unwrap();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_unavailable)?;
        let observed_at = Utc::now();
        let now = normalized_timestamp(observed_at);
        let mut access = access_for_principal(&tx, principal, access_id, &now)?;
        project_access_grants(&tx, &mut access, observed_at, &self.application_idle_ttls)?;
        if !access.grants.iter().any(|grant| grant.grant_id == grant_id) {
            return Err(ManagedStoreError::ApplicationAccessNotFound);
        }
        let disconnected = access.grants.len() == 1;
        let (revoked_tokens, row_removed) = if disconnected {
            disconnect_access(&tx, &access, actor, &now)?
        } else {
            (end_grant(&tx, grant_id, actor, &now)?, false)
        };
        tx.commit().map_err(sql_unavailable)?;
        Ok(ApplicationGrantRemoval {
            access,
            revoked_tokens,
            disconnected,
            row_removed,
        })
    }

    /// An administrator removes the access, whatever its settings, with its
    /// grants and live credentials, fenced by `expected_version`.
    pub fn remove_application_access(
        &self,
        principal: &str,
        access_id: &str,
        expected_version: i64,
        actor: &str,
    ) -> Result<ApplicationAccessRecord, ManagedStoreError> {
        validate_principal_id(principal)?;
        validate_canonical_uuid(access_id, "application access ID")?;
        validate_actor(actor)?;
        if expected_version < 1 {
            return Err(input_invalid("expectedVersion must be positive"));
        }
        let observed_at = Utc::now();
        let now = normalized_timestamp(observed_at);
        let mut conn = self.connection.lock().unwrap();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_unavailable)?;
        principal_by_id_without_groups(&tx, principal)?;
        let mut previous = access_for_principal(&tx, principal, access_id, &now)?;
        project_access_grants(&tx, &mut previous, observed_at, &self.application_idle_ttls)?;
        if expected_version != previous.version {
            return Err(ManagedStoreError::VersionConflict);
        }
        end_access_grants(&tx, access_id, actor, &now)?;
        tx.execute(
            "DELETE FROM application_access WHERE access_id = ?1",
            [access_id],
        )
        .map_err(sql_unavailable)?;
        tx.commit().map_err(sql_unavailable)?;
        Ok(previous)
    }

    /// Ends credentials their current registration would no longer allow,
    /// including credentials of grants whose original client no longer
    /// matches. The grant itself remains available for management.
    pub fn reconcile_application_tokens(
        &self,
        registration: &dyn Fn(&str) -> Option<ApplicationRegistration>,
        unlisted_client_id_remains_unlisted: &dyn Fn(&str) -> bool,
    ) -> Result<Vec<ApplicationTokenReconciliation>, ManagedStoreError> {
        let now = normalized_now_string();
        let mut conn = self.connection.lock().unwrap();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_unavailable)?;
        let live = live_application_credentials(&tx, &now)?;
        let mut registrations = BTreeMap::<String, Option<ApplicationRegistration>>::new();
        let mut ended = BTreeMap::new();
        for credential in live {
            let application_id = &credential.application_id;
            let current = registrations
                .entry(application_id.clone())
                .or_insert_with(|| {
                    registration(application_id)
                        .filter(|current| current.application_id == *application_id)
                });
            let reason = match current.as_ref() {
                None => ApplicationTokenReconciliationReason::RegistrationRemoved,
                Some(current)
                    if !credential.matches_client(current, unlisted_client_id_remains_unlisted) =>
                {
                    ApplicationTokenReconciliationReason::ClientChanged
                }
                Some(current) => match current.terms.as_ref() {
                    None => ApplicationTokenReconciliationReason::ConnectingDisabled,
                    Some(terms)
                        if credential
                            .broker_scopes
                            .as_deref()
                            .is_some_and(|scopes| !token_within_terms(scopes, terms)) =>
                    {
                        ApplicationTokenReconciliationReason::RegistrationNarrowed
                    }
                    Some(_) => continue,
                },
            };
            let (table, id_column) = if credential.broker_scopes.is_some() {
                ("broker_tokens", "token_id")
            } else {
                ("access_keys", "key_id")
            };
            let count = revoke_linked(
                &tx,
                table,
                id_column,
                &credential.id,
                "system:application_registration",
                &now,
            )?;
            *ended
                .entry((credential.application_id, reason))
                .or_insert(0) += count;
        }
        tx.commit().map_err(sql_unavailable)?;
        Ok(ended
            .into_iter()
            .map(
                |((application_id, reason), revoked_tokens)| ApplicationTokenReconciliation {
                    application_id,
                    reason,
                    revoked_tokens,
                },
            )
            .collect())
    }
}

struct LiveApplicationCredential {
    id: String,
    application_id: String,
    broker_scopes: Option<String>,
    rotates: Option<bool>,
    client_id: Option<String>,
}

impl LiveApplicationCredential {
    fn matches_client(
        &self,
        registration: &ApplicationRegistration,
        unlisted_client_id_remains_unlisted: &dyn Fn(&str) -> bool,
    ) -> bool {
        let Some(rotates) = self.rotates else {
            return true;
        };
        if rotates != (registration.client_type == ApplicationClientType::Public) {
            return false;
        }
        if self.application_id == UNLISTED_APPLICATION_ID {
            return self
                .client_id
                .as_deref()
                .is_some_and(unlisted_client_id_remains_unlisted);
        }
        self.client_id == registration.client_id
    }
}

fn live_application_credentials(
    conn: &Connection,
    now: &str,
) -> Result<Vec<LiveApplicationCredential>, ManagedStoreError> {
    let mut statement = conn
        .prepare(
            "SELECT t.token_id, a.application_id, t.scopes_json, g.rotates, g.client_id
             FROM broker_tokens t
             JOIN application_access a ON a.access_id = t.application_access_id
             LEFT JOIN application_grants g
               ON g.grant_id = t.application_grant_id AND g.access_id = a.access_id
             WHERE t.revoked_at IS NULL AND (t.expires_at IS NULL OR t.expires_at > ?1)
             UNION ALL
             SELECT k.key_id, a.application_id, NULL, g.rotates, g.client_id
             FROM access_keys k
             JOIN application_access a ON a.access_id = k.application_access_id
             LEFT JOIN application_grants g
               ON g.grant_id = k.application_grant_id AND g.access_id = a.access_id
             WHERE k.origin = 'application' AND k.revoked_at IS NULL
               AND (k.expires_at IS NULL OR k.expires_at > ?1)",
        )
        .map_err(sql_unavailable)?;
    collect_rows(
        statement
            .query_map([now], |row| {
                Ok(LiveApplicationCredential {
                    id: row.get(0)?,
                    application_id: row.get(1)?,
                    broker_scopes: row.get(2)?,
                    rotates: row.get(3)?,
                    client_id: row.get(4)?,
                })
            })
            .map_err(sql_unavailable)?,
    )
}

/// Whether the registration would still mint a token with these caveats: a
/// read-only level admits only read-only tokens, and the contexts and
/// services are exactly the registration's. Unreadable caveats are not.
fn token_within_terms(scopes: &str, terms: &crate::ApplicationAccessTerms) -> bool {
    let Ok(caveats) = serde_json::from_str::<Value>(scopes)
        .map_err(|_| ())
        .and_then(|scopes| AgentInvokeTokenCaveats::parse_stored(&scopes).map_err(|_| ()))
    else {
        return false;
    };
    let set = |values: &[String]| values.iter().cloned().collect::<BTreeSet<_>>();
    let contexts = caveats.allowed_execution_contexts.as_ref().map(|contexts| {
        contexts
            .iter()
            .map(ToString::to_string)
            .collect::<BTreeSet<_>>()
    });
    (caveats.read_only || !terms.read_only)
        && contexts == Some(set(&terms.allowed_execution_contexts))
        && caveats.allowed_services.as_deref().map(set)
            == terms.allowed_services.as_deref().map(set)
        && caveats.service_restrictions.is_none()
}

/// Ends a consent: its live credentials, codes and grants. The row goes
/// too unless it carries an administrator's restriction (disabled or
/// read-only), which then stays for a later approval to reuse. Returns the
/// tokens ended and whether the row was removed.
fn disconnect_access(
    conn: &Connection,
    access: &ApplicationAccessRecord,
    actor: &str,
    now: &str,
) -> Result<(u64, bool), ManagedStoreError> {
    let revoked = end_access_grants(conn, &access.access_id, actor, now)?;
    let unrestricted = access.enabled && !access.read_only;
    if unrestricted {
        conn.execute(
            "DELETE FROM application_access WHERE access_id = ?1",
            [&access.access_id],
        )
        .map_err(sql_unavailable)?;
    } else {
        conn.execute(
            "DELETE FROM application_authorization_codes WHERE access_id = ?1",
            [&access.access_id],
        )
        .map_err(sql_unavailable)?;
    }
    Ok((revoked, unrestricted))
}

fn pending_request(
    conn: &Connection,
    hasher: &BrokerTokenHasher,
    request_id: &str,
    now: &str,
) -> Result<PendingApplicationAuthorization, ManagedStoreError> {
    let invalid = || ManagedStoreError::ApplicationAuthorizationInvalid;
    if !valid_request_id(request_id) {
        return Err(invalid());
    }
    let hash = request_hash(request_id);
    let Some((application_id, client_id, stored_client_type, ciphertext, nonce, expires_at)) = conn
        .query_row(
            "SELECT application_id, client_id, client_type, encrypted_payload, encryption_nonce,
                    expires_at
             FROM application_authorization_requests
             WHERE request_hash = ?1 AND consumed_at IS NULL AND expires_at > ?2",
            params![hash, now],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                    row.get::<_, Vec<u8>>(4)?,
                    row.get(5)?,
                ))
            },
        )
        .optional()
        .map_err(sql_unavailable)?
    else {
        return Err(invalid());
    };
    let client_type = match stored_client_type.as_str() {
        "confidential" => ApplicationClientType::Confidential,
        "public" => ApplicationClientType::Public,
        _ => return Err(invalid()),
    };
    if nonce.len() != 12 {
        return Err(invalid());
    }
    let plaintext = request_payload_cipher(hasher, request_id)?
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &ciphertext,
                aad: &hash,
            },
        )
        .map_err(|_| invalid())?;
    let crate::ObjectOnly(parameters): crate::ObjectOnly<ApplicationAuthorizationParameters> =
        serde_json::from_slice(&plaintext).map_err(|_| invalid())?;
    validate_parameters(client_type, &parameters).map_err(|_| invalid())?;
    Ok(PendingApplicationAuthorization {
        application_id,
        client_id,
        client_type,
        parameters,
        expires_at,
    })
}

struct MintConfig<'a> {
    registration: Option<&'a ApplicationRegistration>,
    access_key_types: &'a AccessKeyTypes,
    usernames: &'a AccountUsernamePolicy,
    installed_idle_ttl: Option<u64>,
    idle_ttls: &'a BTreeMap<String, u64>,
}

struct ConsumedCode {
    access_id: String,
    redirect_uri: String,
    code_challenge: String,
    resource: Option<String>,
}

fn consume_code(
    conn: &Connection,
    code_hash: &str,
    registration: &ApplicationRegistration,
    now: &str,
) -> Result<Option<ConsumedCode>, ManagedStoreError> {
    conn.query_row(
        "UPDATE application_authorization_codes SET consumed_at = ?2
         WHERE code_hash = ?1 AND consumed_at IS NULL AND expires_at > ?2
           AND application_id = ?3 AND client_id = ?4 AND client_type = ?5
         RETURNING access_id, redirect_uri, code_challenge, resource",
        params![
            code_hash,
            now,
            registration.application_id,
            registration.client_id(),
            registration.client_type.as_str(),
        ],
        |row| {
            Ok(ConsumedCode {
                access_id: row.get(0)?,
                redirect_uri: row.get(1)?,
                code_challenge: row.get(2)?,
                resource: row.get(3)?,
            })
        },
    )
    .optional()
    .map_err(sql_unavailable)
}

struct MintedGrant {
    grant_id: String,
    refresh_token: Option<String>,
    replaced_tokens: u64,
    evicted_grant: Option<ApplicationGrantEviction>,
    ended_oldest_broker_token: bool,
}

/// Creates a grant in the same transaction as its first Broker token.
fn exchange_for_grant(
    conn: &Connection,
    hasher: &BrokerTokenHasher,
    access: &ApplicationAccessRecord,
    registration: &ApplicationRegistration,
    resource: Option<&str>,
    now: DateTime<Utc>,
) -> Result<MintedGrant, ManagedStoreError> {
    let current = normalized_timestamp(now);
    let (refresh_token, handle_hash, replaced_tokens, evicted_grant) = match registration
        .client_type
    {
        ApplicationClientType::Confidential => {
            conn.execute(
                "DELETE FROM application_authorization_codes WHERE access_id = ?1",
                [&access.access_id],
            )
            .map_err(sql_unavailable)?;
            let replaced =
                end_access_grants(conn, &access.access_id, &access.principal_id, &current)?;
            (
                generate_application_secret(REFRESH_TOKEN_PREFIX),
                None,
                replaced,
                None,
            )
        }
        ApplicationClientType::Public => {
            let evicted = evict_application_grant(conn, &access.access_id, &current)?;
            let (refresh_token, handle_hash) = application_refresh::issue_refresh_token(hasher)?;
            (refresh_token, Some(handle_hash), 0, evicted)
        }
    };
    // Keep actual recency when exchanges occur within the same second.
    // Access-level timestamps retain their existing representation.
    let grant_time = if handle_hash.is_some() {
        now.to_rfc3339_opts(SecondsFormat::Nanos, true)
    } else {
        current.clone()
    };
    let grant_id = Uuid::new_v4().to_string();
    conn.execute(
        "INSERT INTO application_grants
         (grant_id, access_id, rotates, client_id, resource, created_at, last_used_at,
          refresh_token_hash, refresh_handle_hash)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, ?7, ?8)",
        params![
            grant_id,
            access.access_id,
            handle_hash.is_some(),
            registration.client_id,
            resource,
            grant_time,
            hasher.hash(&refresh_token)?,
            handle_hash,
        ],
    )
    .map_err(sql_unavailable)?;
    conn.execute(
        "UPDATE application_access SET connected_at = ?2, last_used_at = ?2 WHERE access_id = ?1",
        params![access.access_id, current],
    )
    .map_err(sql_unavailable)?;
    Ok(MintedGrant {
        grant_id,
        refresh_token: Some(refresh_token),
        replaced_tokens,
        evicted_grant,
        ended_oldest_broker_token: false,
    })
}

fn evict_application_grant(
    conn: &Connection,
    access_id: &str,
    now: &str,
) -> Result<Option<ApplicationGrantEviction>, ManagedStoreError> {
    let previous: Option<(String, Option<String>)> = conn
        .query_row(
            "SELECT grant_id, client_id FROM application_grants
             WHERE access_id = ?1
               AND (SELECT COUNT(*) FROM application_grants WHERE access_id = ?1) >= ?2
             ORDER BY RTRIM(last_used_at, 'Z'), RTRIM(created_at, 'Z'), grant_id LIMIT 1",
            params![access_id, APPLICATION_ACCESS_MAX_GRANTS],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(sql_unavailable)?;
    let Some((grant_id, client_id)) = previous else {
        return Ok(None);
    };
    let revoked_tokens = end_grant(conn, &grant_id, "system:application_grant_limit", now)?;
    Ok(Some(ApplicationGrantEviction {
        grant_id,
        client_id,
        revoked_tokens,
    }))
}

enum MintSource {
    Code(Option<String>),
    ConfidentialRefresh(ConfidentialGrant, ApplicationTokenTarget),
    InstalledRefresh(
        application_refresh::InstalledRefresh,
        Option<application_refresh::SealedSecret>,
    ),
}

fn mint_tx(
    directory_on: bool,
    tx: &rusqlite::Transaction<'_>,
    hasher: &BrokerTokenHasher,
    application_id: &str,
    config: MintConfig<'_>,
    grant: ApplicationGrant<'_>,
    now: DateTime<Utc>,
) -> Result<Result<ApplicationMint, ApplicationGrantRefused>, ManagedStoreError> {
    let registration = config.registration;
    let current = normalized_timestamp(now);
    let refused = |refusal, access: Option<&ApplicationAccessRecord>| {
        Ok(Err(ApplicationGrantRefused {
            refusal,
            principal_id: access.map(|access| access.principal_id.clone()),
            access_id: access.map(|access| access.access_id.clone()),
            ended_grant: None,
        }))
    };
    let (access, source) = match grant {
        ApplicationGrant::AuthorizationCode {
            code,
            redirect_uri,
            code_verifier,
        } => {
            if !valid_application_secret(AUTHORIZATION_CODE_PREFIX, code) {
                return refused(ApplicationGrantRefusal::GrantInvalid, None);
            }
            let Some(registration) = registration else {
                return refused(ApplicationGrantRefusal::GrantInvalid, None);
            };
            let Some(code) = consume_code(tx, &hasher.hash(code)?, registration, &current)? else {
                return refused(ApplicationGrantRefusal::GrantInvalid, None);
            };
            if application_id == UNLISTED_APPLICATION_ID {
                purge(tx, now, config.idle_ttls)?;
            }
            let access = access_by(tx, "a.access_id", &code.access_id, &current)?;
            let computed = URL_SAFE_NO_PAD.encode(Sha256::digest(code_verifier.as_bytes()));
            let redirect_mismatch = match redirect_uri {
                Some(redirect_uri) => redirect_uri != code.redirect_uri,
                None => registration.client_type != ApplicationClientType::Public,
            };
            if redirect_mismatch
                || !registration.accepts_redirect_uri(&code.redirect_uri)
                || !valid_code_verifier(code_verifier)
                || !constant_time_eq(computed.as_bytes(), code.code_challenge.as_bytes())
            {
                return refused(ApplicationGrantRefusal::GrantInvalid, access.as_ref());
            }
            (access, MintSource::Code(code.resource))
        }
        ApplicationGrant::RefreshToken {
            refresh_token,
            target,
        } => {
            if registration.is_some_and(|r| r.client_type == ApplicationClientType::Public)
                || !valid_application_secret(REFRESH_TOKEN_PREFIX, refresh_token)
            {
                return refused(ApplicationGrantRefusal::GrantInvalid, None);
            }
            let Some(grant) = confidential_grant_by_hash(tx, &hasher.hash(refresh_token)?)? else {
                return refused(ApplicationGrantRefusal::GrantInvalid, None);
            };
            let access = access_by(tx, "a.access_id", &grant.access_id, &current)?;
            (access, MintSource::ConfidentialRefresh(grant, target))
        }
        ApplicationGrant::RotatingRefreshToken {
            refresh_token,
            resource_valid,
        } => {
            use application_refresh::RefreshClassification;

            let Some(registration) =
                registration.filter(|r| r.client_type == ApplicationClientType::Public)
            else {
                return refused(ApplicationGrantRefusal::GrantInvalid, None);
            };
            let (refresh, retry) = match application_refresh::classify_refresh(
                tx,
                hasher,
                registration,
                refresh_token,
                config.installed_idle_ttl,
                now,
            )? {
                RefreshClassification::Unknown | RefreshClassification::Superseded => {
                    return refused(ApplicationGrantRefusal::GrantInvalid, None);
                }
                RefreshClassification::Current(refresh) => (refresh, None),
                RefreshClassification::Retry(refresh, sealed) => (refresh, Some(sealed)),
                RefreshClassification::Reuse(grant) => {
                    let revoked_tokens = end_grant(
                        tx,
                        &grant.grant_id,
                        "system:application_refresh_reuse",
                        &current,
                    )?;
                    return Ok(Err(ApplicationGrantRefused {
                        refusal: ApplicationGrantRefusal::RefreshTokenReuse,
                        principal_id: Some(grant.principal_id),
                        access_id: Some(grant.access_id),
                        ended_grant: Some(ApplicationGrantEviction {
                            grant_id: grant.grant_id,
                            client_id: registration.client_id.clone(),
                            revoked_tokens,
                        }),
                    }));
                }
            };
            let access = access_by(tx, "a.access_id", &refresh.grant.access_id, &current)?;
            if !resource_valid {
                return refused(ApplicationGrantRefusal::ResourceInvalid, access.as_ref());
            }
            (access, MintSource::InstalledRefresh(refresh, retry))
        }
    };
    let Some(access) = access.filter(|access| access.application_id == application_id) else {
        return refused(ApplicationGrantRefusal::GrantInvalid, None);
    };
    let Some((registration, terms)) = registration.and_then(|registration| {
        registration
            .terms
            .as_ref()
            .map(|terms| (registration, terms))
    }) else {
        return refused(
            ApplicationGrantRefusal::ApplicationUnavailable,
            Some(&access),
        );
    };
    if !access.enabled {
        return refused(ApplicationGrantRefusal::AccessDisabled, Some(&access));
    }
    let principal = principal_by_id_without_groups(tx, &access.principal_id)?;
    if principal.kind != "user" || principal.status != "active" {
        return refused(ApplicationGrantRefusal::PrincipalUnavailable, Some(&access));
    }
    let refresh_retry = matches!(&source, MintSource::InstalledRefresh(_, Some(_)));
    let minted = match source {
        MintSource::Code(resource) => {
            exchange_for_grant(tx, hasher, &access, registration, resource.as_deref(), now)?
        }
        MintSource::InstalledRefresh(refresh, retry) => {
            let idle_ttl = config
                .installed_idle_ttl
                .unwrap_or(terms.refresh_idle_ttl_seconds);
            if rotating_grant_lapsed(&refresh.grant.last_used_at, now, idle_ttl)? {
                return refused(ApplicationGrantRefusal::RefreshTokenIdle, Some(&access));
            }
            application_refresh::refresh_for_mint(tx, hasher, refresh, retry, now)?
        }
        MintSource::ConfidentialRefresh(refresh_grant, target) => {
            let idle_from = DateTime::parse_from_rfc3339(&refresh_grant.last_used_at)
                .map_err(|_| {
                    ManagedStoreError::SchemaInvalid("application grant is invalid".into())
                })?
                .with_timezone(&Utc);
            let idle = i64::try_from(terms.refresh_idle_ttl_seconds).unwrap_or(i64::MAX);
            if idle_from
                .checked_add_signed(Duration::seconds(idle))
                .is_some_and(|deadline| deadline <= now)
            {
                return refused(ApplicationGrantRefusal::RefreshTokenIdle, Some(&access));
            }
            if let ApplicationTokenTarget::AccessKey { broker_tools } = target {
                let minted = access_keys::mint_application_key(
                    directory_on,
                    tx,
                    hasher,
                    config.usernames,
                    config.access_key_types,
                    access_keys::ApplicationKeyRequest {
                        access: &access,
                        grant_id: &refresh_grant.grant_id,
                        terms,
                        broker_tools,
                    },
                    now,
                )?;
                let minted = match minted {
                    Ok(minted) => minted,
                    Err(refusal) => return refused(refusal, Some(&access)),
                };
                record_refresh_use(
                    tx,
                    &refresh_grant.grant_id,
                    &refresh_grant.access_id,
                    &current,
                    &current,
                )?;
                return Ok(Ok(ApplicationMint::AccessKey(minted)));
            }
            let live_broker_tokens: i64 = tx
                .query_row(
                    "SELECT COUNT(1) FROM broker_tokens WHERE application_access_id = ?1
                 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?2)",
                    params![access.access_id, current],
                    |row| row.get(0),
                )
                .map_err(sql_unavailable)?;
            if live_broker_tokens.max(0) as u64 >= APPLICATION_ACCESS_MAX_LIVE_TOKENS {
                return refused(ApplicationGrantRefusal::TokenLimit, Some(&access));
            }
            record_refresh_use(
                tx,
                &refresh_grant.grant_id,
                &refresh_grant.access_id,
                &current,
                &current,
            )?;
            MintedGrant {
                grant_id: refresh_grant.grant_id,
                refresh_token: None,
                replaced_tokens: 0,
                evicted_grant: None,
                ended_oldest_broker_token: false,
            }
        }
    };
    let read_only = terms.read_only || access.read_only;
    let scopes = token_scopes(terms, access.read_only);
    AgentInvokeTokenCaveats::parse_issuance_structure(&scopes)
        .map_err(|error| input_invalid(error.to_string()))?;
    let ttl = i64::try_from(terms.access_token_ttl_seconds)
        .ok()
        .filter(|seconds| *seconds > 0)
        .ok_or_else(|| input_invalid("application access token lifetime is invalid"))?;
    let token = generate_broker_token(&BrokerTokenClass::AgentInvoke);
    let token_id = Uuid::new_v4().to_string();
    tx.execute(
        "INSERT INTO broker_tokens
         (token_id, token_hash, principal_id, name, token_class, scopes_json, created_at,
          expires_at, revoked_at, revoked_by, last_used_at, created_by, application_access_id,
          application_grant_id)
         VALUES (?1, ?2, ?3, ?4, 'agent_invoke', ?5, ?6, ?7, NULL, NULL, NULL, ?3, ?8, ?9)",
        params![
            token_id,
            hasher.hash(&token)?,
            access.principal_id,
            format!("Application {application_id}"),
            scopes.to_string(),
            now_string(),
            normalized_timestamp(now + Duration::seconds(ttl)),
            access.access_id,
            minted.grant_id,
        ],
    )
    .map_err(sql_unavailable)?;
    let access = access_by(tx, "a.access_id", &access.access_id, &current)?
        .ok_or(ManagedStoreError::ApplicationAccessNotFound)?;
    Ok(Ok(ApplicationMint::Broker(ApplicationTokenMint {
        token,
        record: broker_token_by_id(tx, &token_id)?,
        refresh_token: minted.refresh_token,
        principal_name: application_principal_name(
            principal.display_name.as_deref(),
            &principal.principal_id,
        ),
        access,
        grant_id: minted.grant_id,
        client_id: registration.client_id.clone(),
        read_only,
        expires_in_seconds: terms.access_token_ttl_seconds,
        replaced_tokens: minted.replaced_tokens,
        evicted_grant: minted.evicted_grant,
        ended_oldest_broker_token: minted.ended_oldest_broker_token,
        refresh_retry,
    })))
}

/// Limits shared by application Broker tokens and forwarded application keys.
pub(super) fn token_scopes(terms: &crate::ApplicationAccessTerms, access_read_only: bool) -> Value {
    let mut scopes = serde_json::json!({
        "readOnly": terms.read_only || access_read_only,
        "allowedExecutionContexts": terms.allowed_execution_contexts,
    });
    if let Some(services) = &terms.allowed_services {
        scopes["allowedServices"] = serde_json::json!(services);
    }
    scopes
}

/// The name an application shows for the person: their display name, at most
/// 256 characters, or their principal ID when they have none. Never empty.
fn application_principal_name(display_name: Option<&str>, principal_id: &str) -> String {
    display_name
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(|name| name.chars().take(256).collect())
        .unwrap_or_else(|| principal_id.to_string())
}

pub(super) fn check_rows(conn: &Connection) -> Result<(), ManagedStoreError> {
    let invalid: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM application_access a JOIN principals p
               ON p.principal_id = a.principal_id WHERE p.kind <> 'user')
             OR EXISTS(SELECT 1 FROM broker_tokens
               WHERE application_access_id IS NOT NULL AND token_class <> 'agent_invoke')",
            [],
            |row| row.get(0),
        )
        .map_err(sql_unavailable)?;
    if invalid {
        return Err(ManagedStoreError::SchemaInvalid(
            "application access is invalid".into(),
        ));
    }
    Ok(())
}

pub(super) fn validate_structure(conn: &Connection) -> Result<(), ManagedStoreError> {
    if conn.is_autocommit() {
        let tx = conn.unchecked_transaction().map_err(sql_unavailable)?;
        validate_structure(&tx)?;
        tx.commit().map_err(sql_unavailable)?;
        return Ok(());
    }
    imported_store::validate_structure_through(conn, MANAGED_STORE_APPLICATION_ACCESS_VERSION)?;
    agent_token_issuance::validate_context_rows(conn)?;
    imported_gateway_routes::check_rows(conn)?;
    microsoft_enrollments::check_rows(conn)?;
    check_rows(conn)
}

#[cfg(test)]
#[path = "application_access_tests.rs"]
mod tests;

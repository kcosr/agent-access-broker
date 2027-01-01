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
mod deadlines;
#[path = "application_snapshot.rs"]
mod snapshot;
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
    /// Current renewal deadline when the sign-in is eligible for renewal.
    pub refresh_idle_deadline: Option<String>,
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

fn access_from_row(row: &Record) -> Decoded<ApplicationAccessRecord> {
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

fn stored_instant(value: &str) -> Result<DateTime<Utc>, ManagedStoreError> {
    DateTime::parse_from_rfc3339(value)
        .map(|time| time.with_timezone(&Utc))
        .map_err(|_| ManagedStoreError::SchemaInvalid("application timestamp is invalid".into()))
}

// Bulk counts, revocations and retention run inside PostgreSQL. Keep the
// literal text in storage. Casting the full value to a timestamp rounds at
// six decimal places and can even advance to the next second. Compare the
// UTC minute and nanoseconds within it, including second 60. A numeric
// offset is an interval here so the session time zone is irrelevant.
// Chrono accepts a year zero (PostgreSQL's 1 BC), lowercase separators,
// U+2212 for an offset minus sign and extra digits beyond nanoseconds.
// Only fixed column names and bind placeholders enter this expression.
fn instant_sql(value: &str) -> String {
    const SHAPE: &str = concat!(
        "^[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt ]([01][0-9]|2[0-3]):",
        "[0-5][0-9]:([0-5][0-9]|60)([.][0-9]+)?([Zz]|[+\u{2212}-]([01][0-9]|2[0-3]):[0-5][0-9])$"
    );
    format!(
        "((CASE WHEN {value} IS NULL THEN NULL
                WHEN {value} !~ '{SHAPE}' THEN 'invalid application timestamp'
                WHEN left({value}, 4) = '0000' THEN '0001' || substr({value}, 5, 12) || ' BC'
                ELSE left({value}, 16) END)::timestamp
           - CASE WHEN right({value}, 1) IN ('Z', 'z') THEN interval '0'
                  ELSE replace(right({value}, 6), '\u{2212}', '-')::interval END,
          (substr({value}, 18, 2) ||
           rpad(coalesce(substring({value} FROM '[.]([0-9]+)'), ''), 9, '0'))::bigint)"
    )
}

fn live_sql(prefix: &str, at: &str) -> String {
    let expires = format!("{prefix}expires_at");
    format!(
        "{prefix}revoked_at IS NULL AND ({expires} IS NULL OR {} > {})",
        instant_sql(&expires),
        instant_sql(at)
    )
}

// A numeric offset can move the displayed date at most one day ahead.
// Exclude later dates before parsing timestamps during global sweeps. The
// exact predicate still decides every deletion, including the cutoff day.
fn past_candidate_limit(cutoff: DateTime<Utc>) -> String {
    (cutoff + Duration::days(2)).date_naive().to_string()
}

fn access_columns() -> String {
    format!(
        "a.access_id, a.principal_id, a.application_id, a.enabled, a.read_only,
    a.version, EXISTS (SELECT 1 FROM application_grants g WHERE g.access_id = a.access_id),
    a.created_at, a.connected_at, a.updated_at,
    a.updated_by, a.last_used_at,
    (SELECT COUNT(1) FROM broker_tokens t WHERE t.application_access_id = a.access_id
       AND {})
    + (SELECT COUNT(1) FROM access_keys k WHERE k.application_access_id = a.access_id
       AND k.origin = 'application' AND {})",
        live_sql("t.", "$1"),
        live_sql("k.", "$1")
    )
}

async fn access_by(
    conn: &Session,
    condition: &str,
    value: &str,
    now: DateTime<Utc>,
) -> Result<Option<ApplicationAccessRecord>, ManagedStoreError> {
    conn.fetch_optional(
        &format!(
            "SELECT {} FROM application_access a WHERE {condition} = $2",
            access_columns()
        ),
        bind![now.to_rfc3339(), value],
        access_from_row,
    )
    .await
    .map_err(sql_unavailable)
}

async fn access_for_principal(
    conn: &Session,
    principal: &str,
    access_id: &str,
    now: DateTime<Utc>,
) -> Result<ApplicationAccessRecord, ManagedStoreError> {
    access_by(conn, "a.access_id", access_id, now)
        .await?
        .filter(|access| access.principal_id == principal)
        .ok_or(ManagedStoreError::ApplicationAccessNotFound)
}

/// The fields needed for one application key's resolution. Counting a
/// user's other keys and Broker tokens belongs to management reads.
pub(super) struct KeyAccess {
    pub(super) access_id: String,
    pub(super) application_id: String,
    pub(super) enabled: bool,
    pub(super) read_only: bool,
    pub(super) version: i64,
}

/// Require the original grant and access. The key keeps both links
/// after the access or grant is removed.
pub(super) async fn key_access(
    conn: &Session,
    key_id: &str,
) -> Result<Option<KeyAccess>, ManagedStoreError> {
    conn.fetch_optional(
        "SELECT a.access_id, a.application_id, a.enabled, a.read_only, a.version
         FROM application_access a
         JOIN access_keys k ON k.application_access_id = a.access_id
         JOIN application_grants g ON g.grant_id = k.application_grant_id
           AND g.access_id = a.access_id
         WHERE k.key_id = $1 AND g.rotates = 0 AND g.client_id IS NULL",
        bind![key_id],
        |row| {
            Ok(KeyAccess {
                access_id: row.get(0)?,
                application_id: row.get(1)?,
                enabled: row.get(2)?,
                read_only: row.get(3)?,
                version: row.get(4)?,
            })
        },
    )
    .await
    .map_err(sql_unavailable)
}

/// Set-based equivalent of [`key_access`] for batch proof verification inside
/// one read snapshot.
pub(super) async fn key_access_batch(
    conn: &Session,
    key_ids: &[String],
) -> Result<BTreeMap<String, KeyAccess>, ManagedStoreError> {
    if key_ids.is_empty() {
        return Ok(BTreeMap::new());
    }
    let key_ids = key_ids.to_vec();
    let rows = collect_rows(
        conn.fetch(
            "SELECT k.key_id, a.access_id, a.application_id, a.enabled, a.read_only, a.version
             FROM main.application_access a
             JOIN main.access_keys k ON k.application_access_id = a.access_id
             JOIN main.application_grants g ON g.grant_id = k.application_grant_id
               AND g.access_id = a.access_id
             WHERE k.key_id = ANY($1::text[]) AND g.rotates = 0 AND g.client_id IS NULL",
            bind![key_ids],
            |row| {
                Ok((
                    row.get::<String>(0)?,
                    KeyAccess {
                        access_id: row.get(1)?,
                        application_id: row.get(2)?,
                        enabled: row.get(3)?,
                        read_only: row.get(4)?,
                        version: row.get(5)?,
                    },
                ))
            },
        )
        .await
        .map_err(sql_unavailable)?,
    )?;
    let mut map = BTreeMap::new();
    for (key_id, access) in rows {
        map.insert(key_id, access);
    }
    Ok(map)
}

/// Ends the grants and every live credential of the access.
async fn end_access_grants(
    conn: &Session,
    access_id: &str,
    actor: &str,
    now: DateTime<Utc>,
) -> Result<u64, ManagedStoreError> {
    let ended =
        revoke_linked_credentials(conn, "application_access_id", access_id, actor, now).await?;
    conn.execute(
        "DELETE FROM application_grants WHERE access_id = $1",
        bind![access_id],
    )
    .await
    .map_err(sql_unavailable)?;
    Ok(ended)
}

async fn end_grant(
    conn: &Session,
    grant_id: &str,
    actor: &str,
    now: DateTime<Utc>,
) -> Result<u64, ManagedStoreError> {
    let ended =
        revoke_linked_credentials(conn, "application_grant_id", grant_id, actor, now).await?;
    conn.execute(
        "DELETE FROM application_grants WHERE grant_id = $1",
        bind![grant_id],
    )
    .await
    .map_err(sql_unavailable)?;
    Ok(ended)
}

struct ConfidentialGrant {
    grant_id: String,
    access_id: String,
    last_used_at: String,
}

async fn confidential_grant_by_hash(
    conn: &Session,
    token_hash: &str,
) -> Result<Option<ConfidentialGrant>, ManagedStoreError> {
    conn.fetch_optional(
        "SELECT grant_id, access_id, last_used_at FROM application_grants
         WHERE refresh_token_hash = $1 AND rotates = 0",
        bind![token_hash],
        |row| {
            Ok(ConfidentialGrant {
                grant_id: row.get(0)?,
                access_id: row.get(1)?,
                last_used_at: row.get(2)?,
            })
        },
    )
    .await
    .map_err(sql_unavailable)
}

async fn record_refresh_use(
    conn: &Session,
    grant_id: &str,
    access_id: &str,
    grant_time: &str,
    access_time: &str,
) -> Result<(), ManagedStoreError> {
    conn.execute(
        "UPDATE application_grants SET last_used_at = $2 WHERE grant_id = $1",
        bind![grant_id, grant_time],
    )
    .await
    .map_err(sql_unavailable)?;
    conn.execute(
        "UPDATE application_access SET last_used_at = $2 WHERE access_id = $1",
        bind![access_id, access_time],
    )
    .await
    .map_err(sql_unavailable)?;
    Ok(())
}

async fn revoke_linked_credentials(
    conn: &Session,
    link_column: &str,
    id: &str,
    actor: &str,
    now: DateTime<Utc>,
) -> Result<u64, ManagedStoreError> {
    let tokens = revoke_linked(conn, "broker_tokens", link_column, id, actor, now).await?;
    let keys = revoke_linked(conn, "access_keys", link_column, id, actor, now).await?;
    Ok(tokens + keys)
}

async fn revoke_linked(
    conn: &Session,
    table: &str,
    link_column: &str,
    id: &str,
    actor: &str,
    now: DateTime<Utc>,
) -> Result<u64, ManagedStoreError> {
    conn.execute(
        &format!(
            "UPDATE {table} SET revoked_at = $2, revoked_by = $3
             WHERE {link_column} = $1 AND {}",
            live_sql("", "$4")
        ),
        bind![id, normalized_timestamp(now), actor, now.to_rfc3339()],
    )
    .await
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
    let last_used_at = stored_instant(last_used_at)?;
    Ok(refresh_idle_cutoff(now, idle_ttl_seconds).is_some_and(|cutoff| last_used_at < cutoff))
}

fn grant_has_live_token_sql() -> String {
    format!(
        "EXISTS(SELECT 1 FROM broker_tokens t WHERE t.application_grant_id = g.grant_id
      AND {})",
        live_sql("t.", "$1")
    )
}

async fn grant_has_live_broker_token(
    conn: &Session,
    grant_id: &str,
    now: DateTime<Utc>,
) -> Result<bool, ManagedStoreError> {
    conn.fetch_one(
        &format!(
            "SELECT {} FROM application_grants g
             WHERE g.grant_id = $2",
            grant_has_live_token_sql()
        ),
        bind![now.to_rfc3339(), grant_id],
        |row| row.get(0),
    )
    .await
    .map_err(sql_unavailable)
}

async fn project_access_grants(
    conn: &Session,
    access: &mut ApplicationAccessRecord,
    now: DateTime<Utc>,
    idle_ttls: &BTreeMap<String, u64>,
) -> Result<(), ManagedStoreError> {
    if !access.connected {
        return Ok(());
    }
    let idle_ttl = idle_ttls.get(&access.application_id).copied();
    let grants = format!(
        "SELECT g.grant_id, g.rotates, g.client_id, g.resource, g.created_at, g.last_used_at,
                (SELECT COUNT(*) FROM broker_tokens t WHERE t.application_grant_id = g.grant_id
                   AND {}),
                (SELECT COUNT(*) FROM access_keys k WHERE k.application_grant_id = g.grant_id
                   AND k.origin = 'application' AND {})
             FROM application_grants g WHERE g.access_id = $2",
        live_sql("t.", "$1"),
        live_sql("k.", "$1")
    );
    let rows = conn
        .records(&grants, bind![now.to_rfc3339(), access.access_id])
        .await
        .map_err(sql_unavailable)?;
    let mut projected = Vec::with_capacity(rows.len());
    for row in rows {
        let rotates: bool = row.get(1).map_err(sql_unavailable)?;
        let last_used_at: String = row.get(5).map_err(sql_unavailable)?;
        let live_broker_tokens = row.get::<i64>(6).map_err(sql_unavailable)?.max(0) as u64;
        let lapsed = if let (true, Some(ttl)) = (rotates, idle_ttl) {
            rotating_grant_lapsed(&last_used_at, now, ttl)?
        } else {
            false
        };
        if lapsed && live_broker_tokens == 0 {
            continue;
        }
        let live_keys = row.get::<i64>(7).map_err(sql_unavailable)?.max(0) as u64;
        let created_at: String = row.get(4)?;
        projected.push((
            stored_instant(&created_at)?,
            ApplicationGrantRecord {
                grant_id: row.get(0).map_err(sql_unavailable)?,
                rotates,
                client_id: row.get(2).map_err(sql_unavailable)?,
                resource: row.get(3).map_err(sql_unavailable)?,
                created_at,
                last_used_at,
                refresh_idle_deadline: None,
                lapsed,
                live_token_count: live_broker_tokens + live_keys,
            },
        ));
    }
    projected
        .sort_unstable_by(|(a, left), (b, right)| (a, &left.grant_id).cmp(&(b, &right.grant_id)));
    access.grants = projected.into_iter().map(|(_, grant)| grant).collect();
    access.connected = !access.grants.is_empty();
    Ok(())
}

async fn purge_lapsed_grants(
    conn: &Session,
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
    let candidates = {
        let statement = &format!(
            "SELECT g.grant_id, a.application_id, g.last_used_at
                 FROM application_grants g
                 JOIN application_access a ON a.access_id = g.access_id
                 WHERE g.rotates = 1 AND g.last_used_at < $3 AND {} < {}
                   AND NOT {}",
            instant_sql("g.last_used_at"),
            instant_sql("$2"),
            grant_has_live_token_sql()
        );
        collect_rows(
            conn.fetch(
                statement,
                bind![
                    now.to_rfc3339(),
                    latest_cutoff.to_rfc3339(),
                    past_candidate_limit(latest_cutoff)
                ],
                |row| {
                    Ok((
                        row.get::<String>(0)?,
                        row.get::<String>(1)?,
                        row.get::<String>(2)?,
                    ))
                },
            )
            .await
            .map_err(sql_unavailable)?,
        )?
    };
    let delete = "DELETE FROM application_grants WHERE grant_id = $1";
    for (grant_id, application_id, last_used_at) in candidates {
        if let Some(&idle_ttl) = idle_ttls.get(&application_id)
            && rotating_grant_lapsed(&last_used_at, now, idle_ttl)?
        {
            conn.execute(delete, bind![grant_id])
                .await
                .map_err(sql_unavailable)?;
        }
    }
    Ok(())
}

/// Retention: used or expired requests and codes go at once, and
/// application-minted tokens once expired or revoked for the retention time.
///
/// This may sweep several owners without invalidating any usable request
/// identity. A deleted token is already revoked or past its expiry. The access
/// mapping survives while *any* token using it remains live, even a legacy
/// token owned by another principal. Keep that condition in sync with the
/// narrow invalidations in `snapshot::mint`.
async fn purge(
    conn: &Session,
    now: DateTime<Utc>,
    idle_ttls: &BTreeMap<String, u64>,
) -> Result<(), ManagedStoreError> {
    let current = now.to_rfc3339();
    let cutoff = now - Duration::seconds(APPLICATION_TOKEN_RETENTION_SECONDS);
    let expired = format!("{} <= {}", instant_sql("expires_at"), instant_sql("$1"));
    conn.execute(
        &format!("DELETE FROM application_authorization_requests WHERE {expired} OR consumed_at IS NOT NULL"),
        bind![current],
    ).await
    .map_err(sql_unavailable)?;
    conn.execute(
        &format!("DELETE FROM application_authorization_codes WHERE {expired}"),
        bind![current],
    )
    .await
    .map_err(sql_unavailable)?;
    application_refresh::purge_retired_tokens(conn, now).await?;
    purge_lapsed_grants(conn, now, idle_ttls).await?;
    // An access that is neither connected, awaiting its code exchange nor
    // restricted by an administrator records nothing.
    conn.execute(
        &format!(
            "DELETE FROM application_access
         WHERE enabled = 1 AND read_only = 0
           AND NOT EXISTS (SELECT 1 FROM application_grants g
             WHERE g.access_id = application_access.access_id)
           AND NOT EXISTS (SELECT 1 FROM application_authorization_codes c
             WHERE c.access_id = application_access.access_id)
           AND NOT EXISTS (SELECT 1 FROM broker_tokens t
             WHERE t.application_access_id = application_access.access_id
               AND {})
           AND NOT EXISTS (SELECT 1 FROM access_keys k
             WHERE k.application_access_id = application_access.access_id
               AND {})",
            live_sql("t.", "$1"),
            live_sql("k.", "$1")
        ),
        bind![current],
    )
    .await
    .map_err(sql_unavailable)?;
    let revoked = format!("{} <= {}", instant_sql("revoked_at"), instant_sql("$1"));
    for (table, selector) in [
        ("broker_tokens", "application_access_id IS NOT NULL"),
        ("access_keys", "origin = 'application'"),
    ] {
        conn.execute(
            &format!(
                "DELETE FROM {table} WHERE {selector}
                       AND ((revoked_at IS NOT NULL AND revoked_at < $2 AND {revoked})
                         OR (expires_at IS NOT NULL AND expires_at < $2 AND {expired}))"
            ),
            bind![cutoff.to_rfc3339(), past_candidate_limit(cutoff)],
        )
        .await?;
    }
    Ok(())
}

/// Why `principal` may not connect an application whose registration is
/// `connectable`, or `None` when they may.
async fn connect_denial(
    conn: &Session,
    principal: &str,
    application_id: &str,
    connectable: bool,
    now: DateTime<Utc>,
) -> Result<Option<ApplicationConnectDenial>, ManagedStoreError> {
    let record = principal_by_id_without_groups(conn, principal).await?;
    if record.kind != "user" {
        return Ok(Some(ApplicationConnectDenial::NotHuman));
    }
    if record.status != "active" {
        return Ok(Some(ApplicationConnectDenial::AccountDisabled));
    }
    if !connectable {
        return Ok(Some(ApplicationConnectDenial::ConnectingDisabled));
    }
    let existing = existing_access(conn, principal, application_id, now).await?;
    Ok(existing
        .filter(|access| !access.enabled)
        .map(|_| ApplicationConnectDenial::AccessDisabled))
}

async fn existing_access(
    conn: &Session,
    principal: &str,
    application_id: &str,
    now: DateTime<Utc>,
) -> Result<Option<ApplicationAccessRecord>, ManagedStoreError> {
    conn.fetch_optional(
        &format!(
            "SELECT {} FROM application_access a
             WHERE a.principal_id = $2 AND a.application_id = $3",
            access_columns()
        ),
        bind![now.to_rfc3339(), principal, application_id],
        access_from_row,
    )
    .await
    .map_err(sql_unavailable)
}

impl ManagedStore {
    pub(crate) fn with_application_idle_ttls(mut self, idle_ttls: BTreeMap<String, u64>) -> Self {
        self.application_idle_ttls = Arc::new(idle_ttls);
        self
    }

    /// Finds the issuing application of an already authenticated Broker
    /// token. This lookup is for presentation and performs no admission.
    pub async fn broker_token_application(
        &self,
        token_id: &str,
    ) -> Result<Option<String>, ManagedStoreError> {
        let conn = self.begin(Class::Snapshot).await?;
        let result = async {
            conn.fetch_optional(
                "SELECT a.application_id FROM broker_tokens t
                 JOIN application_access a ON a.access_id = t.application_access_id
                 WHERE t.token_id = $1 AND t.token_class = 'agent_invoke'",
                bind![token_id],
                |row| row.get(0),
            )
            .await
            .map_err(sql_unavailable)
        }
        .await;
        conn.finish(result).await
    }

    /// Stores a pending authorization request and returns its raw ID, which
    /// only the browser holds.
    pub async fn create_application_authorization_request(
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
        let tx = self.begin(Class::Exclusive).await?;
        let result = async {
            let now = Utc::now();
            let created_at = normalized_timestamp(now);
            let expires_at = normalized_timestamp(
                now + Duration::seconds(APPLICATION_AUTHORIZATION_REQUEST_TTL_SECONDS),
            );
            // A browser authorization can finish under an old configuration
            // snapshot. Only a fenced token exchange purges by configured TTLs.
            purge(&tx, now, &BTreeMap::new()).await?;
            let pending: i64 = tx
                .fetch_one(
                    "SELECT COUNT(1) FROM application_authorization_requests",
                    bind![],
                    |row| row.get(0),
                )
                .await
                .map_err(sql_unavailable)?;
            if pending as u64 >= APPLICATION_AUTHORIZATION_MAX_PENDING {
                // Commit the retention pass even when the remaining requests fill the queue.
                return Ok(None);
            }
            tx.execute(
                "INSERT INTO application_authorization_requests
             (request_hash, application_id, client_id, client_type, encrypted_payload,
              encryption_nonce, created_at, expires_at, consumed_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULL)",
                bind![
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
            .await
            .map_err(sql_unavailable)?;
            Ok(Some(request_id))
        }
        .await;
        tx.changing(request_snapshot::Change::ApplicationRetention)
            .finish(result)
            .await?
            .ok_or(ManagedStoreError::ApplicationAuthorizationCapacity)
    }

    /// The pending request `request_id` names. An unknown, used or expired
    /// request is one error.
    pub async fn application_authorization_request(
        &self,
        hasher: &BrokerTokenHasher,
        request_id: &str,
    ) -> Result<PendingApplicationAuthorization, ManagedStoreError> {
        let conn = self.begin(Class::Snapshot).await?;
        let result = pending_request(&conn, hasher, request_id, Utc::now()).await;
        conn.finish(result).await
    }

    /// Why `principal` may not connect `application_id`, or `None` when they
    /// may. `connectable` is whether the registration's level permits it.
    pub async fn application_connect_denial(
        &self,
        principal: &str,
        application_id: &str,
        connectable: bool,
    ) -> Result<Option<ApplicationConnectDenial>, ManagedStoreError> {
        validate_principal_id(principal)?;
        validate_application_id(application_id)?;
        let tx = self.begin(Class::Snapshot).await?;
        let result = connect_denial(&tx, principal, application_id, connectable, Utc::now()).await;
        tx.finish(result).await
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
    pub async fn decide_application_authorization(
        &self,
        hasher: &BrokerTokenHasher,
        request_id: &str,
        principal: &str,
        registration: &(dyn Fn(&str) -> Option<ApplicationRegistration> + Sync),
        approve: bool,
    ) -> Result<ApplicationAuthorizationDecision, ManagedStoreError> {
        validate_principal_id(principal)?;
        let tx = self.begin(Class::Exclusive).await?;
        let mut change = request_snapshot::Change::All;
        let result = async {
            let now = Utc::now();
            let current = normalized_timestamp(now);
            let pending = pending_request(&tx, hasher, request_id, now).await?;
            let registration = registration(&pending.client_id)
                .filter(|registration| pending.matches_registration(registration))
                .ok_or(ManagedStoreError::ApplicationAuthorizationInvalid)?;
            // The exclusive guard still protects the expiry checked above.
            let consumed = tx
                .execute(
                    "UPDATE application_authorization_requests SET consumed_at = $2
                 WHERE request_hash = $1 AND consumed_at IS NULL AND expires_at = $3",
                    bind![request_hash(request_id), current, pending.expires_at],
                )
                .await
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
                return Ok(decision);
            }
            if let Some(denial) = connect_denial(
                &tx,
                principal,
                &pending.application_id,
                registration.terms.is_some(),
                now,
            )
            .await?
            {
                return Err(ManagedStoreError::ApplicationAccessDenied(denial));
            }
            let access_id =
                match existing_access(&tx, principal, &pending.application_id, now).await? {
                    // The existing consent, its tokens and its settings stay as
                    // they are until the code is exchanged.
                    Some(existing) => existing.access_id,
                    None => {
                        let access_id = Uuid::new_v4().to_string();
                        tx.execute(
                            "INSERT INTO application_access
                     (access_id, principal_id, application_id, enabled, read_only, version,
                      created_at, connected_at, updated_at, updated_by, last_used_at)
                     VALUES ($1, $2, $3, 1, 0, 1, $4, $4, $4, $2, NULL)",
                            bind![access_id, principal, pending.application_id, current],
                        )
                        .await
                        .map_err(sql_unavailable)?;
                        change = snapshot::linked(&tx, principal, &access_id, None).await?;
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
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NULL)",
                bind![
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
            .await
            .map_err(sql_unavailable)?;
            decision.access = Some(access_for_principal(&tx, principal, &access_id, now).await?);
            decision.code = Some(code);
            Ok(decision)
        }
        .await;
        // A refused approval rolls back the tentative consumed_at. An
        // explicit cancellation is a successful decision and consumes it.
        tx.changing(change).finish(result).await
    }

    /// Exchanges a code or refresh token of `application_id` for a new agent
    /// token. `registration` is the application's current registration, or
    /// `None` when it is not registered; every condition is checked again in
    /// this transaction, including that a code's redirect URI is still
    /// registered. The client that owns a code spends it on its first
    /// presentation, whatever the outcome.
    pub async fn mint_application_token(
        &self,
        hasher: &BrokerTokenHasher,
        application_id: &str,
        registration: Option<&ApplicationRegistration>,
        access_key_types: &AccessKeyTypes,
        grant: ApplicationGrant<'_>,
    ) -> Result<Result<ApplicationMint, ApplicationGrantRefused>, ManagedStoreError> {
        validate_application_id(application_id)?;
        let usernames = self.account_username_policy();
        let tx = self.begin(Class::Exclusive).await?;
        let mut change = request_snapshot::Change::All;
        let result = async {
            let rotating_refresh = matches!(grant, ApplicationGrant::RotatingRefreshToken { .. });
            let registration =
                registration.filter(|registration| registration.application_id == application_id);
            let confidential_code_exchange =
                matches!(grant, ApplicationGrant::AuthorizationCode { .. })
                    && registration
                        .is_some_and(|r| r.client_type == ApplicationClientType::Confidential);
            let broker_tools_key = matches!(
                grant,
                ApplicationGrant::RefreshToken {
                    target: ApplicationTokenTarget::AccessKey { broker_tools: true },
                    ..
                }
            );
            let now = Utc::now();
            // The refresh or shared code must match its owner before
            // any retention work can change unrelated state.
            if !rotating_refresh && application_id != UNLISTED_APPLICATION_ID {
                purge(&tx, now, &self.application_idle_ttls).await?;
            }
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
            )
            .await?;
            if rotating_refresh && outcome.is_ok() {
                purge(&tx, now, &self.application_idle_ttls).await?;
            }
            change =
                snapshot::mint(&tx, &outcome, confidential_code_exchange, broker_tools_key).await?;
            // A refusal can still commit retention, code consumption or reuse handling.
            Ok(outcome)
        }
        .await;
        tx.changing(change).finish(result).await
    }

    /// RFC 7009 revocation by a confidential client: one of its credentials,
    /// or its refresh token, which ends that grant and its live credentials.
    pub async fn revoke_application_token(
        &self,
        hasher: &BrokerTokenHasher,
        application_id: &str,
        token: &str,
    ) -> Result<ApplicationRevocation, ManagedStoreError> {
        validate_application_id(application_id)?;
        let token_hash = hasher.hash(token)?;
        let actor = format!("application:{application_id}");
        let tx = self.begin(Class::Exclusive).await?;
        let mut change = request_snapshot::Change::All;
        let now = Utc::now();
        let result = async {
            // Only the request that changes the row records a revocation.
            // Repeating the request has the same response as an unknown token.
            let outcome = if let Some(revoked) = tx
                .fetch_optional(
                    "UPDATE broker_tokens SET revoked_at = $2, revoked_by = $3
                     WHERE token_hash = $1 AND revoked_at IS NULL
                       AND EXISTS (SELECT 1 FROM application_access a
                         WHERE a.access_id = broker_tokens.application_access_id AND a.application_id = $4)
                     RETURNING token_id, principal_id, application_access_id",
                    bind![token_hash, normalized_timestamp(now), actor, application_id],
                    |row| {
                        Ok(ApplicationRevocation::AccessToken {
                            token_id: row.get(0)?,
                            principal_id: row.get(1)?,
                            access_id: row.get(2)?,
                        })
                    },
                )
                .await
                .map_err(sql_unavailable)?
            {
                revoked
            } else if let Some(revoked) = tx
                .fetch_optional(
                    "UPDATE access_keys SET revoked_at = $2, revoked_by = $3
                     WHERE key_hash = $1 AND revoked_at IS NULL AND origin = 'application'
                       AND EXISTS (SELECT 1 FROM application_access a
                         WHERE a.access_id = access_keys.application_access_id AND a.application_id = $4)
                     RETURNING key_id, principal_id, application_access_id",
                    bind![token_hash, normalized_timestamp(now), actor, application_id],
                    |row| {
                        Ok(ApplicationRevocation::AccessKey {
                            key_id: row.get(0)?,
                            principal_id: row.get(1)?,
                            access_id: row.get(2)?,
                        })
                    },
                )
                .await
                .map_err(sql_unavailable)?
            {
                revoked
            } else if let Some(grant) = confidential_grant_by_hash(&tx, &token_hash).await?
                && let Some(access) = access_by(&tx, "a.access_id", &grant.access_id, now)
                    .await?
                    .filter(|access| access.application_id == application_id)
            {
                let has_other_grants: bool = tx
                    .fetch_one(
                        "SELECT EXISTS(SELECT 1 FROM application_grants
                      WHERE access_id = $1 AND grant_id <> $2)",
                        bind![grant.access_id, grant.grant_id],
                        |row| row.get(0),
                    )
                    .await
                    .map_err(sql_unavailable)?;
                let (revoked_tokens, row_removed) = if has_other_grants {
                    (end_grant(&tx, &grant.grant_id, &actor, now).await?, false)
                } else {
                    disconnect_access(&tx, &access, &actor, now).await?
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
            change = snapshot::revocation(&tx, &outcome).await?;
            Ok(outcome)
        }
        .await;
        tx.changing(change).finish(result).await
    }

    pub async fn list_application_access(
        &self,
        principal: &str,
    ) -> Result<Vec<ApplicationAccessRecord>, ManagedStoreError> {
        self.application_access_rows(principal, None).await
    }

    /// Include current grant renewal eligibility for management displays.
    pub async fn list_registered_application_access(
        &self,
        principal: &str,
        applications: &crate::RegisteredApplications,
    ) -> Result<Vec<ApplicationAccessRecord>, ManagedStoreError> {
        self.application_access_rows(principal, Some(applications))
            .await
    }

    async fn application_access_rows(
        &self,
        principal: &str,
        applications: Option<&crate::RegisteredApplications>,
    ) -> Result<Vec<ApplicationAccessRecord>, ManagedStoreError> {
        validate_principal_id(principal)?;
        let tx = self.begin(Class::Snapshot).await?;
        let result = async {
            let owner = principal_by_id_without_groups(&tx, principal).await?;
            let now = Utc::now();
            let mut records = {
                let statement = &format!(
                    "SELECT {} FROM application_access a
                     WHERE a.principal_id = $2 ORDER BY a.application_id, a.access_id",
                    access_columns()
                );
                collect_rows(
                    tx.fetch(
                        statement,
                        bind![now.to_rfc3339(), principal],
                        access_from_row,
                    )
                    .await
                    .map_err(sql_unavailable)?,
                )?
            };
            for access in &mut records {
                project_access_grants(&tx, access, now, &self.application_idle_ttls).await?;
                if let Some(applications) = applications
                    && owner.status == "active"
                    && owner.kind == "user"
                {
                    self.project_renewal_deadlines(access, applications, now)?;
                }
            }
            Ok(records)
        }
        .await;
        tx.finish(result).await
    }

    /// Applies an actual settings change with one version increment and ends
    /// the access's Broker tokens. Keys end only when the update disables the
    /// access. Writes nothing when the requested settings already hold.
    /// Returns the access before and after, read in the transaction.
    pub async fn update_application_access(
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
        let tx = self.begin(Class::Exclusive).await?;
        let now = Utc::now();
        let result = async {
            principal_by_id_without_groups(&tx, principal).await?;
            let mut before = access_for_principal(&tx, principal, access_id, now).await?;
            project_access_grants(&tx, &mut before, now, &self.application_idle_ttls).await?;
            if before.version != expected_version {
                return Err(ManagedStoreError::VersionConflict);
            }
            let enabled = update.enabled.unwrap_or(before.enabled);
            let read_only = update.read_only.unwrap_or(before.read_only);
            if (enabled, read_only) != (before.enabled, before.read_only) {
                tx.execute(
                    "UPDATE application_access SET enabled = $2, read_only = $3,
                 version = version + 1, updated_at = $4, updated_by = $5 WHERE access_id = $1",
                    bind![
                        access_id,
                        enabled,
                        read_only,
                        normalized_timestamp(now),
                        updated_by
                    ],
                )
                .await
                .map_err(sql_unavailable)?;
                revoke_linked(
                    &tx,
                    "broker_tokens",
                    "application_access_id",
                    access_id,
                    updated_by,
                    now,
                )
                .await?;
                if !enabled {
                    revoke_linked(
                        &tx,
                        "access_keys",
                        "application_access_id",
                        access_id,
                        updated_by,
                        now,
                    )
                    .await?;
                }
            }
            let mut after = access_for_principal(&tx, principal, access_id, now).await?;
            project_access_grants(&tx, &mut after, now, &self.application_idle_ttls).await?;
            Ok((before, after))
        }
        .await;
        snapshot::finish_access(tx, result, principal, access_id, None).await
    }

    /// The person ends their own consent: the refresh token and live tokens
    /// end. Returns the access as it was and whether its row was removed; a
    /// row carrying an administrator's restriction is kept, disconnected, so
    /// that removing and approving again cannot lift the restriction. An
    /// access that is not connected is not found.
    pub async fn disconnect_application_access(
        &self,
        principal: &str,
        access_id: &str,
        actor: &str,
    ) -> Result<(ApplicationAccessRecord, bool), ManagedStoreError> {
        validate_principal_id(principal)?;
        validate_canonical_uuid(access_id, "application access ID")?;
        validate_actor(actor)?;
        let tx = self.begin(Class::Exclusive).await?;
        let now = Utc::now();
        let result = async {
            principal_by_id_without_groups(&tx, principal).await?;
            let mut previous = access_for_principal(&tx, principal, access_id, now).await?;
            project_access_grants(&tx, &mut previous, now, &self.application_idle_ttls).await?;
            if !previous.connected {
                return Err(ManagedStoreError::ApplicationAccessNotFound);
            }
            let (_, row_removed) = disconnect_access(&tx, &previous, actor, now).await?;
            Ok((previous, row_removed))
        }
        .await;
        snapshot::finish_access(tx, result, principal, access_id, None).await
    }

    /// Ends a listed grant with its live credentials. Ending the last
    /// listed grant disconnects the access and cancels its pending codes.
    pub async fn remove_application_grant(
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
        let tx = self.begin(Class::Exclusive).await?;
        let result = async {
            let now = Utc::now();
            let mut access = access_for_principal(&tx, principal, access_id, now).await?;
            project_access_grants(&tx, &mut access, now, &self.application_idle_ttls).await?;
            if !access.grants.iter().any(|grant| grant.grant_id == grant_id) {
                return Err(ManagedStoreError::ApplicationAccessNotFound);
            }
            let disconnected = access.grants.len() == 1;
            let (revoked_tokens, row_removed) = if disconnected {
                disconnect_access(&tx, &access, actor, now).await?
            } else {
                (end_grant(&tx, grant_id, actor, now).await?, false)
            };
            Ok(ApplicationGrantRemoval {
                access,
                revoked_tokens,
                disconnected,
                row_removed,
            })
        }
        .await;
        snapshot::finish_access(tx, result, principal, access_id, Some(grant_id)).await
    }

    /// An administrator removes the access, whatever its settings, with its
    /// grants and live credentials, fenced by `expected_version`.
    pub async fn remove_application_access(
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
        let tx = self.begin(Class::Exclusive).await?;
        let now = Utc::now();
        let result = async {
            principal_by_id_without_groups(&tx, principal).await?;
            let mut previous = access_for_principal(&tx, principal, access_id, now).await?;
            project_access_grants(&tx, &mut previous, now, &self.application_idle_ttls).await?;
            if expected_version != previous.version {
                return Err(ManagedStoreError::VersionConflict);
            }
            end_access_grants(&tx, access_id, actor, now).await?;
            tx.execute(
                "DELETE FROM application_access WHERE access_id = $1",
                bind![access_id],
            )
            .await
            .map_err(sql_unavailable)?;
            Ok(previous)
        }
        .await;
        snapshot::finish_access(tx, result, principal, access_id, None).await
    }

    /// Ends credentials their current registration would no longer allow,
    /// including credentials of grants whose original client no longer
    /// matches. The grant itself remains available for management.
    pub async fn reconcile_application_tokens(
        &self,
        registration: &(dyn Fn(&str) -> Option<ApplicationRegistration> + Sync),
        unlisted_client_id_remains_unlisted: &(dyn Fn(&str) -> bool + Sync),
    ) -> Result<Vec<ApplicationTokenReconciliation>, ManagedStoreError> {
        let tx = self.begin(Class::Exclusive).await?;
        let result = async {
            let now = Utc::now();
            let live = live_application_credentials(&tx, now).await?;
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
                        if !credential
                            .matches_client(current, unlisted_client_id_remains_unlisted) =>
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
                    now,
                )
                .await?;
                *ended
                    .entry((credential.application_id, reason))
                    .or_insert(0) += count;
            }
            Ok(ended)
        }
        .await;
        let ended = tx.finish(result).await?;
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
        unlisted_client_id_remains_unlisted: &(dyn Fn(&str) -> bool + Sync),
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

async fn live_application_credentials(
    conn: &Session,
    now: DateTime<Utc>,
) -> Result<Vec<LiveApplicationCredential>, ManagedStoreError> {
    let statement = format!(
        "SELECT t.token_id, a.application_id, t.scopes_json, g.rotates, g.client_id
             FROM broker_tokens t
             JOIN application_access a ON a.access_id = t.application_access_id
             LEFT JOIN application_grants g
               ON g.grant_id = t.application_grant_id AND g.access_id = a.access_id
             WHERE {}
             UNION ALL
             SELECT k.key_id, a.application_id, NULL, g.rotates, g.client_id
             FROM access_keys k
             JOIN application_access a ON a.access_id = k.application_access_id
             LEFT JOIN application_grants g
               ON g.grant_id = k.application_grant_id AND g.access_id = a.access_id
             WHERE k.origin = 'application' AND {}",
        live_sql("t.", "$1"),
        live_sql("k.", "$1")
    );
    collect_rows(
        conn.fetch(&statement, bind![now.to_rfc3339()], |row| {
            Ok(LiveApplicationCredential {
                id: row.get(0)?,
                application_id: row.get(1)?,
                broker_scopes: row.get(2)?,
                rotates: row.get(3)?,
                client_id: row.get(4)?,
            })
        })
        .await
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
async fn disconnect_access(
    conn: &Session,
    access: &ApplicationAccessRecord,
    actor: &str,
    now: DateTime<Utc>,
) -> Result<(u64, bool), ManagedStoreError> {
    let revoked = end_access_grants(conn, &access.access_id, actor, now).await?;
    let unrestricted = access.enabled && !access.read_only;
    if unrestricted {
        conn.execute(
            "DELETE FROM application_access WHERE access_id = $1",
            bind![&access.access_id],
        )
        .await
        .map_err(sql_unavailable)?;
    } else {
        conn.execute(
            "DELETE FROM application_authorization_codes WHERE access_id = $1",
            bind![&access.access_id],
        )
        .await
        .map_err(sql_unavailable)?;
    }
    Ok((revoked, unrestricted))
}

async fn pending_request(
    conn: &Session,
    hasher: &BrokerTokenHasher,
    request_id: &str,
    now: DateTime<Utc>,
) -> Result<PendingApplicationAuthorization, ManagedStoreError> {
    let invalid = || ManagedStoreError::ApplicationAuthorizationInvalid;
    if !valid_request_id(request_id) {
        return Err(invalid());
    }
    let hash = request_hash(request_id);
    let Some((application_id, client_id, stored_client_type, ciphertext, nonce, expires_at)) = conn
        .fetch_optional(
            "SELECT application_id, client_id, client_type, encrypted_payload, encryption_nonce,
                    expires_at
             FROM application_authorization_requests
             WHERE request_hash = $1 AND consumed_at IS NULL",
            bind![hash],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get::<String>(2)?,
                    row.get::<Vec<u8>>(3)?,
                    row.get::<Vec<u8>>(4)?,
                    row.get::<String>(5)?,
                ))
            },
        )
        .await
        .map_err(sql_unavailable)?
    else {
        return Err(invalid());
    };
    if stored_instant(&expires_at)? <= now {
        return Err(invalid());
    }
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

async fn consume_code(
    conn: &Session,
    code_hash: &str,
    registration: &ApplicationRegistration,
    now: DateTime<Utc>,
) -> Result<Option<ConsumedCode>, ManagedStoreError> {
    conn.fetch_optional(
        &format!(
            "UPDATE application_authorization_codes SET consumed_at = $2
         WHERE code_hash = $1 AND consumed_at IS NULL AND {} > {}
           AND application_id = $3 AND client_id = $4 AND client_type = $5
         RETURNING access_id, redirect_uri, code_challenge, resource",
            instant_sql("expires_at"),
            instant_sql("$6")
        ),
        bind![
            code_hash,
            normalized_timestamp(now),
            registration.application_id,
            registration.client_id(),
            registration.client_type.as_str(),
            now.to_rfc3339(),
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
    .await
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
async fn exchange_for_grant(
    conn: &Session,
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
                "DELETE FROM application_authorization_codes WHERE access_id = $1",
                bind![&access.access_id],
            )
            .await
            .map_err(sql_unavailable)?;
            let replaced =
                end_access_grants(conn, &access.access_id, &access.principal_id, now).await?;
            (
                generate_application_secret(REFRESH_TOKEN_PREFIX),
                None,
                replaced,
                None,
            )
        }
        ApplicationClientType::Public => {
            let evicted = evict_application_grant(conn, &access.access_id, now).await?;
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
         VALUES ($1, $2, $3, $4, $5, $6, $6, $7, $8)",
        bind![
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
    .await
    .map_err(sql_unavailable)?;
    conn.execute(
        "UPDATE application_access SET connected_at = $2, last_used_at = $2 WHERE access_id = $1",
        bind![access.access_id, current],
    )
    .await
    .map_err(sql_unavailable)?;
    Ok(MintedGrant {
        grant_id,
        refresh_token: Some(refresh_token),
        replaced_tokens,
        evicted_grant,
        ended_oldest_broker_token: false,
    })
}

async fn evict_application_grant(
    conn: &Session,
    access_id: &str,
    now: DateTime<Utc>,
) -> Result<Option<ApplicationGrantEviction>, ManagedStoreError> {
    let candidates = conn
        .records(
            "SELECT grant_id, client_id, last_used_at, created_at FROM application_grants
             WHERE access_id = $1
               AND (SELECT COUNT(*) FROM application_grants WHERE access_id = $1) >= $2",
            bind![access_id, APPLICATION_ACCESS_MAX_GRANTS],
        )
        .await?;
    let mut previous = None;
    for row in candidates {
        let order = (
            stored_instant(&row.get::<String>(2)?)?,
            stored_instant(&row.get::<String>(3)?)?,
            row.get::<String>(0)?,
        );
        if previous.as_ref().is_none_or(|(oldest, _)| order < *oldest) {
            previous = Some((order, row.get::<Option<String>>(1)?));
        }
    }
    let Some(((_, _, grant_id), client_id)) = previous else {
        return Ok(None);
    };
    let revoked_tokens = end_grant(conn, &grant_id, "system:application_grant_limit", now).await?;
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

async fn mint_tx(
    directory_on: bool,
    tx: &Session,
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
            let Some(code) = consume_code(tx, &hasher.hash(code)?, registration, now).await? else {
                return refused(ApplicationGrantRefusal::GrantInvalid, None);
            };
            if application_id == UNLISTED_APPLICATION_ID {
                purge(tx, now, config.idle_ttls).await?;
            }
            let access = access_by(tx, "a.access_id", &code.access_id, now).await?;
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
            let Some(grant) = confidential_grant_by_hash(tx, &hasher.hash(refresh_token)?).await?
            else {
                return refused(ApplicationGrantRefusal::GrantInvalid, None);
            };
            let access = access_by(tx, "a.access_id", &grant.access_id, now).await?;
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
            )
            .await?
            {
                RefreshClassification::Unknown | RefreshClassification::Superseded => {
                    return refused(ApplicationGrantRefusal::GrantInvalid, None);
                }
                RefreshClassification::Current(refresh) => (refresh, None),
                RefreshClassification::Retry(refresh, sealed) => (refresh, Some(sealed)),
                RefreshClassification::Reuse(grant) => {
                    let revoked_tokens =
                        end_grant(tx, &grant.grant_id, "system:application_refresh_reuse", now)
                            .await?;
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
            let access = access_by(tx, "a.access_id", &refresh.grant.access_id, now).await?;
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
    let principal = principal_by_id_without_groups(tx, &access.principal_id).await?;
    if principal.kind != "user" || principal.status != "active" {
        return refused(ApplicationGrantRefusal::PrincipalUnavailable, Some(&access));
    }
    let refresh_retry = matches!(&source, MintSource::InstalledRefresh(_, Some(_)));
    let minted = match source {
        MintSource::Code(resource) => {
            exchange_for_grant(tx, hasher, &access, registration, resource.as_deref(), now).await?
        }
        MintSource::InstalledRefresh(refresh, retry) => {
            let idle_ttl = config
                .installed_idle_ttl
                .unwrap_or(terms.refresh_idle_ttl_seconds);
            if rotating_grant_lapsed(&refresh.grant.last_used_at, now, idle_ttl)? {
                return refused(ApplicationGrantRefusal::RefreshTokenIdle, Some(&access));
            }
            application_refresh::refresh_for_mint(tx, hasher, refresh, retry, now).await?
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
                )
                .await?;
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
                )
                .await?;
                return Ok(Ok(ApplicationMint::AccessKey(minted)));
            }
            let live_broker_tokens: i64 = tx
                .fetch_one(
                    &format!(
                        "SELECT COUNT(1) FROM broker_tokens WHERE application_access_id = $1
                 AND {}",
                        live_sql("", "$2")
                    ),
                    bind![access.access_id, now.to_rfc3339()],
                    |row| row.get(0),
                )
                .await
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
            )
            .await?;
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
         VALUES ($1, $2, $3, $4, 'agent_invoke', $5, $6, $7, NULL, NULL, NULL, $3, $8, $9)",
        bind![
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
    .await
    .map_err(sql_unavailable)?;
    let access = access_by(tx, "a.access_id", &access.access_id, now)
        .await?
        .ok_or(ManagedStoreError::ApplicationAccessNotFound)?;
    Ok(Ok(ApplicationMint::Broker(ApplicationTokenMint {
        token,
        record: broker_token_by_id(tx, &token_id).await?,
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

pub(super) async fn check_rows(conn: &Session) -> Result<(), ManagedStoreError> {
    let invalid: bool = conn
        .fetch_one(
            "SELECT EXISTS(SELECT 1 FROM application_access a JOIN principals p
               ON p.principal_id = a.principal_id WHERE p.kind <> 'user')
             OR EXISTS(SELECT 1 FROM broker_tokens
               WHERE application_access_id IS NOT NULL AND token_class <> 'agent_invoke')",
            bind![],
            |row| row.get(0),
        )
        .await
        .map_err(sql_unavailable)?;
    if invalid {
        return Err(ManagedStoreError::SchemaInvalid(
            "application access is invalid".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
#[path = "application_access_tests.rs"]
mod tests;

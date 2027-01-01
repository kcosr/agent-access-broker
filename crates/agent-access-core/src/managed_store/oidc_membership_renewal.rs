//! Microsoft membership renewal records. One row per Microsoft login method whose
//! latest sign-in ran with `membership_renewal` enabled. A row holds the
//! Microsoft refresh token that sign-in returned, encrypted together with the
//! values of the ID token it came with that a refreshed ID token must repeat
//! (OIDC Core §12.2), or the reason renewal ended.
//!
//! The payload's AAD binds the login method, its external subject, the
//! provider's tenant and client, the row's token version and its key, so a
//! payload cannot move to another method, subject, tenant, client or token
//! version. State-only updates keep the token version and do not re-encrypt;
//! rewrap keeps it too.
//!
//! The row's `observation_iat` is the highest raw `iat` of any trusted ID
//! token observed for the method. While a row exists, complete groups replace
//! the method's evidence only from a strictly newer token, and every trusted
//! observation, complete or incomplete, raises it.
use super::*;
use crate::microsoft_oidc::renewal::MEMBERSHIP_RENEWAL_MIN_ATTEMPT_INTERVAL_SECONDS;
use crate::microsoft_oidc::{
    MICROSOFT_OIDC_MAX_REFRESH_TOKEN_BYTES, MICROSOFT_OIDC_MAX_SUBJECT_BYTES,
};

const AAD_DOMAIN: &str = "aab-oidc-membership-renewal";
const AAD_VERSION: u32 = 1;
const PAYLOAD_VERSION: i64 = 1;
const COLUMNS: &str = "r.login_method_id, r.token_version, r.state, r.ended_reason,
    r.payload_version, r.key_id, r.nonce, r.ciphertext, r.recorded_at, r.observation_iat,
    r.last_renewed_at, r.last_attempt_at, r.failure_count, r.last_failure_code,
    r.last_failure_at, r.next_attempt_after, r.updated_at, lm.method, lm.external_provider,
    lm.external_subject";
const FROM: &str = "FROM oidc_membership_renewals r
    LEFT JOIN principal_login_methods lm ON lm.login_method_id = r.login_method_id";

/// A renewal row's state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OidcMembershipRenewalState {
    Active,
    Retrying,
    Blocked,
    Ended,
}

impl OidcMembershipRenewalState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Retrying => "retrying",
            Self::Blocked => "blocked",
            Self::Ended => "ended",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "active" => Self::Active,
            "retrying" => Self::Retrying,
            "blocked" => Self::Blocked,
            "ended" => Self::Ended,
            _ => return None,
        })
    }
}

/// Why renewal ended for a login method until its next sign-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OidcMembershipRenewalEndedReason {
    SignInRequired,
    NotIssued,
    IdentityMismatch,
}

impl OidcMembershipRenewalEndedReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SignInRequired => "sign_in_required",
            Self::NotIssued => "not_issued",
            Self::IdentityMismatch => "identity_mismatch",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "sign_in_required" => Self::SignInRequired,
            "not_issued" => Self::NotIssued,
            "identity_mismatch" => Self::IdentityMismatch,
            _ => return None,
        })
    }
}

/// The sanitized classification of a row's latest failed attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OidcMembershipRenewalFailureCode {
    GroupsIncomplete,
    ClientRejected,
    RequestRejected,
    InvalidResponse,
    Throttled,
    Unavailable,
}

impl OidcMembershipRenewalFailureCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::GroupsIncomplete => "groups_incomplete",
            Self::ClientRejected => "client_rejected",
            Self::RequestRejected => "request_rejected",
            Self::InvalidResponse => "invalid_response",
            Self::Throttled => "throttled",
            Self::Unavailable => "unavailable",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "groups_incomplete" => Self::GroupsIncomplete,
            "client_rejected" => Self::ClientRejected,
            "request_rejected" => Self::RequestRejected,
            "invalid_response" => Self::InvalidResponse,
            "throttled" => Self::Throttled,
            "unavailable" => Self::Unavailable,
            _ => return None,
        })
    }
}

/// Whether a successful Microsoft sign-in's complete groups replaced its
/// login method's evidence, or the stored evidence came from a token at
/// least as new and was kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OidcMembershipEvidence {
    Directory,
    Replaced,
    KeptNewer,
    GroupsNotReceived,
}

impl OidcMembershipEvidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Replaced => "replaced",
            Self::KeptNewer => "kept_newer",
            Self::GroupsNotReceived => "groups_not_received",
            Self::Directory => "directory",
        }
    }
}

/// A renewal row without its payload: what may be shown, logged or audited.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcMembershipRenewalRecord {
    pub login_method_id: String,
    pub token_version: String,
    pub state: OidcMembershipRenewalState,
    pub ended_reason: Option<OidcMembershipRenewalEndedReason>,
    pub recorded_at: String,
    pub observation_iat: i64,
    pub last_renewed_at: Option<String>,
    pub last_attempt_at: Option<String>,
    pub failure_count: u32,
    pub last_failure_code: Option<OidcMembershipRenewalFailureCode>,
    pub last_failure_at: Option<String>,
    pub next_attempt_after: Option<String>,
    pub updated_at: String,
}

impl OidcMembershipRenewalRecord {
    /// The row's renewal status, as every API reports it.
    pub fn status(&self) -> OidcMembershipRenewalStatus {
        let state = match self.state {
            OidcMembershipRenewalState::Active => OidcMembershipRenewalStatusState::Active,
            OidcMembershipRenewalState::Retrying => OidcMembershipRenewalStatusState::Retrying,
            OidcMembershipRenewalState::Blocked => OidcMembershipRenewalStatusState::Blocked,
            // Rows are checked well formed when read, so an ended row has a
            // reason; without one it reports that a sign-in is needed.
            OidcMembershipRenewalState::Ended => match self.ended_reason {
                Some(OidcMembershipRenewalEndedReason::NotIssued) => {
                    OidcMembershipRenewalStatusState::NotIssued
                }
                Some(OidcMembershipRenewalEndedReason::IdentityMismatch) => {
                    OidcMembershipRenewalStatusState::IdentityMismatch
                }
                Some(OidcMembershipRenewalEndedReason::SignInRequired) | None => {
                    OidcMembershipRenewalStatusState::SignInRequired
                }
            },
        };
        OidcMembershipRenewalStatus {
            state,
            last_renewed_at: self.last_renewed_at.clone(),
            next_attempt_after: self.next_attempt_after.clone(),
            last_failure: self
                .last_failure_code
                .zip(self.last_failure_at.clone())
                .map(|(code, at)| OidcMembershipRenewalLastFailure { code, at }),
        }
    }
}

/// A login method's membership renewal status (design §9.1): `{state,
/// lastRenewedAt, nextAttemptAfter, lastFailure: {code, at} | null}`. An
/// ended row reports its ended reason as its state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OidcMembershipRenewalStatus {
    pub state: OidcMembershipRenewalStatusState,
    pub last_renewed_at: Option<String>,
    pub next_attempt_after: Option<String>,
    pub last_failure: Option<OidcMembershipRenewalLastFailure>,
}

/// The state a renewal status reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OidcMembershipRenewalStatusState {
    Active,
    Retrying,
    Blocked,
    SignInRequired,
    NotIssued,
    IdentityMismatch,
}

/// A renewal status's latest failed attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OidcMembershipRenewalLastFailure {
    pub code: OidcMembershipRenewalFailureCode,
    pub at: String,
}

/// A principal's Microsoft method and earliest membership deadline.
/// A complete list with no deadline is valid until replaced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MicrosoftMembershipRecord {
    pub login_method_id: String,
    pub groups_received: Option<bool>,
    pub valid_until: Option<String>,
    pub renewal: Option<OidcMembershipRenewalRecord>,
}

/// What identity resolution reads, in the same store call as the person's
/// membership, for membership renewal to decide whether the request needs
/// one: present only for an enabled `user` with an active Microsoft login
/// method whose renewal row is `active`, `retrying` or `blocked`, while the
/// provider is enabled. `valid_until` is `None` when the method has no
/// evidence, which counts as expired.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MembershipRenewalHint {
    pub login_method_id: String,
    pub valid_until: Option<String>,
    pub state: OidcMembershipRenewalState,
    pub token_version: String,
    pub next_attempt_after: Option<String>,
}

/// The durable start of one renewal attempt for `login_method_id`, by a
/// flight of provider configuration generation `config_generation`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcMembershipRenewalAttemptRequest {
    pub login_method_id: String,
    pub config_generation: u64,
}

/// What an attempt's outcome write must still find (design §8.8): the same
/// provider generation, tenant and client, the method active with the same
/// principal and subject, and the same token version and sign-in flow.
/// A second start can reuse the same token. Bind the persisted start and
/// prior outcome to reject both superseded and already-consumed fences.
/// A login started in directory mode can finish with renewal active
/// without replacing a previously stored token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcMembershipRenewalFence {
    pub login_method_id: String,
    pub principal_id: String,
    pub external_subject: String,
    pub config_generation: u64,
    pub tenant_id: String,
    pub client_id: String,
    pub token_version: String,
    last_flow_sequence: Option<i64>,
    started_at: String,
    prior_failure_count: u32,
    prior_renewed_at: Option<String>,
}

/// A started attempt: its fence, the decrypted payload to redeem and the
/// row's consecutive failures before it.
pub struct OidcMembershipRenewalStart {
    pub fence: OidcMembershipRenewalFence,
    pub material: OidcMembershipRenewalMaterial,
    pub failure_count: u32,
}

impl std::fmt::Debug for OidcMembershipRenewalStart {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OidcMembershipRenewalStart")
            .field("fence", &self.fence)
            .field("failure_count", &self.failure_count)
            .finish_non_exhaustive()
    }
}

/// Why an attempt did not start; nothing was written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OidcMembershipRenewalSkip {
    /// The provider is disabled or at another configuration generation.
    ProviderChanged,
    /// The method, its principal or its row no longer qualify, or the row
    /// ended.
    NotRenewable,
    /// The row's `next_attempt_after` has not passed.
    NotDue,
    /// The previous attempt started less than 60 s ago.
    AttemptInterval,
    /// The evidence is no longer inside the renewal window.
    EvidenceCurrent,
}

impl OidcMembershipRenewalSkip {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ProviderChanged => "provider_changed",
            Self::NotRenewable => "not_renewable",
            Self::NotDue => "not_due",
            Self::AttemptInterval => "attempt_interval",
            Self::EvidenceCurrent => "evidence_current",
        }
    }
}

#[derive(Debug)]
pub enum OidcMembershipRenewalAttempt {
    Started(Box<OidcMembershipRenewalStart>),
    Skipped(OidcMembershipRenewalSkip),
}

/// A refresh token a renewal response returned, to be stored under a new
/// token version with the reference its row already holds. Its debug output
/// never shows the token.
#[derive(Clone)]
pub struct OidcMembershipRenewalRotation {
    token_version: String,
    key_ring: CredentialKeyRing,
    payload: Box<RenewalPayload>,
}

impl std::fmt::Debug for OidcMembershipRenewalRotation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OidcMembershipRenewalRotation")
            .field("key_ring", &self.key_ring)
            .finish_non_exhaustive()
    }
}

impl OidcMembershipRenewalRotation {
    /// `refresh_token` must be nonempty and at most 16 KiB; the caller keeps
    /// the stored token when a longer one is returned.
    pub fn new(
        key_ring: CredentialKeyRing,
        refresh_token: String,
        reference: OidcRenewalReference,
    ) -> Result<Self, ManagedStoreError> {
        if !refresh_token_well_formed(&refresh_token) {
            return Err(input_invalid(
                "Microsoft refresh token is empty or too large",
            ));
        }
        Ok(Self {
            token_version: Uuid::new_v4().to_string(),
            key_ring,
            payload: Box::new(RenewalPayload::new(refresh_token, reference)),
        })
    }
}

/// What a renewal attempt learned (design §8.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OidcMembershipRenewalResult {
    /// A validated ID token with complete groups, raw `iat` `issued_at`.
    Renewed {
        issued_at: i64,
        external_group_ids: BTreeSet<String>,
    },
    /// A failure that keeps renewal: `retrying` for `throttled` and
    /// `unavailable`, otherwise `blocked`, until `next_attempt_after`.
    /// A trusted token's raw `iat` raises the watermark. Only confirmed
    /// overage, never malformed or stale data, clears previous grants.
    Failed {
        code: OidcMembershipRenewalFailureCode,
        observed_issued_at: Option<i64>,
        overage: bool,
        next_attempt_after: String,
    },
    /// Renewal ends until the next sign-in; the stored token is deleted.
    Ended(OidcMembershipRenewalEndedReason),
}

/// One attempt's outcome write under its fence.
#[derive(Debug)]
pub struct OidcMembershipRenewalCommitRequest {
    pub fence: OidcMembershipRenewalFence,
    /// The write's time, normalized RFC 3339.
    pub now: String,
    pub result: OidcMembershipRenewalResult,
    /// A returned refresh token; stored only with a renewal or incomplete
    /// groups.
    pub rotation: Option<OidcMembershipRenewalRotation>,
}

/// A committed outcome: the row afterwards and the principal's membership.
#[derive(Debug, Clone)]
pub struct OidcMembershipRenewalCommitted {
    pub principal_id: String,
    pub record: OidcMembershipRenewalRecord,
    pub membership: EffectiveMembershipRecord,
    /// For a renewal: whether its groups replaced the evidence.
    pub evidence: Option<OidcMembershipEvidence>,
    /// The method's evidence window afterwards.
    pub valid_until: Option<String>,
    /// Whether a replacement changed the method's matched bindings.
    pub membership_changed: bool,
}

#[derive(Debug)]
pub enum OidcMembershipRenewalCommit {
    Committed(Box<OidcMembershipRenewalCommitted>),
    /// The fence failed; nothing was written.
    Superseded,
}

/// The values of the ID token a refresh token came with that a refreshed ID
/// token must repeat (OIDC Core §12.2): the OIDC `sub`, the `aud` claim
/// exactly as issued (a string or an array of strings), `azp`, the unpadded
/// base64url SHA-256 of the sign-in flow's nonce and `auth_time`. They are
/// carried forward unchanged through rotation, rewrap and renewal.
#[derive(Clone, PartialEq, Eq)]
pub struct OidcRenewalReference {
    subject: String,
    audience: Value,
    azp: Option<String>,
    nonce_sha256: String,
    auth_time: Option<i64>,
}

impl std::fmt::Debug for OidcRenewalReference {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OidcRenewalReference")
            .finish_non_exhaustive()
    }
}

impl OidcRenewalReference {
    pub fn new(
        subject: String,
        audience: Value,
        azp: Option<String>,
        nonce_sha256: String,
        auth_time: Option<i64>,
    ) -> Result<Self, ManagedStoreError> {
        let reference = Self {
            subject,
            audience,
            azp,
            nonce_sha256,
            auth_time,
        };
        if !reference.well_formed() {
            return Err(input_invalid(
                "Microsoft membership renewal reference is invalid",
            ));
        }
        Ok(reference)
    }

    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// The `aud` claim exactly as issued.
    pub fn audience(&self) -> &Value {
        &self.audience
    }

    pub fn azp(&self) -> Option<&str> {
        self.azp.as_deref()
    }

    pub fn nonce_sha256(&self) -> &str {
        &self.nonce_sha256
    }

    pub fn auth_time(&self) -> Option<i64> {
        self.auth_time
    }

    fn well_formed(&self) -> bool {
        let audience = match &self.audience {
            Value::String(audience) => !audience.is_empty(),
            Value::Array(audiences) => {
                !audiences.is_empty()
                    && audiences
                        .iter()
                        .all(|audience| audience.as_str().is_some_and(|value| !value.is_empty()))
            }
            _ => false,
        };
        audience
            && !self.subject.is_empty()
            && self.subject.len() <= MICROSOFT_OIDC_MAX_SUBJECT_BYTES
            && self
                .azp
                .as_ref()
                .is_none_or(|azp| !azp.is_empty() && azp.len() <= MICROSOFT_OIDC_MAX_SUBJECT_BYTES)
            && self.nonce_sha256.len() == 43
            && URL_SAFE_NO_PAD
                .decode(&self.nonce_sha256)
                .is_ok_and(|digest| digest.len() == 32)
    }
}

/// What a Microsoft sign-in with membership renewal enabled records: the
/// refresh token Microsoft returned and the [`OidcRenewalReference`] of its
/// ID token, encrypted under `key_ring`'s active key, or that no usable
/// refresh token was issued. Its debug output never shows the token.
#[derive(Clone)]
pub struct OidcMembershipRenewalSignIn {
    key_ring: CredentialKeyRing,
    issued: Option<Box<RenewalPayload>>,
}

impl std::fmt::Debug for OidcMembershipRenewalSignIn {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OidcMembershipRenewalSignIn")
            .field("key_ring", &self.key_ring)
            .field("issued", &self.issued.is_some())
            .finish()
    }
}

impl OidcMembershipRenewalSignIn {
    /// A sign-in that returned `refresh_token` with an ID token whose
    /// comparison values are `reference`. The token must be nonempty and at
    /// most 16 KiB; the caller treats a longer one as not issued.
    pub fn issued(
        key_ring: CredentialKeyRing,
        refresh_token: String,
        reference: OidcRenewalReference,
    ) -> Result<Self, ManagedStoreError> {
        if !refresh_token_well_formed(&refresh_token) {
            return Err(input_invalid(
                "Microsoft refresh token is empty or too large",
            ));
        }
        Ok(Self {
            key_ring,
            issued: Some(Box::new(RenewalPayload::new(refresh_token, reference))),
        })
    }

    /// A sign-in for which Microsoft returned no usable refresh token.
    pub fn not_issued(key_ring: CredentialKeyRing) -> Self {
        Self {
            key_ring,
            issued: None,
        }
    }
}

/// A decrypted renewal payload: the stored refresh token, the token version
/// it is stored under and the reference a refreshed ID token must repeat.
/// Its debug output never shows the token.
pub struct OidcMembershipRenewalMaterial {
    token_version: String,
    refresh_token: String,
    reference: OidcRenewalReference,
}

impl std::fmt::Debug for OidcMembershipRenewalMaterial {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OidcMembershipRenewalMaterial")
            .field("token_version", &self.token_version)
            .finish_non_exhaustive()
    }
}

impl OidcMembershipRenewalMaterial {
    pub fn token_version(&self) -> &str {
        &self.token_version
    }

    /// The Microsoft refresh token, for a redemption request only.
    pub fn refresh_token(&self) -> &str {
        &self.refresh_token
    }

    pub fn reference(&self) -> &OidcRenewalReference {
        &self.reference
    }
}

/// The encrypted plaintext, payload version 1. Field order is the stored
/// JSON encoding and part of the persisted contract.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RenewalPayload {
    refresh_token: String,
    subject: String,
    audience: Value,
    azp: Option<String>,
    nonce_sha256: String,
    auth_time: Option<i64>,
}

impl RenewalPayload {
    fn new(refresh_token: String, reference: OidcRenewalReference) -> Self {
        let OidcRenewalReference {
            subject,
            audience,
            azp,
            nonce_sha256,
            auth_time,
        } = reference;
        Self {
            refresh_token,
            subject,
            audience,
            azp,
            nonce_sha256,
            auth_time,
        }
    }

    fn into_material(self, token_version: String) -> Option<OidcMembershipRenewalMaterial> {
        let reference = OidcRenewalReference {
            subject: self.subject,
            audience: self.audience,
            azp: self.azp,
            nonce_sha256: self.nonce_sha256,
            auth_time: self.auth_time,
        };
        (refresh_token_well_formed(&self.refresh_token) && reference.well_formed()).then_some(
            OidcMembershipRenewalMaterial {
                token_version,
                refresh_token: self.refresh_token,
                reference,
            },
        )
    }
}

fn refresh_token_well_formed(token: &str) -> bool {
    !token.is_empty() && token.len() <= MICROSOFT_OIDC_MAX_REFRESH_TOKEN_BYTES
}

/// The stored facts a payload is bound to.
struct Binding<'a> {
    login_method_id: &'a str,
    external_subject: &'a str,
    tenant_id: &'a str,
    client_id: &'a str,
    token_version: &'a str,
}

/// The authenticated data of a payload under `key_id`: the JSON tuple
/// `("aab-oidc-membership-renewal", 1, login_method_id, external_subject,
/// tenant_id, client_id, token_version, key_id)`.
fn aad(binding: &Binding<'_>, key_id: &str) -> Vec<u8> {
    serde_json::to_vec(&(
        AAD_DOMAIN,
        AAD_VERSION,
        binding.login_method_id,
        binding.external_subject,
        binding.tenant_id,
        binding.client_id,
        binding.token_version,
        key_id,
    ))
    .expect("string tuple")
}

fn cipher(ring: &CredentialKeyRing, key_id: &str) -> Result<Aes256Gcm, ManagedStoreError> {
    let bytes = ring
        .keys
        .get(key_id)
        .ok_or_else(|| ManagedStoreError::EncryptionKeyMissing(key_id.into()))?;
    Aes256Gcm::new_from_slice(bytes)
        .map_err(|_| ManagedStoreError::EncryptionKeyInvalid(key_id.into()))
}

fn encrypt(
    ring: &CredentialKeyRing,
    binding: &Binding<'_>,
    key_id: &str,
    payload: &RenewalPayload,
) -> Result<EncryptedSecret, ManagedStoreError> {
    let plaintext =
        serde_json::to_vec(payload).map_err(|_| ManagedStoreError::CredentialEncryptFailed)?;
    let mut nonce = [0_u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let ciphertext = cipher(ring, key_id)?
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &plaintext,
                aad: &aad(binding, key_id),
            },
        )
        .map_err(|_| ManagedStoreError::CredentialEncryptFailed)?;
    Ok(EncryptedSecret {
        key_id: key_id.into(),
        nonce: nonce.to_vec(),
        ciphertext,
    })
}

fn decrypt(
    ring: &CredentialKeyRing,
    binding: &Binding<'_>,
    key_id: &str,
    nonce: &[u8],
    ciphertext: &[u8],
) -> Result<RenewalPayload, ManagedStoreError> {
    let nonce: [u8; 12] = nonce
        .try_into()
        .map_err(|_| ManagedStoreError::CredentialDecryptFailed)?;
    let plaintext = cipher(ring, key_id)?
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: ciphertext,
                aad: &aad(binding, key_id),
            },
        )
        .map_err(|_| ManagedStoreError::CredentialDecryptFailed)?;
    serde_json::from_slice(&plaintext)
        .map(|crate::ObjectOnly(payload)| payload)
        .map_err(|_| ManagedStoreError::CredentialDecryptFailed)
}

fn invalid_row() -> ManagedStoreError {
    ManagedStoreError::SchemaInvalid("OIDC membership renewal row is invalid".into())
}

pub(super) struct StoredRow {
    pub(super) login_method_id: String,
    pub(super) token_version: String,
    pub(super) state: String,
    pub(super) ended_reason: Option<String>,
    pub(super) payload_version: Option<i64>,
    pub(super) key_id: Option<String>,
    pub(super) nonce: Option<Vec<u8>>,
    pub(super) ciphertext: Option<Vec<u8>>,
    pub(super) recorded_at: String,
    pub(super) observation_iat: i64,
    pub(super) last_renewed_at: Option<String>,
    pub(super) last_attempt_at: Option<String>,
    pub(super) failure_count: i64,
    pub(super) last_failure_code: Option<String>,
    pub(super) last_failure_at: Option<String>,
    pub(super) next_attempt_after: Option<String>,
    pub(super) updated_at: String,
    pub(super) method: Option<String>,
    pub(super) external_provider: Option<String>,
    pub(super) external_subject: Option<String>,
}

fn from_row(row: &Record) -> Decoded<StoredRow> {
    Ok(StoredRow {
        login_method_id: row.get(0)?,
        token_version: row.get(1)?,
        state: row.get(2)?,
        ended_reason: row.get(3)?,
        payload_version: row.get(4)?,
        key_id: row.get(5)?,
        nonce: row.get(6)?,
        ciphertext: row.get(7)?,
        recorded_at: row.get(8)?,
        observation_iat: row.get(9)?,
        last_renewed_at: row.get(10)?,
        last_attempt_at: row.get(11)?,
        failure_count: row.get(12)?,
        last_failure_code: row.get(13)?,
        last_failure_at: row.get(14)?,
        next_attempt_after: row.get(15)?,
        updated_at: row.get(16)?,
        method: row.get(17)?,
        external_provider: row.get(18)?,
        external_subject: row.get(19)?,
    })
}

fn timestamp_valid(value: &str) -> bool {
    DateTime::parse_from_rfc3339(value).is_ok()
}

impl StoredRow {
    /// The row's typed record, after checking the invariants the table's
    /// constraints cannot express: a canonical token version, parseable
    /// timestamps and a Microsoft login method with an external subject.
    pub(super) fn record(&self) -> Result<OidcMembershipRenewalRecord, ManagedStoreError> {
        let state = OidcMembershipRenewalState::parse(&self.state).ok_or_else(invalid_row)?;
        let ended_reason = self
            .ended_reason
            .as_deref()
            .map(|reason| OidcMembershipRenewalEndedReason::parse(reason).ok_or_else(invalid_row))
            .transpose()?;
        let last_failure_code = self
            .last_failure_code
            .as_deref()
            .map(|code| OidcMembershipRenewalFailureCode::parse(code).ok_or_else(invalid_row))
            .transpose()?;
        let ended = state == OidcMembershipRenewalState::Ended;
        let failing = matches!(
            state,
            OidcMembershipRenewalState::Retrying | OidcMembershipRenewalState::Blocked
        );
        let encrypted = self.ciphertext.is_some();
        let well_formed = ended == ended_reason.is_some()
            && ended != encrypted
            && self.payload_version == encrypted.then_some(PAYLOAD_VERSION)
            && self.key_id.is_some() == encrypted
            && self.nonce.as_ref().map(Vec::len) == encrypted.then_some(12)
            && failing == last_failure_code.is_some()
            && failing == self.next_attempt_after.is_some()
            && last_failure_code.is_some() == self.last_failure_at.is_some()
            && Uuid::parse_str(&self.token_version)
                .is_ok_and(|version| version.hyphenated().to_string() == self.token_version)
            && timestamp_valid(&self.recorded_at)
            && timestamp_valid(&self.updated_at)
            && [
                &self.last_renewed_at,
                &self.last_attempt_at,
                &self.last_failure_at,
                &self.next_attempt_after,
            ]
            .into_iter()
            .all(|value| value.as_deref().is_none_or(timestamp_valid))
            && self.method.as_deref() == Some("oidc")
            && self.external_provider.as_deref() == Some("microsoft")
            && self
                .external_subject
                .as_deref()
                .is_some_and(|subject| !subject.is_empty());
        if !well_formed {
            return Err(invalid_row());
        }
        Ok(OidcMembershipRenewalRecord {
            login_method_id: self.login_method_id.clone(),
            token_version: self.token_version.clone(),
            state,
            ended_reason,
            recorded_at: self.recorded_at.clone(),
            observation_iat: self.observation_iat,
            last_renewed_at: self.last_renewed_at.clone(),
            last_attempt_at: self.last_attempt_at.clone(),
            failure_count: u32::try_from(self.failure_count).map_err(|_| invalid_row())?,
            last_failure_code,
            last_failure_at: self.last_failure_at.clone(),
            next_attempt_after: self.next_attempt_after.clone(),
            updated_at: self.updated_at.clone(),
        })
    }

    fn binding<'a>(&'a self, provider: &'a OidcProviderStateRecord) -> Binding<'a> {
        Binding {
            login_method_id: &self.login_method_id,
            external_subject: self.external_subject.as_deref().unwrap_or_default(),
            tenant_id: &provider.tenant_id,
            client_id: &provider.client_id,
            token_version: &self.token_version,
        }
    }

    /// The decrypted payload of a row holding one, checked well formed.
    pub(super) fn material(
        &self,
        ring: &CredentialKeyRing,
        provider: &OidcProviderStateRecord,
    ) -> Result<Option<OidcMembershipRenewalMaterial>, ManagedStoreError> {
        let (Some(key_id), Some(nonce), Some(ciphertext)) =
            (&self.key_id, &self.nonce, &self.ciphertext)
        else {
            return Ok(None);
        };
        decrypt(ring, &self.binding(provider), key_id, nonce, ciphertext)?
            .into_material(self.token_version.clone())
            .map(Some)
            .ok_or(ManagedStoreError::CredentialDecryptFailed)
    }
}

async fn rows(
    conn: &Session,
    filter: &str,
    value: Option<&str>,
) -> Result<Vec<StoredRow>, ManagedStoreError> {
    let statement = &format!("SELECT {COLUMNS} {FROM} {filter} ORDER BY r.login_method_id");
    let rows = match value {
        Some(value) => conn.fetch(statement, bind![value], from_row).await,
        None => conn.fetch(statement, bind![], from_row).await,
    }
    .map_err(sql_unavailable)?;
    collect_rows(rows)
}

async fn row(
    conn: &Session,
    login_method_id: &str,
) -> Result<Option<StoredRow>, ManagedStoreError> {
    Ok(
        rows(conn, "WHERE r.login_method_id = $1", Some(login_method_id))
            .await?
            .into_iter()
            .next(),
    )
}

/// The provider row whose tenant and client the payloads of `rows` are
/// bound to; required while any of them holds a payload.
async fn provider_for(
    conn: &Session,
    rows: &[StoredRow],
) -> Result<Option<OidcProviderStateRecord>, ManagedStoreError> {
    if rows.iter().all(|row| row.ciphertext.is_none()) {
        return Ok(None);
    }
    oidc_provider_state(conn)
        .await?
        .map(Some)
        .ok_or_else(invalid_row)
}

/// Every row is well formed, and every row holding a token decrypts under
/// `ring` to a well-formed payload.
pub(super) async fn check_ready(
    conn: &Session,
    ring: Option<&CredentialKeyRing>,
) -> Result<(), ManagedStoreError> {
    let rows = rows(conn, "", None).await?;
    for row in &rows {
        row.record()?;
    }
    let Some(provider) = provider_for(conn, &rows).await? else {
        return Ok(());
    };
    for row in rows.iter().filter(|row| row.ciphertext.is_some()) {
        let ring = ring.ok_or_else(|| {
            ManagedStoreError::EncryptionKeyMissing(row.key_id.clone().unwrap_or_default())
        })?;
        row.material(ring, &provider)?;
    }
    Ok(())
}

/// Re-encrypts every payload under `from` with `to`, keeping its token
/// version and every plain column.
pub(super) async fn rewrap(
    store: &ManagedStore,
    ring: &CredentialKeyRing,
    from: &str,
    to: &str,
) -> Result<u64, ManagedStoreError> {
    let statement = format!(
        "SELECT {COLUMNS} {FROM}
         WHERE r.key_id=$1 AND ($2 IS NULL OR r.login_method_id>$2)
         ORDER BY r.login_method_id LIMIT $3 FOR UPDATE OF r"
    );
    let mut pages = rewrap::Pages::<String>::new(
        store,
        from,
        "SELECT count(*) FROM oidc_membership_renewals WHERE key_id=$1",
    )
    .await?;
    while let Some((transaction, after, limit)) = pages.next().await? {
        let tx = &transaction;
        let result = async {
            let rows = collect_rows(
                tx.fetch(&statement, bind![from, after, limit], from_row)
                    .await?,
            )?;
            let provider = provider_for(tx, &rows).await?;
            let mut ids = Vec::new();
            let mut versions = Vec::new();
            let mut changes = rewrap::Changes::default();
            for row in rows {
                row.record()?;
                let binding = row.binding(provider.as_ref().ok_or_else(invalid_row)?);
                let (Some(key), Some(nonce), Some(ciphertext)) =
                    (&row.key_id, &row.nonce, &row.ciphertext)
                else {
                    return Err(invalid_row());
                };
                let payload = decrypt(ring, &binding, key, nonce, ciphertext)?;
                changes.push(nonce.clone(), encrypt(ring, &binding, to, &payload)?);
                ids.push(row.login_method_id);
                versions.push(row.token_version);
            }
            let written = tx
                .execute(
                    "UPDATE oidc_membership_renewals AS m
                 SET key_id=$2, nonce=p.nonce, ciphertext=p.ciphertext
                 FROM unnest($3,$4,$5,$6,$7) AS p(id,version,previous,nonce,ciphertext)
                 WHERE m.login_method_id=p.id AND m.token_version=p.version
                   AND m.key_id=$1 AND m.nonce=p.previous",
                    bind![
                        from,
                        to,
                        ids,
                        versions,
                        changes.previous,
                        changes.nonces,
                        changes.ciphertexts
                    ],
                )
                .await?;
            changes.checked(ids.pop(), written)
        }
        .await;
        pages.finish(transaction, result).await?;
    }
    let (written, _) = pages.counts();
    Ok(written)
}

/// The login's highest trusted raw iat and whether renewal can also write evidence.
pub(super) async fn observation_iat(
    conn: &Session,
    login_method_id: &str,
) -> Result<(Option<i64>, bool), ManagedStoreError> {
    conn.fetch_one(
        "SELECT coalesce(r.observation_iat, m.microsoft_observation_iat), r.login_method_id IS NOT NULL
         FROM principal_login_methods m LEFT JOIN oidc_membership_renewals r USING (login_method_id)
         WHERE m.login_method_id = $1",
        bind![login_method_id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    ).await
    .map_err(sql_unavailable)
}

/// Keep the method's watermark when its optional renewal record is deleted.
pub(super) async fn raise_observation(
    conn: &Session,
    login_method_id: &str,
    issued_at: i64,
    now: &str,
) -> Result<(), ManagedStoreError> {
    conn.execute(
        "UPDATE principal_login_methods SET microsoft_observation_iat = $2
         WHERE login_method_id = $1 AND (microsoft_observation_iat IS NULL OR microsoft_observation_iat < $2)",
        bind![login_method_id, issued_at],
    ).await
    .map_err(sql_unavailable)?;
    conn.execute(
        "UPDATE oidc_membership_renewals SET observation_iat = $2, updated_at = $3
         WHERE login_method_id = $1 AND observation_iat < $2",
        bind![login_method_id, issued_at, now],
    )
    .await
    .map_err(sql_unavailable)?;
    Ok(())
}

/// A superseded or incomplete flow can still observe a newer token for an existing login.
pub(super) async fn raise_observation_for_subject(
    conn: &Session,
    external_subject: &str,
    issued_at: i64,
    now: &str,
) -> Result<(), ManagedStoreError> {
    if let Some(method) = oidc_login_method_for_subject(conn, external_subject).await? {
        raise_observation(conn, &method.login_method_id, issued_at, now).await?;
    }
    Ok(())
}

/// Records a sign-in with membership renewal enabled for `method`, inside
/// the sign-in's transaction: a new token version holding the returned token
/// in state `active`, or `ended` with `not_issued` when none was returned.
/// An overage preserves a usable row's backoff and, when Microsoft did
/// not send a successor, its token and original validation reference.
/// No sign-in shortens the minimum interval between renewal attempts.
pub(super) async fn record_sign_in(
    conn: &Session,
    method: &LoginMethodRecord,
    provider: &OidcProviderStateRecord,
    sign_in: &OidcMembershipRenewalSignIn,
    overage: bool,
    observation_iat: i64,
    now: &str,
) -> Result<(), ManagedStoreError> {
    let external_subject = method
        .external_subject
        .as_deref()
        .filter(|_| method.method == "oidc")
        .ok_or_else(invalid_row)?;
    if overage
        && let Some(held) = row(conn, &method.login_method_id).await?
        && held.record()?.state != OidcMembershipRenewalState::Ended
    {
        let retained;
        let payload = if let Some(issued) = sign_in.issued.as_deref() {
            issued
        } else {
            let material = held
                .material(&sign_in.key_ring, provider)?
                .ok_or_else(invalid_row)?;
            retained = RenewalPayload::new(material.refresh_token, material.reference);
            &retained
        };
        return rotate(
            conn,
            &held,
            provider,
            &sign_in.key_ring,
            payload,
            &Uuid::new_v4().to_string(),
            now,
        )
        .await;
    }
    let token_version = Uuid::new_v4().to_string();
    let encrypted = sign_in
        .issued
        .as_deref()
        .map(|payload| {
            encrypt(
                &sign_in.key_ring,
                &Binding {
                    login_method_id: &method.login_method_id,
                    external_subject,
                    tenant_id: &provider.tenant_id,
                    client_id: &provider.client_id,
                    token_version: &token_version,
                },
                sign_in.key_ring.active_key_id(),
                payload,
            )
        })
        .transpose()?;
    let (state, ended_reason) = match encrypted {
        Some(_) => (OidcMembershipRenewalState::Active, None),
        None => (
            OidcMembershipRenewalState::Ended,
            Some(OidcMembershipRenewalEndedReason::NotIssued),
        ),
    };
    conn.execute(
        "INSERT INTO oidc_membership_renewals
         (login_method_id, token_version, state, ended_reason, payload_version, key_id, nonce,
          ciphertext, recorded_at, observation_iat, last_renewed_at, last_attempt_at,
          failure_count, last_failure_code, last_failure_at, next_attempt_after, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NULL, NULL, 0, NULL, NULL, NULL, $9)
         ON CONFLICT(login_method_id) DO UPDATE SET
           token_version = excluded.token_version,
           state = excluded.state,
           ended_reason = excluded.ended_reason,
           payload_version = excluded.payload_version,
           key_id = excluded.key_id,
           nonce = excluded.nonce,
           ciphertext = excluded.ciphertext,
           recorded_at = excluded.recorded_at,
           observation_iat = greatest(oidc_membership_renewals.observation_iat, excluded.observation_iat),
           failure_count = 0,
           last_failure_code = NULL,
           last_failure_at = NULL,
           next_attempt_after = NULL,
           updated_at = excluded.updated_at",
        bind![
            method.login_method_id,
            token_version,
            state.as_str(),
            ended_reason.map(OidcMembershipRenewalEndedReason::as_str),
            encrypted.as_ref().map(|_| PAYLOAD_VERSION),
            encrypted.as_ref().map(|encrypted| encrypted.key_id.clone()),
            encrypted.as_ref().map(|encrypted| encrypted.nonce.clone()),
            encrypted.as_ref().map(|encrypted| encrypted.ciphertext.clone()),
            now,
            observation_iat,
        ],
    ).await
    .map_err(sql_unavailable)?;
    Ok(())
}

/// Deletes `login_method_id`'s row, when it has one.
pub(super) async fn delete_for_method(
    conn: &Session,
    login_method_id: &str,
) -> Result<(), ManagedStoreError> {
    conn.execute(
        "DELETE FROM oidc_membership_renewals WHERE login_method_id = $1",
        bind![login_method_id],
    )
    .await
    .map_err(sql_unavailable)?;
    Ok(())
}

/// Deletes the rows of every login method of `principal_id`.
pub(super) async fn delete_for_principal(
    conn: &Session,
    principal_id: &str,
) -> Result<(), ManagedStoreError> {
    conn.execute(
        "DELETE FROM oidc_membership_renewals WHERE login_method_id IN (
           SELECT login_method_id FROM principal_login_methods WHERE principal_id = $1
         )",
        bind![principal_id],
    )
    .await
    .map_err(sql_unavailable)?;
    Ok(())
}

/// Deletes every row.
pub(super) async fn delete_all(conn: &Session) -> Result<(), ManagedStoreError> {
    conn.execute("DELETE FROM oidc_membership_renewals", bind![])
        .await
        .map_err(sql_unavailable)?;
    Ok(())
}

/// All callers share the same predicates and projection. The parameter
/// is a source-code placeholder, never a value from the caller.
pub(super) fn renewal_hint_sql(principal: &'static str) -> String {
    format!(
        "SELECT r.login_method_id, rs.valid_until, r.state, r.token_version,
                    r.next_attempt_after
             FROM principals p
             JOIN principal_login_methods lm ON lm.principal_id = p.principal_id
             JOIN oidc_membership_renewals r ON r.login_method_id = lm.login_method_id
             JOIN oidc_provider_state ps ON ps.provider_id = 'microsoft'
             LEFT JOIN oidc_membership_refresh_state rs
               ON rs.login_method_id = lm.login_method_id AND rs.groups_received=1
             WHERE p.principal_id = {principal} AND p.kind = 'user' AND p.status = 'active'
               AND lm.method = 'oidc' AND lm.external_provider = 'microsoft'
               AND lm.status = 'active' AND ps.enabled = 1
               AND r.state IN ('active', 'retrying', 'blocked')"
    )
}

pub(super) fn decode_hint(
    row: &Record,
) -> Result<Option<MembershipRenewalHint>, ManagedStoreError> {
    let Some(login_method_id) = row.get::<Option<String>>(0)? else {
        return Ok(None);
    };
    Ok(Some(MembershipRenewalHint {
        login_method_id,
        valid_until: row.get(1)?,
        state: OidcMembershipRenewalState::parse(&row.get::<String>(2)?).ok_or_else(invalid_row)?,
        token_version: row.get(3)?,
        next_attempt_after: row.get(4)?,
    }))
}

/// The renewal hint of `principal_id`, read with its membership.
pub(super) async fn renewal_hint(
    conn: &Session,
    principal_id: &str,
) -> Result<Option<MembershipRenewalHint>, ManagedStoreError> {
    let rows = conn
        .records(&renewal_hint_sql("$1"), bind![principal_id])
        .await?;
    match rows.as_slice() {
        [] => Ok(None),
        [row] => decode_hint(row),
        _ => Err(invalid_row()),
    }
}

fn parse_time(value: &str) -> Result<DateTime<Utc>, ManagedStoreError> {
    DateTime::parse_from_rfc3339(value)
        .map(|value| value.with_timezone(&Utc))
        .map_err(|_| input_invalid("membership renewal time is invalid"))
}

fn stored_time(value: &str) -> Result<DateTime<Utc>, ManagedStoreError> {
    DateTime::parse_from_rfc3339(value)
        .map(|value| value.with_timezone(&Utc))
        .map_err(|_| invalid_row())
}

/// The evidence window of `login_method_id`, when it has evidence.
async fn evidence_valid_until(
    conn: &Session,
    login_method_id: &str,
) -> Result<Option<String>, ManagedStoreError> {
    conn.fetch_optional(
        "SELECT valid_until FROM oidc_membership_refresh_state WHERE login_method_id = $1 AND groups_received=1 AND valid_until IS NOT NULL",
        bind![login_method_id],
        |row| row.get(0),
    ).await
    .map_err(sql_unavailable)
}

/// The matched bindings of `login_method_id`'s current evidence.
async fn evidence_bindings(
    conn: &Session,
    login_method_id: &str,
) -> Result<Vec<String>, ManagedStoreError> {
    let statement = "SELECT binding_id FROM external_principal_groups
             WHERE login_method_id = $1 ORDER BY binding_id";
    let rows = conn
        .fetch(statement, bind![login_method_id], |row| row.get(0))
        .await
        .map_err(sql_unavailable)?;
    collect_rows(rows)
}

/// The method and principal the row of `login_method_id` belongs to, when
/// both still qualify for renewal.
async fn renewable_method(
    conn: &Session,
    login_method_id: &str,
) -> Result<Option<LoginMethodRecord>, ManagedStoreError> {
    let method = conn
        .fetch_optional(
            "SELECT login_method_id, principal_id, method, external_provider, external_subject,
                    status, password_set_at, must_change_password, created_at, updated_at,
                    created_by, updated_by
             FROM principal_login_methods WHERE login_method_id = $1",
            bind![login_method_id],
            login_method_from_row,
        )
        .await
        .map_err(sql_unavailable)?;
    let Some(method) = method else {
        return Ok(None);
    };
    if method.status != "active"
        || method.method != "oidc"
        || method.external_provider.as_deref() != Some("microsoft")
        || method.external_subject.is_none()
    {
        return Ok(None);
    }
    let principal = principal_by_id_without_groups(conn, &method.principal_id).await?;
    Ok((principal.kind == "user" && principal.status == "active").then_some(method))
}

async fn last_flow_sequence(
    conn: &Session,
    subject: &str,
) -> Result<Option<i64>, ManagedStoreError> {
    conn.fetch_optional(
        "SELECT last_flow_sequence FROM oidc_subject_flow_watermarks WHERE external_subject=$1",
        bind![subject],
        |row| row.get(0),
    )
    .await
    .map_err(sql_unavailable)
}

/// Return the checked provider and renewal row from this transaction when
/// the saved start, membership authority and token version still match.
async fn fence_holds(
    conn: &Session,
    fence: &OidcMembershipRenewalFence,
) -> Result<Option<(OidcProviderStateRecord, StoredRow)>, ManagedStoreError> {
    let Some(provider) = oidc_provider_state(conn).await? else {
        return Ok(None);
    };
    if !provider.enabled
        || provider.external_membership_ttl_seconds.is_none()
        || super::microsoft_directory::directory_applied(conn).await? == Some(true)
        || provider.config_generation != fence.config_generation
        || provider.tenant_id != fence.tenant_id
        || provider.client_id != fence.client_id
    {
        return Ok(None);
    }
    let Some(method) = renewable_method(conn, &fence.login_method_id).await? else {
        return Ok(None);
    };
    if method.principal_id != fence.principal_id
        || method.external_subject.as_deref() != Some(fence.external_subject.as_str())
        || last_flow_sequence(conn, &fence.external_subject).await? != fence.last_flow_sequence
    {
        return Ok(None);
    }
    let Some(row) = row(conn, &fence.login_method_id).await? else {
        return Ok(None);
    };
    let record = row.record()?;
    Ok((record.state != OidcMembershipRenewalState::Ended
        && record.token_version == fence.token_version
        && record.last_attempt_at.as_deref() == Some(&fence.started_at)
        && record.failure_count == fence.prior_failure_count
        && record.last_renewed_at == fence.prior_renewed_at)
        .then_some((provider, row)))
}

/// Stores `payload` in `row`'s place under a new token version.
async fn rotate(
    conn: &Session,
    row: &StoredRow,
    provider: &OidcProviderStateRecord,
    key_ring: &CredentialKeyRing,
    payload: &RenewalPayload,
    token_version: &str,
    now: &str,
) -> Result<(), ManagedStoreError> {
    let encrypted = encrypt(
        key_ring,
        &Binding {
            login_method_id: &row.login_method_id,
            external_subject: row.external_subject.as_deref().unwrap_or_default(),
            tenant_id: &provider.tenant_id,
            client_id: &provider.client_id,
            token_version,
        },
        key_ring.active_key_id(),
        payload,
    )?;
    conn.execute(
        "UPDATE oidc_membership_renewals
         SET token_version = $2, payload_version = $3, key_id = $4, nonce = $5,
             ciphertext = $6, recorded_at = $7, updated_at = $7
         WHERE login_method_id = $1 AND token_version = $8",
        bind![
            row.login_method_id,
            token_version,
            PAYLOAD_VERSION,
            encrypted.key_id,
            encrypted.nonce,
            encrypted.ciphertext,
            now,
            row.token_version
        ],
    )
    .await
    .map_err(sql_unavailable)?;
    Ok(())
}

impl ManagedStore {
    /// Starts one renewal attempt in an exclusive transaction (design §8.4):
    /// the provider is enabled at the flight's configuration generation, the
    /// method active and its principal an enabled `user`, the row not ended,
    /// its `next_attempt_after` passed, its last attempt at least 60 s ago and
    /// the evidence inside the renewal window `ttl / 4`. It then records the
    /// attempt's start, which nothing clears, and returns the decrypted
    /// payload with the fence its outcome must still find.
    ///
    /// `now` is read once the store and the transaction's write lock are
    /// held, so a start that waited for them records when it actually ran.
    pub async fn start_oidc_membership_renewal(
        &self,
        key_ring: &CredentialKeyRing,
        request: &OidcMembershipRenewalAttemptRequest,
        now: impl FnOnce() -> DateTime<Utc>,
    ) -> Result<OidcMembershipRenewalAttempt, ManagedStoreError> {
        let tx = self.begin(Class::Exclusive).await?;
        let result = Self::stage_membership_renewal_start(&tx, key_ring, request, now()).await;
        if matches!(result, Ok(OidcMembershipRenewalAttempt::Skipped(_))) {
            tx.rollback().await?;
            return result;
        }
        tx.finish(result).await
    }

    async fn stage_membership_renewal_start(
        tx: &Session,
        key_ring: &CredentialKeyRing,
        request: &OidcMembershipRenewalAttemptRequest,
        now: DateTime<Utc>,
    ) -> Result<OidcMembershipRenewalAttempt, ManagedStoreError> {
        let now_time = DateTime::<Utc>::from_timestamp(now.timestamp(), 0)
            .ok_or_else(|| input_invalid("membership renewal time is invalid"))?;
        let now = normalized_timestamp(now_time);
        let skip = OidcMembershipRenewalAttempt::Skipped;
        let provider = match oidc_provider_state(tx).await? {
            Some(provider)
                if provider.enabled
                    && provider.config_generation == request.config_generation
                    && super::microsoft_directory::directory_applied(tx).await? != Some(true) =>
            {
                provider
            }
            _ => return Ok(skip(OidcMembershipRenewalSkip::ProviderChanged)),
        };
        let Some(method) = renewable_method(tx, &request.login_method_id).await? else {
            return Ok(skip(OidcMembershipRenewalSkip::NotRenewable));
        };
        let Some(row) = row(tx, &request.login_method_id).await? else {
            return Ok(skip(OidcMembershipRenewalSkip::NotRenewable));
        };
        let record = row.record()?;
        if record.state == OidcMembershipRenewalState::Ended {
            return Ok(skip(OidcMembershipRenewalSkip::NotRenewable));
        }
        if let Some(next) = record.next_attempt_after.as_deref()
            && stored_time(next)? > now_time
        {
            return Ok(skip(OidcMembershipRenewalSkip::NotDue));
        }
        if let Some(last) = record.last_attempt_at.as_deref()
            && now_time.signed_duration_since(stored_time(last)?)
                < Duration::seconds(MEMBERSHIP_RENEWAL_MIN_ATTEMPT_INTERVAL_SECONDS)
        {
            return Ok(skip(OidcMembershipRenewalSkip::AttemptInterval));
        }
        let Some(ttl) = provider.external_membership_ttl_seconds else {
            return Ok(skip(OidcMembershipRenewalSkip::ProviderChanged));
        };
        let ahead = i64::try_from(ttl / 4).unwrap_or(i64::MAX);
        if let Some(valid_until) = evidence_valid_until(tx, &method.login_method_id).await?
            && stored_time(&valid_until)?.signed_duration_since(now_time) > Duration::seconds(ahead)
        {
            return Ok(skip(OidcMembershipRenewalSkip::EvidenceCurrent));
        }
        let material = row.material(key_ring, &provider)?.ok_or_else(invalid_row)?;
        tx.execute(
            "UPDATE oidc_membership_renewals SET last_attempt_at = $2, updated_at = $2
             WHERE login_method_id = $1",
            bind![method.login_method_id, now],
        )
        .await
        .map_err(sql_unavailable)?;
        let subject = method.external_subject.ok_or_else(invalid_row)?;
        let start = OidcMembershipRenewalStart {
            fence: OidcMembershipRenewalFence {
                login_method_id: method.login_method_id.clone(),
                principal_id: method.principal_id.clone(),
                last_flow_sequence: last_flow_sequence(tx, &subject).await?,
                external_subject: subject,
                config_generation: provider.config_generation,
                tenant_id: provider.tenant_id.clone(),
                client_id: provider.client_id.clone(),
                token_version: record.token_version,
                started_at: now,
                prior_failure_count: record.failure_count,
                prior_renewed_at: record.last_renewed_at,
            },
            material,
            failure_count: record.failure_count,
        };
        Ok(OidcMembershipRenewalAttempt::Started(Box::new(start)))
    }

    /// Writes one attempt's outcome in an exclusive transaction when its
    /// fence still holds (design §8.8); otherwise writes nothing.
    ///
    /// A renewal replaces the method's evidence with its complete groups,
    /// matched like a sign-in's, only when its raw `iat` is strictly newer
    /// than every trusted observation, and raises the watermark either way
    /// (§8.7); it stores a returned refresh token under a new token version,
    /// records `last_renewed_at` and clears failures. A failure counts toward
    /// `failure_count` and leaves evidence to expire, except that a fresh
    /// overage clears it immediately. An ending deletes the stored token.
    pub async fn commit_oidc_membership_renewal(
        &self,
        request: OidcMembershipRenewalCommitRequest,
    ) -> Result<OidcMembershipRenewalCommit, ManagedStoreError> {
        let now_time = parse_time(&request.now)?;
        let rotation_allowed = matches!(
            request.result,
            OidcMembershipRenewalResult::Renewed { .. }
                | OidcMembershipRenewalResult::Failed {
                    code: OidcMembershipRenewalFailureCode::GroupsIncomplete,
                    ..
                }
        );
        if request.rotation.is_some() && !rotation_allowed {
            return Err(input_invalid(
                "only a renewal or incomplete groups store a returned refresh token",
            ));
        }
        if let OidcMembershipRenewalResult::Renewed {
            external_group_ids, ..
        } = &request.result
        {
            for group_id in external_group_ids {
                validate_external_group_id(group_id)?;
            }
        }
        let next_attempt_after = match &request.result {
            OidcMembershipRenewalResult::Failed {
                next_attempt_after, ..
            } => Some(normalized_timestamp(parse_time(next_attempt_after)?)),
            _ => None,
        };
        // fence_holds verifies the method belongs to this principal before
        // replacing any evidence or renewal metadata for that method.
        let tx = self
            .begin(Class::Exclusive)
            .await?
            .changing(request_snapshot::Change::Principal(
                request.fence.principal_id.clone(),
            ));
        let result = self
            .stage_membership_renewal_commit(&tx, request, now_time, next_attempt_after)
            .await;
        if matches!(result, Ok(OidcMembershipRenewalCommit::Superseded)) {
            tx.rollback().await?;
            return result;
        }
        tx.finish(result).await
    }

    async fn stage_membership_renewal_commit(
        &self,
        tx: &Session,
        request: OidcMembershipRenewalCommitRequest,
        now_time: DateTime<Utc>,
        next_attempt_after: Option<String>,
    ) -> Result<OidcMembershipRenewalCommit, ManagedStoreError> {
        let now = normalized_timestamp(now_time);
        let Some((provider, row)) = fence_holds(tx, &request.fence).await? else {
            return Ok(OidcMembershipRenewalCommit::Superseded);
        };
        let login_method_id = request.fence.login_method_id.as_str();
        let mut evidence = None;
        let mut membership_changed = false;
        let observation = match &request.result {
            OidcMembershipRenewalResult::Renewed {
                issued_at,
                external_group_ids,
            } => Some((*issued_at, Some(external_group_ids))),
            OidcMembershipRenewalResult::Failed {
                code: OidcMembershipRenewalFailureCode::GroupsIncomplete,
                observed_issued_at: Some(issued_at),
                overage: true,
                ..
            } => Some((*issued_at, None)),
            _ => None,
        };
        if let Some((issued_at, groups)) = observation {
            let ttl = i64::try_from(
                provider
                    .external_membership_ttl_seconds
                    .ok_or_else(invalid_row)?,
            )
            .map_err(|_| invalid_row())?;
            let evidence_at =
                DateTime::<Utc>::from_timestamp(issued_at.min(now_time.timestamp()), 0)
                    .ok_or_else(|| input_invalid("membership renewal iat is invalid"))?;
            let valid_until = evidence_at + Duration::seconds(ttl);
            if valid_until <= now_time {
                return Ok(OidcMembershipRenewalCommit::Superseded);
            }
            if issued_at > row.observation_iat {
                let before = evidence_bindings(tx, login_method_id).await?;
                let (matched, source) = match groups {
                    Some(ids) => (
                        matched_external_group_bindings(tx, ids).await?,
                        OidcMembershipEvidence::Replaced,
                    ),
                    None => (Vec::new(), OidcMembershipEvidence::GroupsNotReceived),
                };
                replace_oidc_membership_evidence_tx(
                    tx,
                    login_method_id,
                    &matched,
                    source,
                    &OidcEvidenceWindow {
                        observed_at: &now,
                        evidence_at: &normalized_timestamp(evidence_at),
                        valid_until: Some(&normalized_timestamp(valid_until)),
                    },
                )
                .await?;
                membership_changed = evidence_bindings(tx, login_method_id).await? != before;
                evidence = Some(source);
            } else {
                evidence = Some(OidcMembershipEvidence::KeptNewer);
            }
        }
        if let Some(rotation) = &request.rotation {
            rotate(
                tx,
                &row,
                &provider,
                &rotation.key_ring,
                &rotation.payload,
                &rotation.token_version,
                &now,
            )
            .await?;
        }
        match &request.result {
            OidcMembershipRenewalResult::Renewed { issued_at, .. } => {
                raise_observation(tx, login_method_id, *issued_at, &now).await?;
                tx.execute(
                    "UPDATE oidc_membership_renewals
                     SET state = 'active', ended_reason = NULL, failure_count = 0,
                         last_failure_code = NULL, last_failure_at = NULL,
                         next_attempt_after = NULL, last_renewed_at = $2, updated_at = $2
                     WHERE login_method_id = $1",
                    bind![login_method_id, now],
                )
                .await
                .map_err(sql_unavailable)?;
            }
            OidcMembershipRenewalResult::Failed {
                code,
                observed_issued_at,
                ..
            } => {
                if let Some(issued_at) = observed_issued_at {
                    raise_observation(tx, login_method_id, *issued_at, &now).await?;
                }
                let state = match code {
                    OidcMembershipRenewalFailureCode::Throttled
                    | OidcMembershipRenewalFailureCode::Unavailable => {
                        OidcMembershipRenewalState::Retrying
                    }
                    _ => OidcMembershipRenewalState::Blocked,
                };
                tx.execute(
                    "UPDATE oidc_membership_renewals
                     SET state = $2, ended_reason = NULL, failure_count = failure_count + 1,
                         last_failure_code = $3, last_failure_at = $4, next_attempt_after = $5,
                         updated_at = $4
                     WHERE login_method_id = $1",
                    bind![
                        login_method_id,
                        state.as_str(),
                        code.as_str(),
                        now,
                        next_attempt_after
                    ],
                )
                .await
                .map_err(sql_unavailable)?;
            }
            OidcMembershipRenewalResult::Ended(reason) => {
                tx.execute(
                    "UPDATE oidc_membership_renewals
                     SET state = 'ended', ended_reason = $2, payload_version = NULL,
                         key_id = NULL, nonce = NULL, ciphertext = NULL,
                         failure_count = failure_count + 1, last_failure_code = NULL,
                         last_failure_at = NULL, next_attempt_after = NULL, recorded_at = $3,
                         updated_at = $3
                     WHERE login_method_id = $1",
                    bind![login_method_id, reason.as_str(), now],
                )
                .await
                .map_err(sql_unavailable)?;
            }
        }
        let record = self::row(tx, login_method_id)
            .await?
            .ok_or_else(invalid_row)?
            .record()?;
        let membership = effective_membership_at_conn(
            self.microsoft_directory,
            tx,
            &request.fence.principal_id,
            &now,
        )
        .await?;
        let valid_until = evidence_valid_until(tx, login_method_id).await?;
        Ok(OidcMembershipRenewalCommit::Committed(Box::new(
            OidcMembershipRenewalCommitted {
                principal_id: request.fence.principal_id,
                record,
                membership,
                evidence,
                valid_until,
                membership_changed,
            },
        )))
    }

    /// The evidence window of `login_method_id`: when its Microsoft group
    /// evidence expires, or `None` when it has no token deadline.
    pub async fn oidc_membership_valid_until(
        &self,
        login_method_id: &str,
    ) -> Result<Option<String>, ManagedStoreError> {
        let conn = self.begin(Class::Snapshot).await?;
        let result = evidence_valid_until(&conn, login_method_id).await;
        conn.finish(result).await
    }

    /// `principal_id`'s Microsoft login method with its evidence window and
    /// renewal row, read together; `None` when it has no Microsoft method.
    pub async fn microsoft_membership(
        &self,
        principal_id: &str,
    ) -> Result<Option<MicrosoftMembershipRecord>, ManagedStoreError> {
        let conn = self.begin(Class::Snapshot).await?;
        let result = async {
            let Some(method) = oidc_login_method_for_principal(&conn, principal_id).await? else {
                return Ok(None);
            };
            // Never use a transferred binding as a token renewal window. It
            // still has a deadline to show the person whose grants depend on it.
            let (valid_until, groups_received) = conn.fetch_optional(
                "SELECT coalesce(
                    (SELECT MIN(least(transition_until, coalesce(valid_until, transition_until)))
                     FROM external_principal_groups WHERE login_method_id=$1 AND transition_until IS NOT NULL),
                    CASE WHEN rs.groups_received=1 THEN rs.valid_until END),
                    rs.groups_received
                 FROM oidc_provider_state ps LEFT JOIN oidc_membership_refresh_state rs
                   ON rs.login_method_id=$1 AND ps.directory_applied=0
                 WHERE ps.provider_id='microsoft'",
                bind![&method.login_method_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            ).await
            .map_err(sql_unavailable)?.unwrap_or_default();
            let renewal = row(&conn, &method.login_method_id).await?
                .map(|row| row.record())
                .transpose()?;
            Ok(Some(MicrosoftMembershipRecord {
                login_method_id: method.login_method_id,
                groups_received,
                valid_until,
                renewal,
            }))
        }.await;
        conn.finish(result).await
    }

    /// The membership-renewal row of `login_method_id`, without its payload.
    pub async fn oidc_membership_renewal(
        &self,
        login_method_id: &str,
    ) -> Result<Option<OidcMembershipRenewalRecord>, ManagedStoreError> {
        let conn = self.begin(Class::Snapshot).await?;
        let result = async {
            row(&conn, login_method_id)
                .await?
                .map(|row| row.record())
                .transpose()
        }
        .await;
        conn.finish(result).await
    }

    /// Test support: the decrypted payload of `login_method_id`'s row, when
    /// it holds one.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn oidc_membership_renewal_material(
        &self,
        ring: &CredentialKeyRing,
        login_method_id: &str,
    ) -> Result<Option<OidcMembershipRenewalMaterial>, ManagedStoreError> {
        let conn = self.begin(Class::Snapshot).await?;
        let result = async {
            let Some(row) = row(&conn, login_method_id).await? else {
                return Ok(None);
            };
            row.record()?;
            let Some(provider) = provider_for(&conn, std::slice::from_ref(&row)).await? else {
                return Ok(None);
            };
            row.material(ring, &provider)
        }
        .await;
        conn.finish(result).await
    }
}

#[cfg(test)]
#[path = "oidc_membership_renewal_tests.rs"]
mod tests;

mod agent_token_issuance;
#[path = "postgresql/import/material.rs"]
pub(crate) mod sqlite_material;
pub use agent_token_issuance::*;
mod application_access;
pub use application_access::*;
mod issued_access;
pub use issued_access::{AgentDeadline, CallerTokenDeadline, GrantDeadline, KeyDeadline};
use issued_access::{DEADLINE_BATCH, token_expiry};
mod access_key_types;
mod connection_credentials;
mod credential_expiration;
pub use access_key_types::*;
pub(crate) use credential_expiration::{CredentialExpiration, credential_expiration};
mod access_keys;
pub use access_keys::*;
mod identity_access;
mod identity_resolution;
mod identity_tokens;
pub use identity_access::{
    AttestedIdentityProof, IdentityAccessRecord, ResolvedAttestedIdentity, UsernameBindingRecord,
    UsernameBindingUpdate,
};
use identity_access::{AttestedProofLookup, AttestedSnapshotEvidence};
pub(crate) use identity_access::{AttestedRequestIdentity, AttestedSnapshotAdmission};
pub use identity_resolution::{
    IdentityTokenFacts, IdentityTokenResolution, is_identity_token_fingerprint,
};
mod principal_access;
pub use principal_access::*;
use principal_access::{require_self_service, validate_principal_access};
mod catalog_inputs;
#[path = "imported_store.rs"]
mod imported_store;
pub(crate) use catalog_inputs::CatalogInputs;
pub use imported_store::*;
mod import_dispatch;
mod import_writer;
pub use import_writer::UnconfirmedImportChange;
mod imported_documents;
mod imported_gateway_routes;
pub use imported_documents::ImportedDocumentMetadata;
pub(crate) use imported_documents::{validate_document_bytes, validate_document_filename};
mod imported_resource_types;
pub use imported_resource_types::{
    DeletedResourceAttributes, ImportedTypeEffects, ImportedTypeTransaction,
};
mod listing;
mod local_identity;
pub use local_identity::LocalIdentityToken;
mod local_password_failures;
mod microsoft_directory;
pub use microsoft_directory::{
    DirectoryMapping, DirectoryPerson, DirectoryProfileUpdate, MappingRead, MembershipDelta,
    MicrosoftDirectoryAccount, MicrosoftDirectoryAccountChange,
};
mod microsoft_enrollments;
pub use microsoft_enrollments::*;
pub(crate) mod oauth;
pub(crate) mod oauth_revocation;
mod oidc_membership_renewal;
pub use oidc_membership_renewal::{
    MembershipRenewalHint, MicrosoftMembershipRecord, OidcMembershipEvidence,
    OidcMembershipRenewalAttempt, OidcMembershipRenewalAttemptRequest, OidcMembershipRenewalCommit,
    OidcMembershipRenewalCommitRequest, OidcMembershipRenewalCommitted,
    OidcMembershipRenewalEndedReason, OidcMembershipRenewalFailureCode, OidcMembershipRenewalFence,
    OidcMembershipRenewalLastFailure, OidcMembershipRenewalMaterial, OidcMembershipRenewalRecord,
    OidcMembershipRenewalResult, OidcMembershipRenewalRotation, OidcMembershipRenewalSignIn,
    OidcMembershipRenewalSkip, OidcMembershipRenewalStart, OidcMembershipRenewalState,
    OidcMembershipRenewalStatus, OidcMembershipRenewalStatusState, OidcRenewalReference,
};
mod account_usernames;
mod principal_service_limits;
pub use account_usernames::*;
mod resource_attributes;
pub(crate) use resource_attributes::{AdmittedResourceEntry, CommandResourceAttributes};
mod resources;
use crate::load_secret_ref_value;

use crate::sqlite_support::sha256_hex;
use crate::{
    AgentInvokeTokenCaveats, BrokerTokensConfig, ConfiguredExecutionContexts,
    CredentialEncryptionConfig, CredentialEncryptionKeyConfig, EXECUTION_CONTEXT_MAX_VALUES,
    POLICY_GRANT_MAX_SUBJECTS, ResourceSelection, is_safe_identifier, is_safe_principal,
    is_valid_execution_context_value,
};
use crate::{ResourceCatalog, ResourceDefinition, ResourceGroupDefinition};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use agent_access_provider::{
    ExecutionCredential, ReasonCode, ResourceSelector, ResourceType, is_service_name,
};
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use hmac::{Hmac, Mac};
pub use identity_tokens::{IdentityTokenMetadata, IdentityTokenSettingsUpdate};
pub use principal_service_limits::{
    PrincipalServiceLimitRecord, PrincipalServiceLimitWriteRequest,
};
use rand::RngCore;
use rand::rngs::OsRng;
pub use resources::*;
#[cfg(test)]
pub(crate) mod commit_fault;
pub(crate) mod credential_discovery;
mod credential_rewrap;
mod policy_confirmation;
pub use policy_confirmation::CatalogEvidence;
mod query;
mod request_snapshot;
pub(super) mod rewrap;
mod storage;
use crate::postgresql::{
    driver::{Class, Driver, DriverError, Outcome, UsageLookup},
    ownership::Term,
    schema,
};
pub(crate) use query::Session;
use query::{Decoded, PublicationBasis, Record, bind};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
#[cfg(test)]
use std::path::Path;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
#[cfg(test)]
use std::time::{Duration as StdDuration, Instant};
pub use storage::StorageScope;
use subtle::ConstantTimeEq;
use thiserror::Error;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

pub const MANAGED_STORE_SCHEMA_VERSION: &str = schema::VERSION;
// Credential ciphertext authentication is independent of the database schema version.
const CREDENTIAL_AAD_SCHEMA_VERSION: &str = "002_credential_secret_material";
const LOCAL_PASSWORD_ARGON2_MEMORY_KIB: u32 = 64 * 1024;
const LOCAL_PASSWORD_ARGON2_ITERATIONS: u32 = 3;
const LOCAL_PASSWORD_ARGON2_PARALLELISM: u32 = 1;
const LOCAL_PASSWORD_MAX_CONCURRENT: usize = 2;
const LOCAL_PASSWORD_MAX_ADMIN_CONCURRENT: usize = 1;
static DUMMY_LOCAL_PASSWORD_HASH_PHC: OnceLock<String> = OnceLock::new();

const SQLITE_ENCRYPTED_BACKEND: &str = "sqlite_encrypted";

async fn verify_material_at(
    conn: &Session,
    key_ring: Option<&CredentialKeyRing>,
) -> Result<(), ManagedStoreError> {
    check_policy_revision_ready(conn).await?;
    identity_access::check_identity_token_rows(conn).await?;
    imported_documents::check_rows(conn).await?;
    agent_token_issuance::validate_context_rows(conn).await?;
    imported_gateway_routes::check_rows(conn).await?;
    microsoft_enrollments::check_rows(conn).await?;
    application_access::check_rows(conn).await?;
    account_usernames::check_rows(conn).await?;
    access_keys::check_rows(conn).await?;
    identity_access::check_integrity(conn).await?;
    check_secret_material_ready(conn, key_ring).await?;
    identity_tokens::check_ready(conn, key_ring).await?;
    oauth::check_ready(conn, key_ring).await?;
    oauth_revocation::check_ready(conn, key_ring).await?;
    oidc_membership_renewal::check_ready(conn, key_ring).await?;
    resource_attributes::check_ready(conn, key_ring).await?;
    imported_store::check_ready(conn, key_ring).await?;
    let key_ids = active_credential_key_ids(conn).await?;
    match key_ring {
        Some(key_ring) => {
            for key_id in key_ids {
                if !key_ring.has_key(&key_id) {
                    return Err(ManagedStoreError::EncryptionKeyMissing(key_id));
                }
            }
        }
        None if !key_ids.is_empty() => {
            return Err(ManagedStoreError::EncryptionKeyMissing(
                "credential key ring".to_string(),
            ));
        }
        None => {}
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PolicyValidationIssue {
    pub field: String,
    pub code: String,
    pub message: String,
}

/// An import change refused because stored resources, group exclusions or retained grants
/// would not stay valid under it. The message names them for people; the
/// lists name them for clients, which management reports as
/// `target.affectedGrants`, `target.resources` and `target.resourceGroups`.
#[non_exhaustive]
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ImportChangeBlocked {
    pub message: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub affected_grants: Vec<ImportBlockingGrant>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub resources: Vec<ImportBlockingResource>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub resource_groups: Vec<ImportBlockingResourceGroup>,
}

/// A retained grant the change would leave invalid, with the policy
/// validation issue's code and message.
#[non_exhaustive]
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ImportBlockingGrant {
    pub id: String,
    pub reason_code: String,
    pub reason: String,
}

/// An excluded group membership preventing a resource type capability change.
#[non_exhaustive]
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ImportBlockingResourceGroup {
    #[serde(rename = "type")]
    pub resource_type: String,
    pub id: String,
    pub resource_ids: Vec<String>,
}

/// A stored resource that prevents the change, by Broker type and ID.
#[non_exhaustive]
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ImportBlockingResource {
    #[serde(rename = "type")]
    pub resource_type: String,
    pub id: String,
}

#[derive(Debug, Error)]
pub enum ManagedStoreError {
    #[error("managed store is unavailable: {0}")]
    Unavailable(String),
    #[error("managed operation outcome could not be confirmed")]
    OutcomeUnknown,
    #[error("managed ownership is no longer current")]
    StaleOwner,
    #[error("managed storage operation failed")]
    StorageFailure,
    #[error("managed store migration is required")]
    MigrationRequired,
    #[error("managed store schema is invalid: {0}")]
    SchemaInvalid(String),
    #[error("encryption key is missing: {0}")]
    EncryptionKeyMissing(String),
    #[error("encryption key is invalid: {0}")]
    EncryptionKeyInvalid(String),
    #[error("credential encryption failed")]
    CredentialEncryptFailed,
    #[error("credential decryption failed")]
    CredentialDecryptFailed,
    #[error("principal is required")]
    PrincipalRequired,
    #[error("principal was not found")]
    PrincipalNotFound,
    #[error("principal is disabled")]
    PrincipalDisabled,
    #[error("self-service is disabled")]
    SelfServiceDisabled,
    #[error("{}", category.message())]
    TokenIssuanceDenied { category: TokenIssuanceDenial },
    #[error("group was not found")]
    GroupNotFound,
    #[error("resource was not found")]
    ResourceNotFound,
    #[error(
        "Resource \"{0}\" already exists with this resource type and coverage. Open the existing resource to edit it."
    )]
    ResourceConflict(Box<CatalogAuditEntity>),
    #[error("resource group was not found")]
    ResourceGroupNotFound,
    #[error("resource or resource group is in use; remove references before deletion")]
    ResourceInUse,
    #[error("policy grant was not found")]
    PolicyGrantNotFound,
    #[error("scoped policy managers cannot move grants between services")]
    PolicyManagementServiceMoveDenied,
    #[error("policy authority is unavailable: {0}")]
    PolicyAuthorityUnavailable(String),
    #[error("policy validation failed: {0}")]
    PolicyValidationFailed(String),
    #[error("policy validation failed")]
    PolicyValidationIssues(Vec<PolicyValidationIssue>),
    #[error("reload or policy mutation is already in progress")]
    ReloadInProgress,
    #[error("principal already exists")]
    PrincipalAlreadyExists,
    #[error("version conflict")]
    VersionConflict,
    /// An exclusive publisher saw newer dependencies and rolled back before
    /// executing any business operation. Client preconditions still apply.
    #[error("managed configuration changed before the mutation")]
    PublicationBehind { generation: u64, catalog: u64 },
    #[error("identity binding conflicts with an existing identity")]
    IdentityBindingConflict,
    #[error("identity version conflict")]
    IdentityVersionConflict,
    #[error("identity binding was not found")]
    IdentityBindingNotFound,
    #[error("application authorization request was not found or is no longer valid")]
    ApplicationAuthorizationInvalid,
    #[error("application authorization request capacity is exhausted")]
    ApplicationAuthorizationCapacity,
    #[error("application access is denied: {}", .0.as_str())]
    ApplicationAccessDenied(ApplicationConnectDenial),
    #[error("application access was not found")]
    ApplicationAccessNotFound,
    #[error("{}", .0.message())]
    AccountUsernameRefused(AccountUsernameRefused),
    #[error("{}", .0.message())]
    AccessKeyRefused(AccessKeyRefused),
    #[error("access key was not found")]
    AccessKeyNotFound,
    #[error("attested identity is denied")]
    AttestedIdentityDenied,
    #[error("broker token was not found")]
    BrokerTokenNotFound,
    #[error("broker token is expired")]
    BrokerTokenExpired,
    #[error("broker token is revoked")]
    BrokerTokenRevoked,
    #[error("broker token is paused")]
    BrokerTokenPaused,
    #[error("broker token cannot be changed in its current state")]
    BrokerTokenStateConflict,
    #[error("broker token class is denied")]
    BrokerTokenClassDenied,
    #[error("local login failed")]
    LocalLoginFailed,
    #[error("local password work capacity is exhausted")]
    LocalPasswordBusy,
    #[error("local login is locked")]
    LocalLoginLocked,
    #[error("local password sign-in is not enabled")]
    LocalPasswordNotEnabled,
    #[error("local password sign-in is already enabled")]
    LocalPasswordAlreadyEnabled,
    #[error("OIDC provider state is unavailable")]
    OidcProviderUnavailable,
    #[error("OIDC authorization flow was not found or is no longer valid")]
    OidcFlowInvalid,
    #[error("OIDC authorization flow is expired")]
    OidcFlowExpired,
    #[error("OIDC authorization flow capacity is exhausted")]
    OidcFlowCapacity,
    #[error("OIDC callback is stale")]
    OidcCallbackStale,
    #[error("OIDC login method conflicts with an existing binding")]
    OidcLoginMethodConflict,
    #[error("Microsoft identity or pending email is already owned")]
    DirectoryPersonOwned(String),
    #[error("the matched Microsoft group mappings changed during the directory read; retry")]
    DirectoryMembershipChanged,
    #[error("Microsoft users must be picked by object ID")]
    MicrosoftObjectIdRequired,
    #[error("group membership is managed by Microsoft")]
    GroupMembershipManagedByMicrosoft,
    #[error("principal is blocked by Microsoft")]
    PrincipalBlockedByMicrosoft,
    #[error("external group binding was not found")]
    ExternalGroupBindingNotFound,
    #[error("external group binding conflicts with an existing mapping")]
    ExternalGroupBindingConflict,
    #[error("Microsoft group is already mapped")]
    DirectoryGroupOwned(String),
    #[error("OIDC admission was denied")]
    OidcAdmissionDenied,
    #[error("credential was not found")]
    CredentialNotFound,
    #[error("credential is expired")]
    CredentialExpired,
    #[error("input is invalid: {0}")]
    InputInvalid(String),
    #[error("input is invalid: {}", .0.message)]
    ImportChangeBlocked(Box<ImportChangeBlocked>),
    #[error("credential is invalid: {0}")]
    CredentialInvalid(String),
    #[error("right is missing")]
    RightMissing,
}

impl ManagedStoreError {
    pub fn reason_code(&self) -> ReasonCode {
        match self {
            Self::Unavailable(_) | Self::StaleOwner => ReasonCode::ManagedStoreUnavailable,
            Self::OutcomeUnknown => ReasonCode::ManagedStoreOutcomeUnknown,
            Self::StorageFailure => ReasonCode::OperationFailed,
            Self::MigrationRequired | Self::SchemaInvalid(_) => {
                ReasonCode::ManagedStoreMigrationRequired
            }
            Self::EncryptionKeyMissing(_) => ReasonCode::EncryptionKeyMissing,
            Self::EncryptionKeyInvalid(_) => ReasonCode::EncryptionKeyInvalid,
            Self::CredentialEncryptFailed => ReasonCode::CredentialEncryptFailed,
            Self::CredentialDecryptFailed => ReasonCode::CredentialDecryptFailed,
            Self::PrincipalRequired => ReasonCode::PrincipalRequired,
            Self::PrincipalNotFound => ReasonCode::PrincipalNotFound,
            Self::PrincipalDisabled => ReasonCode::PrincipalDisabled,
            Self::SelfServiceDisabled => ReasonCode::SelfServiceDisabled,
            Self::TokenIssuanceDenied { .. } => ReasonCode::TokenIssuanceDenied,
            Self::GroupNotFound => ReasonCode::GroupNotFound,
            Self::ResourceNotFound => ReasonCode::ResourceNotFound,
            Self::ResourceGroupNotFound => ReasonCode::ResourceGroupNotFound,
            Self::ResourceInUse => ReasonCode::ResourceInUse,
            Self::PolicyGrantNotFound => ReasonCode::PolicyGrantNotFound,
            Self::PolicyManagementServiceMoveDenied => ReasonCode::ManagementDenied,
            Self::PolicyAuthorityUnavailable(_) => ReasonCode::PolicyAuthorityUnavailable,
            Self::PolicyValidationFailed(_) | Self::PolicyValidationIssues(_) => {
                ReasonCode::PolicyValidationFailed
            }
            Self::ReloadInProgress => ReasonCode::ReloadInProgress,
            Self::PrincipalAlreadyExists
            | Self::VersionConflict
            | Self::PublicationBehind { .. } => ReasonCode::VersionConflict,
            Self::IdentityBindingConflict => ReasonCode::IdentityBindingConflict,
            Self::IdentityVersionConflict => ReasonCode::IdentityVersionConflict,
            Self::IdentityBindingNotFound => ReasonCode::IdentityBindingNotFound,
            Self::ApplicationAuthorizationInvalid => ReasonCode::ApplicationAuthorizationInvalid,
            Self::ApplicationAuthorizationCapacity => ReasonCode::ConcurrencyLimited,
            Self::ApplicationAccessDenied(_) => ReasonCode::ApplicationAccessDenied,
            Self::ApplicationAccessNotFound => ReasonCode::ApplicationAccessNotFound,
            Self::AccountUsernameRefused(refused) => refused.refusal.reason_code(),
            Self::AccessKeyRefused(_) => ReasonCode::BrokerAccessKeyDenied,
            Self::AccessKeyNotFound => ReasonCode::BrokerAccessKeyNotFound,
            Self::AttestedIdentityDenied => ReasonCode::IdentityAssertionDenied,
            Self::BrokerTokenNotFound => ReasonCode::BrokerTokenNotFound,
            Self::BrokerTokenExpired => ReasonCode::BrokerTokenExpired,
            Self::BrokerTokenRevoked => ReasonCode::BrokerTokenRevoked,
            Self::BrokerTokenPaused => ReasonCode::BrokerTokenPaused,
            Self::BrokerTokenStateConflict => ReasonCode::BrokerTokenStateConflict,
            Self::BrokerTokenClassDenied => ReasonCode::BrokerTokenClassDenied,
            Self::LocalLoginFailed => ReasonCode::LocalLoginFailed,
            Self::LocalLoginLocked => ReasonCode::LocalLoginLocked,
            Self::LocalPasswordBusy => ReasonCode::ConcurrencyLimited,
            Self::LocalPasswordNotEnabled => ReasonCode::LocalPasswordNotEnabled,
            Self::LocalPasswordAlreadyEnabled => ReasonCode::LocalPasswordAlreadyEnabled,
            Self::OidcProviderUnavailable => ReasonCode::OidcUnavailable,
            Self::OidcFlowInvalid | Self::OidcCallbackStale => ReasonCode::OidcFlowInvalid,
            Self::OidcFlowExpired => ReasonCode::OidcFlowExpired,
            Self::OidcFlowCapacity => ReasonCode::OidcUnavailable,
            Self::DirectoryMembershipChanged => ReasonCode::DirectoryUnavailable,
            Self::MicrosoftObjectIdRequired => ReasonCode::MicrosoftObjectIdRequired,
            Self::GroupMembershipManagedByMicrosoft => {
                ReasonCode::GroupMembershipManagedByMicrosoft
            }
            Self::PrincipalBlockedByMicrosoft => ReasonCode::PrincipalBlockedByMicrosoft,
            Self::OidcLoginMethodConflict | Self::DirectoryPersonOwned(_) => {
                ReasonCode::OidcLoginMethodConflict
            }
            Self::DirectoryGroupOwned(_) | Self::ExternalGroupBindingConflict => {
                ReasonCode::ExternalGroupBindingConflict
            }
            Self::ExternalGroupBindingNotFound => ReasonCode::ExternalGroupBindingNotFound,
            Self::OidcAdmissionDenied => ReasonCode::OidcAdmissionDenied,
            Self::CredentialNotFound => ReasonCode::CredentialNotFound,
            Self::CredentialExpired => ReasonCode::CredentialExpired,
            Self::InputInvalid(_) | Self::ResourceConflict(_) | Self::ImportChangeBlocked(_) => {
                ReasonCode::InputInvalid
            }
            Self::CredentialInvalid(_) => ReasonCode::CredentialInvalid,
            Self::RightMissing => ReasonCode::RightMissing,
        }
    }
}

// Bounded CPU work shared across all generations in this process.
struct LocalPasswordWork {
    hashes: Arc<tokio::sync::Semaphore>,
    admin_hashes: Arc<tokio::sync::Semaphore>,
    requests: Arc<tokio::sync::Semaphore>,
}

const MATERIAL_CURRENT: u8 = 0;
const MATERIAL_COMMITTING: u8 = 1;
const MATERIAL_RETIRED: u8 = 2;

/// Register under the usage guard and retire under the exclusive guard.
/// The registry mutex never spans an await.
#[derive(Default)]
struct CredentialMaterialProofs {
    current: BTreeMap<(String, String), Weak<AtomicU8>>,
    preparing_material: usize,
}
impl CredentialMaterialProofs {
    fn begin_preparing(&mut self) {
        self.preparing_material += 1;
    }

    fn end_preparing(&mut self) {
        self.preparing_material -= 1;
    }

    fn capture(&mut self, credential_id: &str, version: &str) -> Arc<AtomicU8> {
        self.current.retain(|_, proof| proof.strong_count() > 0);
        self.capture_live(credential_id, version)
    }

    fn capture_live(&mut self, credential_id: &str, version: &str) -> Arc<AtomicU8> {
        let key = (credential_id.to_owned(), version.to_owned());
        if let Some(proof) = self.current.get(&key).and_then(Weak::upgrade)
            && Self::still_registered(&proof)
        {
            return proof;
        }
        let proof = Arc::new(AtomicU8::new(MATERIAL_CURRENT));
        self.current.insert(key, Arc::downgrade(&proof));
        proof
    }

    // A previous writer can have released its database lock without
    // receiving its rollback reply yet. Its guard must not resurrect an
    // untracked proof after we replace it, or skip the next rotation.
    // Only this locked registry moves a current proof to committing.
    fn still_registered(proof: &AtomicU8) -> bool {
        proof.compare_exchange(
            MATERIAL_COMMITTING,
            MATERIAL_RETIRED,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) == Err(MATERIAL_CURRENT)
    }

    fn prepare_commit(&mut self, credential_id: &str) -> CredentialMaterialCommit {
        self.current.retain(|_, proof| proof.strong_count() > 0);
        let proofs = self
            .current
            .iter()
            .filter_map(|((id, _), proof)| {
                if id != credential_id {
                    return None;
                }
                let proof = proof.upgrade()?;
                if !Self::still_registered(&proof) {
                    return None;
                }
                proof
                    .compare_exchange(
                        MATERIAL_CURRENT,
                        MATERIAL_COMMITTING,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .ok()
                    .map(|_| proof)
            })
            .collect();
        CredentialMaterialCommit { proofs }
    }
}

/// Dispatch cannot cross a successful commit before its old proofs are retired.
/// Cancellation and ambiguous completion fail closed. A fresh guarded
/// resolution will create a new proof if the old material is still live.
struct CredentialMaterialCommit {
    proofs: Vec<Arc<AtomicU8>>,
}
impl CredentialMaterialCommit {
    async fn publish(self, tx: Session) -> Result<(), ManagedStoreError> {
        let result = tx.commit().await;
        if result
            .as_ref()
            .is_err_and(|e| matches!(e.outcome(), Outcome::NotApplied | Outcome::Refused))
        {
            self.restore_after_rollback();
        }
        result.map_err(sql_unavailable)
    }
    fn restore_after_rollback(mut self) {
        for proof in self.proofs.drain(..) {
            let _ = proof.compare_exchange(
                MATERIAL_COMMITTING,
                MATERIAL_CURRENT,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
        }
    }
}
impl Drop for CredentialMaterialCommit {
    fn drop(&mut self) {
        for proof in &self.proofs {
            let _ = proof.compare_exchange(
                MATERIAL_COMMITTING,
                MATERIAL_RETIRED,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
        }
    }
}

#[derive(Clone)]
pub struct ManagedStore {
    scope: Arc<StorageScope>,
    binding: Arc<storage::Binding>,
    /// Only the private handle owned by a deferred portal publication.
    pub(crate) deferred_writer: Option<Arc<DeferredPolicyWriter>>,
    /// The exact catalog of the runtime entering this publication attempt.
    pub(crate) import_base: Option<Arc<ImportedCatalog>>,
    #[cfg(any(test, feature = "test-support"))]
    fixture: Option<crate::postgresql::test_support::ManagedFixture>,
    identity_key_ring: Arc<Mutex<Option<CredentialKeyRing>>>,
    /// How principal disablement keeps revoking registrations' OAuth
    /// families: set by the active OAuth configuration.
    oauth_revocation: Arc<Mutex<Option<oauth_revocation::RevocationCapture>>>,
    /// The username settings of the configuration this store serves.
    account_username_policy: Arc<Mutex<Arc<crate::AccountUsernamePolicy>>>,
    /// Refresh idle limits of the runtime generation this store handle serves.
    application_idle_ttls: Arc<BTreeMap<String, u64>>,
    microsoft_directory: bool,
}

impl std::fmt::Debug for ManagedStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ManagedStore")
            .field("ownership_generation", &self.term().id().generation)
            .finish_non_exhaustive()
    }
}

impl ManagedStore {
    /// Reserve a password request before scheduling a blocking task. The permit
    /// must stay with that task, including after its HTTP future is cancelled.
    pub fn try_admit_local_password_request(
        &self,
    ) -> Result<tokio::sync::OwnedSemaphorePermit, ManagedStoreError> {
        self.scope
            .password_work
            .requests
            .clone()
            .try_acquire_owned()
            .map_err(|_| ManagedStoreError::LocalPasswordBusy)
    }

    fn try_acquire_work(&self) -> Result<tokio::sync::OwnedSemaphorePermit, ManagedStoreError> {
        self.scope
            .password_work
            .hashes
            .clone()
            .try_acquire_owned()
            .map_err(|_| ManagedStoreError::LocalPasswordBusy)
    }

    // Keep administrative recovery available when login/password-change work
    // is saturated, while bounding total Argon2 memory to three hash jobs.
    fn try_acquire_admin_password_work(
        &self,
    ) -> Result<tokio::sync::OwnedSemaphorePermit, ManagedStoreError> {
        self.scope
            .password_work
            .admin_hashes
            .clone()
            .try_acquire_owned()
            .map_err(|_| ManagedStoreError::LocalPasswordBusy)
    }

    pub async fn active_credential_key_ids(&self) -> Result<Vec<String>, ManagedStoreError> {
        let conn = self.begin(Class::Snapshot).await?;
        let result = active_credential_key_ids(&conn).await;
        conn.finish(result).await
    }

    pub async fn active_credential_count(&self) -> Result<u64, ManagedStoreError> {
        let conn = self.begin(Class::Snapshot).await?;
        let result = async {
            let count: i64 = conn
                .fetch_one(
                    "SELECT COUNT(1) FROM credentials WHERE status = 'active'",
                    bind![],
                    |row| row.get(0),
                )
                .await
                .map_err(sql_unavailable)?;
            Ok(count as u64)
        }
        .await;
        conn.finish(result).await
    }

    pub async fn active_credentials_need_key_ring(&self) -> Result<bool, ManagedStoreError> {
        Ok(self.active_credential_count().await? > 0
            || !self.active_credential_key_ids().await?.is_empty())
    }

    pub async fn check_active_credential_keys(
        &self,
        key_ring: &CredentialKeyRing,
    ) -> Result<(), ManagedStoreError> {
        self.check_credential_keys(None, Some(key_ring)).await
    }

    /// Refuse a candidate which cannot open material already in use while
    /// the current owner can still serve. The full post-reconciliation check
    /// remains necessary for changes after this snapshot.
    pub(crate) async fn check_credential_keys(
        &self,
        current: Option<&CredentialKeyRing>,
        candidate: Option<&CredentialKeyRing>,
    ) -> Result<(), ManagedStoreError> {
        for id in self.active_credential_key_ids().await? {
            let Some(key) = candidate.and_then(|ring| ring.keys.get(&id)) else {
                return Err(ManagedStoreError::EncryptionKeyMissing(id));
            };
            if let Some(previous) = current.and_then(|ring| ring.keys.get(&id))
                && !constant_time_eq(previous, key)
            {
                return Err(ManagedStoreError::EncryptionKeyInvalid(format!(
                    "material changed for referenced key {id}"
                )));
            }
        }
        Ok(())
    }

    pub async fn status(&self) -> Result<ManagedStoreStatus, ManagedStoreError> {
        let conn = self.begin(Class::Snapshot).await?;
        let result = async {
            Ok(ManagedStoreStatus {
                location: ManagedStoreLocation::Postgresql {
                    deployment_id: self.term().local().deployment_id,
                },
                schema_version: schema::VERSION.to_owned(),
                schema_checksum: Self::schema_checksum(),
                principals: count_table(&conn, "principals").await?,
                groups: count_table(&conn, "groups").await?,
                broker_tokens: count_table(&conn, "broker_tokens").await?,
                rights: count_table(&conn, "rights").await?,
                credentials: count_table(&conn, "credentials").await?,
                key_ids_in_use: active_credential_key_ids(&conn).await?,
            })
        }
        .await;
        conn.finish(result).await
    }

    pub async fn policy_revision(&self) -> Result<ManagedPolicyRevision, ManagedStoreError> {
        let conn = self.begin(Class::Snapshot).await?;
        let result = policy_revision(&conn).await;
        conn.finish(result).await
    }

    pub async fn policy_grants(&self) -> Result<Vec<ManagedPolicyGrantRecord>, ManagedStoreError> {
        let conn = self.begin(Class::Snapshot).await?;
        let result = policy_grants(&conn, None).await;
        conn.finish(result).await
    }

    pub async fn policy_grant(
        &self,
        grant_id: &str,
    ) -> Result<ManagedPolicyGrantRecord, ManagedStoreError> {
        validate_policy_grant_id(grant_id)?;
        let conn = self.begin(Class::Snapshot).await?;
        let result = policy_grant_by_id(&conn, grant_id).await;
        conn.finish(result).await
    }

    pub async fn active_policy_grants(
        &self,
    ) -> Result<Vec<ManagedPolicyGrantRecord>, ManagedStoreError> {
        let conn = self.begin(Class::Snapshot).await?;
        let result = policy_grants(&conn, Some("active")).await;
        conn.finish(result).await
    }

    pub async fn validate_policy_grant_create<F>(
        &self,
        request: ManagedPolicyGrantCreateRequest,
        mut validate_candidate: F,
    ) -> Result<(), ManagedStoreError>
    where
        F: FnMut(
            &[ManagedPolicyGrantRecord],
            ManagedGrantValidation<'_>,
            &ManagedPolicySubjectCatalog,
            &ManagedResourceCatalog,
        ) -> Result<(), ManagedStoreError>,
    {
        validate_policy_grant_create_request(&request)?;
        let tx = self.begin(Class::Snapshot).await?;
        let result = async {
            let grant_id = request
                .grant_id
                .clone()
                .unwrap_or_else(|| Uuid::new_v4().to_string());
            if policy_grant_exists(&tx, &grant_id).await? {
                return Err(ManagedStoreError::VersionConflict);
            }
            let now = normalized_now_string();
            let status = request.status.unwrap_or_else(|| "active".to_string());
            let actor = request.created_by.clone();
            let grant = ManagedPolicyGrantRecord {
                grant_id,
                grant_order: next_policy_grant_order(&tx).await?,
                subjects: request.subjects,
                execution_contexts: request.execution_contexts,
                service: request.service,
                actions: request.actions,
                resources: request.resources,
                credential_mode: request.credential_mode,
                priority: request.priority,
                status: status.clone(),
                description: normalize_optional_text(request.description),
                version: 1,
                created_at: now.clone(),
                created_by: actor.clone(),
                updated_at: now.clone(),
                updated_by: actor.clone(),
                disabled_at: (status == "disabled").then_some(now.clone()),
                deleted_at: None,
            };
            let candidate = policy_candidate(&tx, &grant).await?;
            let previous_revision = policy_revision(&tx).await?;
            let revision = next_policy_revision(&previous_revision, &now, &actor)?;
            let validation = ManagedGrantValidation {
                revision: &revision,
                previous: &candidate.previous,
            };
            let subjects = policy_subject_catalog(&tx).await?;
            let catalog = resource_catalog(&tx).await?;
            validate_grant_resource_references(&candidate.active, &catalog)?;
            validate_candidate(&candidate.active, validation, &subjects, &catalog)?;
            if grant.status != "active" {
                validate_grant_resource_references(std::slice::from_ref(&grant), &catalog)?;
                validate_candidate(
                    std::slice::from_ref(&grant),
                    validation,
                    &subjects,
                    &catalog,
                )?;
            }
            Ok(())
        }
        .await;
        tx.finish(result).await
    }

    pub async fn validate_policy_grant_patch<F>(
        &self,
        request: ManagedPolicyGrantPatchRequest,
        validate_candidate: F,
    ) -> Result<(), ManagedStoreError>
    where
        F: FnMut(
            &[ManagedPolicyGrantRecord],
            ManagedGrantValidation<'_>,
            &ManagedPolicySubjectCatalog,
            &ManagedResourceCatalog,
        ) -> Result<(), ManagedStoreError>,
    {
        self.validate_policy_grant_patch_authorized(
            request,
            &PolicyReadScope::Global,
            validate_candidate,
        )
        .await
    }

    pub async fn validate_policy_grant_patch_authorized<F>(
        &self,
        request: ManagedPolicyGrantPatchRequest,
        scope: &PolicyReadScope,
        mut validate_candidate: F,
    ) -> Result<(), ManagedStoreError>
    where
        F: FnMut(
            &[ManagedPolicyGrantRecord],
            ManagedGrantValidation<'_>,
            &ManagedPolicySubjectCatalog,
            &ManagedResourceCatalog,
        ) -> Result<(), ManagedStoreError>,
    {
        validate_policy_grant_patch_request(&request)?;
        let tx = self.begin(Class::Snapshot).await?;
        let result = async {
            let current = policy_grant_by_id(&tx, &request.grant_id).await?;
            if !scope.authorizes_service(&current.service) {
                return Err(ManagedStoreError::PolicyGrantNotFound);
            }
            if matches!(scope, PolicyReadScope::Services { .. })
                && request
                    .service
                    .as_deref()
                    .is_some_and(|service| service != current.service)
            {
                return Err(ManagedStoreError::PolicyManagementServiceMoveDenied);
            }
            ensure_policy_grant_version(&current, request.expected_version)?;
            if current.status == "deleted" {
                return Err(input_invalid("deleted policy grants cannot be edited"));
            }
            let now = normalized_now_string();
            let authorization_changed = request.subjects.is_some()
                || request.execution_contexts.is_some()
                || request.service.is_some()
                || request.actions.is_some()
                || request.resources.is_some()
                || request.credential_mode.is_some()
                || request.priority.is_some();
            let mut updated = current.clone();
            if let Some(subjects) = request.subjects {
                updated.subjects = subjects;
            }
            if let Some(execution_contexts) = request.execution_contexts {
                updated.execution_contexts = execution_contexts;
            }
            if let Some(service) = request.service {
                updated.service = service;
            }
            if let Some(actions) = request.actions {
                updated.actions = actions;
            }
            if let Some(resources) = request.resources {
                updated.resources = resources;
            }
            if let Some(credential_mode) = request.credential_mode {
                updated.credential_mode = credential_mode;
            }
            if let Some(priority) = request.priority {
                updated.priority = priority;
            }
            if let Some(description) = request.description {
                updated.description = normalize_optional_text(description);
            }
            if let Some(status) = request.status {
                updated.status = status.clone();
                match status.as_str() {
                    "active" => {
                        updated.disabled_at = None;
                        updated.deleted_at = None;
                    }
                    "disabled" => {
                        updated.disabled_at = Some(now.clone());
                        updated.deleted_at = None;
                    }
                    _ => {}
                }
            }
            updated.version += 1;
            updated.updated_at = now.clone();
            updated.updated_by = request.updated_by;
            let candidate = policy_candidate(&tx, &updated).await?;
            let previous_revision = policy_revision(&tx).await?;
            let revision = next_policy_revision(&previous_revision, &now, &updated.updated_by)?;
            let validation = ManagedGrantValidation {
                revision: &revision,
                previous: &candidate.previous,
            };
            let subjects = policy_subject_catalog(&tx).await?;
            let catalog = resource_catalog(&tx).await?;
            validate_grant_resource_references(&candidate.active, &catalog)?;
            validate_candidate(&candidate.active, validation, &subjects, &catalog)?;
            if updated.status != "active" && authorization_changed {
                validate_grant_resource_references(std::slice::from_ref(&updated), &catalog)?;
                validate_candidate(
                    std::slice::from_ref(&updated),
                    validation,
                    &subjects,
                    &catalog,
                )?;
            }
            Ok(())
        }
        .await;
        tx.finish(result).await
    }

    pub async fn create_policy_grant<F>(
        &self,
        request: ManagedPolicyGrantCreateRequest,
        validate_candidate: F,
    ) -> Result<ManagedPolicyMutationResult, ManagedStoreError>
    where
        F: FnMut(
            &[ManagedPolicyGrantRecord],
            ManagedGrantValidation<'_>,
            &ManagedPolicySubjectCatalog,
            &ManagedResourceCatalog,
        ) -> Result<(), ManagedStoreError>,
    {
        validate_policy_grant_create_request(&request)?;
        let grant_id = match request.grant_id {
            Some(grant_id) => {
                validate_policy_grant_id(&grant_id)?;
                grant_id
            }
            None => Uuid::new_v4().to_string(),
        };
        let tx = self.begin_publication(PublicationBasis::Policy).await?;
        let result = async {
            if policy_grant_exists(&tx, &grant_id).await? {
                return Err(ManagedStoreError::VersionConflict);
            }
            let now = normalized_now_string();
            let status = request.status.unwrap_or_else(|| "active".to_string());
            let grant = ManagedPolicyGrantRecord {
                grant_id,
                grant_order: next_policy_grant_order(&tx).await?,
                subjects: request.subjects,
                execution_contexts: request.execution_contexts,
                service: request.service,
                actions: request.actions,
                resources: request.resources,
                credential_mode: request.credential_mode,
                priority: request.priority,
                status: status.clone(),
                description: normalize_optional_text(request.description),
                version: 1,
                created_at: now.clone(),
                created_by: request.created_by.clone(),
                updated_at: now.clone(),
                updated_by: request.created_by,
                disabled_at: (status == "disabled").then_some(now.clone()),
                deleted_at: None,
            };
            let candidate = policy_candidate(&tx, &grant).await?;
            let previous_revision = policy_revision(&tx).await?;
            let revision = next_policy_revision(&previous_revision, &now, &grant.updated_by)?;
            finalize_policy_mutation(
                &tx,
                previous_revision,
                revision,
                candidate,
                (grant.status != "active").then_some(grant.clone()),
                validate_candidate,
                async |tx, revision| {
                    insert_policy_grant(tx, &grant).await?;
                    update_policy_revision(tx, revision).await?;
                    Ok(grant.clone())
                },
            )
            .await
        }
        .await;
        tx.finish_publication(result).await
    }

    pub async fn patch_policy_grant<F>(
        &self,
        request: ManagedPolicyGrantPatchRequest,
        validate_candidate: F,
    ) -> Result<ManagedPolicyMutationResult, ManagedStoreError>
    where
        F: FnMut(
            &[ManagedPolicyGrantRecord],
            ManagedGrantValidation<'_>,
            &ManagedPolicySubjectCatalog,
            &ManagedResourceCatalog,
        ) -> Result<(), ManagedStoreError>,
    {
        self.patch_policy_grant_authorized(request, &PolicyWriteScope::Global, validate_candidate)
            .await
    }

    pub async fn patch_policy_grant_authorized<F>(
        &self,
        request: ManagedPolicyGrantPatchRequest,
        scope: &PolicyWriteScope,
        validate_candidate: F,
    ) -> Result<ManagedPolicyMutationResult, ManagedStoreError>
    where
        F: FnMut(
            &[ManagedPolicyGrantRecord],
            ManagedGrantValidation<'_>,
            &ManagedPolicySubjectCatalog,
            &ManagedResourceCatalog,
        ) -> Result<(), ManagedStoreError>,
    {
        validate_policy_grant_patch_request(&request)?;
        let tx = self.begin_publication(PublicationBasis::Policy).await?;
        let result = async {
            let current = policy_grant_by_id(&tx, &request.grant_id).await?;
            ensure_policy_management_scope(scope, &current.service)?;
            ensure_policy_management_service_unchanged(
                scope,
                &current.service,
                request.service.as_deref(),
            )?;
            ensure_policy_grant_version(&current, request.expected_version)?;
            if current.status == "deleted" {
                return Err(input_invalid("deleted policy grants cannot be edited"));
            }
            let now = normalized_now_string();
            let authorization_changed = request.subjects.is_some()
                || request.execution_contexts.is_some()
                || request.service.is_some()
                || request.actions.is_some()
                || request.resources.is_some()
                || request.credential_mode.is_some()
                || request.priority.is_some();
            let mut updated = current.clone();
            if let Some(subjects) = request.subjects {
                updated.subjects = subjects;
            }
            if let Some(execution_contexts) = request.execution_contexts {
                updated.execution_contexts = execution_contexts;
            }
            if let Some(service) = request.service {
                updated.service = service;
            }
            if let Some(actions) = request.actions {
                updated.actions = actions;
            }
            if let Some(resources) = request.resources {
                updated.resources = resources;
            }
            if let Some(credential_mode) = request.credential_mode {
                updated.credential_mode = credential_mode;
            }
            if let Some(priority) = request.priority {
                updated.priority = priority;
            }
            if let Some(description) = request.description {
                updated.description = normalize_optional_text(description);
            }
            if let Some(status) = request.status {
                updated.status = status.clone();
                match status.as_str() {
                    "active" => {
                        updated.disabled_at = None;
                        updated.deleted_at = None;
                    }
                    "disabled" => {
                        updated.disabled_at = Some(now.clone());
                        updated.deleted_at = None;
                    }
                    _ => {}
                }
            }
            updated.version += 1;
            updated.updated_at = now.clone();
            updated.updated_by = request.updated_by;
            let candidate = policy_candidate(&tx, &updated).await?;
            let previous_revision = policy_revision(&tx).await?;
            let revision = next_policy_revision(&previous_revision, &now, &updated.updated_by)?;
            let inactive_validation_grant =
                (updated.status != "active" && authorization_changed).then_some(updated.clone());
            finalize_policy_mutation(
                &tx,
                previous_revision,
                revision,
                candidate,
                inactive_validation_grant,
                validate_candidate,
                async |tx, revision| {
                    update_policy_grant_record(tx, &updated).await?;
                    update_policy_revision(tx, revision).await?;
                    Ok(updated.clone())
                },
            )
            .await
        }
        .await;
        tx.finish_publication(result).await
    }

    pub async fn add_policy_grant_subject<F>(
        &self,
        request: ManagedPolicyGrantSubjectAddRequest,
        validate_candidate: F,
    ) -> Result<ManagedPolicyMutationResult, ManagedStoreError>
    where
        F: FnMut(
            &[ManagedPolicyGrantRecord],
            ManagedGrantValidation<'_>,
            &ManagedPolicySubjectCatalog,
            &ManagedResourceCatalog,
        ) -> Result<(), ManagedStoreError>,
    {
        self.add_policy_grant_subject_authorized(
            request,
            &PolicyWriteScope::Global,
            validate_candidate,
        )
        .await
    }

    pub async fn add_policy_grant_subject_authorized<F>(
        &self,
        request: ManagedPolicyGrantSubjectAddRequest,
        scope: &PolicyWriteScope,
        validate_candidate: F,
    ) -> Result<ManagedPolicyMutationResult, ManagedStoreError>
    where
        F: FnMut(
            &[ManagedPolicyGrantRecord],
            ManagedGrantValidation<'_>,
            &ManagedPolicySubjectCatalog,
            &ManagedResourceCatalog,
        ) -> Result<(), ManagedStoreError>,
    {
        validate_policy_grant_subject_add_request(&request)?;
        let tx = self.begin_publication(PublicationBasis::Policy).await?;
        let result = async {
            let current = policy_grant_by_id(&tx, &request.grant_id).await?;
            ensure_policy_management_scope(scope, &current.service)?;
            ensure_policy_grant_version(&current, request.expected_version)?;
            if current.status == "deleted" {
                return Err(input_invalid(
                    "deleted policy grants cannot have subjects changed",
                ));
            }
            if current
                .subjects
                .iter()
                .any(|subject| subject == &request.subject)
            {
                return Err(input_invalid("subject is already attached to policy grant"));
            }

            let now = normalized_now_string();
            let mut updated = current.clone();
            updated.subjects.push(request.subject);
            updated.version += 1;
            updated.updated_at = now.clone();
            updated.updated_by = request.updated_by;

            let candidate = policy_candidate(&tx, &updated).await?;
            let previous_revision = policy_revision(&tx).await?;
            let revision = next_policy_revision(&previous_revision, &now, &updated.updated_by)?;
            let inactive_validation_grant = (updated.status != "active").then_some(updated.clone());
            finalize_policy_mutation(
                &tx,
                previous_revision,
                revision,
                candidate,
                inactive_validation_grant,
                validate_candidate,
                async |tx, revision| {
                    update_policy_grant_record(tx, &updated).await?;
                    update_policy_revision(tx, revision).await?;
                    Ok(updated.clone())
                },
            )
            .await
        }
        .await;
        tx.finish_publication(result).await
    }

    pub async fn remove_policy_grant_subject<F>(
        &self,
        request: ManagedPolicyGrantSubjectRemoveRequest,
        validate_candidate: F,
    ) -> Result<ManagedPolicyMutationResult, ManagedStoreError>
    where
        F: FnMut(
            &[ManagedPolicyGrantRecord],
            ManagedGrantValidation<'_>,
            &ManagedPolicySubjectCatalog,
            &ManagedResourceCatalog,
        ) -> Result<(), ManagedStoreError>,
    {
        self.remove_policy_grant_subject_authorized(
            request,
            &PolicyWriteScope::Global,
            validate_candidate,
        )
        .await
    }

    pub async fn remove_policy_grant_subject_authorized<F>(
        &self,
        request: ManagedPolicyGrantSubjectRemoveRequest,
        scope: &PolicyWriteScope,
        validate_candidate: F,
    ) -> Result<ManagedPolicyMutationResult, ManagedStoreError>
    where
        F: FnMut(
            &[ManagedPolicyGrantRecord],
            ManagedGrantValidation<'_>,
            &ManagedPolicySubjectCatalog,
            &ManagedResourceCatalog,
        ) -> Result<(), ManagedStoreError>,
    {
        validate_policy_grant_subject_remove_request(&request)?;
        let tx = self.begin_publication(PublicationBasis::Policy).await?;
        let result = async {
            let current = policy_grant_by_id(&tx, &request.grant_id).await?;
            ensure_policy_management_scope(scope, &current.service)?;
            ensure_policy_grant_version(&current, request.expected_version)?;
            if current.status == "deleted" {
                return Err(input_invalid(
                    "deleted policy grants cannot have subjects changed",
                ));
            }
            if !current
                .subjects
                .iter()
                .any(|subject| subject == &request.subject)
            {
                return Err(input_invalid("subject is not attached to policy grant"));
            }

            let now = normalized_now_string();
            let mut updated = current.clone();
            updated
                .subjects
                .retain(|subject| subject != &request.subject);
            if updated.subjects.is_empty() && updated.status == "active" {
                if request.last_subject_behavior == "disable_grant" {
                    updated.status = "disabled".to_string();
                    updated.disabled_at = Some(now.clone());
                    updated.deleted_at = None;
                } else {
                    return Err(ManagedStoreError::PolicyValidationIssues(vec![
                        PolicyValidationIssue {
                            field: "subjects".to_string(),
                            code: "empty".to_string(),
                            message: "active policy grants must have at least one subject; use lastSubjectBehavior=disable_grant to remove the final subject".to_string(),
                        },
                    ]));
                }
            }
            updated.version += 1;
            updated.updated_at = now.clone();
            updated.updated_by = request.updated_by;

            let candidate = policy_candidate(&tx, &updated).await?;
            let previous_revision = policy_revision(&tx).await?;
            let revision = next_policy_revision(&previous_revision, &now, &updated.updated_by)?;
            let inactive_validation_grant = (updated.status != "active").then_some(updated.clone());
            finalize_policy_mutation(
                &tx,
                previous_revision,
                revision,
                candidate,
                inactive_validation_grant,
                validate_candidate,
                async |tx, revision| {
                    update_policy_grant_record(tx, &updated).await?;
                    update_policy_revision(tx, revision).await?;
                    Ok(updated.clone())
                },
            ).await
        }
        .await;
        tx.finish_publication(result).await
    }

    pub async fn enable_policy_grant<F>(
        &self,
        request: ManagedPolicyGrantStatusRequest,
        validate_candidate: F,
    ) -> Result<ManagedPolicyMutationResult, ManagedStoreError>
    where
        F: FnMut(
            &[ManagedPolicyGrantRecord],
            ManagedGrantValidation<'_>,
            &ManagedPolicySubjectCatalog,
            &ManagedResourceCatalog,
        ) -> Result<(), ManagedStoreError>,
    {
        self.set_policy_grant_status(
            request,
            "active",
            &PolicyWriteScope::Global,
            validate_candidate,
        )
        .await
    }

    pub async fn enable_policy_grant_authorized<F>(
        &self,
        request: ManagedPolicyGrantStatusRequest,
        scope: &PolicyWriteScope,
        validate_candidate: F,
    ) -> Result<ManagedPolicyMutationResult, ManagedStoreError>
    where
        F: FnMut(
            &[ManagedPolicyGrantRecord],
            ManagedGrantValidation<'_>,
            &ManagedPolicySubjectCatalog,
            &ManagedResourceCatalog,
        ) -> Result<(), ManagedStoreError>,
    {
        self.set_policy_grant_status(request, "active", scope, validate_candidate)
            .await
    }

    pub async fn disable_policy_grant<F>(
        &self,
        request: ManagedPolicyGrantStatusRequest,
        validate_candidate: F,
    ) -> Result<ManagedPolicyMutationResult, ManagedStoreError>
    where
        F: FnMut(
            &[ManagedPolicyGrantRecord],
            ManagedGrantValidation<'_>,
            &ManagedPolicySubjectCatalog,
            &ManagedResourceCatalog,
        ) -> Result<(), ManagedStoreError>,
    {
        self.set_policy_grant_status(
            request,
            "disabled",
            &PolicyWriteScope::Global,
            validate_candidate,
        )
        .await
    }

    pub async fn disable_policy_grant_authorized<F>(
        &self,
        request: ManagedPolicyGrantStatusRequest,
        scope: &PolicyWriteScope,
        validate_candidate: F,
    ) -> Result<ManagedPolicyMutationResult, ManagedStoreError>
    where
        F: FnMut(
            &[ManagedPolicyGrantRecord],
            ManagedGrantValidation<'_>,
            &ManagedPolicySubjectCatalog,
            &ManagedResourceCatalog,
        ) -> Result<(), ManagedStoreError>,
    {
        self.set_policy_grant_status(request, "disabled", scope, validate_candidate)
            .await
    }

    pub async fn delete_policy_grant<F>(
        &self,
        request: ManagedPolicyGrantStatusRequest,
        validate_candidate: F,
    ) -> Result<ManagedPolicyMutationResult, ManagedStoreError>
    where
        F: FnMut(
            &[ManagedPolicyGrantRecord],
            ManagedGrantValidation<'_>,
            &ManagedPolicySubjectCatalog,
            &ManagedResourceCatalog,
        ) -> Result<(), ManagedStoreError>,
    {
        self.set_policy_grant_status(
            request,
            "deleted",
            &PolicyWriteScope::Global,
            validate_candidate,
        )
        .await
    }

    pub async fn delete_policy_grant_authorized<F>(
        &self,
        request: ManagedPolicyGrantStatusRequest,
        scope: &PolicyWriteScope,
        validate_candidate: F,
    ) -> Result<ManagedPolicyMutationResult, ManagedStoreError>
    where
        F: FnMut(
            &[ManagedPolicyGrantRecord],
            ManagedGrantValidation<'_>,
            &ManagedPolicySubjectCatalog,
            &ManagedResourceCatalog,
        ) -> Result<(), ManagedStoreError>,
    {
        self.set_policy_grant_status(request, "deleted", scope, validate_candidate)
            .await
    }

    async fn set_policy_grant_status<F>(
        &self,
        request: ManagedPolicyGrantStatusRequest,
        status: &str,
        scope: &PolicyWriteScope,
        validate_candidate: F,
    ) -> Result<ManagedPolicyMutationResult, ManagedStoreError>
    where
        F: FnMut(
            &[ManagedPolicyGrantRecord],
            ManagedGrantValidation<'_>,
            &ManagedPolicySubjectCatalog,
            &ManagedResourceCatalog,
        ) -> Result<(), ManagedStoreError>,
    {
        validate_policy_grant_status_request(&request)?;
        let tx = self.begin_publication(PublicationBasis::Policy).await?;
        let result = async {
            let current = policy_grant_by_id(&tx, &request.grant_id).await?;
            ensure_policy_management_scope(scope, &current.service)?;
            ensure_policy_grant_version(&current, request.expected_version)?;
            if current.status == "deleted" {
                return Err(input_invalid("deleted policy grants cannot change status"));
            }
            let now = normalized_now_string();
            let mut updated = current.clone();
            updated.status = status.to_string();
            updated.version += 1;
            updated.updated_at = now.clone();
            updated.updated_by = request.updated_by;
            match status {
                "active" => {
                    updated.disabled_at = None;
                    updated.deleted_at = None;
                }
                "disabled" => {
                    updated.disabled_at = Some(now.clone());
                    updated.deleted_at = None;
                }
                "deleted" => {
                    updated.resources = ResourceSelection::default();
                    updated.deleted_at = Some(now.clone());
                }
                _ => {}
            }
            let candidate = policy_candidate(&tx, &updated).await?;
            let previous_revision = policy_revision(&tx).await?;
            let revision = next_policy_revision(&previous_revision, &now, &updated.updated_by)?;
            finalize_policy_mutation(
                &tx,
                previous_revision,
                revision,
                candidate,
                None,
                validate_candidate,
                async |tx, revision| {
                    update_policy_grant_record(tx, &updated).await?;
                    update_policy_revision(tx, revision).await?;
                    Ok(updated.clone())
                },
            )
            .await
        }
        .await;
        tx.finish_publication(result).await
    }

    pub async fn principal_count(&self) -> Result<u64, ManagedStoreError> {
        let conn = self.begin(Class::Snapshot).await?;
        let result = count_table(&conn, "principals").await;
        conn.finish(result).await
    }

    pub async fn active_admin_principal_count(&self) -> Result<u64, ManagedStoreError> {
        let conn = self.begin(Class::Snapshot).await?;
        let result = active_admin_principal_count(&conn).await;
        conn.finish(result).await
    }

    pub async fn bootstrap_initial_admin(
        &self,
        hasher: &LocalPasswordHasher,
        request: InitialAdminBootstrapRequest,
    ) -> Result<PrincipalRecord, ManagedStoreError> {
        validate_initial_admin_bootstrap_request(&request)?;
        if request.password.len() < request.min_password_length {
            return Err(input_invalid(format!(
                "password must be at least {} bytes",
                request.min_password_length
            )));
        }
        let work = Arc::new(self.try_acquire_admin_password_work()?);
        let password_hash_phc = hasher.hash_in_worker(&request.password, &work).await?;
        let login_method_id = Uuid::new_v4().to_string();
        let now = normalized_now_string();
        let tx = self.begin(Class::Exclusive).await?;
        let result = async {
            let principal_count: i64 = tx
                .fetch_one("SELECT COUNT(1) FROM principals", bind![], |row| row.get(0)).await
                .map_err(sql_unavailable)?;
            if principal_count != 0 {
                return Err(input_invalid(
                    "initial admin bootstrap requires an empty principal table",
                ));
            }
            tx.execute(
                "INSERT INTO principals
             (principal_id, kind, display_name, email, external_subject, status,
              created_at, updated_at, disabled_at, created_by, role, self_service_enabled, agent_token_issuance)
             VALUES ($1, 'user', $1, NULL, NULL, 'active', $2, $2, NULL, 'system:initial_admin', 'admin', 1, 'inherit')",
                bind![request.principal_id, now],
            ).await
            .map_err(sql_unavailable)?;
            tx.execute(
                "INSERT INTO principal_login_methods
             (login_method_id, principal_id, method, external_provider, external_subject,
              status, password_hash_phc, password_set_at, must_change_password, created_at,
              updated_at, created_by, updated_by)
             VALUES ($1, $2, 'local_password', NULL, NULL, 'active', $3, $4, 1, $4, $4,
                     'system:initial_admin', 'system:initial_admin')",
                bind![
                    login_method_id,
                    request.principal_id,
                    password_hash_phc,
                    now
                ],
            ).await
            .map_err(sql_unavailable)?;
            self.initialize_identity_token(&tx, &request.principal_id, "user").await?;
            account_usernames::derive_on_creation(
                &tx,
                &self.account_username_policy(),
                &request.principal_id,
                "user",
                "system:initial_admin",
            ).await?;
            let principal = principal_by_id(self.microsoft_directory, &tx, &request.principal_id).await?;
            Ok(principal)
        }
        .await;
        tx.finish(result).await
    }

    #[cfg(any(test, feature = "test-support"))]
    pub async fn create_or_update_principal(
        &self,
        request: PrincipalWriteRequest,
        registry: &ConfiguredExecutionContexts,
    ) -> Result<PrincipalRecord, ManagedStoreError> {
        validate_principal_write_request(&request)?;
        let self_service_enabled = request
            .self_service_enabled
            .unwrap_or(request.kind != "service_account");
        validate_principal_access(&request.kind, request.role, self_service_enabled)?;
        let display_name = normalized_optional_profile_value(request.display_name.as_deref());
        let email = normalized_optional_profile_value(request.email.as_deref());
        let now = now_string();
        let conn = self.begin(Class::Exclusive).await?;
        let result = async {
            let existing: Option<String> = conn
                .fetch_optional(
                    "SELECT principal_id FROM principals WHERE principal_id = $1",
                    bind![request.principal_id],
                    |row| row.get(0),
                ).await
                .map_err(sql_unavailable)?;
            if existing.is_some() {
                let current = principal_by_id(self.microsoft_directory, &conn, &request.principal_id).await?;
                if current.kind != request.kind && (current.kind == "user" || request.kind == "user") {
                    return Err(input_invalid("human principal kind cannot be changed"));
                }
                validate_principal_access(&request.kind, current.role, current.self_service_enabled)?;
                if current.kind != request.kind
                    && principal_is_active_admin(&conn, &request.principal_id).await?
                    && active_admin_principal_count(&conn).await? <= 1
                {
                    return Err(input_invalid(
                        "last active admin cannot change principal kind",
                    ));
                }
                if current.kind != request.kind && request.kind == "service_account" {
                    account_usernames::require_service_account_id_free(
                        &conn,
                        &self.account_username_policy(),
                        &request.principal_id,
                    ).await?;
                }
                conn.execute(
                    "UPDATE principals
                 SET kind = $2, display_name = $3, email = $4, external_subject = $5,
                     status = 'active', updated_at = $6, disabled_at = NULL
                 WHERE principal_id = $1",
                    bind![
                        request.principal_id,
                        request.kind,
                        display_name,
                        email,
                        request.external_subject,
                        now
                    ],
                ).await
                .map_err(sql_unavailable)?;
                if current.email != email {
                    // An eligible profile email can fill a missing username.
                    account_usernames::sync_after_email_change(
                        &conn,
                        &self.account_username_policy(),
                        &request.principal_id,
                        &request.created_by,
                    ).await?;
                }
            } else {
                request.agent_token_issuance.validate(registry)?;
                if request.kind == "service_account" {
                    account_usernames::require_service_account_id_free(
                        &conn,
                        &self.account_username_policy(),
                        &request.principal_id,
                    ).await?;
                }
                conn.execute(
                    "INSERT INTO principals
                 (principal_id, kind, display_name, email, external_subject, status,
                  created_at, updated_at, disabled_at, created_by, role, self_service_enabled, agent_token_issuance)
                 VALUES ($1, $2, $3, $4, $5, 'active', $6, $6, NULL, $7, $8, $9, $10)",
                    bind![
                        request.principal_id,
                        request.kind,
                        display_name,
                        email,
                        request.external_subject,
                        now,
                        request.created_by,
                        request.role.as_str(),
                        self_service_enabled,
                        request.agent_token_issuance.mode.as_str()
                    ],
                ).await
                .map_err(sql_unavailable)?;
                agent_token_issuance::replace_contexts(
                    &conn,
                    true,
                    &request.principal_id,
                    &request.agent_token_issuance.allowed_execution_contexts,
                ).await?;
                self.initialize_identity_token(&conn, &request.principal_id, &request.kind).await?;
                account_usernames::derive_on_creation(
                    &conn,
                    &self.account_username_policy(),
                    &request.principal_id,
                    &request.kind,
                    &request.created_by,
                ).await?;
            }
            let principal = principal_by_id(self.microsoft_directory, &conn, &request.principal_id).await?;
            Ok(principal)
        }
        .await;
        conn.finish(result).await
    }

    pub async fn create_principal(
        &self,
        request: PrincipalWriteRequest,
        registry: &ConfiguredExecutionContexts,
    ) -> Result<PrincipalRecord, ManagedStoreError> {
        self.create_principal_with_microsoft_enrollment(request, None, None, registry)
            .await
    }

    pub async fn create_principal_with_microsoft_enrollment(
        &self,
        request: PrincipalWriteRequest,
        enrollment: Option<MicrosoftEnrollmentCreate>,
        provider_generation: Option<u64>,
        registry: &ConfiguredExecutionContexts,
    ) -> Result<PrincipalRecord, ManagedStoreError> {
        let microsoft = match enrollment {
            Some(enrollment) => Some(PrincipalMicrosoftCreation::Enrollment(
                enrollment,
                provider_generation.ok_or(ManagedStoreError::OidcProviderUnavailable)?,
            )),
            None => None,
        };
        Ok(self
            .create_principal_with_effect(request, microsoft, registry)
            .await?
            .principal)
    }

    /// Creates a principal and returns it with what its transaction did
    /// beside the row: the username derived for a new person.
    pub async fn create_principal_with_effect(
        &self,
        request: PrincipalWriteRequest,
        microsoft: Option<PrincipalMicrosoftCreation<'_>>,
        registry: &ConfiguredExecutionContexts,
    ) -> Result<PrincipalCreation, ManagedStoreError> {
        let mut request = request;
        if let Some(PrincipalMicrosoftCreation::Directory(person, _, _)) = &microsoft {
            if request.kind != "user"
                || request.display_name.is_some()
                || request.email.is_some()
                || request.external_subject.is_some()
            {
                return Err(input_invalid(
                    "Directory creation requires a user without a supplied profile or external subject",
                ));
            }
            request.display_name = Some(person.user.name());
            request.email = person.user.email();
        }
        request.agent_token_issuance = request.agent_token_issuance.canonicalized(registry)?;
        validate_principal_write_request(&request)?;
        let self_service_enabled = request
            .self_service_enabled
            .unwrap_or(request.kind != "service_account");
        validate_principal_access(&request.kind, request.role, self_service_enabled)?;
        let display_name = normalized_optional_profile_value(request.display_name.as_deref());
        let email = normalized_optional_profile_value(request.email.as_deref());
        let now = now_string();
        let conn = self.begin(Class::Exclusive).await?;
        let result = async {
            let exists: Option<String> = conn
                .fetch_optional(
                    "SELECT principal_id FROM principals WHERE principal_id = $1",
                    bind![request.principal_id],
                    |row| row.get(0),
                ).await
                .map_err(sql_unavailable)?;
            if exists.is_some() {
                return Err(ManagedStoreError::PrincipalAlreadyExists);
            }
            if request.kind == "service_account" {
                account_usernames::require_service_account_id_free(
                    &conn,
                    &self.account_username_policy(),
                    &request.principal_id,
                ).await?;
            }
            conn.execute(
                "INSERT INTO principals
             (principal_id, kind, display_name, email, external_subject, status,
              created_at, updated_at, disabled_at, created_by, role, self_service_enabled, agent_token_issuance)
             VALUES ($1, $2, $3, $4, $5, 'active', $6, $6, NULL, $7, $8, $9, $10)",
                bind![
                    request.principal_id,
                    request.kind,
                    display_name,
                    email,
                    request.external_subject,
                    now,
                    request.created_by,
                    request.role.as_str(),
                    self_service_enabled,
                    request.agent_token_issuance.mode.as_str()
                ],
            ).await
            .map_err(sql_unavailable)?;
            agent_token_issuance::replace_contexts(
                &conn,
                true,
                &request.principal_id,
                &request.agent_token_issuance.allowed_execution_contexts,
            ).await?;
            self.initialize_identity_token(&conn, &request.principal_id, &request.kind).await?;
            if let Some(PrincipalMicrosoftCreation::Enrollment(enrollment, provider_generation)) =
                &microsoft
            {
                if self.microsoft_directory {
                    return Err(ManagedStoreError::MicrosoftObjectIdRequired);
                }
                microsoft_enrollments::create_tx(
                    &conn,
                    &MicrosoftEnrollmentCreateRequest {
                        principal_id: request.principal_id.clone(),
                        email: enrollment.email.clone(),
                        provider_generation: *provider_generation,
                        actor: request.created_by.clone(),
                    },
                ).await?;
            }
            if let Some(PrincipalMicrosoftCreation::Directory(person, generation, clock)) = microsoft {
                self.attach_directory_person_tx(
                    &conn,
                    &request.principal_id,
                    person,
                    generation,
                    &request.created_by,
                    clock.now(),
                ).await?;
            }
            let derived_account_username = account_usernames::derive_on_creation(
                &conn,
                &self.account_username_policy(),
                &request.principal_id,
                &request.kind,
                &request.created_by,
            ).await?;
            let principal = principal_by_id(self.microsoft_directory, &conn, &request.principal_id).await?;
            Ok(PrincipalCreation {
                principal,
                derived_account_username,
            })
        }
        .await;
        conn.finish(result).await
    }

    pub async fn set_principal_enabled(
        &self,
        principal_id: &str,
        enabled: bool,
    ) -> Result<PrincipalRecord, ManagedStoreError> {
        self.patch_principal(PrincipalPatchRequest {
            principal_id: principal_id.into(),
            display_name: None,
            email: None,
            status: Some(if enabled { "active" } else { "disabled" }.into()),
        })
        .await
    }

    async fn disable_principal_tx(
        &self,
        tx: &Session,
        id: &str,
        now: &str,
        microsoft: bool,
    ) -> Result<usize, ManagedStoreError> {
        tx.execute(
            "UPDATE principals SET status='disabled', disabled_at=$2, updated_at=$2,
                   microsoft_lifts_disable=$3 WHERE principal_id=$1",
            bind![id, now, microsoft],
        )
        .await
        .map_err(sql_unavailable)?;
        oidc_membership_renewal::delete_for_principal(tx, id).await?;
        oauth_revocation::end_owner_slots(tx, self.oauth_revocation_capture().as_ref(), id).await
    }

    pub async fn patch_principal(
        &self,
        request: PrincipalPatchRequest,
    ) -> Result<PrincipalRecord, ManagedStoreError> {
        self.patch_principal_inner(request, "system:principal_patch")
            .await
            .map(|patch| patch.principal)
    }

    /// Change a principal's profile or status and report any initial username
    /// allocation for the caller's audit record. Existing allocations stay put.
    pub async fn patch_principal_with_account_username(
        &self,
        request: PrincipalPatchRequest,
        actor: &str,
    ) -> Result<PrincipalPatch, ManagedStoreError> {
        validate_actor(actor)?;
        self.patch_principal_inner(request, actor).await
    }

    async fn patch_principal_inner(
        &self,
        request: PrincipalPatchRequest,
        actor: &str,
    ) -> Result<PrincipalPatch, ManagedStoreError> {
        validate_principal_patch_request(&request)?;
        let policy = self.account_username_policy();
        let tx = self.begin(Class::Exclusive).await?;
        let staged = async {
            let before =
                principal_by_id(self.microsoft_directory, &tx, &request.principal_id).await?;
            if self.microsoft_directory {
                let linked = before.sign_in_methods.microsoft != SignInMethodStatus::Absent;
                if (linked && request.display_name.is_some())
                    || ((linked || before.microsoft_enrollment.is_some())
                        && request.email.is_some())
                {
                    return Err(input_invalid("Microsoft manages this profile field"));
                }
            }
            let mut account_username_change = None;
            if request.status.as_deref() == Some("disabled")
                && principal_is_active_admin(&tx, &request.principal_id).await?
                && active_admin_principal_count(&tx).await? <= 1
            {
                return Err(input_invalid("last active admin cannot be disabled"));
            }
            if let Some(display_name) = &request.display_name {
                let display_name = display_name
                    .as_deref()
                    .map(|value| value.trim().to_string());
                tx.execute(
                "UPDATE principals SET display_name = $2, updated_at = $3 WHERE principal_id = $1",
                bind![request.principal_id, display_name, now_string()],
            )
            .await
            .map_err(sql_unavailable)?;
            }
            if let Some(email) = &request.email {
                let email = email.as_deref().map(|value| value.trim().to_string());
                tx.execute(
                    "UPDATE principals SET email = $2, updated_at = $3 WHERE principal_id = $1",
                    bind![request.principal_id, email, now_string()],
                )
                .await
                .map_err(sql_unavailable)?;
                if before.email != email {
                    account_username_change = account_usernames::sync_after_email_change(
                        &tx,
                        &policy,
                        &request.principal_id,
                        actor,
                    )
                    .await?;
                }
            }
            let kept = match request.status.as_deref() {
                Some("active") => {
                    if self.microsoft_directory
                        && microsoft_directory::blocked_at(&tx, &request.principal_id)
                            .await?
                            .is_some()
                    {
                        return Err(ManagedStoreError::PrincipalBlockedByMicrosoft);
                    }
                    tx.execute(
                        "UPDATE principals SET status='active', updated_at=$2, disabled_at=NULL,
                    microsoft_blocked_at=NULL, microsoft_lifts_disable=0 WHERE principal_id=$1",
                        bind![request.principal_id, now_string()],
                    )
                    .await
                    .map_err(sql_unavailable)?;
                    0
                }
                Some("disabled") => {
                    self.disable_principal_tx(&tx, &request.principal_id, &now_string(), false)
                        .await?
                }
                _ => 0,
            };
            let principal =
                principal_by_id(self.microsoft_directory, &tx, &request.principal_id).await?;
            Ok((principal, account_username_change, kept))
        }
        .await;
        let (principal, account_username_change, kept) = tx.finish(staged).await?;
        if kept > 0 {
            crate::oauth::revocation::wake();
        }
        Ok(PrincipalPatch {
            principal,
            account_username_change,
        })
    }

    pub async fn principal(
        &self,
        principal_id: &str,
    ) -> Result<PrincipalRecord, ManagedStoreError> {
        validate_principal_id(principal_id)?;
        let conn = self.begin(Class::Snapshot).await?;
        let result = principal_by_id(self.microsoft_directory, &conn, principal_id).await;
        conn.finish(result).await
    }

    pub async fn active_principal(
        &self,
        principal_id: &str,
    ) -> Result<PrincipalRecord, ManagedStoreError> {
        let principal = self.principal(principal_id).await?;
        if principal.status == "disabled" {
            return Err(ManagedStoreError::PrincipalDisabled);
        }
        Ok(principal)
    }

    pub async fn list_principals(&self) -> Result<Vec<PrincipalRecord>, ManagedStoreError> {
        let conn = self.begin(Class::Snapshot).await?;
        let result = listing::principals(&conn, self.microsoft_directory).await;
        conn.finish(result).await
    }

    pub async fn create_group(
        &self,
        request: GroupWriteRequest,
        registry: &ConfiguredExecutionContexts,
    ) -> Result<GroupRecord, ManagedStoreError> {
        Ok(self
            .create_group_with_effect(request, registry)
            .await?
            .group)
    }

    pub async fn create_group_with_effect(
        &self,
        request: GroupWriteRequest,
        registry: &ConfiguredExecutionContexts,
    ) -> Result<GroupMutationResult, ManagedStoreError> {
        self.create_group_inner(request, None, false, registry, None)
            .await
    }

    /// Creates a group, with its access key type setting when one is given; a
    /// group created without one allows nothing.
    pub async fn create_group_with_access(
        &self,
        request: GroupWriteRequest,
        access_key_types: Option<AccessKeyTypesWrite<'_, GroupAccessKeyTypes>>,
        registry: &ConfiguredExecutionContexts,
    ) -> Result<GroupMutationResult, ManagedStoreError> {
        self.create_group_inner(request, access_key_types, true, registry, None)
            .await
    }

    pub async fn create_directory_group(
        &self,
        request: GroupWriteRequest,
        access: Option<AccessKeyTypesWrite<'_, GroupAccessKeyTypes>>,
        registry: &ConfiguredExecutionContexts,
        link: DirectoryGroupLink,
    ) -> Result<GroupMutationResult, ManagedStoreError> {
        if !self.microsoft_directory {
            return Err(input_invalid("Microsoft directory is not enabled"));
        }
        if request.auto_enroll_new_microsoft_users {
            return Err(ManagedStoreError::GroupMembershipManagedByMicrosoft);
        }
        self.create_group_inner(request, access, true, registry, Some(link))
            .await
    }

    async fn create_group_inner(
        &self,
        request: GroupWriteRequest,
        access_key_types: Option<AccessKeyTypesWrite<'_, GroupAccessKeyTypes>>,
        report_access_key_types: bool,
        registry: &ConfiguredExecutionContexts,
        link: Option<DirectoryGroupLink>,
    ) -> Result<GroupMutationResult, ManagedStoreError> {
        let mut request = request;
        request.agent_token_issuance = request.agent_token_issuance.canonicalized(registry)?;
        validate_group_write_request(&request)?;
        if let Some(write) = &access_key_types {
            write.setting.validate(write.configured)?;
        }
        let group_id = request.group_id.clone();
        let tx = self.begin(Class::Exclusive).await?;
        let staged = async {
            if group_exists(&tx, &group_id).await? {
                return Err(ManagedStoreError::VersionConflict);
            }
            let now = normalized_now_string();
            tx.execute(
                "INSERT INTO groups
             (group_id, display_name, description, status, created_at, created_by, updated_at,
              updated_by, disabled_at, auto_enroll_new_microsoft_users, agent_token_issuance)
             VALUES ($1, $2, $3, 'active', $4, $5, $4, $5, NULL, $6, $7)",
                bind![
                    group_id,
                    normalize_optional_text(request.display_name),
                    normalize_optional_text(request.description),
                    now,
                    request.created_by,
                    request.auto_enroll_new_microsoft_users,
                    request.agent_token_issuance.mode.as_str()
                ],
            )
            .await
            .map_err(sql_unavailable)?;
            agent_token_issuance::replace_contexts(
                &tx,
                false,
                &group_id,
                &request.agent_token_issuance.allowed_execution_contexts,
            )
            .await?;
            let access_key_types = access_key_types::write_group_setting(
                &tx,
                &group_id,
                access_key_types,
                report_access_key_types,
            )
            .await?;
            let directory_binding = if let Some(link) = link {
                Some(
                    insert_external_binding(
                        &tx,
                        &group_id,
                        &link.object_id,
                        &request.created_by,
                        &now,
                        Some(&link),
                    )
                    .await?,
                )
            } else {
                None
            };
            let group = group_by_id(self.microsoft_directory, &tx, &group_id).await?;
            Ok(GroupMutationResult {
                directory_binding,
                access_key_types,
                agent_token_issuance_change: (request.agent_token_issuance
                    != GroupAgentTokenIssuanceSetting::default())
                .then_some(GroupAgentTokenIssuanceChange {
                    previous: GroupAgentTokenIssuanceSetting::default(),
                    current: request.agent_token_issuance,
                }),
                auto_enrollment_change: request.auto_enroll_new_microsoft_users.then_some(
                    GroupAutoEnrollmentChange {
                        previous: false,
                        current: true,
                    },
                ),
                group,
            })
        }
        .await;
        tx.finish(staged).await
    }

    pub async fn patch_group(
        &self,
        request: GroupPatchRequest,
        registry: &ConfiguredExecutionContexts,
    ) -> Result<GroupRecord, ManagedStoreError> {
        Ok(self.patch_group_with_effect(request, registry).await?.group)
    }

    pub async fn patch_group_with_effect(
        &self,
        request: GroupPatchRequest,
        registry: &ConfiguredExecutionContexts,
    ) -> Result<GroupMutationResult, ManagedStoreError> {
        self.patch_group_inner(request, None, false, registry).await
    }

    /// Changes a group, replacing its access key type setting when one is
    /// given. A setting equal to the stored one writes nothing.
    pub async fn patch_group_with_access(
        &self,
        request: GroupPatchRequest,
        access_key_types: Option<AccessKeyTypesWrite<'_, GroupAccessKeyTypes>>,
        registry: &ConfiguredExecutionContexts,
    ) -> Result<GroupMutationResult, ManagedStoreError> {
        self.patch_group_inner(request, access_key_types, true, registry)
            .await
    }

    async fn patch_group_inner(
        &self,
        request: GroupPatchRequest,
        access_key_types: Option<AccessKeyTypesWrite<'_, GroupAccessKeyTypes>>,
        report_access_key_types: bool,
        registry: &ConfiguredExecutionContexts,
    ) -> Result<GroupMutationResult, ManagedStoreError> {
        let mut request = request;
        request.agent_token_issuance = request
            .agent_token_issuance
            .as_ref()
            .map(|setting| setting.canonicalized(registry))
            .transpose()?;
        validate_group_patch_request(&request, access_key_types.is_some())?;
        if let Some(write) = &access_key_types {
            write.setting.validate(write.configured)?;
        }
        let group_id = request.group_id.clone();
        let updated_by = request.updated_by.clone();
        let tx = self.begin(Class::Exclusive).await?;
        let result = async {
            let previous = group_by_id(self.microsoft_directory, &tx, &group_id).await?;
            if self.microsoft_directory && request.auto_enroll_new_microsoft_users == Some(true) {
                require_manual_membership(&tx, &group_id).await?;
            }
            let auto_enrollment_change = request
                .auto_enroll_new_microsoft_users
                .filter(|value| *value != previous.auto_enroll_new_microsoft_users)
                .map(|current| GroupAutoEnrollmentChange {
                    previous: previous.auto_enroll_new_microsoft_users,
                    current,
                });
            let agent_token_issuance_change = request
                .agent_token_issuance
                .filter(|value| *value != previous.agent_token_issuance)
                .map(|current| GroupAgentTokenIssuanceChange {
                    previous: previous.agent_token_issuance.clone(),
                    current,
                });
            let now = normalized_now_string();
            if let Some(change) = &agent_token_issuance_change {
                agent_token_issuance::replace_contexts(
                    &tx,
                    false,
                    &group_id,
                    &change.current.allowed_execution_contexts,
                ).await?;
                tx.execute("UPDATE groups SET agent_token_issuance=$2, updated_at=$3, updated_by=$4 WHERE group_id=$1",
                    bind![group_id, change.current.mode.as_str(), now, updated_by]).await.map_err(sql_unavailable)?;
            }
            let access_key_types = access_key_types::write_group_setting(
                &tx,
                &group_id,
                access_key_types,
                report_access_key_types,
            ).await?;
            if access_key_types
                .as_ref()
                .is_some_and(|change| change.previous != change.current)
            {
                tx.execute(
                    "UPDATE groups SET updated_at = $2, updated_by = $3 WHERE group_id = $1",
                    bind![group_id, now, updated_by],
                ).await
                .map_err(sql_unavailable)?;
            }
            if let Some(change) = &auto_enrollment_change {
                tx.execute(
                    "UPDATE groups
                 SET auto_enroll_new_microsoft_users = $2, updated_at = $3, updated_by = $4
                 WHERE group_id = $1",
                    bind![group_id, change.current, now, updated_by],
                ).await
                .map_err(sql_unavailable)?;
            }
            if let Some(display_name) = request.display_name {
                tx.execute(
                    "UPDATE groups
                 SET display_name = $2, updated_at = $3, updated_by = $4
                 WHERE group_id = $1",
                    bind![
                        group_id,
                        normalize_optional_text(display_name),
                        now,
                        updated_by
                    ],
                ).await
                .map_err(sql_unavailable)?;
            }
            if let Some(description) = request.description {
                tx.execute(
                    "UPDATE groups
                 SET description = $2, updated_at = $3, updated_by = $4
                 WHERE group_id = $1",
                    bind![
                        group_id,
                        normalize_optional_text(description),
                        now,
                        updated_by
                    ],
                ).await
                .map_err(sql_unavailable)?;
            }
            if let Some(status) = request.status {
                let disabled_at = (status == "disabled").then_some(now.clone());
                tx.execute(
                    "UPDATE groups
                 SET status = $2, disabled_at = $3, updated_at = $4, updated_by = $5
                 WHERE group_id = $1",
                    bind![group_id, status, disabled_at, now, updated_by],
                ).await
                .map_err(sql_unavailable)?;
            }
            let group = group_by_id(self.microsoft_directory, &tx, &group_id).await?;
            Ok(GroupMutationResult {
                directory_binding: None,
                group,
                auto_enrollment_change,
                agent_token_issuance_change,
                access_key_types,
            })
        }
        .await;
        tx.finish(result).await
    }

    pub async fn group(&self, group_id: &str) -> Result<GroupRecord, ManagedStoreError> {
        validate_group_name(group_id)?;
        let conn = self.begin(Class::Snapshot).await?;
        let result = group_by_id(self.microsoft_directory, &conn, group_id).await;
        conn.finish(result).await
    }

    pub async fn list_groups(&self) -> Result<Vec<GroupRecord>, ManagedStoreError> {
        let conn = self.begin(Class::Snapshot).await?;
        let result = listing::groups(&conn, self.microsoft_directory).await;
        conn.finish(result).await
    }

    pub async fn group_members(
        &self,
        group_id: &str,
    ) -> Result<Vec<GroupMemberRecord>, ManagedStoreError> {
        validate_group_name(group_id)?;
        let conn = self.begin(Class::Snapshot).await?;
        let result = async {
            group_by_id(self.microsoft_directory, &conn, group_id).await?;
            listing::group_members(&conn, self.microsoft_directory, group_id).await
        }
        .await;
        conn.finish(result).await
    }

    pub async fn add_group(
        &self,
        principal_id: &str,
        group: &str,
        actor: &str,
    ) -> Result<(), ManagedStoreError> {
        validate_principal_id(principal_id)?;
        validate_group_name(group)?;
        validate_actor(actor)?;
        let conn = self.begin(Class::Exclusive).await?;
        let staged = async {
            principal_by_id_without_groups(&conn, principal_id).await?;
            group_by_id(self.microsoft_directory, &conn, group).await?;
            if self.microsoft_directory {
                require_manual_membership(&conn, group).await?;
            }
            conn.execute(
                "INSERT INTO principal_groups
             (principal_id, group_id, created_at, created_by)
             VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
                bind![principal_id, group, now_string(), actor],
            )
            .await
            .map_err(sql_unavailable)?;
            Ok(())
        }
        .await;
        conn.finish(staged).await
    }

    pub async fn remove_group(
        &self,
        principal_id: &str,
        group: &str,
    ) -> Result<(), ManagedStoreError> {
        self.remove_local_group_with_effect(principal_id, group)
            .await?;
        Ok(())
    }

    pub async fn remove_local_group_with_effect(
        &self,
        principal_id: &str,
        group: &str,
    ) -> Result<LocalGroupRemovalResult, ManagedStoreError> {
        validate_principal_id(principal_id)?;
        validate_group_name(group)?;
        let tx = self.begin(Class::Exclusive).await?;
        let result = async {
            principal_by_id_without_groups(&tx, principal_id).await?;
            group_by_id(self.microsoft_directory, &tx, group).await?;
            let removed = tx
                .execute(
                    "DELETE FROM principal_groups WHERE principal_id = $1 AND group_id = $2",
                    bind![principal_id, group],
                )
                .await
                .map_err(sql_unavailable)?;
            let membership = effective_membership_at_conn(
                self.microsoft_directory,
                &tx,
                principal_id,
                &normalized_now_string(),
            )
            .await?;
            let still_effective = membership.groups.iter().any(|candidate| candidate == group);
            Ok(LocalGroupRemovalResult {
                removed: removed != 0,
                still_effective,
            })
        }
        .await;
        tx.finish(result).await
    }

    pub async fn groups(&self, principal_id: &str) -> Result<Vec<String>, ManagedStoreError> {
        validate_principal_id(principal_id)?;
        let conn = self.begin(Class::Snapshot).await?;
        let result = principal_groups(self.microsoft_directory, &conn, principal_id).await;
        conn.finish(result).await
    }

    pub async fn policy_groups(
        &self,
        principal_id: &str,
    ) -> Result<Vec<String>, ManagedStoreError> {
        validate_principal_id(principal_id)?;
        let conn = self.begin(Class::Snapshot).await?;
        let result = principal_policy_groups(self.microsoft_directory, &conn, principal_id).await;
        conn.finish(result).await
    }

    pub async fn effective_membership_at(
        &self,
        principal_id: &str,
        resolved_at: &str,
    ) -> Result<EffectiveMembershipRecord, ManagedStoreError> {
        validate_principal_id(principal_id)?;
        let resolved_at = normalize_optional_timestamp(Some(resolved_at), "resolvedAt")?
            .expect("present timestamp normalizes to a value");
        let conn = self.begin(Class::Snapshot).await?;
        let result = async {
            principal_by_id_without_groups(&conn, principal_id).await?;
            effective_membership_at_conn(
                self.microsoft_directory,
                &conn,
                principal_id,
                &resolved_at,
            )
            .await
        }
        .await;
        conn.finish(result).await
    }

    pub async fn issue_broker_token(
        &self,
        hasher: &BrokerTokenHasher,
        request: BrokerTokenIssueRequest,
    ) -> Result<IssuedBrokerToken, ManagedStoreError> {
        self.issue_broker_token_inner(hasher, request, None, None)
            .await
    }

    async fn issue_broker_token_inner(
        &self,
        hasher: &BrokerTokenHasher,
        request: BrokerTokenIssueRequest,
        personal_authority: Option<&AgentTokenIssuanceEnvironment>,
        catalog: Option<&ManagedResourceCatalog>,
    ) -> Result<IssuedBrokerToken, ManagedStoreError> {
        validate_broker_token_issue_request(&request)?;
        let expires_at = normalize_optional_timestamp(request.expires_at.as_deref(), "expiresAt")?;
        let raw_token = generate_broker_token(&request.token_class);
        let token_hash = hasher.hash(&raw_token)?;
        let token_id = Uuid::new_v4().to_string();
        let scopes_json = serde_json::to_string(&request.scopes)
            .map_err(|_| input_invalid("token scopes must be JSON serializable"))?;
        let conn = self
            .begin(Class::Exclusive)
            .await?
            .changing(request_snapshot::Change::Token(token_id.clone()));
        let result = async {
            if request.token_class == BrokerTokenClass::AgentInvoke {
                validate_token_resource_references(&conn, &request.scopes, catalog).await?;
            }
            let now = now_string();
            let principal = principal_by_id_without_groups(&conn, &request.principal_id).await?;
            if principal.status == "disabled" {
                return Err(ManagedStoreError::PrincipalDisabled);
            }
            if principal.kind == "service_account"
                && request.token_class != BrokerTokenClass::AgentInvoke
            {
                return Err(input_invalid(
                    "service accounts may only receive agent_invoke tokens",
                ));
            }
            let issuance_policy = if let Some(authority) = personal_authority {
                if !principal.self_service_enabled {
                    return Err(ManagedStoreError::SelfServiceDisabled);
                }
                let resolved_at = normalized_now_string();
                let policy = agent_token_issuance::policy_at_conn(
                    self.microsoft_directory,
                    &conn,
                    &principal,
                    authority,
                    &resolved_at,
                )
                .await?;
                let caveats = AgentInvokeTokenCaveats::parse_stored(&request.scopes)
                    .map_err(|error| input_invalid(error.to_string()))?;
                agent_token_issuance::authorize(
                    &policy,
                    caveats.read_only,
                    caveats
                        .allowed_execution_contexts
                        .as_deref()
                        .ok_or_else(|| {
                            input_invalid("agent token execution contexts are required")
                        })?,
                )?;
                Some(policy)
            } else {
                None
            };
            if request.token_class == BrokerTokenClass::Admin
                && (principal.kind != "user" || !principal.role.can_read_admin())
            {
                return Err(input_invalid(
                    "admin tokens require an Administrator or Auditor user",
                ));
            }
            conn.execute(
                "INSERT INTO broker_tokens
             (token_id, token_hash, principal_id, name, token_class, scopes_json, created_at,
              expires_at, revoked_at, revoked_by, last_used_at, created_by)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULL, NULL, NULL, $9)",
                bind![
                    token_id,
                    token_hash,
                    request.principal_id,
                    request.name,
                    request.token_class.as_str(),
                    scopes_json,
                    now,
                    expires_at,
                    request.created_by
                ],
            )
            .await
            .map_err(sql_unavailable)?;
            let record = broker_token_by_id(&conn, &token_id).await?;
            Ok(IssuedBrokerToken {
                token: raw_token,
                record,
                issuance_policy,
            })
        }
        .await;
        conn.finish(result).await
    }

    /// The kind of the managed principal a configured static principal's ID
    /// names, which selects its credential connections' methods. `None` when
    /// no managed principal has the ID, or it is disabled, so a static
    /// principal without an active managed row selects no personal method.
    pub async fn static_principal_kind(
        &self,
        principal_id: &str,
    ) -> Result<Option<crate::PrincipalKind>, ManagedStoreError> {
        if validate_principal_id(principal_id).is_err() {
            return Ok(None);
        }
        let conn = self.begin(Class::Snapshot).await?;
        let result = async {
            let row: Option<(String, String)> = conn
                .fetch_optional(
                    "SELECT kind, status FROM principals WHERE principal_id = $1",
                    bind![principal_id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .await
                .map_err(sql_unavailable)?;
            Ok(row
                .filter(|(_, status)| status == "active")
                .and_then(|(kind, _)| crate::PrincipalKind::from_stored(&kind)))
        }
        .await;
        conn.finish(result).await
    }

    pub async fn resolve_broker_token(
        &self,
        hasher: &BrokerTokenHasher,
        raw_token: &str,
    ) -> Result<BrokerTokenIdentity, ManagedStoreError> {
        let token_hash = hasher.lookup_hash(raw_token)?;
        self.resolve_live_broker_token(&token_hash).await
    }

    /// Request admission only. A keyed hash can be carried to a later
    /// recheck only when this lookup selected a clean agent token.
    pub(crate) async fn resolve_broker_token_for_request(
        &self,
        hasher: &BrokerTokenHasher,
        raw_token: &str,
    ) -> Result<(BrokerTokenIdentity, Option<SnapshotAdmission>), ManagedStoreError> {
        let hash = hasher.lookup_hash(raw_token)?;
        let age = crate::postgresql::ownership::Elapsed::now();
        let (identity, timing) = self.lookup_broker_token(&hash, false).await?;
        let admission = timing.map(|timing| {
            self.binding.touches.token(&identity.token_id);
            SnapshotAdmission {
                hash,
                application_id: timing.application_id,
                view_generation: timing.view_generation,
                read_at: timing.read_at,
                membership_until: timing.membership_until,
                cached_caveats: timing.cached_caveats,
                age,
            }
        });
        Ok((identity, admission))
    }

    /// Never infer denial from a miss. A paused, expired or revoked token
    /// needs its precise refusal, and excluded identities still resolve live.
    #[cfg(test)]
    pub(crate) async fn recheck_broker_token(
        &self,
        hash: &str,
    ) -> Result<(BrokerTokenIdentity, Option<SnapshotEvidence>), ManagedStoreError> {
        self.lookup_broker_token(hash, true).await
    }

    /// Dispatch-time proof recheck for an already-admitted snapshot token.
    /// Uses an O(1) generation + dirty-set + deadline check when the snapshot
    /// generation has not changed, falling back to full snapshot comparison
    /// across clean reloads and to live PostgreSQL on any miss or dirty entry.
    pub(crate) async fn recheck_admitted_broker_token(
        &self,
        view_generation: u64,
        hash: &str,
        admitted: &BrokerTokenIdentity,
        expires: Option<DateTime<Utc>>,
        membership_until: Option<DateTime<Utc>>,
    ) -> Result<bool, ManagedStoreError> {
        if let Some(matched) = request_snapshot::identity::recheck_admitted(
            self,
            view_generation,
            hash,
            admitted,
            expires,
            membership_until,
        )
        .transpose()?
        {
            return Ok(matched);
        }
        let current = self.resolve_live_broker_token(hash).await?;
        Ok(current.matches_admission(admitted))
    }

    async fn lookup_broker_token(
        &self,
        hash: &str,
        is_recheck: bool,
    ) -> Result<(BrokerTokenIdentity, Option<SnapshotEvidence>), ManagedStoreError> {
        let hit = if is_recheck {
            request_snapshot::identity::lookup_recheck(self, hash)
        } else {
            request_snapshot::identity::lookup(self, hash)
        };
        if let Some((identity, timing)) = hit.transpose()? {
            return Ok((identity, Some(timing)));
        }
        Ok((self.resolve_live_broker_token(hash).await?, None))
    }

    async fn resolve_live_broker_token(
        &self,
        token_hash: &str,
    ) -> Result<BrokerTokenIdentity, ManagedStoreError> {
        self.record_live_token_lookup();
        // A successful check records use. Wait for the writer before reading
        // revocation and expiring membership, including across store reloads.
        let (tx, locked) = self
            .begin_usage(UsageLookup::BrokerToken(token_hash))
            .await?;
        let result = self.resolve_locked_token(&tx, locked, token_hash).await;
        tx.finish(result).await
    }

    async fn resolve_locked_token(
        &self,
        tx: &Session,
        locked: Option<Record>,
        token_hash: &str,
    ) -> Result<BrokerTokenIdentity, ManagedStoreError> {
        // The shared guard excludes principal, token and membership edits.
        // Another concurrent use can only advance last_used_at. FOR UPDATE
        // returns that most recent row before we sample the application clock.
        let row = locked.ok_or(ManagedStoreError::BrokerTokenNotFound)?;
        let record = broker_token_from_row(&row)?;
        let kind = row.get::<String>(14)?;
        let status = row.get::<String>(15)?;
        let role = row.get::<String>(16)?;
        let self_service = row.get::<i64>(17)?;
        if !constant_time_eq(record.token_hash.as_bytes(), token_hash.as_bytes()) {
            return Err(ManagedStoreError::BrokerTokenNotFound);
        }
        if record.revoked_at.is_some() {
            return Err(ManagedStoreError::BrokerTokenRevoked);
        }
        if timestamp_is_past(record.expires_at.as_deref()) {
            return Err(ManagedStoreError::BrokerTokenExpired);
        }
        if record.paused_at.is_some() {
            return Err(ManagedStoreError::BrokerTokenPaused);
        }
        let principal = active_token_principal(kind, status, role, self_service)?;
        if principal.kind == crate::PrincipalKind::ServiceAccount
            && record.token_class != BrokerTokenClass::AgentInvoke
        {
            return Err(ManagedStoreError::BrokerTokenClassDenied);
        }
        if record.token_class == BrokerTokenClass::Admin
            && (principal.kind != crate::PrincipalKind::User || !principal.role.can_read_admin())
        {
            return Err(ManagedStoreError::BrokerTokenClassDenied);
        }
        // Use a single new snapshot after the row wait. Read only the
        // two projections needed by the caller. A denied or malformed
        // membership/renewal rolls the usage update back with the read.
        let now = Utc::now();
        let term = self.term().id();
        let contributions = microsoft_contributions(self.microsoft_directory);
        let renewal = oidc_membership_renewal::renewal_hint_sql("$3");
        let sql = format!(
            "WITH touched AS (
                UPDATE broker_tokens SET last_used_at=$5
                 WHERE token_id=$4 AND token_hash=$6
                   AND EXISTS (SELECT FROM main.broker_ownership WHERE singleton
                       AND holder_id=$7 AND generation=$8 AND lease_until>clock_timestamp())
                RETURNING token_id
             ), memberships AS (
                SELECT group_id FROM principal_groups WHERE principal_id=$3
                UNION SELECT group_id FROM ({contributions}) external_groups WHERE principal_id=$3
             ), effective AS (
                SELECT g.group_id,g.status FROM memberships JOIN groups g USING (group_id)
             )
             SELECT hint.*,
                    ARRAY(SELECT group_id FROM effective ORDER BY group_id),
                    ARRAY(SELECT group_id FROM effective WHERE status='active' ORDER BY group_id)
               FROM touched LEFT JOIN ({renewal}) hint ON TRUE"
        );
        let rows = tx
            .records(
                &sql,
                bind![
                    normalized_timestamp(now),
                    self.microsoft_directory,
                    record.principal_id,
                    record.token_id,
                    usage_timestamp(record.last_used_at.as_deref(), now)?,
                    token_hash,
                    term.holder_id,
                    term.generation,
                ],
            )
            .await?;
        let row = match rows.as_slice() {
            [row] => row,
            [] => {
                self.term().reconfirm();
                return Err(ManagedStoreError::StaleOwner);
            }
            _ => return Err(ManagedStoreError::StorageFailure),
        };
        Ok(BrokerTokenIdentity {
            principal_id: record.principal_id,
            principal_kind: Some(principal.kind),
            policy_groups: row.get(6)?,
            membership_renewal: oidc_membership_renewal::decode_hint(row)?,
            groups: row.get(5)?,
            role: principal.role,
            self_service_enabled: principal.self_service_enabled,
            token_class: record.token_class,
            token_id: record.token_id,
            scopes: record.scopes,
            expires_at: record.expires_at,
        })
    }

    /// Read the token and its browser-session classification from the same snapshot.
    pub async fn admin_broker_tokens(
        &self,
        principal_id: Option<&str>,
    ) -> Result<Vec<(BrokerTokenRecord, bool)>, ManagedStoreError> {
        if let Some(id) = principal_id {
            validate_principal_id(id)?;
        }
        let conn = self.begin(Class::Snapshot).await?;
        let result = async {
            if let Some(id) = principal_id {
                principal_by_id(self.microsoft_directory, &conn, id).await?;
            }
            let rows = conn
                .fetch(
                    "SELECT b.token_id, b.token_hash, b.principal_id, b.name, b.token_class, b.scopes_json,
                            b.created_at, b.expires_at, b.revoked_at, b.revoked_by, b.paused_at, b.paused_by,
                            b.last_used_at, b.created_by, s.token_id IS NOT NULL
                       FROM broker_tokens b LEFT JOIN browser_sessions s USING (token_id)
                      WHERE b.application_access_id IS NULL
                        AND ($1 IS NULL OR b.principal_id = $1)
                      ORDER BY b.created_at DESC, b.token_id",
                    bind![principal_id],
                    |row| Ok((broker_token_from_row(row)?, row.get(14)?)),
                )
                .await
                .map_err(sql_unavailable)?;
            collect_rows(rows)
        }
        .await;
        conn.finish(result).await
    }

    #[cfg(test)]
    async fn list_broker_tokens(&self) -> Result<Vec<BrokerTokenRecord>, ManagedStoreError> {
        Ok(self
            .admin_broker_tokens(None)
            .await?
            .into_iter()
            .map(|(record, _)| record)
            .collect())
    }

    #[cfg(any(test, feature = "test-support"))]
    pub async fn list_broker_tokens_for_principal(
        &self,
        principal_id: &str,
    ) -> Result<Vec<BrokerTokenRecord>, ManagedStoreError> {
        Ok(self
            .admin_broker_tokens(Some(principal_id))
            .await?
            .into_iter()
            .map(|(record, _)| record)
            .collect())
    }

    pub async fn broker_token(
        &self,
        token_id: &str,
    ) -> Result<BrokerTokenRecord, ManagedStoreError> {
        validate_uuid_id(token_id, "tokenId")?;
        let conn = self.begin(Class::Snapshot).await?;
        let result = broker_token_by_id(&conn, token_id).await;
        conn.finish(result).await
    }

    pub async fn broker_token_is_browser_session(
        &self,
        token_id: &str,
    ) -> Result<bool, ManagedStoreError> {
        validate_uuid_id(token_id, "tokenId")?;
        let conn = self.begin(Class::Snapshot).await?;
        let result = browser_session_token_exists(&conn, token_id).await;
        conn.finish(result).await
    }

    pub async fn revoke_broker_token(
        &self,
        token_id: &str,
        actor: &str,
    ) -> Result<BrokerTokenRecord, ManagedStoreError> {
        validate_uuid_id(token_id, "tokenId")?;
        validate_actor(actor)?;
        let now = now_string();
        let conn = self
            .begin(Class::Exclusive)
            .await?
            .changing(request_snapshot::Change::Token(token_id.to_owned()));
        let result = async {
            let changed = conn
                .execute(
                    "UPDATE broker_tokens
                 SET revoked_at = COALESCE(revoked_at, $2), revoked_by = COALESCE(revoked_by, $3)
                 WHERE token_id = $1",
                    bind![token_id, now, actor],
                )
                .await
                .map_err(sql_unavailable)?;
            if changed == 0 {
                return Err(ManagedStoreError::BrokerTokenNotFound);
            }
            broker_token_by_id(&conn, token_id).await
        }
        .await;
        conn.finish(result).await
    }

    pub async fn pause_broker_token(
        &self,
        token_id: &str,
        actor: &str,
    ) -> Result<BrokerTokenRecord, ManagedStoreError> {
        self.transition_agent_token_pause(
            token_id,
            None,
            actor,
            TokenPauseTransition::Pause,
            None,
            AgentTokenManagementPurpose::Administrative,
        )
        .await
    }

    pub async fn resume_broker_token(
        &self,
        token_id: &str,
        actor: &str,
    ) -> Result<BrokerTokenRecord, ManagedStoreError> {
        self.resume_broker_token_with_catalog(token_id, actor, None)
            .await
    }

    pub async fn list_login_methods(
        &self,
        principal_id: &str,
    ) -> Result<Vec<LoginMethodRecord>, ManagedStoreError> {
        validate_principal_id(principal_id)?;
        self.principal(principal_id).await?;
        let conn = self.begin(Class::Snapshot).await?;
        let result = async {
            let statement = "SELECT login_method_id, principal_id, method, external_provider,
                        external_subject, status, password_set_at, must_change_password,
                        created_at, updated_at, created_by, updated_by
                 FROM principal_login_methods
                 WHERE principal_id = $1
                 ORDER BY method, created_at";
            let rows = conn
                .fetch(statement, bind![principal_id], login_method_from_row)
                .await
                .map_err(sql_unavailable)?;
            let mut methods = collect_rows(rows)?;
            for method in &mut methods {
                local_password_failures::attach_lockout(&conn, method).await?;
            }
            Ok(methods)
        }
        .await;
        conn.finish(result).await
    }

    pub async fn oidc_provider_state(
        &self,
    ) -> Result<Option<OidcProviderStateRecord>, ManagedStoreError> {
        let conn = self.begin(Class::Snapshot).await?;
        let result = oidc_provider_state(&conn).await;
        conn.finish(result).await
    }

    pub async fn reconcile_oidc_provider_state(
        &self,
        request: OidcProviderStateReconcileRequest,
    ) -> Result<OidcProviderStateRecord, ManagedStoreError> {
        validate_actor(&request.actor)?;
        validate_canonical_uuid(&request.tenant_id, "tenantId")?;
        validate_canonical_uuid(&request.client_id, "clientId")?;
        if request.config_fingerprint.is_empty() || request.config_fingerprint.len() > 256 {
            return Err(input_invalid("OIDC config fingerprint is invalid"));
        }
        if request
            .external_membership_ttl_seconds
            .is_some_and(|ttl| !(900..=86_400).contains(&ttl))
            || (request.external_membership_ttl_seconds.is_none() && request.membership_renewal)
        {
            return Err(input_invalid("OIDC external membership TTL is invalid"));
        }
        let now = normalized_now_string();
        let tx = self.begin(Class::Exclusive).await?;
        let result = async {
            let existing = oidc_provider_state(&tx).await?;
            if let Some(state) = existing.as_ref()
                && state.tenant_id != request.tenant_id
            {
                let durable_oidc_objects: i64 = tx
                    .fetch_one(
                        "SELECT
                       (SELECT COUNT(1) FROM principal_login_methods WHERE method = 'oidc') +
                       (SELECT COUNT(1) FROM external_group_bindings) +
                       (SELECT COUNT(1) FROM pending_microsoft_enrollments)",
                        bind![],
                        |row| row.get(0),
                    )
                    .await
                    .map_err(sql_unavailable)?;
                if durable_oidc_objects != 0 {
                    return Err(ManagedStoreError::OidcLoginMethodConflict);
                }
            }
            let generation = match existing.as_ref() {
                Some(state)
                    if state.config_fingerprint == request.config_fingerprint
                        && state.enabled == request.enabled
                        && state.tenant_id == request.tenant_id
                        && state.client_id == request.client_id =>
                {
                    state.config_generation
                }
                Some(state) => state
                    .config_generation
                    .checked_add(1)
                    .ok_or_else(|| input_invalid("OIDC config generation is exhausted"))?,
                None => 1,
            };
            if let Some(state) = existing.as_ref()
                && let Some(ttl) = request.external_membership_ttl_seconds
                && state
                    .external_membership_ttl_seconds
                    .is_none_or(|previous| ttl < previous)
            {
                clamp_oidc_membership_ttl_tx(&tx, ttl, &now).await?;
            }
            let client_changed = existing
                .as_ref()
                .is_some_and(|state| state.client_id != request.client_id);
            if !request.enabled || request.invalidate_existing_evidence || client_changed {
                expire_all_oidc_membership_tx(&tx, &request.actor, &now).await?;
            }
            if !request.membership_renewal {
                oidc_membership_renewal::delete_all(&tx).await?;
            }
            tx.execute(
                "INSERT INTO oidc_provider_state
             (provider_id, tenant_id, client_id, enabled, config_generation, config_fingerprint,
              external_membership_ttl_s, updated_at)
             VALUES ('microsoft', $1, $2, $3, $4, $5, $6, $7)
             ON CONFLICT(provider_id) DO UPDATE SET
               tenant_id = excluded.tenant_id,
               client_id = excluded.client_id,
               enabled = excluded.enabled,
               config_generation = excluded.config_generation,
               config_fingerprint = excluded.config_fingerprint,
               external_membership_ttl_s = excluded.external_membership_ttl_s,
               updated_at = excluded.updated_at",
                bind![
                    request.tenant_id,
                    request.client_id,
                    request.enabled,
                    generation as i64,
                    request.config_fingerprint,
                    request
                        .external_membership_ttl_seconds
                        .map(|ttl| ttl as i64),
                    now
                ],
            )
            .await
            .map_err(sql_unavailable)?;
            let state = oidc_provider_state(&tx)
                .await?
                .ok_or(ManagedStoreError::OidcProviderUnavailable)?;
            Ok(state)
        }
        .await;
        tx.finish(result).await
    }

    pub async fn create_oidc_flow(
        &self,
        request: OidcFlowCreateRequest,
    ) -> Result<OidcFlowRecord, ManagedStoreError> {
        validate_oidc_flow_create_request(&request)?;
        let expires_at = normalize_optional_timestamp(Some(&request.expires_at), "expiresAt")?
            .expect("present timestamp normalizes to a value");
        let tx = self.begin(Class::Exclusive).await?;
        let result = async {
            let now = normalized_now_string();
            require_oidc_provider_generation(&tx, request.provider_generation).await?;
            tx.execute(
                "DELETE FROM oidc_authorization_flows
                 WHERE expires_at <= $1",
                bind![now],
            )
            .await
            .map_err(sql_unavailable)?;
            let pending: i64 = tx
                .fetch_one(
                    "SELECT COUNT(1) FROM oidc_authorization_flows WHERE consumed_at IS NULL",
                    bind![],
                    |row| row.get(0),
                )
                .await
                .map_err(sql_unavailable)?;
            if pending as u64 >= request.max_pending_flows {
                // Commit expired-flow cleanup even if the remaining slots are full.
                return Ok(None);
            }
            let sequence: i64 = tx
                .fetch_one(
                    "INSERT INTO oidc_authorization_flows
                 (state_hash, browser_binding_hash, provider_generation, encrypted_payload,
                  encryption_nonce, return_path, created_at, expires_at, consumed_at, outcome_code)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULL, NULL) RETURNING flow_sequence",
                    bind![
                        request.state_hash,
                        request.browser_binding_hash,
                        request.provider_generation as i64,
                        request.encrypted_payload,
                        request.encryption_nonce,
                        request.return_path,
                        now,
                        expires_at
                    ],
                    |row| row.get(0),
                )
                .await
                .map_err(map_oidc_flow_insert_error)?;

            oidc_flow_by_sequence(&tx, sequence).await.map(Some)
        }
        .await;
        tx.finish(result)
            .await?
            .ok_or(ManagedStoreError::OidcFlowCapacity)
    }

    pub async fn claim_oidc_flow(
        &self,
        request: OidcFlowClaimRequest,
    ) -> Result<OidcFlowRecord, ManagedStoreError> {
        if request.state_hash.len() != 32 || request.browser_binding_hash.len() != 32 {
            return Err(ManagedStoreError::OidcFlowInvalid);
        }
        let conn = self.begin(Class::Exclusive).await?;
        let now = normalized_now_string();
        let result = async {
            let sequence: Option<i64> = conn
                .fetch_optional(
                    "UPDATE oidc_authorization_flows
                 SET consumed_at = $4, outcome_code = $5
                 WHERE state_hash = $1 AND browser_binding_hash = $2
                   AND provider_generation = $3 AND consumed_at IS NULL AND expires_at > $4
                   AND EXISTS (
                     SELECT 1 FROM oidc_provider_state ps
                     WHERE ps.provider_id = 'microsoft' AND ps.enabled = 1
                       AND ps.config_generation = $3
                   )
                 RETURNING flow_sequence",
                    bind![
                        request.state_hash,
                        request.browser_binding_hash,
                        request.provider_generation as i64,
                        now,
                        request.outcome_code
                    ],
                    |row| row.get(0),
                )
                .await
                .map_err(sql_unavailable)?;
            let Some(sequence) = sequence else {
                let expired: bool = conn
                    .fetch_one(
                        "SELECT EXISTS (
                       SELECT 1 FROM oidc_authorization_flows
                       WHERE state_hash = $1 AND browser_binding_hash = $2
                         AND provider_generation = $3 AND consumed_at IS NULL
                         AND expires_at <= $4
                     )",
                        bind![
                            request.state_hash,
                            request.browser_binding_hash,
                            request.provider_generation as i64,
                            now
                        ],
                        |row| row.get(0),
                    )
                    .await
                    .map_err(sql_unavailable)?;
                return Err(if expired {
                    ManagedStoreError::OidcFlowExpired
                } else {
                    ManagedStoreError::OidcFlowInvalid
                });
            };
            oidc_flow_by_sequence(&conn, sequence).await
        }
        .await;
        conn.finish(result).await
    }

    pub async fn create_external_group_binding(
        &self,
        request: ExternalGroupBindingCreateRequest,
    ) -> Result<ExternalGroupBindingRecord, ManagedStoreError> {
        self.create_verified_external_binding(request, None).await
    }

    pub async fn create_verified_external_binding(
        &self,
        request: ExternalGroupBindingCreateRequest,
        link: Option<DirectoryGroupLink>,
    ) -> Result<ExternalGroupBindingRecord, ManagedStoreError> {
        validate_external_group_id(&request.external_group_id)?;
        validate_group_name(&request.group_id)?;
        validate_actor(&request.actor)?;
        if self.microsoft_directory != link.is_some()
            || link
                .as_ref()
                .is_some_and(|g| g.object_id != request.external_group_id)
        {
            return Err(input_invalid(
                "A Microsoft directory group must be verified when directory integration is enabled",
            ));
        }
        let tx = self.begin(Class::Exclusive).await?;
        let result = async {
            if !group_exists(&tx, &request.group_id).await? {
                return Err(ManagedStoreError::GroupNotFound);
            }
            let binding = insert_external_binding(
                &tx,
                &request.group_id,
                &request.external_group_id,
                &request.actor,
                &normalized_now_string(),
                link.as_ref(),
            )
            .await?;
            let record = external_group_binding_by_id(&tx, &binding).await?;
            Ok(record)
        }
        .await;
        tx.finish(result).await
    }

    pub async fn list_external_group_bindings(
        &self,
        group_id: Option<&str>,
    ) -> Result<Vec<ExternalGroupBindingRecord>, ManagedStoreError> {
        if let Some(group_id) = group_id {
            validate_group_name(group_id)?;
        }
        let conn = self.begin(Class::Snapshot).await?;
        let result = external_group_bindings(&conn, group_id).await;
        conn.finish(result).await
    }

    pub async fn external_group_binding(
        &self,
        binding_id: &str,
    ) -> Result<ExternalGroupBindingRecord, ManagedStoreError> {
        validate_uuid_id(binding_id, "bindingId")?;
        let conn = self.begin(Class::Snapshot).await?;
        let result = external_group_binding_by_id(&conn, binding_id).await;
        conn.finish(result).await
    }

    pub async fn set_external_group_binding_enabled(
        &self,
        binding_id: &str,
        enabled: bool,
        actor: &str,
    ) -> Result<ExternalGroupBindingRecord, ManagedStoreError> {
        self.set_directory_binding_enabled(binding_id, enabled, actor, None)
            .await
    }

    pub async fn set_directory_binding_enabled(
        &self,
        binding_id: &str,
        enabled: bool,
        actor: &str,
        sequence: Option<i64>,
    ) -> Result<ExternalGroupBindingRecord, ManagedStoreError> {
        validate_uuid_id(binding_id, "bindingId")?;
        validate_actor(actor)?;
        let now = normalized_now_string();
        let tx = self.begin(Class::Exclusive).await?;
        let result = async {
            let previous = external_group_binding_by_id(&tx, binding_id).await?;
            let reenable = enabled && previous.status == "disabled";
            if reenable {
                if self.microsoft_directory && sequence.is_none() {
                    return Err(input_invalid("directory read sequence required"));
                }
                tx.execute("UPDATE external_group_bindings SET directory_read_seq=GREATEST(directory_read_seq,COALESCE($2,directory_read_seq)),
                directory_refreshed_at=NULL,directory_error=NULL WHERE binding_id=$1",bind![binding_id,sequence]).await.map_err(sql_unavailable)?;
            }
            if !enabled || reenable {
                tx.execute(
                    "DELETE FROM external_principal_groups WHERE binding_id = $1",
                    bind![binding_id],
                ).await
                .map_err(sql_unavailable)?;
            }
            tx.execute(
                "UPDATE external_group_bindings SET status = $2, updated_at = $3, updated_by = $4
             WHERE binding_id = $1",
                bind![
                    binding_id,
                    if enabled { "active" } else { "disabled" },
                    now,
                    actor
                ],
            ).await
            .map_err(sql_unavailable)?;
            let record = external_group_binding_by_id(&tx, binding_id).await?;
            Ok(record)
        }
        .await;
        tx.finish(result).await
    }

    pub async fn delete_external_group_binding(
        &self,
        binding_id: &str,
    ) -> Result<(), ManagedStoreError> {
        validate_uuid_id(binding_id, "bindingId")?;
        let tx = self.begin(Class::Exclusive).await?;
        let result = async {
            let binding = external_group_binding_by_id(&tx, binding_id).await?;
            if binding.status != "disabled" {
                return Err(ManagedStoreError::ExternalGroupBindingConflict);
            }
            tx.execute(
                "DELETE FROM external_principal_groups WHERE binding_id = $1",
                bind![binding_id],
            )
            .await
            .map_err(sql_unavailable)?;
            tx.execute(
                "DELETE FROM external_group_bindings WHERE binding_id = $1",
                bind![binding_id],
            )
            .await
            .map_err(sql_unavailable)?;
            Ok(())
        }
        .await;
        tx.finish(result).await
    }

    pub async fn link_oidc_login_method(
        &self,
        request: OidcLoginMethodLinkRequest,
    ) -> Result<LoginMethodRecord, ManagedStoreError> {
        self.link_oidc_login_method_with_clock(
            request,
            &crate::microsoft_oidc::SystemMicrosoftOidcClock,
        )
        .await
    }

    pub async fn link_oidc_login_method_with_clock(
        &self,
        request: OidcLoginMethodLinkRequest,
        clock: &dyn crate::microsoft_oidc::MicrosoftOidcClock,
    ) -> Result<LoginMethodRecord, ManagedStoreError> {
        if self.microsoft_directory {
            return Err(ManagedStoreError::MicrosoftObjectIdRequired);
        }
        validate_principal_id(&request.principal_id)?;
        validate_canonical_uuid(&request.user_object_id, "userObjectId")?;
        validate_actor(&request.actor)?;
        let tx = self.begin(Class::Exclusive).await?;
        let staged = async {
            let now = normalized_timestamp(clock.now());
            let principal =
                principal_by_id(self.microsoft_directory, &tx, &request.principal_id).await?;
            require_interactive_principal(&principal)?;
            if principal.microsoft_enrollment.is_some() {
                return Err(ManagedStoreError::OidcLoginMethodConflict);
            }
            let provider = oidc_provider_state(&tx)
                .await?
                .ok_or(ManagedStoreError::OidcProviderUnavailable)?;
            let external_subject =
                format!("entra:v1:{}:{}", provider.tenant_id, request.user_object_id);
            let existing = oidc_login_method_for_principal(&tx, &request.principal_id).await?;
            if let Some(existing) = existing {
                if existing.external_subject.as_deref() != Some(&external_subject) {
                    return Err(ManagedStoreError::OidcLoginMethodConflict);
                }
                tx.execute(
                    "UPDATE principal_login_methods SET status = 'active', updated_at = $2,
                 updated_by = $3 WHERE login_method_id = $1",
                    bind![existing.login_method_id, now, request.actor],
                )
                .await
                .map_err(sql_unavailable)?;
                let record = login_method_by_id(&tx, &existing.login_method_id).await?;
                return Ok(record);
            }
            let record = insert_microsoft_login_method_tx(
                &tx,
                &request.principal_id,
                &external_subject,
                &now,
                &request.actor,
            )
            .await?;
            Ok(record)
        }
        .await;
        tx.finish(staged).await
    }

    pub async fn unlink_oidc_login_method(
        &self,
        principal_id: &str,
        actor: &str,
    ) -> Result<(), ManagedStoreError> {
        validate_principal_id(principal_id)?;
        validate_actor(actor)?;
        let now = normalized_now_string();
        let tx = self.begin(Class::Exclusive).await?;
        let result = async {
            let method = oidc_login_method_for_principal(&tx, principal_id)
                .await?
                .ok_or(ManagedStoreError::OidcLoginMethodConflict)?;
            revoke_browser_sessions_by_login_method_id_tx(
                &tx,
                &method.login_method_id,
                actor,
                &now,
            )
            .await?;
            tx.execute(
                "DELETE FROM external_principal_groups WHERE login_method_id = $1",
                bind![method.login_method_id],
            )
            .await
            .map_err(sql_unavailable)?;
            tx.execute(
                "DELETE FROM oidc_membership_refresh_state WHERE login_method_id = $1",
                bind![method.login_method_id],
            )
            .await
            .map_err(sql_unavailable)?;
            oidc_membership_renewal::delete_for_method(&tx, &method.login_method_id).await?;
            tx.execute(
                "DELETE FROM principal_login_methods WHERE login_method_id = $1",
                bind![method.login_method_id],
            )
            .await
            .map_err(sql_unavailable)?;
            tx.execute(
                "UPDATE principals SET microsoft_blocked_at=NULL, microsoft_lifts_disable=0
            WHERE principal_id=$1 AND microsoft_blocked_at IS NOT NULL",
                bind![principal_id],
            )
            .await
            .map_err(sql_unavailable)?;
            Ok(())
        }
        .await;
        tx.finish(result).await
    }

    /// Records a trusted sign-in whose group claim was incomplete: advances
    /// the subject's flow watermark and raises the login method's
    /// `observation_iat` to the ID token's raw `issued_at`. Flow order need
    /// not match Microsoft's issuance order, so a superseded flow's trusted
    /// observation raises it too. It changes no evidence and no renewal token.
    pub async fn record_trusted_incomplete_oidc_callback(
        &self,
        external_subject: &str,
        flow_sequence: u64,
        provider_generation: u64,
        observed_at: &str,
        issued_at: i64,
    ) -> Result<bool, ManagedStoreError> {
        validate_oidc_external_subject(external_subject)?;
        let observed_at = normalize_optional_timestamp(Some(observed_at), "observedAt")?
            .expect("present timestamp normalizes to a value");
        let tx = self.begin(Class::Exclusive).await?;
        let result = async {
            require_oidc_provider_generation(&tx, provider_generation).await?;
            let advanced = advance_oidc_subject_watermark_tx(
                &tx,
                external_subject,
                flow_sequence,
                &observed_at,
            )
            .await?;
            oidc_membership_renewal::raise_observation_for_subject(
                &tx,
                external_subject,
                issued_at,
                &observed_at,
            )
            .await?;
            Ok(advanced)
        }
        .await;
        tx.finish(result).await
    }

    pub async fn complete_oidc_login(
        &self,
        hasher: &BrokerTokenHasher,
        request: OidcCompleteLoginRequest,
    ) -> Result<OidcCompletionOutcome, ManagedStoreError> {
        // Keep the multi-stage future off the calling task’s stack.
        Box::pin(self.complete_oidc_login_inner(hasher, request)).await
    }

    async fn complete_oidc_login_inner(
        &self,
        hasher: &BrokerTokenHasher,
        request: OidcCompleteLoginRequest,
    ) -> Result<OidcCompletionOutcome, ManagedStoreError> {
        validate_oidc_external_subject(&request.external_subject)?;
        validate_principal_id(&request.jit_principal_id)?;
        validate_actor(&request.created_by)?;
        let evidence_at = normalize_optional_timestamp(Some(&request.evidence_at), "evidenceAt")?
            .expect("present timestamp normalizes to a value");
        let callback_now =
            normalize_optional_timestamp(Some(&request.callback_now), "callbackNow")?
                .expect("present timestamp normalizes to a value");
        for group_id in request.external_group_ids.iter().flatten() {
            validate_external_group_id(group_id)?;
        }
        let tx = self.begin(Class::Exclusive).await?;
        let outcome = self
            .stage_oidc_login(&tx, hasher, request, evidence_at, callback_now)
            .await;
        match outcome {
            Ok(OidcLoginWrite::Commit(result)) => {
                // A successful callback writes the one account's methods,
                // profile, group evidence, renewal state and browser session.
                let tx = match &result {
                    OidcCompletionOutcome::Succeeded { result, .. } => tx.changing(
                        request_snapshot::Change::Principal(result.principal.principal_id.clone()),
                    ),
                    _ => tx,
                };
                tx.finish(Ok(result)).await
            }
            Ok(OidcLoginWrite::Rollback(result)) => {
                tx.rollback().await?;
                Ok(result)
            }
            Err(error) => tx.finish(Err(error)).await,
        }
    }

    async fn stage_oidc_login(
        &self,
        tx: &Session,
        hasher: &BrokerTokenHasher,
        request: OidcCompleteLoginRequest,
        evidence_at: String,
        callback_now: String,
    ) -> Result<OidcLoginWrite, ManagedStoreError> {
        let provider = require_oidc_provider_generation(tx, request.provider_generation).await?;
        if !request
            .external_subject
            .starts_with(&format!("entra:v1:{}:", provider.tenant_id))
        {
            return Err(input_invalid(
                "OIDC subject tenant does not match the configured provider",
            ));
        }
        if !advance_oidc_subject_watermark_tx(
            tx,
            &request.external_subject,
            request.flow_sequence,
            &callback_now,
        )
        .await?
        {
            // A superseded flow issues no session and records no evidence
            // or token, but its validated ID token is still a trusted
            // observation: flow order need not match Microsoft's issuance
            // order.
            oidc_membership_renewal::raise_observation_for_subject(
                tx,
                &request.external_subject,
                request.issued_at,
                &callback_now,
            )
            .await?;
            return Ok(OidcLoginWrite::Commit(OidcCompletionOutcome::Superseded));
        }
        let evidence_at = if self.microsoft_directory {
            callback_now.clone()
        } else {
            evidence_at
        };
        let evidence_at_value = DateTime::parse_from_rfc3339(&evidence_at)
            .map_err(|_| input_invalid("OIDC evidence time is invalid"))?
            .with_timezone(&Utc);
        let valid_until = provider
            .external_membership_ttl_seconds
            .filter(|_| !self.microsoft_directory)
            .map(|ttl| normalized_timestamp(evidence_at_value + Duration::seconds(ttl as i64)));
        if valid_until
            .as_ref()
            .is_some_and(|until| until <= &callback_now)
        {
            return Ok(OidcLoginWrite::Commit(OidcCompletionOutcome::Denied {
                reason: "evidence_expired".to_string(),
            }));
        }
        let mut method = oidc_login_method_for_subject(tx, &request.external_subject).await?;
        let existing_directory_account = self.microsoft_directory && method.is_some();
        if let Some(existing) = method.as_ref() {
            let principal = principal_by_id_without_groups(tx, &existing.principal_id).await?;
            if principal.kind != "user" {
                return Ok(OidcLoginWrite::Commit(OidcCompletionOutcome::Denied {
                    reason: "principal_not_interactive".to_string(),
                }));
            }
            if existing.status != "active" || principal.status != "active" {
                return Ok(OidcLoginWrite::Commit(OidcCompletionOutcome::Denied {
                    reason: "login_method_disabled".to_string(),
                }));
            }
        }
        let pending = if method.is_none() {
            microsoft_enrollments::find_match(tx, &provider.tenant_id, request.email.as_deref())
                .await?
        } else {
            None
        };
        if let Some(pending) = pending.as_ref() {
            let principal = principal_by_id_without_groups(tx, &pending.principal_id).await?;
            if principal.kind != "user" {
                return Err(ManagedStoreError::OidcLoginMethodConflict);
            }
            if principal.status != "active" {
                return Ok(OidcLoginWrite::Commit(OidcCompletionOutcome::Denied {
                    reason: "pending_enrollment_owner_disabled".into(),
                }));
            }
            if oidc_login_method_for_principal(tx, &pending.principal_id)
                .await?
                .is_some()
            {
                return Err(ManagedStoreError::OidcLoginMethodConflict);
            }
        }
        let jit_created = method.is_none() && pending.is_none();
        let mut display_name = request.display_name;
        let mut email = request.email;
        let matched = if self.microsoft_directory {
            if existing_directory_account || (jit_created && !request.jit_provisioning) {
                Vec::new()
            } else {
                // The directory result is still missing or unusable. No
                // decision was made on this flow, so discard the staged
                // subject watermark as well as the provisional data.
                let Some(person) = request.directory.as_ref() else {
                    return Ok(OidcLoginWrite::Rollback(OidcCompletionOutcome::Denied {
                        reason: "directory_read_required".into(),
                    }));
                };
                if request.external_subject
                    != format!("entra:v1:{}:{}", provider.tenant_id, person.user.id)
                {
                    return Err(ManagedStoreError::VersionConflict);
                }
                if !person.user.account_enabled {
                    return Ok(OidcLoginWrite::Rollback(OidcCompletionOutcome::Denied {
                        reason: "microsoft_account_disabled".into(),
                    }));
                }
                display_name = Some(person.user.name());
                email = person.user.email();
                match microsoft_directory::matched_directory_groups(tx, person).await {
                    Err(ManagedStoreError::DirectoryMembershipChanged) => {
                        return Ok(OidcLoginWrite::Rollback(OidcCompletionOutcome::Denied {
                            reason: "directory_read_required".into(),
                        }));
                    }
                    result => result?,
                }
            }
        } else {
            match &request.external_group_ids {
                Some(ids) => matched_external_group_bindings(tx, ids).await?,
                None if jit_created => {
                    return Ok(OidcLoginWrite::Commit(OidcCompletionOutcome::Denied {
                        reason: "group_claims_incomplete".into(),
                    }));
                }
                None => Vec::new(),
            }
        };
        if jit_created && (!request.jit_provisioning || matched.is_empty()) {
            return Ok(OidcLoginWrite::Commit(OidcCompletionOutcome::Denied {
                reason: if request.jit_provisioning {
                    "no_mapped_group"
                } else {
                    "jit_disabled"
                }
                .to_string(),
            }));
        }
        let enrollment_id = pending
            .as_ref()
            .map(|pending| pending.enrollment_id.clone());
        let account_username_policy = self.account_username_policy();
        let mut created_account_username = None;
        if method.is_none() {
            let principal_id = if let Some(pending) = pending.as_ref() {
                // Mutual-exclusion triggers require consumption before insertion.
                // The transaction restores the reservation if any later work fails.
                tx.execute(
                    "DELETE FROM pending_microsoft_enrollments WHERE enrollment_id = $1",
                    bind![&pending.enrollment_id],
                )
                .await
                .map_err(sql_unavailable)?;
                pending.principal_id.clone()
            } else {
                tx.execute(
                    "INSERT INTO principals
                     (principal_id, kind, display_name, email, external_subject, status,
                      created_at, updated_at, disabled_at, created_by, role, self_service_enabled, agent_token_issuance)
                     VALUES ($1, 'user', $2, $3, NULL, 'active', $4, $4, NULL, $5, 'user', 1, 'inherit')",
                    bind![
                        request.jit_principal_id,
                        normalized_optional_profile_value(display_name.as_deref()),
                        normalized_optional_profile_value(email.as_deref()),
                        callback_now,
                        request.created_by
                    ],
                ).await
                .map_err(sql_unavailable)?;
                self.initialize_identity_token(tx, &request.jit_principal_id, "user")
                    .await?;
                created_account_username = account_usernames::derive_on_creation(
                    tx,
                    &account_username_policy,
                    &request.jit_principal_id,
                    "user",
                    &request.created_by,
                )
                .await?;
                request.jit_principal_id.clone()
            };
            method = Some(
                insert_microsoft_login_method_tx(
                    tx,
                    &principal_id,
                    &request.external_subject,
                    &normalized_timestamp(request.method_created_at),
                    &request.created_by,
                )
                .await?,
            );
        }
        let method = method.expect("OIDC method resolved or created");
        let window = OidcEvidenceWindow {
            observed_at: &callback_now,
            evidence_at: &evidence_at,
            valid_until: valid_until.as_deref(),
        };
        let directory_update = if self.microsoft_directory && !existing_directory_account {
            Some(
                self.apply_directory_person_tx(
                    tx,
                    &method,
                    request
                        .directory
                        .as_ref()
                        .expect("new identity has a directory read"),
                    &matched,
                    &window,
                    &request.created_by,
                )
                .await?,
            )
        } else {
            None
        };
        let email_updated = if let Some(update) = &directory_update {
            update.email_updated
        } else {
            !self.microsoft_directory
                && !jit_created
                && microsoft_enrollments::refresh_email(
                    tx,
                    &method.principal_id,
                    email.as_deref(),
                    &callback_now,
                )
                .await?
        };
        let display_name_updated = if let Some(update) = &directory_update {
            update.display_name_updated
        } else {
            !self.microsoft_directory
                && !jit_created
                && microsoft_enrollments::refresh_display_name(
                    tx,
                    &method.principal_id,
                    display_name.as_deref(),
                    &callback_now,
                )
                .await?
        };
        let account_username_change = if let Some(update) = directory_update {
            update.account_username
        } else if email_updated {
            account_usernames::sync_after_email_change(
                tx,
                &account_username_policy,
                &method.principal_id,
                "oidc-microsoft",
            )
            .await?
        } else {
            None
        };
        let derived_account_username =
            created_account_username.or(account_usernames::derive_on_sign_in(
                tx,
                &account_username_policy,
                &method.principal_id,
            )
            .await?);
        let auto_enrolled_group_ids = microsoft_enrollments::enroll_initial_groups(
            self.microsoft_directory,
            tx,
            &method.principal_id,
            &callback_now,
            &request.created_by,
        )
        .await?;
        // Flow order breaks ties in Microsoft's raw iat only when sign-in
        // is the sole writer. An older token never replaces newer evidence.
        let (observation, has_renewal) =
            oidc_membership_renewal::observation_iat(tx, &method.login_method_id).await?;
        let membership_evidence = match observation {
            _ if self.microsoft_directory => OidcMembershipEvidence::Directory,
            Some(observed)
                if request.issued_at < observed
                    || (has_renewal && request.issued_at == observed) =>
            {
                OidcMembershipEvidence::KeptNewer
            }
            _ if request.external_group_ids.is_none() => OidcMembershipEvidence::GroupsNotReceived,
            _ => OidcMembershipEvidence::Replaced,
        };
        if !self.microsoft_directory && membership_evidence != OidcMembershipEvidence::KeptNewer {
            replace_oidc_membership_evidence_tx(
                tx,
                &method.login_method_id,
                &matched,
                membership_evidence,
                &window,
            )
            .await?;
        }
        // Every sign-in with renewal replaces the token version, fencing
        // any earlier attempt even when we keep the same refresh token.
        if let Some(sign_in) = request.membership_renewal.as_ref().filter(|_| {
            !self.microsoft_directory && provider.external_membership_ttl_seconds.is_some()
        }) {
            oidc_membership_renewal::record_sign_in(
                tx,
                &method,
                &provider,
                sign_in,
                request.external_group_ids.is_none(),
                observation
                    .unwrap_or(request.issued_at)
                    .max(request.issued_at),
                &callback_now,
            )
            .await?;
        }
        oidc_membership_renewal::raise_observation(
            tx,
            &method.login_method_id,
            request.issued_at,
            &callback_now,
        )
        .await?;
        let session_request = BrowserSessionIssueRequest {
            principal_id: method.principal_id.clone(),
            login_method: "oidc".to_string(),
            login_method_id: Some(method.login_method_id.clone()),
            ttl_seconds: request.session_ttl_seconds,
            password_change_required: false,
            created_by: request.created_by,
        };
        validate_browser_session_issue_request(&session_request).await?;
        let session = issue_browser_session_tx(tx, hasher, &session_request, &callback_now).await?;
        let membership = effective_membership_at_conn(
            self.microsoft_directory,
            tx,
            &method.principal_id,
            &callback_now,
        )
        .await?;
        let mut principal = principal_by_id_without_groups(tx, &method.principal_id).await?;
        principal.groups = membership.groups.clone();
        let result = OidcCompleteLoginResult {
            principal,
            login_method: method,
            session,
            membership,
            auto_enrolled_group_ids,
            enrollment_id,
            display_name_updated,
            email_updated,
            account_username_change,
            membership_evidence,
            derived_account_username,
        };
        Ok(OidcLoginWrite::Commit(OidcCompletionOutcome::Succeeded {
            result: Box::new(result),
            jit_created,
        }))
    }

    /// Enroll or replace a disabled local method. Never resets an active method.
    /// The admin HTTP boundary also requires explicit separate-sign-in consent.
    pub async fn enable_local_password(
        &self,
        hasher: &LocalPasswordHasher,
        request: LocalPasswordWriteRequest,
    ) -> Result<EnabledLocalPassword, ManagedStoreError> {
        validate_local_password_write(&request)?;
        let work = Arc::new(self.try_acquire_admin_password_work()?);
        let password_hash = hasher.hash_in_worker(&request.password, &work).await?;
        let tx = self.begin(Class::Exclusive).await?;
        let result = async {
            require_interactive_principal(
                &principal_by_id_without_groups(&tx, &request.principal_id).await?,
            )?;
            let existing = local_password_login_method(&tx, &request.principal_id).await?;
            if existing
                .as_ref()
                .is_some_and(|method| method.status == "active")
            {
                return Err(ManagedStoreError::LocalPasswordAlreadyEnabled);
            }
            let previous_status = if existing.is_some() {
                SignInMethodStatus::Disabled
            } else {
                SignInMethodStatus::Absent
            };
            let method =
                write_local_password_tx(&tx, &request, &password_hash, existing.as_ref()).await?;
            Ok(EnabledLocalPassword {
                method,
                previous_status,
            })
        }
        .await;
        tx.finish(result).await
    }

    /// Replace only an active credential; cannot enroll or re-enable.
    pub async fn reset_local_password(
        &self,
        hasher: &LocalPasswordHasher,
        request: LocalPasswordWriteRequest,
    ) -> Result<LoginMethodRecord, ManagedStoreError> {
        validate_local_password_write(&request)?;
        let work = Arc::new(self.try_acquire_admin_password_work()?);
        let password_hash = hasher.hash_in_worker(&request.password, &work).await?;
        let tx = self.begin(Class::Exclusive).await?;
        let result = async {
            require_interactive_principal(
                &principal_by_id_without_groups(&tx, &request.principal_id).await?,
            )?;
            let existing = local_password_login_method(&tx, &request.principal_id)
                .await?
                .filter(|method| method.status == "active")
                .ok_or(ManagedStoreError::LocalPasswordNotEnabled)?;
            let method =
                write_local_password_tx(&tx, &request, &password_hash, Some(&existing)).await?;
            Ok(method)
        }
        .await;
        tx.finish(result).await
    }

    /// After hashing outside the store lock, credential recheck, mutation and
    /// any replacement local session share one write transaction. A concurrent
    /// reset/disable cannot resurrect stale authority.
    /// An OIDC caller keeps its original session and authentication provenance.
    pub async fn change_local_password(
        &self,
        password_hasher: &LocalPasswordHasher,
        token_hasher: &BrokerTokenHasher,
        request: LocalPasswordChangeRequest,
        issuance_authority: Option<&AgentTokenIssuanceEnvironment>,
    ) -> Result<ChangedLocalPassword, ManagedStoreError> {
        let verify = &request.verification;
        validate_local_password_verify_request(verify)?;
        let write = LocalPasswordWriteRequest {
            principal_id: verify.principal_id.clone(),
            password: request.new_password,
            min_password_length: request.min_password_length,
            password_change_required: false,
            actor: verify.principal_id.clone(),
        };
        validate_local_password_write(&write)?;
        // Hashing the replacement does not depend on store state. Keep it out
        // of the exclusive transaction and off the async executor.
        let work = Arc::new(self.try_acquire_work()?);
        let password_hash = password_hasher
            .hash_in_worker(&write.password, &work)
            .await?;
        let candidate = self
            .verify_local_password_outside_store(password_hasher, verify, &work)
            .await?;
        let (tx, mut verified) = self
            .lock_verified_local_password(verify, candidate.as_ref())
            .await?;
        let result = async {
            // Capture all fallible access-policy response data before changing the
            // password or revoking sessions. A projection failure must not hide a
            // committed password change or strand its replacement session.
            let agent_token_issuance_policy = if let Some(authority) = issuance_authority {
                Some(
                    agent_token_issuance::policy_at_conn(
                        self.microsoft_directory,
                        &tx,
                        &principal_by_id_without_groups(&tx, &verified.principal_id).await?,
                        authority,
                        &normalized_now_string(),
                    )
                    .await?,
                )
            } else {
                None
            };
            let existing = local_password_login_method(&tx, &verified.principal_id)
                .await?
                .ok_or(ManagedStoreError::LocalLoginFailed)?;
            let method =
                write_local_password_tx(&tx, &write, &password_hash, Some(&existing)).await?;
            let replacement_session = if request.replace_local_session {
                Some(
                    issue_browser_session_tx(
                        &tx,
                        token_hasher,
                        &BrowserSessionIssueRequest {
                            principal_id: verified.principal_id.clone(),
                            login_method: "local_password".to_string(),
                            login_method_id: Some(method.login_method_id),
                            ttl_seconds: request.session_ttl_seconds,
                            password_change_required: false,
                            created_by: verified.principal_id.clone(),
                        },
                        &normalized_now_string(),
                    )
                    .await?,
                )
            } else {
                None
            };
            verified.password_change_required = false;
            Ok(ChangedLocalPassword {
                verified,
                replacement_session,
                agent_token_issuance_policy,
            })
        }
        .await;
        tx.finish(result).await
    }

    pub async fn disable_local_password(
        &self,
        principal_id: &str,
        actor: &str,
    ) -> Result<LoginMethodRecord, ManagedStoreError> {
        validate_principal_id(principal_id)?;
        validate_actor(actor)?;
        let principal = self.principal(principal_id).await?;
        require_interactive_principal(&principal)?;
        let now = normalized_now_string();
        let tx = self.begin(Class::Exclusive).await?;
        let result = async {
            if principal_is_active_admin(&tx, principal_id).await?
                && active_admin_principal_count(&tx).await? <= 1
            {
                return Err(input_invalid(
                    "last active admin local password cannot be disabled",
                ));
            }
            let login_method_id: Option<String> = tx
                .fetch_optional(
                    "SELECT login_method_id
                 FROM principal_login_methods
                 WHERE principal_id = $1 AND method = 'local_password'",
                    bind![principal_id],
                    |row| row.get(0),
                )
                .await
                .map_err(sql_unavailable)?;
            let Some(login_method_id) = login_method_id else {
                return Err(input_invalid(
                    "local password login method is not configured",
                ));
            };
            tx.execute(
                "UPDATE principal_login_methods
             SET status = 'disabled',
                 updated_at = $3,
                 updated_by = $2
             WHERE principal_id = $1 AND method = 'local_password'",
                bind![principal_id, actor, now],
            )
            .await
            .map_err(sql_unavailable)?;
            local_password_failures::clear_principal(&tx, principal_id).await?;
            revoke_browser_sessions_tx(&tx, principal_id, Some("local_password"), actor, &now)
                .await?;
            let record = login_method_by_id(&tx, &login_method_id).await?;
            Ok(record)
        }
        .await;
        tx.finish(result).await
    }

    pub async fn unlock_local_password(
        &self,
        principal_id: &str,
        actor: &str,
    ) -> Result<LoginMethodRecord, ManagedStoreError> {
        validate_principal_id(principal_id)?;
        validate_actor(actor)?;
        let principal = self.principal(principal_id).await?;
        require_interactive_principal(&principal)?;
        let now = normalized_now_string();
        let tx = self.begin(Class::Exclusive).await?;
        let result = async {
            let login_method_id: Option<String> = tx
                .fetch_optional(
                    "SELECT login_method_id
                 FROM principal_login_methods
                 WHERE principal_id = $1 AND method = 'local_password'",
                    bind![principal_id],
                    |row| row.get(0),
                )
                .await
                .map_err(sql_unavailable)?;
            let Some(login_method_id) = login_method_id else {
                return Err(input_invalid(
                    "local password login method is not configured",
                ));
            };
            // Unlock clears the failure state of every source.
            local_password_failures::clear_principal(&tx, principal_id).await?;
            tx.execute(
                "UPDATE principal_login_methods
             SET updated_at = $3,
                 updated_by = $2
             WHERE login_method_id = $1",
                bind![login_method_id, actor, now],
            )
            .await
            .map_err(sql_unavailable)?;
            let record = login_method_by_id(&tx, &login_method_id).await?;
            Ok(record)
        }
        .await;
        tx.finish(result).await
    }

    async fn verify_local_password_outside_store(
        &self,
        hasher: &LocalPasswordHasher,
        request: &LocalPasswordVerifyRequest,
        work: &Arc<tokio::sync::OwnedSemaphorePermit>,
    ) -> Result<Option<LocalPasswordCandidate>, ManagedStoreError> {
        let candidate = {
            let conn = self.begin(Class::Snapshot).await?;
            let result = async {
                require_unlocked_source(&conn, request).await?;
                local_password_candidate(&conn, request).await
            }
            .await;
            conn.finish(result).await?
        };
        let work = Arc::clone(work);
        let hasher = hasher.clone();
        let password = zeroize::Zeroizing::new(request.password.clone());
        tokio::task::spawn_blocking(move || {
            let _work = work;
            let hash = candidate
                .as_ref()
                .map(|c| c.password_hash_phc.as_str())
                .unwrap_or_else(|| dummy_local_password_hash_phc());
            Ok(if hasher.verify_password(&password, hash)? {
                candidate
            } else {
                None
            })
        })
        .await
        .map_err(|_| ManagedStoreError::Unavailable("password verification worker failed".into()))?
    }

    /// Verifies a local password, counting failures per `(principal, source)`.
    ///
    /// A locked source is rejected before any lookup or hashing; a source
    /// without its own failure row is locked while the principal's overflow
    /// row is. Every other failure, including unknown, disabled, or non-user
    /// principals, counts against the submitted principal ID and source (or
    /// the principal's overflow row once it has the maximum number of
    /// per-source rows), so a lockout response does not reveal whether the
    /// principal exists. Success clears only the verifying source's counter.
    pub async fn verify_local_password(
        &self,
        hasher: &LocalPasswordHasher,
        request: LocalPasswordVerifyRequest,
    ) -> Result<VerifiedLocalPassword, ManagedStoreError> {
        validate_local_password_verify_request(&request)?;
        let work = Arc::new(self.try_acquire_work()?);
        let candidate = self
            .verify_local_password_outside_store(hasher, &request, &work)
            .await?;
        let (tx, verified) = self
            .lock_verified_local_password(&request, candidate.as_ref())
            .await?;
        let result =
            local_password_failures::clear_source(&tx, &request.principal_id, &request.source)
                .await
                .map(|()| verified);
        tx.finish(result).await
    }

    // Recheck after hashing. On success, keep the guard through the
    // password change or session issue. On failure, finish this transaction
    // before recording the failed attempt in its own transaction.
    async fn lock_verified_local_password(
        &self,
        request: &LocalPasswordVerifyRequest,
        candidate: Option<&LocalPasswordCandidate>,
    ) -> Result<(Session, VerifiedLocalPassword), ManagedStoreError> {
        let tx = self.begin(Class::Exclusive).await?;
        let checked = async {
            require_unlocked_source(&tx, request).await?;
            recheck_local_password_candidate(self.microsoft_directory, &tx, candidate, request)
                .await
        }
        .await;
        match checked {
            Ok(Some(verified)) => return Ok((tx, verified)),
            Ok(None) => tx.rollback().await?,
            Err(error) => {
                let _ = tx.rollback().await;
                return Err(error);
            }
        }
        let locked = local_password_failures::record_failure(
            self,
            &request.principal_id,
            &request.source,
            request.max_failed_attempts,
            request.lockout_ttl_seconds,
            Utc::now(),
        )
        .await?;
        if locked {
            Err(ManagedStoreError::LocalLoginLocked)
        } else {
            Err(ManagedStoreError::LocalLoginFailed)
        }
    }

    /// Hash outside the transaction, then recheck the credential and issue
    /// its session in one guarded transaction. Reset/disable invalidates an
    /// in-progress verification; a later reset revokes the issued session.
    pub async fn authenticate_local_password_session(
        &self,
        password_hasher: &LocalPasswordHasher,
        token_hasher: &BrokerTokenHasher,
        request: LocalPasswordVerifyRequest,
        session_ttl_seconds: u64,
        issuance_authority: Option<&AgentTokenIssuanceEnvironment>,
    ) -> Result<AuthenticatedLocalPassword, ManagedStoreError> {
        let attempt = self
            .verify_local_password_attempt(password_hasher, request)
            .await?;
        self.complete_local_password_session(
            token_hasher,
            attempt,
            session_ttl_seconds,
            issuance_authority,
        )
        .await
    }

    /// The first half of a local sign-in: hashes the submitted password
    /// outside any transaction. Nothing is written
    /// and nothing is decided: `complete_local_password_session` rechecks the
    /// method, counts a failure or issues the session.
    pub async fn verify_local_password_attempt(
        &self,
        password_hasher: &LocalPasswordHasher,
        request: LocalPasswordVerifyRequest,
    ) -> Result<LocalPasswordAttempt, ManagedStoreError> {
        validate_local_password_verify_request(&request)?;
        let work = Arc::new(self.try_acquire_work()?);
        let candidate = self
            .verify_local_password_outside_store(password_hasher, &request, &work)
            .await?;
        Ok(LocalPasswordAttempt {
            request,
            candidate,
            _work: work,
        })
    }

    /// The second half of a local sign-in, in one transaction: the lockout
    /// check, the recheck of the verified method, failure accounting, the
    /// session and the first sign-in's username derivation. A caller that
    /// serves reloadable configuration runs it under its reload fence, so the
    /// derivation uses the username settings of the current generation.
    pub async fn complete_local_password_session(
        &self,
        token_hasher: &BrokerTokenHasher,
        attempt: LocalPasswordAttempt,
        session_ttl_seconds: u64,
        issuance_authority: Option<&AgentTokenIssuanceEnvironment>,
    ) -> Result<AuthenticatedLocalPassword, ManagedStoreError> {
        let LocalPasswordAttempt {
            request,
            candidate,
            _work,
        } = attempt;
        let (tx, verified) = self
            .lock_verified_local_password(&request, candidate.as_ref())
            .await?;
        let result = async {
            // Authentication failure accounting stays independent of policy
            // projection. On success, resolve policy before clearing counters or
            // inserting the session so projection errors cannot orphan a session.
            let agent_token_issuance_policy = if let Some(authority) = issuance_authority {
                Some(
                    agent_token_issuance::policy_at_conn(
                        self.microsoft_directory,
                        &tx,
                        &principal_by_id_without_groups(&tx, &verified.principal_id).await?,
                        authority,
                        &normalized_now_string(),
                    )
                    .await?,
                )
            } else {
                None
            };
            local_password_failures::clear_source(&tx, &request.principal_id, &request.source)
                .await?;
            let session = issue_browser_session_tx(
                &tx,
                token_hasher,
                &BrowserSessionIssueRequest {
                    principal_id: verified.principal_id.clone(),
                    login_method: "local_password".into(),
                    login_method_id: Some(verified.login_method_id.clone()),
                    ttl_seconds: session_ttl_seconds,
                    password_change_required: verified.password_change_required,
                    created_by: verified.principal_id.clone(),
                },
                &normalized_now_string(),
            )
            .await?;
            // A sign-in names a person who follows their email and holds none.
            let derived_account_username = account_usernames::derive_on_sign_in(
                &tx,
                &self.account_username_policy(),
                &verified.principal_id,
            )
            .await?;
            Ok(AuthenticatedLocalPassword {
                verified,
                session,
                agent_token_issuance_policy,
                derived_account_username,
            })
        }
        .await;
        tx.finish(result).await
    }

    pub async fn issue_browser_session(
        &self,
        hasher: &BrokerTokenHasher,
        request: BrowserSessionIssueRequest,
    ) -> Result<IssuedBrowserSession, ManagedStoreError> {
        validate_browser_session_issue_request(&request).await?;
        let now = normalized_now_string();
        let tx = self.begin(Class::Exclusive).await?;
        let result = issue_browser_session_tx(&tx, hasher, &request, &now).await;
        tx.finish(result).await
    }

    pub async fn resolve_browser_session(
        &self,
        hasher: &BrokerTokenHasher,
        raw_token: &str,
    ) -> Result<BrowserSessionIdentity, ManagedStoreError> {
        self.record_live_browser_session_lookup();
        let token_hash = hasher.lookup_hash(raw_token)?;
        // Keep the usage update provisional until the browser session and
        // its login method pass the same guarded check. An ordinary bearer
        // presented as a cookie must not acquire a last-used timestamp.
        let (tx, locked) = self
            .begin_usage(UsageLookup::BrokerToken(&token_hash))
            .await?;
        let result = async {
            let identity = self.resolve_locked_token(&tx, locked, &token_hash).await?;
            if identity.token_class != BrokerTokenClass::UserManage {
                return Err(ManagedStoreError::BrokerTokenClassDenied);
            }
            browser_identity(&tx, identity).await
        }
        .await;
        tx.finish(result).await
    }

    pub async fn revoke_browser_session(
        &self,
        token_id: &str,
        actor: &str,
    ) -> Result<BrokerTokenRecord, ManagedStoreError> {
        validate_uuid_id(token_id, "tokenId")?;
        validate_actor(actor)?;
        let now = normalized_now_string();
        let conn = self.begin(Class::Exclusive).await?;
        let result = async {
            let exists: Option<String> = conn
                .fetch_optional(
                    "SELECT token_id FROM browser_sessions WHERE token_id = $1",
                    bind![token_id],
                    |row| row.get(0),
                )
                .await
                .map_err(sql_unavailable)?;
            if exists.is_none() {
                return Err(ManagedStoreError::BrokerTokenNotFound);
            }
            conn.execute(
                "UPDATE broker_tokens
             SET revoked_at = COALESCE(revoked_at, $2), revoked_by = COALESCE(revoked_by, $3)
             WHERE token_id = $1",
                bind![token_id, now, actor],
            )
            .await
            .map_err(sql_unavailable)?;
            broker_token_by_id(&conn, token_id).await
        }
        .await;
        conn.finish(result).await
    }

    pub async fn issue_self_agent_token(
        &self,
        hasher: &BrokerTokenHasher,
        request: SelfAgentTokenIssueRequest,
        authority: &AgentTokenIssuanceEnvironment,
    ) -> Result<IssuedBrokerToken, ManagedStoreError> {
        self.issue_self_agent_token_with_catalog(hasher, request, authority, None)
            .await
    }

    pub async fn issue_self_agent_token_with_catalog(
        &self,
        hasher: &BrokerTokenHasher,
        request: SelfAgentTokenIssueRequest,
        authority: &AgentTokenIssuanceEnvironment,
        catalog: Option<&ManagedResourceCatalog>,
    ) -> Result<IssuedBrokerToken, ManagedStoreError> {
        validate_self_agent_token_issue_request(&request)?;
        self.issue_broker_token_inner(
            hasher,
            BrokerTokenIssueRequest {
                principal_id: request.principal_id,
                name: request.name,
                token_class: BrokerTokenClass::AgentInvoke,
                scopes: request.scopes,
                expires_at: request.expires_at,
                created_by: request.created_by,
            },
            Some(authority),
            catalog,
        )
        .await
    }

    pub async fn issue_broker_token_with_catalog(
        &self,
        hasher: &BrokerTokenHasher,
        request: BrokerTokenIssueRequest,
        catalog: Option<&ManagedResourceCatalog>,
    ) -> Result<IssuedBrokerToken, ManagedStoreError> {
        self.issue_broker_token_inner(hasher, request, None, catalog)
            .await
    }

    pub async fn list_self_agent_tokens(
        &self,
        principal_id: &str,
        include_revoked: bool,
        include_expired: bool,
    ) -> Result<Vec<BrokerTokenRecord>, ManagedStoreError> {
        validate_principal_id(principal_id)?;
        let conn = self.begin(Class::Snapshot).await?;
        let result = async {
            let statement =
                "SELECT token_id, token_hash, principal_id, name, token_class, scopes_json,
                        created_at, expires_at, revoked_at, revoked_by, paused_at, paused_by,
                        last_used_at, created_by
                 FROM broker_tokens
                 WHERE principal_id = $1
                   AND token_class = 'agent_invoke'
                   AND application_access_id IS NULL
                   AND ($2=1 OR revoked_at IS NULL)
                 ORDER BY created_at DESC, token_id";
            let rows = conn
                .fetch(
                    statement,
                    bind![principal_id, include_revoked],
                    broker_token_from_row,
                )
                .await
                .map_err(sql_unavailable)?;
            let mut tokens = collect_rows(rows)?;
            if !include_expired {
                let now = Utc::now();
                tokens.retain(|token| !expired_at(token.expires_at.as_deref(), now));
            }
            Ok(tokens)
        }
        .await;
        conn.finish(result).await
    }

    pub async fn self_agent_token(
        &self,
        principal_id: &str,
        token_id: &str,
    ) -> Result<BrokerTokenRecord, ManagedStoreError> {
        validate_principal_id(principal_id)?;
        validate_uuid_id(token_id, "tokenId")?;
        let conn = self.begin(Class::Snapshot).await?;
        let result = async {
            broker_token_by_id_principal_class(
                &conn,
                token_id,
                principal_id,
                BrokerTokenClass::AgentInvoke,
            )
            .await
        }
        .await;
        conn.finish(result).await
    }

    pub async fn revoke_self_agent_token(
        &self,
        principal_id: &str,
        token_id: &str,
        actor: &str,
    ) -> Result<BrokerTokenRecord, ManagedStoreError> {
        validate_principal_id(principal_id)?;
        validate_uuid_id(token_id, "tokenId")?;
        validate_actor(actor)?;
        let now = now_string();
        let conn = self.begin(Class::Exclusive).await?;
        let result = async {
            let changed = conn
                .execute(
                    "UPDATE broker_tokens
                 SET revoked_at = COALESCE(revoked_at, $3), revoked_by = COALESCE(revoked_by, $4)
                 WHERE token_id = $1
                   AND principal_id = $2
                   AND token_class = 'agent_invoke'",
                    bind![token_id, principal_id, now, actor],
                )
                .await
                .map_err(sql_unavailable)?;
            if changed == 0 {
                return Err(ManagedStoreError::BrokerTokenNotFound);
            }
            broker_token_by_id_principal_class(
                &conn,
                token_id,
                principal_id,
                BrokerTokenClass::AgentInvoke,
            )
            .await
        }
        .await;
        conn.finish(result).await
    }

    pub async fn pause_principal_agent_token(
        &self,
        principal_id: &str,
        token_id: &str,
        actor: &str,
        purpose: AgentTokenManagementPurpose,
    ) -> Result<BrokerTokenRecord, ManagedStoreError> {
        validate_principal_id(principal_id)?;
        self.transition_agent_token_pause(
            token_id,
            Some(principal_id),
            actor,
            TokenPauseTransition::Pause,
            None,
            purpose,
        )
        .await
    }

    pub async fn resume_principal_agent_token(
        &self,
        principal_id: &str,
        token_id: &str,
        actor: &str,
        purpose: AgentTokenManagementPurpose,
    ) -> Result<BrokerTokenRecord, ManagedStoreError> {
        self.resume_principal_agent_token_with_catalog(principal_id, token_id, actor, None, purpose)
            .await
    }

    pub async fn resume_broker_token_with_catalog(
        &self,
        token_id: &str,
        actor: &str,
        catalog: Option<&ManagedResourceCatalog>,
    ) -> Result<BrokerTokenRecord, ManagedStoreError> {
        self.transition_agent_token_pause(
            token_id,
            None,
            actor,
            TokenPauseTransition::Resume,
            catalog,
            AgentTokenManagementPurpose::Administrative,
        )
        .await
    }

    pub async fn resume_principal_agent_token_with_catalog(
        &self,
        principal_id: &str,
        token_id: &str,
        actor: &str,
        catalog: Option<&ManagedResourceCatalog>,
        purpose: AgentTokenManagementPurpose,
    ) -> Result<BrokerTokenRecord, ManagedStoreError> {
        validate_principal_id(principal_id)?;
        self.transition_agent_token_pause(
            token_id,
            Some(principal_id),
            actor,
            TokenPauseTransition::Resume,
            catalog,
            purpose,
        )
        .await
    }

    async fn transition_agent_token_pause(
        &self,
        token_id: &str,
        principal_id: Option<&str>,
        actor: &str,
        transition: TokenPauseTransition,
        catalog: Option<&ManagedResourceCatalog>,
        purpose: AgentTokenManagementPurpose,
    ) -> Result<BrokerTokenRecord, ManagedStoreError> {
        validate_uuid_id(token_id, "tokenId")?;
        validate_actor(actor)?;
        let now = normalized_now_string();
        let tx = self
            .begin(Class::Exclusive)
            .await?
            .changing(request_snapshot::Change::Token(token_id.to_owned()));
        let result = async {
            if purpose == AgentTokenManagementPurpose::Personal {
                let record = broker_token_by_id(&tx, token_id).await?;
                ensure_agent_token_transition_scope(&record, principal_id)?;
                require_self_service(&tx, &record.principal_id).await?;
            }
            let record = transition_agent_token_pause_tx(
                &tx,
                token_id,
                principal_id,
                actor,
                &now,
                transition,
                catalog,
            )
            .await?;
            Ok(record)
        }
        .await;
        tx.finish(result).await
    }

    pub async fn grant_right(
        &self,
        request: RightGrantRequest,
    ) -> Result<RightRecord, ManagedStoreError> {
        validate_right_grant_request(&request)?;
        self.active_principal(&request.principal_id).await?;
        if request.resource_scope_json.is_some() {
            return Err(input_invalid("resource_scope_json is reserved in V1"));
        }
        let right_id = Uuid::new_v4().to_string();
        let expires_at = normalize_optional_timestamp(request.expires_at.as_deref(), "expiresAt")?;
        let conn = self.begin(Class::Exclusive).await?;
        let result = async {
            conn.execute(
                "INSERT INTO rights
             (right_id, principal_id, right_name, service, credential_name, resource_scope_json,
              created_by, created_at, expires_at, revoked_at, revoked_by, reason)
             VALUES ($1, $2, $3, $4, $5, NULL, $6, $7, $8, NULL, NULL, $9)",
                bind![
                    right_id,
                    request.principal_id,
                    request.right,
                    request.service,
                    request.credential_name,
                    request.created_by,
                    now_string(),
                    expires_at,
                    request.reason
                ],
            )
            .await
            .map_err(sql_unavailable)?;
            right_by_id(&conn, &right_id).await
        }
        .await;
        conn.finish(result).await
    }

    pub async fn revoke_right(
        &self,
        right_id: &str,
        actor: &str,
    ) -> Result<RightRecord, ManagedStoreError> {
        validate_uuid_id(right_id, "rightId")?;
        validate_actor(actor)?;
        let now = now_string();
        let conn = self.begin(Class::Exclusive).await?;
        let result = async {
            let changed = conn
                .execute(
                    "UPDATE rights
                 SET revoked_at = COALESCE(revoked_at, $2), revoked_by = COALESCE(revoked_by, $3)
                 WHERE right_id = $1",
                    bind![right_id, now, actor],
                )
                .await
                .map_err(sql_unavailable)?;
            if changed == 0 {
                return Err(ManagedStoreError::RightMissing);
            }
            right_by_id(&conn, right_id).await
        }
        .await;
        conn.finish(result).await
    }

    pub async fn list_rights(
        &self,
        principal_id: Option<&str>,
    ) -> Result<Vec<RightRecord>, ManagedStoreError> {
        if let Some(principal_id) = principal_id {
            validate_principal_id(principal_id)?;
        }
        let conn = self.begin(Class::Snapshot).await?;
        let result = async {
            if let Some(principal_id) = principal_id {
                let statement =
                    "SELECT right_id, principal_id, right_name, service, credential_name,
                            resource_scope_json, created_by, created_at, expires_at, revoked_at,
                            revoked_by, reason
                     FROM rights
                     WHERE principal_id = $1
                     ORDER BY created_at DESC, right_id";
                let rows = conn
                    .fetch(statement, bind![principal_id], right_from_row)
                    .await
                    .map_err(sql_unavailable)?;
                return collect_rows(rows);
            }
            let statement = "SELECT right_id, principal_id, right_name, service, credential_name,
                        resource_scope_json, created_by, created_at, expires_at, revoked_at,
                        revoked_by, reason
                 FROM rights
                 ORDER BY created_at DESC, right_id";
            let rows = conn
                .fetch(statement, bind![], right_from_row)
                .await
                .map_err(sql_unavailable)?;
            collect_rows(rows)
        }
        .await;
        conn.finish(result).await
    }

    pub async fn has_credential_right(
        &self,
        principal_id: &str,
        right: &str,
        service: &str,
        credential_name: &str,
    ) -> Result<bool, ManagedStoreError> {
        validate_principal_id(principal_id)?;
        validate_right_name(right)?;
        validate_service_and_name(service, credential_name)?;
        let conn = self.begin(Class::Snapshot).await?;
        let result = async {
            let expirations = conn
                .fetch(
                    "SELECT expires_at FROM rights
                   WHERE principal_id=$1 AND right_name=$2
                     AND (service IS NULL OR service=$3)
                     AND (credential_name IS NULL OR credential_name=$4)
                     AND resource_scope_json IS NULL AND revoked_at IS NULL",
                    bind![principal_id, right, service, credential_name],
                    |row| row.get::<Option<String>>(0),
                )
                .await?;
            let now = Utc::now();
            for expiration in expirations {
                if !expired_at(expiration?.as_deref(), now) {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        .await;
        conn.finish(result).await
    }

    pub async fn require_credential_right(
        &self,
        principal_id: &str,
        right: &str,
        service: &str,
        credential_name: &str,
    ) -> Result<(), ManagedStoreError> {
        if self
            .has_credential_right(principal_id, right, service, credential_name)
            .await?
        {
            Ok(())
        } else {
            Err(ManagedStoreError::RightMissing)
        }
    }

    pub async fn upsert_user_credential(
        &self,
        key_ring: &CredentialKeyRing,
        request: CredentialWriteRequest,
        purpose: CredentialManagementPurpose,
    ) -> Result<CredentialMetadata, ManagedStoreError> {
        self.upsert_user_credential_with_contract(key_ring, request, purpose, None)
            .await
    }

    pub async fn upsert_imported_user_credential(
        &self,
        key_ring: &CredentialKeyRing,
        request: CredentialWriteRequest,
        purpose: CredentialManagementPurpose,
        contract: &crate::PreparedImportedCredentialContract,
    ) -> Result<CredentialMetadata, ManagedStoreError> {
        self.upsert_user_credential_with_contract(key_ring, request, purpose, Some(contract))
            .await
    }

    async fn upsert_user_credential_with_contract(
        &self,
        key_ring: &CredentialKeyRing,
        mut request: CredentialWriteRequest,
        purpose: CredentialManagementPurpose,
        contract: Option<&crate::PreparedImportedCredentialContract>,
    ) -> Result<CredentialMetadata, ManagedStoreError> {
        validate_credential_write_request(&request)?;
        validate_credential_metadata(&request.metadata)?;
        if let Some(fields) = request.metadata.as_object_mut()
            && fields.get("expiresAt") == Some(&Value::Null)
        {
            fields.remove("expiresAt");
        }
        validate_credential_secret(&request.credential_kind, &request.secret)?;
        let now = now_string();
        let tx = self.begin(Class::Exclusive).await?;
        let result = async {
            purpose
                .check_active_owner(&tx, &request.owner_principal_id)
                .await?;
            match (
                imported_store::service_record(&tx, &request.service).await?,
                contract,
            ) {
                (Some(record), Some(contract)) => {
                    let requirement = contract.validate(
                        imported_store::revision(&tx).await?,
                        &record,
                        crate::imports::ImportedCredentialPurpose::Execution,
                        true,
                    )?;
                    let kind = requirement.require_kind()?;
                    if request.profile != kind.personal_profile()
                        || request.credential_kind != kind.credential_kind()
                    {
                        return Err(ManagedStoreError::CredentialInvalid(
                            "imported credential profile does not match its contract".into(),
                        ));
                    }
                    requirement.validate_secret(&request.credential_kind, &request.secret)?;
                }
                (None, None) => {}
                _ => return Err(ManagedStoreError::VersionConflict),
            }

            let existing: Option<(String, String, String, String)> = tx
                .fetch_optional(
                    "SELECT credential_id, created_at, secret_backend, secret_ref
                 FROM credentials
                 WHERE owner_kind = 'user'
                   AND owner_principal_id = $1
                   AND service = $2
                   AND name = $3",
                    bind![request.owner_principal_id, request.service, request.name],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .await
                .map_err(sql_unavailable)?;
            let (credential_id, created_at, secret_backend, secret_ref) = match existing {
                Some((credential_id, created_at, secret_backend, secret_ref)) => {
                    if secret_backend != SQLITE_ENCRYPTED_BACKEND {
                        return Err(ManagedStoreError::CredentialInvalid(
                            "credential secret backend is not supported".to_string(),
                        ));
                    }
                    validate_sqlite_secret_ref(&secret_ref)?;
                    (credential_id, created_at, secret_backend, secret_ref)
                }
                None => (
                    Uuid::new_v4().to_string(),
                    now.clone(),
                    SQLITE_ENCRYPTED_BACKEND.to_string(),
                    new_sqlite_secret_ref(),
                ),
            };
            let material_version = Uuid::new_v4().to_string();
            let key_id = key_ring.active_key_id().to_string();
            let aad = CredentialAad {
                credential_id: credential_id.clone(),
                owner_kind: "user".to_string(),
                owner_principal_id: request.owner_principal_id.clone(),
                service: request.service.clone(),
                name: request.name.clone(),
                profile: request.profile.clone(),
                credential_kind: request.credential_kind.clone(),
                secret_backend: secret_backend.clone(),
                secret_ref: secret_ref.clone(),
                material_version: material_version.clone(),
                key_id: key_id.clone(),
            };
            let encrypted = key_ring.encrypt(&request.secret, &aad)?;
            let metadata_json = serde_json::to_string(&request.metadata)
                .map_err(|_| input_invalid("metadata must be JSON serializable"))?;
            tx.execute(
                "INSERT INTO credentials
             (credential_id, owner_principal_id, owner_kind, service, name, profile,
              credential_kind, metadata_json, secret_backend, secret_ref, material_version,
              status, created_at, updated_at, created_by, updated_by, last_used_at,
              last_verified_at, verification_status, last_verification_attempt_at,
              last_verification_error_code)
             VALUES ($1, $2, 'user', $3, $4, $5, $6, $7, $8, $9, $10, 'active',
                     $11, $12, $13, $14, NULL, NULL, 'not_verified', NULL, NULL)
             ON CONFLICT(owner_kind, owner_principal_id, service, name)
             DO UPDATE SET profile = excluded.profile,
                           credential_kind = excluded.credential_kind,
                           metadata_json = excluded.metadata_json,
                           secret_backend = excluded.secret_backend,
                           secret_ref = excluded.secret_ref,
                           material_version = excluded.material_version,
                           status = 'active',
                           updated_at = excluded.updated_at,
                           updated_by = excluded.updated_by,
                           last_verified_at = NULL,
                           verification_status = 'not_verified',
                           last_verification_attempt_at = NULL,
                           last_verification_error_code = NULL",
                bind![
                    credential_id,
                    request.owner_principal_id,
                    request.service,
                    request.name,
                    request.profile,
                    request.credential_kind,
                    metadata_json,
                    secret_backend,
                    secret_ref,
                    material_version,
                    created_at,
                    now,
                    request.actor,
                    request.actor
                ],
            )
            .await
            .map_err(sql_unavailable)?;
            let material_changed = tx
                .execute(
                    "INSERT INTO credential_secret_material
             (secret_ref, credential_id, backend, secret_ciphertext, secret_nonce, key_id,
              created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             ON CONFLICT(secret_ref)
             DO UPDATE SET credential_id = excluded.credential_id,
                           backend = excluded.backend,
                           secret_ciphertext = excluded.secret_ciphertext,
                           secret_nonce = excluded.secret_nonce,
                           key_id = excluded.key_id,
                           updated_at = excluded.updated_at
             WHERE credential_secret_material.credential_id = excluded.credential_id",
                    bind![
                        aad.secret_ref,
                        credential_id,
                        SQLITE_ENCRYPTED_BACKEND,
                        encrypted.ciphertext,
                        encrypted.nonce,
                        encrypted.key_id,
                        created_at,
                        now
                    ],
                )
                .await
                .map_err(sql_unavailable)?;
            if material_changed == 0 {
                return Err(ManagedStoreError::SchemaInvalid(
                    "credential secret material is inconsistent".to_string(),
                ));
            }
            let metadata = credential_metadata_by_tuple(
                &tx,
                &request.owner_principal_id,
                &request.service,
                &request.name,
            )
            .await?;
            Ok(metadata)
        }
        .await;
        tx.finish_material(result).await
    }

    pub async fn credential_by_tuple(
        &self,
        owner_principal_id: &str,
        service: &str,
        name: &str,
    ) -> Result<CredentialMetadata, ManagedStoreError> {
        validate_principal_id(owner_principal_id)?;
        validate_service_and_name(service, name)?;
        let conn = self.begin(Class::Snapshot).await?;
        let result = credential_metadata_by_tuple(&conn, owner_principal_id, service, name).await;
        conn.finish(result).await
    }

    pub async fn credential_by_id(
        &self,
        credential_id: &str,
    ) -> Result<CredentialMetadata, ManagedStoreError> {
        validate_uuid_id(credential_id, "credentialId")?;
        let conn = self.begin(Class::Snapshot).await?;
        let result = credential_metadata_by_id(&conn, credential_id).await;
        conn.finish(result).await
    }

    pub async fn credential_tuple_by_id(
        &self,
        credential_id: &str,
    ) -> Result<(String, String, String), ManagedStoreError> {
        validate_uuid_id(credential_id, "credentialId")?;
        let conn = self.begin(Class::Snapshot).await?;
        let result = async {
            let credential = credential_metadata_by_id(&conn, credential_id).await?;
            Ok((
                credential.owner_principal,
                credential.service,
                credential.name,
            ))
        }
        .await;
        conn.finish(result).await
    }

    pub async fn list_credentials(
        &self,
        owner_principal_id: Option<&str>,
    ) -> Result<Vec<CredentialMetadata>, ManagedStoreError> {
        if let Some(owner_principal_id) = owner_principal_id {
            validate_principal_id(owner_principal_id)?;
        }
        let conn = self.begin(Class::Snapshot).await?;
        let result = async {
            let now = Utc::now();
            if let Some(owner_principal_id) = owner_principal_id {
                let statement =
                    "SELECT credential_id, owner_principal_id, owner_kind, service, name,
                            profile, credential_kind, metadata_json, secret_backend, secret_ref,
                            material_version, status, created_at, updated_at, created_by,
                            updated_by, last_used_at, last_verified_at, verification_status,
                            last_verification_attempt_at, last_verification_error_code
                     FROM credentials
                     WHERE owner_kind = 'user' AND owner_principal_id = $1
                     ORDER BY service, name";
                let rows = conn
                    .fetch(statement, bind![owner_principal_id], |row| {
                        credential_metadata_from_row(row, now)
                    })
                    .await
                    .map_err(sql_unavailable)?;
                return collect_rows(rows);
            }
            let statement = "SELECT credential_id, owner_principal_id, owner_kind, service, name,
                        profile, credential_kind, metadata_json, secret_backend, secret_ref,
                        material_version, status, created_at, updated_at, created_by,
                        updated_by, last_used_at, last_verified_at, verification_status,
                        last_verification_attempt_at, last_verification_error_code
                 FROM credentials
                 ORDER BY owner_principal_id, service, name";
            let rows = conn
                .fetch(statement, bind![], |row| {
                    credential_metadata_from_row(row, now)
                })
                .await
                .map_err(sql_unavailable)?;
            collect_rows(rows)
        }
        .await;
        conn.finish(result).await
    }

    pub async fn list_credentials_readable_by(
        &self,
        principal_id: &str,
    ) -> Result<Vec<CredentialMetadata>, ManagedStoreError> {
        let credentials = self.list_credentials(Some(principal_id)).await?;
        let mut readable = Vec::new();
        for credential in credentials {
            if self
                .has_credential_right(
                    principal_id,
                    "credentials:self:read_metadata",
                    &credential.service,
                    &credential.name,
                )
                .await?
            {
                readable.push(credential);
            }
        }
        Ok(readable)
    }

    pub async fn delete_user_credential(
        &self,
        owner_principal_id: &str,
        service: &str,
        name: &str,
        purpose: CredentialManagementPurpose,
    ) -> Result<CredentialMetadata, ManagedStoreError> {
        validate_principal_id(owner_principal_id)?;
        validate_service_and_name(service, name)?;
        let tx = self.begin(Class::Exclusive).await?;
        let result = async {
            if purpose == CredentialManagementPurpose::Personal {
                require_self_service(&tx, owner_principal_id).await?;
            }
            let metadata =
                credential_metadata_by_tuple(&tx, owner_principal_id, service, name).await?;
            tx.execute(
                "DELETE FROM credentials WHERE credential_id = $1",
                bind![metadata.credential_id],
            )
            .await
            .map_err(sql_unavailable)?;
            Ok(metadata)
        }
        .await;
        tx.finish_material(result).await
    }

    pub async fn delete_user_credential_by_id(
        &self,
        credential_id: &str,
        purpose: CredentialManagementPurpose,
    ) -> Result<CredentialMetadata, ManagedStoreError> {
        validate_uuid_id(credential_id, "credentialId")?;
        let tx = self.begin(Class::Exclusive).await?;
        let result = async {
            let metadata = credential_metadata_by_id(&tx, credential_id).await?;
            if purpose == CredentialManagementPurpose::Personal {
                require_self_service(&tx, &metadata.owner_principal).await?;
            }
            if metadata.owner_kind != "user" {
                return Err(ManagedStoreError::CredentialInvalid(
                    "only user credentials are supported in V1".to_string(),
                ));
            }
            tx.execute(
                "DELETE FROM credentials WHERE credential_id = $1",
                bind![metadata.credential_id],
            )
            .await
            .map_err(sql_unavailable)?;
            Ok(metadata)
        }
        .await;
        tx.finish_material(result).await
    }

    pub async fn resolve_user_credential(
        &self,
        key_ring: &CredentialKeyRing,
        owner_principal_id: &str,
        service: &str,
        name: &str,
        accepted_profiles: &[String],
    ) -> Result<ExecutionCredential, ManagedStoreError> {
        self.resolve_user_credential_with_imported_contract(
            key_ring,
            owner_principal_id,
            service,
            name,
            accepted_profiles,
            None,
        )
        .await
    }

    pub async fn resolve_user_credential_with_imported_contract(
        &self,
        key_ring: &CredentialKeyRing,
        owner_principal_id: &str,
        service: &str,
        name: &str,
        accepted_profiles: &[String],
        requirement: Option<&crate::imports::ImportedCredentialRequirement>,
    ) -> Result<ExecutionCredential, ManagedStoreError> {
        self.resolve_user_credential_with_material_fence(
            key_ring,
            owner_principal_id,
            service,
            name,
            accepted_profiles,
            requirement,
        )
        .await
        .map(|(credential, _)| credential)
    }

    /// Capture the selected plaintext and its immutable material identity under
    /// one store lock. Rewrap changes encryption, never this identity.
    pub(crate) async fn resolve_user_credential_with_material_fence(
        &self,
        key_ring: &CredentialKeyRing,
        owner_principal_id: &str,
        service: &str,
        name: &str,
        accepted_profiles: &[String],
        requirement: Option<&crate::imports::ImportedCredentialRequirement>,
    ) -> Result<(ExecutionCredential, CredentialMaterialFence), ManagedStoreError> {
        validate_principal_id(owner_principal_id)?;
        validate_service_and_name(service, name)?;
        validate_profiles(accepted_profiles)?;
        if let Some((credential, fence)) = self.snapshot_credential(
            key_ring,
            accepted_profiles,
            owner_principal_id,
            service,
            name,
            CredentialLookup::Execution(requirement),
        )? {
            self.binding
                .touches
                .credential(&fence.credential_id, &fence.material_version);
            return Ok((credential, fence));
        }
        self.use_personal_credential(
            owner_principal_id,
            service,
            name,
            accepted_profiles,
            |row, imported| {
                if imported != requirement.is_some() {
                    return Err(imported_contract_mismatch());
                }
                execution_credential_from_encrypted_row_with_imported_contract(
                    key_ring,
                    row,
                    accepted_profiles,
                    requirement,
                )
            },
        )
        .await
    }

    async fn use_personal_credential<T>(
        &self,
        owner_principal_id: &str,
        service: &str,
        name: &str,
        accepted_profiles: &[String],
        decrypt: impl FnOnce(&EncryptedCredentialRow, bool) -> Result<T, ManagedStoreError>,
    ) -> Result<(T, CredentialMaterialFence), ManagedStoreError> {
        validate_principal_id(owner_principal_id)?;
        validate_service_and_name(service, name)?;
        validate_profiles(accepted_profiles)?;
        let (conn, locked) = self
            .begin_usage(UsageLookup::PersonalCredential {
                principal: owner_principal_id,
                service,
                name,
            })
            .await?;
        let result = async {
            // Rotation, replacement and imported-contract changes all need
            // the exclusive guard. Only another touch of this tuple can
            // race us under the shared guard. Sample time after its row lock.
            let record = locked.ok_or(ManagedStoreError::CredentialNotFound)?;
            let row = encrypted_credential_from_row(&record)?;
            let previous = record.get::<Option<String>>(15)?;
            let imported = record.get::<bool>(16)?;
            let credential = decrypt(&row, imported)?;
            let term = self.term().id();
            if conn
                .execute(
                    "UPDATE credentials SET last_used_at=$2
                  WHERE credential_id=$1 AND material_version=$3 AND status='active'
                    AND EXISTS (SELECT FROM main.broker_ownership WHERE singleton
                        AND holder_id=$4 AND generation=$5 AND lease_until>clock_timestamp())",
                    bind![
                        row.credential_id,
                        usage_timestamp(previous.as_deref(), Utc::now())?,
                        row.material_version,
                        term.holder_id,
                        term.generation
                    ],
                )
                .await?
                != 1
            {
                conn.recheck().await?;
                return Err(ManagedStoreError::CredentialInvalid(
                    "selected credential material is no longer available".into(),
                ));
            }
            Ok((
                credential,
                CredentialMaterialFence {
                    current: self
                        .binding
                        .proofs
                        .lock()
                        .unwrap()
                        .capture(&row.credential_id, &row.material_version),
                    expires_at: credential_expiration(&row.metadata)?.deadline(),
                    credential_id: row.credential_id,
                    material_version: row.material_version,
                    owner_principal_id: owner_principal_id.to_owned(),
                    service: service.to_owned(),
                    name: name.to_owned(),
                },
            ))
        }
        .await;
        let (credential, fence) = conn.finish(result).await?;
        fence.validate_current()?;
        Ok((credential, fence))
    }

    /// Recheck metadata only; never resolve replacement secret material for an
    /// already admitted request. Missing, disabled, replaced and rotated rows
    /// have the same value-free refusal.
    pub(crate) async fn validate_credential_material_fence(
        &self,
        fence: &CredentialMaterialFence,
    ) -> Result<(), ManagedStoreError> {
        fence.validate_current()?;
        let conn = self.begin(Class::Snapshot).await?;
        let result = async {
            let current: Option<Value> = conn
                .fetch_optional(
                    "SELECT c.metadata_json FROM credentials c
             INNER JOIN credential_secret_material m ON m.secret_ref = c.secret_ref
             WHERE c.owner_kind = 'user' AND c.owner_principal_id = $1
               AND c.service = $2 AND c.name = $3 AND c.credential_id = $4
               AND c.material_version = $5 AND c.status = 'active'",
                    bind![
                        fence.owner_principal_id,
                        fence.service,
                        fence.name,
                        fence.credential_id,
                        fence.material_version
                    ],
                    |row| {
                        let raw: String = row.get(0)?;
                        serde_json::from_str(&raw).map_err(|_| DriverError::failed())
                    },
                )
                .await
                .map_err(sql_unavailable)?;
            let metadata = current.ok_or_else(|| {
                fence.current.store(MATERIAL_RETIRED, Ordering::Release);
                ManagedStoreError::CredentialInvalid(
                    "selected credential material is no longer available".into(),
                )
            })?;
            if credential_expiration(&metadata)?
                .deadline()
                .is_some_and(|expires| expires <= Utc::now())
            {
                return Err(ManagedStoreError::CredentialExpired);
            }
            Ok(())
        }
        .await;
        conn.finish(result).await?;
        fence.validate_current()
    }

    /// Check the same stored material as execution, without recording use or
    /// applying management permissions. Discovery is not a verification attempt.
    pub(crate) async fn check_user_credential_with_imported_contract(
        &self,
        key_ring: &CredentialKeyRing,
        owner_principal_id: &str,
        service: &str,
        name: &str,
        accepted_profiles: &[String],
        requirement: Option<&crate::imports::ImportedCredentialRequirement>,
    ) -> Result<(), ManagedStoreError> {
        validate_principal_id(owner_principal_id)?;
        validate_service_and_name(service, name)?;
        validate_profiles(accepted_profiles)?;
        if self
            .snapshot_credential(
                key_ring,
                accepted_profiles,
                owner_principal_id,
                service,
                name,
                CredentialLookup::Discovery(requirement),
            )?
            .is_some()
        {
            return Ok(());
        }
        let conn = self.begin(Class::Snapshot).await?;
        let result = async {
            if imported_store::contains_service(&conn, service).await? != requirement.is_some() {
                return Err(imported_contract_mismatch());
            }
            let row =
                encrypted_credential_by_tuple(&conn, owner_principal_id, service, name).await?;
            execution_credential_from_encrypted_row_with_imported_contract(
                key_ring,
                &row,
                accepted_profiles,
                requirement,
            )
            .map(drop)
        }
        .await;
        conn.finish(result).await
    }

    /// The caller's personal credential as a command import receives it,
    /// read and checked as [`Self::resolve_user_credential`] reads it for
    /// execution, which it records as a use.
    pub(crate) async fn resolve_user_command_credential(
        &self,
        key_ring: &CredentialKeyRing,
        owner_principal_id: &str,
        service: &str,
        name: &str,
        accepted_profiles: &[String],
    ) -> Result<(crate::imports::CommandCredential, CredentialMaterialFence), ManagedStoreError>
    {
        self.use_personal_credential(
            owner_principal_id,
            service,
            name,
            accepted_profiles,
            |row, _| command_credential_from_encrypted_row(key_ring, row, accepted_profiles),
        )
        .await
    }

    /// The personal credential a verification resolved as `target`, as a
    /// command import's `verify` receives it. A credential replaced or
    /// rotated since then fails `VersionConflict`; nothing records a use.
    pub(crate) async fn resolve_user_command_credential_for_verification(
        &self,
        key_ring: &CredentialKeyRing,
        owner_principal_id: &str,
        service: &str,
        name: &str,
        accepted_profiles: &[String],
        target: &CredentialVerificationTarget,
    ) -> Result<crate::imports::CommandCredential, ManagedStoreError> {
        validate_principal_id(owner_principal_id)?;
        validate_service_and_name(service, name)?;
        validate_profiles(accepted_profiles)?;
        let conn = self.begin(Class::Snapshot).await?;
        let result = async {
            let row =
                encrypted_credential_by_tuple(&conn, owner_principal_id, service, name).await?;
            if row.credential_id != target.credential_id
                || row.material_version != target.material_version
            {
                return Err(ManagedStoreError::VersionConflict);
            }
            command_credential_from_encrypted_row(key_ring, &row, accepted_profiles)
        }
        .await;
        conn.finish(result).await
    }

    pub async fn resolve_user_credential_for_verification(
        &self,
        key_ring: &CredentialKeyRing,
        owner_principal_id: &str,
        service: &str,
        name: &str,
        accepted_profiles: &[String],
        purpose: CredentialManagementPurpose,
    ) -> Result<CredentialVerificationCandidate, ManagedStoreError> {
        self.resolve_user_credential_for_verification_with_imported_contract(
            key_ring,
            owner_principal_id,
            service,
            name,
            accepted_profiles,
            purpose,
            None,
        )
        .await
    }

    // Keep the existing verification tuple together with its imported policy.
    #[allow(clippy::too_many_arguments)]
    pub async fn resolve_user_credential_for_verification_with_imported_contract(
        &self,
        key_ring: &CredentialKeyRing,
        owner_principal_id: &str,
        service: &str,
        name: &str,
        accepted_profiles: &[String],
        purpose: CredentialManagementPurpose,
        requirement: Option<&crate::imports::ImportedCredentialRequirement>,
    ) -> Result<CredentialVerificationCandidate, ManagedStoreError> {
        validate_principal_id(owner_principal_id)?;
        validate_service_and_name(service, name)?;
        validate_profiles(accepted_profiles)?;
        let conn = self.begin(Class::Snapshot).await?;
        let result = async {
            purpose
                .check_active_owner(&conn, owner_principal_id)
                .await?;
            if imported_store::contains_service(&conn, service).await? != requirement.is_some() {
                return Err(imported_contract_mismatch());
            }
            let row =
                encrypted_credential_by_tuple(&conn, owner_principal_id, service, name).await?;
            let credential = execution_credential_from_encrypted_row_with_imported_contract(
                key_ring,
                &row,
                accepted_profiles,
                requirement,
            )?;
            Ok(CredentialVerificationCandidate {
                credential,
                target: CredentialVerificationTarget {
                    credential_id: row.credential_id,
                    material_version: row.material_version,
                },
            })
        }
        .await;
        conn.finish(result).await
    }

    pub async fn verify_user_credential(
        &self,
        key_ring: &CredentialKeyRing,
        owner_principal_id: &str,
        service: &str,
        name: &str,
        accepted_profiles: &[String],
        purpose: CredentialManagementPurpose,
    ) -> Result<CredentialMetadata, ManagedStoreError> {
        let candidate = self
            .resolve_user_credential_for_verification(
                key_ring,
                owner_principal_id,
                service,
                name,
                accepted_profiles,
                purpose,
            )
            .await?;
        self.mark_user_credential_verified_if_current(&candidate.target, "local_verified", purpose)
            .await
    }

    pub async fn mark_user_credential_verified_if_current(
        &self,
        target: &CredentialVerificationTarget,
        verification_status: &str,
        purpose: CredentialManagementPurpose,
    ) -> Result<CredentialMetadata, ManagedStoreError> {
        validate_uuid_id(&target.credential_id, "credentialId")?;
        validate_uuid_id(&target.material_version, "materialVersion")?;
        validate_credential_verification_status(verification_status)?;
        let now = now_string();
        let conn = self.begin(Class::Exclusive).await?;
        let result = async {
            if purpose == CredentialManagementPurpose::Personal {
                let owner = credential_metadata_by_id(&conn, &target.credential_id)
                    .await?
                    .owner_principal;
                require_self_service(&conn, &owner).await?;
            }
            let updated = conn
                .execute(
                    "UPDATE credentials
                 SET last_verified_at = $3,
                     last_verification_attempt_at = $3,
                     verification_status = $4,
                     last_verification_error_code = NULL
                 WHERE credential_id = $1
                   AND material_version = $2
                   AND status = 'active'",
                    bind![
                        &target.credential_id,
                        &target.material_version,
                        now,
                        verification_status
                    ],
                )
                .await
                .map_err(sql_unavailable)?;
            if updated == 0 {
                return Err(ManagedStoreError::VersionConflict);
            }
            let result = credential_metadata_by_id(&conn, &target.credential_id).await?;
            Ok(result)
        }
        .await;
        conn.finish(result).await
    }

    pub async fn mark_user_credential_verification_failed_if_current(
        &self,
        target: &CredentialVerificationTarget,
        error_code: &str,
        purpose: CredentialManagementPurpose,
    ) -> Result<CredentialMetadata, ManagedStoreError> {
        validate_uuid_id(&target.credential_id, "credentialId")?;
        validate_uuid_id(&target.material_version, "materialVersion")?;
        validate_credential_verification_error_code(error_code)?;
        let now = now_string();
        let conn = self.begin(Class::Exclusive).await?;
        let result = async {
            if purpose == CredentialManagementPurpose::Personal {
                let owner = credential_metadata_by_id(&conn, &target.credential_id)
                    .await?
                    .owner_principal;
                require_self_service(&conn, &owner).await?;
            }
            let updated = conn
                .execute(
                    "UPDATE credentials
                 SET last_verification_attempt_at = $3,
                     verification_status = 'verification_failed',
                     last_verification_error_code = $4
                 WHERE credential_id = $1
                   AND material_version = $2
                   AND status = 'active'",
                    bind![
                        &target.credential_id,
                        &target.material_version,
                        now,
                        error_code
                    ],
                )
                .await
                .map_err(sql_unavailable)?;
            if updated == 0 {
                return Err(ManagedStoreError::VersionConflict);
            }
            let result = credential_metadata_by_id(&conn, &target.credential_id).await?;
            Ok(result)
        }
        .await;
        conn.finish(result).await
    }

    pub async fn rewrap_credentials(
        &self,
        key_ring: &CredentialKeyRing,
        from_key: &str,
        to_key: &str,
        actor: &str,
    ) -> Result<RewrapSummary, ManagedStoreError> {
        // All pages belong to the same local admission. A reload or
        // ownership change stops the job before a new page can begin.
        let permit = self.term().admit()?;
        permit
            .scope(Box::pin(async move {
                validate_safe_key_id(from_key)?;
                validate_safe_key_id(to_key)?;
                validate_actor(actor)?;
                if !key_ring.has_key(from_key) {
                    return Err(ManagedStoreError::EncryptionKeyMissing(
                        from_key.to_string(),
                    ));
                }
                if !key_ring.has_key(to_key) {
                    return Err(ManagedStoreError::EncryptionKeyMissing(to_key.to_string()));
                }
                // A rewrap can commit in several steps. Do not let a concurrent
                // integrity sweep publish evidence from an intermediate key set.
                let mut rewrap = self.binding.rewrap.lock().await;
                self.invalidate_integrity();
                *rewrap = true;
                let (mut rewrapped, conflicts) =
                    credential_rewrap::rotate(self, key_ring, from_key, to_key).await?;
                rewrapped += identity_tokens::rewrap(self, key_ring, from_key, to_key).await?;
                rewrapped += oauth::rewrap(self, key_ring, from_key, to_key).await?;
                let (revocations, revocation_conflicts) =
                    oauth_revocation::rewrap(self, key_ring, from_key, to_key).await?;
                rewrapped += revocations;
                rewrapped +=
                    oidc_membership_renewal::rewrap(self, key_ring, from_key, to_key).await?;
                rewrapped += resource_attributes::rewrap(self, key_ring, from_key, to_key).await?;
                rewrapped += imported_store::rewrap(self, key_ring, from_key, to_key).await?;
                *rewrap = false;
                Ok(RewrapSummary {
                    from_key: from_key.to_string(),
                    to_key: to_key.to_string(),
                    rewrapped,
                    conflicts: conflicts + revocation_conflicts,
                })
            }))
            .await
    }
}

async fn check_policy_revision_ready(conn: &Session) -> Result<(), ManagedStoreError> {
    let (row_count, minimum_id, maximum_id): (i64, Option<i64>, Option<i64>) = conn
        .fetch_one(
            "SELECT COUNT(1), MIN(id), MAX(id) FROM policy_revisions",
            bind![],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .await
        .map_err(sql_unavailable)?;
    if row_count != 1 || minimum_id != Some(1) || maximum_id != Some(1) {
        return Err(ManagedStoreError::SchemaInvalid(
            "policy revision singleton row is missing".to_string(),
        ));
    }
    let generation: i64 = conn
        .fetch_one(
            "SELECT generation FROM policy_revisions WHERE id = 1",
            bind![],
            |row| row.get(0),
        )
        .await
        .map_err(sql_unavailable)?;
    if generation < 0 {
        return Err(ManagedStoreError::SchemaInvalid(
            "policy revision generation is invalid".to_string(),
        ));
    }
    Ok(())
}

async fn count_table(conn: &Session, table: &str) -> Result<u64, ManagedStoreError> {
    let sql = format!("SELECT COUNT(1) FROM {table}");
    let count: i64 = conn
        .fetch_one(&sql, bind![], |row| row.get(0))
        .await
        .map_err(sql_unavailable)?;
    Ok(count as u64)
}

async fn active_credential_key_ids(conn: &Session) -> Result<Vec<String>, ManagedStoreError> {
    let statement = "SELECT DISTINCT m.key_id
             FROM credential_secret_material m
             INNER JOIN credentials c ON c.credential_id = m.credential_id
             WHERE c.status = 'active'
             UNION SELECT key_id FROM principal_identity_tokens WHERE key_id IS NOT NULL
             UNION SELECT key_id FROM oauth_slots
             UNION SELECT key_id FROM oauth_revocations WHERE key_id IS NOT NULL
             UNION SELECT COALESCE(r.key_id,p.issued_key_id)
                   FROM oauth_refresh_permits p LEFT JOIN oauth_refresh_results r USING (attempt_id)
             UNION SELECT key_id FROM oidc_membership_renewals WHERE key_id IS NOT NULL
             UNION SELECT key_id FROM resource_secret_material
             UNION SELECT key_id FROM imported_secret_material
             ORDER BY key_id";
    let rows = conn
        .fetch(statement, bind![], |row| row.get::<String>(0))
        .await
        .map_err(sql_unavailable)?;
    collect_rows(rows)
}

async fn check_secret_material_ready(
    conn: &Session,
    key_ring: Option<&CredentialKeyRing>,
) -> Result<(), ManagedStoreError> {
    // Page the joined rows to avoid both a round trip per credential
    // and retaining the entire encrypted store in a single driver result.
    let mut after: Option<String> = None;
    loop {
        let rows = conn
            .records(
                "SELECT c.credential_id,c.owner_principal_id,c.owner_kind,c.service,c.name,
                    c.profile,c.credential_kind,c.metadata_json,c.secret_backend,c.secret_ref,
                    c.material_version,c.status,m.secret_ciphertext,m.secret_nonce,m.key_id,
                    m.credential_id,m.backend
             FROM credentials c LEFT JOIN credential_secret_material m ON m.secret_ref=c.secret_ref
             WHERE c.status='active' AND ($1 IS NULL OR c.credential_id>$1)
             ORDER BY c.credential_id LIMIT 128",
                bind![after],
            )
            .await?;
        let full = rows.len() == 128;
        for record in rows {
            let Some(material_id) = record.get::<Option<String>>(15)? else {
                return Err(ManagedStoreError::SchemaInvalid(
                    "credential secret material is missing".into(),
                ));
            };
            let row = encrypted_credential_from_row(&record).map_err(|_| {
                ManagedStoreError::SchemaInvalid("credential metadata is malformed".into())
            })?;
            if row.credential_id != material_id {
                return Err(ManagedStoreError::SchemaInvalid(
                    "credential secret material does not match credential".into(),
                ));
            }
            if !is_safe_identifier(&row.profile) {
                return Err(ManagedStoreError::SchemaInvalid(
                    "credential profile is malformed".into(),
                ));
            }
            if !matches!(
                row.credential_kind.as_str(),
                "basic_api_token" | "bearer_token"
            ) {
                return Err(ManagedStoreError::SchemaInvalid(
                    "credential kind is unsupported".into(),
                ));
            }
            if row.secret_backend != SQLITE_ENCRYPTED_BACKEND {
                return Err(ManagedStoreError::SchemaInvalid(
                    "credential secret backend is unsupported".into(),
                ));
            }
            if record.get::<String>(16)? != SQLITE_ENCRYPTED_BACKEND {
                return Err(ManagedStoreError::SchemaInvalid(
                    "credential secret material backend is unsupported".into(),
                ));
            }
            validate_sqlite_secret_ref_for_schema(&row.secret_ref)?;
            validate_uuid_for_schema(&row.material_version, "credential material version")?;
            validate_safe_key_id(&row.key_id)?;
            if row.secret_nonce.len() != 12 || row.secret_ciphertext.len() < 16 {
                return Err(ManagedStoreError::SchemaInvalid(
                    "credential secret material is malformed".into(),
                ));
            }
            if let Some(ring) = key_ring {
                // Retained material is checked independently of expiry and
                // the provider's currently configured profile.
                decrypt_execution_credential(ring, &row)?;
            }
            after = Some(row.credential_id);
        }
        if !full {
            break;
        }
    }

    let invalid_material: Option<String> = conn
        .fetch_optional(
            "SELECT m.secret_ref
             FROM credential_secret_material m
             LEFT JOIN credentials c ON c.credential_id = m.credential_id
             WHERE c.credential_id IS NULL
                OR c.secret_ref <> m.secret_ref
                OR m.backend <> 'sqlite_encrypted'
             LIMIT 1",
            bind![],
            |row| row.get(0),
        )
        .await
        .map_err(sql_unavailable)?;
    if invalid_material.is_some() {
        return Err(ManagedStoreError::SchemaInvalid(
            "credential secret material is orphaned or inconsistent".to_string(),
        ));
    }
    Ok(())
}

#[derive(Clone)]
pub struct CredentialKeyRing {
    active_key: String,
    keys: Arc<BTreeMap<String, [u8; 32]>>,
}

impl std::fmt::Debug for CredentialKeyRing {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CredentialKeyRing")
            .field("active_key", &self.active_key)
            .field("key_count", &self.keys.len())
            .finish()
    }
}

impl CredentialKeyRing {
    pub fn load(config: &CredentialEncryptionConfig) -> Result<Self, ManagedStoreError> {
        let mut keys = BTreeMap::new();
        for key in &config.keys {
            let material = load_key_material(key)?;
            if keys.insert(key.id.clone(), material).is_some() {
                return Err(ManagedStoreError::EncryptionKeyInvalid(format!(
                    "duplicate key id {}",
                    key.id
                )));
            }
        }
        if !keys.contains_key(&config.active_key) {
            return Err(ManagedStoreError::EncryptionKeyMissing(
                config.active_key.clone(),
            ));
        }
        Ok(Self {
            active_key: config.active_key.clone(),
            keys: Arc::new(keys),
        })
    }

    pub fn active_key_id(&self) -> &str {
        &self.active_key
    }

    pub fn key_ids(&self) -> Vec<String> {
        self.keys.keys().cloned().collect()
    }

    pub fn has_key(&self, key_id: &str) -> bool {
        self.keys.contains_key(key_id)
    }

    fn encrypt(
        &self,
        secret: &Value,
        aad: &CredentialAad,
    ) -> Result<EncryptedSecret, ManagedStoreError> {
        self.encrypt_with_key(&self.active_key, secret, aad)
    }

    fn encrypt_with_key(
        &self,
        key_id: &str,
        secret: &Value,
        aad: &CredentialAad,
    ) -> Result<EncryptedSecret, ManagedStoreError> {
        let key = self
            .keys
            .get(key_id)
            .ok_or_else(|| ManagedStoreError::EncryptionKeyMissing(key_id.to_string()))?;
        let cipher = Aes256Gcm::new_from_slice(key)
            .map_err(|_| ManagedStoreError::EncryptionKeyInvalid(key_id.to_string()))?;
        let mut nonce = [0_u8; 12];
        OsRng.fill_bytes(&mut nonce);
        let plaintext =
            serde_json::to_vec(secret).map_err(|_| ManagedStoreError::CredentialEncryptFailed)?;
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &plaintext,
                    aad: aad.bytes().as_bytes(),
                },
            )
            .map_err(|_| ManagedStoreError::CredentialEncryptFailed)?;
        Ok(EncryptedSecret {
            key_id: key_id.to_string(),
            nonce: nonce.to_vec(),
            ciphertext,
        })
    }

    fn decrypt(
        &self,
        key_id: &str,
        nonce: &[u8],
        ciphertext: &[u8],
        aad: &CredentialAad,
    ) -> Result<Value, ManagedStoreError> {
        let key = self
            .keys
            .get(key_id)
            .ok_or_else(|| ManagedStoreError::EncryptionKeyMissing(key_id.to_string()))?;
        let cipher = Aes256Gcm::new_from_slice(key)
            .map_err(|_| ManagedStoreError::EncryptionKeyInvalid(key_id.to_string()))?;
        let nonce: [u8; 12] = nonce
            .try_into()
            .map_err(|_| ManagedStoreError::CredentialDecryptFailed)?;
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: ciphertext,
                    aad: aad.bytes().as_bytes(),
                },
            )
            .map_err(|_| ManagedStoreError::CredentialDecryptFailed)?;
        serde_json::from_slice(&plaintext).map_err(|_| ManagedStoreError::CredentialDecryptFailed)
    }
}

fn load_key_material(
    config: &CredentialEncryptionKeyConfig,
) -> Result<[u8; 32], ManagedStoreError> {
    let raw = match config.provider.as_str() {
        "env" => {
            let name = config.env.as_deref().ok_or_else(|| {
                ManagedStoreError::EncryptionKeyInvalid(format!("key {} missing env", config.id))
            })?;
            std::env::var(name).map_err(|_| {
                ManagedStoreError::EncryptionKeyMissing(format!("env key {}", config.id))
            })?
        }
        "file" => {
            let path = config.path.as_deref().ok_or_else(|| {
                ManagedStoreError::EncryptionKeyInvalid(format!("key {} missing path", config.id))
            })?;
            fs::read_to_string(path).map_err(|_| {
                ManagedStoreError::EncryptionKeyMissing(format!("file key {}", config.id))
            })?
        }
        _ => {
            return Err(ManagedStoreError::EncryptionKeyInvalid(format!(
                "key {} has unsupported provider",
                config.id
            )));
        }
    };
    let trimmed = raw.strip_suffix('\n').unwrap_or(&raw);
    let bytes = URL_SAFE_NO_PAD.decode(trimmed).map_err(|_| {
        ManagedStoreError::EncryptionKeyInvalid(format!("key {} is not base64url", config.id))
    })?;
    bytes.try_into().map_err(|_| {
        ManagedStoreError::EncryptionKeyInvalid(format!(
            "key {} must decode to 32 bytes",
            config.id
        ))
    })
}

#[derive(Clone)]
struct EncryptedSecret {
    key_id: String,
    nonce: Vec<u8>,
    ciphertext: Vec<u8>,
}

#[derive(Debug, Clone)]
struct CredentialAad {
    credential_id: String,
    owner_kind: String,
    owner_principal_id: String,
    service: String,
    name: String,
    profile: String,
    credential_kind: String,
    secret_backend: String,
    secret_ref: String,
    material_version: String,
    key_id: String,
}

impl CredentialAad {
    fn bytes(&self) -> String {
        format!(
            "schema_version={};credential_id={};owner_kind={};owner_principal={};service={};name={};credential_profile={};credential_kind={};secret_backend={};secret_ref={};material_version={};key_id={}",
            CREDENTIAL_AAD_SCHEMA_VERSION,
            self.credential_id,
            self.owner_kind,
            self.owner_principal_id,
            self.service,
            self.name,
            self.profile,
            self.credential_kind,
            self.secret_backend,
            self.secret_ref,
            self.material_version,
            self.key_id
        )
    }
}

#[derive(Clone)]
pub struct BrokerTokenHasher {
    key: Arc<[u8; 32]>,
}

impl std::fmt::Debug for BrokerTokenHasher {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("BrokerTokenHasher")
            .field("key", &"<redacted>")
            .finish()
    }
}

impl BrokerTokenHasher {
    fn lookup_hash(&self, raw_token: &str) -> Result<String, ManagedStoreError> {
        // An access key is never a Broker token, whatever the table holds.
        if has_access_key_prefix(raw_token) {
            return Err(ManagedStoreError::BrokerTokenNotFound);
        }
        self.hash(raw_token)
    }

    pub fn load(config: &BrokerTokensConfig) -> Result<Self, ManagedStoreError> {
        Ok(Self {
            key: Arc::new(load_base64url_32_byte_secret(
                "broker_tokens.hash_key_ref",
                &config.hash_key_ref,
                "broker token hash key",
            )?),
        })
    }

    pub fn hash(&self, raw_token: &str) -> Result<String, ManagedStoreError> {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(self.key.as_ref()).map_err(|_| {
            ManagedStoreError::EncryptionKeyInvalid("broker token hash key".to_string())
        })?;
        mac.update(raw_token.as_bytes());
        Ok(URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes()))
    }

    pub fn hmac_base64url(
        &self,
        context: &[u8],
        payload: &[u8],
    ) -> Result<String, ManagedStoreError> {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(self.key.as_ref()).map_err(|_| {
            ManagedStoreError::EncryptionKeyInvalid("broker token hash key".to_string())
        })?;
        mac.update(context);
        mac.update(payload);
        Ok(URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes()))
    }
}

impl agent_access_provider::StableSigningKey for BrokerTokenHasher {
    fn hmac_base64url(
        &self,
        context: &[u8],
        payload: &[u8],
    ) -> Result<String, agent_access_provider::SigningError> {
        BrokerTokenHasher::hmac_base64url(self, context, payload)
            .map_err(|_| agent_access_provider::SigningError)
    }
}

#[derive(Clone)]
pub struct LocalPasswordHasher {
    key: Arc<[u8; 32]>,
    #[cfg(test)]
    verification_hook: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl std::fmt::Debug for LocalPasswordHasher {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LocalPasswordHasher")
            .field("key", &"<redacted>")
            .finish()
    }
}

impl LocalPasswordHasher {
    pub fn load(label: &str, secret_ref: &str) -> Result<Self, ManagedStoreError> {
        Ok(Self {
            #[cfg(test)]
            verification_hook: None,
            key: Arc::new(load_base64url_32_byte_secret(
                label,
                secret_ref,
                "local password pepper",
            )?),
        })
    }

    // A cancelled request can outlive its task on the blocking pool. Keep the
    // permit through both hashing and the caller's transactional recheck.
    async fn hash_in_worker(
        &self,
        password: &str,
        work: &Arc<tokio::sync::OwnedSemaphorePermit>,
    ) -> Result<String, ManagedStoreError> {
        let work = Arc::clone(work);
        let hasher = self.clone();
        let password = zeroize::Zeroizing::new(password.to_owned());
        tokio::task::spawn_blocking(move || {
            let _work = work;
            hasher.hash_password(&password)
        })
        .await
        .map_err(|_| ManagedStoreError::Unavailable("password hashing worker failed".into()))?
    }

    pub fn hash_password(&self, password: &str) -> Result<String, ManagedStoreError> {
        let salt = SaltString::generate(&mut argon2::password_hash::rand_core::OsRng);
        let digest = self.password_digest(password)?;
        local_password_argon2()
            .hash_password(&digest, &salt)
            .map(|hash| hash.to_string())
            .map_err(|_| {
                ManagedStoreError::EncryptionKeyInvalid("local password hasher".to_string())
            })
    }

    fn verify_password(
        &self,
        password: &str,
        password_hash_phc: &str,
    ) -> Result<bool, ManagedStoreError> {
        #[cfg(test)]
        if let Some(hook) = &self.verification_hook {
            hook();
        }
        let digest = self.password_digest(password)?;
        let parsed = PasswordHash::new(password_hash_phc).map_err(|_| {
            ManagedStoreError::SchemaInvalid("local password hash is malformed".to_string())
        })?;
        Ok(Argon2::default().verify_password(&digest, &parsed).is_ok())
    }

    fn password_digest(&self, password: &str) -> Result<[u8; 32], ManagedStoreError> {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(self.key.as_ref()).map_err(|_| {
            ManagedStoreError::EncryptionKeyInvalid("local password pepper".to_string())
        })?;
        mac.update(b"aab-local-password-v1:");
        mac.update(password.as_bytes());
        let bytes = mac.finalize().into_bytes();
        let mut digest = [0_u8; 32];
        digest.copy_from_slice(&bytes);
        Ok(digest)
    }
}

fn local_password_argon2() -> Argon2<'static> {
    Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(
            LOCAL_PASSWORD_ARGON2_MEMORY_KIB,
            LOCAL_PASSWORD_ARGON2_ITERATIONS,
            LOCAL_PASSWORD_ARGON2_PARALLELISM,
            None,
        )
        .expect("local password Argon2id parameters must be valid"),
    )
}

fn dummy_local_password_hash_phc() -> &'static str {
    DUMMY_LOCAL_PASSWORD_HASH_PHC
        .get_or_init(|| {
            let salt = SaltString::from_b64("YWFiLWxvY2FsLXBhc3N3b3JkLWR1bW15")
                .expect("dummy local password salt must be valid PHC base64");
            local_password_argon2()
                .hash_password(&[0_u8; 32], &salt)
                .expect("dummy local password hash must be computable")
                .to_string()
        })
        .as_str()
}

#[derive(Clone)]
pub struct BrowserCsrfKey {
    key: Arc<[u8; 32]>,
}

impl std::fmt::Debug for BrowserCsrfKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("BrowserCsrfKey")
            .field("key", &"<redacted>")
            .finish()
    }
}

impl BrowserCsrfKey {
    pub fn load(label: &str, secret_ref: &str) -> Result<Self, ManagedStoreError> {
        Ok(Self {
            key: Arc::new(load_base64url_32_byte_secret(
                label,
                secret_ref,
                "browser CSRF key",
            )?),
        })
    }

    pub fn token_for_session(&self, token_id: &str) -> Result<String, ManagedStoreError> {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(self.key.as_ref())
            .map_err(|_| ManagedStoreError::EncryptionKeyInvalid("browser CSRF key".to_string()))?;
        mac.update(b"aab-browser-csrf-v1:");
        mac.update(token_id.as_bytes());
        Ok(URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes()))
    }
}

fn load_base64url_32_byte_secret(
    label: &str,
    secret_ref: &str,
    public_name: &str,
) -> Result<[u8; 32], ManagedStoreError> {
    let raw = load_secret_ref_value(label, secret_ref)
        .map_err(|_| ManagedStoreError::EncryptionKeyMissing(public_name.to_string()))?;
    let trimmed = raw.strip_suffix('\n').unwrap_or(&raw);
    let key = URL_SAFE_NO_PAD.decode(trimmed).map_err(|_| {
        ManagedStoreError::EncryptionKeyInvalid(format!("{public_name} is not base64url"))
    })?;
    key.try_into().map_err(|_| {
        ManagedStoreError::EncryptionKeyInvalid(format!("{public_name} must decode to 32 bytes"))
    })
}

fn generate_broker_token(token_class: &BrokerTokenClass) -> String {
    let mut bytes = [0_u8; 32];
    OsRng.fill_bytes(&mut bytes);
    format!(
        "aab_{}_{}",
        token_class.prefix(),
        URL_SAFE_NO_PAD.encode(bytes)
    )
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    left.ct_eq(right).into()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BrokerTokenClass {
    AgentInvoke,
    UserManage,
    Admin,
}

impl BrokerTokenClass {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AgentInvoke => "agent_invoke",
            Self::UserManage => "user_manage",
            Self::Admin => "admin",
        }
    }

    pub fn prefix(&self) -> &'static str {
        match self {
            Self::AgentInvoke => "ai",
            Self::UserManage => "um",
            Self::Admin => "ad",
        }
    }
}

impl std::str::FromStr for BrokerTokenClass {
    type Err = ();

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "agent_invoke" => Ok(Self::AgentInvoke),
            "user_manage" => Ok(Self::UserManage),
            "admin" => Ok(Self::Admin),
            _ => Err(()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(
    tag = "type",
    rename_all = "snake_case",
    rename_all_fields = "camelCase"
)]
pub enum ManagedStoreLocation {
    Postgresql { deployment_id: Uuid },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ManagedStoreStatus {
    pub location: ManagedStoreLocation,
    pub schema_version: String,
    pub schema_checksum: String,
    pub principals: u64,
    pub groups: u64,
    pub broker_tokens: u64,
    pub rights: u64,
    pub credentials: u64,
    pub key_ids_in_use: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ManagedPolicyRevision {
    pub generation: u64,
    pub updated_at: String,
    pub updated_by: String,
}

/// Candidate revision and retained references from the transaction that
/// validates a grant. Both inputs precede any changes to the grant rows.
#[derive(Clone, Copy)]
pub struct ManagedGrantValidation<'a> {
    pub revision: &'a ManagedPolicyRevision,
    pub previous: &'a [ManagedPolicyGrantRecord],
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ManagedPolicyGrantRecord {
    pub grant_id: String,
    pub grant_order: i64,
    pub subjects: Vec<String>,
    pub execution_contexts: Vec<String>,
    pub service: String,
    pub actions: Vec<String>,
    pub resources: ResourceSelection,
    pub credential_mode: String,
    pub priority: Option<i32>,
    pub status: String,
    pub description: Option<String>,
    pub version: i64,
    pub created_at: String,
    pub created_by: String,
    pub updated_at: String,
    pub updated_by: String,
    pub disabled_at: Option<String>,
    pub deleted_at: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ManagedPolicyGrantCreateRequest {
    pub grant_id: Option<String>,
    pub subjects: Vec<String>,
    pub execution_contexts: Vec<String>,
    pub service: String,
    pub actions: Vec<String>,
    pub resources: ResourceSelection,
    pub credential_mode: String,
    pub priority: Option<i32>,
    pub status: Option<String>,
    pub description: Option<String>,
    pub created_by: String,
}

#[derive(Debug, Clone)]
pub struct ManagedPolicyGrantPatchRequest {
    pub grant_id: String,
    pub expected_version: i64,
    pub subjects: Option<Vec<String>>,
    pub execution_contexts: Option<Vec<String>>,
    pub service: Option<String>,
    pub actions: Option<Vec<String>>,
    pub resources: Option<ResourceSelection>,
    pub credential_mode: Option<String>,
    pub priority: Option<Option<i32>>,
    pub status: Option<String>,
    pub description: Option<Option<String>>,
    pub updated_by: String,
}

#[derive(Debug, Clone)]
pub struct ManagedPolicyGrantStatusRequest {
    pub grant_id: String,
    pub expected_version: i64,
    pub updated_by: String,
}

#[derive(Debug, Clone)]
pub struct ManagedPolicyGrantSubjectAddRequest {
    pub grant_id: String,
    pub expected_version: i64,
    pub subject: String,
    pub updated_by: String,
}

#[derive(Debug, Clone)]
pub struct ManagedPolicyGrantSubjectRemoveRequest {
    pub grant_id: String,
    pub expected_version: i64,
    pub subject: String,
    pub last_subject_behavior: String,
    pub updated_by: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ManagedPolicyMutationResult {
    pub catalog: ManagedResourceCatalog,
    pub previous_revision: ManagedPolicyRevision,
    pub revision: ManagedPolicyRevision,
    pub grant: ManagedPolicyGrantRecord,
    pub active_grants: Vec<ManagedPolicyGrantRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ManagedPolicySubjectCatalog {
    pub principals: BTreeSet<String>,
    pub groups: BTreeSet<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PrincipalRecord {
    pub sign_in_methods: SignInMethods,
    pub microsoft_enrollment: Option<MicrosoftEnrollmentRecord>,
    pub principal_id: String,
    pub kind: String,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub external_subject: Option<String>,
    pub status: String,
    pub groups: Vec<String>,
    pub role: PrincipalRole,
    pub self_service_enabled: bool,
    pub agent_token_issuance: PrincipalAgentTokenIssuanceSetting,
    pub created_at: String,
    pub updated_at: String,
    pub disabled_at: Option<String>,
    pub created_by: String,
}

impl PrincipalRecord {
    /// The principal's kind, which selects its credential connections'
    /// methods; `None` for a stored value no kind names.
    pub fn principal_kind(&self) -> Option<crate::PrincipalKind> {
        crate::PrincipalKind::from_stored(&self.kind)
    }
}

/// Enrollment state, independent of provider health, principal status or lockout.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SignInMethodStatus {
    #[default]
    Absent,
    Active,
    Disabled,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SignInMethods {
    pub local_password: SignInMethodStatus,
    pub microsoft: SignInMethodStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct GroupRecord {
    pub group_id: String,
    pub display_name: Option<String>,
    pub description: Option<String>,
    pub status: String,
    pub auto_enroll_new_microsoft_users: bool,
    pub agent_token_issuance: GroupAgentTokenIssuanceSetting,
    pub created_at: Option<String>,
    pub created_by: Option<String>,
    pub updated_at: Option<String>,
    pub updated_by: Option<String>,
    pub disabled_at: Option<String>,
    pub member_count: u64,
}

#[derive(Debug, Clone)]
pub struct GroupWriteRequest {
    pub group_id: String,
    pub display_name: Option<String>,
    pub description: Option<String>,
    pub auto_enroll_new_microsoft_users: bool,
    pub agent_token_issuance: GroupAgentTokenIssuanceSetting,
    pub created_by: String,
}

#[derive(Debug, Clone)]
pub struct GroupPatchRequest {
    pub group_id: String,
    pub display_name: Option<Option<String>>,
    pub description: Option<Option<String>>,
    pub status: Option<String>,
    pub auto_enroll_new_microsoft_users: Option<bool>,
    pub agent_token_issuance: Option<GroupAgentTokenIssuanceSetting>,
    pub updated_by: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupAutoEnrollmentChange {
    pub previous: bool,
    pub current: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupMutationResult {
    pub directory_binding: Option<String>,
    pub group: GroupRecord,
    pub auto_enrollment_change: Option<GroupAutoEnrollmentChange>,
    pub agent_token_issuance_change: Option<GroupAgentTokenIssuanceChange>,
    /// The group's access key type setting before and after, read in the
    /// transaction; equal when the mutation did not change it. `None` from
    /// the entry points that take no access key types.
    pub access_key_types: Option<AccessKeyTypesChange<GroupAccessKeyTypes>>,
}

/// An access key type setting to write with a principal or group, and
/// the access key types of the generation the write runs under.
#[derive(Debug, Clone, Copy)]
pub struct AccessKeyTypesWrite<'a, S> {
    pub setting: &'a S,
    pub configured: &'a crate::AccessKeyTypes,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct GroupMemberRecord {
    pub principal_id: String,
    pub kind: Option<String>,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub status: Option<String>,
    pub created_at: Option<String>,
    pub created_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub membership: Option<EffectiveGroupMembershipRecord>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrincipalWriteRequest {
    #[serde(default)]
    pub role: PrincipalRole,
    pub self_service_enabled: Option<bool>,
    #[serde(default)]
    pub agent_token_issuance: PrincipalAgentTokenIssuanceSetting,
    pub principal_id: String,
    pub kind: String,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub external_subject: Option<String>,
    pub created_by: String,
}

#[derive(Debug, Clone)]
pub struct PrincipalPatchRequest {
    pub principal_id: String,
    pub display_name: Option<Option<String>>,
    pub email: Option<Option<String>>,
    pub status: Option<String>,
}

/// A principal after a profile or status change.
#[derive(Debug, Clone)]
pub struct PrincipalPatch {
    pub principal: PrincipalRecord,
    /// The result of checking for an initial allocation on a person's
    /// email change. `None` for unchanged email or a service account.
    pub account_username_change: Option<AccountUsernameChange>,
}

#[derive(Debug, Clone)]
pub struct InitialAdminBootstrapRequest {
    pub principal_id: String,
    pub password: String,
    pub min_password_length: usize,
}

#[derive(Debug, Clone)]
pub struct BrokerTokenIssueRequest {
    pub principal_id: String,
    pub name: String,
    pub token_class: BrokerTokenClass,
    pub scopes: Value,
    pub expires_at: Option<String>,
    pub created_by: String,
}

impl BrokerTokenIssueRequest {
    pub fn expires_after(mut self, ttl_seconds: u64) -> Self {
        self.expires_at = Some(normalized_timestamp(
            Utc::now() + Duration::seconds(ttl_seconds as i64),
        ));
        self
    }
}

#[derive(Debug, Clone)]
pub struct SelfAgentTokenIssueRequest {
    pub principal_id: String,
    pub name: String,
    pub scopes: Value,
    pub expires_at: Option<String>,
    pub created_by: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct IssuedBrokerToken {
    pub token: String,
    pub record: BrokerTokenRecord,
    #[serde(skip)]
    pub issuance_policy: Option<AgentTokenIssuancePolicy>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct BrokerTokenRecord {
    pub token_id: String,
    #[serde(skip_serializing)]
    pub token_hash: String,
    pub principal_id: String,
    pub name: String,
    pub token_class: BrokerTokenClass,
    pub scopes: Value,
    pub created_at: String,
    pub expires_at: Option<String>,
    pub revoked_at: Option<String>,
    pub revoked_by: Option<String>,
    pub paused_at: Option<String>,
    pub paused_by: Option<String>,
    pub last_used_at: Option<String>,
    pub created_by: String,
}

/// Normalized stored `agent_invoke` caveats cached lazily on hot tokens
/// (bounded by wire size) so warm admission and policy checks avoid repeating
/// JSON deserialization and canonicalization.
#[derive(Debug, Clone)]
pub(crate) struct CachedTokenCaveats {
    pub(crate) normalized_scopes: Value,
    pub(crate) caveats: Arc<AgentInvokeTokenCaveats>,
}

/// Sampled with the exact effective groups used to admit the request.
#[derive(Debug)]
pub(crate) struct SnapshotEvidence {
    application_id: Option<String>,
    view_generation: u64,
    read_at: DateTime<Utc>,
    membership_until: Option<DateTime<Utc>>,
    cached_caveats: Option<CachedTokenCaveats>,
}

/// Preserve the snapshot's time floor even if the wall clock stepped back
/// before admission. The operation keeps this evidence across later refreshes.
pub(crate) struct SnapshotAdmission {
    pub(crate) application_id: Option<String>,
    pub(crate) view_generation: u64,
    pub(crate) hash: String,
    pub(crate) read_at: DateTime<Utc>,
    pub(crate) membership_until: Option<DateTime<Utc>>,
    pub(crate) cached_caveats: Option<CachedTokenCaveats>,
    pub(crate) age: crate::postgresql::ownership::Elapsed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokerTokenIdentity {
    pub principal_id: String,
    pub principal_kind: Option<crate::PrincipalKind>,
    pub groups: Vec<String>,
    pub policy_groups: Vec<String>,
    /// Read with the membership: whether membership renewal applies.
    pub membership_renewal: Option<MembershipRenewalHint>,
    pub role: PrincipalRole,
    pub self_service_enabled: bool,
    pub token_class: BrokerTokenClass,
    pub token_id: String,
    pub scopes: Value,
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone)]
pub struct LocalPasswordWriteRequest {
    pub principal_id: String,
    pub password: String,
    pub min_password_length: usize,
    pub password_change_required: bool,
    pub actor: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EnabledLocalPassword {
    #[serde(flatten)]
    pub method: LoginMethodRecord,
    pub previous_status: SignInMethodStatus,
}

pub struct LocalPasswordChangeRequest {
    pub verification: LocalPasswordVerifyRequest,
    pub new_password: String,
    pub min_password_length: usize,
    pub replace_local_session: bool,
    pub session_ttl_seconds: u64,
}

pub struct ChangedLocalPassword {
    pub verified: VerifiedLocalPassword,
    pub replacement_session: Option<IssuedBrowserSession>,
    pub agent_token_issuance_policy: Option<AgentTokenIssuancePolicy>,
}

pub struct AuthenticatedLocalPassword {
    pub verified: VerifiedLocalPassword,
    pub session: IssuedBrowserSession,
    pub agent_token_issuance_policy: Option<AgentTokenIssuancePolicy>,
    /// The username this sign-in derived for the account.
    pub derived_account_username: Option<AccountUsernameRecord>,
}

/// A submitted local password, hashed and awaiting its decision. It holds
/// the password work permit until the sign-in completes. No `Debug`: it
/// carries the submitted password.
pub struct LocalPasswordAttempt {
    request: LocalPasswordVerifyRequest,
    candidate: Option<LocalPasswordCandidate>,
    _work: Arc<tokio::sync::OwnedSemaphorePermit>,
}

pub enum PrincipalMicrosoftCreation<'a> {
    Enrollment(MicrosoftEnrollmentCreate, u64),
    Directory(
        &'a DirectoryPerson,
        u64,
        &'a dyn crate::microsoft_oidc::MicrosoftOidcClock,
    ),
}

/// A created principal with what its transaction did beside the row.
#[derive(Debug, Clone)]
pub struct PrincipalCreation {
    pub principal: PrincipalRecord,
    /// The username derived for a new person.
    pub derived_account_username: Option<AccountUsernameRecord>,
}

#[derive(Debug, Clone)]
pub struct LocalPasswordVerifyRequest {
    pub principal_id: String,
    pub password: String,
    /// Grouped client source (full IPv4 address or IPv6 /64 prefix). Failed
    /// attempts and lockouts are counted per principal and source.
    pub source: String,
    pub max_failed_attempts: u32,
    pub lockout_ttl_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LoginMethodRecord {
    pub login_method_id: String,
    pub principal_id: String,
    pub method: String,
    pub external_provider: Option<String>,
    pub external_subject: Option<String>,
    pub status: String,
    pub password_set_at: Option<String>,
    pub must_change_password: bool,
    /// Whether any source is currently locked out of this local password.
    pub locked: bool,
    /// Latest active lockout expiry across sources.
    pub locked_until: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub created_by: String,
    pub updated_by: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedLocalPassword {
    pub sign_in_methods: SignInMethods,
    pub principal_id: String,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub groups: Vec<String>,
    pub policy_groups: Vec<String>,
    pub role: PrincipalRole,
    pub self_service_enabled: bool,
    pub login_method_id: String,
    pub password_change_required: bool,
}

#[derive(Debug, Clone)]
pub struct BrowserSessionIssueRequest {
    pub principal_id: String,
    pub login_method: String,
    pub login_method_id: Option<String>,
    pub ttl_seconds: u64,
    pub password_change_required: bool,
    pub created_by: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BrowserSessionRecord {
    pub token_id: String,
    pub principal_id: String,
    pub login_method: String,
    pub login_method_id: Option<String>,
    pub auth_time: String,
    pub created_at: String,
    pub password_change_required: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct IssuedBrowserSession {
    pub token: String,
    pub record: BrokerTokenRecord,
    pub session: BrowserSessionRecord,
}

#[derive(Debug, Clone, PartialEq)]
pub struct BrowserSessionIdentity {
    pub sign_in_methods: SignInMethods,
    pub principal_id: String,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub groups: Vec<String>,
    pub policy_groups: Vec<String>,
    /// Read with the membership: whether membership renewal applies.
    pub membership_renewal: Option<MembershipRenewalHint>,
    pub role: PrincipalRole,
    pub self_service_enabled: bool,
    pub token_id: String,
    pub scopes: Value,
    pub expires_at: Option<String>,
    pub login_method: String,
    pub login_method_id: Option<String>,
    pub auth_time: String,
    pub password_change_required: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OidcProviderStateRecord {
    pub provider_id: String,
    pub tenant_id: String,
    pub client_id: String,
    pub enabled: bool,
    pub config_generation: u64,
    pub config_fingerprint: String,
    pub external_membership_ttl_seconds: Option<u64>,
    pub updated_at: String,
}

#[derive(Debug, Clone)]
pub struct OidcProviderStateReconcileRequest {
    pub tenant_id: String,
    pub client_id: String,
    pub enabled: bool,
    pub config_fingerprint: String,
    pub external_membership_ttl_seconds: Option<u64>,
    /// Whether membership renewal is enabled; when it is not, every stored
    /// renewal row is deleted.
    pub membership_renewal: bool,
    pub invalidate_existing_evidence: bool,
    pub actor: String,
}

#[derive(Debug, Clone)]
pub struct OidcFlowCreateRequest {
    pub state_hash: Vec<u8>,
    pub browser_binding_hash: Vec<u8>,
    pub provider_generation: u64,
    pub encrypted_payload: Vec<u8>,
    pub encryption_nonce: Vec<u8>,
    pub return_path: String,
    pub expires_at: String,
    pub max_pending_flows: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OidcFlowRecord {
    pub flow_sequence: u64,
    #[serde(skip_serializing)]
    pub state_hash: Vec<u8>,
    #[serde(skip_serializing)]
    pub browser_binding_hash: Vec<u8>,
    pub provider_generation: u64,
    #[serde(skip_serializing)]
    pub encrypted_payload: Vec<u8>,
    #[serde(skip_serializing)]
    pub encryption_nonce: Vec<u8>,
    pub return_path: String,
    pub created_at: String,
    pub expires_at: String,
    pub consumed_at: Option<String>,
    pub outcome_code: Option<String>,
}

#[derive(Debug, Clone)]
pub struct OidcFlowClaimRequest {
    pub state_hash: Vec<u8>,
    pub browser_binding_hash: Vec<u8>,
    pub provider_generation: u64,
    pub outcome_code: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ExternalGroupBindingRecord {
    pub binding_id: String,
    pub external_group_id: String,
    pub group_id: String,
    pub status: String,
    pub created_at: String,
    pub created_by: String,
    pub updated_at: String,
    pub updated_by: String,
}

#[derive(Debug, Clone)]
pub struct ExternalGroupBindingCreateRequest {
    pub external_group_id: String,
    pub group_id: String,
    pub actor: String,
}

#[derive(Debug, Clone)]
pub struct OidcLoginMethodLinkRequest {
    pub principal_id: String,
    pub user_object_id: String,
    pub actor: String,
}

#[derive(Debug, Clone)]
pub struct OidcCompleteLoginRequest {
    pub directory: Option<DirectoryPerson>,
    pub flow_sequence: u64,
    pub provider_generation: u64,
    pub external_subject: String,
    /// A complete claim (including empty), or None for a Microsoft group overage marker.
    pub external_group_ids: Option<BTreeSet<String>>,
    pub jit_provisioning: bool,
    pub jit_principal_id: String,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub evidence_at: String,
    pub callback_now: String,
    pub method_created_at: DateTime<Utc>,
    pub session_ttl_seconds: u64,
    pub created_by: String,
    /// The validated ID token's raw `iat` in seconds: Microsoft's own clock,
    /// which orders this sign-in's evidence against the method's renewal row.
    pub issued_at: i64,
    /// With membership renewal enabled, the refresh token this sign-in
    /// records, or that none was issued; `None` records nothing.
    pub membership_renewal: Option<OidcMembershipRenewalSignIn>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct OidcCompleteLoginResult {
    pub principal: PrincipalRecord,
    pub login_method: LoginMethodRecord,
    pub session: IssuedBrowserSession,
    pub membership: EffectiveMembershipRecord,
    pub auto_enrolled_group_ids: Vec<String>,
    pub enrollment_id: Option<String>,
    pub display_name_updated: bool,
    pub email_updated: bool,
    pub account_username_change: Option<AccountUsernameChange>,
    pub membership_evidence: OidcMembershipEvidence,
    /// The username this sign-in derived for the account.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub derived_account_username: Option<AccountUsernameRecord>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", tag = "outcome")]
pub enum OidcCompletionOutcome {
    Succeeded {
        result: Box<OidcCompleteLoginResult>,
        jit_created: bool,
    },
    Denied {
        reason: String,
    },
    Superseded,
}

// Most completed denials must persist their subject watermark. A caller
// awaiting directory data must be able to repeat the same validated flow.
enum OidcLoginWrite {
    Commit(OidcCompletionOutcome),
    Rollback(OidcCompletionOutcome),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EffectiveMembershipRecord {
    pub groups: Vec<String>,
    pub policy_groups: Vec<String>,
    pub details: Vec<EffectiveGroupMembershipRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EffectiveGroupMembershipRecord {
    pub group_id: String,
    pub effective: bool,
    pub source: String,
    pub local: Option<LocalMembershipContributionRecord>,
    pub microsoft: Vec<MicrosoftMembershipContributionRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LocalMembershipContributionRecord {
    pub added_at: String,
    pub added_by: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MicrosoftMembershipContributionRecord {
    pub binding_id: String,
    pub external_group_id: String,
    pub observed_at: String,
    pub valid_until: Option<String>,
    pub current: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LocalGroupRemovalResult {
    pub removed: bool,
    pub still_effective: bool,
}

#[derive(Debug, Clone)]
pub struct RightGrantRequest {
    pub principal_id: String,
    pub right: String,
    pub service: Option<String>,
    pub credential_name: Option<String>,
    pub resource_scope_json: Option<String>,
    pub created_by: String,
    pub expires_at: Option<String>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RightRecord {
    pub right_id: String,
    pub principal_id: String,
    pub right: String,
    pub service: Option<String>,
    pub credential_name: Option<String>,
    pub resource_scope_json: Option<String>,
    pub created_by: String,
    pub created_at: String,
    pub expires_at: Option<String>,
    pub revoked_at: Option<String>,
    pub revoked_by: Option<String>,
    pub reason: Option<String>,
}

#[derive(Clone)]
pub struct CredentialWriteRequest {
    pub owner_principal_id: String,
    pub service: String,
    pub name: String,
    pub profile: String,
    pub credential_kind: String,
    pub secret: Value,
    pub metadata: Value,
    pub actor: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct CredentialMetadata {
    pub credential_id: String,
    pub owner_principal: String,
    pub owner_kind: String,
    pub service: String,
    pub name: String,
    pub profile: String,
    pub credential_kind: String,
    pub metadata: Value,
    pub expiration: crate::access::Expiration,
    pub status: String,
    pub created_at: String,
    pub updated_at: String,
    pub created_by: String,
    pub updated_by: String,
    pub last_used_at: Option<String>,
    pub last_verified_at: Option<String>,
    pub verification_status: Option<String>,
    pub last_verification_attempt_at: Option<String>,
    pub last_verification_error_code: Option<String>,
    #[serde(skip)]
    pub secret_backend: String,
    #[serde(skip)]
    pub secret_ref: String,
    #[serde(skip)]
    pub material_version: String,
}

#[derive(Debug, Clone)]
pub struct CredentialVerificationCandidate {
    pub credential: ExecutionCredential,
    pub target: CredentialVerificationTarget,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialVerificationTarget {
    pub credential_id: String,
    pub material_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RewrapSummary {
    pub from_key: String,
    pub to_key: String,
    pub rewrapped: u64,
    pub conflicts: u64,
}

enum CredentialLookup<'a> {
    Discovery(Option<&'a crate::imports::ImportedCredentialRequirement>),
    Execution(Option<&'a crate::imports::ImportedCredentialRequirement>),
}

fn imported_contract_mismatch() -> ManagedStoreError {
    ManagedStoreError::CredentialInvalid(
        "imported credential contract is required exactly for imported connections".into(),
    )
}

/// Private execution fence; contains identifiers only and exposes no material.
#[derive(Clone)]
pub(crate) struct CredentialMaterialFence {
    credential_id: String,
    material_version: String,
    owner_principal_id: String,
    service: String,
    name: String,
    current: Arc<AtomicU8>,
    expires_at: Option<DateTime<Utc>>,
}
impl CredentialMaterialFence {
    pub(crate) fn validate_current(&self) -> Result<(), ManagedStoreError> {
        self.validate_current_at(Utc::now())
    }

    pub(crate) fn validate_current_at(&self, now: DateTime<Utc>) -> Result<(), ManagedStoreError> {
        if self.current.load(Ordering::Acquire) != MATERIAL_CURRENT {
            return Err(ManagedStoreError::CredentialInvalid(
                "selected credential material is no longer available".into(),
            ));
        }
        if self.expires_at.is_some_and(|expires| expires <= now) {
            return Err(ManagedStoreError::CredentialExpired);
        }
        Ok(())
    }
}

#[derive(Clone)]
struct EncryptedCredentialRow {
    credential_id: String,
    owner_principal_id: String,
    owner_kind: String,
    service: String,
    name: String,
    profile: String,
    credential_kind: String,
    metadata: Value,
    secret_backend: String,
    secret_ref: String,
    material_version: String,
    secret_ciphertext: Vec<u8>,
    secret_nonce: Vec<u8>,
    key_id: String,
    status: String,
}

fn validate_principal_write_request(
    request: &PrincipalWriteRequest,
) -> Result<(), ManagedStoreError> {
    validate_principal_id(&request.principal_id)?;
    validate_actor(&request.created_by)?;
    if !matches!(request.kind.as_str(), "user" | "service_account" | "system") {
        return Err(input_invalid(
            "principal kind must be user, service_account, or system",
        ));
    }
    if let Some(display_name) = request.display_name.as_deref() {
        validate_principal_display_name(display_name)?;
    }
    if let Some(email) = request.email.as_deref() {
        validate_principal_email(email)?;
    }
    Ok(())
}

fn require_interactive_principal(principal: &PrincipalRecord) -> Result<(), ManagedStoreError> {
    if principal.kind != "user" {
        return Err(input_invalid(
            "operation is only available to interactive user principals",
        ));
    }
    Ok(())
}

fn validate_principal_patch_request(
    request: &PrincipalPatchRequest,
) -> Result<(), ManagedStoreError> {
    validate_principal_id(&request.principal_id)?;
    if request.display_name.is_none() && request.email.is_none() && request.status.is_none() {
        return Err(input_invalid(
            "at least one of displayName, email, or status is required",
        ));
    }
    if let Some(Some(display_name)) = &request.display_name {
        validate_principal_display_name(display_name)?;
    }
    if let Some(Some(email)) = &request.email {
        validate_principal_email(email)?;
    }
    if let Some(status) = request.status.as_deref()
        && !matches!(status, "active" | "disabled")
    {
        return Err(input_invalid("status must be active or disabled"));
    }
    Ok(())
}

fn validate_group_write_request(request: &GroupWriteRequest) -> Result<(), ManagedStoreError> {
    validate_group_name(&request.group_id)?;
    validate_actor(&request.created_by)?;
    validate_group_metadata(
        request.display_name.as_deref(),
        request.description.as_deref(),
    )?;
    Ok(())
}

fn validate_group_patch_request(
    request: &GroupPatchRequest,
    access_key_types: bool,
) -> Result<(), ManagedStoreError> {
    validate_group_name(&request.group_id)?;
    validate_actor(&request.updated_by)?;
    if request.display_name.is_none()
        && request.description.is_none()
        && request.status.is_none()
        && request.auto_enroll_new_microsoft_users.is_none()
        && request.agent_token_issuance.is_none()
        && !access_key_types
    {
        return Err(input_invalid(
            "at least one of displayName, description, status, autoEnrollNewMicrosoftUsers, agentTokenIssuance, or accessKeyTypes is required",
        ));
    }
    validate_group_metadata(
        request
            .display_name
            .as_ref()
            .and_then(|value| value.as_deref()),
        request
            .description
            .as_ref()
            .and_then(|value| value.as_deref()),
    )?;
    if let Some(status) = request.status.as_deref()
        && !matches!(status, "active" | "disabled")
    {
        return Err(input_invalid("status must be active or disabled"));
    }
    Ok(())
}

fn validate_group_metadata(
    display_name: Option<&str>,
    description: Option<&str>,
) -> Result<(), ManagedStoreError> {
    if let Some(display_name) = display_name {
        validate_display_name(display_name, "displayName")?;
    }
    if let Some(description) = description {
        validate_description(description, "description")?;
    }
    Ok(())
}

fn validate_policy_grant_create_request(
    request: &ManagedPolicyGrantCreateRequest,
) -> Result<(), ManagedStoreError> {
    if let Some(grant_id) = request.grant_id.as_deref() {
        validate_policy_grant_id(grant_id)?;
    }
    validate_policy_grant_subjects_field(&request.subjects)?;
    validate_policy_grant_execution_contexts_field(&request.execution_contexts)?;
    validate_policy_grant_service_field(&request.service)?;
    validate_policy_grant_actions_field(&request.actions)?;
    validate_policy_grant_credential_mode(&request.credential_mode)?;
    if let Some(status) = request.status.as_deref() {
        validate_policy_grant_status_field(status)?;
    }
    validate_policy_grant_metadata(request.description.as_deref())?;
    validate_actor(&request.created_by)?;
    Ok(())
}

fn validate_policy_grant_patch_request(
    request: &ManagedPolicyGrantPatchRequest,
) -> Result<(), ManagedStoreError> {
    validate_policy_grant_id(&request.grant_id)?;
    validate_policy_grant_expected_version(request.expected_version)?;
    validate_actor(&request.updated_by)?;
    if request.subjects.is_none()
        && request.execution_contexts.is_none()
        && request.service.is_none()
        && request.actions.is_none()
        && request.resources.is_none()
        && request.credential_mode.is_none()
        && request.priority.is_none()
        && request.status.is_none()
        && request.description.is_none()
    {
        return Err(input_invalid("at least one policy grant field is required"));
    }
    if let Some(subjects) = request.subjects.as_ref() {
        validate_policy_grant_subjects_field(subjects)?;
    }
    if let Some(execution_contexts) = request.execution_contexts.as_ref() {
        validate_policy_grant_execution_contexts_field(execution_contexts)?;
    }
    if let Some(service) = request.service.as_deref() {
        validate_policy_grant_service_field(service)?;
    }
    if let Some(actions) = request.actions.as_ref() {
        validate_policy_grant_actions_field(actions)?;
    }
    if let Some(credential_mode) = request.credential_mode.as_deref() {
        validate_policy_grant_credential_mode(credential_mode)?;
    }
    if let Some(status) = request.status.as_deref() {
        validate_policy_grant_status_field(status)?;
    }
    validate_policy_grant_metadata(
        request
            .description
            .as_ref()
            .and_then(|value| value.as_deref()),
    )?;
    Ok(())
}

fn validate_policy_grant_status_request(
    request: &ManagedPolicyGrantStatusRequest,
) -> Result<(), ManagedStoreError> {
    validate_policy_grant_id(&request.grant_id)?;
    validate_policy_grant_expected_version(request.expected_version)?;
    validate_actor(&request.updated_by)?;
    Ok(())
}

fn validate_policy_grant_subject_add_request(
    request: &ManagedPolicyGrantSubjectAddRequest,
) -> Result<(), ManagedStoreError> {
    validate_policy_grant_id(&request.grant_id)?;
    validate_policy_grant_expected_version(request.expected_version)?;
    validate_policy_grant_subject_value(&request.subject, "subject")?;
    validate_actor(&request.updated_by)?;
    Ok(())
}

fn validate_policy_grant_subject_remove_request(
    request: &ManagedPolicyGrantSubjectRemoveRequest,
) -> Result<(), ManagedStoreError> {
    validate_policy_grant_id(&request.grant_id)?;
    validate_policy_grant_expected_version(request.expected_version)?;
    validate_policy_grant_subject_value(&request.subject, "subject")?;
    if !matches!(
        request.last_subject_behavior.as_str(),
        "reject" | "disable_grant"
    ) {
        return Err(input_invalid(
            "lastSubjectBehavior must be reject or disable_grant",
        ));
    }
    validate_actor(&request.updated_by)?;
    Ok(())
}

fn validate_policy_grant_id(grant_id: &str) -> Result<(), ManagedStoreError> {
    if is_safe_identifier(grant_id) && !is_reserved_policy_grant_id(grant_id) {
        Ok(())
    } else {
        Err(input_invalid(
            "grantId must be 1-128 characters using letters, numbers, dots, underscores, or hyphens, and must not be '.', '..', 'export', or 'validate'",
        ))
    }
}

fn is_reserved_policy_grant_id(grant_id: &str) -> bool {
    matches!(grant_id, "." | "..")
        || grant_id.eq_ignore_ascii_case("export")
        || grant_id.eq_ignore_ascii_case("validate")
}

fn validate_policy_grant_expected_version(version: i64) -> Result<(), ManagedStoreError> {
    if version < 1 {
        return Err(input_invalid(
            "expectedVersion must be greater than or equal to 1",
        ));
    }
    Ok(())
}

fn ensure_policy_management_scope(
    scope: &PolicyWriteScope,
    service: &str,
) -> Result<(), ManagedStoreError> {
    if scope.authorizes_service(service) {
        Ok(())
    } else {
        Err(ManagedStoreError::PolicyGrantNotFound)
    }
}

fn ensure_policy_management_service_unchanged(
    scope: &PolicyWriteScope,
    current_service: &str,
    proposed_service: Option<&str>,
) -> Result<(), ManagedStoreError> {
    if matches!(scope, PolicyWriteScope::Global)
        || proposed_service.is_none_or(|service| service == current_service)
    {
        Ok(())
    } else {
        Err(ManagedStoreError::PolicyManagementServiceMoveDenied)
    }
}

fn validate_policy_grant_subjects_field(subjects: &[String]) -> Result<(), ManagedStoreError> {
    if subjects.len() > POLICY_GRANT_MAX_SUBJECTS {
        return Err(input_invalid(format!(
            "subjects must contain at most {POLICY_GRANT_MAX_SUBJECTS} entries"
        )));
    }
    let mut seen = BTreeSet::new();
    for (index, subject) in subjects.iter().enumerate() {
        validate_policy_grant_subject_value(subject, &format!("subjects[{index}]"))?;
        if !seen.insert(subject) {
            return Err(input_invalid(format!(
                "subjects[{index}] duplicates an earlier subject"
            )));
        }
    }
    Ok(())
}

fn validate_policy_grant_subject_value(
    subject: &str,
    field: &str,
) -> Result<(), ManagedStoreError> {
    if subject.trim().is_empty() || subject.chars().any(char::is_control) {
        return Err(input_invalid(format!(
            "{field} must be a non-empty non-control string"
        )));
    }
    Ok(())
}

fn validate_policy_grant_execution_contexts_field(
    execution_contexts: &[String],
) -> Result<(), ManagedStoreError> {
    if execution_contexts.is_empty() {
        return Err(input_invalid("executionContexts must not be empty"));
    }
    if execution_contexts.len() > EXECUTION_CONTEXT_MAX_VALUES {
        return Err(input_invalid(format!(
            "executionContexts must contain at most {EXECUTION_CONTEXT_MAX_VALUES} entries"
        )));
    }
    let mut seen = BTreeSet::new();
    for (index, execution_context) in execution_contexts.iter().enumerate() {
        if !is_valid_execution_context_value(execution_context) {
            return Err(input_invalid(format!(
                "executionContexts[{index}] must match [a-z][a-z0-9_-]{{0,63}}"
            )));
        }
        if !seen.insert(execution_context) {
            return Err(input_invalid(format!(
                "executionContexts[{index}] duplicates an earlier execution context"
            )));
        }
    }
    Ok(())
}

fn validate_policy_grant_service_field(service: &str) -> Result<(), ManagedStoreError> {
    if !is_service_name(service) {
        return Err(input_invalid("service must be a safe service name"));
    }
    Ok(())
}

fn validate_policy_grant_actions_field(actions: &[String]) -> Result<(), ManagedStoreError> {
    if actions.is_empty() {
        return Err(input_invalid("actions must not be empty"));
    }
    if actions
        .iter()
        .any(|action| action.trim().is_empty() || action.chars().any(char::is_control))
    {
        return Err(input_invalid(
            "actions must be non-empty non-control strings",
        ));
    }
    Ok(())
}

fn validate_policy_grant_credential_mode(mode: &str) -> Result<(), ManagedStoreError> {
    if !matches!(mode, "service" | "per_user") {
        return Err(input_invalid("credentialMode must be service or per_user"));
    }
    Ok(())
}

fn validate_policy_grant_status_field(status: &str) -> Result<(), ManagedStoreError> {
    if !matches!(status, "active" | "disabled") {
        return Err(input_invalid("status must be active or disabled"));
    }
    Ok(())
}

fn validate_policy_grant_metadata(description: Option<&str>) -> Result<(), ManagedStoreError> {
    if let Some(description) = description {
        validate_description(description, "description")?;
    }
    Ok(())
}

fn validate_initial_admin_bootstrap_request(
    request: &InitialAdminBootstrapRequest,
) -> Result<(), ManagedStoreError> {
    validate_principal_id(&request.principal_id)?;
    if request.password.is_empty() {
        return Err(input_invalid("password must not be empty"));
    }
    if request.password.len() > 1024 {
        return Err(input_invalid("password must be at most 1024 bytes"));
    }
    if request.password.eq_ignore_ascii_case(&request.principal_id) {
        return Err(input_invalid("password must not equal the principal id"));
    }
    if request.min_password_length == 0 {
        return Err(input_invalid(
            "minimum password length must be greater than zero",
        ));
    }
    Ok(())
}

fn validate_broker_token_issue_request(
    request: &BrokerTokenIssueRequest,
) -> Result<(), ManagedStoreError> {
    validate_principal_id(&request.principal_id)?;
    validate_actor(&request.created_by)?;
    validate_display_name(&request.name, "token name")?;
    normalize_optional_timestamp(request.expires_at.as_deref(), "expiresAt")?;
    if request.token_class == BrokerTokenClass::AgentInvoke {
        AgentInvokeTokenCaveats::parse_issuance_structure(&request.scopes)
            .map_err(|error| input_invalid(error.to_string()))?;
    } else if request
        .scopes
        .as_object()
        .is_some_and(|scopes| scopes.contains_key("readOnly"))
    {
        return Err(input_invalid(
            "readOnly is only valid for agent_invoke tokens",
        ));
    }
    Ok(())
}

fn validate_self_agent_token_issue_request(
    request: &SelfAgentTokenIssueRequest,
) -> Result<(), ManagedStoreError> {
    validate_principal_id(&request.principal_id)?;
    validate_actor(&request.created_by)?;
    validate_display_name(&request.name, "token name")?;
    normalize_optional_timestamp(request.expires_at.as_deref(), "expiresAt")?;
    AgentInvokeTokenCaveats::parse_issuance_structure(&request.scopes)
        .map_err(|error| input_invalid(error.to_string()))?;
    Ok(())
}

fn validate_local_password_set_request(
    request: &LocalPasswordWriteRequest,
) -> Result<(), ManagedStoreError> {
    validate_principal_id(&request.principal_id)?;
    validate_actor(&request.actor)?;
    if request.password.is_empty() {
        return Err(input_invalid("password must not be empty"));
    }
    if request.password.len() > 1024 {
        return Err(input_invalid("password must be at most 1024 bytes"));
    }
    if request.password.eq_ignore_ascii_case(&request.principal_id) {
        return Err(input_invalid("password must not equal the principal id"));
    }
    if request.min_password_length == 0 {
        return Err(input_invalid(
            "minimum password length must be greater than zero",
        ));
    }
    Ok(())
}

fn validate_local_password_verify_request(
    request: &LocalPasswordVerifyRequest,
) -> Result<(), ManagedStoreError> {
    validate_principal_id(&request.principal_id)?;
    local_password_failures::validate_source(&request.source)?;
    if request.password.is_empty() {
        return Err(ManagedStoreError::LocalLoginFailed);
    }
    if request.max_failed_attempts == 0 || request.lockout_ttl_seconds == 0 {
        return Err(input_invalid("local password lockout settings are invalid"));
    }
    Ok(())
}

async fn validate_browser_session_issue_request(
    request: &BrowserSessionIssueRequest,
) -> Result<(), ManagedStoreError> {
    validate_principal_id(&request.principal_id)?;
    validate_actor(&request.created_by)?;
    if !matches!(request.login_method.as_str(), "local_password" | "oidc") {
        return Err(input_invalid("login method is invalid"));
    }
    if let Some(login_method_id) = request.login_method_id.as_deref() {
        validate_uuid_id(login_method_id, "loginMethodId")?;
    }
    if !(crate::MIN_BROWSER_SESSION_TTL_SECONDS..=crate::MAX_BROWSER_SESSION_TTL_SECONDS)
        .contains(&request.ttl_seconds)
    {
        return Err(input_invalid(
            "browser session ttl must be between 5m and 90d",
        ));
    }
    Ok(())
}

fn validate_right_grant_request(request: &RightGrantRequest) -> Result<(), ManagedStoreError> {
    validate_principal_id(&request.principal_id)?;
    validate_actor(&request.created_by)?;
    validate_right_name(&request.right)?;
    if let Some(service) = request.service.as_deref()
        && !is_service_name(service)
    {
        return Err(input_invalid("right service is invalid"));
    }
    if let Some(name) = request.credential_name.as_deref() {
        validate_credential_name(name)?;
    }
    normalize_optional_timestamp(request.expires_at.as_deref(), "expiresAt")?;
    Ok(())
}

fn validate_credential_write_request(
    request: &CredentialWriteRequest,
) -> Result<(), ManagedStoreError> {
    validate_principal_id(&request.owner_principal_id)?;
    validate_service_and_name(&request.service, &request.name)?;
    validate_profile(&request.profile)?;
    validate_actor(&request.actor)?;
    Ok(())
}

fn validate_principal_id(principal_id: &str) -> Result<(), ManagedStoreError> {
    if principal_id != "anonymous" && is_safe_principal(principal_id) {
        Ok(())
    } else {
        Err(input_invalid("principal id is invalid"))
    }
}

fn validate_group_name(group: &str) -> Result<(), ManagedStoreError> {
    if group != "anonymous" && is_safe_identifier(group) {
        Ok(())
    } else {
        Err(input_invalid("group name is invalid"))
    }
}

fn validate_actor(actor: &str) -> Result<(), ManagedStoreError> {
    validate_principal_id(actor)
}

fn validate_service_and_name(service: &str, name: &str) -> Result<(), ManagedStoreError> {
    if !is_service_name(service) {
        return Err(input_invalid("service name is invalid"));
    }
    validate_credential_name(name)
}

fn validate_credential_name(name: &str) -> Result<(), ManagedStoreError> {
    if is_safe_identifier(name) {
        Ok(())
    } else {
        Err(input_invalid("credential name is invalid"))
    }
}

fn validate_profile(profile: &str) -> Result<(), ManagedStoreError> {
    if is_safe_identifier(profile) {
        Ok(())
    } else {
        Err(input_invalid("credential profile is invalid"))
    }
}

/// The profiles a read accepts: at least one, each a valid profile.
fn validate_profiles(profiles: &[String]) -> Result<(), ManagedStoreError> {
    if profiles.is_empty() {
        return Err(input_invalid("credential profile is invalid"));
    }
    profiles
        .iter()
        .try_for_each(|profile| validate_profile(profile))
}

fn validate_credential_verification_status(status: &str) -> Result<(), ManagedStoreError> {
    if matches!(status, "local_verified" | "upstream_verified") {
        Ok(())
    } else {
        Err(input_invalid("credential verification status is invalid"))
    }
}

fn validate_credential_verification_error_code(error_code: &str) -> Result<(), ManagedStoreError> {
    if is_safe_identifier(error_code) {
        Ok(())
    } else {
        Err(input_invalid(
            "credential verification error code is invalid",
        ))
    }
}

fn validate_safe_key_id(key_id: &str) -> Result<(), ManagedStoreError> {
    if is_safe_identifier(key_id) {
        Ok(())
    } else {
        Err(ManagedStoreError::EncryptionKeyInvalid(
            "key id is invalid".to_string(),
        ))
    }
}

fn validate_uuid_id(id: &str, label: &str) -> Result<(), ManagedStoreError> {
    Uuid::parse_str(id)
        .map(|_| ())
        .map_err(|_| input_invalid(format!("{label} is invalid")))
}

/// Whether `value` is a Broker token ID: a UUID, as every token lookup reads
/// one. Management routes check it before a token ID is recorded or echoed.
pub fn is_broker_token_id(value: &str) -> bool {
    Uuid::parse_str(value).is_ok()
}

fn validate_canonical_uuid(id: &str, label: &str) -> Result<(), ManagedStoreError> {
    let parsed = Uuid::parse_str(id).map_err(|_| input_invalid(format!("{label} is invalid")))?;
    if parsed.hyphenated().to_string() != id {
        return Err(input_invalid(format!(
            "{label} must be a canonical lowercase UUID"
        )));
    }
    Ok(())
}

fn validate_external_group_id(id: &str) -> Result<(), ManagedStoreError> {
    validate_canonical_uuid(id, "externalGroupId")
}

fn validate_oidc_external_subject(subject: &str) -> Result<(), ManagedStoreError> {
    let Some(rest) = subject.strip_prefix("entra:v1:") else {
        return Err(input_invalid("OIDC external subject is invalid"));
    };
    let Some((tenant_id, object_id)) = rest.split_once(':') else {
        return Err(input_invalid("OIDC external subject is invalid"));
    };
    validate_canonical_uuid(tenant_id, "OIDC tenant")?;
    validate_canonical_uuid(object_id, "OIDC object ID")
}

fn validate_oidc_flow_create_request(
    request: &OidcFlowCreateRequest,
) -> Result<(), ManagedStoreError> {
    if request.state_hash.len() != 32
        || request.browser_binding_hash.len() != 32
        || request.encryption_nonce.len() != 12
        || request.encrypted_payload.is_empty()
        || request.encrypted_payload.len() > 16_384
        || request.return_path.is_empty()
        || request.return_path.len() > 2_048
        || !request.return_path.starts_with('/')
        || request.provider_generation == 0
        || request.max_pending_flows == 0
    {
        return Err(input_invalid("OIDC flow is invalid"));
    }
    normalize_optional_timestamp(Some(&request.expires_at), "expiresAt")?;
    Ok(())
}

fn validate_uuid_for_schema(id: &str, label: &str) -> Result<(), ManagedStoreError> {
    Uuid::parse_str(id)
        .map(|_| ())
        .map_err(|_| ManagedStoreError::SchemaInvalid(format!("{label} is malformed")))
}

fn new_sqlite_secret_ref() -> String {
    format!("sqlite:{}", Uuid::new_v4())
}

fn validate_sqlite_secret_ref(secret_ref: &str) -> Result<(), ManagedStoreError> {
    let Some(uuid) = secret_ref.strip_prefix("sqlite:") else {
        return Err(ManagedStoreError::CredentialInvalid(
            "credential secret reference is invalid".to_string(),
        ));
    };
    validate_uuid_id(uuid, "secretRef")
}

fn validate_sqlite_secret_ref_for_schema(secret_ref: &str) -> Result<(), ManagedStoreError> {
    let Some(uuid) = secret_ref.strip_prefix("sqlite:") else {
        return Err(ManagedStoreError::SchemaInvalid(
            "credential secret reference is malformed".to_string(),
        ));
    };
    validate_uuid_for_schema(uuid, "credential secret reference")
}

fn validate_display_name(value: &str, label: &str) -> Result<(), ManagedStoreError> {
    let trimmed = value.trim();
    if !trimmed.is_empty() && trimmed.len() <= 128 && !trimmed.chars().any(char::is_control) {
        Ok(())
    } else {
        Err(input_invalid(format!(
            "{label} must be 1-128 non-control characters"
        )))
    }
}

fn validate_description(value: &str, label: &str) -> Result<(), ManagedStoreError> {
    let trimmed = value.trim();
    if !trimmed.is_empty() && trimmed.len() <= 1024 && !trimmed.chars().any(char::is_control) {
        Ok(())
    } else {
        Err(input_invalid(format!(
            "{label} must be 1-1024 non-control characters"
        )))
    }
}

fn validate_principal_display_name(value: &str) -> Result<(), ManagedStoreError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > 256 || trimmed.chars().any(char::is_control) {
        return Err(input_invalid(
            "displayName must be 1-256 non-control characters",
        ));
    }
    Ok(())
}

fn validate_principal_email(value: &str) -> Result<(), ManagedStoreError> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.len() > 320
        || trimmed.chars().any(char::is_control)
        || trimmed.matches('@').count() != 1
    {
        return Err(input_invalid("email must be a valid email address"));
    }
    let (local, domain) = trimmed.split_once('@').unwrap_or_default();
    if local.is_empty()
        || domain.is_empty()
        || !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
    {
        return Err(input_invalid("email must be a valid email address"));
    }
    Ok(())
}

fn normalized_optional_profile_value(value: Option<&str>) -> Option<String> {
    value.map(|value| value.trim().to_string())
}

fn normalize_optional_text(value: Option<String>) -> Option<String> {
    value.map(|value| value.trim().to_string())
}

fn validate_right_name(right: &str) -> Result<(), ManagedStoreError> {
    if matches!(
        right,
        "credentials:self:write"
            | "credentials:self:delete"
            | "credentials:self:read_metadata"
            | "credentials:self:verify"
    ) {
        Ok(())
    } else {
        Err(input_invalid("right is not supported in V1"))
    }
}

pub(crate) fn validate_credential_secret(
    kind: &str,
    secret: &Value,
) -> Result<(), ManagedStoreError> {
    let Some(object) = secret.as_object() else {
        return Err(input_invalid("secret must be a JSON object"));
    };
    match kind {
        "basic_api_token" => {
            required_non_empty_string(object, "username")?;
            required_non_empty_string(object, "token")?;
            reject_unexpected_secret_fields(object, &["username", "token"])
        }
        "bearer_token" => {
            required_non_empty_string(object, "token")?;
            reject_unexpected_secret_fields(object, &["token"])
        }
        _ => Err(input_invalid("unsupported credential kind")),
    }
}

fn required_non_empty_string(
    object: &serde_json::Map<String, Value>,
    field: &str,
) -> Result<(), ManagedStoreError> {
    match object.get(field).and_then(Value::as_str) {
        Some(value) if !value.is_empty() => Ok(()),
        _ => Err(input_invalid(format!("secret.{field} is required"))),
    }
}

fn reject_unexpected_secret_fields(
    object: &serde_json::Map<String, Value>,
    allowed: &[&str],
) -> Result<(), ManagedStoreError> {
    let allowed = BTreeSet::from_iter(allowed.iter().copied());
    if object.keys().all(|key| allowed.contains(key.as_str())) {
        Ok(())
    } else {
        Err(input_invalid("secret contains unsupported fields"))
    }
}

fn validate_credential_metadata(metadata: &Value) -> Result<(), ManagedStoreError> {
    let Some(object) = metadata.as_object() else {
        return Err(input_invalid("metadata must be a JSON object"));
    };
    reject_secret_like_metadata_keys(metadata)?;
    let encoded = serde_json::to_vec(metadata)
        .map_err(|_| input_invalid("metadata must be JSON serializable"))?;
    if encoded.len() > 8192 {
        return Err(input_invalid("metadata must be at most 8192 bytes"));
    }
    for key in object.keys() {
        if secret_like_metadata_key(key) {
            return Err(input_invalid(
                "metadata must not contain secret-looking fields",
            ));
        }
        if !matches!(
            key.as_str(),
            "displayName" | "description" | "expiresAt" | "neverExpires" | "source"
        ) {
            return Err(input_invalid("metadata contains an unsupported field"));
        }
    }
    validate_optional_metadata_string(object, "displayName", 256)?;
    validate_optional_metadata_string(object, "description", 2048)?;
    credential_expiration::validate_expiration(metadata)
}

fn reject_secret_like_metadata_keys(value: &Value) -> Result<(), ManagedStoreError> {
    match value {
        Value::Object(object) => {
            for (key, value) in object {
                if secret_like_metadata_key(key) {
                    return Err(input_invalid(
                        "metadata must not contain secret-looking fields",
                    ));
                }
                reject_secret_like_metadata_keys(value)?;
            }
        }
        Value::Array(values) => {
            for value in values {
                reject_secret_like_metadata_keys(value)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn validate_optional_metadata_string(
    object: &serde_json::Map<String, Value>,
    field: &str,
    max_len: usize,
) -> Result<(), ManagedStoreError> {
    match object.get(field) {
        None | Some(Value::Null) => Ok(()),
        Some(Value::String(value)) if value.len() <= max_len => Ok(()),
        Some(_) => Err(input_invalid(format!(
            "metadata.{field} must be a string of at most {max_len} bytes"
        ))),
    }
}

fn secret_like_metadata_key(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "token" | "password" | "secret" | "authorization" | "cookie" | "key"
    )
}

fn execution_credential_from_secret(
    kind: &str,
    secret: Value,
) -> Result<ExecutionCredential, ManagedStoreError> {
    validate_credential_secret(kind, &secret).map_err(|error| match error {
        ManagedStoreError::InputInvalid(message) => ManagedStoreError::CredentialInvalid(message),
        other => other,
    })?;
    // Validation above guarantees each kind's non-empty string fields.
    let field = |name: &str| {
        secret
            .get(name)
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| {
                ManagedStoreError::CredentialInvalid(format!("secret.{name} is required"))
            })
    };
    match kind {
        "basic_api_token" => Ok(agent_access_provider::host::basic_credential(
            field("username")?,
            field("token")?,
        )),
        "bearer_token" => Ok(agent_access_provider::host::bearer_credential(field(
            "token",
        )?)),
        _ => Err(ManagedStoreError::CredentialInvalid(
            "unsupported credential kind".to_string(),
        )),
    }
}

/// A stored secret as the command credential a command import receives: the
/// `token` or `username_token` of its stored kind, validated as execution
/// validates it. The strings move out of `secret` into zeroizing storage.
fn command_credential_from_secret(
    kind: &str,
    mut secret: Value,
) -> Result<crate::imports::CommandCredential, ManagedStoreError> {
    validate_credential_secret(kind, &secret).map_err(|error| match error {
        ManagedStoreError::InputInvalid(message) => ManagedStoreError::CredentialInvalid(message),
        other => other,
    })?;
    let mut take = |name: &str| match secret
        .as_object_mut()
        .and_then(|object| object.remove(name))
    {
        Some(Value::String(value)) => Ok(value),
        _ => Err(ManagedStoreError::CredentialInvalid(format!(
            "secret.{name} is required"
        ))),
    };
    match kind {
        "basic_api_token" => {
            let username = take("username")?;
            Ok(crate::imports::CommandCredential::username_token(
                username,
                take("token")?,
            ))
        }
        "bearer_token" => Ok(crate::imports::CommandCredential::token(take("token")?)),
        _ => Err(ManagedStoreError::CredentialInvalid(
            "unsupported credential kind".to_string(),
        )),
    }
}

fn sign_in_status(status: Option<&str>) -> Result<SignInMethodStatus, ManagedStoreError> {
    match status {
        None => Ok(SignInMethodStatus::Absent),
        Some("active") => Ok(SignInMethodStatus::Active),
        Some("disabled") => Ok(SignInMethodStatus::Disabled),
        Some(_) => Err(ManagedStoreError::SchemaInvalid(
            "invalid login method status".into(),
        )),
    }
}

/// Select enrollment status only. No credential material is needed.
async fn sign_in_methods_by_principal(
    conn: &Session,
    principal_id: &str,
) -> Result<SignInMethods, ManagedStoreError> {
    let rows = conn
        .records(
            "SELECT method, status FROM principal_login_methods
             WHERE principal_id = $1
               AND (method = 'local_password' OR (method = 'oidc' AND external_provider = 'microsoft'))",
            bind![principal_id],
        )
        .await?;
    let mut summary = SignInMethods::default();
    for row in rows {
        let status = sign_in_status(Some(&row.get::<String>(1)?))?;
        if row.get::<String>(0)? == "local_password" {
            summary.local_password = status;
        } else {
            summary.microsoft = status;
        }
    }
    Ok(summary)
}

fn validate_local_password_write(
    request: &LocalPasswordWriteRequest,
) -> Result<(), ManagedStoreError> {
    validate_local_password_set_request(request)?;
    if request.password.len() < request.min_password_length {
        return Err(input_invalid(format!(
            "password must be at least {} bytes",
            request.min_password_length
        )));
    }
    Ok(())
}

/// Caller holds an immediate transaction and has checked the operation's state.
async fn write_local_password_tx(
    tx: &Session,
    request: &LocalPasswordWriteRequest,
    password_hash: &str,
    existing: Option<&LoginMethodRecord>,
) -> Result<LoginMethodRecord, ManagedStoreError> {
    let now = normalized_now_string();
    let method_id = existing
        .map(|method| method.login_method_id.clone())
        .unwrap_or_else(|| Uuid::new_v4().to_string());
    if existing.is_some() {
        tx.execute(
            "UPDATE principal_login_methods SET status = 'active', password_hash_phc = $2,
             password_set_at = $3, must_change_password = $4, updated_at = $3, updated_by = $5
             WHERE login_method_id = $1",
            bind![
                method_id,
                password_hash,
                now,
                request.password_change_required,
                request.actor
            ],
        )
        .await
        .map_err(sql_unavailable)?;
    } else {
        tx.execute(
            "INSERT INTO principal_login_methods
             (login_method_id, principal_id, method, external_provider, external_subject,
              status, password_hash_phc, password_set_at, must_change_password, created_at,
              updated_at, created_by, updated_by)
             VALUES ($1, $2, 'local_password', NULL, NULL, 'active', $3, $4, $5, $4, $4, $6, $6)",
            bind![
                method_id,
                request.principal_id,
                password_hash,
                now,
                request.password_change_required,
                request.actor
            ],
        )
        .await
        .map_err(sql_unavailable)?;
    }
    local_password_failures::clear_principal(tx, &request.principal_id).await?;
    revoke_browser_sessions_tx(
        tx,
        &request.principal_id,
        Some("local_password"),
        &request.actor,
        &now,
    )
    .await?;
    login_method_by_id(tx, &method_id).await
}

/// Account fields needed to resolve an existing token. Issuance policy,
/// sign-in methods and pending enrollments belong to their respective flows.
struct TokenPrincipal {
    kind: crate::PrincipalKind,
    role: PrincipalRole,
    self_service_enabled: bool,
}

fn active_token_principal(
    kind: String,
    status: String,
    role: String,
    self_service_enabled: i64,
) -> Result<TokenPrincipal, ManagedStoreError> {
    if status != "active" {
        return Err(ManagedStoreError::PrincipalDisabled);
    }
    let invalid = || ManagedStoreError::SchemaInvalid("invalid token principal access".into());
    let role = role.parse().map_err(|_| invalid())?;
    // Reject invalid flag values instead of treating any nonzero integer as true.
    let self_service_enabled = match self_service_enabled {
        0 => false,
        1 => true,
        _ => return Err(invalid()),
    };
    validate_principal_access(&kind, role, self_service_enabled).map_err(|_| invalid())?;
    Ok(TokenPrincipal {
        kind: crate::PrincipalKind::from_stored(&kind).ok_or_else(invalid)?,
        role,
        self_service_enabled,
    })
}

async fn principal_by_id(
    directory_on: bool,
    conn: &Session,
    principal_id: &str,
) -> Result<PrincipalRecord, ManagedStoreError> {
    let mut principal = principal_by_id_without_groups(conn, principal_id).await?;
    let membership =
        effective_membership_at_conn(directory_on, conn, principal_id, &normalized_now_string())
            .await?;
    principal.groups = membership.groups;
    Ok(principal)
}

async fn principal_by_id_without_groups(
    conn: &Session,
    principal_id: &str,
) -> Result<PrincipalRecord, ManagedStoreError> {
    // The configured mode and child contexts must come from one read snapshot.
    let mut principal = conn
        .fetch_optional(
            "SELECT principal_id, kind, display_name, email, external_subject, status,
                created_at, updated_at, disabled_at, created_by, role, self_service_enabled, agent_token_issuance
         FROM principals
         WHERE principal_id = $1",
            bind![principal_id],
            principal_from_row,
        ).await
        .map_err(sql_unavailable)?
        .ok_or(ManagedStoreError::PrincipalNotFound)?;
    hydrate_principal_issuance(conn, &mut principal).await?;
    principal.sign_in_methods = sign_in_methods_by_principal(conn, principal_id).await?;
    principal.microsoft_enrollment = microsoft_enrollments::read(conn, principal_id).await?;
    Ok(principal)
}

async fn hydrate_principal_issuance(
    conn: &Session,
    principal: &mut PrincipalRecord,
) -> Result<(), ManagedStoreError> {
    principal.agent_token_issuance = PrincipalAgentTokenIssuanceSetting::new(
        principal.agent_token_issuance.mode,
        agent_token_issuance::load_contexts(conn, true, &principal.principal_id).await?,
    )
    .map_err(|_| agent_token_issuance::invalid_stored_policy())?;
    Ok(())
}
async fn hydrate_group_issuance(
    conn: &Session,
    group: &mut GroupRecord,
) -> Result<(), ManagedStoreError> {
    group.agent_token_issuance = GroupAgentTokenIssuanceSetting::new(
        group.agent_token_issuance.mode,
        agent_token_issuance::load_contexts(conn, false, &group.group_id).await?,
    )
    .map_err(|_| agent_token_issuance::invalid_stored_policy())?;
    Ok(())
}
fn principal_from_row(row: &Record) -> Decoded<PrincipalRecord> {
    Ok(PrincipalRecord {
        sign_in_methods: SignInMethods::default(),
        microsoft_enrollment: None,
        principal_id: row.get(0)?,
        kind: row.get(1)?,
        display_name: row.get(2)?,
        email: row.get(3)?,
        external_subject: row.get(4)?,
        status: row.get(5)?,
        groups: Vec::new(),
        role: row
            .get::<String>(10)?
            .parse()
            .map_err(|_| DriverError::failed())?,
        self_service_enabled: row.get(11)?,
        agent_token_issuance: PrincipalAgentTokenIssuanceSetting {
            mode: row
                .get::<String>(12)?
                .parse()
                .map_err(|_| DriverError::failed())?,
            allowed_execution_contexts: Vec::new(),
        },
        created_at: row.get(6)?,
        updated_at: row.get(7)?,
        disabled_at: row.get(8)?,
        created_by: row.get(9)?,
    })
}

async fn policy_revision(conn: &Session) -> Result<ManagedPolicyRevision, ManagedStoreError> {
    let revision: Option<(i64, String, String)> = conn
        .fetch_optional(
            "SELECT generation, updated_at, updated_by
             FROM policy_revisions
             WHERE id = 1",
            bind![],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .await
        .map_err(sql_unavailable)?;
    let Some((generation, updated_at, updated_by)) = revision else {
        return Err(ManagedStoreError::SchemaInvalid(
            "policy revision row is missing".to_string(),
        ));
    };
    let generation = u64::try_from(generation).map_err(|_| {
        ManagedStoreError::SchemaInvalid("policy revision generation is invalid".to_string())
    })?;
    Ok(ManagedPolicyRevision {
        generation,
        updated_at,
        updated_by,
    })
}

/// Load active policy rows in the caller's transaction.
pub(crate) async fn active_policy_grants_at_conn(
    conn: &Session,
) -> Result<Vec<ManagedPolicyGrantRecord>, ManagedStoreError> {
    policy_grants(conn, Some("active")).await
}

// Ordered child projections keep all grants in one server exchange.
// Joining both child tables directly would multiply subjects by contexts.
const POLICY_GRANT_PROJECTION: &str = "SELECT g.grant_id, g.grant_order, g.service, g.actions_json,
            g.resources_json, g.credential_mode, g.priority, g.status, g.description,
            g.version, g.created_at, g.created_by, g.updated_at, g.updated_by,
            g.disabled_at, g.deleted_at,
            ARRAY(SELECT subject FROM policy_grant_subjects WHERE grant_id=g.grant_id
                  ORDER BY subject_order),
            ARRAY(SELECT execution_context FROM policy_grant_contexts WHERE grant_id=g.grant_id
                  ORDER BY context_order),
            ARRAY(SELECT context_order FROM policy_grant_contexts WHERE grant_id=g.grant_id
                  ORDER BY context_order)
     FROM policy_grants g";

async fn policy_grants(
    conn: &Session,
    status: Option<&str>,
) -> Result<Vec<ManagedPolicyGrantRecord>, ManagedStoreError> {
    let statement =
        format!("{POLICY_GRANT_PROJECTION} WHERE $1 IS NULL OR g.status=$1 ORDER BY g.grant_order");
    conn.records(&statement, bind![status])
        .await?
        .iter()
        .map(policy_grant_from_row)
        .collect()
}

async fn policy_subject_catalog(
    conn: &Session,
) -> Result<ManagedPolicySubjectCatalog, ManagedStoreError> {
    let principals = {
        let statement = "SELECT principal_id FROM principals ORDER BY principal_id";
        let rows = conn
            .fetch(statement, bind![], |row| row.get::<String>(0))
            .await
            .map_err(sql_unavailable)?;
        collect_rows(rows)?.into_iter().collect()
    };
    let groups = {
        let statement = "SELECT group_id FROM groups ORDER BY group_id";
        let rows = conn
            .fetch(statement, bind![], |row| row.get::<String>(0))
            .await
            .map_err(sql_unavailable)?;
        collect_rows(rows)?.into_iter().collect()
    };
    Ok(ManagedPolicySubjectCatalog { principals, groups })
}

async fn policy_grant_by_id(
    conn: &Session,
    grant_id: &str,
) -> Result<ManagedPolicyGrantRecord, ManagedStoreError> {
    let statement = format!("{POLICY_GRANT_PROJECTION} WHERE g.grant_id=$1");
    let rows = conn.records(&statement, bind![grant_id]).await?;
    policy_grant_from_row(rows.first().ok_or(ManagedStoreError::PolicyGrantNotFound)?)
}

fn policy_grant_actions(json: &str) -> Result<Vec<String>, ManagedStoreError> {
    serde_json::from_str(json).map_err(|_| {
        ManagedStoreError::SchemaInvalid("policy grant actions are malformed".to_string())
    })
}

fn policy_grant_from_row(row: &Record) -> Result<ManagedPolicyGrantRecord, ManagedStoreError> {
    let grant_id: String = row.get(0)?;
    let status: String = row.get(7)?;
    let subjects: Vec<String> = row.get(16)?;
    let execution_contexts: Vec<String> = row.get(17)?;
    let orders: Vec<i64> = row.get(18)?;
    if subjects.is_empty() && status == "active" {
        return Err(ManagedStoreError::SchemaInvalid(format!(
            "active policy grant {grant_id} has no subjects"
        )));
    }
    if execution_contexts.is_empty() {
        return Err(ManagedStoreError::SchemaInvalid(format!(
            "policy grant {grant_id} has no execution contexts"
        )));
    }
    if execution_contexts.len() > EXECUTION_CONTEXT_MAX_VALUES {
        return Err(ManagedStoreError::SchemaInvalid(format!(
            "policy grant {grant_id} has too many execution contexts"
        )));
    }
    if orders.len() != execution_contexts.len()
        || orders
            .iter()
            .enumerate()
            .any(|(i, order)| usize::try_from(*order) != Ok(i))
        || execution_contexts
            .iter()
            .any(|v| !is_valid_execution_context_value(v))
    {
        return Err(ManagedStoreError::SchemaInvalid(format!(
            "policy grant {grant_id} execution contexts are malformed"
        )));
    }
    let actions = policy_grant_actions(&row.get::<String>(3)?)?;
    let crate::ObjectOnly(resources) =
        serde_json::from_str(&row.get::<String>(4)?).map_err(|_| {
            ManagedStoreError::SchemaInvalid(
                "policy grant resource scopes are malformed".to_string(),
            )
        })?;
    Ok(ManagedPolicyGrantRecord {
        grant_id,
        subjects,
        execution_contexts,
        grant_order: row.get(1)?,
        service: row.get(2)?,
        actions,
        resources,
        credential_mode: row.get(5)?,
        priority: row.get(6)?,
        status,
        description: row.get(8)?,
        version: row.get(9)?,
        created_at: row.get(10)?,
        created_by: row.get(11)?,
        updated_at: row.get(12)?,
        updated_by: row.get(13)?,
        disabled_at: row.get(14)?,
        deleted_at: row.get(15)?,
    })
}

async fn policy_grant_exists(conn: &Session, grant_id: &str) -> Result<bool, ManagedStoreError> {
    let count: i64 = conn
        .fetch_one(
            "SELECT COUNT(1) FROM policy_grants WHERE grant_id = $1",
            bind![grant_id],
            |row| row.get(0),
        )
        .await
        .map_err(sql_unavailable)?;
    Ok(count > 0)
}

async fn next_policy_grant_order(conn: &Session) -> Result<i64, ManagedStoreError> {
    conn.fetch_one(
        "SELECT COALESCE(MAX(grant_order), -1) + 1 FROM policy_grants",
        bind![],
        |row| row.get(0),
    )
    .await
    .map_err(sql_unavailable)
}

fn next_policy_revision(
    previous: &ManagedPolicyRevision,
    updated_at: &str,
    updated_by: &str,
) -> Result<ManagedPolicyRevision, ManagedStoreError> {
    let generation = previous.generation.checked_add(1).ok_or_else(|| {
        ManagedStoreError::SchemaInvalid("policy generation overflow".to_string())
    })?;
    Ok(ManagedPolicyRevision {
        generation,
        updated_at: updated_at.to_string(),
        updated_by: updated_by.to_string(),
    })
}

fn ensure_policy_grant_version(
    grant: &ManagedPolicyGrantRecord,
    expected_version: i64,
) -> Result<(), ManagedStoreError> {
    if grant.version != expected_version {
        return Err(ManagedStoreError::VersionConflict);
    }
    Ok(())
}

/// Both sets come from one read under the transaction guard. A disabled
/// grant still has retained references, so include it in the baseline.
struct PolicyCandidate {
    previous: Vec<ManagedPolicyGrantRecord>,
    active: Vec<ManagedPolicyGrantRecord>,
}

async fn policy_candidate(
    conn: &Session,
    replacement: &ManagedPolicyGrantRecord,
) -> Result<PolicyCandidate, ManagedStoreError> {
    let previous = policy_grants(conn, None).await?;
    let mut active: Vec<_> = previous
        .iter()
        .filter(|grant| grant.status == "active" && grant.grant_id != replacement.grant_id)
        .cloned()
        .collect();
    if replacement.status == "active" {
        active.push(replacement.clone());
    }
    active.sort_by_key(|grant| grant.grant_order);
    Ok(PolicyCandidate { previous, active })
}

fn policy_grant_json<T: Serialize>(value: &T, label: &str) -> Result<String, ManagedStoreError> {
    serde_json::to_string(value).map_err(|_| input_invalid(format!("{label} is not serializable")))
}

async fn insert_policy_grant(
    conn: &Session,
    grant: &ManagedPolicyGrantRecord,
) -> Result<(), ManagedStoreError> {
    let actions_json = policy_grant_json(&grant.actions, "actions")?;
    let resources_json = policy_grant_json(&grant.resources, "resources")?;
    conn.execute(
        "INSERT INTO policy_grants
         (grant_id, grant_order, service, actions_json, resources_json,
          credential_mode, priority, status, description, version, created_at, created_by,
          updated_at, updated_by, disabled_at, deleted_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)",
        bind![
            grant.grant_id,
            grant.grant_order,
            grant.service,
            actions_json,
            resources_json,
            grant.credential_mode,
            grant.priority,
            grant.status,
            grant.description,
            grant.version,
            grant.created_at,
            grant.created_by,
            grant.updated_at,
            grant.updated_by,
            grant.disabled_at,
            grant.deleted_at,
        ],
    )
    .await
    .map_err(sql_unavailable)?;
    insert_policy_grant_subjects(conn, grant).await?;
    insert_policy_grant_contexts(conn, grant).await?;
    Ok(())
}

async fn insert_policy_grant_subjects(
    conn: &Session,
    grant: &ManagedPolicyGrantRecord,
) -> Result<(), ManagedStoreError> {
    for (index, subject) in grant.subjects.iter().enumerate() {
        let subject_order = i64::try_from(index).map_err(|_| {
            ManagedStoreError::SchemaInvalid("policy grant subject order overflow".to_string())
        })?;
        conn.execute(
            "INSERT INTO policy_grant_subjects (grant_id, subject, subject_order)
             VALUES ($1, $2, $3)",
            bind![grant.grant_id, subject, subject_order],
        )
        .await
        .map_err(sql_unavailable)?;
    }
    Ok(())
}

async fn insert_policy_grant_contexts(
    conn: &Session,
    grant: &ManagedPolicyGrantRecord,
) -> Result<(), ManagedStoreError> {
    for (index, execution_context) in grant.execution_contexts.iter().enumerate() {
        let context_order = i64::try_from(index).map_err(|_| {
            ManagedStoreError::SchemaInvalid(
                "policy grant execution context order overflow".to_string(),
            )
        })?;
        conn.execute(
            "INSERT INTO policy_grant_contexts
             (grant_id, execution_context, context_order)
             VALUES ($1, $2, $3)",
            bind![grant.grant_id, execution_context, context_order],
        )
        .await
        .map_err(sql_unavailable)?;
    }
    Ok(())
}

async fn update_policy_grant_record(
    conn: &Session,
    grant: &ManagedPolicyGrantRecord,
) -> Result<(), ManagedStoreError> {
    let actions_json = policy_grant_json(&grant.actions, "actions")?;
    let resources_json = policy_grant_json(&grant.resources, "resources")?;
    let updated = conn
        .execute(
            "UPDATE policy_grants
             SET service = $2,
                 actions_json = $3,
                 resources_json = $4,
                 credential_mode = $5,
                 priority = $6,
                 status = $7,
                 description = $8,
                 version = $9,
                 updated_at = $10,
                 updated_by = $11,
                 disabled_at = $12,
                 deleted_at = $13
             WHERE grant_id = $1",
            bind![
                grant.grant_id,
                grant.service,
                actions_json,
                resources_json,
                grant.credential_mode,
                grant.priority,
                grant.status,
                grant.description,
                grant.version,
                grant.updated_at,
                grant.updated_by,
                grant.disabled_at,
                grant.deleted_at,
            ],
        )
        .await
        .map_err(sql_unavailable)?;
    if updated == 0 {
        return Err(ManagedStoreError::VersionConflict);
    }
    conn.execute(
        "DELETE FROM policy_grant_subjects WHERE grant_id = $1",
        bind![grant.grant_id],
    )
    .await
    .map_err(sql_unavailable)?;
    insert_policy_grant_subjects(conn, grant).await?;
    conn.execute(
        "DELETE FROM policy_grant_contexts WHERE grant_id = $1",
        bind![grant.grant_id],
    )
    .await
    .map_err(sql_unavailable)?;
    insert_policy_grant_contexts(conn, grant).await?;
    Ok(())
}

async fn update_policy_revision(
    conn: &Session,
    revision: &ManagedPolicyRevision,
) -> Result<(), ManagedStoreError> {
    let generation = i64::try_from(revision.generation).map_err(|_| {
        ManagedStoreError::SchemaInvalid("policy generation is too large".to_string())
    })?;
    let updated = conn
        .execute(
            "UPDATE policy_revisions
             SET generation = $1, updated_at = $2, updated_by = $3
             WHERE id = 1",
            bind![generation, revision.updated_at, revision.updated_by],
        )
        .await
        .map_err(sql_unavailable)?;
    if updated != 1 {
        return Err(ManagedStoreError::SchemaInvalid(
            "policy revision row is missing".to_string(),
        ));
    }
    Ok(())
}

async fn finalize_policy_mutation<F, P>(
    tx: &Session,
    previous_revision: ManagedPolicyRevision,
    revision: ManagedPolicyRevision,
    candidate: PolicyCandidate,
    inactive_validation_grant: Option<ManagedPolicyGrantRecord>,
    mut validate_candidate: F,
    persist: P,
) -> Result<ManagedPolicyMutationResult, ManagedStoreError>
where
    F: FnMut(
        &[ManagedPolicyGrantRecord],
        ManagedGrantValidation<'_>,
        &ManagedPolicySubjectCatalog,
        &ManagedResourceCatalog,
    ) -> Result<(), ManagedStoreError>,
    P: AsyncFnOnce(
        &Session,
        &ManagedPolicyRevision,
    ) -> Result<ManagedPolicyGrantRecord, ManagedStoreError>,
{
    let PolicyCandidate {
        previous,
        active: active_grants,
    } = candidate;
    let validation = ManagedGrantValidation {
        revision: &revision,
        previous: &previous,
    };
    let subjects = policy_subject_catalog(tx).await?;
    let catalog = resource_catalog(tx).await?;
    validate_grant_resource_references(&active_grants, &catalog)?;
    validate_candidate(&active_grants, validation, &subjects, &catalog)?;
    if let Some(grant) = inactive_validation_grant.as_ref() {
        validate_grant_resource_references(std::slice::from_ref(grant), &catalog)?;
        validate_candidate(std::slice::from_ref(grant), validation, &subjects, &catalog)?;
    }
    let grant = persist(tx, &revision).await?;
    Ok(ManagedPolicyMutationResult {
        catalog,
        previous_revision,
        revision,
        grant,
        active_grants,
    })
}

/// A transferred observation can confer ordinary access only until its
/// first deadline. Only a current Graph confirmation qualifies for keys.
fn microsoft_contributions(directory_on: bool) -> String {
    microsoft_contribution_rows(MembershipRead::Live { directory_on })
}

enum MembershipRead {
    Live { directory_on: bool },
    Preload,
}

/// A standby loads the same eligible sources before the runtime is active.
/// Defer the directory setting and the time comparison to each snapshot hit.
/// Retain the live query's distinction between no deadline and no evidence.
fn microsoft_contribution_rows(read: MembershipRead) -> String {
    let (directory_on, directory_enabled, unexpired) = match read {
        MembershipRead::Live { directory_on } => (directory_on, "$2 = 1", "> $1"),
        MembershipRead::Preload => (true, "TRUE", "IS NOT NULL"),
    };
    let confirmed = if directory_on {
        "(ps.directory_applied=1 AND epg.directory_confirmed=1 AND epg.transition_until IS NULL)"
    } else {
        "FALSE"
    };
    format!(
        "
 SELECT lm.principal_id, b.group_id, b.binding_id, b.external_group_id,
        epg.observed_at,
        CASE WHEN {confirmed} THEN NULL
             WHEN epg.transition_until IS NOT NULL
             THEN LEAST(epg.transition_until, epg.valid_until)
             WHEN rs.valid_until IS NULL OR epg.valid_until IS NULL THEN NULL ELSE LEAST(rs.valid_until, epg.valid_until) END AS valid_until,
        {confirmed} AS directory_applied
 FROM principal_login_methods lm
 JOIN external_principal_groups epg ON epg.login_method_id=lm.login_method_id
 JOIN external_group_bindings b ON b.binding_id=epg.binding_id
 JOIN oidc_provider_state ps ON ps.provider_id='microsoft'
 LEFT JOIN oidc_membership_refresh_state rs ON rs.login_method_id=lm.login_method_id
 WHERE lm.method='oidc' AND lm.external_provider='microsoft' AND lm.status='active'
   AND ps.enabled=1 AND b.status='active'
   AND ((({directory_enabled}) AND {confirmed})
        OR (epg.transition_until {unexpired} AND (epg.valid_until IS NULL OR epg.valid_until {unexpired}))
        OR (epg.transition_until IS NULL AND epg.directory_confirmed=0 AND ps.directory_applied=0
            AND rs.groups_received=1
            AND ((rs.valid_until {unexpired} AND epg.valid_until {unexpired})
              OR (ps.external_membership_ttl_s IS NULL AND rs.valid_until IS NULL AND epg.valid_until IS NULL))))"
    )
}

/// Active groups available to keys and the identity-token resolver. Their
/// directory contribution starts only once the on transition has committed.
fn key_groups_sql(directory_on: bool) -> String {
    key_groups_sql_for(directory_on, "$3")
}

fn key_groups_sql_for(directory_on: bool, subject: &'static str) -> String {
    let contributions = microsoft_contributions(directory_on);
    format!(
        "SELECT g.group_id FROM groups g JOIN (
        SELECT group_id FROM principal_groups WHERE principal_id={subject}
        UNION SELECT group_id FROM ({contributions})
              WHERE principal_id={subject} AND ($2 = 1) AND directory_applied
     ) held USING(group_id) WHERE g.status='active'"
    )
}
async fn group_by_id(
    directory_on: bool,
    conn: &Session,
    group_id: &str,
) -> Result<GroupRecord, ManagedStoreError> {
    let resolved_at = normalized_now_string();
    let contributions = microsoft_contributions(directory_on);
    let mut group = conn.fetch_optional(
        &format!("WITH effective(principal_id, group_id) AS (
           SELECT principal_id, group_id FROM principal_groups
           UNION
           SELECT principal_id, group_id FROM ({contributions})
         )
         SELECT g.group_id, g.display_name, g.description, g.status, g.created_at,
                g.created_by, g.updated_at, g.updated_by, g.disabled_at,
                COUNT(e.principal_id) AS member_count, g.auto_enroll_new_microsoft_users, g.agent_token_issuance
         FROM groups g
         LEFT JOIN effective e ON e.group_id = g.group_id
         WHERE g.group_id = $3
         GROUP BY g.group_id, g.display_name, g.description, g.status, g.created_at,
                  g.created_by, g.updated_at, g.updated_by, g.disabled_at,
                  g.auto_enroll_new_microsoft_users, g.agent_token_issuance"),
        bind![resolved_at, directory_on, group_id],
        group_from_row,
    ).await
    .map_err(sql_unavailable)?
    .ok_or(ManagedStoreError::GroupNotFound)?;
    hydrate_group_issuance(conn, &mut group).await?;
    Ok(group)
}

async fn require_manual_membership(conn: &Session, group: &str) -> Result<(), ManagedStoreError> {
    let linked: bool = conn
        .fetch_one(
            "SELECT EXISTS(SELECT 1 FROM external_group_bindings WHERE group_id=$1)",
            bind![group],
            |row| row.get(0),
        )
        .await
        .map_err(sql_unavailable)?;
    if linked {
        Err(ManagedStoreError::GroupMembershipManagedByMicrosoft)
    } else {
        Ok(())
    }
}

async fn group_exists(conn: &Session, group_id: &str) -> Result<bool, ManagedStoreError> {
    let exists: Option<i64> = conn
        .fetch_optional(
            "SELECT 1 FROM groups WHERE group_id = $1 LIMIT 1",
            bind![group_id],
            |row| row.get(0),
        )
        .await
        .map_err(sql_unavailable)?;
    Ok(exists.is_some())
}

fn group_from_row(row: &Record) -> Decoded<GroupRecord> {
    let member_count: i64 = row.get(9)?;
    Ok(GroupRecord {
        group_id: row.get(0)?,
        display_name: row.get(1)?,
        description: row.get(2)?,
        status: row.get(3)?,
        created_at: row.get(4)?,
        created_by: row.get(5)?,
        updated_at: row.get(6)?,
        updated_by: row.get(7)?,
        disabled_at: row.get(8)?,
        member_count: member_count as u64,
        auto_enroll_new_microsoft_users: row.get(10)?,
        agent_token_issuance: GroupAgentTokenIssuanceSetting {
            mode: row
                .get::<String>(11)?
                .parse()
                .map_err(|_| DriverError::failed())?,
            allowed_execution_contexts: Vec::new(),
        },
    })
}

async fn active_admin_principal_count(conn: &Session) -> Result<u64, ManagedStoreError> {
    let count: i64 = conn
        .fetch_one(
            "SELECT COUNT(1)
             FROM principals p
             WHERE p.kind = 'user' AND p.status = 'active' AND p.role = 'admin'",
            bind![],
            |row| row.get(0),
        )
        .await
        .map_err(sql_unavailable)?;
    Ok(count as u64)
}

async fn principal_is_active_admin(
    conn: &Session,
    principal_id: &str,
) -> Result<bool, ManagedStoreError> {
    let exists: Option<i64> = conn
        .fetch_optional(
            "SELECT 1
             FROM principals p
             WHERE p.principal_id = $1 AND p.kind = 'user'
                   AND p.status = 'active' AND p.role = 'admin'
             LIMIT 1",
            bind![principal_id],
            |row| row.get(0),
        )
        .await
        .map_err(sql_unavailable)?;
    Ok(exists.is_some())
}

async fn principal_groups(
    directory_on: bool,
    conn: &Session,
    principal_id: &str,
) -> Result<Vec<String>, ManagedStoreError> {
    Ok(
        effective_membership_at_conn(directory_on, conn, principal_id, &normalized_now_string())
            .await?
            .groups,
    )
}

/// Resolve current policy membership on an already-open store connection,
/// including expiry of externally supplied group evidence.
pub(crate) async fn principal_policy_groups(
    directory_on: bool,
    conn: &Session,
    principal_id: &str,
) -> Result<Vec<String>, ManagedStoreError> {
    Ok(
        effective_membership_at_conn(directory_on, conn, principal_id, &normalized_now_string())
            .await?
            .policy_groups,
    )
}

/// The stored kind of `principal_id` on `conn`; `None` for a principal the
/// store does not hold, such as a configured static principal.
pub(crate) async fn principal_kind_at_conn(
    conn: &Session,
    principal_id: &str,
) -> Result<Option<crate::PrincipalKind>, ManagedStoreError> {
    let kind: Option<String> = conn
        .fetch_optional(
            "SELECT kind FROM principals WHERE principal_id = $1",
            bind![principal_id],
            |row| row.get(0),
        )
        .await
        .map_err(sql_unavailable)?;
    Ok(kind.as_deref().and_then(crate::PrincipalKind::from_stored))
}

#[derive(Default)]
struct MembershipContributions {
    local: Option<LocalMembershipContributionRecord>,
    microsoft: Vec<MicrosoftMembershipContributionRecord>,
}

impl MembershipContributions {
    fn membership(self, group_id: String) -> EffectiveGroupMembershipRecord {
        let source = match (self.local.is_some(), self.microsoft.is_empty()) {
            (true, false) => "local_and_microsoft",
            (true, true) => "local",
            (false, false) => "microsoft",
            (false, true) => unreachable!("effective membership has at least one contribution"),
        };
        EffectiveGroupMembershipRecord {
            group_id,
            effective: true,
            source: source.to_string(),
            local: self.local,
            microsoft: self.microsoft,
        }
    }
}

fn microsoft_contribution(
    row: &Record,
    binding_id: String,
    start: usize,
) -> Decoded<MicrosoftMembershipContributionRecord> {
    Ok(MicrosoftMembershipContributionRecord {
        binding_id,
        external_group_id: row.get(start)?,
        observed_at: row.get(start + 1)?,
        valid_until: row.get(start + 2)?,
        current: true,
    })
}

async fn effective_membership_at_conn(
    directory_on: bool,
    conn: &Session,
    principal_id: &str,
    resolved_at: &str,
) -> Result<EffectiveMembershipRecord, ManagedStoreError> {
    let mut details = BTreeMap::<String, MembershipContributions>::new();
    let mut policy_groups = BTreeSet::<String>::new();
    let local = "SELECT g.group_id, g.status, pg.created_at, pg.created_by
             FROM principal_groups pg JOIN groups g ON g.group_id = pg.group_id
             WHERE pg.principal_id = $1 ORDER BY g.group_id";
    let rows = conn
        .fetch(local, bind![principal_id], |row| {
            Ok((
                row.get::<String>(0)?,
                row.get::<String>(1)?,
                row.get::<String>(2)?,
                row.get::<String>(3)?,
            ))
        })
        .await
        .map_err(sql_unavailable)?;
    for row in rows {
        let (group_id, group_status, added_at, added_by) = row.map_err(sql_unavailable)?;
        if group_status == "active" {
            policy_groups.insert(group_id.clone());
        }
        details.entry(group_id).or_default().local =
            Some(LocalMembershipContributionRecord { added_at, added_by });
    }
    let contributions = microsoft_contributions(directory_on);
    let external = &format!(
        "SELECT g.group_id, g.status, c.binding_id, c.external_group_id, c.observed_at, c.valid_until
         FROM ({contributions}) c JOIN groups g USING(group_id)
         WHERE c.principal_id=$3 ORDER BY g.group_id, c.binding_id"
    );
    let rows = conn
        .fetch(
            external,
            bind![resolved_at, directory_on, principal_id],
            |row| {
                Ok((
                    row.get::<String>(0)?,
                    row.get::<String>(1)?,
                    microsoft_contribution(row, row.get(2)?, 3)?,
                ))
            },
        )
        .await
        .map_err(sql_unavailable)?;
    for row in rows {
        let (group_id, group_status, contribution) = row.map_err(sql_unavailable)?;
        if group_status == "active" {
            policy_groups.insert(group_id.clone());
        }
        details
            .entry(group_id)
            .or_default()
            .microsoft
            .push(contribution);
    }
    let details = details
        .into_iter()
        .map(|(group_id, evidence)| evidence.membership(group_id))
        .collect::<Vec<_>>();
    let groups = details
        .iter()
        .map(|detail| detail.group_id.clone())
        .collect();
    let policy_groups = policy_groups.into_iter().collect();
    Ok(EffectiveMembershipRecord {
        groups,
        policy_groups,
        details,
    })
}

async fn broker_token_by_id(
    conn: &Session,
    token_id: &str,
) -> Result<BrokerTokenRecord, ManagedStoreError> {
    conn.fetch_optional(
        "SELECT token_id, token_hash, principal_id, name, token_class, scopes_json,
                created_at, expires_at, revoked_at, revoked_by, paused_at, paused_by,
                last_used_at, created_by
         FROM broker_tokens
         WHERE token_id = $1",
        bind![token_id],
        broker_token_from_row,
    )
    .await
    .map_err(sql_unavailable)?
    .ok_or(ManagedStoreError::BrokerTokenNotFound)
}

async fn broker_token_by_id_principal_class(
    conn: &Session,
    token_id: &str,
    principal_id: &str,
    token_class: BrokerTokenClass,
) -> Result<BrokerTokenRecord, ManagedStoreError> {
    conn.fetch_optional(
        "SELECT token_id, token_hash, principal_id, name, token_class, scopes_json,
                created_at, expires_at, revoked_at, revoked_by, paused_at, paused_by,
                last_used_at, created_by
         FROM broker_tokens
         WHERE token_id = $1
           AND principal_id = $2
           AND token_class = $3",
        bind![token_id, principal_id, token_class.as_str()],
        broker_token_from_row,
    )
    .await
    .map_err(sql_unavailable)?
    .ok_or(ManagedStoreError::BrokerTokenNotFound)
}

async fn broker_token_by_hash(
    conn: &Session,
    token_hash: &str,
) -> Result<Option<BrokerTokenRecord>, ManagedStoreError> {
    conn.fetch_optional(
        "SELECT token_id, token_hash, principal_id, name, token_class, scopes_json,
                created_at, expires_at, revoked_at, revoked_by, paused_at, paused_by,
                last_used_at, created_by
         FROM broker_tokens
         WHERE token_hash = $1",
        bind![token_hash],
        broker_token_from_row,
    )
    .await
    .map_err(sql_unavailable)
}

#[derive(Clone, Copy)]
enum TokenPauseTransition {
    Pause,
    Resume,
}

async fn transition_agent_token_pause_tx(
    tx: &Session,
    token_id: &str,
    principal_id: Option<&str>,
    actor: &str,
    now: &str,
    transition: TokenPauseTransition,
    catalog: Option<&ManagedResourceCatalog>,
) -> Result<BrokerTokenRecord, ManagedStoreError> {
    let record = broker_token_by_id(tx, token_id).await?;
    ensure_agent_token_transition_scope(&record, principal_id)?;
    ensure_agent_token_transition_not_terminal(&record)?;
    if matches!(transition, TokenPauseTransition::Resume) {
        validate_token_resource_references(tx, &record.scopes, catalog).await?;
    }

    let already_desired = match transition {
        TokenPauseTransition::Pause => record.paused_at.is_some(),
        TokenPauseTransition::Resume => record.paused_at.is_none(),
    };
    if already_desired {
        return Ok(record);
    }

    // Expiry was checked as a parsed instant under the exclusive guard.
    // Match the original literal here, including any imported offset.
    let changed = match transition {
        TokenPauseTransition::Pause => {
            tx.execute(
                "UPDATE broker_tokens
             SET paused_at = $2, paused_by = $3
             WHERE token_id = $1
               AND paused_at IS NULL
               AND revoked_at IS NULL
               AND expires_at IS NOT DISTINCT FROM $4",
                bind![token_id, now, actor, record.expires_at],
            )
            .await
        }
        TokenPauseTransition::Resume => {
            tx.execute(
                "UPDATE broker_tokens
             SET paused_at = NULL, paused_by = NULL
             WHERE token_id = $1
               AND paused_at IS NOT NULL
               AND revoked_at IS NULL
               AND expires_at IS NOT DISTINCT FROM $2",
                bind![token_id, record.expires_at],
            )
            .await
        }
    }
    .map_err(sql_unavailable)?;

    let result = broker_token_by_id(tx, token_id).await?;
    ensure_agent_token_transition_scope(&result, principal_id)?;
    if changed == 0 {
        ensure_agent_token_transition_not_terminal(&result)?;
        let reached_desired = match transition {
            TokenPauseTransition::Pause => result.paused_at.is_some(),
            TokenPauseTransition::Resume => result.paused_at.is_none(),
        };
        if !reached_desired {
            return Err(ManagedStoreError::BrokerTokenStateConflict);
        }
    }
    Ok(result)
}

fn ensure_agent_token_transition_scope(
    record: &BrokerTokenRecord,
    principal_id: Option<&str>,
) -> Result<(), ManagedStoreError> {
    if record.token_class != BrokerTokenClass::AgentInvoke
        || principal_id.is_some_and(|principal_id| principal_id != record.principal_id)
    {
        Err(ManagedStoreError::BrokerTokenNotFound)
    } else {
        Ok(())
    }
}

fn ensure_agent_token_transition_not_terminal(
    record: &BrokerTokenRecord,
) -> Result<(), ManagedStoreError> {
    if record.revoked_at.is_some() || timestamp_is_past(record.expires_at.as_deref()) {
        Err(ManagedStoreError::BrokerTokenStateConflict)
    } else {
        Ok(())
    }
}

fn broker_token_from_row(row: &Record) -> Decoded<BrokerTokenRecord> {
    let token_class_raw: String = row.get(4)?;
    let scopes_raw: String = row.get(5)?;
    let token_class = token_class_raw
        .parse()
        .map_err(|()| DriverError::failed())?;
    let scopes = serde_json::from_str(&scopes_raw).map_err(|_| DriverError::failed())?;
    let paused_at: Option<String> = row.get(10)?;
    let paused_by: Option<String> = row.get(11)?;
    if paused_at.is_some() != paused_by.is_some()
        || paused_at
            .as_deref()
            .is_some_and(|value| DateTime::parse_from_rfc3339(value).is_err())
        || paused_by
            .as_deref()
            .is_some_and(|value| validate_actor(value).is_err())
    {
        return Err(DriverError::failed());
    }
    Ok(BrokerTokenRecord {
        token_id: row.get(0)?,
        token_hash: row.get(1)?,
        principal_id: row.get(2)?,
        name: row.get(3)?,
        token_class,
        scopes,
        created_at: row.get(6)?,
        expires_at: row.get(7)?,
        revoked_at: row.get(8)?,
        revoked_by: row.get(9)?,
        paused_at,
        paused_by,
        last_used_at: row.get(12)?,
        created_by: row.get(13)?,
    })
}

async fn browser_session_token_exists(
    conn: &Session,
    token_id: &str,
) -> Result<bool, ManagedStoreError> {
    conn.fetch_one(
        "SELECT EXISTS(SELECT 1 FROM browser_sessions WHERE token_id = $1)",
        bind![token_id],
        |row| row.get::<bool>(0),
    )
    .await
    .map_err(sql_unavailable)
}

async fn login_method_by_id(
    conn: &Session,
    login_method_id: &str,
) -> Result<LoginMethodRecord, ManagedStoreError> {
    let mut record = conn
        .fetch_optional(
            "SELECT login_method_id, principal_id, method, external_provider, external_subject,
                status, password_set_at, must_change_password, created_at, updated_at,
                created_by, updated_by
         FROM principal_login_methods
         WHERE login_method_id = $1",
            bind![login_method_id],
            login_method_from_row,
        )
        .await
        .map_err(sql_unavailable)?
        .ok_or_else(|| input_invalid("login method is not configured"))?;
    local_password_failures::attach_lockout(conn, &mut record).await?;
    Ok(record)
}

async fn oidc_provider_state(
    conn: &Session,
) -> Result<Option<OidcProviderStateRecord>, ManagedStoreError> {
    conn.fetch_optional(
        "SELECT provider_id, tenant_id, client_id, enabled, config_generation,
                config_fingerprint, external_membership_ttl_s, updated_at
         FROM oidc_provider_state WHERE provider_id = 'microsoft'",
        bind![],
        |row| {
            Ok(OidcProviderStateRecord {
                provider_id: row.get(0)?,
                tenant_id: row.get(1)?,
                client_id: row.get(2)?,
                enabled: row.get(3)?,
                config_generation: row.get::<i64>(4)? as u64,
                config_fingerprint: row.get(5)?,
                external_membership_ttl_seconds: row.get::<Option<u32>>(6)?.map(u64::from),
                updated_at: row.get(7)?,
            })
        },
    )
    .await
    .map_err(sql_unavailable)
}

async fn require_oidc_provider_generation(
    conn: &Session,
    generation: u64,
) -> Result<OidcProviderStateRecord, ManagedStoreError> {
    let state = oidc_provider_state(conn)
        .await?
        .ok_or(ManagedStoreError::OidcProviderUnavailable)?;
    if !state.enabled || state.config_generation != generation {
        return Err(ManagedStoreError::OidcProviderUnavailable);
    }
    Ok(state)
}

async fn advance_oidc_subject_watermark_tx(
    conn: &Session,
    external_subject: &str,
    flow_sequence: u64,
    updated_at: &str,
) -> Result<bool, ManagedStoreError> {
    let changed = conn
        .execute(
            "INSERT INTO oidc_subject_flow_watermarks
             (external_subject, last_flow_sequence, updated_at)
             VALUES ($1, $2, $3)
             ON CONFLICT(external_subject) DO UPDATE SET
               last_flow_sequence = excluded.last_flow_sequence,
               updated_at = excluded.updated_at
             WHERE oidc_subject_flow_watermarks.last_flow_sequence < excluded.last_flow_sequence",
            bind![external_subject, flow_sequence as i64, updated_at],
        )
        .await
        .map_err(sql_unavailable)?;
    Ok(changed != 0)
}

async fn oidc_flow_by_sequence(
    conn: &Session,
    flow_sequence: i64,
) -> Result<OidcFlowRecord, ManagedStoreError> {
    conn.fetch_optional(
        "SELECT flow_sequence, state_hash, browser_binding_hash, provider_generation,
                encrypted_payload, encryption_nonce, return_path, created_at, expires_at,
                consumed_at, outcome_code
         FROM oidc_authorization_flows WHERE flow_sequence = $1",
        bind![flow_sequence],
        |row| {
            Ok(OidcFlowRecord {
                flow_sequence: row.get::<i64>(0)? as u64,
                state_hash: row.get(1)?,
                browser_binding_hash: row.get(2)?,
                provider_generation: row.get::<i64>(3)? as u64,
                encrypted_payload: row.get(4)?,
                encryption_nonce: row.get(5)?,
                return_path: row.get(6)?,
                created_at: row.get(7)?,
                expires_at: row.get(8)?,
                consumed_at: row.get(9)?,
                outcome_code: row.get(10)?,
            })
        },
    )
    .await
    .map_err(sql_unavailable)?
    .ok_or(ManagedStoreError::OidcFlowInvalid)
}

/// The active bindings, of active groups, whose external group IDs are in
/// `external_group_ids`: what complete Microsoft groups grant.
async fn matched_external_group_bindings(
    conn: &Session,
    external_group_ids: &BTreeSet<String>,
) -> Result<Vec<(String, String)>, ManagedStoreError> {
    let statement = "SELECT b.binding_id, b.external_group_id
             FROM external_group_bindings b JOIN groups g ON g.group_id = b.group_id
             WHERE b.status = 'active' AND g.status = 'active'
             ORDER BY b.binding_id";
    let rows = conn
        .fetch(statement, bind![], |row| {
            Ok((row.get::<String>(0)?, row.get::<String>(1)?))
        })
        .await
        .map_err(sql_unavailable)?;
    Ok(collect_rows(rows)?
        .into_iter()
        .filter(|(_, external_group_id)| external_group_ids.contains(external_group_id))
        .collect())
}

/// When one Microsoft observation's evidence was observed, which time it
/// counts from and when it expires.
struct OidcEvidenceWindow<'a> {
    observed_at: &'a str,
    evidence_at: &'a str,
    valid_until: Option<&'a str>,
}

/// Replaces a login method's evidence with the `matched` bindings, all
/// valid for `window`; sign-in and renewal share it.
async fn replace_oidc_membership_evidence_tx(
    conn: &Session,
    login_method_id: &str,
    matched: &[(String, String)],
    evidence: OidcMembershipEvidence,
    window: &OidcEvidenceWindow<'_>,
) -> Result<(), ManagedStoreError> {
    conn.execute(
        "DELETE FROM external_principal_groups WHERE login_method_id = $1",
        bind![login_method_id],
    )
    .await
    .map_err(sql_unavailable)?;
    for (binding_id, _) in matched {
        conn.execute(
            "INSERT INTO external_principal_groups
             (login_method_id, binding_id, observed_at, evidence_at, valid_until, updated_at, directory_confirmed)
             VALUES ($1, $2, $3, $4, $5, $3, $6)",
            bind![
                login_method_id,
                binding_id,
                window.observed_at,
                window.evidence_at,
                window.valid_until,
                evidence == OidcMembershipEvidence::Directory
            ],
        ).await
        .map_err(sql_unavailable)?;
    }
    // Directory reads have independent per-binding freshness and cannot
    // supply a token renewal window after directory sync is switched off.
    if evidence == OidcMembershipEvidence::Directory {
        return Ok(());
    }
    conn.execute(
        "INSERT INTO oidc_membership_refresh_state
         (login_method_id, observed_at, evidence_at, valid_until, updated_at, groups_received)
         VALUES ($1, $2, $3, $4, $2, $5)
         ON CONFLICT(login_method_id) DO UPDATE SET
           groups_received = excluded.groups_received,
           observed_at = excluded.observed_at, evidence_at = excluded.evidence_at,
           valid_until = excluded.valid_until, updated_at = excluded.updated_at",
        bind![
            login_method_id,
            window.observed_at,
            window.evidence_at,
            window.valid_until,
            evidence == OidcMembershipEvidence::Replaced
        ],
    )
    .await
    .map_err(sql_unavailable)?;
    Ok(())
}

async fn insert_microsoft_login_method_tx(
    tx: &Session,
    principal: &str,
    subject: &str,
    now: &str,
    actor: &str,
) -> Result<LoginMethodRecord, ManagedStoreError> {
    let id = Uuid::new_v4().to_string();
    tx.execute(
        "INSERT INTO principal_login_methods
        (login_method_id, principal_id, method, external_provider, external_subject,
         status, must_change_password, created_at, updated_at, created_by, updated_by)
        VALUES ($1, $2, 'oidc', 'microsoft', $3, 'active', 0, $4, $4, $5, $5)",
        bind![id, principal, subject, now, actor],
    )
    .await
    .map_err(map_oidc_method_insert_error)?;
    login_method_by_id(tx, &id).await
}

async fn oidc_login_method_for_principal(
    conn: &Session,
    principal_id: &str,
) -> Result<Option<LoginMethodRecord>, ManagedStoreError> {
    conn.fetch_optional(
        "SELECT login_method_id, principal_id, method, external_provider, external_subject,
                status, password_set_at, must_change_password, created_at, updated_at,
                created_by, updated_by
         FROM principal_login_methods
         WHERE principal_id = $1 AND method = 'oidc' AND external_provider = 'microsoft'",
        bind![principal_id],
        login_method_from_row,
    )
    .await
    .map_err(sql_unavailable)
}

async fn oidc_login_method_for_subject(
    conn: &Session,
    external_subject: &str,
) -> Result<Option<LoginMethodRecord>, ManagedStoreError> {
    conn.fetch_optional(
        "SELECT login_method_id, principal_id, method, external_provider, external_subject,
                status, password_set_at, must_change_password, created_at, updated_at,
                created_by, updated_by
         FROM principal_login_methods
         WHERE method = 'oidc' AND external_provider = 'microsoft' AND external_subject = $1",
        bind![external_subject],
        login_method_from_row,
    )
    .await
    .map_err(sql_unavailable)
}

async fn external_group_binding_by_id(
    conn: &Session,
    binding_id: &str,
) -> Result<ExternalGroupBindingRecord, ManagedStoreError> {
    conn.fetch_optional(
        "SELECT binding_id, external_group_id, group_id, status, created_at, created_by,
                updated_at, updated_by
         FROM external_group_bindings WHERE binding_id = $1",
        bind![binding_id],
        external_group_binding_from_row,
    )
    .await
    .map_err(sql_unavailable)?
    .ok_or(ManagedStoreError::ExternalGroupBindingNotFound)
}

async fn external_group_bindings(
    conn: &Session,
    group_id: Option<&str>,
) -> Result<Vec<ExternalGroupBindingRecord>, ManagedStoreError> {
    let statement =
        "SELECT binding_id, external_group_id, group_id, status, created_at, created_by,
                    updated_at, updated_by
             FROM external_group_bindings
             WHERE $1::text IS NULL OR group_id = $1
             ORDER BY group_id, external_group_id";
    let rows = conn
        .fetch(statement, bind![group_id], external_group_binding_from_row)
        .await
        .map_err(sql_unavailable)?;
    collect_rows(rows)
}

fn external_group_binding_from_row(row: &Record) -> Decoded<ExternalGroupBindingRecord> {
    Ok(ExternalGroupBindingRecord {
        binding_id: row.get(0)?,
        external_group_id: row.get(1)?,
        group_id: row.get(2)?,
        status: row.get(3)?,
        created_at: row.get(4)?,
        created_by: row.get(5)?,
        updated_at: row.get(6)?,
        updated_by: row.get(7)?,
    })
}

async fn local_password_login_method(
    conn: &Session,
    principal_id: &str,
) -> Result<Option<LoginMethodRecord>, ManagedStoreError> {
    conn.fetch_optional(
        "SELECT login_method_id, principal_id, method, external_provider, external_subject,
                status, password_set_at, must_change_password, created_at, updated_at,
                created_by, updated_by
         FROM principal_login_methods
         WHERE principal_id = $1 AND method = 'local_password'",
        bind![principal_id],
        login_method_from_row,
    )
    .await
    .map_err(sql_unavailable)
}

// A PHC includes a fresh random salt on every password write, making it a
// credential revision independent of timestamp resolution.
#[derive(PartialEq, Eq)]
struct LocalPasswordCandidate {
    login_method_id: String,
    password_hash_phc: String,
}

async fn local_password_candidate(
    conn: &Session,
    request: &LocalPasswordVerifyRequest,
) -> Result<Option<LocalPasswordCandidate>, ManagedStoreError> {
    let principal = match principal_by_id_without_groups(conn, &request.principal_id).await {
        Ok(principal) => principal,
        Err(ManagedStoreError::PrincipalNotFound) => return Ok(None),
        Err(error) => return Err(error),
    };
    if principal.status != "active" || principal.kind != "user" {
        return Ok(None);
    }
    let Some(method) = local_password_login_method(conn, &request.principal_id)
        .await?
        .filter(|method| method.status == "active")
    else {
        return Ok(None);
    };
    Ok(Some(LocalPasswordCandidate {
        password_hash_phc: local_password_hash(conn, &method.login_method_id).await?,
        login_method_id: method.login_method_id,
    }))
}

async fn require_unlocked_source(
    conn: &Session,
    request: &LocalPasswordVerifyRequest,
) -> Result<(), ManagedStoreError> {
    if local_password_failures::source_locked(
        conn,
        &request.principal_id,
        &request.source,
        request.lockout_ttl_seconds,
        Utc::now(),
    )
    .await?
    {
        return Err(ManagedStoreError::LocalLoginLocked);
    }
    Ok(())
}

async fn recheck_local_password_candidate(
    directory_on: bool,
    conn: &Session,
    candidate: Option<&LocalPasswordCandidate>,
    request: &LocalPasswordVerifyRequest,
) -> Result<Option<VerifiedLocalPassword>, ManagedStoreError> {
    let Some(candidate) = candidate else {
        return Ok(None);
    };
    if local_password_candidate(conn, request).await?.as_ref() != Some(candidate) {
        return Ok(None);
    }
    let principal = principal_by_id(directory_on, conn, &request.principal_id).await?;
    let method = local_password_login_method(conn, &request.principal_id)
        .await?
        .ok_or(ManagedStoreError::LocalLoginFailed)?;
    Ok(Some(VerifiedLocalPassword {
        sign_in_methods: principal.sign_in_methods,
        principal_id: request.principal_id.clone(),
        display_name: principal.display_name,
        email: principal.email,
        policy_groups: principal_policy_groups(directory_on, conn, &request.principal_id).await?,
        groups: principal.groups,
        role: principal.role,
        self_service_enabled: principal.self_service_enabled,
        login_method_id: method.login_method_id,
        password_change_required: method.must_change_password,
    }))
}

async fn local_password_hash(
    conn: &Session,
    login_method_id: &str,
) -> Result<String, ManagedStoreError> {
    conn.fetch_optional(
        "SELECT password_hash_phc
         FROM principal_login_methods
         WHERE login_method_id = $1 AND method = 'local_password'",
        bind![login_method_id],
        |row| row.get(0),
    )
    .await
    .map_err(sql_unavailable)?
    .ok_or_else(|| input_invalid("local password login method is not configured"))
}

/// Maps a login-method row. The lockout summary is filled separately by
/// `local_password_failures::attach_lockout`.
fn login_method_from_row(row: &Record) -> Decoded<LoginMethodRecord> {
    Ok(LoginMethodRecord {
        login_method_id: row.get(0)?,
        principal_id: row.get(1)?,
        method: row.get(2)?,
        external_provider: row.get(3)?,
        external_subject: row.get(4)?,
        status: row.get(5)?,
        password_set_at: row.get(6)?,
        must_change_password: row.get(7)?,
        locked: false,
        locked_until: None,
        created_at: row.get(8)?,
        updated_at: row.get(9)?,
        created_by: row.get(10)?,
        updated_by: row.get(11)?,
    })
}

/// Resolve just the session, profile and sign-in summaries. The two partial
/// unique indexes on login methods bound this projection to one row.
async fn browser_identity(
    tx: &Session,
    token: BrokerTokenIdentity,
) -> Result<BrowserSessionIdentity, ManagedStoreError> {
    let (session, display_name, email, usable, password_set_at, must_change, local, microsoft) = tx
        .fetch_optional(
            "SELECT b.token_id, b.principal_id, b.login_method, b.login_method_id,
                    b.auth_time, b.created_at, b.password_change_required, p.display_name, p.email,
                    (p.kind='user' AND m.principal_id=b.principal_id AND m.method=b.login_method
                     AND m.status='active'), m.password_set_at, m.must_change_password,
                    l.status, o.status
               FROM browser_sessions b
               JOIN principals p ON p.principal_id=b.principal_id
               JOIN principal_login_methods m ON m.login_method_id=b.login_method_id
               LEFT JOIN principal_login_methods l ON l.principal_id=p.principal_id AND l.method='local_password'
               LEFT JOIN principal_login_methods o ON o.principal_id=p.principal_id
                    AND o.method='oidc' AND o.external_provider='microsoft'
              WHERE b.token_id=$1",
            bind![token.token_id],
            |row| Ok((
                browser_session_from_row(row)?,
                row.get(7)?,
                row.get(8)?,
                row.get::<bool>(9)?,
                row.get::<Option<String>>(10)?,
                row.get::<bool>(11)?,
                row.get::<Option<String>>(12)?,
                row.get::<Option<String>>(13)?,
            )),
        )
        .await?
        .ok_or(ManagedStoreError::BrokerTokenNotFound)?;
    if session.principal_id != token.principal_id || !usable {
        return Err(ManagedStoreError::BrokerTokenRevoked);
    }
    if let Some(password_set_at) = password_set_at {
        let instant = |time: &str| {
            DateTime::parse_from_rfc3339(time).map_err(|_| ManagedStoreError::BrokerTokenRevoked)
        };
        if instant(&password_set_at)? > instant(&session.auth_time)? {
            return Err(ManagedStoreError::BrokerTokenRevoked);
        }
    }
    Ok(BrowserSessionIdentity {
        sign_in_methods: SignInMethods {
            local_password: sign_in_status(local.as_deref())?,
            microsoft: sign_in_status(microsoft.as_deref())?,
        },
        principal_id: token.principal_id,
        display_name,
        email,
        groups: token.groups,
        policy_groups: token.policy_groups,
        membership_renewal: token.membership_renewal,
        role: token.role,
        self_service_enabled: token.self_service_enabled,
        token_id: token.token_id,
        scopes: token.scopes,
        expires_at: token.expires_at,
        login_method: session.login_method,
        login_method_id: session.login_method_id,
        auth_time: session.auth_time,
        password_change_required: session.password_change_required || must_change,
    })
}

async fn browser_session_by_token_id(
    conn: &Session,
    token_id: &str,
) -> Result<BrowserSessionRecord, ManagedStoreError> {
    conn.fetch_optional(
        "SELECT token_id, principal_id, login_method, login_method_id, auth_time, created_at,
                password_change_required
         FROM browser_sessions
         WHERE token_id = $1",
        bind![token_id],
        browser_session_from_row,
    )
    .await
    .map_err(sql_unavailable)?
    .ok_or(ManagedStoreError::BrokerTokenNotFound)
}

fn browser_session_from_row(row: &Record) -> Decoded<BrowserSessionRecord> {
    Ok(BrowserSessionRecord {
        token_id: row.get(0)?,
        principal_id: row.get(1)?,
        login_method: row.get(2)?,
        login_method_id: row.get(3)?,
        auth_time: row.get(4)?,
        created_at: row.get(5)?,
        password_change_required: row.get(6)?,
    })
}

async fn revoke_browser_sessions_tx(
    tx: &Session,
    principal_id: &str,
    login_method: Option<&str>,
    actor: &str,
    now: &str,
) -> Result<(), ManagedStoreError> {
    tx.execute(
        "UPDATE broker_tokens
         SET revoked_at = COALESCE(revoked_at, $4),
             revoked_by = COALESCE(revoked_by, $3)
         WHERE token_id IN (
             SELECT token_id
             FROM browser_sessions
             WHERE principal_id = $1 AND ($2::text IS NULL OR login_method = $2)
         )",
        bind![principal_id, login_method, actor, now],
    )
    .await
    .map_err(sql_unavailable)?;
    Ok(())
}

async fn revoke_browser_sessions_by_login_method_id_tx(
    conn: &Session,
    login_method_id: &str,
    actor: &str,
    now: &str,
) -> Result<u64, ManagedStoreError> {
    let changed = conn
        .execute(
            "UPDATE broker_tokens
             SET revoked_at = COALESCE(revoked_at, $3), revoked_by = COALESCE(revoked_by, $2)
             WHERE token_id IN (
               SELECT token_id FROM browser_sessions WHERE login_method_id = $1
             )",
            bind![login_method_id, actor, now],
        )
        .await
        .map_err(sql_unavailable)?;
    Ok(changed as u64)
}

async fn expire_all_oidc_membership_tx(
    conn: &Session,
    actor: &str,
    now: &str,
) -> Result<(), ManagedStoreError> {
    conn.execute("DELETE FROM external_principal_groups", bind![])
        .await
        .map_err(sql_unavailable)?;
    conn.execute("DELETE FROM oidc_membership_refresh_state", bind![])
        .await
        .map_err(sql_unavailable)?;
    oidc_membership_renewal::delete_all(conn).await?;
    conn.execute(
        "UPDATE broker_tokens
         SET revoked_at = COALESCE(revoked_at, $2), revoked_by = COALESCE(revoked_by, $1)
         WHERE token_id IN (
           SELECT bs.token_id FROM browser_sessions bs
           JOIN principal_login_methods lm ON lm.login_method_id = bs.login_method_id
           WHERE lm.method = 'oidc' AND lm.external_provider = 'microsoft'
         )",
        bind![actor, now],
    )
    .await
    .map_err(sql_unavailable)?;
    Ok(())
}

async fn clamp_oidc_membership_ttl_tx(
    conn: &Session,
    ttl_seconds: u64,
    now: &str,
) -> Result<(), ManagedStoreError> {
    // A current Graph observation is timeless until the first transfer.
    let rows = conn
        .fetch(
            "SELECT login_method_id, NULL::text, evidence_at, valid_until
             FROM oidc_membership_refresh_state
         UNION ALL
         SELECT login_method_id, binding_id, evidence_at, valid_until
             FROM external_principal_groups
             WHERE directory_confirmed=0 OR transition_until IS NOT NULL",
            bind![],
            |row| {
                Ok((
                    row.get::<String>(0)?,
                    row.get::<Option<String>>(1)?,
                    row.get::<String>(2)?,
                    row.get::<Option<String>>(3)?,
                ))
            },
        )
        .await?;
    for row in rows {
        let (login_method, binding, evidence_at, valid_until) = row?;
        let evidence = DateTime::parse_from_rfc3339(&evidence_at)
            .map_err(|_| {
                ManagedStoreError::SchemaInvalid("OIDC evidence timestamp is malformed".to_string())
            })?
            .with_timezone(&Utc);
        let ceiling = normalized_timestamp(evidence + Duration::seconds(ttl_seconds as i64));
        if valid_until.is_none_or(|until| ceiling < until) {
            if let Some(binding) = binding {
                conn.execute(
                    "UPDATE external_principal_groups SET valid_until = $2, updated_at = $3
                     WHERE login_method_id = $1 AND binding_id = $4",
                    bind![login_method, ceiling, now, binding],
                )
                .await?;
            } else {
                conn.execute(
                    "UPDATE oidc_membership_refresh_state SET valid_until = $2, updated_at = $3
                     WHERE login_method_id = $1",
                    bind![login_method, ceiling, now],
                )
                .await?;
            }
        }
    }
    Ok(())
}

async fn issue_browser_session_tx(
    conn: &Session,
    hasher: &BrokerTokenHasher,
    request: &BrowserSessionIssueRequest,
    now: &str,
) -> Result<IssuedBrowserSession, ManagedStoreError> {
    validate_browser_session_issue_request(request).await?;
    let principal = principal_by_id_without_groups(conn, &request.principal_id).await?;
    if principal.status != "active" {
        return Err(ManagedStoreError::PrincipalDisabled);
    }
    require_interactive_principal(&principal)?;
    let login_method_id = request
        .login_method_id
        .as_deref()
        .ok_or_else(|| input_invalid("browser session login method is required"))?;
    let login_method = login_method_by_id(conn, login_method_id).await?;
    if login_method.principal_id != request.principal_id
        || login_method.method != request.login_method
        || login_method.status != "active"
    {
        return Err(input_invalid("browser session login method is invalid"));
    }
    let raw_token = generate_broker_token(&BrokerTokenClass::UserManage);
    let token_hash = hasher.hash(&raw_token)?;
    let issued_at = DateTime::parse_from_rfc3339(now)
        .map_err(|_| input_invalid("browser session issue time is invalid"))?
        .with_timezone(&Utc);
    let expires_at =
        normalized_timestamp(issued_at + Duration::seconds(request.ttl_seconds as i64));
    let token_id = Uuid::new_v4().to_string();
    let scopes_json = "{}";
    let token_name = if request.login_method == "oidc" {
        "oidc:microsoft:browser-session".to_string()
    } else {
        "local_password:browser-session".to_string()
    };
    conn.execute(
        "INSERT INTO broker_tokens
         (token_id, token_hash, principal_id, name, token_class, scopes_json, created_at,
          expires_at, revoked_at, revoked_by, last_used_at, created_by)
         VALUES ($1, $2, $3, $4, 'user_manage', $5, $6, $7, NULL, NULL, NULL, $8)",
        bind![
            token_id,
            token_hash,
            request.principal_id,
            token_name,
            scopes_json,
            now,
            expires_at,
            request.created_by
        ],
    )
    .await
    .map_err(sql_unavailable)?;
    conn.execute(
        "INSERT INTO browser_sessions
         (token_id, principal_id, login_method, login_method_id, auth_time, created_at,
          password_change_required)
         VALUES ($1, $2, $3, $4, $5, $5, $6)",
        bind![
            token_id,
            request.principal_id,
            request.login_method,
            login_method_id,
            now,
            request.password_change_required
        ],
    )
    .await
    .map_err(sql_unavailable)?;
    Ok(IssuedBrowserSession {
        token: raw_token,
        record: broker_token_by_id(conn, &token_id).await?,
        session: browser_session_by_token_id(conn, &token_id).await?,
    })
}

async fn right_by_id(conn: &Session, right_id: &str) -> Result<RightRecord, ManagedStoreError> {
    conn.fetch_optional(
        "SELECT right_id, principal_id, right_name, service, credential_name,
                resource_scope_json, created_by, created_at, expires_at, revoked_at,
                revoked_by, reason
         FROM rights
         WHERE right_id = $1",
        bind![right_id],
        right_from_row,
    )
    .await
    .map_err(sql_unavailable)?
    .ok_or(ManagedStoreError::RightMissing)
}

fn right_from_row(row: &Record) -> Decoded<RightRecord> {
    Ok(RightRecord {
        right_id: row.get(0)?,
        principal_id: row.get(1)?,
        right: row.get(2)?,
        service: row.get(3)?,
        credential_name: row.get(4)?,
        resource_scope_json: row.get(5)?,
        created_by: row.get(6)?,
        created_at: row.get(7)?,
        expires_at: row.get(8)?,
        revoked_at: row.get(9)?,
        revoked_by: row.get(10)?,
        reason: row.get(11)?,
    })
}

async fn credential_metadata_by_tuple(
    conn: &Session,
    owner_principal_id: &str,
    service: &str,
    name: &str,
) -> Result<CredentialMetadata, ManagedStoreError> {
    conn.fetch_optional(
        "SELECT credential_id, owner_principal_id, owner_kind, service, name,
                profile, credential_kind, metadata_json, secret_backend, secret_ref,
                material_version, status, created_at, updated_at, created_by, updated_by,
                last_used_at, last_verified_at, verification_status,
                last_verification_attempt_at, last_verification_error_code
         FROM credentials
         WHERE owner_kind = 'user'
           AND owner_principal_id = $1
           AND service = $2
           AND name = $3",
        bind![owner_principal_id, service, name],
        |row| credential_metadata_from_row(row, Utc::now()),
    )
    .await
    .map_err(sql_unavailable)?
    .ok_or(ManagedStoreError::CredentialNotFound)
}

async fn credential_metadata_by_id(
    conn: &Session,
    credential_id: &str,
) -> Result<CredentialMetadata, ManagedStoreError> {
    conn.fetch_optional(
        "SELECT credential_id, owner_principal_id, owner_kind, service, name,
                profile, credential_kind, metadata_json, secret_backend, secret_ref,
                material_version, status, created_at, updated_at, created_by, updated_by,
                last_used_at, last_verified_at, verification_status,
                last_verification_attempt_at, last_verification_error_code
         FROM credentials
         WHERE credential_id = $1",
        bind![credential_id],
        |row| credential_metadata_from_row(row, Utc::now()),
    )
    .await
    .map_err(sql_unavailable)?
    .ok_or(ManagedStoreError::CredentialNotFound)
}

fn credential_metadata_from_row(row: &Record, now: DateTime<Utc>) -> Decoded<CredentialMetadata> {
    let metadata_raw: String = row.get(7)?;
    let metadata = serde_json::from_str(&metadata_raw).map_err(|_| DriverError::failed())?;
    let expiration = credential_expiration(&metadata)
        .unwrap_or(CredentialExpiration::Unknown)
        .classification(now);
    Ok(CredentialMetadata {
        credential_id: row.get(0)?,
        owner_principal: row.get(1)?,
        owner_kind: row.get(2)?,
        service: row.get(3)?,
        name: row.get(4)?,
        profile: row.get(5)?,
        credential_kind: row.get(6)?,
        metadata,
        expiration,
        secret_backend: row.get(8)?,
        secret_ref: row.get(9)?,
        material_version: row.get(10)?,
        status: row.get(11)?,
        created_at: row.get(12)?,
        updated_at: row.get(13)?,
        created_by: row.get(14)?,
        updated_by: row.get(15)?,
        last_used_at: row.get(16)?,
        last_verified_at: row.get(17)?,
        verification_status: row.get(18)?,
        last_verification_attempt_at: row.get(19)?,
        last_verification_error_code: row.get(20)?,
    })
}

async fn encrypted_credential_by_tuple(
    conn: &Session,
    owner_principal_id: &str,
    service: &str,
    name: &str,
) -> Result<EncryptedCredentialRow, ManagedStoreError> {
    conn.fetch_optional(
        "SELECT c.credential_id, c.owner_principal_id, c.owner_kind, c.service, c.name,
                c.profile, c.credential_kind, c.metadata_json, c.secret_backend, c.secret_ref,
                c.material_version, c.status, m.secret_ciphertext, m.secret_nonce, m.key_id
         FROM credentials c
         INNER JOIN credential_secret_material m ON m.secret_ref = c.secret_ref
         WHERE c.owner_kind = 'user'
           AND c.owner_principal_id = $1
           AND c.service = $2
           AND c.name = $3",
        bind![owner_principal_id, service, name],
        encrypted_credential_from_row,
    )
    .await
    .map_err(sql_unavailable)?
    .ok_or(ManagedStoreError::CredentialNotFound)
}

fn encrypted_credential_from_row(row: &Record) -> Decoded<EncryptedCredentialRow> {
    let metadata_raw: String = row.get(7)?;
    let metadata = serde_json::from_str(&metadata_raw).map_err(|_| DriverError::failed())?;
    Ok(EncryptedCredentialRow {
        credential_id: row.get(0)?,
        owner_principal_id: row.get(1)?,
        owner_kind: row.get(2)?,
        service: row.get(3)?,
        name: row.get(4)?,
        profile: row.get(5)?,
        credential_kind: row.get(6)?,
        metadata,
        secret_backend: row.get(8)?,
        secret_ref: row.get(9)?,
        material_version: row.get(10)?,
        status: row.get(11)?,
        secret_ciphertext: row.get(12)?,
        secret_nonce: row.get(13)?,
        key_id: row.get(14)?,
    })
}

fn execution_credential_from_encrypted_row_with_imported_contract(
    key_ring: &CredentialKeyRing,
    row: &EncryptedCredentialRow,
    accepted_profiles: &[String],
    requirement: Option<&crate::imports::ImportedCredentialRequirement>,
) -> Result<ExecutionCredential, ManagedStoreError> {
    check_usable_encrypted_row(row, accepted_profiles)?;
    let Some(requirement) = requirement else {
        return decrypt_execution_credential(key_ring, row);
    };
    if requirement
        .kind()
        .is_none_or(|kind| kind.personal_profile() != row.profile)
    {
        return Err(ManagedStoreError::CredentialInvalid(
            "stored credential profile does not match the imported contract".into(),
        ));
    }
    let secret = key_ring.decrypt(
        &row.key_id,
        &row.secret_nonce,
        &row.secret_ciphertext,
        &credential_aad(row),
    )?;
    requirement.validate_stored_secret(&row.credential_kind, &secret)?;
    execution_credential_from_secret(&row.credential_kind, secret).map(|credential| {
        agent_access_provider::host::credential_with_profile(credential, row.profile.clone())
    })
}

/// The command credential of a usable stored row, as
/// [`execution_credential_from_encrypted_row_with_imported_contract`] checks usability.
fn command_credential_from_encrypted_row(
    key_ring: &CredentialKeyRing,
    row: &EncryptedCredentialRow,
    accepted_profiles: &[String],
) -> Result<crate::imports::CommandCredential, ManagedStoreError> {
    check_usable_encrypted_row(row, accepted_profiles)?;
    let aad = credential_aad(row);
    let secret = key_ring.decrypt(&row.key_id, &row.secret_nonce, &row.secret_ciphertext, &aad)?;
    command_credential_from_secret(&row.credential_kind, secret)
}

/// A stored row execution may use: enabled, of a profile the selected list
/// accepts and of the supported backend, with a valid secret reference and
/// version, and not expired. The row is then lent as its own profile.
fn check_usable_encrypted_row(
    row: &EncryptedCredentialRow,
    accepted_profiles: &[String],
) -> Result<(), ManagedStoreError> {
    if row.status == "disabled" {
        return Err(ManagedStoreError::CredentialNotFound);
    }
    if !accepted_profiles.contains(&row.profile) {
        return Err(ManagedStoreError::CredentialInvalid(
            "stored credential profile is not one the configuration accepts".to_string(),
        ));
    }
    if row.secret_backend != SQLITE_ENCRYPTED_BACKEND {
        return Err(ManagedStoreError::CredentialInvalid(
            "stored credential secret backend is not supported".to_string(),
        ));
    }
    validate_sqlite_secret_ref(&row.secret_ref)?;
    validate_uuid_id(&row.material_version, "materialVersion")?;
    if credential_expiration(&row.metadata)?
        .deadline()
        .is_some_and(|expires_at| expires_at <= Utc::now())
    {
        return Err(ManagedStoreError::CredentialExpired);
    }
    Ok(())
}

fn credential_aad(row: &EncryptedCredentialRow) -> CredentialAad {
    CredentialAad {
        credential_id: row.credential_id.clone(),
        owner_kind: row.owner_kind.clone(),
        owner_principal_id: row.owner_principal_id.clone(),
        service: row.service.clone(),
        name: row.name.clone(),
        profile: row.profile.clone(),
        credential_kind: row.credential_kind.clone(),
        secret_backend: row.secret_backend.clone(),
        secret_ref: row.secret_ref.clone(),
        material_version: row.material_version.clone(),
        key_id: row.key_id.clone(),
    }
}

/// The row's credential, lent as the row's own stored token profile, so
/// execution, both lookup phases and verification present it as stored.
fn decrypt_execution_credential(
    key_ring: &CredentialKeyRing,
    row: &EncryptedCredentialRow,
) -> Result<ExecutionCredential, ManagedStoreError> {
    let aad = credential_aad(row);
    let secret = key_ring.decrypt(&row.key_id, &row.secret_nonce, &row.secret_ciphertext, &aad)?;
    execution_credential_from_secret(&row.credential_kind, secret).map(|credential| {
        agent_access_provider::host::credential_with_profile(credential, row.profile.clone())
    })
}

fn collect_rows<T>(rows: query::Rows<T>) -> Result<Vec<T>, ManagedStoreError> {
    rows.collect::<Result<Vec<_>, _>>().map_err(sql_unavailable)
}

fn timestamp_is_past(timestamp: Option<&str>) -> bool {
    expired_at(timestamp, Utc::now())
}

fn expired_at(timestamp: Option<&str>, now: DateTime<Utc>) -> bool {
    match timestamp {
        Some(value) => DateTime::parse_from_rfc3339(value)
            .map(|value| value <= now)
            .unwrap_or(true),
        None => false,
    }
}

fn normalize_optional_timestamp(
    timestamp: Option<&str>,
    field: &str,
) -> Result<Option<String>, ManagedStoreError> {
    let Some(timestamp) = timestamp else {
        return Ok(None);
    };
    if timestamp.trim().is_empty() {
        return Err(input_invalid(format!(
            "{field} must be an RFC3339 timestamp"
        )));
    }
    let parsed = DateTime::parse_from_rfc3339(timestamp)
        .map_err(|_| input_invalid(format!("{field} must be an RFC3339 timestamp")))?;
    Ok(Some(normalized_timestamp(parsed.with_timezone(&Utc))))
}

fn input_invalid(message: impl Into<String>) -> ManagedStoreError {
    ManagedStoreError::InputInvalid(message.into())
}

fn map_oidc_flow_insert_error(error: DriverError) -> ManagedStoreError {
    if error.code() == Some(&tokio_postgres::error::SqlState::UNIQUE_VIOLATION) {
        ManagedStoreError::OidcFlowInvalid
    } else {
        sql_unavailable(error)
    }
}

#[derive(Debug, Clone)]
pub struct DirectoryGroupLink {
    pub object_id: String,
    pub display_name: String,
    pub sequence: i64,
}

async fn insert_external_binding(
    tx: &Session,
    group: &str,
    object: &str,
    actor: &str,
    now: &str,
    link: Option<&DirectoryGroupLink>,
) -> Result<String, ManagedStoreError> {
    validate_external_group_id(object)?;
    if link.is_some() {
        let owner: Option<String> = tx
            .fetch_optional(
                "SELECT group_id FROM external_group_bindings WHERE external_group_id=$1",
                bind![object],
                |r| r.get(0),
            )
            .await
            .map_err(sql_unavailable)?;
        if let Some(owner) = owner {
            return Err(ManagedStoreError::DirectoryGroupOwned(owner));
        }
    }
    let id = Uuid::new_v4().to_string();
    tx.execute("INSERT INTO external_group_bindings
        (binding_id,external_group_id,group_id,status,created_at,created_by,updated_at,updated_by,directory_name,directory_read_seq)
        VALUES ($1,$2,$3,'active',$4,$5,$4,$5,$6,$7)",bind![id,object,group,now,actor,link.map(|v| &v.display_name),link.map_or(0,|v|v.sequence)]).await.map_err(map_external_binding_insert_error)?;
    Ok(id)
}

fn map_external_binding_insert_error(error: DriverError) -> ManagedStoreError {
    if error.code() == Some(&tokio_postgres::error::SqlState::UNIQUE_VIOLATION) {
        ManagedStoreError::ExternalGroupBindingConflict
    } else {
        sql_unavailable(error)
    }
}

fn map_oidc_method_insert_error(error: DriverError) -> ManagedStoreError {
    if error.code() == Some(&tokio_postgres::error::SqlState::UNIQUE_VIOLATION) {
        ManagedStoreError::OidcLoginMethodConflict
    } else {
        sql_unavailable(error)
    }
}

fn normalized_timestamp(timestamp: DateTime<Utc>) -> String {
    timestamp.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn normalized_now_string() -> String {
    normalized_timestamp(Utc::now())
}

/// Update only after the usage row lock has been granted. Application
/// timestamps retain offsets and arbitrary fractional precision on import.
fn usage_timestamp(
    previous: Option<&str>,
    now: DateTime<Utc>,
) -> Result<String, ManagedStoreError> {
    if let Some(previous) = previous {
        let parsed = DateTime::parse_from_rfc3339(previous)
            .map_err(|_| ManagedStoreError::SchemaInvalid("invalid usage timestamp".to_owned()))?;
        if parsed >= now {
            return Ok(previous.to_owned());
        }
    }
    Ok(now.to_rfc3339())
}

fn now_string() -> String {
    Utc::now().to_rfc3339()
}

fn sql_unavailable(error: DriverError) -> ManagedStoreError {
    error.into()
}

#[cfg(test)]
fn test_execution_contexts() -> ConfiguredExecutionContexts {
    ConfiguredExecutionContexts::from_config(None).unwrap()
}
#[cfg(test)]
fn test_issuance_environment(
    authority: AgentTokenIssuanceAuthority,
) -> AgentTokenIssuanceEnvironment {
    AgentTokenIssuanceEnvironment::new(authority, test_execution_contexts())
}
#[cfg(test)]
fn test_principal_issuance(
    mode: PrincipalAgentTokenIssuance,
) -> PrincipalAgentTokenIssuanceSetting {
    PrincipalAgentTokenIssuanceSetting::new(
        mode,
        if matches!(
            mode,
            PrincipalAgentTokenIssuance::ReadOnly | PrincipalAgentTokenIssuance::WriteCapable
        ) {
            vec!["default".into()]
        } else {
            vec![]
        },
    )
    .unwrap()
}
#[cfg(test)]
fn test_group_issuance(mode: AgentTokenIssuanceMode) -> GroupAgentTokenIssuanceSetting {
    GroupAgentTokenIssuanceSetting::new(
        mode,
        if mode != AgentTokenIssuanceMode::Disabled {
            vec!["default".into()]
        } else {
            vec![]
        },
    )
    .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_access_provider::test_support::{
        basic_credential, bearer_credential, credential_with_profile,
    };

    /// The Jira credential the test rows store, lent as their profile.
    fn jira_cloud_credential(token: &str) -> ExecutionCredential {
        credential_with_profile(
            basic_credential("alice@example.com", token),
            "jira-cloud-api-token",
        )
    }
    include!("managed_store/principal_access_tests.rs");
    include!("managed_store/broker_token_resolution_tests.rs");
    include!("managed_store/identity_access_tests.rs");
    include!("managed_store/group_auto_enrollment_tests.rs");
    include!("managed_store/account_username_sign_in_tests.rs");
    include!("managed_store/microsoft_enrollment_tests.rs");
    include!("managed_store/agent_token_issuance_tests.rs");
    include!("managed_store/agent_token_issuance_contexts_tests.rs");
    include!("managed_store/stored_credential_golden_tests.rs");
    include!("managed_store/credential_material_fence_tests.rs");
    include!("managed_store/query_tests.rs");
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde_json::json;
    use std::sync::Arc;
    use tempfile::TempDir;

    fn key(value: u8) -> String {
        URL_SAFE_NO_PAD.encode([value; 32])
    }

    fn broker_token_hasher_for_test(value: u8) -> BrokerTokenHasher {
        BrokerTokenHasher {
            key: Arc::new([value; 32]),
        }
    }

    fn local_password_hasher_for_test(value: u8) -> LocalPasswordHasher {
        LocalPasswordHasher {
            verification_hook: None,
            key: Arc::new([value; 32]),
        }
    }

    fn key_ring(active: &str) -> CredentialKeyRing {
        key_ring_with_keys(active, &[(active, 7)])
    }

    fn key_ring_with_keys(active: &str, keys: &[(&str, u8)]) -> CredentialKeyRing {
        let temp = TempDir::new().unwrap();
        let mut configs = Vec::new();
        for (id, value) in keys {
            let key_path = temp.path().join(format!("{id}.key"));
            fs::write(&key_path, key(*value)).unwrap();
            configs.push(CredentialEncryptionKeyConfig {
                id: id.to_string(),
                provider: "file".to_string(),
                env: None,
                path: Some(key_path.display().to_string()),
            });
        }
        let config = CredentialEncryptionConfig {
            active_key: active.to_string(),
            keys: configs,
        };
        CredentialKeyRing::load(&config).unwrap()
    }

    async fn create_alice(store: &ManagedStore) {
        store
            .create_or_update_principal(
                PrincipalWriteRequest {
                    agent_token_issuance: test_principal_issuance(
                        PrincipalAgentTokenIssuance::Inherit,
                    ),
                    role: crate::PrincipalRole::User,
                    self_service_enabled: None,
                    principal_id: "alice".to_string(),
                    kind: "user".to_string(),
                    display_name: None,
                    email: None,
                    external_subject: None,
                    created_by: "admin".to_string(),
                },
                &test_execution_contexts(),
            )
            .await
            .unwrap();
    }

    const TEST_OIDC_TENANT: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1";
    const TEST_OIDC_CLIENT: &str = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb2";
    const TEST_OIDC_USER: &str = "cccccccc-cccc-4ccc-8ccc-ccccccccccc3";
    const TEST_OIDC_USER_TWO: &str = "dddddddd-dddd-4ddd-8ddd-ddddddddddd4";
    const TEST_EXTERNAL_GROUP_A: &str = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee5";
    const TEST_EXTERNAL_GROUP_B: &str = "ffffffff-ffff-4fff-8fff-fffffffffff6";

    async fn reconcile_test_oidc_provider(
        store: &ManagedStore,
        enabled: bool,
        ttl_seconds: u64,
        fingerprint: &str,
    ) -> OidcProviderStateRecord {
        store
            .reconcile_oidc_provider_state(OidcProviderStateReconcileRequest {
                tenant_id: TEST_OIDC_TENANT.to_string(),
                client_id: TEST_OIDC_CLIENT.to_string(),
                enabled,
                config_fingerprint: fingerprint.to_string(),
                external_membership_ttl_seconds: Some(ttl_seconds),
                membership_renewal: false,
                invalidate_existing_evidence: false,
                actor: "admin".to_string(),
            })
            .await
            .unwrap()
    }

    async fn create_test_group(store: &ManagedStore, group_id: &str) {
        store
            .create_group(
                GroupWriteRequest {
                    agent_token_issuance: test_group_issuance(AgentTokenIssuanceMode::Disabled),
                    auto_enroll_new_microsoft_users: false,
                    group_id: group_id.to_string(),
                    display_name: None,
                    description: None,
                    created_by: "admin".to_string(),
                },
                &test_execution_contexts(),
            )
            .await
            .unwrap();
    }

    fn test_oidc_subject(user_object_id: &str) -> String {
        format!("entra:v1:{TEST_OIDC_TENANT}:{user_object_id}")
    }

    fn test_oidc_completion_request(
        flow_sequence: u64,
        provider_generation: u64,
        user_object_id: &str,
        principal_id: &str,
        external_group_ids: &[&str],
        callback_now: &str,
    ) -> OidcCompleteLoginRequest {
        OidcCompleteLoginRequest {
            directory: None,
            flow_sequence,
            provider_generation,
            external_subject: test_oidc_subject(user_object_id),
            external_group_ids: Some(
                external_group_ids
                    .iter()
                    .map(|value| (*value).to_string())
                    .collect(),
            ),
            jit_provisioning: true,
            jit_principal_id: principal_id.to_string(),
            display_name: Some("OIDC User".to_string()),
            email: Some("oidc@example.com".to_string()),
            evidence_at: callback_now.to_string(),
            callback_now: callback_now.to_string(),
            method_created_at: callback_now.parse().unwrap(),
            session_ttl_seconds: 3_600,
            created_by: "oidc-microsoft".to_string(),
            issued_at: DateTime::parse_from_rfc3339(callback_now)
                .unwrap()
                .timestamp(),
            membership_renewal: None,
        }
    }

    pub(super) fn policy_grant_create_request(grant_id: String) -> ManagedPolicyGrantCreateRequest {
        ManagedPolicyGrantCreateRequest {
            grant_id: Some(grant_id),
            subjects: vec!["group:anonymous".to_string()],
            execution_contexts: vec!["default".to_string()],
            service: "fake".to_string(),
            actions: vec!["echo".to_string()],
            resources: ResourceSelection::default(),
            credential_mode: "service".to_string(),
            priority: None,
            status: None,
            description: None,
            created_by: "admin".to_string(),
        }
    }

    #[test]
    fn policy_grant_ids_accept_safe_slugs_and_reject_unsafe_values() {
        let mut request = policy_grant_create_request("jira-eng-search".to_string());
        validate_policy_grant_create_request(&request).unwrap();

        for grant_id in [
            "",
            "bad id",
            "toml:0",
            "id/with/slash",
            ".",
            "..",
            "export",
            "validate",
        ] {
            request.grant_id = Some(grant_id.to_string());
            let error = validate_policy_grant_create_request(&request).unwrap_err();
            assert!(
                matches!(&error, ManagedStoreError::InputInvalid(message) if message.contains("grantId must be 1-128 characters")),
                "unexpected error for {grant_id:?}: {error:?}"
            );
        }

        request.grant_id = Some("a".repeat(129));
        let error = validate_policy_grant_create_request(&request).unwrap_err();
        assert!(
            matches!(&error, ManagedStoreError::InputInvalid(message) if message.contains("grantId must be 1-128 characters")),
            "unexpected error for overlong grantId: {error:?}"
        );
    }

    #[test]
    fn policy_grant_execution_contexts_require_nonempty_unique_canonical_values() {
        let mut request = policy_grant_create_request("grant-context-validation".to_string());
        request.execution_contexts.clear();
        assert!(matches!(
            validate_policy_grant_create_request(&request).unwrap_err(),
            ManagedStoreError::InputInvalid(message)
                if message == "executionContexts must not be empty"
        ));

        request.execution_contexts = vec!["internal".to_string(), "internal".to_string()];
        assert!(matches!(
            validate_policy_grant_create_request(&request).unwrap_err(),
            ManagedStoreError::InputInvalid(message)
                if message.contains("duplicates an earlier execution context")
        ));

        for invalid in ["Internal", " internal", "external,internal", "a.b"] {
            request.execution_contexts = vec![invalid.to_string()];
            assert!(matches!(
                validate_policy_grant_create_request(&request).unwrap_err(),
                ManagedStoreError::InputInvalid(message)
                    if message.contains("must match [a-z][a-z0-9_-]{0,63}")
            ));
        }
    }

    #[tokio::test]
    async fn managed_groups_are_first_class_policy_subjects() {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        create_alice(&store).await;

        let group = store
            .create_group(
                GroupWriteRequest {
                    agent_token_issuance: test_group_issuance(AgentTokenIssuanceMode::Disabled),
                    auto_enroll_new_microsoft_users: false,
                    group_id: "users".to_string(),
                    display_name: Some("Users".to_string()),
                    description: Some("Regular users".to_string()),
                    created_by: "admin".to_string(),
                },
                &test_execution_contexts(),
            )
            .await
            .unwrap();
        assert_eq!(group.group_id, "users");
        assert_eq!(group.status, "active");
        assert_eq!(group.member_count, 0);
        assert!(group.created_at.is_some());
        assert_eq!(store.list_groups().await.unwrap().len(), 1);
        assert!(matches!(
            store
                .create_group(
                    GroupWriteRequest {
                        agent_token_issuance: test_group_issuance(AgentTokenIssuanceMode::Disabled),
                        auto_enroll_new_microsoft_users: false,
                        group_id: "users".to_string(),
                        display_name: None,
                        description: None,
                        created_by: "admin".to_string(),
                    },
                    &test_execution_contexts()
                )
                .await
                .unwrap_err(),
            ManagedStoreError::VersionConflict
        ));

        store.add_group("alice", "users", "admin").await.unwrap();
        assert_eq!(
            store.groups("alice").await.unwrap(),
            vec!["users".to_string()]
        );
        assert_eq!(
            store.policy_groups("alice").await.unwrap(),
            vec!["users".to_string()]
        );
        let members = store.group_members("users").await.unwrap();
        assert_eq!(members.len(), 1);
        assert_eq!(members[0].principal_id, "alice");

        let hasher = broker_token_hasher_for_test(31);
        let issued = store
            .issue_broker_token(
                &hasher,
                BrokerTokenIssueRequest {
                    principal_id: "alice".to_string(),
                    name: "alice token".to_string(),
                    token_class: BrokerTokenClass::AgentInvoke,
                    scopes: json!({"readOnly": false, "allowedExecutionContexts": ["default"]}),
                    expires_at: None,
                    created_by: "admin".to_string(),
                },
            )
            .await
            .unwrap();
        let resolved = store
            .resolve_broker_token(&hasher, &issued.token)
            .await
            .unwrap();
        assert_eq!(resolved.principal_kind, Some(crate::PrincipalKind::User));
        assert_eq!(resolved.groups, vec!["users".to_string()]);
        assert_eq!(resolved.policy_groups, vec!["users".to_string()]);

        let disabled = store
            .patch_group(
                GroupPatchRequest {
                    agent_token_issuance: None,
                    auto_enroll_new_microsoft_users: None,
                    group_id: "users".to_string(),
                    display_name: Some(None),
                    description: Some(Some("Disabled users".to_string())),
                    status: Some("disabled".to_string()),
                    updated_by: "admin".to_string(),
                },
                &test_execution_contexts(),
            )
            .await
            .unwrap();
        assert_eq!(disabled.status, "disabled");
        assert!(disabled.disabled_at.is_some());
        assert_eq!(disabled.display_name, None);
        assert_eq!(disabled.description.as_deref(), Some("Disabled users"));
        assert_eq!(
            store.groups("alice").await.unwrap(),
            vec!["users".to_string()]
        );
        assert!(store.policy_groups("alice").await.unwrap().is_empty());
        let resolved = store
            .resolve_broker_token(&hasher, &issued.token)
            .await
            .unwrap();
        assert_eq!(resolved.groups, vec!["users".to_string()]);
        assert!(resolved.policy_groups.is_empty());

        store.remove_group("alice", "users").await.unwrap();
        assert!(store.group_members("users").await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn managed_principals_reject_reserved_anonymous_id() {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();

        let error = store
            .create_principal(
                PrincipalWriteRequest {
                    agent_token_issuance: test_principal_issuance(
                        PrincipalAgentTokenIssuance::Inherit,
                    ),
                    role: crate::PrincipalRole::User,
                    self_service_enabled: None,
                    principal_id: "anonymous".to_string(),
                    kind: "user".to_string(),
                    display_name: None,
                    email: None,
                    external_subject: None,
                    created_by: "admin".to_string(),
                },
                &test_execution_contexts(),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            ManagedStoreError::InputInvalid(message) if message == "principal id is invalid"
        ));
    }

    #[tokio::test]
    async fn managed_group_membership_requires_existing_principal_and_group() {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        create_alice(&store).await;
        store
            .create_group(
                GroupWriteRequest {
                    agent_token_issuance: test_group_issuance(AgentTokenIssuanceMode::Disabled),
                    auto_enroll_new_microsoft_users: false,
                    group_id: "users".to_string(),
                    display_name: None,
                    description: None,
                    created_by: "admin".to_string(),
                },
                &test_execution_contexts(),
            )
            .await
            .unwrap();

        assert!(matches!(
            store.principal("missing").await.unwrap_err(),
            ManagedStoreError::PrincipalNotFound
        ));
        assert!(matches!(
            store
                .patch_principal(PrincipalPatchRequest {
                    principal_id: "missing".to_string(),
                    display_name: None,
                    email: None,
                    status: Some("disabled".to_string()),
                })
                .await
                .unwrap_err(),
            ManagedStoreError::PrincipalNotFound
        ));
        assert!(matches!(
            store
                .add_group("missing", "users", "admin")
                .await
                .unwrap_err(),
            ManagedStoreError::PrincipalNotFound
        ));
        assert!(matches!(
            store
                .add_group("alice", "missing", "admin")
                .await
                .unwrap_err(),
            ManagedStoreError::GroupNotFound
        ));
        assert!(matches!(
            store.remove_group("missing", "users").await.unwrap_err(),
            ManagedStoreError::PrincipalNotFound
        ));
        assert!(matches!(
            store.remove_group("alice", "missing").await.unwrap_err(),
            ManagedStoreError::GroupNotFound
        ));
        assert!(matches!(
            store
                .create_group(
                    GroupWriteRequest {
                        agent_token_issuance: test_group_issuance(AgentTokenIssuanceMode::Disabled),
                        auto_enroll_new_microsoft_users: false,
                        group_id: "anonymous".to_string(),
                        display_name: None,
                        description: None,
                        created_by: "admin".to_string(),
                    },
                    &test_execution_contexts()
                )
                .await
                .unwrap_err(),
            ManagedStoreError::InputInvalid(_)
        ));

        store
            .patch_principal(PrincipalPatchRequest {
                principal_id: "alice".to_string(),
                display_name: None,
                email: None,
                status: Some("disabled".to_string()),
            })
            .await
            .unwrap();
        store.add_group("alice", "users", "admin").await.unwrap();
        assert_eq!(
            store.groups("alice").await.unwrap(),
            vec!["users".to_string()]
        );
        assert!(matches!(
            store.active_principal("alice").await.unwrap_err(),
            ManagedStoreError::PrincipalDisabled
        ));
    }

    async fn put_alice_jira_credential(
        store: &ManagedStore,
        ring: &CredentialKeyRing,
        token: &str,
    ) -> CredentialMetadata {
        store
            .upsert_user_credential(
                ring,
                CredentialWriteRequest {
                    owner_principal_id: "alice".to_string(),
                    service: "jira".to_string(),
                    name: "default".to_string(),
                    profile: "jira-cloud-api-token".to_string(),
                    credential_kind: "basic_api_token".to_string(),
                    secret: json!({"username":"alice@example.com","token":token}),
                    metadata: json!({"displayName":"Jira"}),
                    actor: "alice".to_string(),
                },
                crate::CredentialManagementPurpose::Administrative,
            )
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn fresh_store_initializes_complete_resource_policy_baseline() {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        store.check_ready(None).await.unwrap();
        let status = store.status().await.unwrap();
        assert_eq!(status.schema_version, schema::VERSION);
        assert_eq!(status.principals, 0);
        assert_eq!(store.policy_revision().await.unwrap().generation, 0);
        assert_eq!(
            CREDENTIAL_AAD_SCHEMA_VERSION,
            "002_credential_secret_material"
        );
        let conn = store.pg_client().await;
        for table in ["resources", "resource_groups", "resource_group_members"] {
            assert!(
                conn.query_one("SELECT to_regclass('main.'||$1) IS NOT NULL", &[&table])
                    .await
                    .unwrap()
                    .get::<_, bool>(0)
            );
        }
        let columns=conn.query("SELECT attname::text FROM pg_attribute WHERE attrelid='main.policy_grants'::regclass AND attnum > 0",&[]).await.unwrap().into_iter().map(|r|r.get::<_,String>(0)).collect::<Vec<_>>();
        assert!(columns.iter().any(|c| c == "resources_json"));
        assert!(!columns.iter().any(|c| c == "resource_scopes_json"));
    }

    #[tokio::test]
    async fn policy_grants_load_from_managed_store() {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        let now = now_string();
        let conn = store.pg_client().await;

        conn.execute(
            "UPDATE policy_revisions
             SET generation = 3, updated_at = $1, updated_by = 'admin'
             WHERE id = 1",
            &[&now],
        )
        .await
        .unwrap();
        conn.execute("INSERT INTO policy_grants
             (grant_id, grant_order, service, actions_json, resources_json,
              credential_mode, priority, status, description, version, created_at, created_by,
              updated_at, updated_by, disabled_at, deleted_at)
             VALUES
             ('grant-active', 0, 'fake', '[\"echo\"]',
              '{\"resourceIds\":[],\"resourceGroupIds\":[]}', 'service', 10, 'active', 'active grant', 2,
              $1, 'admin', $1, 'admin', NULL, NULL),
             ('grant-disabled', 1, 'fake', '[\"echo\"]',
              '{\"resourceIds\":[],\"resourceGroupIds\":[]}', 'service', NULL, 'disabled', NULL, 1,
              $1, 'admin', $1, 'admin', $1, NULL)",&[&now]).await
        .unwrap();
        conn.execute(
            "INSERT INTO policy_grant_subjects (grant_id, subject, subject_order)
             VALUES
             ('grant-active', 'group:agents', 0),
             ('grant-active', 'user:agent-one', 1),
             ('grant-disabled', 'group:agents', 0)",
            &[],
        )
        .await
        .unwrap();
        conn.execute(
            "INSERT INTO policy_grant_contexts
             (grant_id, execution_context, context_order)
             VALUES
             ('grant-active', 'internal', 0),
             ('grant-active', 'workstation', 1),
             ('grant-disabled', 'default', 0)",
            &[],
        )
        .await
        .unwrap();

        let revision = store.policy_revision().await.unwrap();
        assert_eq!(revision.generation, 3);
        assert_eq!(revision.updated_by, "admin");
        assert_eq!(store.policy_grants().await.unwrap().len(), 2);
        let active = store.active_policy_grants().await.unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].grant_id, "grant-active");
        assert_eq!(
            active[0].subjects,
            vec!["group:agents".to_string(), "user:agent-one".to_string()]
        );
        assert_eq!(active[0].priority, Some(10));
        assert_eq!(
            active[0].execution_contexts,
            vec!["internal".to_string(), "workstation".to_string()]
        );
        assert_eq!(active[0].actions, vec!["echo".to_string()]);
        assert_eq!(active[0].resources, ResourceSelection::default());
    }

    #[tokio::test]
    async fn policy_grant_mutations_increment_revision_and_enforce_versions() {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        let grant_id = "jira-eng-search".to_string();

        let created = store
            .create_policy_grant(
                policy_grant_create_request(grant_id.clone()),
                |grants, validation, subjects, _catalog| {
                    assert_eq!(validation.revision.generation, 1);
                    assert_eq!(grants.len(), 1);
                    assert_eq!(grants[0].grant_id, grant_id);
                    assert!(subjects.groups.is_empty());
                    Ok(())
                },
            )
            .await
            .unwrap();
        assert_eq!(created.previous_revision.generation, 0);
        assert_eq!(created.revision.generation, 1);
        assert_eq!(created.grant.version, 1);
        assert_eq!(store.policy_revision().await.unwrap().generation, 1);

        let patched = store
            .patch_policy_grant(
                ManagedPolicyGrantPatchRequest {
                    grant_id: created.grant.grant_id.clone(),
                    expected_version: created.grant.version,
                    subjects: None,
                    execution_contexts: Some(vec![
                        "internal".to_string(),
                        "workstation".to_string(),
                    ]),
                    service: Some("fake".to_string()),
                    actions: None,
                    resources: None,
                    credential_mode: None,
                    priority: Some(Some(10)),
                    status: None,
                    description: Some(Some("Reads TEST".to_string())),
                    updated_by: "admin".to_string(),
                },
                |grants, validation, _subjects, _catalog| {
                    assert_eq!(validation.revision.generation, 2);
                    assert_eq!(grants.len(), 1);
                    assert_eq!(grants[0].priority, Some(10));
                    assert_eq!(
                        grants[0].execution_contexts,
                        vec!["internal".to_string(), "workstation".to_string()]
                    );
                    Ok(())
                },
            )
            .await
            .unwrap();
        assert_eq!(patched.grant.version, 2);
        assert_eq!(
            patched.grant.execution_contexts,
            vec!["internal".to_string(), "workstation".to_string()]
        );
        assert_eq!(patched.grant.description.as_deref(), Some("Reads TEST"));

        let stale = store
            .disable_policy_grant(
                ManagedPolicyGrantStatusRequest {
                    grant_id: patched.grant.grant_id.clone(),
                    expected_version: 1,
                    updated_by: "admin".to_string(),
                },
                |_, _, _, _| Ok(()),
            )
            .await
            .unwrap_err();
        assert!(matches!(stale, ManagedStoreError::VersionConflict));
        assert_eq!(stale.reason_code(), ReasonCode::VersionConflict);

        let missing = store
            .disable_policy_grant(
                ManagedPolicyGrantStatusRequest {
                    grant_id: Uuid::new_v4().to_string(),
                    expected_version: 1,
                    updated_by: "admin".to_string(),
                },
                |_, _, _, _| Ok(()),
            )
            .await
            .unwrap_err();
        assert!(matches!(missing, ManagedStoreError::PolicyGrantNotFound));
        assert_eq!(missing.reason_code(), ReasonCode::PolicyGrantNotFound);

        let disabled = store
            .disable_policy_grant(
                ManagedPolicyGrantStatusRequest {
                    grant_id: patched.grant.grant_id.clone(),
                    expected_version: patched.grant.version,
                    updated_by: "admin".to_string(),
                },
                |grants, validation, _subjects, _catalog| {
                    assert_eq!(validation.revision.generation, 3);
                    assert!(grants.is_empty());
                    Ok(())
                },
            )
            .await
            .unwrap();
        assert_eq!(disabled.grant.status, "disabled");
        assert!(disabled.grant.disabled_at.is_some());
        assert!(store.active_policy_grants().await.unwrap().is_empty());

        let enabled = store
            .enable_policy_grant(
                ManagedPolicyGrantStatusRequest {
                    grant_id: disabled.grant.grant_id.clone(),
                    expected_version: disabled.grant.version,
                    updated_by: "admin".to_string(),
                },
                |grants, validation, _subjects, _catalog| {
                    assert_eq!(validation.revision.generation, 4);
                    assert_eq!(grants.len(), 1);
                    Ok(())
                },
            )
            .await
            .unwrap();
        assert_eq!(enabled.grant.status, "active");
        assert!(enabled.grant.disabled_at.is_none());
        assert_eq!(enabled.grant.version, 4);

        let disabled_again = store
            .disable_policy_grant(
                ManagedPolicyGrantStatusRequest {
                    grant_id: enabled.grant.grant_id,
                    expected_version: enabled.grant.version,
                    updated_by: "admin".to_string(),
                },
                |grants, validation, _subjects, _catalog| {
                    assert_eq!(validation.revision.generation, 5);
                    assert!(grants.is_empty());
                    Ok(())
                },
            )
            .await
            .unwrap();
        let disabled_at = disabled_again.grant.disabled_at.clone();
        assert!(disabled_at.is_some());

        let mut disabled_auth_patch_validation_calls = 0;
        let disabled_auth_patch = store
            .patch_policy_grant(
                ManagedPolicyGrantPatchRequest {
                    grant_id: disabled_again.grant.grant_id,
                    expected_version: disabled_again.grant.version,
                    subjects: None,
                    execution_contexts: None,
                    service: Some("removed_service".to_string()),
                    actions: None,
                    resources: None,
                    credential_mode: None,
                    priority: None,
                    status: None,
                    description: None,
                    updated_by: "admin".to_string(),
                },
                |grants, validation, _subjects, _catalog| {
                    assert_eq!(validation.revision.generation, 6);
                    match disabled_auth_patch_validation_calls {
                        0 => assert!(grants.is_empty()),
                        1 => {
                            assert_eq!(grants.len(), 1);
                            assert_eq!(grants[0].status, "disabled");
                            assert_eq!(grants[0].service, "removed_service");
                        }
                        _ => panic!("unexpected disabled grant validation call"),
                    }
                    disabled_auth_patch_validation_calls += 1;
                    Ok(())
                },
            )
            .await
            .unwrap();
        assert_eq!(disabled_auth_patch_validation_calls, 2);
        assert_eq!(disabled_auth_patch.grant.version, 6);
        assert_eq!(disabled_auth_patch.grant.status, "disabled");
        assert_eq!(disabled_auth_patch.grant.disabled_at, disabled_at);

        let mut disabled_metadata_patch_validation_calls = 0;
        let disabled_patch = store
            .patch_policy_grant(
                ManagedPolicyGrantPatchRequest {
                    grant_id: disabled_auth_patch.grant.grant_id,
                    expected_version: disabled_auth_patch.grant.version,
                    subjects: None,
                    execution_contexts: None,
                    service: None,
                    actions: None,
                    resources: None,
                    credential_mode: None,
                    priority: None,
                    status: None,
                    description: Some(Some("Retained for audit".to_string())),
                    updated_by: "admin".to_string(),
                },
                |grants, validation, _subjects, _catalog| {
                    assert_eq!(validation.revision.generation, 7);
                    assert!(grants.is_empty());
                    disabled_metadata_patch_validation_calls += 1;
                    Ok(())
                },
            )
            .await
            .unwrap();
        assert_eq!(disabled_metadata_patch_validation_calls, 1);
        assert_eq!(disabled_patch.grant.version, 7);
        assert_eq!(disabled_patch.grant.status, "disabled");
        assert_eq!(
            disabled_patch.grant.description.as_deref(),
            Some("Retained for audit")
        );
        assert_eq!(disabled_patch.grant.disabled_at, disabled_at);

        let deleted = store
            .delete_policy_grant(
                ManagedPolicyGrantStatusRequest {
                    grant_id: disabled_patch.grant.grant_id,
                    expected_version: disabled_patch.grant.version,
                    updated_by: "admin".to_string(),
                },
                |grants, validation, _subjects, _catalog| {
                    assert_eq!(validation.revision.generation, 8);
                    assert!(grants.is_empty());
                    Ok(())
                },
            )
            .await
            .unwrap();
        assert_eq!(deleted.grant.status, "deleted");
        assert_eq!(deleted.grant.disabled_at, disabled_at);
        assert!(deleted.grant.deleted_at.is_some());
    }

    #[tokio::test]
    async fn scoped_policy_mutations_authorize_stored_service_before_version_checks() {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        let mut request = policy_grant_create_request("grant-scoped".to_string());
        request.service = "jira".to_string();
        let grant = store
            .create_policy_grant(request, |_, _, _, _| Ok(()))
            .await
            .unwrap()
            .grant;
        let grant = store
            .patch_policy_grant(
                ManagedPolicyGrantPatchRequest {
                    grant_id: grant.grant_id,
                    expected_version: grant.version,
                    subjects: None,
                    execution_contexts: None,
                    service: None,
                    actions: None,
                    resources: None,
                    credential_mode: None,
                    priority: None,
                    status: None,
                    description: Some(Some("versioned".to_string())),
                    updated_by: "admin".to_string(),
                },
                |_, _, _, _| Ok(()),
            )
            .await
            .unwrap()
            .grant;
        let scope = PolicyWriteScope::Services {
            services: BTreeSet::from(["confluence".to_string()]),
        };

        for expected_version in [grant.version - 1, grant.version, grant.version + 1] {
            let error = store
                .disable_policy_grant_authorized(
                    ManagedPolicyGrantStatusRequest {
                        grant_id: grant.grant_id.clone(),
                        expected_version,
                        updated_by: "admin".to_string(),
                    },
                    &scope,
                    |_, _, _, _| Ok(()),
                )
                .await
                .unwrap_err();
            assert!(
                matches!(error, ManagedStoreError::PolicyGrantNotFound),
                "unexpected scoped mutation error for version {expected_version}: {error:?}"
            );
        }
        assert_eq!(
            store.policy_grant(&grant.grant_id).await.unwrap().status,
            "active"
        );
        assert_eq!(store.policy_revision().await.unwrap().generation, 2);
    }

    #[tokio::test]
    async fn scoped_policy_patch_allows_unchanged_service_and_rejects_moves() {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        let mut create = policy_grant_create_request("grant-service-lock".to_string());
        create.service = "jira".to_string();
        let grant = store
            .create_policy_grant(create, |_, _, _, _| Ok(()))
            .await
            .unwrap()
            .grant;
        let scope = PolicyWriteScope::Services {
            services: BTreeSet::from(["jira".to_string(), "confluence".to_string()]),
        };
        let patch = |service, expected_version| ManagedPolicyGrantPatchRequest {
            grant_id: grant.grant_id.clone(),
            expected_version,
            subjects: None,
            execution_contexts: None,
            service,
            actions: None,
            resources: None,
            credential_mode: None,
            priority: None,
            status: None,
            description: Some(Some("scoped edit".to_string())),
            updated_by: "admin".to_string(),
        };

        store
            .validate_policy_grant_patch_authorized(
                patch(None, grant.version),
                &scope.as_read_scope(),
                |_, _, _, _| Ok(()),
            )
            .await
            .unwrap();
        let unchanged = store
            .patch_policy_grant_authorized(
                patch(Some("jira".to_string()), grant.version),
                &scope,
                |_, _, _, _| Ok(()),
            )
            .await
            .unwrap()
            .grant;
        assert_eq!(unchanged.service, "jira");

        for validate_only in [true, false] {
            let request = patch(Some("confluence".to_string()), 1);
            let error = if validate_only {
                store
                    .validate_policy_grant_patch_authorized(
                        request,
                        &scope.as_read_scope(),
                        |_, _, _, _| Ok(()),
                    )
                    .await
                    .unwrap_err()
            } else {
                store
                    .patch_policy_grant_authorized(request, &scope, |_, _, _, _| Ok(()))
                    .await
                    .unwrap_err()
            };
            assert!(matches!(
                error,
                ManagedStoreError::PolicyManagementServiceMoveDenied
            ));
        }
        assert_eq!(
            store.policy_grant(&grant.grant_id).await.unwrap().service,
            "jira"
        );
    }

    #[tokio::test]
    async fn service_policy_management_assignments_require_direct_manager_and_are_idempotent() {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        create_alice(&store).await;
        create_test_group(&store, "owners").await;
        store.add_group("alice", "owners", "admin").await.unwrap();
        let request = ServicePolicyManagementAssignmentPutRequest {
            service: "jira".into(),
            principal_id: "alice".into(),
            created_by: "admin".into(),
        };
        assert!(matches!(
            store
                .put_service_policy_management_assignment(request.clone())
                .await,
            Err(ManagedStoreError::InputInvalid(_))
        ));
        store
            .patch_principal_access(
                PrincipalAccessPatchRequest {
                    agent_token_issuance: None,
                    principal_id: "alice".into(),
                    role: Some(PrincipalRole::ServicePolicyManager),
                    self_service_enabled: None,
                    actor: "admin".into(),
                },
                &test_execution_contexts(),
            )
            .await
            .unwrap();
        let direct = store
            .put_service_policy_management_assignment(request.clone())
            .await
            .unwrap();
        assert_eq!(
            store
                .put_service_policy_management_assignment(request)
                .await
                .unwrap(),
            direct
        );
        assert_eq!(
            store
                .effective_service_policy_management_services("alice")
                .await
                .unwrap(),
            vec!["jira"]
        );
        assert_eq!(
            store
                .effective_service_policy_management_authorities("alice")
                .await
                .unwrap(),
            vec![EffectiveServicePolicyManagementAuthority {
                service: "jira".into(),
                assignment_id: direct.assignment_id,
                principal_id: "alice".into()
            }]
        );
        assert!(
            store
                .delete_service_policy_management_assignment("jira", "alice")
                .await
                .unwrap()
        );
        assert!(
            !store
                .delete_service_policy_management_assignment("jira", "alice")
                .await
                .unwrap()
        );
        assert!(
            store
                .effective_service_policy_management_services("alice")
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn policy_grant_candidate_validation_runs_before_commit() {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();

        let error = store
            .create_policy_grant(
                policy_grant_create_request(Uuid::new_v4().to_string()),
                |grants, validation, _subjects, _catalog| {
                    assert_eq!(grants.len(), 1);
                    assert_eq!(validation.revision.generation, 1);
                    Err(ManagedStoreError::InputInvalid(
                        "candidate rejected".to_string(),
                    ))
                },
            )
            .await
            .unwrap_err();

        assert!(
            matches!(error, ManagedStoreError::InputInvalid(message) if message == "candidate rejected")
        );
        assert_eq!(store.policy_revision().await.unwrap().generation, 0);
        assert!(store.policy_grants().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn malformed_policy_grant_json_is_schema_invalid() {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        let now = now_string();
        let conn = store.pg_client().await;

        conn.execute(
            "INSERT INTO policy_grants
             (grant_id, grant_order, service, actions_json, resources_json,
              credential_mode, priority, status, description, version, created_at, created_by,
              updated_at, updated_by, disabled_at, deleted_at)
             VALUES
             ('grant-malformed', 0, 'fake', '{malformed}',
              '{\"resourceIds\":[],\"resourceGroupIds\":[]}', 'service', NULL, 'active', NULL, 1,
              $1, 'admin', $1, 'admin', NULL, NULL)",
            &[&now],
        )
        .await
        .unwrap();
        conn.execute(
            "INSERT INTO policy_grant_subjects (grant_id, subject, subject_order)
             VALUES ('grant-malformed', 'group:agents', 0)",
            &[],
        )
        .await
        .unwrap();
        conn.execute(
            "INSERT INTO policy_grant_contexts
             (grant_id, execution_context, context_order)
             VALUES ('grant-malformed', 'default', 0)",
            &[],
        )
        .await
        .unwrap();

        assert!(matches!(
            store.active_policy_grants().await.unwrap_err(),
            ManagedStoreError::SchemaInvalid(message)
                if message == "policy grant actions are malformed"
        ));

        conn.execute(
            "UPDATE policy_grants
             SET actions_json = '[\"echo\"]',
                 resources_json = '{malformed}'
             WHERE grant_id = 'grant-malformed'",
            &[],
        )
        .await
        .unwrap();

        assert!(matches!(
            store.active_policy_grants().await.unwrap_err(),
            ManagedStoreError::SchemaInvalid(message)
                if message == "policy grant resource scopes are malformed"
        ));
    }

    #[tokio::test]
    async fn malformed_policy_grant_context_rows_are_schema_invalid() {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        let grant_id = "grant-context-corruption".to_string();
        store
            .create_policy_grant(
                policy_grant_create_request(grant_id.clone()),
                |_, _, _, _| Ok(()),
            )
            .await
            .unwrap();
        let conn = store.pg_client().await;
        conn.execute(
            "DELETE FROM policy_grant_contexts WHERE grant_id = $1",
            &[&grant_id],
        )
        .await
        .unwrap();
        assert!(matches!(
            store.active_policy_grants().await.unwrap_err(),
            ManagedStoreError::SchemaInvalid(message)
                if message.contains("has no execution contexts")
        ));

        conn.execute(
            "INSERT INTO policy_grant_contexts
             (grant_id, execution_context, context_order) VALUES ($1, 'internal', 1)",
            &[&grant_id],
        )
        .await
        .unwrap();
        assert!(matches!(
            store.active_policy_grants().await.unwrap_err(),
            ManagedStoreError::SchemaInvalid(message)
                if message.contains("execution contexts are malformed")
        ));

        conn.execute(
            "UPDATE policy_grant_contexts
             SET execution_context = 'Internal', context_order = 0
             WHERE grant_id = $1",
            &[&grant_id],
        )
        .await
        .unwrap();
        assert!(matches!(
            store.active_policy_grants().await.unwrap_err(),
            ManagedStoreError::SchemaInvalid(message)
                if message.contains("execution contexts are malformed")
        ));

        conn.execute(
            "DELETE FROM policy_grant_contexts WHERE grant_id = $1",
            &[&grant_id],
        )
        .await
        .unwrap();
        for index in 0..=EXECUTION_CONTEXT_MAX_VALUES {
            conn.execute(
                "INSERT INTO policy_grant_contexts
                 (grant_id, execution_context, context_order) VALUES ($1, $2, $3)",
                &[
                    &grant_id,
                    &format!("context-{index}"),
                    &i64::try_from(index).unwrap(),
                ],
            )
            .await
            .unwrap();
        }
        assert!(matches!(
            store.active_policy_grants().await.unwrap_err(),
            ManagedStoreError::SchemaInvalid(message)
                if message.contains("has too many execution contexts")
        ));
    }

    #[tokio::test]
    async fn check_schema_ready_is_cheap_and_does_not_run_structural_validation() {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        store
            .pg_client()
            .await
            .batch_execute("DROP INDEX idx_credentials_owner")
            .await
            .unwrap();
        store.check_schema_ready().await.unwrap();
        assert!(matches!(
            store.check_ready(None).await,
            Err(ManagedStoreError::SchemaInvalid(_))
        ));
    }

    #[tokio::test]
    async fn ready_rejects_malformed_secret_relationships() {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        let ring = key_ring("k1");
        create_alice(&store).await;
        let credential = put_alice_jira_credential(&store, &ring, "pat").await;
        store.check_ready(Some(&ring)).await.unwrap();
        store
            .pg_client()
            .await
            .execute(
                "DELETE FROM credential_secret_material WHERE secret_ref=$1",
                &[&credential.secret_ref],
            )
            .await
            .unwrap();
        assert!(store.check_ready(Some(&ring)).await.is_err());
    }

    fn local_write(password: &str) -> LocalPasswordWriteRequest {
        LocalPasswordWriteRequest {
            principal_id: "alice".into(),
            password: password.into(),
            min_password_length: 8,
            password_change_required: false,
            actor: "admin".into(),
        }
    }

    fn local_change(password: &str, replacement: bool) -> LocalPasswordChangeRequest {
        LocalPasswordChangeRequest {
            verification: LocalPasswordVerifyRequest {
                principal_id: "alice".into(),
                password: password.into(),
                source: "203.0.113.10".into(),
                max_failed_attempts: 3,
                lockout_ttl_seconds: 60,
            },
            new_password: "changed-password".into(),
            min_password_length: 8,
            replace_local_session: replacement,
            session_ttl_seconds: 3600,
        }
    }

    fn block_password_verification(
        hasher: &mut LocalPasswordHasher,
    ) -> (std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let release_rx = Mutex::new(release_rx);
        hasher.verification_hook = Some(Arc::new(move || {
            entered_tx.send(()).unwrap();
            release_rx.lock().unwrap().recv().unwrap();
        }));
        (entered_rx, release_tx)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn local_password_hash_work_is_bounded_and_does_not_block_token_resolution() {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        create_alice(&store).await;
        let mut hasher = local_password_hasher_for_test(21);
        let tokens = broker_token_hasher_for_test(22);
        store
            .enable_local_password(&hasher, local_write("first-password"))
            .await
            .unwrap();
        let issued = store
            .issue_broker_token(
                &tokens,
                BrokerTokenIssueRequest {
                    principal_id: "alice".into(),
                    name: "existing agent".into(),
                    token_class: BrokerTokenClass::AgentInvoke,
                    scopes: json!({"readOnly": false, "allowedExecutionContexts": ["default"]}),
                    expires_at: None,
                    created_by: "admin".into(),
                },
            )
            .await
            .unwrap();
        let (entered, release) = block_password_verification(&mut hasher);
        let handles = ["alice", "unknown-principal"].map(|principal| {
            let store = store.clone();
            let hasher = hasher.clone();
            tokio::spawn(async move {
                let mut request = local_change("first-password", false).verification;
                request.principal_id = principal.into();
                store.verify_local_password(&hasher, request).await
            })
        });
        for _ in 0..2 {
            entered
                .recv_timeout(std::time::Duration::from_secs(30))
                .unwrap();
        }
        for index in 0..32 {
            let mut request = local_change("bad-password", false).verification;
            request.principal_id = format!("unknown-{index}");
            assert!(matches!(
                store.verify_local_password(&hasher, request).await,
                Err(ManagedStoreError::LocalPasswordBusy)
            ));
        }
        let (resolved_tx, resolved_rx) = std::sync::mpsc::channel();
        let token_store = store.clone();
        let resolver = tokio::spawn(async move {
            resolved_tx
                .send(
                    token_store
                        .resolve_broker_token(&tokens, &issued.token)
                        .await,
                )
                .unwrap();
        });
        let resolved = resolved_rx.recv_timeout(std::time::Duration::from_secs(5));
        // Always release workers before assertions so a failed lock-isolation
        // regression cannot leave blocked test threads behind.
        for _ in 0..2 {
            release.send(()).unwrap();
        }
        let [known, unknown] = handles;
        let (known, unknown) = tokio::try_join!(known, unknown).unwrap();
        resolver.await.unwrap();
        assert_eq!(resolved.unwrap().unwrap().principal_id, "alice");
        assert!(known.is_ok());
        assert!(matches!(unknown, Err(ManagedStoreError::LocalLoginFailed)));
        assert_eq!(store.scope.password_work.hashes.available_permits(), 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn local_password_admin_recovery_survives_saturated_login_hash_work() {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        create_alice(&store).await;
        store
            .create_or_update_principal(
                PrincipalWriteRequest {
                    agent_token_issuance: test_principal_issuance(
                        PrincipalAgentTokenIssuance::Inherit,
                    ),
                    role: crate::PrincipalRole::User,
                    self_service_enabled: None,
                    principal_id: "bob".into(),
                    kind: "user".into(),
                    display_name: None,
                    email: None,
                    external_subject: None,
                    created_by: "admin".into(),
                },
                &test_execution_contexts(),
            )
            .await
            .unwrap();
        let mut hasher = local_password_hasher_for_test(21);
        store
            .enable_local_password(&hasher, local_write("first-password"))
            .await
            .unwrap();
        let (entered, release) = block_password_verification(&mut hasher);
        let handles = ["alice", "unknown-principal"].map(|principal| {
            let store = store.clone();
            let hasher = hasher.clone();
            tokio::spawn(async move {
                let mut request = local_change("first-password", false).verification;
                request.principal_id = principal.into();
                store.verify_local_password(&hasher, request).await
            })
        });
        for _ in 0..2 {
            entered
                .recv_timeout(std::time::Duration::from_secs(30))
                .unwrap();
        }
        assert_eq!(store.scope.password_work.hashes.available_permits(), 0);
        let admin_store = store.clone();
        let admin_hasher = hasher.clone();
        let (admin_tx, admin_rx) = std::sync::mpsc::channel();
        let admin = tokio::spawn(async move {
            let reset = admin_store
                .reset_local_password(&admin_hasher, local_write("replacement-password"))
                .await;
            let mut request = local_write("enrolled-password");
            request.principal_id = "bob".into();
            let enrollment = admin_store
                .enable_local_password(&admin_hasher, request)
                .await;
            admin_tx.send((reset, enrollment)).unwrap();
        });
        let completed = admin_rx.recv_timeout(std::time::Duration::from_secs(30));
        // Release login jobs even if recovery regresses, before asserting that
        // both administrative operations completed while those jobs were held.
        for _ in 0..2 {
            release.send(()).unwrap();
        }
        let [known, unknown] = handles;
        let outcomes = [known.await.unwrap(), unknown.await.unwrap()];
        admin.await.unwrap();
        let (reset, enrollment) = completed.unwrap();
        assert!(reset.is_ok(), "{reset:?}");
        assert!(enrollment.is_ok(), "{enrollment:?}");
        for outcome in outcomes {
            assert!(matches!(outcome, Err(ManagedStoreError::LocalLoginFailed)));
        }
        assert_eq!(store.scope.password_work.hashes.available_permits(), 2);
        assert_eq!(
            store.scope.password_work.admin_hashes.available_permits(),
            1
        );
        hasher.verification_hook = None;
        for (principal, password) in [
            ("alice", "replacement-password"),
            ("bob", "enrolled-password"),
        ] {
            let mut request = local_change(password, false).verification;
            request.principal_id = principal.into();
            assert!(store.verify_local_password(&hasher, request).await.is_ok());
        }
    }

    #[tokio::test]
    async fn local_password_request_admission_is_shared_across_reload_without_queuing() {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        let first = store.try_admit_local_password_request().unwrap();
        let second = store.clone().try_admit_local_password_request().unwrap();
        let hash_first = store.try_acquire_work().unwrap();
        let hash_second = store.try_acquire_work().unwrap();
        let admin_hash = store.try_acquire_admin_password_work().unwrap();
        // Reopen as hot reload does while old-snapshot jobs retain permits.
        let reloaded = store.for_reload();
        assert!(matches!(
            reloaded.try_admit_local_password_request(),
            Err(ManagedStoreError::LocalPasswordBusy)
        ));
        assert!(matches!(
            reloaded.try_acquire_work(),
            Err(ManagedStoreError::LocalPasswordBusy)
        ));
        assert!(matches!(
            reloaded.try_acquire_admin_password_work(),
            Err(ManagedStoreError::LocalPasswordBusy)
        ));
        let hasher = local_password_hasher_for_test(21);
        assert!(matches!(
            reloaded
                .reset_local_password(&hasher, local_write("replacement-password"))
                .await,
            Err(ManagedStoreError::LocalPasswordBusy)
        ));
        assert!(matches!(
            reloaded
                .enable_local_password(&hasher, local_write("enrolled-password"))
                .await,
            Err(ManagedStoreError::LocalPasswordBusy)
        ));
        drop(first);
        drop(hash_first);
        drop(admin_hash);
        assert!(reloaded.try_admit_local_password_request().is_ok());
        assert!(reloaded.try_acquire_work().is_ok());
        assert!(reloaded.try_acquire_admin_password_work().is_ok());
        drop(second);
        drop(hash_second);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn local_password_session_rechecks_reset_and_disable_after_hashing() {
        for mutation in ["reset", "disable_method", "disable_principal"] {
            let store = crate::postgresql::test_support::ManagedFixture::new()
                .await
                .store();
            create_alice(&store).await;
            let mut hasher = local_password_hasher_for_test(21);
            let tokens = broker_token_hasher_for_test(22);
            store
                .enable_local_password(&hasher, local_write("first-password"))
                .await
                .unwrap();
            let (entered, release) = block_password_verification(&mut hasher);
            let task_store = store.clone();
            let task_hasher = hasher.clone();
            let handle = tokio::spawn(async move {
                task_store
                    .authenticate_local_password_session(
                        &task_hasher,
                        &tokens,
                        local_change("first-password", false).verification,
                        3600,
                        None,
                    )
                    .await
            });
            entered
                .recv_timeout(std::time::Duration::from_secs(30))
                .unwrap();
            match mutation {
                "reset" => {
                    store
                        .reset_local_password(&hasher, local_write("replacement-password"))
                        .await
                        .unwrap();
                }
                "disable_method" => {
                    store
                        .disable_local_password("alice", "admin")
                        .await
                        .unwrap();
                }
                "disable_principal" => {
                    store.set_principal_enabled("alice", false).await.unwrap();
                }
                _ => unreachable!(),
            }
            release.send(()).unwrap();
            assert!(
                matches!(
                    handle.await.unwrap(),
                    Err(ManagedStoreError::LocalLoginFailed)
                ),
                "{mutation}"
            );
            let count: i64 = {
                let row = store
                    .pg_client()
                    .await
                    .query_one("SELECT COUNT(*) FROM browser_sessions", &[])
                    .await
                    .unwrap();
                row.get(0)
            };
            assert_eq!(count, 0, "{mutation}");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn local_password_change_cannot_overwrite_concurrent_reset() {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        create_alice(&store).await;
        let mut hasher = local_password_hasher_for_test(21);
        let tokens = broker_token_hasher_for_test(22);
        store
            .enable_local_password(&hasher, local_write("first-password"))
            .await
            .unwrap();
        let (entered, release) = block_password_verification(&mut hasher);
        let task_store = store.clone();
        let task_hasher = hasher.clone();
        let handle = tokio::spawn(async move {
            task_store
                .change_local_password(
                    &task_hasher,
                    &tokens,
                    local_change("first-password", true),
                    None,
                )
                .await
        });
        entered
            .recv_timeout(std::time::Duration::from_secs(30))
            .unwrap();
        store
            .reset_local_password(&hasher, local_write("replacement-password"))
            .await
            .unwrap();
        release.send(()).unwrap();
        assert!(matches!(
            handle.await.unwrap(),
            Err(ManagedStoreError::LocalLoginFailed)
        ));
        hasher.verification_hook = None;
        assert!(
            store
                .verify_local_password(
                    &hasher,
                    local_change("replacement-password", false).verification
                )
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn local_password_enrollment_is_explicit_and_summaries_describe_methods() {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        create_alice(&store).await;
        let hasher = local_password_hasher_for_test(21);
        let tokens = broker_token_hasher_for_test(22);
        assert_eq!(
            store.principal("alice").await.unwrap().sign_in_methods,
            SignInMethods::default()
        );
        assert!(matches!(
            store
                .reset_local_password(&hasher, local_write("first-password"))
                .await,
            Err(ManagedStoreError::LocalPasswordNotEnabled)
        ));
        assert!(store.list_login_methods("alice").await.unwrap().is_empty());
        reconcile_test_oidc_provider(&store, true, 3600, "dual-config").await;
        store
            .link_oidc_login_method(OidcLoginMethodLinkRequest {
                principal_id: "alice".into(),
                user_object_id: TEST_OIDC_USER.into(),
                actor: "admin".into(),
            })
            .await
            .unwrap();
        let enabled = store
            .enable_local_password(&hasher, local_write("first-password"))
            .await
            .unwrap();
        assert_eq!(enabled.previous_status, SignInMethodStatus::Absent);
        assert!(matches!(
            store
                .enable_local_password(&hasher, local_write("other-password"))
                .await,
            Err(ManagedStoreError::LocalPasswordAlreadyEnabled)
        ));
        let summary = SignInMethods {
            local_password: SignInMethodStatus::Active,
            microsoft: SignInMethodStatus::Active,
        };
        assert_eq!(
            store.principal("alice").await.unwrap().sign_in_methods,
            summary
        );
        assert_eq!(
            store.list_principals().await.unwrap()[0].sign_in_methods,
            summary
        );
        let serialized = serde_json::to_string(&store.list_principals().await.unwrap()).unwrap();
        assert!(
            !serialized.contains("first-password")
                && !serialized.contains("passwordHash")
                && !serialized.contains(TEST_OIDC_USER)
        );
        store
            .disable_local_password("alice", "admin")
            .await
            .unwrap();
        assert!(matches!(
            store
                .reset_local_password(&hasher, local_write("new-password"))
                .await,
            Err(ManagedStoreError::LocalPasswordNotEnabled)
        ));
        assert!(matches!(
            store
                .change_local_password(
                    &hasher,
                    &tokens,
                    local_change("first-password", false),
                    None
                )
                .await,
            Err(ManagedStoreError::LocalLoginFailed)
        ));
        assert_eq!(
            store
                .principal("alice")
                .await
                .unwrap()
                .sign_in_methods
                .local_password,
            SignInMethodStatus::Disabled
        );
        let enabled = store
            .enable_local_password(&hasher, local_write("replacement-password"))
            .await
            .unwrap();
        assert_eq!(enabled.previous_status, SignInMethodStatus::Disabled);
        assert_eq!(enabled.method.status, "active");
        assert!(
            store
                .verify_local_password(&hasher, local_change("first-password", false).verification)
                .await
                .is_err()
        );
        assert!(
            store
                .verify_local_password(
                    &hasher,
                    local_change("replacement-password", false).verification
                )
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn local_password_change_commits_replacement_session_and_revokes_old_sessions() {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        create_alice(&store).await;
        let hasher = local_password_hasher_for_test(23);
        let tokens = broker_token_hasher_for_test(24);
        let method = store
            .enable_local_password(&hasher, local_write("first-password"))
            .await
            .unwrap()
            .method;
        let old = store
            .issue_browser_session(
                &tokens,
                BrowserSessionIssueRequest {
                    principal_id: "alice".into(),
                    login_method: "local_password".into(),
                    login_method_id: Some(method.login_method_id),
                    ttl_seconds: 3600,
                    password_change_required: false,
                    created_by: "alice".into(),
                },
            )
            .await
            .unwrap();
        let changed = store
            .change_local_password(&hasher, &tokens, local_change("first-password", true), None)
            .await
            .unwrap();
        let new = changed.replacement_session.unwrap();
        assert!(!changed.verified.password_change_required);
        assert!(
            store
                .resolve_browser_session(&tokens, &old.token)
                .await
                .is_err()
        );
        assert!(
            store
                .resolve_browser_session(&tokens, &new.token)
                .await
                .is_ok()
        );
        assert!(
            store
                .verify_local_password(&hasher, local_change("first-password", false).verification)
                .await
                .is_err()
        );
        assert!(
            store
                .verify_local_password(
                    &hasher,
                    local_change("changed-password", false).verification
                )
                .await
                .is_ok()
        );
        // A replacement-session failure rolls back the password and revocations.
        for ttl in [0, 299, 7_776_001] {
            let mut invalid = local_change("changed-password", true);
            invalid.session_ttl_seconds = ttl;
            assert!(matches!(
                store
                    .change_local_password(&hasher, &tokens, invalid, None)
                    .await,
                Err(ManagedStoreError::InputInvalid(_))
            ));
            assert!(
                store
                    .resolve_browser_session(&tokens, &new.token)
                    .await
                    .is_ok()
            );
        }
    }

    #[tokio::test]
    async fn local_password_policy_failure_preserves_credentials_sessions_and_counters() {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        create_alice(&store).await;
        let hasher = local_password_hasher_for_test(23);
        let tokens = broker_token_hasher_for_test(24);
        store
            .enable_local_password(&hasher, local_write("first-password"))
            .await
            .unwrap();
        store
            .create_group(
                GroupWriteRequest {
                    group_id: "issuers".into(),
                    display_name: None,
                    description: None,
                    auto_enroll_new_microsoft_users: false,
                    agent_token_issuance: test_group_issuance(AgentTokenIssuanceMode::ReadOnly),
                    created_by: "admin".into(),
                },
                &test_execution_contexts(),
            )
            .await
            .unwrap();
        store.add_group("alice", "issuers", "admin").await.unwrap();
        let authenticated = store
            .authenticate_local_password_session(
                &hasher,
                &tokens,
                local_change("first-password", false).verification,
                3600,
                Some(&test_issuance_environment(
                    AgentTokenIssuanceAuthority::Managed,
                )),
            )
            .await
            .unwrap();
        let captured_policy = AgentTokenIssuancePolicy {
            source: AgentTokenIssuanceSource::Groups,
            contexts: vec![AgentTokenIssuanceContextPolicy {
                execution_context: "default".into(),
                mode: AgentTokenIssuanceMode::ReadOnly,
                group_ids: vec!["issuers".into()],
            }],
        };
        assert_eq!(
            authenticated.agent_token_issuance_policy,
            Some(captured_policy.clone())
        );
        let before_method = store.list_login_methods("alice").await.unwrap();
        assert!(matches!(
            store
                .verify_local_password(&hasher, local_change("wrong-password", false).verification)
                .await,
            Err(ManagedStoreError::LocalLoginFailed)
        ));
        {
            let conn = store.pg_client().await;
            conn.batch_execute("ALTER TABLE groups DROP CONSTRAINT groups_agent_token_issuance_check;
                 UPDATE groups SET agent_token_issuance = 'invalid-policy' WHERE group_id = 'issuers';").await
            .unwrap();
        }
        for operation in ["login", "local_change", "oidc_change"] {
            let result = if operation == "login" {
                store
                    .authenticate_local_password_session(
                        &hasher,
                        &tokens,
                        local_change("first-password", false).verification,
                        3600,
                        Some(&test_issuance_environment(
                            AgentTokenIssuanceAuthority::Managed,
                        )),
                    )
                    .await
                    .map(|_| ())
            } else {
                store
                    .change_local_password(
                        &hasher,
                        &tokens,
                        local_change("first-password", operation == "local_change"),
                        Some(&test_issuance_environment(
                            AgentTokenIssuanceAuthority::Managed,
                        )),
                    )
                    .await
                    .map(|_| ())
            };
            assert!(
                matches!(result, Err(ManagedStoreError::SchemaInvalid(_))),
                "{operation}"
            );
            assert_eq!(
                store
                    .list_broker_tokens_for_principal("alice")
                    .await
                    .unwrap()
                    .len(),
                1,
                "{operation}"
            );
            assert!(
                store
                    .resolve_browser_session(&tokens, &authenticated.session.token)
                    .await
                    .is_ok(),
                "{operation}"
            );
            let conn = store.pg_client().await;
            let attempts: i64 = {
                let row=conn.query_one("SELECT failed_attempts FROM local_password_failures WHERE principal_id = 'alice' AND source = '203.0.113.10'",&[]).await.unwrap();
                row.get(0)
            };
            assert_eq!(attempts, 1, "{operation}");
            let method = local_password_login_method(&store.test_writer().await, "alice")
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                method.password_set_at, before_method[0].password_set_at,
                "{operation}"
            );
            assert!(
                hasher
                    .verify_password(
                        "first-password",
                        &local_password_hash(&store.test_writer().await, &method.login_method_id)
                            .await
                            .unwrap()
                    )
                    .unwrap(),
                "{operation}"
            );
        }
        // Bad credentials still follow the normal failure/lockout path even
        // when a valid user's response policy cannot be resolved.
        for principal in ["alice", "unknown-user"] {
            for attempt in 1..=3 {
                let mut request = local_change("wrong-password", false).verification;
                request.principal_id = principal.into();
                request.source = "203.0.113.11".into();
                let result = store
                    .authenticate_local_password_session(
                        &hasher,
                        &tokens,
                        request,
                        3600,
                        Some(&test_issuance_environment(
                            AgentTokenIssuanceAuthority::Managed,
                        )),
                    )
                    .await;
                assert!(
                    match result {
                        Err(ManagedStoreError::LocalLoginFailed) => attempt < 3,
                        Err(ManagedStoreError::LocalLoginLocked) => attempt == 3,
                        _ => false,
                    },
                    "{principal}, attempt {attempt}"
                );
            }
        }
        store
            .pg_client()
            .await
            .execute(
                "UPDATE groups SET agent_token_issuance = 'read_only' WHERE group_id = 'issuers'",
                &[],
            )
            .await
            .unwrap();
        let changed = store
            .change_local_password(
                &hasher,
                &tokens,
                local_change("first-password", true),
                Some(&test_issuance_environment(
                    AgentTokenIssuanceAuthority::Managed,
                )),
            )
            .await
            .unwrap();
        assert_eq!(changed.agent_token_issuance_policy, Some(captured_policy));
        assert!(
            store
                .resolve_browser_session(&tokens, &changed.replacement_session.unwrap().token)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn local_password_change_cannot_undo_a_disable_from_another_connection() {
        assert_local_password_operation_observes_concurrent_write(false, false).await;
    }

    #[tokio::test]
    async fn local_password_change_cannot_undo_a_reset_from_another_connection() {
        assert_local_password_operation_observes_concurrent_write(true, false).await;
    }

    #[tokio::test]
    async fn local_password_login_cannot_issue_after_a_disable_from_another_connection() {
        assert_local_password_operation_observes_concurrent_write(false, true).await;
    }

    #[tokio::test]
    async fn local_password_login_cannot_issue_after_a_same_timestamp_reset() {
        assert_local_password_operation_observes_concurrent_write(true, true).await;
    }

    async fn assert_local_password_operation_observes_concurrent_write(reset: bool, login: bool) {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        create_alice(&store).await;
        let hasher = local_password_hasher_for_test(25);
        store
            .enable_local_password(&hasher, local_write("first-password"))
            .await
            .unwrap();
        let other = store.for_reload();
        let admin_hash = hasher.hash_password("admin-password").unwrap();
        let tx = store.test_writer().await;
        if reset {
            let existing = local_password_login_method(&tx, "alice")
                .await
                .unwrap()
                .unwrap();
            write_local_password_tx(
                &tx,
                &local_write("admin-password"),
                &admin_hash,
                Some(&existing),
            )
            .await
            .unwrap();
            // A rapid reset may share its predecessor's timestamp. Authorization
            // must observe the current hash even when that timestamp is identical.
            tx.execute("UPDATE principal_login_methods SET password_set_at = $1 WHERE login_method_id = $2",bind![existing.password_set_at, existing.login_method_id]).await
            .unwrap();
        } else {
            tx.execute("UPDATE principal_login_methods SET status = 'disabled' WHERE principal_id = 'alice'",&[]).await.unwrap();
        }
        let worker_hasher = hasher.clone();
        let task = async {
            if login {
                other
                    .authenticate_local_password_session(
                        &worker_hasher,
                        &broker_token_hasher_for_test(26),
                        local_change("first-password", false).verification,
                        3600,
                        None,
                    )
                    .await
                    .map(|_| ())
            } else {
                other
                    .change_local_password(
                        &worker_hasher,
                        &broker_token_hasher_for_test(26),
                        local_change("first-password", true),
                        None,
                    )
                    .await
                    .map(|_| ())
            }
        };
        let (result, ()) = tokio::join!(task, commit_after_contender(tx));
        assert!(matches!(result, Err(ManagedStoreError::LocalLoginFailed)));
        assert!(
            store
                .list_broker_tokens_for_principal("alice")
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            store
                .principal("alice")
                .await
                .unwrap()
                .sign_in_methods
                .local_password,
            if reset {
                SignInMethodStatus::Active
            } else {
                SignInMethodStatus::Disabled
            }
        );
        if reset {
            assert!(
                store
                    .verify_local_password(
                        &hasher,
                        local_change("admin-password", false).verification,
                    )
                    .await
                    .is_ok()
            );
            assert!(matches!(
                store
                    .verify_local_password(
                        &hasher,
                        local_change("changed-password", false).verification,
                    )
                    .await,
                Err(ManagedStoreError::LocalLoginFailed)
            ));
        }
    }

    #[tokio::test]
    async fn local_password_reset_revokes_existing_browser_sessions() {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        create_alice(&store).await;
        let password_hasher = local_password_hasher_for_test(11);
        let token_hasher = broker_token_hasher_for_test(12);

        let method = store
            .enable_local_password(
                &password_hasher,
                LocalPasswordWriteRequest {
                    principal_id: "alice".to_string(),
                    password: "first-password".to_string(),
                    min_password_length: 8,
                    password_change_required: true,
                    actor: "admin".to_string(),
                },
            )
            .await
            .unwrap()
            .method;
        assert!(method.must_change_password);
        let password_hash_phc = {
            local_password_hash(&store.test_writer().await, &method.login_method_id)
                .await
                .unwrap()
        };
        assert!(password_hash_phc.contains("m=65536,t=3,p=1"));
        let verified = store
            .verify_local_password(
                &password_hasher,
                LocalPasswordVerifyRequest {
                    principal_id: "alice".to_string(),
                    password: "first-password".to_string(),
                    source: "203.0.113.10".to_string(),
                    max_failed_attempts: 3,
                    lockout_ttl_seconds: 60,
                },
            )
            .await
            .unwrap();
        assert!(verified.password_change_required);
        let session = store
            .issue_browser_session(
                &token_hasher,
                BrowserSessionIssueRequest {
                    principal_id: "alice".to_string(),
                    login_method: "local_password".to_string(),
                    login_method_id: Some(verified.login_method_id),
                    ttl_seconds: 3600,
                    password_change_required: verified.password_change_required,
                    created_by: "alice".to_string(),
                },
            )
            .await
            .unwrap();

        assert_eq!(
            store
                .resolve_browser_session(&token_hasher, &session.token)
                .await
                .unwrap()
                .principal_id,
            "alice"
        );

        store
            .reset_local_password(
                &password_hasher,
                LocalPasswordWriteRequest {
                    principal_id: "alice".to_string(),
                    password: "second-password".to_string(),
                    min_password_length: 8,
                    password_change_required: false,
                    actor: "admin".to_string(),
                },
            )
            .await
            .unwrap();

        assert!(matches!(
            store
                .resolve_browser_session(&token_hasher, &session.token)
                .await
                .unwrap_err(),
            ManagedStoreError::BrokerTokenRevoked
        ));
        assert!(matches!(
            store
                .verify_local_password(
                    &password_hasher,
                    LocalPasswordVerifyRequest {
                        principal_id: "alice".to_string(),
                        password: "first-password".to_string(),
                        source: "203.0.113.10".to_string(),
                        max_failed_attempts: 3,
                        lockout_ttl_seconds: 60,
                    },
                )
                .await
                .unwrap_err(),
            ManagedStoreError::LocalLoginFailed
        ));
        assert!(
            store
                .verify_local_password(
                    &password_hasher,
                    LocalPasswordVerifyRequest {
                        principal_id: "alice".to_string(),
                        password: "second-password".to_string(),
                        source: "203.0.113.10".to_string(),
                        max_failed_attempts: 3,
                        lockout_ttl_seconds: 60,
                    },
                )
                .await
                .is_ok()
        );
        let serialized = serde_json::to_value(method).unwrap();
        assert!(serialized.get("passwordHashPhc").is_none());
    }

    #[tokio::test]
    async fn local_password_admin_methods_work_for_disabled_principals() {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        create_alice(&store).await;
        store.set_principal_enabled("alice", false).await.unwrap();
        let password_hasher = local_password_hasher_for_test(17);

        let method = store
            .enable_local_password(
                &password_hasher,
                LocalPasswordWriteRequest {
                    principal_id: "alice".to_string(),
                    password: "disabled-password".to_string(),
                    min_password_length: 8,
                    password_change_required: false,
                    actor: "admin".to_string(),
                },
            )
            .await
            .unwrap()
            .method;
        assert!(!method.must_change_password);
        assert_eq!(store.list_login_methods("alice").await.unwrap().len(), 1);

        let disabled = store
            .disable_local_password("alice", "admin")
            .await
            .unwrap();
        assert_eq!(disabled.status, "disabled");
        let unlocked = store.unlock_local_password("alice", "admin").await.unwrap();
        assert_eq!(unlocked.status, "disabled");
        assert!(matches!(
            store
                .verify_local_password(
                    &password_hasher,
                    LocalPasswordVerifyRequest {
                        principal_id: "alice".to_string(),
                        password: "disabled-password".to_string(),
                        source: "203.0.113.10".to_string(),
                        max_failed_attempts: 3,
                        lockout_ttl_seconds: 60,
                    },
                )
                .await
                .unwrap_err(),
            ManagedStoreError::LocalLoginFailed
        ));
    }

    #[tokio::test]
    async fn service_accounts_are_noninteractive_and_only_receive_agent_tokens() {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        let password_hasher = local_password_hasher_for_test(71);
        let token_hasher = broker_token_hasher_for_test(72);
        let service_account = store
            .create_principal(
                PrincipalWriteRequest {
                    agent_token_issuance: test_principal_issuance(
                        PrincipalAgentTokenIssuance::Inherit,
                    ),
                    role: crate::PrincipalRole::User,
                    self_service_enabled: None,
                    principal_id: "svc-reporter".to_string(),
                    kind: "service_account".to_string(),
                    display_name: Some("Reporting service".to_string()),
                    email: None,
                    external_subject: None,
                    created_by: "admin".to_string(),
                },
                &test_execution_contexts(),
            )
            .await
            .unwrap();
        assert_eq!(service_account.kind, "service_account");

        assert!(matches!(
            store.enable_local_password(
                &password_hasher,
                LocalPasswordWriteRequest {
                    principal_id: "svc-reporter".to_string(),
                    password: "service-account-password".to_string(),
                    min_password_length: 8,
                    password_change_required: false,
                    actor: "admin".to_string(),
                },
            ).await,
            Err(ManagedStoreError::InputInvalid(message))
                if message == "operation is only available to interactive user principals"
        ));
        assert!(matches!(
            store
                .link_oidc_login_method(OidcLoginMethodLinkRequest {
                    principal_id: "svc-reporter".to_string(),
                    user_object_id: TEST_OIDC_USER.to_string(),
                    actor: "admin".to_string(),
                })
                .await,
            Err(ManagedStoreError::InputInvalid(_))
        ));
        assert!(matches!(
            store
                .patch_principal_access(
                    crate::PrincipalAccessPatchRequest {
                        agent_token_issuance: None,
                        principal_id: ("svc-reporter").into(),
                        role: Some(crate::PrincipalRole::Admin),
                        self_service_enabled: None,
                        actor: ("admin").into()
                    },
                    &test_execution_contexts()
                )
                .await,
            Err(ManagedStoreError::InputInvalid(_))
        ));
        create_test_group(&store, "configured-admins").await;
        store
            .add_group("svc-reporter", "configured-admins", "admin")
            .await
            .unwrap();
        assert!(
            !store
                .principal("svc-reporter")
                .await
                .map(|principal| principal.role == crate::PrincipalRole::Admin)
                .unwrap()
        );
        assert_eq!(store.active_admin_principal_count().await.unwrap(), 0);

        for token_class in [BrokerTokenClass::UserManage, BrokerTokenClass::Admin] {
            assert!(matches!(
                store.issue_broker_token(
                    &token_hasher,
                    BrokerTokenIssueRequest {
                        principal_id: "svc-reporter".to_string(),
                        name: "interactive token".to_string(),
                        token_class,
                        scopes: json!({}),
                        expires_at: None,
                        created_by: "admin".to_string(),
                    },
                ).await,
                Err(ManagedStoreError::InputInvalid(message))
                    if message == "service accounts may only receive agent_invoke tokens"
            ));
        }

        let agent = store
            .issue_broker_token(
                &token_hasher,
                BrokerTokenIssueRequest {
                    principal_id: "svc-reporter".to_string(),
                    name: "reporting agent".to_string(),
                    token_class: BrokerTokenClass::AgentInvoke,
                    scopes: json!({
                        "allowedServices": ["fake"],
                        "readOnly": false, "allowedExecutionContexts": ["internal"],
                        "serviceRestrictions": {
                            "fake": {
                                "actions": ["echo"],
                                "resources": {}
                            }
                        }
                    }),
                    expires_at: None,
                    created_by: "admin".to_string(),
                },
            )
            .await
            .unwrap();
        let resolved = store
            .resolve_broker_token(&token_hasher, &agent.token)
            .await
            .unwrap();
        assert_eq!(resolved.principal_id, "svc-reporter");
        assert_eq!(
            resolved.principal_kind,
            Some(crate::PrincipalKind::ServiceAccount)
        );
        let conn = store.pg_client().await;
        assert_eq!(
            principal_kind_at_conn(&store.test_writer().await, "svc-reporter")
                .await
                .unwrap(),
            Some(crate::PrincipalKind::ServiceAccount)
        );
        assert_eq!(
            principal_kind_at_conn(&store.test_writer().await, "not-stored")
                .await
                .unwrap(),
            None
        );
        drop(conn);

        store
            .create_principal(
                PrincipalWriteRequest {
                    agent_token_issuance: test_principal_issuance(
                        PrincipalAgentTokenIssuance::Inherit,
                    ),
                    role: crate::PrincipalRole::User,
                    self_service_enabled: None,
                    principal_id: "legacy-service".to_string(),
                    kind: "user".to_string(),
                    display_name: None,
                    email: None,
                    external_subject: None,
                    created_by: "admin".to_string(),
                },
                &test_execution_contexts(),
            )
            .await
            .unwrap();
        let method = store
            .enable_local_password(
                &password_hasher,
                LocalPasswordWriteRequest {
                    principal_id: "legacy-service".to_string(),
                    password: "legacy-service-password".to_string(),
                    min_password_length: 8,
                    password_change_required: false,
                    actor: "admin".to_string(),
                },
            )
            .await
            .unwrap()
            .method;
        store
            .patch_principal_access(
                crate::PrincipalAccessPatchRequest {
                    agent_token_issuance: None,
                    principal_id: ("legacy-service").into(),
                    role: Some(crate::PrincipalRole::Admin),
                    self_service_enabled: None,
                    actor: ("admin").into(),
                },
                &test_execution_contexts(),
            )
            .await
            .unwrap();
        assert_eq!(store.active_admin_principal_count().await.unwrap(), 1);
        let session = store
            .issue_browser_session(
                &token_hasher,
                BrowserSessionIssueRequest {
                    principal_id: "legacy-service".to_string(),
                    login_method: "local_password".to_string(),
                    login_method_id: Some(method.login_method_id.clone()),
                    ttl_seconds: 3_600,
                    password_change_required: false,
                    created_by: "legacy-service".to_string(),
                },
            )
            .await
            .unwrap();
        let management = store
            .issue_broker_token(
                &token_hasher,
                BrokerTokenIssueRequest {
                    principal_id: "legacy-service".to_string(),
                    name: "legacy setup".to_string(),
                    token_class: BrokerTokenClass::UserManage,
                    scopes: json!({}),
                    expires_at: None,
                    created_by: "admin".to_string(),
                },
            )
            .await
            .unwrap();
        let oidc_provider =
            reconcile_test_oidc_provider(&store, true, 3_600, "service-account-login-test").await;
        store
            .link_oidc_login_method(OidcLoginMethodLinkRequest {
                principal_id: "legacy-service".to_string(),
                user_object_id: TEST_OIDC_USER.to_string(),
                actor: "admin".to_string(),
            })
            .await
            .unwrap();
        assert!(matches!(
            store
                .create_or_update_principal(
                    PrincipalWriteRequest {
                        agent_token_issuance: test_principal_issuance(
                            PrincipalAgentTokenIssuance::Inherit
                        ),
                        role: crate::PrincipalRole::User,
                        self_service_enabled: None,
                        principal_id: "legacy-service".to_string(),
                        kind: "service_account".to_string(),
                        display_name: None,
                        email: None,
                        external_subject: None,
                        created_by: "admin".to_string(),
                    },
                    &test_execution_contexts()
                )
                .await,
            Err(ManagedStoreError::InputInvalid(_))
        ));
        // Simulate legacy corruption predating the human-kind guard. Normal writes
        // cannot create this state; the old token/login rejection still matters.
        store.pg_client().await.batch_execute("DROP TRIGGER principal_identity_access_preserve_human_kind ON principals;
            DELETE FROM principal_identity_access WHERE principal_id='legacy-service';
            UPDATE principals SET role='user',self_service_enabled=0,kind='service_account' WHERE principal_id='legacy-service';").await.unwrap();
        assert_eq!(
            store.active_admin_principal_count().await.unwrap(),
            0,
            "a legacy admin-role row cannot make a noninteractive principal count as an admin"
        );
        assert!(matches!(
            store.unlock_local_password("legacy-service", "admin").await,
            Err(ManagedStoreError::InputInvalid(message))
                if message == "operation is only available to interactive user principals"
        ));
        assert!(matches!(
            store.disable_local_password("legacy-service", "admin").await,
            Err(ManagedStoreError::InputInvalid(message))
                if message == "operation is only available to interactive user principals"
        ));

        assert!(matches!(
            store
                .verify_local_password(
                    &password_hasher,
                    LocalPasswordVerifyRequest {
                        principal_id: "legacy-service".to_string(),
                        password: "legacy-service-password".to_string(),
                        source: "203.0.113.10".to_string(),
                        max_failed_attempts: 3,
                        lockout_ttl_seconds: 60,
                    },
                )
                .await,
            Err(ManagedStoreError::LocalLoginFailed)
        ));
        assert!(matches!(
            store
                .resolve_browser_session(&token_hasher, &session.token)
                .await,
            Err(ManagedStoreError::BrokerTokenClassDenied)
        ));
        assert!(matches!(
            store
                .resolve_broker_token(&token_hasher, &management.token)
                .await,
            Err(ManagedStoreError::BrokerTokenClassDenied)
        ));
        assert!(
            store
                .broker_token(&management.record.token_id)
                .await
                .unwrap()
                .last_used_at
                .is_none(),
            "kind-denied management tokens must not record successful use"
        );
        let callback_now = normalized_now_string();
        assert!(matches!(
            store
                .complete_oidc_login(
                    &token_hasher,
                    test_oidc_completion_request(
                        1,
                        oidc_provider.config_generation,
                        TEST_OIDC_USER,
                        "legacy-service",
                        &[],
                        &callback_now,
                    ),
                ).await
                .unwrap(),
            OidcCompletionOutcome::Denied { reason }
                if reason == "principal_not_interactive"
        ));
        assert!(matches!(
            store
                .issue_browser_session(
                    &token_hasher,
                    BrowserSessionIssueRequest {
                        principal_id: "legacy-service".to_string(),
                        login_method: "local_password".to_string(),
                        login_method_id: Some(method.login_method_id),
                        ttl_seconds: 3_600,
                        password_change_required: false,
                        created_by: "admin".to_string(),
                    },
                )
                .await,
            Err(ManagedStoreError::InputInvalid(_))
        ));
    }

    #[tokio::test]
    async fn initial_admin_bootstrap_creates_forced_reset_admin_login() {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        let password_hasher = local_password_hasher_for_test(21);
        let token_hasher = broker_token_hasher_for_test(22);

        let principal = store
            .bootstrap_initial_admin(
                &password_hasher,
                InitialAdminBootstrapRequest {
                    principal_id: "admin".to_string(),
                    password: "initial-admin-password".to_string(),
                    min_password_length: 8,
                },
            )
            .await
            .unwrap();

        assert_eq!(principal.principal_id, "admin");
        assert_eq!(principal.role, PrincipalRole::Admin);
        let identity_access = store.identity_access("admin").await.unwrap();
        assert!(!identity_access.paused);
        assert_eq!(identity_access.version, 1);
        assert_eq!(identity_access.updated_by, "system:initial_admin");
        assert_eq!(store.principal_count().await.unwrap(), 1);
        assert_eq!(store.active_admin_principal_count().await.unwrap(), 1);

        let verified = store
            .verify_local_password(
                &password_hasher,
                LocalPasswordVerifyRequest {
                    principal_id: "admin".to_string(),
                    password: "initial-admin-password".to_string(),
                    source: "203.0.113.10".to_string(),
                    max_failed_attempts: 3,
                    lockout_ttl_seconds: 60,
                },
            )
            .await
            .unwrap();
        assert!(verified.password_change_required);
        assert_eq!(verified.role, PrincipalRole::Admin);
        let issued = store
            .issue_browser_session(
                &token_hasher,
                BrowserSessionIssueRequest {
                    principal_id: "admin".to_string(),
                    login_method: "local_password".to_string(),
                    login_method_id: Some(verified.login_method_id),
                    ttl_seconds: 3600,
                    password_change_required: verified.password_change_required,
                    created_by: "admin".to_string(),
                },
            )
            .await
            .unwrap();
        let session = store
            .resolve_browser_session(&token_hasher, &issued.token)
            .await
            .unwrap();
        assert_eq!(session.role, PrincipalRole::Admin);
        assert!(session.password_change_required);
    }

    #[tokio::test]
    async fn last_active_admin_guards_disable_role_and_local_password() {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        create_alice(&store).await;
        store
            .patch_principal_access(
                crate::PrincipalAccessPatchRequest {
                    agent_token_issuance: None,
                    principal_id: ("alice").into(),
                    role: Some(crate::PrincipalRole::Admin),
                    self_service_enabled: None,
                    actor: ("admin").into(),
                },
                &test_execution_contexts(),
            )
            .await
            .unwrap();
        let password_hasher = local_password_hasher_for_test(23);
        store
            .enable_local_password(
                &password_hasher,
                LocalPasswordWriteRequest {
                    principal_id: "alice".to_string(),
                    password: "alice-admin-password".to_string(),
                    min_password_length: 8,
                    password_change_required: false,
                    actor: "admin".to_string(),
                },
            )
            .await
            .unwrap();

        assert!(matches!(
            store
                .set_principal_enabled("alice", false)
                .await
                .unwrap_err(),
            ManagedStoreError::InputInvalid(_)
        ));
        assert!(matches!(
            store
                .patch_principal_access(
                    crate::PrincipalAccessPatchRequest {
                        agent_token_issuance: None,
                        principal_id: ("alice").into(),
                        role: Some(crate::PrincipalRole::User),
                        self_service_enabled: None,
                        actor: "test".into()
                    },
                    &test_execution_contexts()
                )
                .await
                .unwrap_err(),
            ManagedStoreError::InputInvalid(_)
        ));
        assert!(matches!(
            store
                .disable_local_password("alice", "admin")
                .await
                .unwrap_err(),
            ManagedStoreError::InputInvalid(_)
        ));

        store
            .create_principal(
                PrincipalWriteRequest {
                    agent_token_issuance: test_principal_issuance(
                        PrincipalAgentTokenIssuance::Inherit,
                    ),
                    role: crate::PrincipalRole::User,
                    self_service_enabled: None,
                    principal_id: "bob".to_string(),
                    kind: "user".to_string(),
                    display_name: None,
                    email: None,
                    external_subject: None,
                    created_by: "admin".to_string(),
                },
                &test_execution_contexts(),
            )
            .await
            .unwrap();
        store
            .patch_principal_access(
                crate::PrincipalAccessPatchRequest {
                    agent_token_issuance: None,
                    principal_id: ("bob").into(),
                    role: Some(crate::PrincipalRole::Admin),
                    self_service_enabled: None,
                    actor: ("alice").into(),
                },
                &test_execution_contexts(),
            )
            .await
            .unwrap();

        store.set_principal_enabled("alice", false).await.unwrap();
        assert_eq!(store.principal("alice").await.unwrap().status, "disabled");
        assert_eq!(store.active_admin_principal_count().await.unwrap(), 1);
    }

    #[test]
    fn encrypts_decrypts_and_rejects_wrong_aad() {
        let ring = key_ring("k1");
        let aad = CredentialAad {
            credential_id: "credential".to_string(),
            owner_kind: "user".to_string(),
            owner_principal_id: "alice".to_string(),
            service: "jira".to_string(),
            name: "default".to_string(),
            profile: "jira-cloud-api-token".to_string(),
            credential_kind: "basic_api_token".to_string(),
            secret_backend: SQLITE_ENCRYPTED_BACKEND.to_string(),
            secret_ref: "sqlite:00000000-0000-4000-8000-000000000001".to_string(),
            material_version: "00000000-0000-4000-8000-000000000002".to_string(),
            key_id: "k1".to_string(),
        };
        let secret = json!({"username":"alice@example.com","token":"pat"});
        let encrypted = ring.encrypt(&secret, &aad).unwrap();
        assert_ne!(encrypted.ciphertext, serde_json::to_vec(&secret).unwrap());
        let decrypted = ring
            .decrypt(
                &encrypted.key_id,
                &encrypted.nonce,
                &encrypted.ciphertext,
                &aad,
            )
            .unwrap();
        assert_eq!(decrypted, secret);
        for wrong_aad in [
            CredentialAad {
                credential_id: "other-credential".to_string(),
                ..aad.clone()
            },
            CredentialAad {
                owner_kind: "service_account".to_string(),
                ..aad.clone()
            },
            CredentialAad {
                owner_principal_id: "bob".to_string(),
                ..aad.clone()
            },
            CredentialAad {
                service: "confluence".to_string(),
                ..aad.clone()
            },
            CredentialAad {
                name: "other".to_string(),
                ..aad.clone()
            },
            CredentialAad {
                profile: "other-profile".to_string(),
                ..aad.clone()
            },
            CredentialAad {
                credential_kind: "bearer_token".to_string(),
                ..aad.clone()
            },
            CredentialAad {
                secret_backend: "other_backend".to_string(),
                ..aad.clone()
            },
            CredentialAad {
                secret_ref: "sqlite:00000000-0000-4000-8000-000000000003".to_string(),
                ..aad.clone()
            },
            CredentialAad {
                material_version: "00000000-0000-4000-8000-000000000004".to_string(),
                ..aad.clone()
            },
            CredentialAad {
                key_id: "other-key".to_string(),
                ..aad.clone()
            },
        ] {
            let error = ring
                .decrypt(
                    &encrypted.key_id,
                    &encrypted.nonce,
                    &encrypted.ciphertext,
                    &wrong_aad,
                )
                .unwrap_err();
            assert!(matches!(error, ManagedStoreError::CredentialDecryptFailed));
        }
    }

    #[test]
    fn token_hashes_do_not_store_raw_tokens() {
        let temp = TempDir::new().unwrap();
        let key_path = temp.path().join("hash-key");
        fs::write(&key_path, key(9)).unwrap();
        let hasher = BrokerTokenHasher::load(&BrokerTokensConfig {
            hash_key_ref: format!("file:{}", key_path.display()),
            default_agent_invoke_ttl: None,
            default_user_manage_ttl: None,
            default_admin_ttl: None,
            max_self_issued_agent_invoke_ttl: None,
            ..Default::default()
        })
        .unwrap();
        let token = generate_broker_token(&BrokerTokenClass::AgentInvoke);
        let hash = hasher.hash(&token).unwrap();
        assert_ne!(hash, token);
        assert_eq!(hash, hasher.hash(&token).unwrap());
    }

    #[tokio::test]
    async fn broker_token_issue_can_require_active_principal_role() {
        let temp = TempDir::new().unwrap();

        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        let key_path = temp.path().join("hash-key");
        fs::write(&key_path, key(9)).unwrap();
        let hasher = BrokerTokenHasher::load(&BrokerTokensConfig {
            hash_key_ref: format!("file:{}", key_path.display()),
            default_agent_invoke_ttl: None,
            default_user_manage_ttl: None,
            default_admin_ttl: None,
            max_self_issued_agent_invoke_ttl: None,
            ..Default::default()
        })
        .unwrap();
        store
            .create_or_update_principal(
                PrincipalWriteRequest {
                    agent_token_issuance: test_principal_issuance(
                        PrincipalAgentTokenIssuance::Inherit,
                    ),
                    role: crate::PrincipalRole::User,
                    self_service_enabled: None,
                    principal_id: "alice".to_string(),
                    kind: "user".to_string(),
                    display_name: None,
                    email: None,
                    external_subject: None,
                    created_by: "admin".to_string(),
                },
                &test_execution_contexts(),
            )
            .await
            .unwrap();
        let request = BrokerTokenIssueRequest {
            principal_id: "alice".to_string(),
            name: "admin".to_string(),
            token_class: BrokerTokenClass::Admin,
            scopes: json!({}),
            expires_at: None,
            created_by: "admin".to_string(),
        };
        assert!(matches!(
            store
                .issue_broker_token(&hasher, request.clone())
                .await
                .unwrap_err(),
            ManagedStoreError::InputInvalid(_)
        ));
        store
            .patch_principal_access(
                crate::PrincipalAccessPatchRequest {
                    agent_token_issuance: None,
                    principal_id: ("alice").into(),
                    role: Some(crate::PrincipalRole::Admin),
                    self_service_enabled: None,
                    actor: ("admin").into(),
                },
                &test_execution_contexts(),
            )
            .await
            .unwrap();
        let issued = store.issue_broker_token(&hasher, request).await.unwrap();
        assert_eq!(issued.record.token_class, BrokerTokenClass::Admin);

        store
            .create_or_update_principal(
                PrincipalWriteRequest {
                    agent_token_issuance: test_principal_issuance(
                        PrincipalAgentTokenIssuance::Inherit,
                    ),
                    role: crate::PrincipalRole::User,
                    self_service_enabled: None,
                    principal_id: "bob".to_string(),
                    kind: "user".to_string(),
                    display_name: None,
                    email: None,
                    external_subject: None,
                    created_by: "admin".to_string(),
                },
                &test_execution_contexts(),
            )
            .await
            .unwrap();
        store
            .patch_principal(PrincipalPatchRequest {
                principal_id: "bob".to_string(),
                display_name: None,
                email: None,
                status: Some("disabled".to_string()),
            })
            .await
            .unwrap();
        assert!(matches!(
            store
                .issue_broker_token(
                    &hasher,
                    BrokerTokenIssueRequest {
                        principal_id: "bob".to_string(),
                        name: "admin".to_string(),
                        token_class: BrokerTokenClass::Admin,
                        scopes: json!({}),
                        expires_at: None,
                        created_by: "admin".to_string(),
                    }
                )
                .await
                .unwrap_err(),
            ManagedStoreError::PrincipalDisabled
        ));
    }

    #[tokio::test]
    async fn agent_token_issuance_validates_class_specific_caveats_before_insert() {
        let registry = context_registry(&["workstation", "external"]);
        let environment = AgentTokenIssuanceEnvironment::new(
            AgentTokenIssuanceAuthority::Managed,
            registry.clone(),
        );

        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        let hasher = broker_token_hasher_for_test(41);
        create_alice(&store).await;
        store
            .patch_principal_access(
                PrincipalAccessPatchRequest {
                    principal_id: "alice".into(),
                    role: None,
                    self_service_enabled: None,
                    agent_token_issuance: Some(context_principal(
                        PrincipalAgentTokenIssuance::WriteCapable,
                        &["workstation", "external"],
                    )),
                    actor: "admin".into(),
                },
                &registry,
            )
            .await
            .unwrap();

        for scopes in [
            json!({}),
            json!({"allowedServices": ["jira"]}),
            json!({"readOnly": false, "allowedExecutionContexts": null}),
            json!({"readOnly": false, "allowedExecutionContexts": []}),
            json!({"readOnly": false, "allowedExecutionContexts": ["External"]}),
            json!({"readOnly": false, "allowedExecutionContexts": ["default", "default"]}),
            json!({"readOnly": false, "allowedExecutionContexts": ["default"], "unknownCaveat": true}),
        ] {
            let error = store
                .issue_broker_token(
                    &hasher,
                    BrokerTokenIssueRequest {
                        principal_id: "alice".to_string(),
                        name: "invalid agent".to_string(),
                        token_class: BrokerTokenClass::AgentInvoke,
                        scopes,
                        expires_at: None,
                        created_by: "admin".to_string(),
                    },
                )
                .await
                .unwrap_err();
            assert!(matches!(error, ManagedStoreError::InputInvalid(_)));
        }

        let administrative = store
            .issue_broker_token(
                &hasher,
                BrokerTokenIssueRequest {
                    principal_id: "alice".to_string(),
                    name: "multi-context agent".to_string(),
                    token_class: BrokerTokenClass::AgentInvoke,
                    scopes: json!({
                        "allowedServices": ["jira"],
                        "readOnly": false, "allowedExecutionContexts": ["workstation", "external"]
                    }),
                    expires_at: None,
                    created_by: "admin".to_string(),
                },
            )
            .await
            .unwrap();
        assert_eq!(
            administrative.record.scopes,
            json!({
                "allowedServices": ["jira"],
                "readOnly": false, "allowedExecutionContexts": ["workstation", "external"]
            })
        );

        for scopes in [
            json!({}),
            json!({"readOnly": false, "allowedExecutionContexts": []}),
        ] {
            let error = store
                .issue_self_agent_token(
                    &hasher,
                    SelfAgentTokenIssueRequest {
                        principal_id: "alice".to_string(),
                        name: "invalid self token".to_string(),
                        scopes,
                        expires_at: None,
                        created_by: "alice".to_string(),
                    },
                    &environment,
                )
                .await
                .unwrap_err();
            assert!(matches!(error, ManagedStoreError::InputInvalid(_)));
        }
        let self_issued = store
            .issue_self_agent_token(
                &hasher,
                SelfAgentTokenIssueRequest {
                    principal_id: "alice".to_string(),
                    name: "multi-context self token".to_string(),
                    scopes: json!({
                        "readOnly": false, "allowedExecutionContexts": ["workstation", "external"]
                    }),
                    expires_at: None,
                    created_by: "alice".to_string(),
                },
                &environment,
            )
            .await
            .unwrap();
        assert_eq!(
            self_issued.record.scopes,
            json!({"readOnly": false, "allowedExecutionContexts": ["workstation", "external"]})
        );

        let management = store
            .issue_broker_token(
                &hasher,
                BrokerTokenIssueRequest {
                    principal_id: "alice".to_string(),
                    name: "management token".to_string(),
                    token_class: BrokerTokenClass::UserManage,
                    scopes: json!({"existingManagementSemantics": null}),
                    expires_at: None,
                    created_by: "admin".to_string(),
                },
            )
            .await
            .unwrap();
        assert_eq!(
            management.record.scopes,
            json!({"existingManagementSemantics": null})
        );
    }

    #[tokio::test]
    async fn agent_token_pause_resume_is_idempotent_and_preserves_the_token() {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        let hasher = broker_token_hasher_for_test(43);
        create_alice(&store).await;
        store
            .patch_principal_access(
                PrincipalAccessPatchRequest {
                    principal_id: "alice".into(),
                    role: None,
                    self_service_enabled: None,
                    agent_token_issuance: Some(test_principal_issuance(
                        PrincipalAgentTokenIssuance::WriteCapable,
                    )),
                    actor: "admin".into(),
                },
                &test_execution_contexts(),
            )
            .await
            .unwrap();
        let issued = store
            .issue_self_agent_token(
                &hasher,
                SelfAgentTokenIssueRequest {
                    principal_id: "alice".to_string(),
                    name: "supervised agent".to_string(),
                    scopes: json!({"readOnly": false, "allowedExecutionContexts": ["default"]}),
                    expires_at: None,
                    created_by: "alice".to_string(),
                },
                &test_issuance_environment(AgentTokenIssuanceAuthority::Managed),
            )
            .await
            .unwrap();

        let paused = store
            .pause_principal_agent_token(
                "alice",
                &issued.record.token_id,
                "alice",
                AgentTokenManagementPurpose::Personal,
            )
            .await
            .unwrap();
        assert!(paused.paused_at.is_some());
        assert_eq!(paused.paused_by.as_deref(), Some("alice"));
        assert_eq!(paused.last_used_at, None);
        assert!(matches!(
            store.resolve_broker_token(&hasher, &issued.token).await,
            Err(ManagedStoreError::BrokerTokenPaused)
        ));
        assert_eq!(
            store
                .broker_token(&issued.record.token_id)
                .await
                .unwrap()
                .last_used_at,
            None
        );

        let paused_again = store
            .pause_broker_token(&issued.record.token_id, "admin")
            .await
            .unwrap();
        assert_eq!(paused_again.paused_at, paused.paused_at);
        assert_eq!(paused_again.paused_by, paused.paused_by);

        let resumed = store
            .resume_principal_agent_token(
                "alice",
                &issued.record.token_id,
                "alice",
                AgentTokenManagementPurpose::Personal,
            )
            .await
            .unwrap();
        assert_eq!(resumed.paused_at, None);
        assert_eq!(resumed.paused_by, None);
        let resumed_again = store
            .resume_broker_token(&issued.record.token_id, "admin")
            .await
            .unwrap();
        assert_eq!(resumed_again.paused_at, None);
        assert!(
            store
                .resolve_broker_token(&hasher, &issued.token)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn agent_token_pause_conceals_scope_and_rejects_terminal_or_other_classes() {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        let hasher = broker_token_hasher_for_test(44);
        create_alice(&store).await;
        store
            .create_or_update_principal(
                PrincipalWriteRequest {
                    agent_token_issuance: test_principal_issuance(
                        PrincipalAgentTokenIssuance::Inherit,
                    ),
                    role: crate::PrincipalRole::User,
                    self_service_enabled: None,
                    principal_id: "bob".to_string(),
                    kind: "user".to_string(),
                    display_name: None,
                    email: None,
                    external_subject: None,
                    created_by: "admin".to_string(),
                },
                &test_execution_contexts(),
            )
            .await
            .unwrap();
        let issued = store
            .issue_broker_token(
                &hasher,
                BrokerTokenIssueRequest {
                    principal_id: "alice".to_string(),
                    name: "agent".to_string(),
                    token_class: BrokerTokenClass::AgentInvoke,
                    scopes: json!({"readOnly": false, "allowedExecutionContexts": ["default"]}),
                    expires_at: None,
                    created_by: "admin".to_string(),
                },
            )
            .await
            .unwrap();
        assert!(matches!(
            store
                .pause_principal_agent_token(
                    "bob",
                    &issued.record.token_id,
                    "bob",
                    AgentTokenManagementPurpose::Personal
                )
                .await,
            Err(ManagedStoreError::BrokerTokenNotFound)
        ));
        store
            .revoke_broker_token(&issued.record.token_id, "admin")
            .await
            .unwrap();
        assert!(matches!(
            store
                .pause_principal_agent_token(
                    "bob",
                    &issued.record.token_id,
                    "bob",
                    AgentTokenManagementPurpose::Personal
                )
                .await,
            Err(ManagedStoreError::BrokerTokenNotFound)
        ));
        assert!(matches!(
            store
                .pause_principal_agent_token(
                    "alice",
                    &issued.record.token_id,
                    "alice",
                    AgentTokenManagementPurpose::Personal
                )
                .await,
            Err(ManagedStoreError::BrokerTokenStateConflict)
        ));

        let management = store
            .issue_broker_token(
                &hasher,
                BrokerTokenIssueRequest {
                    principal_id: "alice".to_string(),
                    name: "management".to_string(),
                    token_class: BrokerTokenClass::UserManage,
                    scopes: json!({}),
                    expires_at: None,
                    created_by: "admin".to_string(),
                },
            )
            .await
            .unwrap();
        assert!(matches!(
            store
                .pause_broker_token(&management.record.token_id, "admin")
                .await,
            Err(ManagedStoreError::BrokerTokenNotFound)
        ));

        let expired = store
            .issue_broker_token(
                &hasher,
                BrokerTokenIssueRequest {
                    principal_id: "alice".to_string(),
                    name: "expired".to_string(),
                    token_class: BrokerTokenClass::AgentInvoke,
                    scopes: json!({"readOnly": false, "allowedExecutionContexts": ["default"]}),
                    expires_at: Some("2020-01-01T00:00:00Z".to_string()),
                    created_by: "admin".to_string(),
                },
            )
            .await
            .unwrap();
        assert!(matches!(
            store
                .resume_broker_token(&expired.record.token_id, "admin")
                .await,
            Err(ManagedStoreError::BrokerTokenStateConflict)
        ));
    }

    #[tokio::test]
    async fn concurrent_resume_and_revoke_leave_the_token_revoked() {
        let issuing_store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        let hasher = broker_token_hasher_for_test(45);
        create_alice(&issuing_store).await;
        let issued = issuing_store
            .issue_broker_token(
                &hasher,
                BrokerTokenIssueRequest {
                    principal_id: "alice".to_string(),
                    name: "race".to_string(),
                    token_class: BrokerTokenClass::AgentInvoke,
                    scopes: json!({"readOnly": false, "allowedExecutionContexts": ["default"]}),
                    expires_at: None,
                    created_by: "admin".to_string(),
                },
            )
            .await
            .unwrap();
        issuing_store
            .pause_broker_token(&issued.record.token_id, "admin")
            .await
            .unwrap();

        let resume_store = issuing_store.for_reload();
        let revoke_store = issuing_store.for_reload();
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let resume_barrier = barrier.clone();
        let resume_token_id = issued.record.token_id.clone();
        let resume = tokio::spawn(async move {
            resume_barrier.wait().await;
            resume_store
                .resume_broker_token(&resume_token_id, "admin")
                .await
        });
        let revoke_token_id = issued.record.token_id.clone();
        let revoke = tokio::spawn(async move {
            barrier.wait().await;
            revoke_store
                .revoke_broker_token(&revoke_token_id, "admin")
                .await
        });
        let resume_result = resume.await.unwrap();
        revoke.await.unwrap().unwrap();

        let final_store = issuing_store.for_reload();
        let record = final_store
            .broker_token(&issued.record.token_id)
            .await
            .unwrap();
        assert!(record.revoked_at.is_some());
        assert!(matches!(
            final_store
                .resolve_broker_token(&hasher, &issued.token)
                .await,
            Err(ManagedStoreError::BrokerTokenRevoked)
        ));
        if let Err(error) = resume_result {
            assert!(matches!(error, ManagedStoreError::BrokerTokenStateConflict));
        }
    }

    #[tokio::test]
    async fn malformed_broker_token_pause_metadata_fails_closed() {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        let hasher = broker_token_hasher_for_test(46);
        create_alice(&store).await;
        let issued = store
            .issue_broker_token(
                &hasher,
                BrokerTokenIssueRequest {
                    principal_id: "alice".to_string(),
                    name: "agent".to_string(),
                    token_class: BrokerTokenClass::AgentInvoke,
                    scopes: json!({"readOnly": false, "allowedExecutionContexts": ["default"]}),
                    expires_at: None,
                    created_by: "admin".to_string(),
                },
            )
            .await
            .unwrap();
        {
            let conn = store.pg_client().await;
            conn.execute(
                "UPDATE broker_tokens SET paused_at = 'not-a-timestamp', paused_by = 'admin'
                 WHERE token_id = $1",
                &[&issued.record.token_id],
            )
            .await
            .unwrap();
        }
        assert!(matches!(
            store.resolve_broker_token(&hasher, &issued.token).await,
            Err(ManagedStoreError::StorageFailure)
        ));
    }

    #[tokio::test]
    async fn stored_agent_token_rows_reject_obsolete_and_corrupt_caveats() {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        let hasher = broker_token_hasher_for_test(42);
        create_alice(&store).await;
        let issued = store
            .issue_broker_token(
                &hasher,
                BrokerTokenIssueRequest {
                    principal_id: "alice".to_string(),
                    name: "agent".to_string(),
                    token_class: BrokerTokenClass::AgentInvoke,
                    scopes: json!({"readOnly": false, "allowedExecutionContexts": ["default"]}),
                    expires_at: None,
                    created_by: "admin".to_string(),
                },
            )
            .await
            .unwrap();

        {
            let conn = store.pg_client().await;
            conn.execute(
                "UPDATE broker_tokens SET scopes_json = $2 WHERE token_id = $1",
                &[&issued.record.token_id, &r#"{"allowedServices":["jira"]}"#],
            )
            .await
            .unwrap();
        }
        let legacy = store
            .resolve_broker_token(&hasher, &issued.token)
            .await
            .unwrap();
        assert!(AgentInvokeTokenCaveats::parse_stored(&legacy.scopes).is_err());

        {
            let conn = store.pg_client().await;
            conn.execute(
                "UPDATE broker_tokens SET scopes_json = $2 WHERE token_id = $1",
                &[
                    &issued.record.token_id,
                    &r#"{"readOnly": false, "allowedExecutionContexts":[]}"#,
                ],
            )
            .await
            .unwrap();
        }
        let corrupt = store
            .resolve_broker_token(&hasher, &issued.token)
            .await
            .unwrap();
        assert!(AgentInvokeTokenCaveats::parse_stored(&corrupt.scopes).is_err());
    }

    #[tokio::test]
    async fn broker_token_resolution_rejects_corrupt_class_and_scopes_rows() {
        let temp = TempDir::new().unwrap();

        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        let key_path = temp.path().join("hash-key");
        fs::write(&key_path, key(9)).unwrap();
        let hasher = BrokerTokenHasher::load(&BrokerTokensConfig {
            hash_key_ref: format!("file:{}", key_path.display()),
            default_agent_invoke_ttl: None,
            default_user_manage_ttl: None,
            default_admin_ttl: None,
            max_self_issued_agent_invoke_ttl: None,
            ..Default::default()
        })
        .unwrap();
        store
            .create_or_update_principal(
                PrincipalWriteRequest {
                    agent_token_issuance: test_principal_issuance(
                        PrincipalAgentTokenIssuance::Inherit,
                    ),
                    role: crate::PrincipalRole::User,
                    self_service_enabled: None,
                    principal_id: "alice".to_string(),
                    kind: "user".to_string(),
                    display_name: None,
                    email: None,
                    external_subject: None,
                    created_by: "admin".to_string(),
                },
                &test_execution_contexts(),
            )
            .await
            .unwrap();
        let issued = store
            .issue_broker_token(
                &hasher,
                BrokerTokenIssueRequest {
                    principal_id: "alice".to_string(),
                    name: "agent".to_string(),
                    token_class: BrokerTokenClass::AgentInvoke,
                    scopes: json!({
                        "allowedServices": ["jira"],
                        "readOnly": false, "allowedExecutionContexts": ["default"]
                    }),
                    expires_at: None,
                    created_by: "admin".to_string(),
                },
            )
            .await
            .unwrap();
        {
            let conn = store.pg_client().await;
            conn.execute(
                "UPDATE broker_tokens SET scopes_json = $2 WHERE token_id = $1",
                &[&issued.record.token_id, &"{not json"],
            )
            .await
            .unwrap();
        }
        assert!(matches!(
            store
                .resolve_broker_token(&hasher, &issued.token)
                .await
                .unwrap_err(),
            ManagedStoreError::StorageFailure
        ));

        let issued = store
            .issue_broker_token(
                &hasher,
                BrokerTokenIssueRequest {
                    principal_id: "alice".to_string(),
                    name: "agent2".to_string(),
                    token_class: BrokerTokenClass::AgentInvoke,
                    scopes: json!({"readOnly": false, "allowedExecutionContexts": ["default"]}),
                    expires_at: None,
                    created_by: "admin".to_string(),
                },
            )
            .await
            .unwrap();
        {
            let conn = store.pg_client().await;
            conn.batch_execute(
                "ALTER TABLE broker_tokens DROP CONSTRAINT broker_tokens_token_class_check;",
            )
            .await
            .unwrap();
            conn.execute(
                "UPDATE broker_tokens SET token_class = 'god_mode' WHERE token_id = $1",
                &[&issued.record.token_id],
            )
            .await
            .unwrap();
        }
        assert!(matches!(
            store
                .resolve_broker_token(&hasher, &issued.token)
                .await
                .unwrap_err(),
            ManagedStoreError::StorageFailure
        ));
    }

    #[tokio::test]
    async fn rejects_malformed_expiry_and_nested_secret_metadata() {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        let ring = key_ring("k1");
        store
            .create_or_update_principal(
                PrincipalWriteRequest {
                    agent_token_issuance: test_principal_issuance(
                        PrincipalAgentTokenIssuance::Inherit,
                    ),
                    role: crate::PrincipalRole::User,
                    self_service_enabled: None,
                    principal_id: "alice".to_string(),
                    kind: "user".to_string(),
                    display_name: None,
                    email: None,
                    external_subject: None,
                    created_by: "admin".to_string(),
                },
                &test_execution_contexts(),
            )
            .await
            .unwrap();

        let bad_right = store
            .grant_right(RightGrantRequest {
                principal_id: "alice".to_string(),
                right: "credentials:self:write".to_string(),
                service: Some("jira".to_string()),
                credential_name: Some("default".to_string()),
                resource_scope_json: None,
                created_by: "admin".to_string(),
                expires_at: Some("not-a-time".to_string()),
                reason: None,
            })
            .await;
        assert!(matches!(
            bad_right.unwrap_err(),
            ManagedStoreError::InputInvalid(_)
        ));

        let bad_metadata = store
            .upsert_user_credential(
                &ring,
                CredentialWriteRequest {
                    owner_principal_id: "alice".to_string(),
                    service: "jira".to_string(),
                    name: "default".to_string(),
                    profile: "jira-cloud-api-token".to_string(),
                    credential_kind: "basic_api_token".to_string(),
                    secret: json!({"username":"alice@example.com","token":"pat"}),
                    metadata: json!({"source":{"token":"must-not-appear"}}),
                    actor: "alice".to_string(),
                },
                crate::CredentialManagementPurpose::Administrative,
            )
            .await;
        assert!(matches!(
            bad_metadata.unwrap_err(),
            ManagedStoreError::InputInvalid(_)
        ));
    }

    #[tokio::test]
    async fn stores_and_resolves_user_credential() {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        let ring = key_ring("k1");
        store
            .create_or_update_principal(
                PrincipalWriteRequest {
                    agent_token_issuance: test_principal_issuance(
                        PrincipalAgentTokenIssuance::Inherit,
                    ),
                    role: crate::PrincipalRole::User,
                    self_service_enabled: None,
                    principal_id: "alice".to_string(),
                    kind: "user".to_string(),
                    display_name: None,
                    email: None,
                    external_subject: None,
                    created_by: "admin".to_string(),
                },
                &test_execution_contexts(),
            )
            .await
            .unwrap();
        let metadata = store
            .upsert_user_credential(
                &ring,
                CredentialWriteRequest {
                    owner_principal_id: "alice".to_string(),
                    service: "jira".to_string(),
                    name: "default".to_string(),
                    profile: "jira-cloud-api-token".to_string(),
                    credential_kind: "basic_api_token".to_string(),
                    secret: json!({"username":"alice@example.com","token":"pat"}),
                    metadata: json!({"displayName":"Jira"}),
                    actor: "alice".to_string(),
                },
                crate::CredentialManagementPurpose::Administrative,
            )
            .await
            .unwrap();
        assert_eq!(
            metadata.verification_status.as_deref(),
            Some("not_verified")
        );
        assert!(metadata.last_verified_at.is_none());
        assert!(metadata.last_verification_attempt_at.is_none());
        assert!(metadata.last_verification_error_code.is_none());
        let credential = store
            .resolve_user_credential(
                &ring,
                "alice",
                "jira",
                "default",
                &["jira-cloud-api-token".to_string()],
            )
            .await
            .unwrap();
        assert_eq!(credential.kind().as_str(), "basic_api_token");
        assert_eq!(credential, jira_cloud_credential("pat"));
        let verified = store
            .verify_user_credential(
                &ring,
                "alice",
                "jira",
                "default",
                &["jira-cloud-api-token".to_string()],
                crate::CredentialManagementPurpose::Administrative,
            )
            .await
            .unwrap();
        assert_eq!(
            verified.verification_status.as_deref(),
            Some("local_verified")
        );
        assert!(verified.last_verified_at.is_some());
        assert!(verified.last_verification_attempt_at.is_some());
        assert!(verified.last_verification_error_code.is_none());
        let upstream_candidate = store
            .resolve_user_credential_for_verification(
                &ring,
                "alice",
                "jira",
                "default",
                &["jira-cloud-api-token".to_string()],
                crate::CredentialManagementPurpose::Administrative,
            )
            .await
            .unwrap();
        let upstream_verified = store
            .mark_user_credential_verified_if_current(
                &upstream_candidate.target,
                "upstream_verified",
                crate::CredentialManagementPurpose::Administrative,
            )
            .await
            .unwrap();
        assert_eq!(
            upstream_verified.verification_status.as_deref(),
            Some("upstream_verified")
        );
        assert!(upstream_verified.last_verified_at.is_some());
        assert!(upstream_verified.last_verification_attempt_at.is_some());
        assert!(upstream_verified.last_verification_error_code.is_none());
    }

    #[tokio::test]
    async fn failed_credential_verification_records_attempt_without_success_time() {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        let ring = key_ring("k1");
        create_alice(&store).await;
        put_alice_jira_credential(&store, &ring, "pat").await;

        let candidate = store
            .resolve_user_credential_for_verification(
                &ring,
                "alice",
                "jira",
                "default",
                &["jira-cloud-api-token".to_string()],
                crate::CredentialManagementPurpose::Administrative,
            )
            .await
            .unwrap();
        let failed = store
            .mark_user_credential_verification_failed_if_current(
                &candidate.target,
                ReasonCode::UpstreamUnauthorized.as_str(),
                crate::CredentialManagementPurpose::Administrative,
            )
            .await
            .unwrap();

        assert_eq!(
            failed.verification_status.as_deref(),
            Some("verification_failed")
        );
        assert!(failed.last_verified_at.is_none());
        assert!(failed.last_verification_attempt_at.is_some());
        assert_eq!(
            failed.last_verification_error_code.as_deref(),
            Some("upstream_unauthorized")
        );

        let verified = store
            .mark_user_credential_verified_if_current(
                &candidate.target,
                "upstream_verified",
                crate::CredentialManagementPurpose::Administrative,
            )
            .await
            .unwrap();
        assert_eq!(
            verified.verification_status.as_deref(),
            Some("upstream_verified")
        );
        assert!(verified.last_verified_at.is_some());
        assert!(verified.last_verification_attempt_at.is_some());
        assert!(verified.last_verification_error_code.is_none());
    }

    #[tokio::test]
    async fn credential_secret_material_is_split_and_deleted_with_metadata() {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        let ring = key_ring("k1");
        create_alice(&store).await;
        let metadata = put_alice_jira_credential(&store, &ring, "pat").await;

        let serialized = serde_json::to_value(&metadata).unwrap();
        assert!(serialized.get("secretBackend").is_none());
        assert!(serialized.get("secretRef").is_none());
        assert!(serialized.get("materialVersion").is_none());
        assert!(serialized.get("keyId").is_none());

        {
            let conn = store.pg_client().await;
            let credential_columns: Vec<String> = conn.query("SELECT attname::text FROM pg_attribute WHERE attrelid='main.credentials'::regclass AND attnum>0 AND NOT attisdropped", &[]).await.unwrap().into_iter().map(|row|row.get(0)).collect();
            assert!(!credential_columns.contains(&"secret_ciphertext".to_string()));
            assert!(!credential_columns.contains(&"secret_nonce".to_string()));
            assert!(!credential_columns.contains(&"key_id".to_string()));
            let material_count: i64 = {
                let row = conn
                    .query_one(
                        "SELECT COUNT(1)
                     FROM credential_secret_material
                     WHERE credential_id = $1 AND secret_ref = $2",
                        &[&metadata.credential_id, &metadata.secret_ref],
                    )
                    .await
                    .unwrap();
                row.get(0)
            };
            assert_eq!(material_count, 1);
        }

        let deleted = store
            .delete_user_credential(
                "alice",
                "jira",
                "default",
                crate::CredentialManagementPurpose::Administrative,
            )
            .await
            .unwrap();
        assert_eq!(deleted.credential_id, metadata.credential_id);
        let conn = store.pg_client().await;
        let material_count: i64 = {
            let row = conn
                .query_one(
                    "SELECT COUNT(1) FROM credential_secret_material WHERE credential_id = $1",
                    &[&metadata.credential_id],
                )
                .await
                .unwrap();
            row.get(0)
        };
        assert_eq!(material_count, 0);
    }

    #[tokio::test]
    async fn updating_secret_changes_material_version_and_preserves_secret_ref() {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        let ring = key_ring("k1");
        create_alice(&store).await;
        let first = put_alice_jira_credential(&store, &ring, "old-pat").await;
        let verified = store
            .verify_user_credential(
                &ring,
                "alice",
                "jira",
                "default",
                &["jira-cloud-api-token".to_string()],
                crate::CredentialManagementPurpose::Administrative,
            )
            .await
            .unwrap();
        assert_eq!(
            verified.verification_status.as_deref(),
            Some("local_verified")
        );

        let second = put_alice_jira_credential(&store, &ring, "new-pat").await;
        assert_eq!(second.credential_id, first.credential_id);
        assert_eq!(second.secret_ref, first.secret_ref);
        assert_ne!(second.material_version, first.material_version);
        assert!(second.last_verified_at.is_none());
        assert_eq!(second.verification_status.as_deref(), Some("not_verified"));
        assert!(second.last_verification_attempt_at.is_none());
        assert!(second.last_verification_error_code.is_none());

        let credential = store
            .resolve_user_credential(
                &ring,
                "alice",
                "jira",
                "default",
                &["jira-cloud-api-token".to_string()],
            )
            .await
            .unwrap();
        assert_eq!(credential, jira_cloud_credential("new-pat"));
    }

    #[tokio::test]
    async fn upsert_rejects_material_ref_owned_by_another_credential() {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        let ring = key_ring("k1");
        create_alice(&store).await;
        let alice = put_alice_jira_credential(&store, &ring, "alice-pat").await;
        store
            .create_or_update_principal(
                PrincipalWriteRequest {
                    agent_token_issuance: test_principal_issuance(
                        PrincipalAgentTokenIssuance::Inherit,
                    ),
                    role: crate::PrincipalRole::User,
                    self_service_enabled: None,
                    principal_id: "bob".to_string(),
                    kind: "user".to_string(),
                    display_name: None,
                    email: None,
                    external_subject: None,
                    created_by: "admin".to_string(),
                },
                &test_execution_contexts(),
            )
            .await
            .unwrap();

        let bob_credential_id = Uuid::new_v4().to_string();
        let now = now_string();
        {
            let conn = store.pg_client().await;
            conn.execute(
                "INSERT INTO credentials
                 (credential_id, owner_principal_id, owner_kind, service, name, profile,
                  credential_kind, metadata_json, secret_backend, secret_ref, material_version,
                  status, created_at, updated_at, created_by, updated_by)
                 VALUES ($1, 'bob', 'user', 'jira', 'default', 'jira-cloud-api-token',
                         'basic_api_token', '{}', $2, $3, $4, 'active', $5, $5, 'admin', 'admin')",
                &[
                    &bob_credential_id,
                    &SQLITE_ENCRYPTED_BACKEND,
                    &alice.secret_ref,
                    &Uuid::new_v4().to_string(),
                    &now,
                ],
            )
            .await
            .unwrap();
        }

        let error = store
            .upsert_user_credential(
                &ring,
                CredentialWriteRequest {
                    owner_principal_id: "bob".to_string(),
                    service: "jira".to_string(),
                    name: "default".to_string(),
                    profile: "jira-cloud-api-token".to_string(),
                    credential_kind: "basic_api_token".to_string(),
                    secret: json!({"username":"bob@example.com","token":"bob-pat"}),
                    metadata: json!({}),
                    actor: "bob".to_string(),
                },
                crate::CredentialManagementPurpose::Administrative,
            )
            .await
            .unwrap_err();
        assert!(matches!(error, ManagedStoreError::SchemaInvalid(_)));

        let conn = store.pg_client().await;
        let material_owner: String = {
            let row = conn
                .query_one(
                    "SELECT credential_id FROM credential_secret_material WHERE secret_ref = $1",
                    &[&alice.secret_ref],
                )
                .await
                .unwrap();
            row.get(0)
        };
        assert_eq!(material_owner, alice.credential_id);
    }

    #[tokio::test]
    async fn rewrap_preserves_material_version_and_metadata_timestamp() {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        let ring = key_ring_with_keys("k1", &[("k1", 7), ("k2", 8)]);
        create_alice(&store).await;
        let before = put_alice_jira_credential(&store, &ring, "pat").await;
        let verification_candidate = store
            .resolve_user_credential_for_verification(
                &ring,
                "alice",
                "jira",
                "default",
                &["jira-cloud-api-token".to_string()],
                crate::CredentialManagementPurpose::Administrative,
            )
            .await
            .unwrap();

        let summary = store
            .rewrap_credentials(&ring, "k1", "k2", "admin")
            .await
            .unwrap();
        assert_eq!(summary.rewrapped, 1);
        assert_eq!(summary.conflicts, 0);
        assert_eq!(store.active_credential_key_ids().await.unwrap(), vec!["k2"]);

        let after = store
            .credential_by_tuple("alice", "jira", "default")
            .await
            .unwrap();
        assert_eq!(after.material_version, before.material_version);
        assert_eq!(after.updated_at, before.updated_at);
        assert_eq!(after.updated_by, before.updated_by);
        let credential = store
            .resolve_user_credential(
                &ring,
                "alice",
                "jira",
                "default",
                &["jira-cloud-api-token".to_string()],
            )
            .await
            .unwrap();
        assert_eq!(credential, jira_cloud_credential("pat"));
        let verified = store
            .mark_user_credential_verified_if_current(
                &verification_candidate.target,
                "upstream_verified",
                crate::CredentialManagementPurpose::Administrative,
            )
            .await
            .unwrap();
        assert_eq!(
            verified.verification_status.as_deref(),
            Some("upstream_verified")
        );
    }

    #[tokio::test]
    async fn rewrap_counts_conflict_when_material_no_longer_matches_metadata_ref() {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        let ring = key_ring_with_keys("k1", &[("k1", 7), ("k2", 8)]);
        create_alice(&store).await;
        let metadata = put_alice_jira_credential(&store, &ring, "pat").await;
        {
            let conn = store.pg_client().await;
            conn.execute(
                "UPDATE credentials SET secret_ref = $2 WHERE credential_id = $1",
                &[&metadata.credential_id, &new_sqlite_secret_ref()],
            )
            .await
            .unwrap();
        }

        let summary = store
            .rewrap_credentials(&ring, "k1", "k2", "admin")
            .await
            .unwrap();
        assert_eq!(summary.rewrapped, 0);
        assert_eq!(summary.conflicts, 1);
        let conn = store.pg_client().await;
        let key_id: String = {
            let row = conn
                .query_one(
                    "SELECT key_id FROM credential_secret_material WHERE secret_ref = $1",
                    &[&metadata.secret_ref],
                )
                .await
                .unwrap();
            row.get(0)
        };
        assert_eq!(key_id, "k1");
    }

    #[tokio::test]
    async fn persisted_secret_material_aad_rejects_metadata_tampering() {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        let ring = key_ring("k1");
        create_alice(&store).await;
        let metadata = put_alice_jira_credential(&store, &ring, "pat").await;

        {
            let conn = store.pg_client().await;
            conn.execute(
                "UPDATE credentials SET material_version = $2 WHERE credential_id = $1",
                &[&metadata.credential_id, &Uuid::new_v4().to_string()],
            )
            .await
            .unwrap();
        }
        let error = store
            .resolve_user_credential(
                &ring,
                "alice",
                "jira",
                "default",
                &["jira-cloud-api-token".to_string()],
            )
            .await
            .unwrap_err();
        assert!(matches!(error, ManagedStoreError::CredentialDecryptFailed));

        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        create_alice(&store).await;
        let metadata = put_alice_jira_credential(&store, &ring, "pat").await;
        let replacement_ref = new_sqlite_secret_ref();
        {
            let conn = store.pg_client().await;
            conn.execute(
                "UPDATE credential_secret_material SET secret_ref = $2 WHERE secret_ref = $1",
                &[&metadata.secret_ref, &replacement_ref],
            )
            .await
            .unwrap();
            conn.execute(
                "UPDATE credentials SET secret_ref = $2 WHERE credential_id = $1",
                &[&metadata.credential_id, &replacement_ref],
            )
            .await
            .unwrap();
        }
        let error = store
            .resolve_user_credential(
                &ring,
                "alice",
                "jira",
                "default",
                &["jira-cloud-api-token".to_string()],
            )
            .await
            .unwrap_err();
        assert!(matches!(error, ManagedStoreError::CredentialDecryptFailed));
    }

    #[tokio::test]
    async fn readiness_detects_secret_material_integrity_failures() {
        async fn populated_store() -> (TempDir, ManagedStore, CredentialKeyRing, CredentialMetadata)
        {
            let temp = TempDir::new().unwrap();

            let store = crate::postgresql::test_support::ManagedFixture::new()
                .await
                .store();
            let ring = key_ring("k1");
            create_alice(&store).await;
            let metadata = put_alice_jira_credential(&store, &ring, "pat").await;
            (temp, store, ring, metadata)
        }

        let (_temp, store, ring, metadata) = populated_store().await;
        {
            let conn = store.pg_client().await;
            conn.execute(
                "DELETE FROM credential_secret_material WHERE secret_ref = $1",
                &[&metadata.secret_ref],
            )
            .await
            .unwrap();
        }
        assert!(matches!(
            store.check_ready(Some(&ring)).await.unwrap_err(),
            ManagedStoreError::SchemaInvalid(_)
        ));

        let (_temp, store, ring, metadata) = populated_store().await;
        {
            let conn = store.pg_client().await;
            conn.batch_execute("ALTER TABLE credential_secret_material DROP CONSTRAINT credential_secret_material_credential_id_fkey;").await.unwrap();
            conn.execute(
                "UPDATE credential_secret_material SET credential_id = $2 WHERE secret_ref = $1",
                &[&metadata.secret_ref, &Uuid::new_v4().to_string()],
            )
            .await
            .unwrap();
        }
        assert!(matches!(
            store.check_ready(Some(&ring)).await.unwrap_err(),
            ManagedStoreError::SchemaInvalid(_)
        ));

        let (_temp, store, _ring, _metadata) = populated_store().await;
        let wrong_ring = key_ring("k2");
        assert!(matches!(
            store.check_ready(Some(&wrong_ring)).await.unwrap_err(),
            ManagedStoreError::EncryptionKeyMissing(_)
        ));

        let (_temp, store, ring, _metadata) = populated_store().await;
        store.check_ready(Some(&ring)).await.unwrap();
        let wrong_ring = key_ring_with_keys("k1", &[("k1", 8)]);
        assert!(matches!(
            store.check_ready(Some(&wrong_ring)).await.unwrap_err(),
            ManagedStoreError::CredentialDecryptFailed
        ));
        // Schema admission has no key material and remains independent of the
        // cryptographic readiness check, even with the wrong key configured.
        check_secret_material_ready(&store.test_writer().await, None)
            .await
            .unwrap();

        for column in ["secret_nonce", "secret_ciphertext"] {
            let (_temp, store, ring, metadata) = populated_store().await;
            store.pg_client().await.execute(&format!(
                        "UPDATE credential_secret_material SET {column} = decode('00','hex') WHERE secret_ref = $1"
                    ),&[&metadata.secret_ref]).await
                .unwrap();
            assert!(matches!(
                check_secret_material_ready(&store.test_writer().await, None).await,
                Err(ManagedStoreError::SchemaInvalid(_))
            ));
            assert!(matches!(
                store.check_ready(Some(&ring)).await,
                Err(ManagedStoreError::SchemaInvalid(_))
            ));
        }

        let (_temp, store, ring, metadata) = populated_store().await;
        {
            let conn = store.pg_client().await;
            let mut row = encrypted_credential_by_tuple(
                &store.test_writer().await,
                "alice",
                "jira",
                "default",
            )
            .await
            .unwrap();
            row.secret_ciphertext[0] ^= 1;
            conn.execute("UPDATE credential_secret_material SET secret_ciphertext = $2 WHERE secret_ref = $1",&[&metadata.secret_ref, &row.secret_ciphertext]).await
            .unwrap();
            check_secret_material_ready(&store.test_writer().await, None)
                .await
                .unwrap();
        }
        assert!(matches!(
            store.check_ready(Some(&ring)).await,
            Err(ManagedStoreError::CredentialDecryptFailed)
        ));

        // Even authenticated JSON must satisfy the stored credential kind.
        let (_temp, store, ring, metadata) = populated_store().await;
        {
            let conn = store.pg_client().await;
            let row = encrypted_credential_by_tuple(
                &store.test_writer().await,
                "alice",
                "jira",
                "default",
            )
            .await
            .unwrap();
            let malformed = ring
                .encrypt(
                    &json!({"username":"alice@example.com","token":""}),
                    &credential_aad(&row),
                )
                .unwrap();
            conn.execute("UPDATE credential_secret_material SET secret_nonce = $2, secret_ciphertext = $3 WHERE secret_ref = $1",&[&metadata.secret_ref, &malformed.nonce, &malformed.ciphertext]).await
            .unwrap();
            check_secret_material_ready(&store.test_writer().await, None)
                .await
                .unwrap();
        }
        assert!(matches!(
            store.check_ready(Some(&ring)).await,
            Err(ManagedStoreError::CredentialInvalid(_))
        ));

        // Expiry belongs to invocation authorization, not stored integrity.
        let (_temp, store, ring, metadata) = populated_store().await;
        store
            .pg_client()
            .await
            .execute(
                "UPDATE credentials SET metadata_json = $2 WHERE credential_id = $1",
                &[
                    &metadata.credential_id,
                    &json!({"expiresAt":"2000-01-01T00:00:00Z"}).to_string(),
                ],
            )
            .await
            .unwrap();
        store.check_ready(Some(&ring)).await.unwrap();
        assert!(matches!(
            store
                .resolve_user_credential(
                    &ring,
                    "alice",
                    "jira",
                    "default",
                    &["jira-cloud-api-token".to_string()]
                )
                .await,
            Err(ManagedStoreError::CredentialExpired)
        ));

        let (_temp, store, ring, metadata) = populated_store().await;
        {
            let conn = store.pg_client().await;
            conn.batch_execute(
                "ALTER TABLE credentials DROP CONSTRAINT credentials_secret_backend_check;",
            )
            .await
            .unwrap();
            conn.execute(
                "UPDATE credentials SET secret_backend = 'vault_kv_v2' WHERE credential_id = $1",
                &[&metadata.credential_id],
            )
            .await
            .unwrap();
        }
        assert!(matches!(
            store.check_ready(Some(&ring)).await.unwrap_err(),
            ManagedStoreError::SchemaInvalid(_)
        ));
    }

    #[tokio::test]
    async fn credential_verification_target_must_match_current_secret_version() {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        let ring = key_ring("k1");
        store
            .create_or_update_principal(
                PrincipalWriteRequest {
                    agent_token_issuance: test_principal_issuance(
                        PrincipalAgentTokenIssuance::Inherit,
                    ),
                    role: crate::PrincipalRole::User,
                    self_service_enabled: None,
                    principal_id: "alice".to_string(),
                    kind: "user".to_string(),
                    display_name: None,
                    email: None,
                    external_subject: None,
                    created_by: "admin".to_string(),
                },
                &test_execution_contexts(),
            )
            .await
            .unwrap();
        store
            .upsert_user_credential(
                &ring,
                CredentialWriteRequest {
                    owner_principal_id: "alice".to_string(),
                    service: "jira".to_string(),
                    name: "default".to_string(),
                    profile: "jira-cloud-api-token".to_string(),
                    credential_kind: "basic_api_token".to_string(),
                    secret: json!({"username":"alice@example.com","token":"old-pat"}),
                    metadata: json!({"displayName":"Jira"}),
                    actor: "alice".to_string(),
                },
                crate::CredentialManagementPurpose::Administrative,
            )
            .await
            .unwrap();
        let old_candidate = store
            .resolve_user_credential_for_verification(
                &ring,
                "alice",
                "jira",
                "default",
                &["jira-cloud-api-token".to_string()],
                crate::CredentialManagementPurpose::Administrative,
            )
            .await
            .unwrap();
        assert_eq!(old_candidate.credential, jira_cloud_credential("old-pat"));
        let verified = store
            .mark_user_credential_verified_if_current(
                &old_candidate.target,
                "upstream_verified",
                crate::CredentialManagementPurpose::Administrative,
            )
            .await
            .unwrap();
        assert_eq!(
            verified.verification_status.as_deref(),
            Some("upstream_verified")
        );

        let rotated = store
            .upsert_user_credential(
                &ring,
                CredentialWriteRequest {
                    owner_principal_id: "alice".to_string(),
                    service: "jira".to_string(),
                    name: "default".to_string(),
                    profile: "jira-cloud-api-token".to_string(),
                    credential_kind: "basic_api_token".to_string(),
                    secret: json!({"username":"alice@example.com","token":"new-pat"}),
                    metadata: json!({"displayName":"Jira"}),
                    actor: "alice".to_string(),
                },
                crate::CredentialManagementPurpose::Administrative,
            )
            .await
            .unwrap();
        assert!(rotated.last_verified_at.is_none());
        assert_eq!(rotated.verification_status.as_deref(), Some("not_verified"));
        assert!(rotated.last_verification_attempt_at.is_none());
        assert!(rotated.last_verification_error_code.is_none());

        let stale_mark = store
            .mark_user_credential_verified_if_current(
                &old_candidate.target,
                "upstream_verified",
                crate::CredentialManagementPurpose::Administrative,
            )
            .await;
        assert!(matches!(
            stale_mark.unwrap_err(),
            ManagedStoreError::VersionConflict
        ));
        let stale_failure = store
            .mark_user_credential_verification_failed_if_current(
                &old_candidate.target,
                ReasonCode::UpstreamUnauthorized.as_str(),
                crate::CredentialManagementPurpose::Administrative,
            )
            .await;
        assert!(matches!(
            stale_failure.unwrap_err(),
            ManagedStoreError::VersionConflict
        ));
        let after_stale_mark = store
            .credential_by_tuple("alice", "jira", "default")
            .await
            .unwrap();
        assert!(after_stale_mark.last_verified_at.is_none());
        assert_eq!(
            after_stale_mark.verification_status.as_deref(),
            Some("not_verified")
        );
        assert!(after_stale_mark.last_verification_attempt_at.is_none());
        assert!(after_stale_mark.last_verification_error_code.is_none());

        let current_candidate = store
            .resolve_user_credential_for_verification(
                &ring,
                "alice",
                "jira",
                "default",
                &["jira-cloud-api-token".to_string()],
                crate::CredentialManagementPurpose::Administrative,
            )
            .await
            .unwrap();
        assert_eq!(
            current_candidate.credential,
            jira_cloud_credential("new-pat")
        );
        let current_verified = store
            .mark_user_credential_verified_if_current(
                &current_candidate.target,
                "upstream_verified",
                crate::CredentialManagementPurpose::Administrative,
            )
            .await
            .unwrap();
        assert_eq!(
            current_verified.verification_status.as_deref(),
            Some("upstream_verified")
        );
    }

    #[tokio::test]
    async fn oidc_flow_capacity_claim_and_replay_are_durable() {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        let provider = reconcile_test_oidc_provider(&store, true, 3_600, "flow-config").await;
        let expires_at = normalized_timestamp(Utc::now() + Duration::minutes(5));
        let flow_request = |state_byte| OidcFlowCreateRequest {
            state_hash: vec![state_byte; 32],
            browser_binding_hash: vec![7; 32],
            provider_generation: provider.config_generation,
            encrypted_payload: vec![8, 9, 10],
            encryption_nonce: vec![11; 12],
            return_path: "/portal".to_string(),
            expires_at: expires_at.clone(),
            max_pending_flows: 1,
        };

        let created = store.create_oidc_flow(flow_request(1)).await.unwrap();
        assert_eq!(created.flow_sequence, 1);
        assert!(matches!(
            store.create_oidc_flow(flow_request(2)).await,
            Err(ManagedStoreError::OidcFlowCapacity)
        ));
        let claim = OidcFlowClaimRequest {
            state_hash: vec![1; 32],
            browser_binding_hash: vec![7; 32],
            provider_generation: provider.config_generation,
            outcome_code: "callback_claimed".to_string(),
        };
        let claimed = store.claim_oidc_flow(claim.clone()).await.unwrap();
        assert!(claimed.consumed_at.is_some());
        assert_eq!(claimed.outcome_code.as_deref(), Some("callback_claimed"));
        assert!(matches!(
            store.claim_oidc_flow(claim).await,
            Err(ManagedStoreError::OidcFlowInvalid)
        ));
        store
            .pg_client()
            .await
            .execute(
                "UPDATE oidc_authorization_flows
                 SET created_at = '1969-12-31T23:59:00Z', expires_at = '1970-01-01T00:00:00Z'
                 WHERE flow_sequence = $1",
                &[&(claimed.flow_sequence as i64)],
            )
            .await
            .unwrap();
        let second = store.create_oidc_flow(flow_request(2)).await.unwrap();
        assert_eq!(second.flow_sequence, 2);
        let expired_consumed_rows: i64 = {
            let row = store
                .pg_client()
                .await
                .query_one(
                    "SELECT COUNT(1) FROM oidc_authorization_flows WHERE flow_sequence = $1",
                    &[&(claimed.flow_sequence as i64)],
                )
                .await
                .unwrap();
            row.get(0)
        };
        assert_eq!(expired_consumed_rows, 0);

        store
            .pg_client()
            .await
            .execute(
                "UPDATE oidc_authorization_flows
                 SET created_at = '1969-12-31T23:59:00Z',
                     expires_at = '1970-01-01T00:00:00Z'
                 WHERE flow_sequence = $1",
                &[&(second.flow_sequence as i64)],
            )
            .await
            .unwrap();
        assert!(matches!(
            store
                .claim_oidc_flow(OidcFlowClaimRequest {
                    state_hash: vec![2; 32],
                    browser_binding_hash: vec![7; 32],
                    provider_generation: provider.config_generation,
                    outcome_code: "callback_claimed".to_string(),
                })
                .await,
            Err(ManagedStoreError::OidcFlowExpired)
        ));
    }

    #[tokio::test]
    async fn oidc_completion_normalizes_fractional_timestamps_before_expiry_checks() {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        let provider = reconcile_test_oidc_provider(&store, true, 3_600, "time-config").await;
        let callback = DateTime::<Utc>::from_timestamp(1_800_000_000, 500_000_000).unwrap();
        let evidence = callback - Duration::seconds(3_600);
        let mut request = test_oidc_completion_request(
            1,
            provider.config_generation,
            TEST_OIDC_USER,
            "fractional-time-user",
            &[],
            &callback.to_rfc3339_opts(SecondsFormat::Millis, true),
        );
        request.evidence_at = evidence.to_rfc3339_opts(SecondsFormat::Millis, true);

        let outcome = store
            .complete_oidc_login(&broker_token_hasher_for_test(43), request)
            .await
            .unwrap();
        assert!(matches!(
            outcome,
            OidcCompletionOutcome::Denied { ref reason } if reason == "evidence_expired"
        ));
        assert!(store.list_principals().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn oidc_insert_error_mappers_preserve_operational_store_failures() {
        assert_eq!(
            ManagedStoreError::OidcProviderUnavailable.reason_code(),
            ReasonCode::OidcUnavailable
        );
        assert_eq!(
            ManagedStoreError::OidcLoginMethodConflict.reason_code(),
            ReasonCode::OidcLoginMethodConflict
        );
        assert_eq!(
            ManagedStoreError::ExternalGroupBindingNotFound.reason_code(),
            ReasonCode::ExternalGroupBindingNotFound
        );
        assert_eq!(
            ManagedStoreError::ExternalGroupBindingConflict.reason_code(),
            ReasonCode::ExternalGroupBindingConflict
        );
        assert_eq!(
            ManagedStoreError::OidcAdmissionDenied.reason_code(),
            ReasonCode::OidcAdmissionDenied
        );
        let busy = DriverError::unavailable;
        assert!(matches!(
            map_oidc_flow_insert_error(busy()),
            ManagedStoreError::Unavailable(_)
        ));
        assert!(matches!(
            map_external_binding_insert_error(busy()),
            ManagedStoreError::Unavailable(_)
        ));
        assert!(matches!(
            map_oidc_method_insert_error(busy()),
            ManagedStoreError::Unavailable(_)
        ));

        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        let error = store
            .test_writer()
            .await
            .execute(
                "INSERT INTO policy_revisions SELECT * FROM policy_revisions",
                bind![],
            )
            .await
            .unwrap_err();
        assert_eq!(
            error.code(),
            Some(&tokio_postgres::error::SqlState::UNIQUE_VIOLATION)
        );
        let constraint = || error.clone();
        assert!(matches!(
            map_oidc_flow_insert_error(constraint()),
            ManagedStoreError::OidcFlowInvalid
        ));
        assert!(matches!(
            map_external_binding_insert_error(constraint()),
            ManagedStoreError::ExternalGroupBindingConflict
        ));
        assert!(matches!(
            map_oidc_method_insert_error(constraint()),
            ManagedStoreError::OidcLoginMethodConflict
        ));
    }

    #[tokio::test]
    async fn oidc_denials_commit_subject_watermarks_in_strict_flow_order() {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        let provider = reconcile_test_oidc_provider(&store, true, 3_600, "watermark-config").await;
        let now = normalized_now_string();
        let hasher = broker_token_hasher_for_test(41);
        let denied = store
            .complete_oidc_login(
                &hasher,
                test_oidc_completion_request(
                    10,
                    provider.config_generation,
                    TEST_OIDC_USER,
                    "denied-user",
                    &[],
                    &now,
                ),
            )
            .await
            .unwrap();
        assert!(matches!(
            denied,
            OidcCompletionOutcome::Denied { ref reason } if reason == "no_mapped_group"
        ));
        assert_eq!(
            store
                .complete_oidc_login(
                    &hasher,
                    test_oidc_completion_request(
                        10,
                        provider.config_generation,
                        TEST_OIDC_USER,
                        "denied-user",
                        &[],
                        &now,
                    ),
                )
                .await
                .unwrap(),
            OidcCompletionOutcome::Superseded
        );
        assert!(
            store
                .record_trusted_incomplete_oidc_callback(
                    &test_oidc_subject(TEST_OIDC_USER),
                    11,
                    provider.config_generation,
                    &now,
                    0,
                )
                .await
                .unwrap()
        );
        assert!(
            !store
                .record_trusted_incomplete_oidc_callback(
                    &test_oidc_subject(TEST_OIDC_USER),
                    9,
                    provider.config_generation,
                    &now,
                    0,
                )
                .await
                .unwrap()
        );
        assert!(matches!(
            store.principal("denied-user").await,
            Err(ManagedStoreError::PrincipalNotFound)
        ));
    }

    #[tokio::test]
    async fn directory_jit_refuses_the_person_reported_disabled_without_writing() {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store()
            .with_microsoft_directory(true);
        let provider = reconcile_test_oidc_provider(&store, true, 7200, "directory").await;
        let mut request = test_oidc_completion_request(
            1,
            provider.config_generation,
            TEST_OIDC_USER,
            "new-user",
            &[],
            &normalized_now_string(),
        );
        request.directory = Some(DirectoryPerson {
            user: serde_json::from_value(
                serde_json::json!({"id":TEST_OIDC_USER,"accountEnabled":false}),
            )
            .unwrap(),
            groups: Default::default(),
            targets: Vec::new(),
        });
        let outcome = store
            .complete_oidc_login(&broker_token_hasher_for_test(42), request)
            .await
            .unwrap();
        assert!(
            matches!(outcome, OidcCompletionOutcome::Denied { reason } if reason=="microsoft_account_disabled")
        );
        assert!(store.list_principals().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn oidc_jit_completion_is_atomic_and_effective_membership_dedupes_and_expires() {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        let provider = reconcile_test_oidc_provider(&store, true, 7_200, "jit-config").await;
        create_test_group(&store, "team-a").await;
        create_test_group(&store, "team-b").await;
        let team_a_binding = store
            .create_external_group_binding(ExternalGroupBindingCreateRequest {
                external_group_id: TEST_EXTERNAL_GROUP_A.to_string(),
                group_id: "team-a".to_string(),
                actor: "admin".to_string(),
            })
            .await
            .unwrap();
        let team_b_binding = store
            .create_external_group_binding(ExternalGroupBindingCreateRequest {
                external_group_id: TEST_EXTERNAL_GROUP_B.to_string(),
                group_id: "team-b".to_string(),
                actor: "admin".to_string(),
            })
            .await
            .unwrap();
        let now = normalized_now_string();
        let hasher = broker_token_hasher_for_test(42);
        let mut rollback_request = test_oidc_completion_request(
            20,
            provider.config_generation,
            TEST_OIDC_USER,
            "oidc-user",
            &[TEST_EXTERNAL_GROUP_A, TEST_EXTERNAL_GROUP_B],
            &now,
        );
        rollback_request.session_ttl_seconds = 0;
        assert!(matches!(
            store.complete_oidc_login(&hasher, rollback_request).await,
            Err(ManagedStoreError::InputInvalid(_))
        ));
        assert!(matches!(
            store.principal("oidc-user").await,
            Err(ManagedStoreError::PrincipalNotFound)
        ));
        assert_eq!(
            {
                let row=store.pg_client().await.query_one("SELECT COUNT(*) FROM principal_identity_access WHERE principal_id='oidc-user'",&[]).await.unwrap();
                row.get::<_, i64>(0)
            },
            0,
            "failed OIDC creation rolls back its identity gate"
        );

        let succeeded = store
            .complete_oidc_login(
                &hasher,
                test_oidc_completion_request(
                    20,
                    provider.config_generation,
                    TEST_OIDC_USER,
                    "oidc-user",
                    &[TEST_EXTERNAL_GROUP_A, TEST_EXTERNAL_GROUP_B],
                    &now,
                ),
            )
            .await
            .unwrap();
        let OidcCompletionOutcome::Succeeded {
            result,
            jit_created,
        } = succeeded
        else {
            panic!("expected successful JIT completion");
        };
        assert!(jit_created);
        assert_eq!(store.identity_access("oidc-user").await.unwrap().version, 1);
        assert_eq!(result.principal.display_name.as_deref(), Some("OIDC User"));
        assert_eq!(result.principal.email.as_deref(), Some("oidc@example.com"));
        assert_eq!(result.membership.groups, vec!["team-a", "team-b"]);
        assert_eq!(result.membership.policy_groups, vec!["team-a", "team-b"]);
        assert!(
            store
                .effective_service_policy_management_authorities("oidc-user")
                .await
                .unwrap()
                .is_empty(),
            "OIDC group membership never assigns a management role or scope"
        );
        assert_eq!(result.session.record.name, "oidc:microsoft:browser-session");
        assert_eq!(
            store
                .resolve_browser_session(&hasher, &result.session.token)
                .await
                .unwrap()
                .groups,
            vec!["team-a", "team-b"]
        );

        store
            .add_group("oidc-user", "team-a", "admin")
            .await
            .unwrap();
        let mixed = store
            .effective_membership_at("oidc-user", &now)
            .await
            .unwrap();
        assert_eq!(mixed.groups, vec!["team-a", "team-b"]);
        let team_a = mixed
            .details
            .iter()
            .find(|detail| detail.group_id == "team-a")
            .unwrap();
        assert_eq!(team_a.source, "local_and_microsoft");
        assert!(team_a.local.is_some());
        assert_eq!(team_a.microsoft.len(), 1);
        assert_eq!(team_a.microsoft[0].binding_id, team_a_binding.binding_id);
        assert!(team_a.microsoft[0].current);
        assert_eq!(
            store
                .effective_service_policy_management_authorities("oidc-user")
                .await
                .unwrap()
                .len(),
            0,
            "mixed local and Microsoft membership never supplies management authority",
        );
        assert_eq!(store.group("team-a").await.unwrap().member_count, 1);
        let member = store.group_members("team-a").await.unwrap().remove(0);
        assert_eq!(member.principal_id, "oidc-user");
        assert_eq!(member.membership.unwrap().source, "local_and_microsoft");

        let removal = store
            .remove_local_group_with_effect("oidc-user", "team-a")
            .await
            .unwrap();
        assert!(removal.removed);
        assert!(removal.still_effective);
        let team_a_valid_until: String = {
            let row = store
                .pg_client()
                .await
                .query_one(
                    "SELECT valid_until FROM external_principal_groups epg
                 JOIN external_group_bindings b ON b.binding_id = epg.binding_id
                 WHERE b.group_id = 'team-a'",
                    &[],
                )
                .await
                .unwrap();
            row.get(0)
        };
        assert_eq!(
            store
                .effective_membership_at("oidc-user", &team_a_valid_until)
                .await
                .unwrap()
                .policy_groups,
            Vec::<String>::new(),
            "Microsoft-only authority expires at the existing strict boundary",
        );
        let after_local_removal = store.principal("oidc-user").await.unwrap();
        assert_eq!(after_local_removal.groups, vec!["team-a", "team-b"]);
        assert_eq!(
            store
                .effective_membership_at("oidc-user", &now)
                .await
                .unwrap()
                .details[0]
                .source,
            "microsoft"
        );
        store
            .add_group("oidc-user", "team-a", "admin")
            .await
            .unwrap();

        assert!(matches!(
            store
                .delete_external_group_binding(&team_b_binding.binding_id)
                .await,
            Err(ManagedStoreError::ExternalGroupBindingConflict)
        ));
        let disabled = store
            .set_external_group_binding_enabled(&team_b_binding.binding_id, false, "admin")
            .await
            .unwrap();
        assert_eq!(disabled.status, "disabled");
        assert_eq!(
            store
                .effective_service_policy_management_services("oidc-user")
                .await
                .unwrap(),
            Vec::<String>::new(),
            "external membership remains independent of management authority",
        );
        assert_eq!(
            store
                .effective_membership_at("oidc-user", &now)
                .await
                .unwrap()
                .groups,
            vec!["team-a"]
        );
        store
            .delete_external_group_binding(&team_b_binding.binding_id)
            .await
            .unwrap();
        assert!(matches!(
            store
                .external_group_binding(&team_b_binding.binding_id)
                .await,
            Err(ManagedStoreError::ExternalGroupBindingNotFound)
        ));

        let valid_until: String = {
            let row=store.pg_client().await.query_one("SELECT valid_until FROM oidc_membership_refresh_state WHERE login_method_id = $1",&[&result.login_method.login_method_id]).await.unwrap();
            row.get(0)
        };
        let expired = store
            .effective_membership_at("oidc-user", &valid_until)
            .await
            .unwrap();
        assert_eq!(expired.groups, vec!["team-a"]);
        assert!(expired.details[0].microsoft.is_empty());
        let fractional_same_second = valid_until.replace('Z', ".500Z");
        let fractionally_expired = store
            .effective_membership_at("oidc-user", &fractional_same_second)
            .await
            .unwrap();
        assert_eq!(fractionally_expired.groups, vec!["team-a"]);
        assert!(fractionally_expired.details[0].microsoft.is_empty());

        let clamped = reconcile_test_oidc_provider(&store, true, 900, "jit-config-clamped").await;
        assert!(clamped.config_generation > provider.config_generation);
        let clamped_until: String = {
            let row=store.pg_client().await.query_one("SELECT valid_until FROM oidc_membership_refresh_state WHERE login_method_id = $1",&[&result.login_method.login_method_id]).await.unwrap();
            row.get(0)
        };
        assert!(clamped_until < valid_until);

        reconcile_test_oidc_provider(&store, false, 900, "jit-config-disabled").await;
        let conn = store.pg_client().await;
        let evidence_rows: i64 = {
            let row = conn
                .query_one("SELECT COUNT(1) FROM oidc_membership_refresh_state", &[])
                .await
                .unwrap();
            row.get(0)
        };
        assert_eq!(evidence_rows, 0);
        drop(conn);
        assert!(matches!(
            store
                .resolve_broker_token(&hasher, &result.session.token)
                .await,
            Err(ManagedStoreError::BrokerTokenRevoked)
        ));
    }

    #[tokio::test]
    async fn bound_oidc_empty_groups_login_succeeds_and_link_conflicts_unlink_session() {
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        let provider = reconcile_test_oidc_provider(&store, true, 3_600, "link-config").await;
        create_alice(&store).await;
        store
            .create_principal(
                PrincipalWriteRequest {
                    agent_token_issuance: test_principal_issuance(
                        PrincipalAgentTokenIssuance::Inherit,
                    ),
                    role: crate::PrincipalRole::User,
                    self_service_enabled: None,
                    principal_id: "bob".to_string(),
                    kind: "user".to_string(),
                    display_name: None,
                    email: None,
                    external_subject: None,
                    created_by: "admin".to_string(),
                },
                &test_execution_contexts(),
            )
            .await
            .unwrap();
        assert!(matches!(
            store
                .link_oidc_login_method(OidcLoginMethodLinkRequest {
                    principal_id: "alice".to_string(),
                    user_object_id: TEST_OIDC_USER.to_uppercase(),
                    actor: "admin".to_string(),
                })
                .await,
            Err(ManagedStoreError::InputInvalid(_))
        ));
        struct MethodClock(std::sync::atomic::AtomicBool);
        impl crate::microsoft_oidc::MicrosoftOidcClock for MethodClock {
            fn now(&self) -> DateTime<Utc> {
                self.0.store(true, Ordering::SeqCst);
                Utc::now()
            }
        }
        let clock = MethodClock(std::sync::atomic::AtomicBool::new(false));
        let tx = store.test_writer().await;
        let method = store.link_oidc_login_method_with_clock(
            OidcLoginMethodLinkRequest {
                principal_id: "alice".to_string(),
                user_object_id: TEST_OIDC_USER.to_string(),
                actor: "admin".to_string(),
            },
            &clock,
        );
        let (method, ()) = tokio::join!(method, async {
            wait_for_contender(&tx).await;
            assert!(
                !clock.0.load(Ordering::SeqCst),
                "method timestamp sampled before acquiring the writer"
            );
            tx.commit().await.unwrap();
        });
        let method = method.unwrap();
        assert!(clock.0.load(Ordering::SeqCst));
        store
            .pg_client()
            .await
            .execute(
                "UPDATE principal_login_methods SET status = 'disabled'
                 WHERE login_method_id = $1",
                &[&method.login_method_id],
            )
            .await
            .unwrap();
        let reactivated = store
            .link_oidc_login_method(OidcLoginMethodLinkRequest {
                principal_id: "alice".to_string(),
                user_object_id: TEST_OIDC_USER.to_string(),
                actor: "admin".to_string(),
            })
            .await
            .unwrap();
        assert_eq!(reactivated.login_method_id, method.login_method_id);
        assert_eq!(reactivated.status, "active");
        assert!(matches!(
            store
                .link_oidc_login_method(OidcLoginMethodLinkRequest {
                    principal_id: "bob".to_string(),
                    user_object_id: TEST_OIDC_USER.to_string(),
                    actor: "admin".to_string(),
                })
                .await,
            Err(ManagedStoreError::OidcLoginMethodConflict)
        ));
        assert!(matches!(
            store
                .link_oidc_login_method(OidcLoginMethodLinkRequest {
                    principal_id: "alice".to_string(),
                    user_object_id: TEST_OIDC_USER_TWO.to_string(),
                    actor: "admin".to_string(),
                })
                .await,
            Err(ManagedStoreError::OidcLoginMethodConflict)
        ));

        let now = normalized_now_string();
        let hasher = broker_token_hasher_for_test(43);
        let success = store
            .complete_oidc_login(
                &hasher,
                test_oidc_completion_request(
                    30,
                    provider.config_generation,
                    TEST_OIDC_USER,
                    "unused-jit-id",
                    &[],
                    &now,
                ),
            )
            .await
            .unwrap();
        let OidcCompletionOutcome::Succeeded {
            result,
            jit_created,
        } = success
        else {
            panic!("expected bound login to succeed");
        };
        assert!(!jit_created);
        assert_eq!(result.login_method.login_method_id, method.login_method_id);
        assert!(result.membership.groups.is_empty());
        store
            .unlink_oidc_login_method("alice", "admin")
            .await
            .unwrap();
        assert!(store.list_login_methods("alice").await.unwrap().is_empty());
        assert!(matches!(
            store
                .resolve_broker_token(&hasher, &result.session.token)
                .await,
            Err(ManagedStoreError::BrokerTokenRevoked)
        ));
    }
}

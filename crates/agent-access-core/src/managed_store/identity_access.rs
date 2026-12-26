//! Managed attested identities. The human gate is independent of bearer inventory.
use super::*;
use crate::{AccessKeyTypes, AccountUsernamePolicy, ApplicationRegistration};
use std::collections::{HashMap, HashSet};

#[path = "application_key_identity.rs"]
mod application_keys;

type IdentityProofResolution = (PrincipalRecord, AttestedIdentityProof, Option<Value>);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct IdentityAccessRecord {
    pub principal_id: String,
    pub incarnation: String,
    pub paused: bool,
    pub version: i64,
    pub updated_at: String,
    pub updated_by: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct UsernameBindingRecord {
    pub binding_id: String,
    pub principal_id: String,
    pub namespace: String,
    pub username: String,
    pub enabled: bool,
    pub read_only: bool,
    pub version: i64,
    pub created_at: String,
    pub created_by: String,
    pub updated_at: String,
    pub updated_by: String,
}

/// A change to a username binding's settings; absent fields keep their value.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UsernameBindingUpdate {
    pub enabled: Option<bool>,
    pub read_only: Option<bool>,
}

/// Private authentication evidence, never an API DTO or a reusable credential.
#[derive(Clone, PartialEq, Eq)]
pub struct AttestedIdentityProof {
    principal_id: String,
    gate_incarnation: String,
    gate_version: i64,
    /// The admitted path's read-only setting. Its version or revision already
    /// fences changes; the value makes the admitted snapshot explicit.
    read_only: bool,
    kind: AttestedIdentityKind,
}

#[derive(Clone, PartialEq, Eq)]
enum AttestedIdentityKind {
    Username {
        namespace: String,
        username: String,
        binding_id: String,
        binding_version: i64,
    },
    Fingerprint {
        fingerprint: String,
        inventory_revision: i64,
    },
    ApplicationKey {
        fingerprint: String,
        key_id: String,
        application_id: String,
        access_id: String,
        access_version: i64,
        limits_digest: String,
    },
}

impl std::fmt::Debug for AttestedIdentityProof {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AttestedIdentityProof([redacted])")
    }
}

impl AttestedIdentityProof {
    pub fn principal_id(&self) -> &str {
        &self.principal_id
    }

    pub fn namespace(&self) -> Option<&str> {
        match &self.kind {
            AttestedIdentityKind::Username { namespace, .. } => Some(namespace),
            AttestedIdentityKind::Fingerprint { .. }
            | AttestedIdentityKind::ApplicationKey { .. } => None,
        }
    }

    pub fn binding_id(&self) -> Option<&str> {
        match &self.kind {
            AttestedIdentityKind::Username { binding_id, .. } => Some(binding_id),
            AttestedIdentityKind::Fingerprint { .. }
            | AttestedIdentityKind::ApplicationKey { .. } => None,
        }
    }

    pub fn is_username(&self) -> bool {
        matches!(self.kind, AttestedIdentityKind::Username { .. })
    }

    /// Whether the admitted path is limited to actions classified as reads.
    pub fn read_only(&self) -> bool {
        self.read_only
    }

    pub fn matches_username(&self, namespace: &str, username: &str) -> bool {
        matches!(&self.kind, AttestedIdentityKind::Username {
            namespace: expected_namespace, username: expected_username, ..
        } if expected_namespace == namespace && expected_username == username)
    }

    pub fn matches_fingerprint(&self, fingerprint: &str) -> bool {
        matches!(&self.kind,
            AttestedIdentityKind::Fingerprint { fingerprint: expected, .. }
            | AttestedIdentityKind::ApplicationKey { fingerprint: expected, .. }
            if expected == fingerprint)
    }

    /// Non-secret attribution for a forwarded application key.
    pub(crate) fn application_key(&self) -> Option<(&str, &str)> {
        match &self.kind {
            AttestedIdentityKind::ApplicationKey {
                application_id,
                key_id,
                ..
            } => Some((application_id, key_id)),
            _ => None,
        }
    }

    pub(super) fn lookup_key(&self) -> AttestedProofLookup<'_> {
        match &self.kind {
            AttestedIdentityKind::Username {
                namespace,
                username,
                ..
            } => AttestedProofLookup::Username {
                namespace,
                username,
            },
            AttestedIdentityKind::Fingerprint { fingerprint, .. }
            | AttestedIdentityKind::ApplicationKey { fingerprint, .. } => {
                AttestedProofLookup::Fingerprint(fingerprint)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn username(
        principal_id: String,
        gate_incarnation: String,
        gate_version: i64,
        read_only: bool,
        namespace: String,
        username: String,
        binding_id: String,
        binding_version: i64,
    ) -> Self {
        Self {
            principal_id,
            gate_incarnation,
            gate_version,
            read_only,
            kind: AttestedIdentityKind::Username {
                namespace,
                username,
                binding_id,
                binding_version,
            },
        }
    }

    pub(super) fn fingerprint(
        principal_id: String,
        gate_incarnation: String,
        gate_version: i64,
        read_only: bool,
        fingerprint: String,
        inventory_revision: i64,
    ) -> Self {
        Self {
            principal_id,
            gate_incarnation,
            gate_version,
            read_only,
            kind: AttestedIdentityKind::Fingerprint {
                fingerprint,
                inventory_revision,
            },
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn application_key_proof(
        principal_id: String,
        gate_incarnation: String,
        gate_version: i64,
        read_only: bool,
        fingerprint: String,
        key_id: String,
        application_id: String,
        access_id: String,
        access_version: i64,
        limits_digest: String,
    ) -> Self {
        Self {
            principal_id,
            gate_incarnation,
            gate_version,
            read_only,
            kind: AttestedIdentityKind::ApplicationKey {
                fingerprint,
                key_id,
                application_id,
                access_id,
                access_version,
                limits_digest,
            },
        }
    }

    /// Length-delimited private input for the keyed MCP session-owner digest.
    /// These bytes contain identity evidence and must never be exposed or logged.
    pub fn session_binding(&self) -> Vec<u8> {
        fn field(bytes: &mut Vec<u8>, value: &[u8]) {
            bytes.extend_from_slice(&(value.len() as u64).to_be_bytes());
            bytes.extend_from_slice(value);
        }
        let mut bytes = b"agent-access/attested-identity/v2".to_vec();
        field(&mut bytes, self.principal_id.as_bytes());
        field(&mut bytes, self.gate_incarnation.as_bytes());
        bytes.extend_from_slice(&self.gate_version.to_be_bytes());
        bytes.push(u8::from(self.read_only));
        match &self.kind {
            AttestedIdentityKind::Username {
                namespace,
                username,
                binding_id,
                binding_version,
            } => {
                bytes.push(1);
                field(&mut bytes, namespace.as_bytes());
                field(&mut bytes, username.as_bytes());
                field(&mut bytes, binding_id.as_bytes());
                bytes.extend_from_slice(&binding_version.to_be_bytes());
            }
            AttestedIdentityKind::Fingerprint {
                fingerprint,
                inventory_revision,
            } => {
                bytes.push(2);
                field(&mut bytes, fingerprint.as_bytes());
                bytes.extend_from_slice(&inventory_revision.to_be_bytes());
            }
            AttestedIdentityKind::ApplicationKey {
                fingerprint,
                key_id,
                application_id,
                access_id,
                access_version,
                limits_digest,
            } => {
                bytes.push(3);
                field(&mut bytes, fingerprint.as_bytes());
                field(&mut bytes, key_id.as_bytes());
                field(&mut bytes, application_id.as_bytes());
                field(&mut bytes, access_id.as_bytes());
                bytes.extend_from_slice(&access_version.to_be_bytes());
                field(&mut bytes, limits_digest.as_bytes());
            }
        }
        bytes
    }
}

pub(super) enum AttestedProofLookup<'a> {
    Username {
        namespace: &'a str,
        username: &'a str,
    },
    Fingerprint(&'a str),
}

/// Request-path attested identity facts shared between live lookups and the
/// in-memory request snapshot (never carries fabricated management fields).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AttestedRequestIdentity {
    pub(crate) principal_id: String,
    pub(crate) principal_kind: Option<crate::PrincipalKind>,
    pub(crate) external_subject: Option<String>,
    pub(crate) groups: Vec<String>,
    pub(crate) policy_groups: Vec<String>,
    pub(crate) proof: AttestedIdentityProof,
    pub(crate) membership_renewal: Option<MembershipRenewalHint>,
    pub(crate) application_key_scopes: Option<Value>,
}

impl AttestedRequestIdentity {
    pub(crate) fn read_only(&self) -> bool {
        self.proof.read_only()
    }

    pub(crate) fn from_resolved(resolved: ResolvedAttestedIdentity) -> Self {
        let principal_kind = resolved.principal.principal_kind();
        Self {
            principal_id: resolved.principal.principal_id,
            principal_kind,
            external_subject: resolved.principal.external_subject,
            groups: resolved.principal.groups,
            policy_groups: resolved.policy_groups,
            proof: resolved.proof,
            membership_renewal: resolved.membership_renewal,
            application_key_scopes: resolved.application_key_scopes,
        }
    }

    /// Refresh scheduling and token rotation can change without changing
    /// authority. An operation keeps the deadline from its original admission.
    pub(crate) fn matches_admission(mut self, admitted: &Self) -> bool {
        if self.membership_renewal != admitted.membership_renewal {
            self.membership_renewal
                .clone_from(&admitted.membership_renewal);
        }
        &self == admitted
    }
}

pub(crate) struct AttestedSnapshotEvidence {
    pub(crate) view_generation: u64,
    pub(crate) read_at: DateTime<Utc>,
    pub(crate) membership_until: Option<DateTime<Utc>>,
    pub(crate) expires: Option<DateTime<Utc>>,
    pub(crate) username_policy: Option<Arc<AccountUsernamePolicy>>,
}

pub(crate) struct AttestedSnapshotAdmission {
    pub(crate) view_generation: u64,
    pub(crate) read_at: DateTime<Utc>,
    pub(crate) membership_until: Option<DateTime<Utc>>,
    pub(crate) expires: Option<DateTime<Utc>>,
    pub(crate) username_policy: Option<Arc<AccountUsernamePolicy>>,
    pub(crate) age: crate::postgresql::ownership::Elapsed,
}

#[derive(Debug, Clone)]
pub struct ResolvedAttestedIdentity {
    pub principal: PrincipalRecord,
    pub policy_groups: Vec<String>,
    pub proof: AttestedIdentityProof,
    /// Read with the membership: whether membership renewal applies.
    pub membership_renewal: Option<MembershipRenewalHint>,
    /// Current application limits, carried as the ordinary agent-invoke ceiling.
    pub(crate) application_key_scopes: Option<Value>,
}

impl ResolvedAttestedIdentity {
    /// Whether the resolved path is limited to actions classified as reads.
    pub fn read_only(&self) -> bool {
        self.proof.read_only()
    }
}

impl ManagedStore {
    pub async fn identity_access(
        &self,
        principal: &str,
    ) -> Result<IdentityAccessRecord, ManagedStoreError> {
        validate_principal_id(principal)?;
        let tx = self.begin(Class::Snapshot).await?;
        let result = async {
            require_human(&tx, principal).await?;
            let record = identity_access_conn(&tx, principal).await?;
            Ok(record)
        }
        .await;
        tx.finish(result).await
    }

    pub async fn set_identity_access_paused(
        &self,
        principal: &str,
        paused: bool,
        expected_version: i64,
        updated_by: &str,
    ) -> Result<IdentityAccessRecord, ManagedStoreError> {
        validate_principal_id(principal)?;
        validate_actor(updated_by)?;
        validate_expected_version(expected_version)?;
        let tx = self.begin(Class::Exclusive).await?;
        let result = async {
            require_human(&tx, principal).await?;
            let previous = identity_access_conn(&tx, principal).await?;
            require_version(previous.version, expected_version)?;
            if previous.paused != paused {
                tx.execute(
                    "UPDATE principal_identity_access SET paused=$2, version=version+1,
                 updated_at=$3, updated_by=$4 WHERE principal_id=$1",
                    bind![principal, paused, normalized_now_string(), updated_by],
                )
                .await
                .map_err(sql_unavailable)?;
            }
            let record = identity_access_conn(&tx, principal).await?;
            Ok(record)
        }
        .await;
        tx.changing(request_snapshot::Change::Principal(principal.to_owned()))
            .finish(result)
            .await
    }

    pub async fn list_username_bindings(
        &self,
        principal: &str,
    ) -> Result<Vec<UsernameBindingRecord>, ManagedStoreError> {
        validate_principal_id(principal)?;
        let tx = self.begin(Class::Snapshot).await?;
        let result = async {
            require_human(&tx, principal).await?;
            identity_access_conn(&tx, principal).await?;
            let records = {
                let statement =
                    "SELECT binding_id, principal_id, namespace, username, enabled, read_only,
                     version, created_at, created_by, updated_at, updated_by
                     FROM principal_username_bindings WHERE principal_id=$1
                     ORDER BY namespace, username, binding_id";
                collect_rows(
                    tx.fetch(statement, bind![principal], binding_from_row)
                        .await
                        .map_err(sql_unavailable)?,
                )?
            };
            Ok(records)
        }
        .await;
        tx.finish(result).await
    }

    /// The management owner additionally admits the namespace against its pinned config.
    pub async fn create_username_binding(
        &self,
        principal: &str,
        namespace: &str,
        username: &str,
        read_only: bool,
        created_by: &str,
    ) -> Result<UsernameBindingRecord, ManagedStoreError> {
        validate_principal_id(principal)?;
        validate_username_identity(namespace, username)?;
        validate_actor(created_by)?;
        let tx = self.begin(Class::Exclusive).await?;
        let result = async {
            require_human(&tx, principal).await?;
            identity_access_conn(&tx, principal).await?;
            let exists: bool = tx
                .fetch_one(
                    "SELECT EXISTS(SELECT 1 FROM principal_username_bindings WHERE namespace=$1 AND username=$2)",
                    bind![namespace, username],
                    |row| row.get(0),
                ).await
                .map_err(sql_unavailable)?;
            if exists {
                return Err(ManagedStoreError::IdentityBindingConflict);
            }
            let binding_id = Uuid::new_v4().to_string();
            let now = normalized_now_string();
            tx.execute(
                "INSERT INTO principal_username_bindings
             (binding_id, principal_id, namespace, username, enabled, read_only, version,
              created_at, created_by, updated_at, updated_by)
             VALUES ($1, $2, $3, $4, 1, $5, 1, $6, $7, $6, $7)",
                bind![
                    binding_id, principal, namespace, username, read_only, now, created_by
                ],
            ).await
            .map_err(sql_unavailable)?;
            let record = username_binding_conn(&tx, principal, &binding_id).await?;
            Ok(record)
        }
        .await;
        tx.changing(request_snapshot::Change::Principal(principal.to_owned()))
            .finish(result)
            .await
    }

    /// Applies the requested settings with one version increment, or writes
    /// nothing when they already hold. Returns the binding before and after,
    /// read in the transaction.
    pub async fn update_username_binding(
        &self,
        principal: &str,
        binding_id: &str,
        update: UsernameBindingUpdate,
        expected_version: i64,
        updated_by: &str,
    ) -> Result<(UsernameBindingRecord, UsernameBindingRecord), ManagedStoreError> {
        validate_principal_id(principal)?;
        validate_canonical_uuid(binding_id, "identity binding ID")?;
        validate_actor(updated_by)?;
        validate_expected_version(expected_version)?;
        if update.enabled.is_none() && update.read_only.is_none() {
            return Err(input_invalid(
                "identity binding update requires enabled or readOnly",
            ));
        }
        let tx = self.begin(Class::Exclusive).await?;
        let result = async {
            require_human(&tx, principal).await?;
            identity_access_conn(&tx, principal).await?;
            let before = username_binding_conn(&tx, principal, binding_id).await?;
            require_version(before.version, expected_version)?;
            let enabled = update.enabled.unwrap_or(before.enabled);
            let read_only = update.read_only.unwrap_or(before.read_only);
            if (enabled, read_only) != (before.enabled, before.read_only) {
                tx.execute(
                    "UPDATE principal_username_bindings SET enabled=$2, read_only=$3,
                 version=version+1, updated_at=$4, updated_by=$5 WHERE binding_id=$1",
                    bind![
                        binding_id,
                        enabled,
                        read_only,
                        normalized_now_string(),
                        updated_by
                    ],
                )
                .await
                .map_err(sql_unavailable)?;
            }
            let after = username_binding_conn(&tx, principal, binding_id).await?;
            Ok((before, after))
        }
        .await;
        tx.changing(request_snapshot::Change::Principal(principal.to_owned()))
            .finish(result)
            .await
    }

    pub async fn delete_username_binding(
        &self,
        principal: &str,
        binding_id: &str,
        expected_version: i64,
    ) -> Result<UsernameBindingRecord, ManagedStoreError> {
        validate_principal_id(principal)?;
        validate_canonical_uuid(binding_id, "identity binding ID")?;
        validate_expected_version(expected_version)?;
        let tx = self.begin(Class::Exclusive).await?;
        let result = async {
            require_human(&tx, principal).await?;
            identity_access_conn(&tx, principal).await?;
            let previous = username_binding_conn(&tx, principal, binding_id).await?;
            require_version(previous.version, expected_version)?;
            tx.execute(
                "DELETE FROM principal_username_bindings WHERE binding_id=$1",
                bind![binding_id],
            )
            .await
            .map_err(sql_unavailable)?;
            Ok(previous)
        }
        .await;
        tx.changing(request_snapshot::Change::Principal(principal.to_owned()))
            .finish(result)
            .await
    }

    pub async fn resolve_username_identity(
        &self,
        namespace: &str,
        username: &str,
    ) -> Result<ResolvedAttestedIdentity, ManagedStoreError> {
        if !is_safe_identifier(namespace) || !crate::is_valid_identity_username(username) {
            return Err(ManagedStoreError::AttestedIdentityDenied);
        }
        self.record_live_username_lookup();
        let tx = self.begin(Class::Snapshot).await?;
        let result = async {
            let (principal, proof) = resolve_username_conn(&tx, namespace, username).await?;
            let resolved =
                with_membership(self.microsoft_directory, &tx, principal, proof, None).await?;
            Ok(resolved)
        }
        .await;
        tx.finish(result).await
    }

    pub async fn resolve_identity_fingerprint_with_proof(
        &self,
        fingerprint: &str,
        registration: &(dyn Fn(&str) -> Option<ApplicationRegistration> + Sync),
        access_key_types: &AccessKeyTypes,
    ) -> Result<ResolvedAttestedIdentity, ManagedStoreError> {
        self.record_live_forwarded_identity_lookup();
        let policy = self.account_username_policy();
        let tx = self.begin(Class::Snapshot).await?;
        let result = async {
            let (principal, proof, scopes) = resolve_fingerprint_conn(
                self.microsoft_directory,
                &tx,
                fingerprint,
                &policy,
                registration,
                access_key_types,
            )
            .await?;
            let resolved =
                with_membership(self.microsoft_directory, &tx, principal, proof, scopes).await?;
            Ok(resolved)
        }
        .await;
        tx.finish(result).await
    }

    /// Atomic final admission: an old proof cannot resolve as a newly mapped human.
    pub async fn revalidate_attested_identity(
        &self,
        expected: &AttestedIdentityProof,
        registration: &(dyn Fn(&str) -> Option<ApplicationRegistration> + Sync),
        access_key_types: &AccessKeyTypes,
    ) -> Result<ResolvedAttestedIdentity, ManagedStoreError> {
        self.record_live_identity_revalidation();
        let policy = self.account_username_policy();
        let tx = self.begin(Class::Snapshot).await?;
        let result = async {
            let (principal, current, scopes) = resolve_proof_conn(
                self.microsoft_directory,
                &tx,
                expected,
                &policy,
                registration,
                access_key_types,
            )
            .await?;
            if current != *expected {
                return Err(ManagedStoreError::AttestedIdentityDenied);
            }
            let resolved =
                with_membership(self.microsoft_directory, &tx, principal, current, scopes).await?;
            Ok(resolved)
        }
        .await;
        tx.finish(result).await
    }

    /// Request-path trusted username admission. Uses the published request
    /// snapshot when clean and eligible, falling back to a live snapshot read.
    pub(crate) async fn resolve_username_identity_for_request(
        &self,
        namespace: &str,
        username: &str,
    ) -> Result<(AttestedRequestIdentity, Option<AttestedSnapshotAdmission>), ManagedStoreError>
    {
        if !is_safe_identifier(namespace) || !crate::is_valid_identity_username(username) {
            return Err(ManagedStoreError::AttestedIdentityDenied);
        }
        let age = crate::postgresql::ownership::Elapsed::now();
        if let Some((identity, evidence)) =
            request_snapshot::attested::lookup_username(self, namespace, username, false)
                .transpose()?
        {
            return Ok((
                identity,
                Some(AttestedSnapshotAdmission {
                    view_generation: evidence.view_generation,
                    read_at: evidence.read_at,
                    membership_until: evidence.membership_until,
                    expires: evidence.expires,
                    username_policy: evidence.username_policy,
                    age,
                }),
            ));
        }
        let resolved = self.resolve_username_identity(namespace, username).await?;
        Ok((AttestedRequestIdentity::from_resolved(resolved), None))
    }

    /// Request-path forwarded fingerprint admission (identity tokens and
    /// Broker-tools application keys). Uses the published request snapshot
    /// when clean and eligible, falling back to a live snapshot read.
    pub(crate) async fn resolve_identity_fingerprint_for_request(
        &self,
        fingerprint: &str,
        registration: &(dyn Fn(&str) -> Option<ApplicationRegistration> + Sync),
        access_key_types: &AccessKeyTypes,
    ) -> Result<(AttestedRequestIdentity, Option<AttestedSnapshotAdmission>), ManagedStoreError>
    {
        let age = crate::postgresql::ownership::Elapsed::now();
        if let Some((identity, evidence)) = request_snapshot::attested::lookup_fingerprint(
            self,
            fingerprint,
            registration,
            access_key_types,
            false,
        )
        .transpose()?
        {
            return Ok((
                identity,
                Some(AttestedSnapshotAdmission {
                    view_generation: evidence.view_generation,
                    read_at: evidence.read_at,
                    membership_until: evidence.membership_until,
                    expires: evidence.expires,
                    username_policy: evidence.username_policy,
                    age,
                }),
            ));
        }
        let resolved = self
            .resolve_identity_fingerprint_with_proof(fingerprint, registration, access_key_types)
            .await?;
        Ok((AttestedRequestIdentity::from_resolved(resolved), None))
    }

    /// Request-path atomic revalidation of a previously issued attested proof.
    pub(crate) async fn revalidate_attested_identity_for_request(
        &self,
        expected: &AttestedIdentityProof,
        registration: &(dyn Fn(&str) -> Option<ApplicationRegistration> + Sync),
        access_key_types: &AccessKeyTypes,
    ) -> Result<(AttestedRequestIdentity, Option<AttestedSnapshotAdmission>), ManagedStoreError>
    {
        let age = crate::postgresql::ownership::Elapsed::now();
        if let Some((identity, evidence)) = request_snapshot::attested::lookup_proof(
            self,
            expected,
            registration,
            access_key_types,
            true,
        )
        .transpose()?
        {
            return Ok((
                identity,
                Some(AttestedSnapshotAdmission {
                    view_generation: evidence.view_generation,
                    read_at: evidence.read_at,
                    membership_until: evidence.membership_until,
                    expires: evidence.expires,
                    username_policy: evidence.username_policy,
                    age,
                }),
            ));
        }
        let resolved = self
            .revalidate_attested_identity(expected, registration, access_key_types)
            .await?;
        Ok((AttestedRequestIdentity::from_resolved(resolved), None))
    }

    /// Dispatch-time proof recheck for an admitted attested identity.
    #[cfg(test)]
    pub(crate) async fn recheck_attested_identity(
        &self,
        expected: &AttestedIdentityProof,
        registration: &(dyn Fn(&str) -> Option<ApplicationRegistration> + Sync),
        access_key_types: &AccessKeyTypes,
    ) -> Result<AttestedRequestIdentity, ManagedStoreError> {
        if let Some((identity, _)) = request_snapshot::attested::lookup_proof(
            self,
            expected,
            registration,
            access_key_types,
            true,
        )
        .transpose()?
        {
            return Ok(identity);
        }
        let resolved = self
            .revalidate_attested_identity(expected, registration, access_key_types)
            .await?;
        Ok(AttestedRequestIdentity::from_resolved(resolved))
    }

    /// Operation-scoped dispatch-time recheck for an admitted snapshot attested
    /// identity. Uses an O(1) generation + dirty-set + policy + deadline check
    /// on an unchanged view, falling back across reloads to full snapshot
    /// comparison and to live PostgreSQL on any miss or dirty principal.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn recheck_admitted_attested_identity(
        &self,
        view_generation: u64,
        expected: &AttestedIdentityProof,
        admitted: &AttestedRequestIdentity,
        expires: Option<DateTime<Utc>>,
        membership_until: Option<DateTime<Utc>>,
        username_policy: Option<&Arc<AccountUsernamePolicy>>,
        registration: &(dyn Fn(&str) -> Option<ApplicationRegistration> + Sync),
        access_key_types: &AccessKeyTypes,
    ) -> Result<bool, ManagedStoreError> {
        if let Some(matched) = request_snapshot::attested::recheck_admitted(
            self,
            view_generation,
            expected,
            admitted,
            expires,
            membership_until,
            username_policy,
            registration,
            access_key_types,
        )
        .transpose()?
        {
            return Ok(matched);
        }
        let resolved = self
            .revalidate_attested_identity(expected, registration, access_key_types)
            .await?;
        Ok(AttestedRequestIdentity::from_resolved(resolved).matches_admission(admitted))
    }

    /// Proof of current registration specific to the admitted attested proof
    /// and its account/group/scope projections.
    #[cfg(test)]
    pub(crate) fn snapshot_attested_matches(
        &self,
        expected: &AttestedIdentityProof,
        admitted: &AttestedRequestIdentity,
        registration: &(dyn Fn(&str) -> Option<ApplicationRegistration> + Sync),
        access_key_types: &AccessKeyTypes,
    ) -> bool {
        request_snapshot::attested::lookup_proof(
            self,
            expected,
            registration,
            access_key_types,
            true,
        )
        .is_some_and(|result| result.is_ok_and(|(current, _)| current.matches_admission(admitted)))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn snapshot_attested_matches_admitted(
        &self,
        view_generation: u64,
        expected: &AttestedIdentityProof,
        admitted: &AttestedRequestIdentity,
        expires: Option<DateTime<Utc>>,
        membership_until: Option<DateTime<Utc>>,
        username_policy: Option<&Arc<AccountUsernamePolicy>>,
        registration: &(dyn Fn(&str) -> Option<ApplicationRegistration> + Sync),
        access_key_types: &AccessKeyTypes,
    ) -> bool {
        matches!(
            request_snapshot::attested::recheck_admitted(
                self,
                view_generation,
                expected,
                admitted,
                expires,
                membership_until,
                username_policy,
                registration,
                access_key_types,
            ),
            Some(Ok(true))
        )
    }

    /// One authoritative read snapshot for a caller-bounded cleanup batch.
    /// Unavailability/corruption is an error, never evidence that a session is stale.
    /// When every proof in the batch is clean and valid under a single unchanged
    /// request-snapshot generation, answers the entire batch in memory; if any
    /// proof is dirty, stale, unknown, ineligible, or the snapshot generation
    /// advances mid-batch, falls back atomically to one set-based live snapshot
    /// transaction for the whole batch.
    pub async fn batch_proof_current(
        &self,
        proofs: &[AttestedIdentityProof],
        registration: &(dyn Fn(&str) -> Option<ApplicationRegistration> + Sync),
        access_key_types: &AccessKeyTypes,
    ) -> Result<Vec<bool>, ManagedStoreError> {
        let (current, _) = self
            .batch_proof_current_counted(proofs, registration, access_key_types)
            .await?;
        Ok(current)
    }

    #[cfg(test)]
    pub(crate) async fn batch_proof_current_with_query_count(
        &self,
        proofs: &[AttestedIdentityProof],
        registration: &(dyn Fn(&str) -> Option<ApplicationRegistration> + Sync),
        access_key_types: &AccessKeyTypes,
    ) -> Result<(Vec<bool>, usize), ManagedStoreError> {
        self.batch_proof_current_counted(proofs, registration, access_key_types)
            .await
    }

    async fn batch_proof_current_counted(
        &self,
        proofs: &[AttestedIdentityProof],
        registration: &(dyn Fn(&str) -> Option<ApplicationRegistration> + Sync),
        access_key_types: &AccessKeyTypes,
    ) -> Result<(Vec<bool>, usize), ManagedStoreError> {
        if proofs.is_empty() {
            return Ok((Vec::new(), 0));
        }
        if let Some(all_current) = request_snapshot::attested::lookup_batch_current(
            self,
            proofs,
            registration,
            access_key_types,
        ) {
            return Ok((all_current, 0));
        }
        self.record_live_identity_revalidation();
        let policy = self.account_username_policy();
        let tx = self.begin(Class::Snapshot).await?;
        let result = resolve_batch_proofs_conn(
            self.microsoft_directory,
            &tx,
            proofs,
            &policy,
            registration,
            access_key_types,
        )
        .await;
        tx.finish(result).await
    }

    /// What a command-import request names about its caller, read in one
    /// transaction: the stored principal's kind, display name and email, the
    /// label of the agent token the call used, and the namespace and name of
    /// the trusted username binding it asserted.
    pub(crate) async fn command_caller(
        &self,
        principal_id: &str,
        token_id: Option<&str>,
        username_binding_id: Option<&str>,
    ) -> Result<CommandCallerRecord, ManagedStoreError> {
        validate_principal_id(principal_id)?;
        let tx = self.begin(Class::Snapshot).await?;
        let result = async {
            let principal = principal_by_id_without_groups(&tx, principal_id).await?;
            let token_label = if let Some(token_id) = token_id {
                let token = broker_token_by_id(&tx, token_id).await?;
                if token.principal_id != principal_id {
                    return Err(ManagedStoreError::BrokerTokenNotFound);
                }
                Some(token.name)
            } else {
                None
            };
            let username = if let Some(binding_id) = username_binding_id {
                let binding = username_binding_conn(&tx, principal_id, binding_id).await?;
                Some((binding.namespace, binding.username))
            } else {
                None
            };
            Ok(CommandCallerRecord {
                kind: principal.kind,
                display_name: principal.display_name,
                email: principal.email,
                token_label,
                username,
            })
        }
        .await;
        tx.finish(result).await
    }
}

/// The stored facts [`ManagedStore::command_caller`] reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CommandCallerRecord {
    pub kind: String,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub token_label: Option<String>,
    /// The asserted username binding's namespace and username.
    pub username: Option<(String, String)>,
}

fn validate_username_identity(namespace: &str, username: &str) -> Result<(), ManagedStoreError> {
    if !is_safe_identifier(namespace) {
        return Err(input_invalid("identity namespace is invalid"));
    }
    if !crate::is_valid_identity_username(username) {
        return Err(input_invalid("identity username is invalid"));
    }
    Ok(())
}

fn validate_expected_version(version: i64) -> Result<(), ManagedStoreError> {
    if version < 1 {
        return Err(input_invalid("expectedVersion must be positive"));
    }
    Ok(())
}

fn require_version(actual: i64, expected: i64) -> Result<(), ManagedStoreError> {
    if actual != expected {
        return Err(ManagedStoreError::IdentityVersionConflict);
    }
    Ok(())
}

async fn require_human(
    conn: &Session,
    principal: &str,
) -> Result<PrincipalRecord, ManagedStoreError> {
    let record = principal_by_id_without_groups(conn, principal).await?;
    require_interactive_principal(&record)?;
    Ok(record)
}

pub(super) async fn identity_access_conn(
    conn: &Session,
    principal: &str,
) -> Result<IdentityAccessRecord, ManagedStoreError> {
    conn.fetch_optional(
        "SELECT principal_id, incarnation, paused, version, updated_at, updated_by
         FROM principal_identity_access WHERE principal_id=$1",
        bind![principal],
        |row| {
            Ok(IdentityAccessRecord {
                principal_id: row.get(0)?,
                incarnation: row.get(1)?,
                paused: row.get(2)?,
                version: row.get(3)?,
                updated_at: row.get(4)?,
                updated_by: row.get(5)?,
            })
        },
    )
    .await
    .map_err(sql_unavailable)?
    .ok_or_else(|| ManagedStoreError::SchemaInvalid("human identity access gate is missing".into()))
}

fn binding_from_row(row: &Record) -> Decoded<UsernameBindingRecord> {
    Ok(UsernameBindingRecord {
        binding_id: row.get(0)?,
        principal_id: row.get(1)?,
        namespace: row.get(2)?,
        username: row.get(3)?,
        enabled: row.get(4)?,
        read_only: row.get(5)?,
        version: row.get(6)?,
        created_at: row.get(7)?,
        created_by: row.get(8)?,
        updated_at: row.get(9)?,
        updated_by: row.get(10)?,
    })
}

async fn username_binding_conn(
    conn: &Session,
    principal: &str,
    binding_id: &str,
) -> Result<UsernameBindingRecord, ManagedStoreError> {
    conn.fetch_optional(
        "SELECT binding_id, principal_id, namespace, username, enabled, read_only, version,
         created_at, created_by, updated_at, updated_by
         FROM principal_username_bindings WHERE binding_id=$1 AND principal_id=$2",
        bind![binding_id, principal],
        binding_from_row,
    )
    .await
    .map_err(sql_unavailable)?
    .ok_or(ManagedStoreError::IdentityBindingNotFound)
}

async fn eligible_human(
    conn: &Session,
    principal_id: &str,
) -> Result<(PrincipalRecord, IdentityAccessRecord), ManagedStoreError> {
    let principal = match principal_by_id_without_groups(conn, principal_id).await {
        Ok(principal) => principal,
        Err(ManagedStoreError::PrincipalNotFound) => {
            return Err(ManagedStoreError::AttestedIdentityDenied);
        }
        Err(error) => return Err(error),
    };
    if principal.kind != "user" {
        return Err(ManagedStoreError::AttestedIdentityDenied);
    }
    // A missing gate is corruption even for an inactive human, never an unpaused default.
    let gate = identity_access_conn(conn, principal_id).await?;
    if principal.status != "active" || gate.paused {
        return Err(ManagedStoreError::AttestedIdentityDenied);
    }
    Ok((principal, gate))
}

async fn resolve_username_conn(
    conn: &Session,
    namespace: &str,
    username: &str,
) -> Result<(PrincipalRecord, AttestedIdentityProof), ManagedStoreError> {
    let binding = conn
        .fetch_optional(
            "SELECT binding_id, principal_id, namespace, username, enabled, read_only, version,
             created_at, created_by, updated_at, updated_by
             FROM principal_username_bindings WHERE namespace=$1 AND username=$2",
            bind![namespace, username],
            binding_from_row,
        )
        .await
        .map_err(sql_unavailable)?
        .ok_or(ManagedStoreError::AttestedIdentityDenied)?;
    if !binding.enabled {
        return Err(ManagedStoreError::AttestedIdentityDenied);
    }
    let (principal, gate) = eligible_human(conn, &binding.principal_id).await?;
    let proof = AttestedIdentityProof {
        principal_id: binding.principal_id,
        gate_incarnation: gate.incarnation,
        gate_version: gate.version,
        read_only: binding.read_only,
        kind: AttestedIdentityKind::Username {
            namespace: binding.namespace,
            username: binding.username,
            binding_id: binding.binding_id,
            binding_version: binding.version,
        },
    };
    Ok((principal, proof))
}

async fn resolve_fingerprint_conn(
    directory_on: bool,
    conn: &Session,
    fingerprint: &str,
    policy: &AccountUsernamePolicy,
    registration: &(dyn Fn(&str) -> Option<ApplicationRegistration> + Sync),
    access_key_types: &AccessKeyTypes,
) -> Result<IdentityProofResolution, ManagedStoreError> {
    let row: Option<(String, i64, bool, bool)> = conn
        .fetch_optional(
            "SELECT principal_id, revision, enabled, read_only
             FROM principal_identity_tokens WHERE fingerprint=$1",
            bind![fingerprint],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .await
        .map_err(sql_unavailable)?;
    let Some((principal_id, inventory_revision, enabled, read_only)) = row else {
        return application_keys::resolve(
            directory_on,
            conn,
            fingerprint,
            policy,
            registration,
            access_key_types,
        )
        .await;
    };
    // A disabled token keeps its secret but resolves like an unknown fingerprint.
    if !enabled {
        return Err(ManagedStoreError::AttestedIdentityDenied);
    }
    let (principal, gate) = eligible_human(conn, &principal_id).await?;
    let proof = AttestedIdentityProof {
        principal_id,
        gate_incarnation: gate.incarnation,
        gate_version: gate.version,
        read_only,
        kind: AttestedIdentityKind::Fingerprint {
            fingerprint: fingerprint.to_owned(),
            inventory_revision,
        },
    };
    Ok((principal, proof, None))
}

async fn resolve_proof_conn(
    directory_on: bool,
    conn: &Session,
    proof: &AttestedIdentityProof,
    policy: &AccountUsernamePolicy,
    registration: &(dyn Fn(&str) -> Option<ApplicationRegistration> + Sync),
    access_key_types: &AccessKeyTypes,
) -> Result<IdentityProofResolution, ManagedStoreError> {
    match &proof.kind {
        AttestedIdentityKind::Username {
            namespace,
            username,
            ..
        } => resolve_username_conn(conn, namespace, username)
            .await
            .map(|(principal, proof)| (principal, proof, None)),
        AttestedIdentityKind::Fingerprint { fingerprint, .. }
        | AttestedIdentityKind::ApplicationKey { fingerprint, .. } => {
            resolve_fingerprint_conn(
                directory_on,
                conn,
                fingerprint,
                policy,
                registration,
                access_key_types,
            )
            .await
        }
    }
}

struct BatchUsernameRow {
    binding_id: String,
    principal_id: String,
    namespace: String,
    username: String,
    enabled: bool,
    read_only: bool,
    binding_version: i64,
    p_id: Option<String>,
    p_kind: Option<String>,
    p_status: Option<String>,
    gate_incarnation: Option<String>,
    gate_paused: Option<bool>,
    gate_version: Option<i64>,
}

struct BatchIdentityTokenRow {
    fingerprint: String,
    principal_id: String,
    inventory_revision: i64,
    enabled: bool,
    read_only: bool,
    p_id: Option<String>,
    p_kind: Option<String>,
    p_status: Option<String>,
    gate_incarnation: Option<String>,
    gate_paused: Option<bool>,
    gate_version: Option<i64>,
}

/// Set-based live verification of a caller-bounded batch of attested proofs
/// inside one `REPEATABLE READ READ ONLY` transaction. Keeps PostgreSQL round
/// trips constant (1 for username-only batches, 1–2 for identity-token-only
/// batches, at most 5 for mixed username + identity-token + application-key
/// batches) so a single stale or dirty proof in a 64-session cleanup batch
/// cannot exhaust the transaction deadline under WAN RTT.
async fn resolve_batch_proofs_conn(
    directory_on: bool,
    conn: &Session,
    proofs: &[AttestedIdentityProof],
    policy: &AccountUsernamePolicy,
    registration: &(dyn Fn(&str) -> Option<ApplicationRegistration> + Sync),
    access_key_types: &AccessKeyTypes,
) -> Result<(Vec<bool>, usize), ManagedStoreError> {
    let mut username_seen = HashSet::new();
    let mut namespaces = Vec::new();
    let mut usernames = Vec::new();
    let mut fp_seen = HashSet::new();
    let mut fingerprints = Vec::new();

    for expected in proofs {
        match &expected.kind {
            AttestedIdentityKind::Username {
                namespace,
                username,
                ..
            } => {
                if username_seen.insert((namespace.as_str(), username.as_str())) {
                    namespaces.push(namespace.clone());
                    usernames.push(username.clone());
                }
            }
            AttestedIdentityKind::Fingerprint { fingerprint, .. }
            | AttestedIdentityKind::ApplicationKey { fingerprint, .. } => {
                if fp_seen.insert(fingerprint.as_str()) {
                    fingerprints.push(fingerprint.clone());
                }
            }
        }
    }

    let mut queries = 0usize;
    let mut username_proofs: HashMap<(String, String), AttestedIdentityProof> = HashMap::new();
    if !namespaces.is_empty() {
        let rows = collect_rows(
            conn.fetch(
                "SELECT b.binding_id, b.principal_id, b.namespace, b.username, b.enabled,
                        b.read_only, b.version,
                        p.principal_id, p.kind, p.status,
                        g.incarnation, g.paused, g.version
                   FROM unnest($1::text[], $2::text[]) AS req(namespace, username)
                   JOIN main.principal_username_bindings b
                     ON b.namespace = req.namespace AND b.username = req.username
                   LEFT JOIN main.principals p ON p.principal_id = b.principal_id
                   LEFT JOIN main.principal_identity_access g ON g.principal_id = b.principal_id",
                bind![namespaces, usernames],
                |row| {
                    Ok(BatchUsernameRow {
                        binding_id: row.get(0)?,
                        principal_id: row.get(1)?,
                        namespace: row.get(2)?,
                        username: row.get(3)?,
                        enabled: row.get(4)?,
                        read_only: row.get(5)?,
                        binding_version: row.get(6)?,
                        p_id: row.get(7)?,
                        p_kind: row.get(8)?,
                        p_status: row.get(9)?,
                        gate_incarnation: row.get(10)?,
                        gate_paused: row.get(11)?,
                        gate_version: row.get(12)?,
                    })
                },
            )
            .await
            .map_err(sql_unavailable)?,
        )?;
        queries += 1;
        for row in rows {
            if !row.enabled {
                continue;
            }
            if row.p_id.is_none() || row.p_kind.as_deref() != Some("user") {
                continue;
            }
            let Some(incarnation) = row.gate_incarnation else {
                return Err(ManagedStoreError::SchemaInvalid(
                    "human identity access gate is missing".into(),
                ));
            };
            let (Some(paused), Some(gate_version)) = (row.gate_paused, row.gate_version) else {
                return Err(ManagedStoreError::StorageFailure);
            };
            if row.p_status.as_deref() != Some("active") || paused {
                continue;
            }
            let proof = AttestedIdentityProof::username(
                row.principal_id,
                incarnation,
                gate_version,
                row.read_only,
                row.namespace.clone(),
                row.username.clone(),
                row.binding_id,
                row.binding_version,
            );
            username_proofs.insert((row.namespace, row.username), proof);
        }
    }

    let mut fingerprint_proofs: HashMap<String, AttestedIdentityProof> = HashMap::new();
    if !fingerprints.is_empty() {
        let rows = collect_rows(
            conn.fetch(
                "SELECT t.fingerprint, t.principal_id, t.revision, t.enabled, t.read_only,
                        p.principal_id, p.kind, p.status,
                        g.incarnation, g.paused, g.version
                   FROM main.principal_identity_tokens t
                   LEFT JOIN main.principals p ON p.principal_id = t.principal_id
                   LEFT JOIN main.principal_identity_access g ON g.principal_id = t.principal_id
                  WHERE t.fingerprint = ANY($1::text[])",
                bind![fingerprints],
                |row| {
                    Ok(BatchIdentityTokenRow {
                        fingerprint: row.get(0)?,
                        principal_id: row.get(1)?,
                        inventory_revision: row.get(2)?,
                        enabled: row.get(3)?,
                        read_only: row.get(4)?,
                        p_id: row.get(5)?,
                        p_kind: row.get(6)?,
                        p_status: row.get(7)?,
                        gate_incarnation: row.get(8)?,
                        gate_paused: row.get(9)?,
                        gate_version: row.get(10)?,
                    })
                },
            )
            .await
            .map_err(sql_unavailable)?,
        )?;
        queries += 1;
        let mut shadowed = HashSet::with_capacity(rows.len());
        for row in rows {
            // Any identity-token row (even disabled) shadows application keys.
            shadowed.insert(row.fingerprint.clone());
            if !row.enabled {
                continue;
            }
            if row.p_id.is_none() || row.p_kind.as_deref() != Some("user") {
                continue;
            }
            let Some(incarnation) = row.gate_incarnation else {
                return Err(ManagedStoreError::SchemaInvalid(
                    "human identity access gate is missing".into(),
                ));
            };
            let (Some(paused), Some(gate_version)) = (row.gate_paused, row.gate_version) else {
                return Err(ManagedStoreError::StorageFailure);
            };
            if row.p_status.as_deref() != Some("active") || paused {
                continue;
            }
            let proof = AttestedIdentityProof::fingerprint(
                row.principal_id,
                incarnation,
                gate_version,
                row.read_only,
                row.fingerprint.clone(),
                row.inventory_revision,
            );
            fingerprint_proofs.insert(row.fingerprint, proof);
        }

        let unshadowed = fingerprints
            .into_iter()
            .filter(|fp| !shadowed.contains(fp))
            .collect::<Vec<_>>();
        if !unshadowed.is_empty() {
            let (app_proofs, app_queries) = access_keys::resolve_application_key_proofs_batch(
                directory_on,
                conn,
                &unshadowed,
                policy,
                registration,
                access_key_types,
            )
            .await?;
            queries += app_queries;
            fingerprint_proofs.extend(app_proofs);
        }
    }

    let mut current = Vec::with_capacity(proofs.len());
    for expected in proofs {
        let matched = match &expected.kind {
            AttestedIdentityKind::Username {
                namespace,
                username,
                ..
            } => username_proofs
                .get(&(namespace.clone(), username.clone()))
                .is_some_and(|actual| actual == expected),
            AttestedIdentityKind::Fingerprint { fingerprint, .. }
            | AttestedIdentityKind::ApplicationKey { fingerprint, .. } => fingerprint_proofs
                .get(fingerprint)
                .is_some_and(|actual| actual == expected),
        };
        current.push(matched);
    }
    Ok((current, queries))
}

async fn with_membership(
    directory_on: bool,
    conn: &Session,
    mut principal: PrincipalRecord,
    proof: AttestedIdentityProof,
    application_key_scopes: Option<Value>,
) -> Result<ResolvedAttestedIdentity, ManagedStoreError> {
    let membership = effective_membership_at_conn(
        directory_on,
        conn,
        &principal.principal_id,
        &normalized_now_string(),
    )
    .await?;
    principal.groups = membership.groups;
    let membership_renewal =
        oidc_membership_renewal::renewal_hint(conn, &principal.principal_id).await?;
    Ok(ResolvedAttestedIdentity {
        principal,
        policy_groups: membership.policy_groups,
        proof,
        membership_renewal,
        application_key_scopes,
    })
}

/// The identity-token row invariant of `029_identity_access_path_controls`:
/// exactly one row for every human (rows for non-humans fail
/// [`check_integrity`]). It applies only from that version, so the historical
/// validators, which run before its backfill, keep using [`check_integrity`]
/// alone.
pub(super) async fn check_identity_token_rows(conn: &Session) -> Result<(), ManagedStoreError> {
    let missing: bool = conn
        .fetch_one(
            "SELECT EXISTS(SELECT 1 FROM principals p LEFT JOIN principal_identity_tokens t
               ON t.principal_id=p.principal_id WHERE p.kind='user' AND t.principal_id IS NULL)",
            bind![],
            |row| row.get(0),
        )
        .await
        .map_err(sql_unavailable)?;
    if missing {
        return Err(identity_tokens::missing_row());
    }
    Ok(())
}

pub(super) async fn check_integrity(conn: &Session) -> Result<(), ManagedStoreError> {
    let invalid: bool = conn
        .fetch_one(
            "SELECT EXISTS(SELECT 1 FROM principals p LEFT JOIN principal_identity_access a
           ON a.principal_id=p.principal_id WHERE p.kind='user' AND a.principal_id IS NULL)
         OR EXISTS(SELECT 1 FROM principal_identity_access a JOIN principals p
           ON p.principal_id=a.principal_id WHERE p.kind<>'user')
         OR EXISTS(SELECT 1 FROM principal_username_bindings b JOIN principals p
           ON p.principal_id=b.principal_id WHERE p.kind<>'user')
         OR EXISTS(SELECT 1 FROM principal_identity_tokens t JOIN principals p
           ON p.principal_id=t.principal_id WHERE p.kind<>'user')",
            bind![],
            |row| row.get(0),
        )
        .await
        .map_err(sql_unavailable)?;
    if invalid {
        return Err(ManagedStoreError::SchemaInvalid(
            "attested identity records require complete human gate coverage".into(),
        ));
    }
    let statement = "SELECT namespace, username FROM principal_username_bindings";
    let rows = conn
        .fetch(statement, bind![], |row| {
            Ok((row.get::<String>(0)?, row.get::<String>(1)?))
        })
        .await
        .map_err(sql_unavailable)?;
    for row in rows {
        let (namespace, username) = row.map_err(sql_unavailable)?;
        if !is_safe_identifier(&namespace) || !crate::is_valid_identity_username(&username) {
            return Err(ManagedStoreError::SchemaInvalid(
                "username binding identity is invalid".into(),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proof(read_only: bool, kind: AttestedIdentityKind) -> AttestedIdentityProof {
        AttestedIdentityProof {
            principal_id: "alice".into(),
            gate_incarnation: "incarnation".into(),
            gate_version: 1,
            read_only,
            kind,
        }
    }

    #[test]
    fn read_only_takes_part_in_proof_equality_and_session_binding() {
        for kind in [
            AttestedIdentityKind::Username {
                namespace: "linux".into(),
                username: "alice".into(),
                binding_id: Uuid::new_v4().to_string(),
                binding_version: 1,
            },
            AttestedIdentityKind::Fingerprint {
                fingerprint: "sha256:00".into(),
                inventory_revision: 1,
            },
        ] {
            let full = proof(false, kind.clone());
            let read_only = proof(true, kind);
            assert!(!full.read_only() && read_only.read_only());
            assert_ne!(full, read_only);
            assert_ne!(full.session_binding(), read_only.session_binding());
            assert!(
                read_only
                    .session_binding()
                    .starts_with(b"agent-access/attested-identity/v2")
            );
        }
    }
}

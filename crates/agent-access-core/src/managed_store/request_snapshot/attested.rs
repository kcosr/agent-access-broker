//! Attested identities: forwarded identity tokens, forwarded Broker-tools
//! application keys, and trusted username bindings. Never loads encrypted
//! identity-token material or raw key hashes into the shared snapshot.

use super::{Budget, Records, identity};
use crate::{
    AccessKeyTypes, AccountUsernamePolicy, ApplicationAccessTerms, ApplicationRegistration,
    PrincipalKind,
    managed_store::{
        ACCESS_KEY_RESOLUTION_MAX_GROUPS, AccountUsernameHolderKind, AccountUsernameState,
        AttestedIdentityProof, AttestedProofLookup, AttestedRequestIdentity,
        AttestedSnapshotEvidence, ManagedStore, ManagedStoreError, PrincipalAccessKeyTypes, Record,
        access_keys, account_usernames, constant_time_eq, is_safe_identifier,
    },
};
use chrono::{DateTime, Utc};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

#[derive(Clone)]
struct IdentityGate {
    incarnation: String,
    paused: bool,
    version: i64,
}

#[derive(Clone)]
struct IdentityTokenEntry {
    principal_id: String,
    revision: i64,
    enabled: bool,
    read_only: bool,
}

#[derive(Clone)]
struct UsernameBindingEntry {
    binding_id: String,
    principal_id: String,
    namespace: String,
    username: String,
    read_only: bool,
    version: i64,
}

#[derive(Clone)]
struct ApplicationKeyEntry {
    key_id: String,
    principal_id: String,
    username_incarnation: String,
    created_at: DateTime<Utc>,
    expires_at: Option<DateTime<Utc>>,
    access_id: String,
    application_id: String,
    access_read_only: bool,
    access_version: i64,
}

struct AccountUsernameEntry {
    account_username: String,
    holder_kind: AccountUsernameHolderKind,
    incarnation: String,
    confirmed: bool,
}

pub(super) struct AttestedIdentities {
    gates: HashMap<String, IdentityGate>,
    /// All non-null identity-token fingerprints, including disabled rows and
    /// inactive principals, so a disabled identity token can never fall through
    /// to an application key. Contains zero encrypted secret material.
    identity_tokens: HashMap<String, IdentityTokenEntry>,
    /// Enabled username bindings of active human users, keyed by namespace -> username.
    username_bindings: HashMap<String, HashMap<String, UsernameBindingEntry>>,
    /// Unrevoked, non-expired Broker-tools application keys with enabled access
    /// and a live confidential grant, keyed by `broker_tools_fingerprint`.
    application_keys: HashMap<String, ApplicationKeyEntry>,
    /// Populated only when at least one Broker-tools application key is active.
    account_usernames: HashMap<String, AccountUsernameEntry>,
    principal_access_key_types: HashMap<String, PrincipalAccessKeyTypes>,
    group_access_key_types: HashMap<String, Vec<String>>,
}

fn invalid() -> ManagedStoreError {
    ManagedStoreError::SchemaInvalid("invalid request snapshot attested identity".into())
}

fn parse_stored_time(raw: &str) -> Result<DateTime<Utc>, ManagedStoreError> {
    DateTime::parse_from_rfc3339(raw)
        .map(|time| time.with_timezone(&Utc))
        .map_err(|_| invalid())
}

pub(super) fn gates_sql() -> String {
    format!(
        "SELECT g.principal_id, g.incarnation, g.paused, g.version
           FROM main.principal_identity_access g
           JOIN main.principals p ON p.principal_id = g.principal_id
          WHERE {} AND p.kind = 'user'",
        identity::ACTIVE
    )
}

pub(super) const IDENTITY_TOKENS_SQL: &str =
    "SELECT t.fingerprint, t.principal_id, t.revision, t.enabled, t.read_only
       FROM main.principal_identity_tokens t
      WHERE t.fingerprint IS NOT NULL";

pub(super) fn username_bindings_sql() -> String {
    format!(
        "SELECT b.binding_id, b.principal_id, b.namespace, b.username, b.read_only, b.version
           FROM main.principal_username_bindings b
           JOIN main.principals p ON p.principal_id = b.principal_id
          WHERE {} AND p.kind = 'user' AND b.enabled = 1",
        identity::ACTIVE
    )
}

pub(super) fn application_keys_sql() -> String {
    format!(
        "SELECT k.broker_tools_fingerprint, k.key_id, k.principal_id, k.username_incarnation,
                k.created_at, k.expires_at,
                a.access_id, a.application_id, a.read_only, a.version
           FROM main.access_keys k
           JOIN main.principals p ON p.principal_id = k.principal_id
           JOIN main.application_access a
             ON a.access_id = k.application_access_id AND a.principal_id = k.principal_id
           JOIN main.application_grants g
             ON g.grant_id = k.application_grant_id AND g.access_id = a.access_id
          WHERE {} AND p.kind = 'user'
            AND k.origin = 'application' AND k.broker_tools_fingerprint IS NOT NULL
            AND k.revoked_at IS NULL
            AND a.enabled = 1
            AND g.rotates = 0 AND g.client_id IS NULL
            AND (k.expires_at IS NULL OR k.expires_at >=
                 to_char((CURRENT_TIMESTAMP AT TIME ZONE 'UTC') - interval '1 day', 'YYYY-MM-DD'))",
        identity::ACTIVE
    )
}

pub(super) fn account_usernames_sql() -> String {
    format!(
        "SELECT u.principal_id, u.account_username, u.holder_kind, u.incarnation,
                u.confirmed_at IS NOT NULL
           FROM main.account_usernames u
           JOIN main.principals p ON p.principal_id = u.principal_id
          WHERE {} AND p.kind = 'user'",
        identity::ACTIVE
    )
}

pub(super) fn principal_access_key_types_sql() -> String {
    format!(
        "SELECT t.principal_id, t.access_key_type, t.decision
           FROM main.principal_access_key_types t
           JOIN main.principals p ON p.principal_id = t.principal_id
          WHERE {} AND p.kind = 'user'",
        identity::ACTIVE
    )
}

pub(super) const GROUP_ACCESS_KEY_TYPES_SQL: &str = "SELECT gkt.group_id, gkt.access_key_type
       FROM main.group_access_key_types gkt
       JOIN main.groups g ON g.group_id = gkt.group_id
      WHERE g.status = 'active'";

#[derive(Default)]
pub(super) struct Builder {
    gates: HashMap<String, IdentityGate>,
    identity_tokens: HashMap<String, IdentityTokenEntry>,
    username_bindings: HashMap<String, HashMap<String, UsernameBindingEntry>>,
    application_keys: HashMap<String, ApplicationKeyEntry>,
    account_usernames: HashMap<String, AccountUsernameEntry>,
    raw_principal_types: HashMap<String, (Vec<String>, Vec<String>)>,
    group_access_key_types: HashMap<String, Vec<String>>,
}

impl Builder {
    pub(super) fn has_application_keys(&self) -> bool {
        !self.application_keys.is_empty()
    }

    pub(super) fn push_gate(
        &mut self,
        row: tokio_postgres::Row,
        budget: &mut Budget,
    ) -> Result<(), ManagedStoreError> {
        budget.charge(&row)?;
        let row = Record(row);
        let principal_id: String = row.get(0)?;
        let gate = IdentityGate {
            incarnation: row.get(1)?,
            paused: row.get(2)?,
            version: row.get(3)?,
        };
        if self.gates.insert(principal_id, gate).is_some() {
            return Err(invalid());
        }
        Ok(())
    }

    pub(super) fn push_identity_token(
        &mut self,
        row: tokio_postgres::Row,
        budget: &mut Budget,
    ) -> Result<(), ManagedStoreError> {
        budget.charge(&row)?;
        let row = Record(row);
        let fingerprint: String = row.get(0)?;
        let entry = IdentityTokenEntry {
            principal_id: row.get(1)?,
            revision: row.get(2)?,
            enabled: row.get(3)?,
            read_only: row.get(4)?,
        };
        if self.identity_tokens.insert(fingerprint, entry).is_some() {
            return Err(invalid());
        }
        Ok(())
    }

    pub(super) fn push_username_binding(
        &mut self,
        row: tokio_postgres::Row,
        budget: &mut Budget,
    ) -> Result<(), ManagedStoreError> {
        budget.charge(&row)?;
        let row = Record(row);
        let binding_id: String = row.get(0)?;
        let principal_id: String = row.get(1)?;
        let namespace: String = row.get(2)?;
        let username: String = row.get(3)?;
        if !is_safe_identifier(&namespace) || !crate::is_valid_identity_username(&username) {
            return Err(invalid());
        }
        let entry = UsernameBindingEntry {
            binding_id,
            principal_id,
            namespace: namespace.clone(),
            username: username.clone(),
            read_only: row.get(4)?,
            version: row.get(5)?,
        };
        if self
            .username_bindings
            .entry(namespace)
            .or_default()
            .insert(username, entry)
            .is_some()
        {
            return Err(invalid());
        }
        Ok(())
    }

    pub(super) fn push_application_key(
        &mut self,
        row: tokio_postgres::Row,
        as_of: DateTime<Utc>,
        budget: &mut Budget,
    ) -> Result<(), ManagedStoreError> {
        budget.charge(&row)?;
        let row = Record(row);
        let created_raw: String = row.get(4)?;
        let created_at = parse_stored_time(&created_raw)?;
        let expires_raw: Option<String> = row.get(5)?;
        let expires_at = expires_raw.as_deref().map(parse_stored_time).transpose()?;
        if expires_at.is_some_and(|expires| expires <= as_of) {
            return Ok(());
        }
        let fingerprint: String = row.get(0)?;
        let entry = ApplicationKeyEntry {
            key_id: row.get(1)?,
            principal_id: row.get(2)?,
            username_incarnation: row.get(3)?,
            created_at,
            expires_at,
            access_id: row.get(6)?,
            application_id: row.get(7)?,
            access_read_only: row.get(8)?,
            access_version: row.get(9)?,
        };
        if self.application_keys.insert(fingerprint, entry).is_some() {
            return Err(invalid());
        }
        Ok(())
    }

    pub(super) fn push_account_username(
        &mut self,
        row: tokio_postgres::Row,
        budget: &mut Budget,
    ) -> Result<(), ManagedStoreError> {
        budget.charge(&row)?;
        let row = Record(row);
        let principal_id: String = row.get(0)?;
        let holder_kind_raw: String = row.get(2)?;
        let holder_kind =
            AccountUsernameHolderKind::from_stored(&holder_kind_raw).ok_or_else(invalid)?;
        let entry = AccountUsernameEntry {
            account_username: row.get(1)?,
            holder_kind,
            incarnation: row.get(3)?,
            confirmed: row.get(4)?,
        };
        if self.account_usernames.insert(principal_id, entry).is_some() {
            return Err(invalid());
        }
        Ok(())
    }

    pub(super) fn push_principal_access_key_type(
        &mut self,
        row: tokio_postgres::Row,
        budget: &mut Budget,
    ) -> Result<(), ManagedStoreError> {
        budget.charge(&row)?;
        let row = Record(row);
        let principal_id: String = row.get(0)?;
        let access_key_type: String = row.get(1)?;
        let decision: String = row.get(2)?;
        let entry = self.raw_principal_types.entry(principal_id).or_default();
        match decision.as_str() {
            "allow" => entry.0.push(access_key_type),
            "deny" => entry.1.push(access_key_type),
            _ => return Err(invalid()),
        }
        Ok(())
    }

    pub(super) fn push_group_access_key_type(
        &mut self,
        row: tokio_postgres::Row,
        budget: &mut Budget,
    ) -> Result<(), ManagedStoreError> {
        budget.charge(&row)?;
        let row = Record(row);
        let group_id: String = row.get(0)?;
        let access_key_type: String = row.get(1)?;
        self.group_access_key_types
            .entry(group_id)
            .or_default()
            .push(access_key_type);
        Ok(())
    }

    pub(super) fn finish(self) -> Result<AttestedIdentities, ManagedStoreError> {
        let mut principal_access_key_types = HashMap::with_capacity(self.raw_principal_types.len());
        for (principal_id, (allow, deny)) in self.raw_principal_types {
            let setting = PrincipalAccessKeyTypes::new(allow, deny).map_err(|_| invalid())?;
            principal_access_key_types.insert(principal_id, setting);
        }
        Ok(AttestedIdentities {
            gates: self.gates,
            identity_tokens: self.identity_tokens,
            username_bindings: self.username_bindings,
            application_keys: self.application_keys,
            account_usernames: self.account_usernames,
            principal_access_key_types,
            group_access_key_types: self.group_access_key_types,
        })
    }
}

fn eligible_human<'a>(
    view: &'a super::View,
    principal_id: &str,
    metrics: &super::metrics::Metrics,
) -> Option<(&'a Arc<identity::Principal>, &'a IdentityGate)> {
    if view.dirty_principals.contains(principal_id) {
        metrics.fallback_dirty_principal();
        return None;
    }
    let Some(principal) = view.identities.principal(principal_id) else {
        metrics.fallback_not_eligible();
        return None;
    };
    if principal.kind() != PrincipalKind::User || principal.live_membership() {
        metrics.fallback_not_eligible();
        return None;
    }
    // Missing gate fails closed to live (where eligible_human returns SchemaInvalid).
    let Some(gate) = view.attested.gates.get(principal_id) else {
        metrics.fallback_not_eligible();
        return None;
    };
    if gate.paused {
        metrics.fallback_not_eligible();
        return None;
    }
    Some((principal, gate))
}

fn finish_fence(
    store: &ManagedStore,
    generation: u64,
    started: DateTime<Utc>,
    principal_id: &str,
    application_key_id: Option<&str>,
) -> Option<DateTime<Utc>> {
    let metrics = &store.binding.requests.metrics;
    store.with_request_view(|view| {
        if view.generation != generation {
            metrics.fallback_view_changed();
            return None;
        }
        if view.dirty_principals.contains(principal_id) {
            metrics.fallback_dirty_principal();
            return None;
        }
        if application_key_id.is_some_and(|key_id| view.dirty_application_keys.contains(key_id)) {
            metrics.fallback_dirty_token();
            return None;
        }
        Some(view.now().max(started))
    })?
}

fn record_hit(store: &ManagedStore, is_recheck: bool) {
    let metrics = &store.binding.requests.metrics;
    if is_recheck {
        metrics.identity_recheck_hit();
    } else {
        metrics.identity_hit();
    }
}

struct UsernameMatch {
    generation: u64,
    started: DateTime<Utc>,
    principal: Arc<identity::Principal>,
    binding: UsernameBindingEntry,
    gate: IdentityGate,
}

fn select_username(
    view: &super::View,
    namespace: &str,
    username: &str,
    metrics: &super::metrics::Metrics,
) -> Option<UsernameMatch> {
    let Some(binding) = view
        .attested
        .username_bindings
        .get(namespace)
        .and_then(|names| names.get(username))
    else {
        metrics.fallback_unknown_hash();
        return None;
    };
    let (principal, gate) = eligible_human(view, &binding.principal_id, metrics)?;
    Some(UsernameMatch {
        generation: view.generation,
        started: view.now(),
        principal: principal.clone(),
        binding: binding.clone(),
        gate: gate.clone(),
    })
}

fn finish_username(
    store: &ManagedStore,
    matched: UsernameMatch,
    is_recheck: bool,
) -> Option<Result<(AttestedRequestIdentity, AttestedSnapshotEvidence), ManagedStoreError>> {
    let UsernameMatch {
        generation,
        started,
        principal,
        binding,
        gate,
    } = matched;
    let (mut groups, mut policy_groups, mut membership_until) =
        principal.groups_at(started, store.microsoft_directory);
    let now = finish_fence(store, generation, started, principal.id(), None)?;
    record_hit(store, is_recheck);
    if membership_until.is_some_and(|until| until <= now) {
        (groups, policy_groups, membership_until) =
            principal.groups_at(now, store.microsoft_directory);
    }
    let proof = AttestedIdentityProof::username(
        binding.principal_id,
        gate.incarnation,
        gate.version,
        binding.read_only,
        binding.namespace,
        binding.username,
        binding.binding_id,
        binding.version,
    );
    let identity = AttestedRequestIdentity {
        principal_id: principal.id().to_owned(),
        principal_kind: Some(principal.kind()),
        external_subject: principal.external_subject().map(str::to_owned),
        groups,
        policy_groups,
        proof,
        membership_renewal: principal.renewal().cloned(),
        application_key_scopes: None,
    };
    Some(Ok((
        identity,
        AttestedSnapshotEvidence {
            view_generation: generation,
            read_at: now,
            membership_until,
            expires: None,
            username_policy: None,
        },
    )))
}

pub(in crate::managed_store) fn lookup_username(
    store: &ManagedStore,
    namespace: &str,
    username: &str,
    is_recheck: bool,
) -> Option<Result<(AttestedRequestIdentity, AttestedSnapshotEvidence), ManagedStoreError>> {
    let metrics = &store.binding.requests.metrics;
    let matched =
        store.with_request_view(|view| select_username(view, namespace, username, metrics))??;
    finish_username(store, matched, is_recheck)
}

enum FingerprintMatch {
    IdentityToken {
        generation: u64,
        started: DateTime<Utc>,
        principal: Arc<identity::Principal>,
        gate: IdentityGate,
        revision: i64,
        read_only: bool,
    },
    ApplicationKey {
        generation: u64,
        started: DateTime<Utc>,
        records: Arc<Records>,
        principal: Arc<identity::Principal>,
        gate: IdentityGate,
        key: ApplicationKeyEntry,
    },
}

fn select_fingerprint(
    view: &super::View,
    fingerprint: &str,
    metrics: &super::metrics::Metrics,
) -> Option<FingerprintMatch> {
    if let Some((stored, entry)) = view.attested.identity_tokens.get_key_value(fingerprint) {
        if !constant_time_eq(stored.as_bytes(), fingerprint.as_bytes()) {
            metrics.fallback_unknown_hash();
            return None;
        }
        if view.dirty_principals.contains(&entry.principal_id) {
            metrics.fallback_dirty_principal();
            return None;
        }
        // A disabled identity token keeps its secret and MUST NEVER fall
        // through to application keys; let live resolution deny it cleanly.
        if !entry.enabled {
            metrics.fallback_not_eligible();
            return None;
        }
        let (principal, gate) = eligible_human(view, &entry.principal_id, metrics)?;
        return Some(FingerprintMatch::IdentityToken {
            generation: view.generation,
            started: view.now(),
            principal: principal.clone(),
            gate: gate.clone(),
            revision: entry.revision,
            read_only: entry.read_only,
        });
    }
    let Some((stored, key)) = view.attested.application_keys.get_key_value(fingerprint) else {
        metrics.fallback_unknown_hash();
        return None;
    };
    if !constant_time_eq(stored.as_bytes(), fingerprint.as_bytes()) {
        metrics.fallback_unknown_hash();
        return None;
    }
    if view.dirty_application_keys.contains(&key.key_id) {
        metrics.fallback_dirty_token();
        return None;
    }
    let (principal, gate) = eligible_human(view, &key.principal_id, metrics)?;
    Some(FingerprintMatch::ApplicationKey {
        generation: view.generation,
        started: view.now(),
        records: view.records.clone(),
        principal: principal.clone(),
        gate: gate.clone(),
        key: key.clone(),
    })
}

struct EvaluatedApplicationKey {
    terms: ApplicationAccessTerms,
    eligible_deadlines: Vec<Option<DateTime<Utc>>>,
}

fn evaluate_application_key_standing(
    directory_on: bool,
    records: &Records,
    principal: &identity::Principal,
    key: &ApplicationKeyEntry,
    policy: &AccountUsernamePolicy,
    registration: &(dyn Fn(&str) -> Option<ApplicationRegistration> + Sync),
    access_key_types: &AccessKeyTypes,
) -> Option<EvaluatedApplicationKey> {
    let terms = access_keys::confidential_application_terms(registration, &key.application_id)?;
    let name = records.attested.account_usernames.get(principal.id())?;
    if account_usernames::state_of(
        policy,
        name.holder_kind,
        &name.account_username,
        name.confirmed,
    ) != AccountUsernameState::Usable
        || name.incarnation != key.username_incarnation
    {
        return None;
    }
    let key_groups = principal.key_groups(directory_on);
    if key_groups.len() > ACCESS_KEY_RESOLUTION_MAX_GROUPS {
        return None;
    }
    let mut inherited = HashSet::new();
    for group in &key_groups {
        if let Some(types) = records.attested.group_access_key_types.get(*group) {
            for id in types {
                inherited.insert(id.as_str());
            }
        }
    }
    let setting = records
        .attested
        .principal_access_key_types
        .get(principal.id());
    let eligible_deadlines: Vec<Option<DateTime<Utc>>> = access_keys::evaluate_carried_types(
        access_key_types,
        &terms.access_key_types,
        key.created_at,
        key.expires_at,
        setting,
        |id| inherited.contains(id),
    )
    .into_iter()
    .filter(|carried| carried.eligible)
    .map(|carried| carried.valid_until)
    .collect();
    if eligible_deadlines.is_empty() {
        return None;
    }
    Some(EvaluatedApplicationKey {
        terms,
        eligible_deadlines,
    })
}

fn finish_fingerprint(
    store: &ManagedStore,
    fingerprint: &str,
    matched: FingerprintMatch,
    registration: &(dyn Fn(&str) -> Option<ApplicationRegistration> + Sync),
    access_key_types: &AccessKeyTypes,
    is_recheck: bool,
) -> Option<Result<(AttestedRequestIdentity, AttestedSnapshotEvidence), ManagedStoreError>> {
    let metrics = &store.binding.requests.metrics;
    match matched {
        FingerprintMatch::IdentityToken {
            generation,
            started,
            principal,
            gate,
            revision,
            read_only,
        } => {
            let (mut groups, mut policy_groups, mut membership_until) =
                principal.groups_at(started, store.microsoft_directory);
            let now = finish_fence(store, generation, started, principal.id(), None)?;
            record_hit(store, is_recheck);
            if membership_until.is_some_and(|until| until <= now) {
                (groups, policy_groups, membership_until) =
                    principal.groups_at(now, store.microsoft_directory);
            }
            let proof = AttestedIdentityProof::fingerprint(
                principal.id().to_owned(),
                gate.incarnation,
                gate.version,
                read_only,
                fingerprint.to_owned(),
                revision,
            );
            let identity = AttestedRequestIdentity {
                principal_id: principal.id().to_owned(),
                principal_kind: Some(principal.kind()),
                external_subject: principal.external_subject().map(str::to_owned),
                groups,
                policy_groups,
                proof,
                membership_renewal: principal.renewal().cloned(),
                application_key_scopes: None,
            };
            Some(Ok((
                identity,
                AttestedSnapshotEvidence {
                    view_generation: generation,
                    read_at: now,
                    membership_until,
                    expires: None,
                    username_policy: None,
                },
            )))
        }
        FingerprintMatch::ApplicationKey {
            generation,
            started,
            records,
            principal,
            gate,
            key,
        } => {
            let policy = store.account_username_policy();
            let Some(evaluated) = evaluate_application_key_standing(
                store.microsoft_directory,
                &records,
                &principal,
                &key,
                &policy,
                registration,
                access_key_types,
            ) else {
                metrics.fallback_not_eligible();
                return None;
            };
            let (mut groups, mut policy_groups, mut membership_until) =
                principal.groups_at(started, store.microsoft_directory);
            let now = finish_fence(
                store,
                generation,
                started,
                principal.id(),
                Some(&key.key_id),
            )?;
            record_hit(store, is_recheck);
            // Positive, still-clean record: enforce monotonic expiry without
            // falling back to a wall-clock-only live query.
            let Some(effective_expires) = access_keys::resolve_effective_expires(
                key.expires_at,
                &evaluated.eligible_deadlines,
                now,
            ) else {
                return Some(Err(ManagedStoreError::AttestedIdentityDenied));
            };
            if membership_until.is_some_and(|until| until <= now) {
                (groups, policy_groups, membership_until) =
                    principal.groups_at(now, store.microsoft_directory);
            }
            let (scopes, proof) = access_keys::build_application_key_proof(
                &evaluated.terms,
                principal.id().to_owned(),
                gate.incarnation,
                gate.version,
                fingerprint.to_owned(),
                key.key_id,
                key.access_id,
                key.access_read_only,
                key.access_version,
            );
            let identity = AttestedRequestIdentity {
                principal_id: principal.id().to_owned(),
                principal_kind: Some(principal.kind()),
                external_subject: principal.external_subject().map(str::to_owned),
                groups,
                policy_groups,
                proof,
                membership_renewal: principal.renewal().cloned(),
                application_key_scopes: Some(scopes),
            };
            Some(Ok((
                identity,
                AttestedSnapshotEvidence {
                    view_generation: generation,
                    read_at: now,
                    membership_until,
                    expires: effective_expires,
                    username_policy: Some(policy),
                },
            )))
        }
    }
}

pub(in crate::managed_store) fn lookup_fingerprint(
    store: &ManagedStore,
    fingerprint: &str,
    registration: &(dyn Fn(&str) -> Option<ApplicationRegistration> + Sync),
    access_key_types: &AccessKeyTypes,
    is_recheck: bool,
) -> Option<Result<(AttestedRequestIdentity, AttestedSnapshotEvidence), ManagedStoreError>> {
    let metrics = &store.binding.requests.metrics;
    let matched =
        store.with_request_view(|view| select_fingerprint(view, fingerprint, metrics))??;
    finish_fingerprint(
        store,
        fingerprint,
        matched,
        registration,
        access_key_types,
        is_recheck,
    )
}

pub(in crate::managed_store) fn lookup_proof(
    store: &ManagedStore,
    expected: &AttestedIdentityProof,
    registration: &(dyn Fn(&str) -> Option<ApplicationRegistration> + Sync),
    access_key_types: &AccessKeyTypes,
    is_recheck: bool,
) -> Option<Result<(AttestedRequestIdentity, AttestedSnapshotEvidence), ManagedStoreError>> {
    let resolved = match expected.lookup_key() {
        AttestedProofLookup::Username {
            namespace,
            username,
        } => lookup_username(store, namespace, username, is_recheck)?,
        AttestedProofLookup::Fingerprint(fingerprint) => lookup_fingerprint(
            store,
            fingerprint,
            registration,
            access_key_types,
            is_recheck,
        )?,
    };
    match resolved {
        Ok((current, evidence)) if current.proof == *expected => Some(Ok((current, evidence))),
        Ok(_) => Some(Err(ManagedStoreError::AttestedIdentityDenied)),
        Err(error) => Some(Err(error)),
    }
}

/// Operation-scoped O(1) recheck for an already-admitted snapshot attested
/// identity. On an unchanged clean snapshot generation (and unchanged username
/// policy for application keys) before `expires` and `membership_until`,
/// confirms validity without re-hashing, cloning groups, or re-evaluating key
/// standing. Across a clean reload, policy change, or elapsed membership
/// deadline, seamlessly runs the full proof comparison in the same view read.
#[allow(clippy::too_many_arguments)]
pub(in crate::managed_store) fn recheck_admitted(
    store: &ManagedStore,
    view_generation: u64,
    expected: &AttestedIdentityProof,
    admitted: &AttestedRequestIdentity,
    expires: Option<DateTime<Utc>>,
    membership_until: Option<DateTime<Utc>>,
    username_policy: Option<&Arc<AccountUsernamePolicy>>,
    registration: &(dyn Fn(&str) -> Option<ApplicationRegistration> + Sync),
    access_key_types: &AccessKeyTypes,
) -> Option<Result<bool, ManagedStoreError>> {
    enum Step {
        FastMatch,
        FastExpired,
        FullUsername(UsernameMatch),
        FullFingerprint(FingerprintMatch),
    }
    let metrics = &store.binding.requests.metrics;
    let policy_unchanged =
        username_policy.is_none_or(|pinned| Arc::ptr_eq(pinned, &store.account_username_policy()));
    let step = store.with_request_view(|view| {
        if policy_unchanged && view.generation == view_generation {
            if view.dirty_principals.contains(&admitted.principal_id) {
                metrics.fallback_dirty_principal();
                return None;
            }
            if expected
                .application_key()
                .is_some_and(|(_, key_id)| view.dirty_application_keys.contains(key_id))
            {
                metrics.fallback_dirty_token();
                return None;
            }
            let now = view.now();
            if expires.is_some_and(|deadline| deadline <= now) {
                return Some(Step::FastExpired);
            }
            if membership_until.is_none_or(|until| until > now) {
                return Some(Step::FastMatch);
            }
        }
        match expected.lookup_key() {
            AttestedProofLookup::Username {
                namespace,
                username,
            } => select_username(view, namespace, username, metrics).map(Step::FullUsername),
            AttestedProofLookup::Fingerprint(fingerprint) => {
                select_fingerprint(view, fingerprint, metrics).map(Step::FullFingerprint)
            }
        }
    })??;

    let resolved = match step {
        Step::FastMatch => {
            metrics.identity_recheck_hit();
            return Some(Ok(true));
        }
        Step::FastExpired => {
            metrics.identity_recheck_hit();
            return Some(Err(ManagedStoreError::AttestedIdentityDenied));
        }
        Step::FullUsername(matched) => finish_username(store, matched, true)?,
        Step::FullFingerprint(matched) => {
            let AttestedProofLookup::Fingerprint(fingerprint) = expected.lookup_key() else {
                return None;
            };
            finish_fingerprint(
                store,
                fingerprint,
                matched,
                registration,
                access_key_types,
                true,
            )?
        }
    };
    match resolved {
        Ok((current, _)) if current.proof == *expected => {
            Some(Ok(current.matches_admission(admitted)))
        }
        Ok(_) => Some(Err(ManagedStoreError::AttestedIdentityDenied)),
        Err(error) => Some(Err(error)),
    }
}

/// Evaluates an entire cleanup batch against ONE single unchanged snapshot
/// generation. Returns `Some(vec![true; proofs.len()])` only when every proof
/// in the batch is clean, eligible, and matches under the same generation and
/// passes the final single-view fence; otherwise returns `None` so the caller
/// resolves the entire batch atomically in one live PostgreSQL snapshot.
pub(in crate::managed_store) fn lookup_batch_current(
    store: &ManagedStore,
    proofs: &[AttestedIdentityProof],
    registration: &(dyn Fn(&str) -> Option<ApplicationRegistration> + Sync),
    access_key_types: &AccessKeyTypes,
) -> Option<Vec<bool>> {
    let metrics = &store.binding.requests.metrics;
    let (generation, started, records) = store.with_request_view(|view| {
        for expected in proofs {
            if view.dirty_principals.contains(expected.principal_id()) {
                metrics.fallback_dirty_principal();
                return None;
            }
            if expected
                .application_key()
                .is_some_and(|(_, key_id)| view.dirty_application_keys.contains(key_id))
            {
                metrics.fallback_dirty_token();
                return None;
            }
        }
        Some((view.generation, view.now(), view.records.clone()))
    })??;

    let mut cached_policy: Option<Arc<AccountUsernamePolicy>> = None;
    let mut min_expires: Option<DateTime<Utc>> = None;

    for expected in proofs {
        let principal_id = expected.principal_id();
        let Some(principal) = records.identities.principal(principal_id) else {
            metrics.fallback_not_eligible();
            return None;
        };
        if principal.kind() != PrincipalKind::User || principal.live_membership() {
            metrics.fallback_not_eligible();
            return None;
        }
        let Some(gate) = records.attested.gates.get(principal_id) else {
            metrics.fallback_not_eligible();
            return None;
        };
        if gate.paused {
            metrics.fallback_not_eligible();
            return None;
        }
        let current_proof = match expected.lookup_key() {
            AttestedProofLookup::Username {
                namespace,
                username,
            } => {
                let Some(binding) = records
                    .attested
                    .username_bindings
                    .get(namespace)
                    .and_then(|names| names.get(username))
                else {
                    metrics.fallback_unknown_hash();
                    return None;
                };
                if binding.principal_id != principal_id {
                    return None;
                }
                AttestedIdentityProof::username(
                    binding.principal_id.clone(),
                    gate.incarnation.clone(),
                    gate.version,
                    binding.read_only,
                    binding.namespace.clone(),
                    binding.username.clone(),
                    binding.binding_id.clone(),
                    binding.version,
                )
            }
            AttestedProofLookup::Fingerprint(fingerprint) => {
                if let Some((stored, entry)) =
                    records.attested.identity_tokens.get_key_value(fingerprint)
                {
                    if !constant_time_eq(stored.as_bytes(), fingerprint.as_bytes()) {
                        metrics.fallback_unknown_hash();
                        return None;
                    }
                    if !entry.enabled || entry.principal_id != principal_id {
                        metrics.fallback_not_eligible();
                        return None;
                    }
                    AttestedIdentityProof::fingerprint(
                        principal_id.to_owned(),
                        gate.incarnation.clone(),
                        gate.version,
                        entry.read_only,
                        fingerprint.to_owned(),
                        entry.revision,
                    )
                } else {
                    let Some((stored, key)) =
                        records.attested.application_keys.get_key_value(fingerprint)
                    else {
                        metrics.fallback_unknown_hash();
                        return None;
                    };
                    if !constant_time_eq(stored.as_bytes(), fingerprint.as_bytes()) {
                        metrics.fallback_unknown_hash();
                        return None;
                    }
                    if key.principal_id != principal_id {
                        return None;
                    }
                    let policy =
                        cached_policy.get_or_insert_with(|| store.account_username_policy());
                    let Some(evaluated) = evaluate_application_key_standing(
                        store.microsoft_directory,
                        &records,
                        principal,
                        key,
                        policy,
                        registration,
                        access_key_types,
                    ) else {
                        metrics.fallback_not_eligible();
                        return None;
                    };
                    let effective_expires = access_keys::resolve_effective_expires(
                        key.expires_at,
                        &evaluated.eligible_deadlines,
                        started,
                    )?;
                    if let Some(deadline) = effective_expires {
                        min_expires = Some(match min_expires {
                            Some(current) => current.min(deadline),
                            None => deadline,
                        });
                    }
                    let (_, proof) = access_keys::build_application_key_proof(
                        &evaluated.terms,
                        principal_id.to_owned(),
                        gate.incarnation.clone(),
                        gate.version,
                        fingerprint.to_owned(),
                        key.key_id.clone(),
                        key.access_id.clone(),
                        key.access_read_only,
                        key.access_version,
                    );
                    proof
                }
            }
        };
        if current_proof != *expected {
            return None;
        }
    }

    let now = store.with_request_view(|view| {
        if view.generation != generation {
            metrics.fallback_view_changed();
            return None;
        }
        for expected in proofs {
            if view.dirty_principals.contains(expected.principal_id()) {
                metrics.fallback_dirty_principal();
                return None;
            }
            if expected
                .application_key()
                .is_some_and(|(_, key_id)| view.dirty_application_keys.contains(key_id))
            {
                metrics.fallback_dirty_token();
                return None;
            }
        }
        Some(view.now().max(started))
    })??;
    if let Some(ref pinned) = cached_policy
        && !Arc::ptr_eq(pinned, &store.account_username_policy())
    {
        return None;
    }
    if min_expires.is_some_and(|expires| expires <= now) {
        return None;
    }
    for _ in 0..proofs.len() {
        metrics.identity_recheck_hit();
    }
    Some(vec![true; proofs.len()])
}

#[cfg(test)]
mod tests;

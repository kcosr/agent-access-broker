//! Agent tokens share account data, including time-bound Microsoft group
//! contributions. Recompute effective membership from the request clock at
//! each admission and recheck. Renewal tokens never enter this projection.

use super::Budget;
use crate::managed_store::{
    AgentInvokeTokenCaveats, BrokerTokenClass, BrokerTokenIdentity, CachedTokenCaveats,
    ManagedStore, ManagedStoreError, MembershipRead, MembershipRenewalHint, Record,
    SnapshotEvidence, TokenPrincipal, active_token_principal, constant_time_eq, expired_at,
    microsoft_contribution_rows, normalized_timestamp, oidc_membership_renewal,
};
use chrono::{DateTime, Utc};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

pub(super) const ACTIVE: &str = "p.status = 'active'";

struct Membership {
    group: String,
    active: bool,
    local: bool,
    permanent: bool,
    confirmed: bool,
    valid_until: Option<DateTime<Utc>>,
}

pub(super) struct Principal {
    id: String,
    access: TokenPrincipal,
    external_subject: Option<String>,
    memberships: Vec<Membership>,
    live_membership: bool,
    renewal: Option<MembershipRenewalHint>,
}

impl Principal {
    pub(super) fn id(&self) -> &str {
        &self.id
    }

    pub(super) fn kind(&self) -> crate::PrincipalKind {
        self.access.kind
    }

    pub(super) fn external_subject(&self) -> Option<&str> {
        self.external_subject.as_deref()
    }

    pub(super) fn live_membership(&self) -> bool {
        self.live_membership
    }

    pub(super) fn renewal(&self) -> Option<&MembershipRenewalHint> {
        self.renewal.as_ref()
    }

    pub(super) fn key_groups(&self, directory: bool) -> Vec<&str> {
        self.memberships
            .iter()
            .filter(|m| m.active && (m.local || (m.confirmed && directory)))
            .map(|m| m.group.as_str())
            .collect()
    }

    pub(super) fn groups_at(
        &self,
        now: DateTime<Utc>,
        directory: bool,
    ) -> (Vec<String>, Vec<String>, Option<DateTime<Utc>>) {
        let mut groups = Vec::new();
        let mut policy_groups = Vec::new();
        let mut membership_until = None;
        for membership in &self.memberships {
            if !(membership.permanent || (membership.confirmed && directory)) {
                let Some(until) = membership.valid_until.filter(|until| *until > now) else {
                    continue;
                };
                membership_until = Some(until.min(membership_until.unwrap_or(until)));
            }
            // As in resolve_locked_token, disabled groups remain visible but
            // cannot confer policy authority.
            groups.push(membership.group.clone());
            if membership.active {
                policy_groups.push(membership.group.clone());
            }
        }
        (groups, policy_groups, membership_until)
    }
}

/// Bound lazily-cached parsed caveats so only reasonably-sized hot tokens
/// retain expanded structures; oversized tokens parse on demand.
const MAX_CACHED_SCOPES_BYTES: usize = 4096;

#[derive(Clone)]
struct CachedTokenScopes {
    raw: Value,
    caveats: CachedTokenCaveats,
}

struct Token {
    id: String,
    application_id: Option<String>,
    principal: Arc<Principal>,
    // Bound retained scope data by the charged wire bytes. Expand it only
    // for validation during loading and lazily for hot selected tokens.
    scopes_json: String,
    cached_scopes: OnceLock<CachedTokenScopes>,
    expires_at: Option<String>,
}

impl Token {
    fn expand_scopes(&self) -> Option<(Value, Option<CachedTokenCaveats>)> {
        if self.scopes_json.len() <= MAX_CACHED_SCOPES_BYTES {
            if let Some(cached) = self.cached_scopes.get() {
                return Some((cached.raw.clone(), Some(cached.caveats.clone())));
            }
            let raw: Value = serde_json::from_str(&self.scopes_json).ok()?;
            let caveats = AgentInvokeTokenCaveats::parse_stored(&raw).ok()?;
            let normalized_scopes = caveats.to_scopes_value();
            let entry = CachedTokenScopes {
                raw: raw.clone(),
                caveats: CachedTokenCaveats {
                    normalized_scopes,
                    caveats: Arc::new(caveats),
                },
            };
            let _ = self.cached_scopes.set(entry.clone());
            return Some((raw, Some(entry.caveats)));
        }
        let raw: Value = serde_json::from_str(&self.scopes_json).ok()?;
        Some((raw, None))
    }
}

pub(super) struct Identities {
    principals: HashMap<String, Arc<Principal>>,
    by_hash: HashMap<String, Arc<Token>>,
}

impl Identities {
    pub(super) fn is_active(&self, principal: &str) -> bool {
        self.principals.contains_key(principal)
    }

    pub(super) fn is_active_user(&self, principal: &str) -> bool {
        self.principals
            .get(principal)
            .is_some_and(|owner| owner.access.kind == crate::PrincipalKind::User)
    }

    pub(super) fn principal(&self, principal: &str) -> Option<&Arc<Principal>> {
        self.principals.get(principal)
    }
}

fn invalid() -> ManagedStoreError {
    ManagedStoreError::SchemaInvalid("invalid request snapshot identity".into())
}

pub(super) fn principals_sql() -> String {
    // The lateral subquery is the same metadata-only projection read with a
    // live token. At most one Microsoft method can exist for each principal.
    let renewal = oidc_membership_renewal::renewal_hint_sql("account.principal_id");
    format!(
        "SELECT hint.*, account.*
         FROM (SELECT p.principal_id, p.kind, p.status, p.role, p.self_service_enabled,
                      p.external_subject
               FROM main.principals p WHERE {ACTIVE}) account
         LEFT JOIN LATERAL ({renewal}) hint ON TRUE"
    )
}

pub(super) fn memberships_sql() -> String {
    // The live query unions group IDs. Collapse independent sources for each
    // group here, retaining the last effective deadline for duplicate mappings.
    // A permanent local assignment survives expiration of any mapping.
    let contributions = microsoft_contribution_rows(MembershipRead::Preload);
    format!(
        "WITH membership AS (
            SELECT principal_id,group_id,NULL::text AS valid_until,FALSE AS directory_applied,
                   TRUE AS is_local
              FROM main.principal_groups
            UNION ALL
            SELECT principal_id,group_id,valid_until,directory_applied,FALSE AS is_local
              FROM ({contributions}) external_groups
         )
         SELECT m.principal_id, g.group_id, g.status = 'active',
                bool_or(m.valid_until IS NULL AND NOT m.directory_applied),
                bool_or(m.directory_applied), max(m.valid_until),
                bool_or(m.is_local)
         FROM membership m
         JOIN main.principals p USING (principal_id)
         JOIN main.groups g USING (group_id)
         WHERE {ACTIVE}
         GROUP BY m.principal_id, g.group_id
         ORDER BY m.principal_id, g.group_id"
    )
}

pub(super) fn tokens_sql() -> String {
    // Application-issued agent tokens have the same admission rules and
    // stored caveats as directly issued ones.
    // Avoid transferring long-expired history. An RFC3339 offset can move
    // the displayed date one day earlier. As on the live path, only the
    // full precision parsed timestamp decides whether a row is usable.
    format!(
        "SELECT t.token_hash, t.token_id, t.principal_id, t.scopes_json, t.expires_at, a.application_id
         FROM main.broker_tokens t JOIN main.principals p USING (principal_id)
         LEFT JOIN main.application_access a ON a.access_id=t.application_access_id
         WHERE {ACTIVE} AND t.token_class = 'agent_invoke'
           AND t.revoked_at IS NULL AND t.paused_at IS NULL AND t.paused_by IS NULL
           AND (t.expires_at IS NULL OR t.expires_at >=
                to_char((CURRENT_TIMESTAMP AT TIME ZONE 'UTC') - interval '1 day', 'YYYY-MM-DD'))"
    )
}

#[derive(Default)]
pub(super) struct Builder {
    principals: HashMap<String, Arc<Principal>>,
    by_hash: HashMap<String, Arc<Token>>,
}

impl Builder {
    pub(super) fn is_active(&self, principal: &str) -> bool {
        self.principals.contains_key(principal)
    }

    pub(super) fn push_principal(
        &mut self,
        row: tokio_postgres::Row,
        budget: &mut Budget,
    ) -> Result<(), ManagedStoreError> {
        budget.charge(&row)?;
        let row = Record(row);
        let id: String = row.get(5)?;
        let principal = Principal {
            id: id.clone(),
            access: active_token_principal(row.get(6)?, row.get(7)?, row.get(8)?, row.get(9)?)?,
            external_subject: row.get(10)?,
            memberships: Vec::new(),
            live_membership: false,
            renewal: oidc_membership_renewal::decode_hint(&row)?,
        };
        if self.principals.insert(id, Arc::new(principal)).is_some() {
            return Err(invalid());
        }
        Ok(())
    }

    pub(super) fn push_membership(
        &mut self,
        row: tokio_postgres::Row,
        budget: &mut Budget,
    ) -> Result<(), ManagedStoreError> {
        budget.charge(&row)?;
        let row = Record(row);
        let principal = self
            .principals
            .get_mut(&row.get::<String>(0)?)
            .and_then(Arc::get_mut)
            .ok_or_else(invalid)?;
        let valid_until = if let Some(raw) = row.get::<Option<String>>(5)? {
            // The live membership query compares canonical UTC seconds as
            // text. Don't reinterpret a noncanonical imported deadline as a
            // potentially longer grant. Resolve just this account live.
            let parsed = DateTime::parse_from_rfc3339(&raw).ok().map(|t| t.to_utc());
            if parsed.is_none_or(|deadline| normalized_timestamp(deadline) != raw) {
                principal.live_membership = true;
                return Ok(());
            }
            parsed
        } else {
            None
        };
        principal.memberships.push(Membership {
            group: row.get(1)?,
            active: row.get(2)?,
            local: row.get(6)?,
            permanent: row.get(3)?,
            confirmed: row.get(4)?,
            valid_until,
        });
        Ok(())
    }

    pub(super) fn push_token(
        &mut self,
        row: tokio_postgres::Row,
        as_of: DateTime<Utc>,
        budget: &mut Budget,
    ) -> Result<(), ManagedStoreError> {
        budget.charge(&row)?;
        let row = Record(row);
        let expires_at: Option<String> = row.get(4)?;
        if expired_at(expires_at.as_deref(), as_of) {
            return Ok(());
        }
        let principal = self
            .principals
            .get(&row.get::<String>(2)?)
            .ok_or_else(invalid)?;
        if principal.live_membership {
            return Ok(());
        }
        let scopes_json: String = row.get(3)?;
        let scopes = serde_json::from_str(&scopes_json).map_err(|_| invalid())?;
        // The runtime still checks configured contexts at resolution.
        AgentInvokeTokenCaveats::parse_stored(&scopes).map_err(|_| invalid())?;
        let token = Token {
            id: row.get(1)?,
            application_id: row.get(5)?,
            principal: principal.clone(),
            scopes_json,
            cached_scopes: OnceLock::new(),
            expires_at,
        };
        if self.by_hash.insert(row.get(0)?, Arc::new(token)).is_some() {
            return Err(invalid());
        }
        Ok(())
    }

    pub(super) fn finish(self) -> Identities {
        Identities {
            principals: self.principals,
            by_hash: self.by_hash,
        }
    }
}

#[cfg(test)]
pub(super) async fn load(
    tx: &super::Transaction,
    budget: &mut Budget,
) -> Result<Identities, ManagedStoreError> {
    let principals_sql = principals_sql();
    let memberships_sql = memberships_sql();
    let tokens_sql = tokens_sql();
    let as_of = Utc::now();
    let mut builder = Builder::default();
    tx.stream_batch::<ManagedStoreError>(
        &[
            principals_sql.as_str(),
            memberships_sql.as_str(),
            tokens_sql.as_str(),
        ],
        |query_index, row| match query_index {
            0 => builder.push_principal(row, budget),
            1 => builder.push_membership(row, budget),
            2 => builder.push_token(row, as_of, budget),
            _ => unreachable!("unexpected identity load query index"),
        },
    )
    .await?;
    Ok(builder.finish())
}

/// Copy only the selected token and its shared account. Recheck the
/// publication, narrow invalidations and expiry after expanding the answer.
pub(in crate::managed_store) fn lookup(
    store: &ManagedStore,
    hash: &str,
) -> Option<Result<(BrokerTokenIdentity, SnapshotEvidence), ManagedStoreError>> {
    lookup_inner(store, hash, false)
}

pub(in crate::managed_store) fn lookup_recheck(
    store: &ManagedStore,
    hash: &str,
) -> Option<Result<(BrokerTokenIdentity, SnapshotEvidence), ManagedStoreError>> {
    lookup_inner(store, hash, true)
}

fn token_clean(
    view: &super::View,
    token_id: &str,
    principal_id: &str,
    metrics: &super::metrics::Metrics,
) -> bool {
    if view.dirty_tokens.contains(token_id) {
        metrics.fallback_dirty_token();
        return false;
    }
    if view.dirty_principals.contains(principal_id) {
        metrics.fallback_dirty_principal();
        return false;
    }
    true
}

fn finish_token_lookup(
    store: &ManagedStore,
    generation: u64,
    token: Arc<Token>,
    started: DateTime<Utc>,
    is_recheck: bool,
) -> Option<Result<(BrokerTokenIdentity, SnapshotEvidence), ManagedStoreError>> {
    let metrics = &store.binding.requests.metrics;
    let (scopes, cached_caveats) = token.expand_scopes()?;
    let principal = &token.principal;
    let (mut groups, mut policy_groups, mut membership_until) =
        principal.groups_at(started, store.microsoft_directory);
    let now = store.with_request_view(|view| {
        if view.generation != generation {
            metrics.fallback_view_changed();
            return None;
        }
        token_clean(view, &token.id, &token.principal.id, metrics).then(|| view.now().max(started))
    })??;
    if is_recheck {
        metrics.identity_recheck_hit();
    } else {
        metrics.identity_hit();
    }
    // This is a positive, still-clean record. A live retry would test only
    // wall time and could undo elapsed expiry after a clock correction.
    if expired_at(token.expires_at.as_deref(), now) {
        return Some(Err(ManagedStoreError::BrokerTokenExpired));
    }
    if membership_until.is_some_and(|until| until <= now) {
        // A deadline passed while parsing caveats and expanding the lists.
        (groups, policy_groups, membership_until) =
            principal.groups_at(now, store.microsoft_directory);
    }
    let identity = BrokerTokenIdentity {
        principal_id: principal.id.clone(),
        principal_kind: Some(principal.access.kind),
        groups,
        policy_groups,
        membership_renewal: principal.renewal.clone(),
        role: principal.access.role,
        self_service_enabled: principal.access.self_service_enabled,
        token_class: BrokerTokenClass::AgentInvoke,
        token_id: token.id.clone(),
        scopes,
        expires_at: token.expires_at.clone(),
    };
    Some(Ok((
        identity,
        SnapshotEvidence {
            application_id: token.application_id.clone(),
            view_generation: generation,
            read_at: now,
            membership_until,
            cached_caveats,
        },
    )))
}

fn lookup_inner(
    store: &ManagedStore,
    hash: &str,
    is_recheck: bool,
) -> Option<Result<(BrokerTokenIdentity, SnapshotEvidence), ManagedStoreError>> {
    let metrics = &store.binding.requests.metrics;
    let (generation, token, started) = store.with_request_view(|view| {
        let Some((stored, token)) = view.identities.by_hash.get_key_value(hash) else {
            metrics.fallback_unknown_hash();
            return None;
        };
        if !constant_time_eq(stored.as_bytes(), hash.as_bytes()) {
            metrics.fallback_unknown_hash();
            return None;
        }
        token_clean(view, &token.id, &token.principal.id, metrics)
            .then(|| (view.generation, token.clone(), view.now()))
    })??;
    finish_token_lookup(store, generation, token, started, is_recheck)
}

/// Operation-scoped O(1) recheck for an already-admitted snapshot token.
/// On an unchanged clean snapshot generation before `expires` and
/// `membership_until`, verifies the token without hashing, cloning groups, or
/// re-comparing caveats. Across a clean reload or elapsed membership deadline,
/// seamlessly performs the full snapshot comparison in the same view read.
pub(in crate::managed_store) fn recheck_admitted(
    store: &ManagedStore,
    view_generation: u64,
    hash: &str,
    admitted: &BrokerTokenIdentity,
    expires: Option<DateTime<Utc>>,
    membership_until: Option<DateTime<Utc>>,
) -> Option<Result<bool, ManagedStoreError>> {
    enum Step {
        FastMatch,
        FastExpired,
        Full {
            generation: u64,
            token: Arc<Token>,
            started: DateTime<Utc>,
        },
    }
    let metrics = &store.binding.requests.metrics;
    let step = store.with_request_view(|view| {
        if view.generation == view_generation {
            if !token_clean(view, &admitted.token_id, &admitted.principal_id, metrics) {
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
        let Some((stored, token)) = view.identities.by_hash.get_key_value(hash) else {
            metrics.fallback_unknown_hash();
            return None;
        };
        if !constant_time_eq(stored.as_bytes(), hash.as_bytes()) {
            metrics.fallback_unknown_hash();
            return None;
        }
        token_clean(view, &token.id, &token.principal.id, metrics).then(|| Step::Full {
            generation: view.generation,
            token: token.clone(),
            started: view.now(),
        })
    })??;
    match step {
        Step::FastMatch => {
            metrics.identity_recheck_hit();
            Some(Ok(true))
        }
        Step::FastExpired => {
            metrics.identity_recheck_hit();
            Some(Err(ManagedStoreError::BrokerTokenExpired))
        }
        Step::Full {
            generation,
            token,
            started,
        } => finish_token_lookup(store, generation, token, started, true)
            .map(|result| result.map(|(current, _)| current.matches_admission(admitted))),
    }
}

impl BrokerTokenIdentity {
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

impl ManagedStore {
    /// Proof of current registration is specific to the admitted token
    /// and its account and group projections, never just a principal ID.
    #[cfg(test)]
    pub(crate) fn snapshot_token_matches(
        &self,
        hash: &str,
        identity: &BrokerTokenIdentity,
    ) -> bool {
        lookup_inner(self, hash, true).is_some_and(|result| {
            result.is_ok_and(|(current, _)| current.matches_admission(identity))
        })
    }

    pub(crate) fn snapshot_token_matches_admitted(
        &self,
        view_generation: u64,
        hash: &str,
        identity: &BrokerTokenIdentity,
        expires: Option<DateTime<Utc>>,
        membership_until: Option<DateTime<Utc>>,
    ) -> bool {
        matches!(
            recheck_admitted(
                self,
                view_generation,
                hash,
                identity,
                expires,
                membership_until
            ),
            Some(Ok(true))
        )
    }
}

#[cfg(test)]
mod tests;

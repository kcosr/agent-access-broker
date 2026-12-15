//! Agent tokens share account data, including time-bound Microsoft group
//! contributions. Recompute effective membership from the request clock at
//! each admission and recheck. Renewal tokens never enter this projection.

use super::{Budget, Transaction};
use crate::managed_store::{
    AgentInvokeTokenCaveats, BrokerTokenClass, BrokerTokenIdentity, ManagedStore,
    ManagedStoreError, MembershipRead, MembershipRenewalHint, Record, SnapshotEvidence,
    TokenPrincipal, active_token_principal, constant_time_eq, expired_at,
    microsoft_contribution_rows, normalized_timestamp, oidc_membership_renewal,
};
use chrono::{DateTime, Utc};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;

pub(super) const ACTIVE: &str = "p.status = 'active'";

struct Membership {
    group: String,
    active: bool,
    permanent: bool,
    confirmed: bool,
    valid_until: Option<DateTime<Utc>>,
}

struct Principal {
    id: String,
    access: TokenPrincipal,
    memberships: Vec<Membership>,
    live_membership: bool,
    renewal: Option<MembershipRenewalHint>,
}

impl Principal {
    fn groups_at(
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

struct Token {
    id: String,
    application_id: Option<String>,
    principal: Arc<Principal>,
    // Bound retained scope data by the charged wire bytes. Expand it only
    // for validation during loading and for the selected token at use.
    scopes_json: String,
    expires_at: Option<String>,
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

    pub(super) fn token_id(&self, hash: &str) -> Option<&str> {
        self.by_hash.get(hash).map(|token| token.id.as_str())
    }
}

fn invalid() -> ManagedStoreError {
    ManagedStoreError::SchemaInvalid("invalid request snapshot identity".into())
}

pub(super) async fn load(
    tx: &Transaction,
    budget: &mut Budget,
) -> Result<Identities, ManagedStoreError> {
    let mut principals = HashMap::new();
    // The lateral subquery is the same metadata-only projection read with a
    // live token. At most one Microsoft method can exist for each principal.
    let renewal = oidc_membership_renewal::renewal_hint_sql("account.principal_id");
    let sql = format!(
        "SELECT hint.*, account.*
         FROM (SELECT p.principal_id, p.kind, p.status, p.role, p.self_service_enabled
               FROM main.principals p WHERE {ACTIVE}) account
         LEFT JOIN LATERAL ({renewal}) hint ON TRUE"
    );
    tx.stream::<ManagedStoreError>(&sql, |row| {
        budget.charge(&row)?;
        let row = Record(row);
        let id: String = row.get(5)?;
        let principal = Principal {
            id: id.clone(),
            access: active_token_principal(row.get(6)?, row.get(7)?, row.get(8)?, row.get(9)?)?,
            memberships: Vec::new(),
            live_membership: false,
            renewal: oidc_membership_renewal::decode_hint(&row)?,
        };
        if principals.insert(id, Arc::new(principal)).is_some() {
            return Err(invalid());
        }
        Ok(())
    })
    .await?;

    // The live query unions group IDs. Collapse independent sources for each
    // group here, retaining the last effective deadline for duplicate mappings.
    // A permanent local assignment survives expiration of any mapping.
    let contributions = microsoft_contribution_rows(MembershipRead::Preload);
    let sql = format!(
        "WITH membership AS (
            SELECT principal_id,group_id,NULL::text AS valid_until,FALSE AS directory_applied
              FROM main.principal_groups
            UNION ALL
            SELECT principal_id,group_id,valid_until,directory_applied
              FROM ({contributions}) external_groups
         )
         SELECT m.principal_id, g.group_id, g.status = 'active',
                bool_or(m.valid_until IS NULL AND NOT m.directory_applied),
                bool_or(m.directory_applied), max(m.valid_until)
         FROM membership m
         JOIN main.principals p USING (principal_id)
         JOIN main.groups g USING (group_id)
         WHERE {ACTIVE}
         GROUP BY m.principal_id, g.group_id
         ORDER BY m.principal_id, g.group_id"
    );
    tx.stream::<ManagedStoreError>(&sql, |row| {
        budget.charge(&row)?;
        let row = Record(row);
        let principal = principals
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
            permanent: row.get(3)?,
            confirmed: row.get(4)?,
            valid_until,
        });
        Ok(())
    })
    .await?;

    // Application-issued agent tokens have the same admission rules and
    // stored caveats as directly issued ones.
    // Avoid transferring long-expired history. An RFC3339 offset can move
    // the displayed date one day earlier. As on the live path, only the
    // full precision parsed timestamp decides whether a row is usable.
    let sql = format!(
        "SELECT t.token_hash, t.token_id, t.principal_id, t.scopes_json, t.expires_at, a.application_id
         FROM main.broker_tokens t JOIN main.principals p USING (principal_id)
         LEFT JOIN main.application_access a ON a.access_id=t.application_access_id
         WHERE {ACTIVE} AND t.token_class = 'agent_invoke'
           AND t.revoked_at IS NULL AND t.paused_at IS NULL AND t.paused_by IS NULL
           AND (t.expires_at IS NULL OR t.expires_at >=
                to_char((CURRENT_TIMESTAMP AT TIME ZONE 'UTC') - interval '1 day', 'YYYY-MM-DD'))"
    );
    let mut by_hash = HashMap::new();
    let as_of = Utc::now();
    tx.stream::<ManagedStoreError>(&sql, |row| {
        budget.charge(&row)?;
        let row = Record(row);
        let expires_at: Option<String> = row.get(4)?;
        if expired_at(expires_at.as_deref(), as_of) {
            return Ok(());
        }
        let principal = principals.get(&row.get::<String>(2)?).ok_or_else(invalid)?;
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
            expires_at,
        };
        if by_hash.insert(row.get(0)?, Arc::new(token)).is_some() {
            return Err(invalid());
        }
        Ok(())
    })
    .await?;
    Ok(Identities {
        principals,
        by_hash,
    })
}

/// Copy only the selected token and its shared account. Recheck the
/// publication, narrow invalidations and expiry after expanding the answer.
pub(in crate::managed_store) fn lookup(
    store: &ManagedStore,
    hash: &str,
) -> Option<Result<(BrokerTokenIdentity, SnapshotEvidence), ManagedStoreError>> {
    // Called only for a known hash in this particular publication.
    let clean = |view: &super::View, token: &Token| {
        let clean = view.token_clean(hash) && !view.dirty_principals.contains(&token.principal.id);
        if !clean {
            store
                .binding
                .requests
                .fallbacks
                .fetch_add(1, Ordering::Relaxed);
        }
        clean
    };
    let (generation, token, started) = store.with_request_view(|view| {
        let (stored, token) = view.identities.by_hash.get_key_value(hash)?;
        (constant_time_eq(stored.as_bytes(), hash.as_bytes()) && clean(view, token))
            .then(|| (view.generation, token.clone(), view.now()))
    })??;
    let scopes = serde_json::from_str(&token.scopes_json).ok()?;
    let principal = &token.principal;
    let (mut groups, mut policy_groups, mut membership_until) =
        principal.groups_at(started, store.microsoft_directory);
    let now = store.with_request_view(|view| {
        (view.generation == generation && clean(view, &token)).then(|| view.now().max(started))
    })??;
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
            read_at: now,
            membership_until,
        },
    )))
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
    pub(crate) fn snapshot_token_matches(
        &self,
        hash: &str,
        identity: &BrokerTokenIdentity,
    ) -> bool {
        lookup(self, hash).is_some_and(|result| {
            result.is_ok_and(|(current, _)| current.matches_admission(identity))
        })
    }
}

#[cfg(test)]
mod tests;

//! Only directly issued agent tokens for local accounts. Both external
//! contributions and renewal hints require an OIDC login method. Exclude
//! even disabled bindings so neither can become relevant to a cached answer.

use super::{Budget, Transaction};
use crate::managed_store::{
    AgentInvokeTokenCaveats, BrokerTokenClass, BrokerTokenIdentity, ManagedStore,
    ManagedStoreError, Record, TokenPrincipal, active_token_principal, constant_time_eq,
    expired_at,
};
use chrono::{DateTime, Utc};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;

pub(super) const LOCAL: &str = "p.status = 'active' AND p.external_subject IS NULL
    AND NOT EXISTS (SELECT FROM main.principal_login_methods l
                     WHERE l.principal_id = p.principal_id AND l.method = 'oidc')";

struct Principal {
    id: String,
    access: TokenPrincipal,
    groups: Vec<String>,
    policy_groups: Vec<String>,
}

struct Token {
    id: String,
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
    pub(super) fn is_local(&self, principal: &str) -> bool {
        self.principals.contains_key(principal)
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
    let sql = format!(
        "SELECT p.principal_id, p.kind, p.status, p.role, p.self_service_enabled
         FROM main.principals p WHERE {LOCAL}"
    );
    tx.stream::<ManagedStoreError>(&sql, |row| {
        budget.charge(&row)?;
        let row = Record(row);
        let id: String = row.get(0)?;
        let principal = Principal {
            id: id.clone(),
            access: active_token_principal(row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)?,
            groups: Vec::new(),
            policy_groups: Vec::new(),
        };
        if principals.insert(id, Arc::new(principal)).is_some() {
            return Err(invalid());
        }
        Ok(())
    })
    .await?;

    // The membership PK prevents duplicates. As in resolve_locked_token,
    // disabled groups remain visible but cannot confer policy authority.
    let sql = format!(
        "SELECT m.principal_id, g.group_id, g.status = 'active'
         FROM main.principal_groups m
         JOIN main.principals p USING (principal_id)
         JOIN main.groups g USING (group_id)
         WHERE {LOCAL} ORDER BY m.principal_id, g.group_id"
    );
    tx.stream::<ManagedStoreError>(&sql, |row| {
        budget.charge(&row)?;
        let row = Record(row);
        let principal = principals
            .get_mut(&row.get::<String>(0)?)
            .and_then(Arc::get_mut)
            .ok_or_else(invalid)?;
        let group: String = row.get(1)?;
        if row.get::<bool>(2)? {
            principal.policy_groups.push(group.clone());
        }
        principal.groups.push(group);
        Ok(())
    })
    .await?;

    // Avoid transferring long-expired history. An RFC3339 offset can move
    // the displayed date one day earlier. As on the live path, only the
    // full precision parsed timestamp decides whether a row is usable.
    let sql = format!(
        "SELECT t.token_hash, t.token_id, t.principal_id, t.scopes_json, t.expires_at
         FROM main.broker_tokens t JOIN main.principals p USING (principal_id)
         WHERE {LOCAL} AND t.token_class = 'agent_invoke'
           AND t.application_access_id IS NULL AND t.application_grant_id IS NULL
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
        let scopes_json: String = row.get(3)?;
        let scopes = serde_json::from_str(&scopes_json).map_err(|_| invalid())?;
        // The runtime still checks configured contexts at resolution.
        AgentInvokeTokenCaveats::parse_stored(&scopes).map_err(|_| invalid())?;
        let token = Token {
            id: row.get(1)?,
            principal: principals
                .get(&row.get::<String>(2)?)
                .ok_or_else(invalid)?
                .clone(),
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
) -> Option<Result<(BrokerTokenIdentity, DateTime<Utc>), ManagedStoreError>> {
    // Called only for a known hash in this particular publication.
    let clean = |view: &super::View| {
        let clean = view.token_clean(hash);
        if !clean {
            store
                .binding
                .requests
                .fallbacks
                .fetch_add(1, Ordering::Relaxed);
        }
        clean
    };
    let (generation, token) = store.with_request_view(|view| {
        let (stored, token) = view.identities.by_hash.get_key_value(hash)?;
        (constant_time_eq(stored.as_bytes(), hash.as_bytes()) && clean(view))
            .then(|| (view.generation, token.clone()))
    })??;
    let principal = &token.principal;
    let identity = BrokerTokenIdentity {
        principal_id: principal.id.clone(),
        principal_kind: Some(principal.access.kind),
        groups: principal.groups.clone(),
        policy_groups: principal.policy_groups.clone(),
        membership_renewal: None,
        role: principal.access.role,
        self_service_enabled: principal.access.self_service_enabled,
        token_class: BrokerTokenClass::AgentInvoke,
        token_id: token.id.clone(),
        scopes: serde_json::from_str(&token.scopes_json).ok()?,
        expires_at: token.expires_at.clone(),
    };
    let now = store.with_request_view(|view| {
        (view.generation == generation && clean(view)).then(|| view.now())
    })??;
    // This is a positive, still-clean record. A live retry would test only
    // wall time and could undo elapsed expiry after a clock correction.
    Some(if expired_at(identity.expires_at.as_deref(), now) {
        Err(ManagedStoreError::BrokerTokenExpired)
    } else {
        Ok((identity, now))
    })
}

impl ManagedStore {
    /// Proof of current registration is specific to the admitted token
    /// and its account and group projections, never just a principal ID.
    pub(crate) fn snapshot_token_matches(
        &self,
        hash: &str,
        identity: &BrokerTokenIdentity,
    ) -> bool {
        matches!(lookup(self, hash), Some(Ok((current, _))) if current == *identity)
    }
}

#[cfg(test)]
mod tests;

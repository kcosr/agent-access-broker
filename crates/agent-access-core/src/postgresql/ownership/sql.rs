//! All ownership changes require the transaction advisory guard. The only
//! shared writer locks the singleton itself, then makes the time decision
//! in a *separate* statement after the row lock has been acknowledged.
use std::time::{Duration, SystemTime};

use tokio_postgres::{Row, types::Type};
use uuid::Uuid;

use super::{OwnershipError, Result, TermId, Transaction};
use crate::postgresql::driver::Class;

pub(crate) const DDL: &str = r#"
CREATE TABLE main.broker_ownership (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    holder_id uuid,
    generation bigint NOT NULL CHECK (generation >= 0),
    lease_until timestamptz,
    holder_node_id text,
    claimed_at timestamptz,
    preferred_holder_id uuid,
    prefer_until timestamptz,
    CHECK ((preferred_holder_id IS NULL) = (prefer_until IS NULL)),
    CHECK (preferred_holder_id IS NULL OR holder_id IS NULL),
    CHECK ((holder_id IS NULL) = (lease_until IS NULL)),
    CHECK ((holder_id IS NULL) = (holder_node_id IS NULL)),
    CHECK ((holder_id IS NULL) = (claimed_at IS NULL)),
    CHECK (holder_id IS NULL OR generation > 0)
);
"#;

pub(crate) const SEED_SQL: &str =
    "INSERT INTO main.broker_ownership (singleton, generation) VALUES (true, 0);";

pub(super) struct Slot {
    pub holder_id: Option<Uuid>,
    pub generation: i64,
    pub available: bool,
    pub sampled: SystemTime,
    pub node: Option<String>,
    pub age_ms: Option<i64>,
}

impl Slot {
    pub fn proposed(&self, holder_id: Uuid) -> Result<TermId> {
        let generation = self
            .generation
            .checked_add(1)
            .ok_or(OwnershipError::Invalid)?;
        Ok(TermId {
            holder_id,
            generation,
        })
    }

    pub fn owner(&self) -> Option<TermId> {
        Some(TermId {
            holder_id: self.holder_id?,
            generation: self.generation,
        })
    }
}

// An unlocked poll can avoid an exclusive transaction. It cannot establish
// either an acquisition or a definitive expiry.
pub(super) async fn observe(tx: &Transaction, me: Uuid) -> Result<Slot> {
    let row = tx
        .query_typed_opt(
            "WITH t AS MATERIALIZED (SELECT clock_timestamp() AS at)
         SELECT o.holder_id, o.generation,
                CASE WHEN o.holder_id IS NULL THEN
                   o.prefer_until IS NULL OR o.prefer_until <= t.at OR o.preferred_holder_id = $1
                ELSE o.lease_until <= t.at END,
                t.at, o.holder_node_id,
                (extract(epoch FROM t.at - o.claimed_at) * 1000)::bigint
           FROM main.broker_ownership AS o CROSS JOIN t
          WHERE o.singleton",
            &[(&me, Type::UUID)],
        )
        .await?
        .ok_or(OwnershipError::Invalid)?;
    let invalid = |_| OwnershipError::Invalid;
    let slot = Slot {
        holder_id: row.try_get(0).map_err(invalid)?,
        generation: row.try_get(1).map_err(invalid)?,
        available: row.try_get(2).map_err(invalid)?,
        sampled: row.try_get(3).map_err(invalid)?,
        node: row.try_get(4).map_err(invalid)?,
        age_ms: row.try_get(5).map_err(invalid)?,
    };
    if slot
        .node
        .as_deref()
        .is_some_and(|s| !crate::is_valid_node_id(s))
    {
        return Err(OwnershipError::Invalid);
    }
    Ok(slot)
}

fn exclusive(tx: &Transaction) -> Result<()> {
    if !matches!(tx.class(), Class::Control | Class::Offline) {
        return Err(OwnershipError::Invalid);
    }
    Ok(())
}

fn lifetime(row: Row) -> Result<Duration> {
    let micros: i64 = row.try_get(0).map_err(|_| OwnershipError::Invalid)?;
    Ok(Duration::from_micros(
        micros.try_into().map_err(|_| OwnershipError::Invalid)?,
    ))
}

#[cfg(test)]
pub(crate) async fn claim(
    tx: &Transaction,
    holder_id: Uuid,
    node_id: &str,
) -> Result<Option<TermId>> {
    Ok(claim_for(tx, holder_id, node_id).await?.map(|(id, _)| id))
}

/// Offline bootstrap/import owns its own ledger and approval checks. Never
/// commit, release the guard or turn a pre-commit result into a local Term here.
pub(crate) async fn claim_for(
    tx: &Transaction,
    holder_id: Uuid,
    node_id: &str,
) -> Result<Option<(TermId, Duration)>> {
    exclusive(tx)?;
    let observed = observe(tx, holder_id).await?;
    if !observed.available {
        return Ok(None);
    }
    let proposed = observed.proposed(holder_id)?;
    Ok(acquire(tx, proposed, node_id, &observed)
        .await?
        .map(|remaining| (proposed, remaining)))
}

pub(super) async fn acquire(
    tx: &Transaction,
    proposed: TermId,
    node_id: &str,
    observed: &Slot,
) -> Result<Option<Duration>> {
    exclusive(tx)?;
    if !crate::is_valid_node_id(node_id) || proposed != observed.proposed(proposed.holder_id)? {
        return Err(OwnershipError::Invalid);
    }
    tx.query_typed_opt(
        "WITH t AS MATERIALIZED (SELECT clock_timestamp() AS at)
         UPDATE main.broker_ownership AS o
            SET holder_id = $1, generation = o.generation + 1, holder_node_id = $2,
                claimed_at = t.at, lease_until = t.at + interval '30 seconds',
                preferred_holder_id = NULL, prefer_until = NULL
           FROM t
          WHERE o.singleton AND o.holder_id IS NOT DISTINCT FROM $3 AND o.generation = $4
            AND ((o.holder_id IS NOT NULL AND o.lease_until <= t.at)
              OR (o.holder_id IS NULL AND
                   (o.prefer_until IS NULL OR o.prefer_until <= t.at OR o.preferred_holder_id = $1)))
          RETURNING (extract(epoch FROM o.lease_until - t.at) * 1000000)::bigint",
        &[
            (&proposed.holder_id, Type::UUID),
            (&node_id, Type::TEXT),
            (&observed.holder_id, Type::UUID),
            (&observed.generation, Type::INT8),
        ],
    ).await?.map(lifetime).transpose()
}

/// No row lock on business reads and usage transactions. Failure here closes
/// admission. Only an ordered control decision can latch definitive expiry.
pub(crate) async fn check(tx: &Transaction, id: TermId) -> Result<()> {
    tx.query_typed_opt(
        "SELECT 1 FROM main.broker_ownership
          WHERE singleton AND holder_id = $1 AND generation = $2
            AND lease_until > clock_timestamp()",
        &[(&id.holder_id, Type::UUID), (&id.generation, Type::INT8)],
    )
    .await?
    .ok_or(OwnershipError::Replaced)?;
    Ok(())
}

pub(super) async fn lock_slot(tx: &Transaction) -> Result<()> {
    if !matches!(tx.class(), Class::Control | Class::Offline | Class::Renewal) {
        return Err(OwnershipError::Invalid);
    }
    tx.query_typed_opt(
        "SELECT singleton FROM main.broker_ownership WHERE singleton FOR UPDATE",
        &[],
    )
    .await?
    .ok_or(OwnershipError::Invalid)?;
    Ok(())
}

pub(crate) async fn renew(tx: &Transaction, id: TermId) -> Result<Duration> {
    lock_slot(tx).await?;
    extend_locked(tx, id).await
}

/// Caller must have acquired lock_slot and checked eligibility in this
/// transaction. Never move the sample above a possible row wait.
pub(super) async fn extend_locked(tx: &Transaction, id: TermId) -> Result<Duration> {
    let row = tx
        .query_typed_opt(
            "WITH t AS MATERIALIZED (SELECT clock_timestamp() AS at)
         UPDATE main.broker_ownership AS o
            SET lease_until = t.at + interval '30 seconds'
           FROM t
          WHERE o.singleton AND o.holder_id = $1 AND o.generation = $2
            AND o.lease_until > t.at
          RETURNING (extract(epoch FROM o.lease_until - t.at) * 1000000)::bigint",
            &[(&id.holder_id, Type::UUID), (&id.generation, Type::INT8)],
        )
        .await?
        .ok_or(OwnershipError::Replaced)?;
    lifetime(row)
}

pub(crate) async fn surrender(tx: &Transaction, id: TermId) -> Result<()> {
    release(tx, id, None).await
}

/// A handoff may reserve only a free, voluntarily released slot, and only
/// for the fixed short interval. An expired term has no such right.
pub(super) async fn release(
    tx: &Transaction,
    id: TermId,
    offer: Option<&super::offer::Offer>,
) -> Result<()> {
    exclusive(tx)?;
    let preferred = offer.map(|o| o.candidate_id);
    let observed_at = offer.map(|o| o.observed_at);
    let changed = tx.execute_typed(
        "WITH sample AS MATERIALIZED (SELECT clock_timestamp() AS at),
              t AS (SELECT at, CASE WHEN $4 <= at AND $4 > at - interval '12 seconds'
                                    THEN $3 END AS candidate FROM sample)
         UPDATE main.broker_ownership AS o
            SET holder_id = NULL, lease_until = NULL, claimed_at = NULL, holder_node_id = NULL,
                preferred_holder_id = t.candidate,
                prefer_until = CASE WHEN t.candidate IS NULL THEN NULL ELSE t.at + interval '7 seconds' END
           FROM t
          WHERE o.singleton AND o.holder_id = $1 AND o.generation = $2 AND o.lease_until > t.at",
        &[(&id.holder_id, Type::UUID), (&id.generation, Type::INT8), (&preferred, Type::UUID),
          (&observed_at, Type::TIMESTAMPTZ)],
    ).await?;
    if changed != 1 {
        return Err(OwnershipError::Replaced);
    }
    Ok(())
}

//! Optional advisory route evidence. It is neither ownership nor a vote.
//! An authenticated observation can only nominate a preflighted standby
//! for an orderly handoff. Ordinary expiry takeover never consults offers.

use std::{
    sync::Mutex,
    time::{Duration, SystemTime},
};

use tokio::time::Instant;
use tokio_postgres::types::Type;
use uuid::Uuid;

use super::{DeploymentApproval, OwnershipError, Result, TermId, sql::Slot, transact};
use crate::postgresql::driver::{Class, Driver};

pub(crate) const OFFER_DDL: &str = r#"
CREATE TABLE main.broker_route_offer (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    deployment_id uuid NOT NULL,
    configuration_revision bigint NOT NULL CHECK (configuration_revision > 0),
    key_set_revision bigint NOT NULL CHECK (key_set_revision > 0),
    admission_revision bigint NOT NULL CHECK (admission_revision > 0),
    holder_id uuid NOT NULL,
    generation bigint NOT NULL CHECK (generation > 0),
    candidate_id uuid NOT NULL CHECK (candidate_id <> holder_id),
    observed_at timestamptz NOT NULL
);
"#;

const MAX_GAP: Duration = Duration::from_secs(4);
const ABSENCE: Duration = Duration::from_secs(20);
const COOLDOWN: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, PartialEq, Eq)]
struct Sample {
    owner: TermId,
    deployment_id: Uuid,
    configuration_revision: i64,
    key_set_revision: i64,
    admission_revision: i64,
    at: SystemTime,
}

impl Sample {
    fn new(slot: &Slot, approved: &DeploymentApproval) -> Option<Self> {
        if slot.available || approved.pending {
            return None;
        }
        Some(Self {
            owner: slot.owner()?,
            deployment_id: approved.deployment_id,
            configuration_revision: approved.configuration_revision,
            key_set_revision: approved.key_set_revision,
            admission_revision: approved.admission_revision,
            at: slot.sampled,
        })
    }
}

#[derive(Default)]
struct Evidence {
    last: Option<Instant>,
    count: u8,
    prior: Option<Sample>,
    observed: Option<Sample>,
    handed_off: Option<Instant>,
}

#[derive(Default)]
pub struct RouteObserver(Mutex<Evidence>);

impl RouteObserver {
    /// Caller must authenticate the public listener, socket peer and exact
    /// second-stage probe before invoking this. No database work per probe.
    pub fn confirmed(&self) {
        let mut evidence = self.0.lock().unwrap();
        let now = Instant::now();
        match evidence.last.map(|at| now.duration_since(at)) {
            Some(gap) if gap < Duration::from_secs(1) => return,
            Some(gap) if gap <= MAX_GAP => evidence.count = evidence.count.saturating_add(1),
            _ => evidence.count = 1,
        }
        evidence.last = Some(now);
        evidence.observed = evidence.prior;
    }

    fn sample(&self, slot: &Slot, approved: &DeploymentApproval) -> Option<Sample> {
        let mut evidence = self.0.lock().unwrap();
        // The observation must be newer than the *receipt* of a prior
        // database sample. A poll or a retry never renews stale evidence.
        evidence.prior = Sample::new(slot, approved);
        let observation = evidence.observed.take()?;
        let now = evidence.prior?;
        if evidence.count < 3
            || evidence.last?.elapsed() > MAX_GAP
            || observation.at > now.at
            || observation
                != (Sample {
                    at: observation.at,
                    ..now
                })
        {
            return None;
        }
        Some(observation)
    }

    pub(super) fn absent(&self, activated: Instant) -> bool {
        let state = self.0.lock().unwrap();
        activated.elapsed() >= ABSENCE
            && state.last.is_none_or(|at| at.elapsed() >= ABSENCE)
            && state.handed_off.is_none_or(|at| at.elapsed() >= COOLDOWN)
    }

    pub(super) fn reset(&self, handoff: bool) {
        let mut evidence = self.0.lock().unwrap();
        let handed_off = if handoff {
            Some(Instant::now())
        } else {
            evidence.handed_off
        };
        *evidence = Evidence {
            handed_off,
            ..Evidence::default()
        };
    }

    pub(super) async fn offer(
        &self,
        driver: &Driver,
        me: Uuid,
        slot: &Slot,
        approved: &DeploymentApproval,
    ) -> Result<()> {
        let Some(sample) = self.sample(slot, approved) else {
            return Ok(());
        };
        if sample.owner.holder_id == me {
            return Ok(());
        }
        const WRITE_OFFER: &str = "WITH t AS MATERIALIZED (SELECT clock_timestamp() AS at)
             INSERT INTO main.broker_route_offer AS old
                    (deployment_id, configuration_revision, key_set_revision, admission_revision,
                     holder_id, generation, candidate_id, observed_at)
             SELECT $1, $2, $3, $4, $5, $6, $7, $8
               FROM main.broker_ownership AS o
               CROSS JOIN main.deployment_approval AS a CROSS JOIN t
              WHERE o.singleton AND a.singleton AND NOT a.pending
                AND a.deployment_id = $1 AND a.configuration_revision = $2
                AND a.key_set_revision = $3 AND a.admission_revision = $4
                AND o.holder_id = $5 AND o.generation = $6 AND o.lease_until > t.at
                AND o.claimed_at <= $8 AND $8 <= t.at AND $8 > t.at - interval '12 seconds'
             ON CONFLICT (singleton) DO UPDATE
                SET deployment_id = EXCLUDED.deployment_id,
                    configuration_revision = EXCLUDED.configuration_revision,
                    key_set_revision = EXCLUDED.key_set_revision,
                    admission_revision = EXCLUDED.admission_revision,
                    holder_id = EXCLUDED.holder_id, generation = EXCLUDED.generation,
                    candidate_id = EXCLUDED.candidate_id, observed_at = EXCLUDED.observed_at
              WHERE (old.generation, old.observed_at) < (EXCLUDED.generation, EXCLUDED.observed_at)";
        let tx = driver.begin(Class::Offer).await?;
        transact(tx, async |tx| {
            tx.execute_typed(
                WRITE_OFFER,
                &[
                    (&sample.deployment_id, Type::UUID),
                    (&sample.configuration_revision, Type::INT8),
                    (&sample.key_set_revision, Type::INT8),
                    (&sample.admission_revision, Type::INT8),
                    (&sample.owner.holder_id, Type::UUID),
                    (&sample.owner.generation, Type::INT8),
                    (&me, Type::UUID),
                    (&sample.at, Type::TIMESTAMPTZ),
                ],
            )
            .await?;
            Ok(())
        })
        .await
    }
}

pub(super) struct Offer {
    pub candidate_id: Uuid,
    pub observed_at: SystemTime,
    pub admission_revision: i64,
}

/// No lock of either kind on ownership. The releasing transaction must
/// check the copied offer's age and admission revision again before use.
pub(super) async fn candidate(driver: &Driver, term: TermId) -> Result<Option<Offer>> {
    const READ_OFFER: &str = "WITH t AS MATERIALIZED (SELECT clock_timestamp() AS at)
         SELECT r.candidate_id, r.observed_at, r.admission_revision
           FROM main.broker_route_offer AS r
           JOIN main.deployment_approval AS a
             USING (singleton, deployment_id, configuration_revision, key_set_revision, admission_revision)
           JOIN main.broker_ownership AS o USING (singleton, holder_id, generation)
           CROSS JOIN t
          WHERE r.singleton AND NOT a.pending AND r.holder_id = $1 AND r.generation = $2
            AND o.lease_until > t.at AND o.claimed_at <= r.observed_at
            AND r.observed_at <= t.at AND r.observed_at > t.at - interval '12 seconds'";
    let tx = driver.begin(Class::Offer).await?;
    let row = transact(tx, async |tx| {
        Ok(tx
            .query_typed_opt(
                READ_OFFER,
                &[
                    (&term.holder_id, Type::UUID),
                    (&term.generation, Type::INT8),
                ],
            )
            .await?)
    })
    .await?;
    let invalid = |_| OwnershipError::Invalid;
    row.map(|r| {
        Ok(Offer {
            candidate_id: r.try_get(0).map_err(invalid)?,
            observed_at: r.try_get(1).map_err(invalid)?,
            admission_revision: r.try_get(2).map_err(invalid)?,
        })
    })
    .transpose()
}

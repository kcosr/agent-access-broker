//! Best-effort display timestamps for successful snapshot hits. Reports never
//! hold a request permit, bearer, hash, plaintext credential or snapshot.
//! The writer belongs to one ownership term and admits each batch separately.
use crate::{
    ManagedStore, ManagedStoreError,
    managed_store::Record,
    postgresql::{
        driver::{Class, Transaction},
        ownership::{Permit, Term},
    },
};
use chrono::{DateTime, Utc};
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::time::{Instant, MissedTickBehavior};
use tokio_postgres::types::Type;

#[cfg(test)]
mod tests;

// One writer, one regular data connection at most, no catch-up bursts. Skip
// busy rows rather than making an authorization or handoff wait on telemetry.
const INTERVAL: Duration = Duration::from_millis(250);
const BUDGET: Duration = Duration::from_millis(500);
const COOLDOWN: Duration = Duration::from_secs(300);
const MAX_BATCH: usize = 256;
const MAX_PENDING: usize = 8192;
const MAX_RECENT: usize = 16384;
const MAX_ID_BYTES: usize = 128;

#[derive(Clone, Hash, PartialEq, Eq)]
struct Key {
    // Keep exact imported spellings. These columns are opaque text.
    id: Arc<str>,
    version: Option<Arc<str>>,
}

struct Report {
    key: Key,
    used_at: DateTime<Utc>,
    accepted: Instant,
}

struct Window {
    accepted: Instant,
    until: Instant,
}

#[derive(Default)]
struct Queue {
    generation: Option<u64>,
    pending: VecDeque<Report>,
    // Keep a bounded suppression window even after a successful flush. FIFO
    // eviction may cause an extra lookup, but the locked row still enforces
    // the reporting interval across eviction, restart and owner replacement.
    recent: HashMap<Key, Window>,
    order: VecDeque<(Key, Instant)>,
}

impl Queue {
    fn push(&mut self, report: Report) -> bool {
        if self
            .recent
            .get(&report.key)
            .is_some_and(|window| report.accepted < window.until)
        {
            return true;
        }
        if self.pending.len() >= MAX_PENDING {
            return false;
        }
        // Renew the queue position on every accepted report. An old entry
        // evicted under pressure must never remove a newer pending window.
        if self.order.len() >= MAX_RECENT
            && let Some((evicted, accepted)) = self.order.pop_front()
            && self
                .recent
                .get(&evicted)
                .is_some_and(|w| w.accepted == accepted)
        {
            self.recent.remove(&evicted);
        }
        self.order.push_back((report.key.clone(), report.accepted));
        self.recent.insert(
            report.key.clone(),
            Window {
                accepted: report.accepted,
                until: report.accepted + COOLDOWN,
            },
        );
        self.pending.push_back(report);
        true
    }
}

#[derive(Default)]
pub(in crate::managed_store) struct Touches {
    term: Weak<Term>,
    queue: Mutex<Queue>,
    dropped: AtomicU64,
}

impl Touches {
    pub(in crate::managed_store) fn new(term: &Arc<Term>) -> Self {
        Self {
            term: Arc::downgrade(term),
            ..Self::default()
        }
    }

    pub(in crate::managed_store) fn token(&self, token_id: &str) {
        self.record(token_id, None);
    }

    pub(in crate::managed_store) fn credential(&self, credential_id: &str, material_version: &str) {
        self.record(credential_id, Some(material_version));
    }

    pub(in crate::managed_store) fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    fn discard(&self, count: usize) {
        self.dropped.fetch_add(count as u64, Ordering::Relaxed);
    }

    fn record(&self, id: &str, version: Option<&str>) {
        let Some(term) = self.term.upgrade() else {
            return self.discard(1);
        };
        let invalid = |value: &str| value.is_empty() || value.len() > MAX_ID_BYTES;
        if invalid(id) || version.is_some_and(invalid) {
            return self.discard(1);
        }
        let generation = term.admission_generation();
        if Permit::current()
            .is_some_and(|p| !Arc::ptr_eq(p.term(), &term) || p.generation() != generation)
        {
            return self.discard(1);
        }
        let mut queue = self.queue.lock().expect("usage queue");
        if !serving(&term, generation) {
            return self.discard(1);
        }
        self.align(&mut queue, Some(generation));
        if !queue.push(Report {
            key: Key {
                id: id.into(),
                version: version.map(Into::into),
            },
            used_at: Utc::now(),
            accepted: Instant::now(),
        }) {
            self.discard(1);
        }
    }

    fn align(&self, queue: &mut Queue, generation: Option<u64>) {
        if queue.generation != generation {
            self.discard(queue.pending.len());
            *queue = Queue {
                generation,
                ..Queue::default()
            };
        }
    }

    fn take(&self, term: &Term) -> Option<(u64, Vec<Report>)> {
        let mut queue = self.queue.lock().expect("usage queue");
        let generation = term.admission_generation();
        if !serving(term, generation) {
            self.align(&mut queue, None);
            return None;
        }
        self.align(&mut queue, Some(generation));
        let n = queue.pending.len().min(MAX_BATCH);
        (n > 0).then(|| (generation, queue.pending.drain(..n).collect()))
    }

    pub(in crate::managed_store) async fn run(&self, store: &ManagedStore) {
        let term = store.term();
        if !self.term.ptr_eq(&Arc::downgrade(term)) {
            return;
        }
        // Do not keep an idle permit or wait for a final flush. Cancelling
        // this future cuts short a blocked batch and discards pending work.
        let mut worker = Worker {
            touches: self,
            in_flight: 0,
        };
        let mut timer = tokio::time::interval(INTERVAL);
        timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            timer.tick().await;
            let Some((generation, batch)) = self.take(term) else {
                continue;
            };
            worker.in_flight = batch.len();
            let flush = write(store, generation, &batch);
            tokio::pin!(flush);
            let result = loop {
                tokio::select! {
                    result = &mut flush => break result,
                    () = tokio::time::sleep(Duration::from_millis(25)) => {
                        if !serving(term, generation) {
                            break Err(ManagedStoreError::StaleOwner);
                        }
                    }
                }
            };
            worker.in_flight = 0;
            self.finish(generation, &batch, result.ok());
        }
    }

    fn finish(&self, generation: u64, batch: &[Report], summary: Option<Summary>) {
        let mut queue = self.queue.lock().expect("usage queue");
        if queue.generation == Some(generation) {
            for (index, report) in batch.iter().enumerate() {
                let Some(window) = queue.recent.get_mut(&report.key) else {
                    continue;
                };
                if window.accepted != report.accepted {
                    continue;
                }
                if let Some(remaining) = summary.as_ref().and_then(|s| s.cooldowns[index]) {
                    // A live use can have started the interval earlier.
                    window.until = report.accepted + remaining;
                } else {
                    // Drop this report. A new use may submit a fresh one
                    // even if this batch timed out or skipped a busy row.
                    queue.recent.remove(&report.key);
                }
            }
        }
        drop(queue);
        self.discard(summary.as_ref().map_or(batch.len(), Summary::skipped));
    }
}

struct Worker<'a> {
    touches: &'a Touches,
    in_flight: usize,
}

impl Drop for Worker<'_> {
    fn drop(&mut self) {
        self.touches.discard(self.in_flight);
        self.touches
            .align(&mut self.touches.queue.lock().expect("usage queue"), None);
    }
}

fn serving(term: &Term, generation: u64) -> bool {
    term.accepts_work() && term.admission_generation() == generation
}

struct Summary {
    // Indexed by report. None means this record was skipped.
    cooldowns: Vec<Option<Duration>>,
}

impl Summary {
    fn skipped(&self) -> usize {
        self.cooldowns
            .iter()
            .filter(|window| window.is_none())
            .count()
    }
}

async fn write(
    store: &ManagedStore,
    generation: u64,
    batch: &[Report],
) -> Result<Summary, ManagedStoreError> {
    // This is the queue's own time budget. Cancelling the batch discards
    // its checkout. A busy writer is no evidence of a broken connection
    // to the primary and must not invalidate the other pools.
    let deadline = Instant::now() + BUDGET;
    tokio::time::timeout_at(deadline, write_until(store, generation, batch, deadline))
        .await
        .map_err(|_| ManagedStoreError::Unavailable("usage reporting timed out".into()))?
}

async fn write_until(
    store: &ManagedStore,
    generation: u64,
    batch: &[Report],
    deadline: Instant,
) -> Result<Summary, ManagedStoreError> {
    let permit = store.term().admit()?;
    if permit.generation() != generation || !permit.can_dispatch() {
        return Err(ManagedStoreError::StaleOwner);
    }
    let tx = store.driver().begin(Class::Usage).await?;
    let result = async {
        permit.check(&tx).await?;
        if !permit.can_dispatch() {
            return Err(ManagedStoreError::StaleOwner);
        }
        stamp(&tx, &permit, batch).await
    }
    .await;
    match result {
        Ok(summary) if permit.can_dispatch() => {
            // A draining owner may complete regular work. It must not start
            // a usage COMMIT in that grace period. Never retry lost replies.
            tx.commit_if(|| permit.can_dispatch() && Instant::now() < deadline)
                .await?;
            Ok(summary)
        }
        failed => {
            let _ = tx.rollback().await;
            Err(failed.err().unwrap_or(ManagedStoreError::StaleOwner))
        }
    }
}

// Class::Usage excludes authority writers. Lock only matching display rows
// to order against live uses, which also update last_used_at under this guard.
// Compare RFC3339 timestamps in Rust to preserve offsets and nanoseconds.
const LOCK: &str = "
WITH wanted AS (
    SELECT * FROM unnest($1::text[], $2::text[]) WITH ORDINALITY AS k(id, version, n)
), tokens AS (
    SELECT w.n, t.last_used_at, t.expires_at
      FROM wanted w JOIN main.broker_tokens t ON t.token_id=w.id
      JOIN main.principals p ON p.principal_id=t.principal_id
     WHERE w.version='' AND p.status='active' AND t.token_class='agent_invoke'
       AND t.application_access_id IS NULL AND t.application_grant_id IS NULL
       AND t.revoked_at IS NULL AND t.revoked_by IS NULL
       AND t.paused_at IS NULL AND t.paused_by IS NULL
       AND NOT EXISTS (SELECT FROM main.browser_sessions s WHERE s.token_id=t.token_id)
       AND p.external_subject IS NULL
       AND NOT EXISTS (SELECT FROM main.principal_login_methods l
                        WHERE l.principal_id=p.principal_id AND l.method='oidc')
     FOR UPDATE OF t SKIP LOCKED
), materials AS (
    SELECT w.n, c.last_used_at, c.updated_at
      FROM wanted w JOIN main.credentials c ON c.credential_id=w.id AND c.material_version=w.version
      JOIN main.principals p ON p.principal_id=c.owner_principal_id
     WHERE w.version<>'' AND p.status='active' AND c.owner_kind='user' AND c.status='active'
       AND NOT EXISTS (SELECT FROM main.imported_services i WHERE i.service=c.service)
       AND p.external_subject IS NULL
       AND NOT EXISTS (SELECT FROM main.principal_login_methods l
                        WHERE l.principal_id=p.principal_id AND l.method='oidc')
       AND EXISTS (SELECT FROM main.credential_secret_material m
                    WHERE m.credential_id=c.credential_id AND m.secret_ref=c.secret_ref)
     FOR UPDATE OF c SKIP LOCKED
)
SELECT n,last_used_at,expires_at,NULL::text FROM tokens
UNION ALL SELECT n,last_used_at,NULL::text,updated_at FROM materials";

const UPDATE: &str = "
WITH due AS (
    SELECT * FROM unnest($1::text[], $2::text[], $3::text[]) AS d(id, version, stamp)
     WHERE stamp IS NOT NULL AND EXISTS (SELECT FROM main.broker_ownership WHERE singleton
       AND holder_id=$4 AND generation=$5 AND lease_until>clock_timestamp())
), tokens AS (
    UPDATE main.broker_tokens t SET last_used_at=d.stamp
      FROM due d WHERE d.version='' AND t.token_id=d.id AND t.token_class='agent_invoke'
       AND t.application_access_id IS NULL AND t.application_grant_id IS NULL
       AND t.revoked_at IS NULL AND t.paused_at IS NULL
    RETURNING t.token_id
), materials AS (
    UPDATE main.credentials c SET last_used_at=d.stamp
      FROM due d WHERE d.version<>'' AND c.credential_id=d.id
       AND c.material_version=d.version AND c.status='active'
    RETURNING c.credential_id
)
SELECT (SELECT count(*) FROM tokens) + (SELECT count(*) FROM materials)";

async fn stamp(
    tx: &Transaction,
    permit: &Permit,
    batch: &[Report],
) -> Result<Summary, ManagedStoreError> {
    let ids: Vec<_> = batch.iter().map(|r| r.key.id.as_ref()).collect();
    let versions: Vec<_> = batch
        .iter()
        .map(|r| r.key.version.as_deref().unwrap_or(""))
        .collect();
    let locked = tx
        .query_typed(
            LOCK,
            &[(&ids, Type::TEXT_ARRAY), (&versions, Type::TEXT_ARRAY)],
        )
        .await?;
    let mut stamps = vec![None; batch.len()];
    let mut summary = Summary {
        cooldowns: vec![None; batch.len()],
    };
    let mut changes = 0i64;
    let now = Utc::now();
    for row in locked {
        let row = Record(row);
        let index = row
            .get::<usize>(0)?
            .checked_sub(1)
            .filter(|&n| n < batch.len())
            .ok_or(ManagedStoreError::StorageFailure)?;
        let report = &batch[index];
        if super::super::expired_at(row.get::<Option<String>>(2)?.as_deref(), now)
            || report.accepted.elapsed() >= COOLDOWN
        {
            continue;
        }
        if let Some(previous) = row.get::<Option<String>>(1)? {
            let Ok(previous) = DateTime::parse_from_rfc3339(&previous) else {
                continue;
            };
            let age = report.used_at.signed_duration_since(previous);
            // Rotation preserves the predecessor's display value. The
            // replacement's first use can advance it before five minutes.
            let replaced = row
                .get::<Option<String>>(3)?
                .and_then(|v| DateTime::parse_from_rfc3339(&v).ok())
                .is_some_and(|changed| previous < changed && changed <= report.used_at);
            if age <= chrono::Duration::zero() || (!replaced && age < chrono::Duration::minutes(5))
            {
                let remaining = COOLDOWN.saturating_sub(age.to_std().unwrap_or_default());
                summary.cooldowns[index] = Some(remaining);
                continue;
            }
        }
        stamps[index] = Some(report.used_at.to_rfc3339());
        summary.cooldowns[index] = Some(COOLDOWN);
        changes += 1;
    }
    if changes != 0 {
        if !permit.can_dispatch() {
            return Err(ManagedStoreError::StaleOwner);
        }
        let term = permit.term().id();
        let row = tx
            .query_typed_one(
                UPDATE,
                &[
                    (&ids, Type::TEXT_ARRAY),
                    (&versions, Type::TEXT_ARRAY),
                    (&stamps, Type::TEXT_ARRAY),
                    (&term.holder_id, Type::UUID),
                    (&term.generation, Type::INT8),
                ],
            )
            .await?;
        if Record(row).get::<i64>(0)? != changes {
            return Err(ManagedStoreError::StaleOwner);
        }
    }
    Ok(summary)
}

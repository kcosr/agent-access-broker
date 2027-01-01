//! PostgreSQL audit writer. Queue ownership, retries and the deadline for a
//! protected reveal belong to the shared writer. Only the writer thread opens
//! a connection. Its private runtime and pool have no dependency on a lease.
mod append;
#[cfg(test)]
mod delivery_tests;
pub(super) mod query;
#[cfg(test)]
mod tests;
mod tokenizer;

pub(super) use tokenizer::Tokenizer;

use std::{
    io::{self, ErrorKind},
    time::{Duration, Instant},
};

use append::Event;
use tokio::runtime::{Builder, Runtime};
use uuid::Uuid;

use super::{
    AuditAppendEntry, AuditAppendOutcome, AuditFailureClass, AuditFailureSet, AuditHealthChange,
    AuditMaintenanceOutcome, AuditMaintenanceProgress, AuditStorage, AuditStorageOutcome,
};
use crate::postgresql::{
    audit::{self, AuditError, AuditPostgresqlConfig},
    driver::{Driver, DriverError, Outcome},
};

// A deferred batch shares one budget for preparation, checkout, validation,
// INSERT, any row isolation and COMMIT. Reveals run alone under the original
// caller deadline, including time already spent waiting for the writer.
const ATTEMPT_BUDGET: Duration = Duration::from_millis(750);
const MAX_PREPARED_BYTES: usize = 16 * 1024 * 1024;
// One bad row in the largest batch takes at most eight bisections. Even if
// every row is bad, spend at most two additional transactions per split.
const MAX_SPLITS: usize = super::AUDIT_MAX_BATCH_RECORDS.ilog2() as usize;

#[derive(Clone, Copy)]
enum Attempt {
    Deferred(Instant),
    Reveal(Instant),
}

impl Attempt {
    fn for_entries(entries: &[AuditAppendEntry<'_>]) -> Self {
        match entries.iter().filter_map(|entry| entry.deadline).min() {
            Some(until) => Self::Reveal(until),
            None => Self::Deferred(Instant::now() + ATTEMPT_BUDGET),
        }
    }

    fn deadline(self) -> Instant {
        match self {
            Self::Deferred(until) | Self::Reveal(until) => until,
        }
    }

    fn expired(self) -> io::Error {
        match self {
            Self::Deferred(_) => ErrorKind::Interrupted.into(),
            Self::Reveal(_) => ErrorKind::TimedOut.into(),
        }
    }
}

pub(super) struct Storage {
    store_id: Uuid,
    driver: Driver,
    runtime: Option<Runtime>,
    tokenizer: Option<Tokenizer>,
}

impl Storage {
    pub(super) fn new(config: &AuditPostgresqlConfig, store_id: Uuid) -> Self {
        Self {
            store_id,
            driver: config.writer_driver(),
            runtime: None,
            tokenizer: None,
        }
    }

    fn prepare_worker(&mut self) -> io::Result<()> {
        if self.runtime.is_none() {
            self.runtime = Some(
                Builder::new_current_thread()
                    .enable_all()
                    .max_blocking_threads(2)
                    .build()
                    .map_err(|_| io::Error::other("could not start PostgreSQL audit worker"))?,
            );
        }
        if self.tokenizer.is_none() {
            self.tokenizer = Some(
                Tokenizer::new()
                    .map_err(|_| io::Error::other("could not prepare audit search tokens"))?,
            );
        }
        Ok(())
    }

    fn prepare_event(&mut self, index: usize, entry: &AuditAppendEntry<'_>) -> io::Result<Event> {
        if entry.deadline.is_some_and(|until| Instant::now() >= until) {
            return Err(ErrorKind::TimedOut.into());
        }
        self.prepare_worker()?;
        let tokenizer = self.tokenizer.as_mut().expect("prepared audit tokenizer");
        let event = Event::new(index, entry.record, tokenizer)?;
        if event.bytes() > MAX_PREPARED_BYTES {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "oversized audit event",
            ));
        }
        Ok(event)
    }

    fn flush(
        &self,
        events: &mut Vec<Event>,
        entries: &[AuditAppendEntry<'_>],
        results: &mut [Option<AuditStorageOutcome>],
        attempt: Attempt,
        splits_left: &mut usize,
    ) {
        if events.is_empty() {
            return;
        }
        let runtime = self
            .runtime
            .as_ref()
            .expect("prepared PostgreSQL audit worker");
        let mut group = events.as_slice();
        let mut pending = Vec::new();
        loop {
            let written =
                runtime.block_on(append::write(&self.driver, self.store_id, group, attempt));
            // Only an acknowledged rollback of a data-dependent INSERT
            // rejection permits a split. Reuse the prepared rows and IDs.
            if group.len() > 1
                && *splits_left > 0
                && written
                    .as_ref()
                    .is_err_and(|err| err.kind() == ErrorKind::InvalidData)
            {
                *splits_left -= 1;
                let (left, right) = group.split_at(group.len() / 2);
                pending.push(right);
                group = left;
                continue;
            }
            for (offset, event) in group.iter().enumerate() {
                let result = match &written {
                    Ok(matches) if matches[offset] => Ok(()),
                    Ok(_) => Err(io::Error::new(
                        ErrorKind::InvalidData,
                        "audit ID conflicts with a different event",
                    )),
                    Err(error) => Err(io::Error::new(error.kind(), error.to_string())),
                };
                results[event.index] =
                    Some(outcome(result, entries[event.index].kind.failure_class()));
            }
            let Some(next) = pending.pop() else { break };
            group = next;
        }
        events.clear();
    }

    fn probe_writer(&mut self) -> io::Result<()> {
        self.prepare_worker()?;
        let runtime = self
            .runtime
            .as_ref()
            .expect("prepared PostgreSQL audit worker");
        runtime.block_on(async {
            let deadline = tokio::time::Instant::now() + ATTEMPT_BUDGET;
            let tx = audit::begin_write(&self.driver, self.store_id, deadline)
                .await
                .map_err(failure)?;
            // Exercise INSERT and its indexes without adding a fake event
            // to anybody's history. A rollback cannot lose an audit record.
            let result = tx
                .execute_typed(
                    "INSERT INTO broker_audit.events(
                    audit_id,node_id,ts_us,broker_request_id,agent_request_id,
                    principal,service,action,decision,remote,record_json,search_text)
                 VALUES (gen_random_uuid(),'probe',0,'','','broker','broker',
                         'audit.probe','allow','unknown','{}',' probe ')",
                    &[],
                )
                .await;
            let rollback = tx.rollback().await;
            result.and(rollback).map_err(|error| failure(error.into()))
        })
    }
}

// Audit batches may outlast transient resource pressure. Managed renewal
// has a different contract and continues to use its narrower contact test.
fn retryable(error: &DriverError) -> bool {
    let code = error.code().map(|state| state.code());
    error.is_transient_contact_failure()
        // Include resource and system faults and transport failures such as
        // a saturated pooler refusing a connection. The deferred writer
        // retries only the same audit IDs and always has a finite budget.
        || error.transient_connection_failure()
        // Serialization failure, deadlock, canceled statement.
        || (error.outcome() == Outcome::NotApplied
            && matches!(code, Some("40001" | "40P01" | "57014")))
}

/// No raw database error chain leaves this backend. The shared writer
/// retries deferred work using the original IDs and byte/slot permits.
fn failure(error: AuditError) -> io::Error {
    let kind = match &error {
        AuditError::Driver(err) => match err.outcome() {
            Outcome::Unknown => ErrorKind::WouldBlock,
            Outcome::NotApplied | Outcome::Unavailable if retryable(err) => ErrorKind::Interrupted,
            Outcome::Unavailable => ErrorKind::PermissionDenied,
            _ => ErrorKind::Other,
        },
        AuditError::Busy => ErrorKind::Interrupted,
        _ => ErrorKind::PermissionDenied,
    };
    io::Error::new(kind, error)
}

fn outcome(result: io::Result<()>, class: AuditFailureClass) -> AuditStorageOutcome {
    let health = match &result {
        // A malformed event cannot establish an outage.
        Err(err) if matches!(err.kind(), ErrorKind::InvalidData | ErrorKind::TimedOut) => {
            AuditHealthChange::default()
        }
        Err(_) => AuditHealthChange {
            mark: AuditFailureSet::of(&[class]),
            clear: AuditFailureSet::EMPTY,
        },
        Ok(()) => AuditHealthChange {
            mark: AuditFailureSet::EMPTY,
            clear: AuditFailureSet::recoverable(),
        },
    };
    AuditStorageOutcome { result, health }
}

impl AuditStorage for Storage {
    fn append_batch(
        &mut self,
        entries: &[AuditAppendEntry<'_>],
        _recorded: AuditFailureSet,
    ) -> AuditAppendOutcome {
        let attempt = Attempt::for_entries(entries);
        let mut splits_left = MAX_SPLITS;
        let mut results: Vec<_> = entries.iter().map(|_| None).collect();
        let mut pending = Vec::new();
        let mut bytes = 0usize;
        for (index, entry) in entries.iter().enumerate() {
            // A slow preparation or earlier transaction must not extend
            // this attempt by another whole batch of tokenization work.
            if Instant::now() >= attempt.deadline() {
                results[index] = Some(outcome(Err(attempt.expired()), entry.kind.failure_class()));
                continue;
            }
            let event = match self.prepare_event(index, entry) {
                Ok(event) => event,
                Err(err) => {
                    results[index] = Some(outcome(Err(err), entry.kind.failure_class()));
                    continue;
                }
            };
            if bytes + event.bytes() > MAX_PREPARED_BYTES {
                self.flush(
                    &mut pending,
                    entries,
                    &mut results,
                    attempt,
                    &mut splits_left,
                );
                bytes = 0;
            }
            bytes += event.bytes();
            pending.push(event);
        }
        self.flush(
            &mut pending,
            entries,
            &mut results,
            attempt,
            &mut splits_left,
        );
        AuditAppendOutcome {
            entries: results
                .into_iter()
                .map(|result| result.expect("one outcome per audit event"))
                .collect(),
            health: AuditHealthChange::default(),
            maintenance_due: false,
        }
    }

    fn probe(&mut self, _recorded: AuditFailureSet) -> AuditStorageOutcome {
        outcome(self.probe_writer(), AuditFailureClass::Probe)
    }

    fn run_maintenance_slice(&mut self) -> AuditMaintenanceOutcome {
        // The writer login does not have retention privileges.
        AuditMaintenanceOutcome {
            operation: "prune",
            result: Ok(()),
            health: AuditHealthChange::default(),
            progress: AuditMaintenanceProgress::Done,
        }
    }

    fn finishes_maintenance_at_shutdown(&self) -> bool {
        false
    }

    fn close(&mut self) -> io::Result<()> {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
        Ok(())
    }
}

impl Drop for Storage {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

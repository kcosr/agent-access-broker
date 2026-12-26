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
    driver::{Driver, Outcome},
};

// Bound one trip through preparation, pool checkout, schema validation,
// INSERT and COMMIT. A reveal's absolute deadline always takes precedence.
const ATTEMPT_BUDGET: Duration = Duration::from_millis(750);
const MAX_PREPARED_BYTES: usize = 16 * 1024 * 1024;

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
        deadline: Instant,
    ) {
        if events.is_empty() {
            return;
        }
        let deadline = events
            .iter()
            .filter_map(|event| entries[event.index].deadline)
            .fold(deadline, Instant::min);
        let runtime = self
            .runtime
            .as_ref()
            .expect("prepared PostgreSQL audit worker");
        let written =
            runtime.block_on(append::write(&self.driver, self.store_id, events, deadline));
        for (offset, event) in events.drain(..).enumerate() {
            let result = match &written {
                Ok(matches) if matches[offset] => Ok(()),
                Ok(_) => Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "audit ID conflicts with a different event",
                )),
                Err(error) => Err(io::Error::new(error.kind(), error.to_string())),
            };
            results[event.index] = Some(outcome(result, entries[event.index].kind.failure_class()));
        }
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

/// No raw database error chain leaves this backend. Only the shared writer
/// retries, using the same stamped IDs and its original byte/slot permits.
fn failure(error: AuditError) -> io::Error {
    let kind = match &error {
        AuditError::Driver(err) => match err.outcome() {
            Outcome::Unknown => ErrorKind::WouldBlock,
            Outcome::Unavailable if !err.is_transient_contact_failure() => {
                ErrorKind::PermissionDenied
            }
            Outcome::NotApplied | Outcome::Unavailable => ErrorKind::Interrupted,
            Outcome::Refused => ErrorKind::InvalidData,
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
        let deadline = Instant::now() + ATTEMPT_BUDGET;
        let mut results: Vec<_> = entries.iter().map(|_| None).collect();
        let mut pending = Vec::new();
        let mut bytes = 0usize;
        for (index, entry) in entries.iter().enumerate() {
            // A slow preparation or earlier transaction must not extend
            // this attempt by another whole batch of tokenization work.
            if Instant::now() >= deadline {
                results[index] = Some(outcome(
                    Err(ErrorKind::Interrupted.into()),
                    entry.kind.failure_class(),
                ));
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
                self.flush(&mut pending, entries, &mut results, deadline);
                bytes = 0;
            }
            bytes += event.bytes();
            pending.push(event);
        }
        self.flush(&mut pending, entries, &mut results, deadline);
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

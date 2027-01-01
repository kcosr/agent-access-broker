//! One bounded INSERT and, only on conflict, one fresh read in the same
//! READ COMMITTED transaction. Another node may still be finishing a commit
//! when this writer retries the original immutable event.
use std::{io, time::Instant as Deadline};

use tokio::time::Instant;
use tokio_postgres::types::Type;
use uuid::Uuid;

use super::{Attempt, Tokenizer, failure};
use crate::{
    postgresql::{
        audit::{self, AuditError},
        driver::{Driver, DriverError, Outcome, Transaction},
    },
    runtime::{StampedAuditRecord, audit_sqlite::row::PreparedRow},
};

pub(super) struct Event {
    pub(super) index: usize,
    id: Uuid,
    row: PreparedRow,
}

impl Event {
    pub(super) fn new(
        index: usize,
        record: &StampedAuditRecord,
        tokenizer: &mut Tokenizer,
    ) -> io::Result<Self> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid audit event");
        let id = Uuid::parse_str(&record.audit_id).map_err(|_| invalid())?;
        let mut row = PreparedRow::prepare(record).map_err(|_| invalid())?;
        // PostgreSQL text columns reject embedded NUL. Reject a poisoned
        // projection here, before it can abort an unrelated event's INSERT.
        if [
            Some(row.node_id.as_str()),
            Some(row.broker_request_id.as_str()),
            Some(row.agent_request_id.as_str()),
            Some(row.principal.as_str()),
            Some(row.service.as_str()),
            row.scope_service.as_deref(),
            Some(row.action.as_str()),
            row.reason_code.as_deref(),
            row.phase.as_deref(),
            row.token_id.as_deref(),
            row.grant_id.as_deref(),
            row.execution_context.as_deref(),
            Some(row.remote.as_str()),
        ]
        .into_iter()
        .flatten()
        .any(|field| field.contains('\0'))
        {
            return Err(invalid());
        }
        let terms = tokenizer.tokens(&row.fts_text).map_err(|_| invalid())?;
        row.fts_text = format!(" {terms} ");
        Ok(Self { index, id, row })
    }

    pub(super) fn bytes(&self) -> usize {
        self.row.record_json.len() + self.row.fts_text.len()
    }
}

const INSERT: &str = "
    INSERT INTO broker_audit.events (
        audit_id, node_id, ts_us, broker_request_id, agent_request_id, principal,
        service, scope_service, action, decision, reason_code, phase, token_id,
        token_class, grant_id, execution_context, upstream_status, upstream_duration_ms,
        remote, record_json, search_text
    )
    SELECT * FROM unnest(
        $1::uuid[], $2::text[], $3::bigint[], $4::text[], $5::text[], $6::text[],
        $7::text[], $8::text[], $9::text[], $10::text[], $11::text[], $12::text[],
        $13::text[], $14::text[], $15::text[], $16::text[], $17::bigint[], $18::bigint[],
        $19::text[], $20::text[], $21::text[]
    )
    ON CONFLICT (audit_id) DO NOTHING";

/// Return one match flag for each entry, preserving input order. A conflicting
/// ID carrying a different payload is never acknowledged as success.
pub(super) async fn insert(tx: &Transaction, events: &[Event]) -> Result<Vec<bool>, AuditError> {
    let ids: Vec<_> = events.iter().map(|event| event.id).collect();
    let payloads: Vec<_> = events
        .iter()
        .map(|event| event.row.record_json.as_str())
        .collect();
    macro_rules! column {
        ($field:ident, $kind:ident) => {
            (
                &events
                    .iter()
                    .map(|event| &event.row.$field)
                    .collect::<Vec<_>>(),
                Type::$kind,
            )
        };
    }
    let added = tx
        .execute_typed(
            INSERT,
            &[
                (&ids, Type::UUID_ARRAY),
                column!(node_id, TEXT_ARRAY),
                column!(ts_us, INT8_ARRAY),
                column!(broker_request_id, TEXT_ARRAY),
                column!(agent_request_id, TEXT_ARRAY),
                column!(principal, TEXT_ARRAY),
                column!(service, TEXT_ARRAY),
                column!(scope_service, TEXT_ARRAY),
                column!(action, TEXT_ARRAY),
                column!(decision, TEXT_ARRAY),
                column!(reason_code, TEXT_ARRAY),
                column!(phase, TEXT_ARRAY),
                column!(token_id, TEXT_ARRAY),
                column!(token_class, TEXT_ARRAY),
                column!(grant_id, TEXT_ARRAY),
                column!(execution_context, TEXT_ARRAY),
                column!(upstream_status, INT8_ARRAY),
                column!(upstream_duration_ms, INT8_ARRAY),
                column!(remote, TEXT_ARRAY),
                (&payloads, Type::TEXT_ARRAY),
                column!(fts_text, TEXT_ARRAY),
            ],
        )
        .await?;
    if added == events.len() as u64 {
        return Ok(vec![true; events.len()]);
    }
    // In READ COMMITTED a competing insert can cause a conflict even when
    // the conflicting row was invisible at statement start. Use a fresh
    // statement to compare exact bytes, including the originating node.
    let rows = tx
        .query_typed(
            "SELECT e.record_json IS NOT DISTINCT FROM candidate.payload
           FROM unnest($1::uuid[], $2::text[]) WITH ORDINALITY AS candidate(id, payload, position)
           LEFT JOIN broker_audit.events e ON e.audit_id = candidate.id
           ORDER BY candidate.position",
            &[(&ids, Type::UUID_ARRAY), (&payloads, Type::TEXT_ARRAY)],
        )
        .await?;
    if rows.len() != events.len() {
        return Err(AuditError::Schema);
    }
    rows.iter()
        .map(|row| row.try_get(0).map_err(|_| AuditError::Schema))
        .collect()
}

fn stale_session(error: &DriverError) -> bool {
    matches!(error.outcome(), Outcome::Unavailable | Outcome::NotApplied)
        && error.transient_connection_failure()
        && matches!(
            error.code().map(|state| state.code()),
            // Closed socket, absent connection, connection failure,
            // administrator termination or idle session timeout.
            None | Some("08003" | "08006" | "57P01" | "57P05")
        )
}

fn row_rejected(error: &AuditError) -> bool {
    let AuditError::Driver(error) = error else {
        return false;
    };
    matches!(error.outcome(), Outcome::Failed | Outcome::Refused)
        // Data exceptions or integrity constraint violations.
        && error.code().is_some_and(|state| {
            let code = state.code();
            code.starts_with("22") || code.starts_with("23")
        })
}

/// InvalidData is reserved for a rejected INSERT with confirmed rollback.
pub(super) async fn write(
    driver: &Driver,
    store_id: Uuid,
    events: &[Event],
    attempt: Attempt,
) -> io::Result<Vec<bool>> {
    let deadline = attempt.deadline();
    if Deadline::now() >= deadline {
        return Err(attempt.expired());
    }
    let epoch = driver.pool_epoch();
    let begin = || audit::begin_write(driver, store_id, Instant::from_std(deadline));
    let tx = match begin().await {
        // The dedicated writer may discover an idle disconnect only on use.
        // It has sent no event yet. Reconnect once if the driver discarded
        // the stale connection, repeating every schema and privilege check.
        Err(AuditError::Driver(error))
            if matches!(attempt, Attempt::Reveal(_))
                && stale_session(&error)
                && driver.pool_epoch() != epoch
                && Deadline::now() < deadline =>
        {
            begin().await.map_err(failure)?
        }
        result => result.map_err(failure)?,
    };
    if Deadline::now() >= deadline {
        let _ = tx.rollback().await;
        return Err(attempt.expired());
    }
    let matches = match insert(&tx, events).await {
        Ok(results) => results,
        Err(err) => {
            tx.rollback().await.map_err(|error| failure(error.into()))?;
            if row_rejected(&err) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "rejected audit event",
                ));
            }
            return Err(failure(err));
        }
    };
    tx.commit_if(|| Deadline::now() < deadline)
        .await
        .map_err(|err| {
            // The driver can decline dispatch at the final deadline check.
            // Preserve a lost COMMIT reply as an uncertain outcome.
            if err.outcome() == Outcome::NotApplied
                && err.code().is_none()
                && Deadline::now() >= deadline
            {
                attempt.expired()
            } else {
                failure(err.into())
            }
        })?;
    Ok(matches)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        postgresql::{audit::fixture, test_support::test_client},
        runtime::{
            AuditAppendEntry, AuditAppendKind, AuditHealthChange,
            audit_postgresql::{MAX_SPLITS, Storage},
            tests::test_audit_record,
        },
    };

    #[tokio::test]
    async fn server_rejected_row_isolated_after_rollback_preserves_neighbors_and_order() {
        let (db, config, id) = fixture().await;
        let records =
            ["left", "bad", "right"].map(|node| StampedAuditRecord::new(test_audit_record(), node));
        let expected = [records[0].audit_id.clone(), records[2].audit_id.clone()];
        tokio::task::spawn_blocking(move || {
            let mut storage = Storage::new(&config, id);
            let entries = records.each_ref().map(|record| AuditAppendEntry {
                record,
                deadline: None,
                kind: AuditAppendKind::Regular,
            });
            // Exercise the real table CHECK without altering the approved
            // catalog. Normal preparation can only emit valid decisions.
            // With just one split left, stop at the rejected right half.
            // A full allowance isolates the bad row and saves its neighbor.
            for limit in [1, MAX_SPLITS] {
                let mut prepared: Vec<_> = entries
                    .iter()
                    .enumerate()
                    .map(|(i, entry)| storage.prepare_event(i, entry).unwrap())
                    .collect();
                prepared[1].row.decision = "invalid";
                let mut results = [None, None, None];
                let mut remaining = limit;
                storage.flush(
                    &mut prepared,
                    &entries,
                    &mut results,
                    Attempt::for_entries(&entries),
                    &mut remaining,
                );
                assert_eq!(remaining, limit.saturating_sub(2));
                let [left, rejected, right] = results.map(Option::unwrap);
                left.result.unwrap();
                assert_eq!(
                    rejected.result.unwrap_err().kind(),
                    io::ErrorKind::InvalidData
                );
                assert_eq!(rejected.health, AuditHealthChange::default());
                if limit == 1 {
                    assert_eq!(right.result.unwrap_err().kind(), io::ErrorKind::InvalidData);
                } else {
                    right.result.unwrap();
                }
            }
        })
        .await
        .unwrap();
        let rows = test_client(db.config())
            .await
            .query(
                "SELECT audit_id::text FROM broker_audit.events ORDER BY node_id",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(
            rows.into_iter()
                .map(|row| row.get::<_, String>(0))
                .collect::<Vec<_>>(),
            expected
        );
    }
}

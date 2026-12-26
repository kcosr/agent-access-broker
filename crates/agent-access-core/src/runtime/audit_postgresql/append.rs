//! One bounded INSERT and, only on conflict, one fresh read in the same
//! READ COMMITTED transaction. Another node may still be finishing a commit
//! when this writer retries the original immutable event.
use std::{io, time::Instant as Deadline};

use tokio::time::Instant;
use tokio_postgres::types::Type;
use uuid::Uuid;

use super::{Tokenizer, failure};
use crate::{
    postgresql::{
        audit::{self, AuditError},
        driver::{Driver, Transaction},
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

pub(super) async fn write(
    driver: &Driver,
    store_id: Uuid,
    events: &[Event],
    deadline: Deadline,
) -> io::Result<Vec<bool>> {
    let tx = audit::begin_write(driver, store_id, Instant::from_std(deadline))
        .await
        .map_err(failure)?;
    if Deadline::now() >= deadline {
        let _ = tx.rollback().await;
        return Err(io::ErrorKind::TimedOut.into());
    }
    let matches = match insert(&tx, events).await {
        Ok(results) => results,
        Err(err) => {
            let _ = tx.rollback().await;
            return Err(failure(err));
        }
    };
    tx.commit_if(|| Deadline::now() < deadline)
        .await
        .map_err(|err| failure(err.into()))?;
    Ok(matches)
}

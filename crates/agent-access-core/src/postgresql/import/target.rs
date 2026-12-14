//! A copy owns a fresh target across short, guarded commits. Loading never
//! creates a ledger row. There is no resume path and no automatic clean-up.

use std::time::Duration;

use tokio::time::Instant;
use tokio_postgres::types::Type;
use uuid::Uuid;

use crate::postgresql::{
    deployment::DeploymentApproval,
    driver::{Class, Driver, Transaction},
    ownership::{self, TermId},
    schema::{self, SchemaInfo},
};

use super::{
    Counters, ImportError, Result,
    row::{Bind, Cell, Fingerprint, Table},
    source::{Batch, PAGE_BYTES, PAGE_ROWS, Plan},
};

pub(super) struct Target<'a> {
    driver: &'a Driver,
    approval: &'a DeploymentApproval,
    term: TermId,
    initial_catalog: [u8; 32],
}

/// Every page runs under an exclusive transaction lock. A fresh ownership
/// renewal also covers pages that only read data. Stop before the 30s lease
/// could expire, even if a server operation finishes very late.
struct Page {
    tx: Transaction,
    deadline: Instant,
}

impl Page {
    const BUDGET: Duration = Duration::from_secs(20);

    async fn begin(driver: &Driver) -> Result<Self> {
        // Include checkout and advisory lock waits in the same bounded page.
        // Set both server limits *before* the lease statement. A slow server
        // cannot keep a disconnected loader's statement or idle transaction
        // open for the driver's longer general offline budget.
        let deadline = Instant::now() + Self::BUDGET;
        let tx = driver.begin_until(Class::Offline, deadline).await?;
        tx.batch_execute(
            "SET LOCAL statement_timeout='10s';
             SET LOCAL idle_in_transaction_session_timeout='5s'",
        )
        .await?;
        Ok(Self { tx, deadline })
    }

    fn require_lease(&self, lifetime: Duration) -> Result<()> {
        // The server returns a duration from its sampled claim/renewal.
        // Never compare a server timestamp with a client wall clock.
        if lifetime < Self::BUDGET + Duration::from_secs(10) || Instant::now() >= self.deadline {
            return Err(ImportError::Ownership);
        }
        Ok(())
    }

    async fn commit(self, term: TermId) -> Result<()> {
        ownership::check(&self.tx, term).await?;
        self.tx.commit_if(|| Instant::now() < self.deadline).await?;
        Ok(())
    }
}

impl<'a> Target<'a> {
    pub async fn start(driver: &'a Driver, approval: &'a DeploymentApproval) -> Result<Self> {
        let page = Page::begin(driver).await?;
        schema::bootstrap(&page.tx, approval).await?;
        let initial_catalog = schema::catalog(&page.tx).await?;
        let (term, lifetime) = ownership::claim_for(&page.tx, Uuid::new_v4(), "offline-import")
            .await?
            .ok_or(ImportError::Ownership)?;
        page.require_lease(lifetime)?;
        page.commit(term).await?;
        Ok(Self {
            driver,
            approval,
            term,
            initial_catalog,
        })
    }

    async fn page(&self) -> Result<Page> {
        let page = Page::begin(self.driver).await?;
        page.require_lease(ownership::renew(&page.tx, self.term).await?)?;
        if DeploymentApproval::read(&page.tx).await? != *self.approval
            || page
                .tx
                .query_typed_opt("SELECT 1 FROM main.schema_migrations LIMIT 1", &[])
                .await?
                .is_some()
        {
            return Err(ImportError::Target);
        }
        Ok(page)
    }

    pub async fn write(&self, batch: Batch) -> Result<()> {
        let count = batch.rows.len();
        let width = batch.table.columns.len();
        let mut bindings: Vec<Bind<'_>> = Vec::with_capacity(count * width);
        let mut sql = format!(
            "INSERT INTO main.{} ({}) VALUES ",
            batch.table.name,
            batch.table.fields()
        );
        for (i, row) in batch.rows.iter().enumerate() {
            if i > 0 {
                sql.push(',');
            }
            sql.push('(');
            for (index, cell) in row.iter().enumerate() {
                if index > 0 {
                    sql.push(',');
                }
                bindings.push(cell.bind());
                sql.push('$');
                sql.push_str(&bindings.len().to_string());
            }
            sql.push(')');
        }
        let page = self.page().await?;
        let written =
            page.tx
                .execute_typed(&sql, &bindings)
                .await
                .map_err(|error| {
                    // SQLite cannot predict PostgreSQL's index tuple limits, which
                    // depend on server page size and compression. Identify the range
                    // on a data, constraint or limit error without exposing keys.
                    if error.code().is_some_and(|state| {
                        matches!(state.code().get(..2), Some("22" | "23" | "54"))
                    }) {
                        ImportError::RejectedPage {
                            table: batch.table.name.clone(),
                            first: batch.first_row,
                            last: batch.first_row + count as u64 - 1,
                        }
                    } else {
                        ImportError::Driver(error)
                    }
                })?;
        if written != count as u64 {
            return Err(ImportError::Target);
        }
        page.commit(self.term).await
    }

    async fn install(&self, counters: &Counters) -> Result<[u8; 32]> {
        let page = self.page().await?;
        if schema::catalog(&page.tx).await? != self.initial_catalog {
            return Err(ImportError::Target);
        }
        sequence_positions(&page.tx, counters, true).await?;
        schema::install_triggers(&page.tx).await?;
        let catalog = schema::catalog(&page.tx).await?;
        page.commit(self.term).await?;
        Ok(catalog)
    }

    /// Compare complete primary-key pages. A cursor lives only in Rust, so the
    /// next page can run on a different connection and a new backend.
    async fn compare_table(
        &self,
        table: &Table,
        largest: usize,
        expected: &super::TableFingerprint,
    ) -> Result<()> {
        let mut fingerprint = Fingerprint::new(table);
        let limit = (PAGE_BYTES / largest.max(1)).clamp(1, PAGE_ROWS);
        let key = table.order();
        let select = format!("SELECT {} FROM main.{}", table.fields(), table.name);
        let order = format!(" ORDER BY {key} LIMIT {limit}");
        let first = format!("{select}{order}");
        let parameters = (1..=table.key.len())
            .map(|i| format!("${i}"))
            .collect::<Vec<_>>()
            .join(",");
        let next = format!("{select} WHERE ({key}) > ({parameters}){order}");
        let mut cursor = Vec::<Cell>::new();
        loop {
            let page = self.page().await?;
            let sql = if cursor.is_empty() { &first } else { &next };
            let args = cursor.iter().map(Cell::bind).collect::<Vec<_>>();
            let rows = page.tx.query_typed(sql, &args).await?;
            page.commit(self.term).await?;
            for row in &rows {
                let cells = table
                    .columns
                    .iter()
                    .enumerate()
                    .map(|(index, col)| Cell::from_target(row, index, col.kind))
                    .collect::<Result<Vec<_>>>()?;
                fingerprint.row(&cells);
            }
            if rows.len() < limit {
                break;
            }
            let last = rows.last().ok_or(ImportError::Target)?;
            cursor = table
                .key
                .iter()
                .map(|&i| Cell::from_target(last, i, table.columns[i].kind))
                .collect::<Result<Vec<_>>>()?;
        }
        if fingerprint.finish(table) != *expected {
            return Err(ImportError::Mismatch(table.name.clone()));
        }
        Ok(())
    }

    pub async fn finish(self, plan: &Plan) -> Result<SchemaInfo> {
        let expected = self.install(&plan.report.counters).await?;
        for (i, table) in plan.tables.iter().enumerate() {
            self.compare_table(table, plan.max_row_bytes[i], &plan.report.tables[i])
                .await?;
        }
        let verification = self.page().await?;
        schema::integrity(&verification.tx).await?;
        verification.commit(self.term).await?;

        let Page { tx, deadline } = self.page().await?;
        if schema::catalog(&tx).await? != expected {
            return Err(ImportError::Target);
        }
        sequence_positions(&tx, &plan.report.counters, false).await?;
        ownership::check(&tx, self.term).await?;
        let info = schema::seal(&tx, expected).await?;
        ownership::surrender(&tx, self.term).await?;
        if Instant::now() >= deadline {
            return Err(ImportError::Ownership);
        }
        Ok(schema::commit(
            tx,
            self.driver,
            self.approval,
            self.term.generation,
            info,
            || Instant::now() < deadline,
        )
        .await?)
    }
}

async fn sequence_positions(tx: &Transaction, counters: &Counters, restore: bool) -> Result<()> {
    for (sequence, high) in [
        (
            "main.oidc_authorization_flows_flow_sequence_seq",
            counters.flow,
        ),
        (
            "main.application_authorization_requests_request_sequence_seq",
            counters.request,
        ),
    ] {
        let next = high.checked_add(1).ok_or(ImportError::Sequence)?;
        if restore {
            // ALTER SEQUENCE RESTART is transactional. Its grammar does not
            // accept bind variables. Only these constants and an i64 enter it.
            tx.batch_execute(&format!("ALTER SEQUENCE {sequence} RESTART WITH {next}"))
                .await?;
        }
        let row = tx
            .query_typed_one(
                &format!("SELECT last_value=$1 AND NOT is_called FROM {sequence}"),
                &[(&next, Type::INT8)],
            )
            .await?;
        if !row
            .try_get::<_, bool>(0)
            .map_err(|_| ImportError::Sequence)?
        {
            return Err(ImportError::Sequence);
        }
    }
    Ok(())
}

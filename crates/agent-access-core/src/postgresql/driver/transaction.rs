use futures_util::TryStreamExt;
use std::{
    fmt,
    future::Future,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    task::JoinHandle,
    time::{Instant, sleep_until, timeout_at},
};
use tokio_postgres::{
    Row,
    types::{ToSql, Type},
};

use super::{Class, DriverError, UsageLookup, dispatch, pool::Lease, sql};

type Result<T> = std::result::Result<T, DriverError>;
type Params<'a> = &'a [(&'a (dyn ToSql + Sync), Type)];

/// A normal COMMIT in an aborted transaction can acknowledge a ROLLBACK.
/// The preliminary savepoint must succeed in the same simple-query message
/// before COMMIT can run. The driver awaits ReadyForQuery for the full batch.
const FINISH: &str = "SAVEPOINT broker_final; RELEASE SAVEPOINT broker_final; COMMIT";

#[derive(Clone)]
pub(crate) struct CommitWitness(Arc<AtomicBool>);

impl CommitWitness {
    /// An abandoned waiter cannot infer rollback once this becomes true.
    pub(crate) fn possibly_sent(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

struct State {
    /// Taken while an operation is in flight. Cancelling that operation drops
    /// the checkout and permanently prevents further SQL on this transaction.
    socket: Option<Lease>,
    error: Option<DriverError>,
    #[cfg(test)]
    depth: u32,
    sealed: bool,
}

pub(crate) struct Transaction {
    class: Class,
    deadline: Instant,
    state: Arc<Mutex<State>>,
    witness: CommitWitness,
    watchdog: JoinHandle<()>,
}

impl fmt::Debug for Transaction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Transaction")
            .field("class", &self.class)
            .finish_non_exhaustive()
    }
}

impl Drop for Transaction {
    fn drop(&mut self) {
        self.watchdog.abort();
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Action {
    Statement,
    #[cfg(test)]
    Savepoint,
    #[cfg(test)]
    RollbackTo,
    #[cfg(test)]
    Release,
    Commit,
    Rollback,
}

impl Action {
    fn can_recover(self) -> bool {
        #[cfg(test)]
        if self == Self::RollbackTo {
            return true;
        }
        self == Self::Rollback
    }
}

impl Transaction {
    pub(super) async fn begin(lease: Lease, class: Class, deadline: Instant) -> Result<Self> {
        let abort = lease.abort_handle();
        let state = Arc::new(Mutex::new(State {
            socket: Some(lease),
            error: None,
            #[cfg(test)]
            depth: 0,
            sealed: false,
        }));
        let witness = CommitWitness(Arc::new(AtomicBool::new(false)));
        let watchdog = tokio::spawn({
            let state = Arc::downgrade(&state);
            let witness = witness.clone();
            async move {
                sleep_until(deadline).await;
                let Some(state) = state.upgrade() else { return };
                let idle = {
                    let mut current = state.lock().expect("transaction state");
                    if current.sealed {
                        return;
                    }
                    current.sealed = true;
                    current
                        .error
                        .get_or_insert_with(|| DriverError::deadline(witness.possibly_sent()));
                    abort.abort();
                    current.socket.take()
                };
                drop(idle);
            }
        });
        let tx = Self {
            class,
            deadline,
            state,
            witness,
            watchdog,
        };
        if let Err(error) = tx
            .command(Action::Statement, &sql::begin(class), || true)
            .await
        {
            // A guard timeout aborts the open transaction, even though
            // the caller has not received it yet. Reuse the connection
            // only after ROLLBACK succeeds. Transport failures seal it.
            let _ = tx.rollback().await;
            return Err(error);
        }
        Ok(tx)
    }

    pub(crate) fn class(&self) -> Class {
        self.class
    }

    pub(crate) fn commit_witness(&self) -> CommitWitness {
        self.witness.clone()
    }

    fn acquire(&self, action: Action, permitted: impl FnOnce() -> bool) -> Result<Lease> {
        let mut state = self.state.lock().expect("transaction state");
        if state.sealed {
            return Err(state.error.clone().unwrap_or_else(DriverError::not_applied));
        }
        if let Some(first) = &state.error
            && !action.can_recover()
        {
            return Err(first.clone());
        }
        #[cfg(test)]
        if matches!(action, Action::RollbackTo | Action::Release) && state.depth == 0 {
            return Err(state.error.get_or_insert_with(DriverError::failed).clone());
        }
        let Some(socket) = state.socket.take() else {
            state.sealed = true;
            return Err(state
                .error
                .get_or_insert_with(DriverError::not_applied)
                .clone());
        };
        if Instant::now() >= self.deadline {
            state.sealed = true;
            return Err(DriverError::deadline(false));
        }
        if action == Action::Commit {
            // The watchdog takes this same lock. A sealed or expired owner
            // cannot subsequently hand a COMMIT to the protocol task.
            if !permitted() || Instant::now() >= self.deadline {
                state.sealed = true;
                return Err(DriverError::not_applied());
            }
            self.witness.0.store(true, Ordering::Release);
        }
        Ok(socket)
    }

    fn reject_command(&self) -> DriverError {
        let mut state = self.state.lock().expect("transaction state");
        state.error.get_or_insert_with(DriverError::failed).clone()
    }

    fn statement(&self, sql: &str) -> Result<Lease> {
        if !sql::permitted(sql) {
            return Err(self.reject_command());
        }
        self.acquire(Action::Statement, || true)
    }

    async fn wait<T>(
        &self,
        action: Action,
        future: impl Future<Output = std::result::Result<T, tokio_postgres::Error>>,
    ) -> Result<T> {
        let deadline = if action == Action::Rollback {
            self.deadline.min(Instant::now() + Duration::from_secs(1))
        } else {
            self.deadline
        };
        let committing = action == Action::Commit;
        match timeout_at(deadline, future).await {
            Ok(Ok(value)) => Ok(value),
            Ok(Err(error)) => Err(DriverError::sql(error, committing)),
            Err(_) => Err(DriverError::deadline(committing)),
        }
    }

    fn complete<T>(&self, lease: Lease, action: Action, result: Result<T>) -> Result<T> {
        let mut state = self.state.lock().expect("transaction state");
        if state.sealed {
            let error = state.error.clone().unwrap_or_else(DriverError::not_applied);
            drop(state);
            if error.invalidates_pool() {
                lease.invalidate()
            }
            return Err(error);
        }
        let terminal = matches!(action, Action::Commit | Action::Rollback);
        match result {
            Err(err) => {
                if terminal || err.invalidates_pool() {
                    state.sealed = true;
                    state.error.get_or_insert(err.clone());
                    drop(state);
                    if err.invalidates_pool() {
                        lease.invalidate()
                    }
                } else {
                    state.error.get_or_insert(err.clone());
                    state.socket = Some(lease);
                }
                Err(err)
            }
            Ok(value) if terminal => {
                state.sealed = true;
                drop(state);
                lease.return_idle();
                Ok(value)
            }
            Ok(value) => {
                #[cfg(test)]
                match action {
                    Action::Savepoint => state.depth += 1,
                    Action::RollbackTo => state.error = None,
                    Action::Release => state.depth -= 1,
                    _ => {}
                }
                state.socket = Some(lease);
                Ok(value)
            }
        }
    }

    /// BEGIN and its shared advisory guard have already succeeded. Queue
    /// the authority read before the fixed row lock, in the same order as
    /// separate calls. Never queue usage writes or COMMIT behind either.
    pub(in crate::postgresql) async fn usage_snapshot(
        &self,
        holder: uuid::Uuid,
        generation: i64,
        lookup: UsageLookup<'_>,
    ) -> Result<dispatch::ReadPair> {
        if self.class() != Class::Usage {
            return Err(self.reject_command());
        }
        let lease = self.acquire(Action::Statement, || true)?;
        let exchange = Box::pin(async {
            let client = lease.client();
            let (authority, selection) = tokio::join!(
                biased;
                dispatch::authority(client, holder, generation),
                lookup.lock(client),
            );
            Ok((authority?, selection))
        });
        let result = self
            .wait(Action::Statement, exchange)
            .await
            .and_then(|(row, selection)| {
                Ok((
                    dispatch::primary(row)?,
                    selection.map_err(|error| DriverError::sql(error, false)),
                ))
            });
        match result {
            Err(error) => self.complete(lease, Action::Statement, Err(error)),
            Ok((authority, selection)) => {
                // Latch the second error like any other statement error.
                // A known authority mismatch still takes precedence when
                // the local gate examines this pair.
                let lookup = self.complete(lease, Action::Statement, selection);
                Ok(dispatch::ReadPair { authority, lookup })
            }
        }
    }

    async fn command(
        &self,
        action: Action,
        sql: &str,
        permitted: impl FnOnce() -> bool,
    ) -> Result<()> {
        let lease = self.acquire(action, permitted)?;
        let result = self.wait(action, lease.client().batch_execute(sql)).await;
        self.complete(lease, action, result)
    }

    pub(crate) async fn query_typed(&self, sql: &str, params: Params<'_>) -> Result<Vec<Row>> {
        let lease = self.statement(sql)?;
        let result = self
            .wait(Action::Statement, lease.client().query_typed(sql, params))
            .await;
        self.complete(lease, Action::Statement, result)
    }

    /// Visit a fixed preload query without buffering its result set.
    /// The visitor must bound the bytes and rows it retains. Refusal or
    /// cancellation discards this connection and ends the transaction.
    #[cfg(test)]
    pub(crate) async fn stream<E: From<DriverError>>(
        &self,
        sql: &str,
        mut visit: impl FnMut(Row) -> std::result::Result<(), E>,
    ) -> std::result::Result<(), E> {
        if self.class != Class::Preload {
            return Err(self.reject_command().into());
        }
        let lease = self.statement(sql)?;
        let result = self
            .wait(Action::Statement, async {
                let rows = lease
                    .client()
                    .query_typed_raw::<&(dyn ToSql + Sync), _>(sql, [])
                    .await?;
                let mut rows = std::pin::pin!(rows);
                let mut batch = 0;
                while let Some(row) = rows.try_next().await? {
                    if let Err(error) = visit(row) {
                        return Ok(Some(error));
                    }
                    // Buffered rows may never return Pending. Give timers
                    // and lease renewal a turn even on a single worker.
                    batch += 1;
                    if batch == 256 {
                        batch = 0;
                        tokio::task::yield_now().await;
                    }
                }
                Ok(None)
            })
            .await;
        match result {
            Ok(Some(error)) => {
                // The server may still be streaming. A ROLLBACK queued
                // behind unread rows can time out and invalidate healthy
                // pools. Close only this read-only checkout instead.
                self.state.lock().expect("transaction state").sealed = true;
                drop(lease);
                Err(error)
            }
            result => self
                .complete(lease, Action::Statement, result.map(drop))
                .map_err(E::from),
        }
    }

    /// Pipeline fixed preload queries in order without buffering their result
    /// sets. Every query must return only built-in PostgreSQL column types so
    /// row description decoding never triggers nested typeinfo queries on the
    /// pipelined connection. The visitor receives `(query_index, row)` strictly
    /// in query order `0..queries.len()` and must bound the bytes and rows it
    /// retains. Any visitor refusal, server error, or cancellation seals this
    /// transaction and discards this checkout without invalidating other pools
    /// unless the underlying fault invalidates the pool.
    pub(crate) async fn stream_batch<E: From<DriverError>>(
        &self,
        queries: &[&str],
        mut visit: impl FnMut(usize, Row) -> std::result::Result<(), E>,
    ) -> std::result::Result<(), E> {
        if self.class != Class::Preload {
            return Err(self.reject_command().into());
        }
        for sql in queries {
            if !sql::permitted(sql) {
                return Err(self.reject_command().into());
            }
        }
        let lease = self.acquire(Action::Statement, || true)?;
        if queries.is_empty() {
            return self
                .complete(lease, Action::Statement, Ok(()))
                .map_err(E::from);
        }
        let result = self
            .wait(Action::Statement, async {
                let client = lease.client();
                let mut pending = queries
                    .iter()
                    .map(|sql| Box::pin(client.query_typed_raw::<&(dyn ToSql + Sync), _>(sql, [])))
                    .collect::<Vec<_>>();
                let mut ready: Vec<
                    Option<std::result::Result<tokio_postgres::RowStream, tokio_postgres::Error>>,
                > = (0..pending.len()).map(|_| None).collect();
                // First poll sends every unnamed Parse+Bind+Describe+Execute+Sync
                // in one pipelined burst before awaiting Query 0's RowDescription.
                // Capture every ready result (including errors) and consume them
                // strictly in query order 0..N so a trailing query's 25P02 error
                // can never mask an earlier query's root failure or its pool fault.
                std::future::poll_fn(|cx| {
                    for (fut, slot) in pending.iter_mut().zip(ready.iter_mut()) {
                        if let std::task::Poll::Ready(result) = fut.as_mut().poll(cx) {
                            *slot = Some(result);
                        }
                    }
                    std::task::Poll::Ready(())
                })
                .await;
                let mut batch = 0usize;
                for (query_index, (fut, slot)) in pending.into_iter().zip(ready).enumerate() {
                    let rows = match slot {
                        Some(result) => result?,
                        None => fut.await?,
                    };
                    let mut rows = std::pin::pin!(rows);
                    while let Some(row) = rows.try_next().await? {
                        if let Err(error) = visit(query_index, row) {
                            return Ok(Some(error));
                        }
                        // Buffered rows may never return Pending. Give timers
                        // and lease renewal a turn even on a single worker.
                        batch += 1;
                        if batch == 256 {
                            batch = 0;
                            tokio::task::yield_now().await;
                        }
                    }
                }
                Ok(None)
            })
            .await;
        match result {
            Ok(Some(error)) => {
                // Remaining pipelined queries or rows may still be in flight.
                // Close only this read-only checkout instead of queuing a
                // ROLLBACK behind unread responses.
                self.state.lock().expect("transaction state").sealed = true;
                drop(lease);
                Err(error)
            }
            Err(error) => {
                // A SQL error on an earlier pipelined query leaves trailing
                // queries in flight on this socket. Seal the transaction,
                // latch the first error, and discard only this checkout unless
                // the fault itself invalidates the pool.
                let mut state = self.state.lock().expect("transaction state");
                let was_sealed = state.sealed;
                state.sealed = true;
                let effective = if was_sealed {
                    state.error.clone().unwrap_or(error)
                } else {
                    state.error.get_or_insert(error.clone());
                    error
                };
                drop(state);
                if effective.invalidates_pool() {
                    lease.invalidate();
                } else {
                    drop(lease);
                }
                Err(effective.into())
            }
            Ok(None) => self
                .complete(lease, Action::Statement, Ok(()))
                .map_err(E::from),
        }
    }

    pub(crate) async fn query_typed_one(&self, sql: &str, params: Params<'_>) -> Result<Row> {
        let lease = self.statement(sql)?;
        let result = self
            .wait(
                Action::Statement,
                lease.client().query_typed_one(sql, params),
            )
            .await;
        self.complete(lease, Action::Statement, result)
    }

    pub(crate) async fn query_typed_opt(
        &self,
        sql: &str,
        params: Params<'_>,
    ) -> Result<Option<Row>> {
        let lease = self.statement(sql)?;
        let result = self
            .wait(
                Action::Statement,
                lease.client().query_typed_opt(sql, params),
            )
            .await;
        self.complete(lease, Action::Statement, result)
    }

    pub(crate) async fn execute_typed(&self, sql: &str, params: Params<'_>) -> Result<u64> {
        let lease = self.statement(sql)?;
        let result = self
            .wait(Action::Statement, lease.client().execute_typed(sql, params))
            .await;
        self.complete(lease, Action::Statement, result)
    }

    /// For trusted schema SQL. All application values must use typed binds.
    pub(crate) async fn batch_execute(&self, sql: &str) -> Result<()> {
        for statement in sql::batch(sql).ok_or_else(|| self.reject_command())? {
            self.execute_typed(statement, &[]).await?;
        }
        Ok(())
    }

    /// Constraint tests can inspect a failed statement and continue the
    /// same transaction. Production callers must roll back the whole unit.
    #[cfg(test)]
    pub(crate) async fn savepoint(&self) -> Result<()> {
        self.command(Action::Savepoint, "SAVEPOINT broker_nested", || true)
            .await
    }

    /// Roll back through the innermost savepoint. Release it explicitly
    /// after handling the error. PostgreSQL keeps the savepoint active.
    #[cfg(test)]
    pub(crate) async fn rollback_to(&self) -> Result<()> {
        self.command(
            Action::RollbackTo,
            "ROLLBACK TO SAVEPOINT broker_nested",
            || true,
        )
        .await
    }

    #[cfg(test)]
    pub(crate) async fn release_savepoint(&self) -> Result<()> {
        self.command(Action::Release, "RELEASE SAVEPOINT broker_nested", || true)
            .await
    }

    pub(crate) async fn rollback(self) -> Result<()> {
        self.command(Action::Rollback, "ROLLBACK", || true).await
    }

    pub(crate) async fn commit(self) -> Result<()> {
        let permitted = !self.class.needs_permit();
        self.commit_if(|| permitted).await
    }

    pub(crate) async fn commit_if(self, permitted: impl FnOnce() -> bool) -> Result<()> {
        let result = self.command(Action::Commit, FINISH, permitted).await;
        if self.class.read_only() {
            result.map_err(DriverError::read_only_commit)
        } else {
            result
        }
    }
}

#[cfg(test)]
#[tokio::test]
async fn checked_finish_detects_an_aborted_backend_even_without_the_local_latch() {
    use super::Driver;
    use crate::postgresql::test_support::Database;
    use tokio_postgres::{SimpleQueryMessage, error::SqlState};

    let db = Database::new().await;
    let driver = Driver::new(db.config());
    for checked in [false, true] {
        let tx = driver.begin(Class::Offline).await.unwrap();
        // Deliberately bypass the local first-error latch to exercise the
        // backend's response to finishing an already failed transaction.
        let lease = tx.acquire(Action::Statement, || true).unwrap();
        let client = lease.client();
        let err = client.batch_execute("SELECT 1/0").await.unwrap_err();
        assert_eq!(err.code(), Some(&SqlState::DIVISION_BY_ZERO));
        if checked {
            tx.state.lock().unwrap().socket = Some(lease);
            let failure = tx.commit().await.unwrap_err();
            assert_eq!(failure.code(), Some(&SqlState::IN_FAILED_SQL_TRANSACTION));
        } else {
            // A plain COMMIT returns success despite the implicit rollback.
            let tags = client.simple_query("COMMIT").await.unwrap();
            assert!(matches!(
                tags.as_slice(),
                [SimpleQueryMessage::CommandComplete(0)]
            ));
        }
    }
}

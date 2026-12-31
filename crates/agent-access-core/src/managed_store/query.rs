//! Typed query primitives shared by the managed domains. Values are always
//! parameters of a PostgreSQL extended query. Booleans in the business schema
//! are constrained bigint flags. Boolean *expressions* return native bools.

use super::{
    ManagedStore, ManagedStoreError,
    request_snapshot::{Cache, Change, Revision},
    sql_unavailable,
};
use crate::postgresql::{
    driver::{Class, Driver, DriverError, Outcome, Transaction, UsageLookup},
    ownership::{OwnershipError, Permit, TermId},
    schema::PolicyVersions,
};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU8, Ordering},
};
use tokio_postgres::{
    Row,
    types::{ToSql, Type},
};
use uuid::Uuid;

pub(super) enum Argument<'a> {
    Integer(Option<i64>),
    Text(Option<&'a str>),
    Bytes(Option<&'a [u8]>),
    Integers(Option<&'a [i64]>),
    Texts(Option<&'a [String]>),
    ByteArrays(Option<&'a [Vec<u8>]>),
    Id(Option<Uuid>),
    Overflow,
}

pub(super) trait Bind {
    fn argument(value: Option<&Self>) -> Argument<'_>;
}
impl<T: Bind + ?Sized> Bind for &T {
    fn argument(v: Option<&Self>) -> Argument<'_> {
        T::argument(v.copied())
    }
}
impl<T: Bind> Bind for Option<T> {
    fn argument(v: Option<&Self>) -> Argument<'_> {
        T::argument(v.and_then(Option::as_ref))
    }
}
impl Bind for Uuid {
    fn argument(v: Option<&Self>) -> Argument<'_> {
        Argument::Id(v.copied())
    }
}
impl Bind for String {
    fn argument(v: Option<&Self>) -> Argument<'_> {
        Argument::Text(v.map(String::as_str))
    }
}
impl Bind for str {
    fn argument(v: Option<&Self>) -> Argument<'_> {
        Argument::Text(v)
    }
}
impl Bind for Vec<u8> {
    fn argument(v: Option<&Self>) -> Argument<'_> {
        Argument::Bytes(v.map(Vec::as_slice))
    }
}
impl Bind for Vec<i64> {
    fn argument(v: Option<&Self>) -> Argument<'_> {
        Argument::Integers(v.map(Vec::as_slice))
    }
}
impl Bind for Vec<String> {
    fn argument(v: Option<&Self>) -> Argument<'_> {
        Argument::Texts(v.map(Vec::as_slice))
    }
}
impl Bind for Vec<Vec<u8>> {
    fn argument(v: Option<&Self>) -> Argument<'_> {
        Argument::ByteArrays(v.map(Vec::as_slice))
    }
}
impl Bind for [u8] {
    fn argument(v: Option<&Self>) -> Argument<'_> {
        Argument::Bytes(v)
    }
}
impl<const N: usize> Bind for [u8; N] {
    fn argument(v: Option<&Self>) -> Argument<'_> {
        Argument::Bytes(v.map(|v| v.as_slice()))
    }
}
macro_rules! bind_int {
    ($($t:ty),+) => {$(
        impl Bind for $t {
            fn argument(v: Option<&Self>) -> Argument<'_> {
                Argument::Integer(v.copied().map(i64::from))
            }
        }
    )+};
}
bind_int!(i8, i16, i32, i64, u8, u16, u32, bool);
impl Bind for u64 {
    fn argument(v: Option<&Self>) -> Argument<'_> {
        match v.copied().map(i64::try_from).transpose() {
            Ok(value) => Argument::Integer(value),
            Err(_) => Argument::Overflow,
        }
    }
}
impl Bind for usize {
    fn argument(v: Option<&Self>) -> Argument<'_> {
        match v.copied().map(i64::try_from).transpose() {
            Ok(value) => Argument::Integer(value),
            Err(_) => Argument::Overflow,
        }
    }
}

pub(super) fn arg<T: Bind + ?Sized>(value: &T) -> Argument<'_> {
    T::argument(Some(value))
}
macro_rules! bind {
    ($($value:expr),* $(,)?) => {
        &[$($crate::managed_store::query::arg(&$value)),*]
    };
}
pub(super) use bind;

type Typed<'a> = (&'a (dyn ToSql + Sync), Type);
fn typed<'a>(values: &'a [Argument<'_>]) -> Result<Vec<Typed<'a>>, DriverError> {
    values
        .iter()
        .map(|v| -> Result<Typed<'_>, DriverError> {
            Ok(match v {
                Argument::Text(value) => (value, Type::TEXT),
                Argument::Bytes(value) => (value, Type::BYTEA),
                Argument::Integers(value) => (value, Type::INT8_ARRAY),
                Argument::Texts(value) => (value, Type::TEXT_ARRAY),
                Argument::ByteArrays(value) => (value, Type::BYTEA_ARRAY),
                Argument::Integer(value) => (value, Type::INT8),
                Argument::Id(value) => (value, Type::UUID),
                Argument::Overflow => return Err(DriverError::failed()),
            })
        })
        .collect()
}

pub(super) struct Record(pub(super) Row);
pub(super) trait Decode: Sized {
    fn column(row: &Row, index: usize) -> Result<Option<Self>, DriverError>;
}
impl<T: Decode> Decode for Option<T> {
    fn column(row: &Row, index: usize) -> Result<Option<Self>, DriverError> {
        Ok(Some(T::column(row, index)?))
    }
}
macro_rules! decode {
    ($($t:ty),+) => {$(
        impl Decode for $t {
            fn column(row: &Row, index: usize) -> Result<Option<Self>, DriverError> {
                row.try_get(index).map_err(|_| DriverError::failed())
            }
        }
    )+};
}
decode!(String, Vec<u8>, Vec<String>, Vec<i64>);
impl Decode for i64 {
    fn column(row: &Row, index: usize) -> Result<Option<Self>, DriverError> {
        let column = row.columns().get(index).ok_or_else(DriverError::failed)?;
        match *column.type_() {
            Type::INT4 => row
                .try_get::<_, Option<i32>>(index)
                .map(|v| v.map(i64::from)),
            Type::BOOL => row
                .try_get::<_, Option<bool>>(index)
                .map(|v| v.map(i64::from)),
            _ => row.try_get(index),
        }
        .map_err(|_| DriverError::failed())
    }
}
macro_rules! checked_column {
    ($($t:ty),+) => {$(
        impl Decode for $t {
            fn column(row: &Row, index: usize) -> Result<Option<Self>, DriverError> {
                i64::column(row, index)?
                    .map(<$t>::try_from)
                    .transpose()
                    .map_err(|_| DriverError::failed())
            }
        }
    )+};
}
checked_column!(i32, u8, u16, u32, u64, usize);

impl Decode for bool {
    fn column(row: &Row, index: usize) -> Result<Option<Self>, DriverError> {
        match i64::column(row, index)? {
            None => Ok(None),
            Some(0) => Ok(Some(false)),
            Some(1) => Ok(Some(true)),
            Some(_) => Err(DriverError::failed()),
        }
    }
}

impl Record {
    pub(super) fn get<T: Decode>(&self, index: usize) -> Result<T, DriverError> {
        T::column(&self.0, index)?.ok_or_else(DriverError::failed)
    }
}

pub(super) type Rows<T> = std::vec::IntoIter<Result<T, DriverError>>;
pub(super) type Decoded<T> = Result<T, DriverError>;

impl From<OwnershipError> for ManagedStoreError {
    fn from(error: OwnershipError) -> Self {
        match error {
            OwnershipError::Driver(error) => sql_unavailable(error),
            OwnershipError::Replaced | OwnershipError::Ineligible | OwnershipError::Revision(_) => {
                Self::StaleOwner
            }
            OwnershipError::Closed => Self::Unavailable("managed admission is closed".into()),
            _ => Self::StorageFailure,
        }
    }
}

impl From<DriverError> for ManagedStoreError {
    fn from(error: DriverError) -> Self {
        match error.outcome() {
            Outcome::Unknown => Self::OutcomeUnknown,
            Outcome::Unavailable | Outcome::NotApplied => Self::Unavailable(error.to_string()),
            Outcome::Replaced => Self::StaleOwner,
            Outcome::Refused | Outcome::Failed => Self::StorageFailure,
        }
    }
}

// The sole owner serializes all receipt writes and recovery with the same
// transaction guard. Reloads of this term share the slot. A new claim must
// observe its own predecessor, even if this process held the previous term.
#[derive(Default)]
pub(super) struct PendingMutation(Mutex<Option<Arc<Receipt>>>);

#[derive(Clone, Copy, PartialEq, Eq)]
struct Marker {
    term: TermId,
    id: Uuid,
}

impl Marker {
    fn decode(row: &Row) -> Result<Self, DriverError> {
        let invalid = |_| DriverError::failed();
        Ok(Self {
            term: TermId {
                holder_id: row.try_get("holder_id").map_err(invalid)?,
                generation: row.try_get("generation").map_err(invalid)?,
            },
            id: row.try_get("operation_id").map_err(invalid)?,
        })
    }
}

// The original waiter can outlive settlement and the next writer.
const PENDING: u8 = 0;
const APPLIED: u8 = 1;
const NOT_APPLIED: u8 = 2;
// Still pending, but the caller can no longer finish recovery.
const INTERRUPTED: u8 = 3;
struct Receipt {
    written: Marker,
    // None here means we observed an empty table, never "not yet read".
    predecessor: Option<Marker>,
    requests: Arc<Cache>,
    result: AtomicU8,
}

impl PendingMutation {
    pub(super) fn needs_recovery(&self) -> bool {
        self.0
            .lock()
            .expect("pending mutation")
            .as_ref()
            .is_some_and(|r| r.result.load(Ordering::Acquire) == INTERRUPTED)
    }

    fn settle(&self, receipt: &Arc<Receipt>, applied: bool) {
        let mut pending = self.0.lock().expect("pending mutation");
        if pending.as_ref().is_some_and(|p| Arc::ptr_eq(p, receipt)) {
            receipt.requests.settle(receipt.written.id, applied);
            *pending = None;
            receipt.result.store(
                if applied { APPLIED } else { NOT_APPLIED },
                Ordering::Release,
            );
        }
    }

    /// Called only after the exclusive guard and the current authority
    /// check. The guard orders this statement after even a late COMMIT.
    async fn resolve(&self, tx: &Transaction, permit: &Permit) -> Result<(), DriverError> {
        let Some(previous) = self.0.lock().expect("pending mutation").clone() else {
            return Ok(());
        };
        if tx.class() != Class::Exclusive || previous.written.term != permit.term().id() {
            return Err(DriverError::replaced());
        }
        let observed = tx
            .query_typed_opt(
                "SELECT holder_id, generation, operation_id FROM main.broker_mutation WHERE singleton",
                &[],
            )
            .await?
            .as_ref()
            .map(Marker::decode)
            .transpose()?;
        if !permit.can_commit() {
            return Err(DriverError::replaced());
        }
        if observed == Some(previous.written) {
            self.settle(&previous, true);
        } else if observed == previous.predecessor {
            // Nothing deletes receipts on a live deployment. Empty is
            // evidence only when it was also empty before this write.
            self.settle(&previous, false);
        } else {
            // A missing or displaced proof is not a rollback. Keep affected
            // data invalid and require a fresh activation before more writes.
            tracing::error!(
                event = "broker_mutation_receipt_mismatch",
                generation = previous.written.term.generation,
                missing = observed.is_none(),
            );
            permit.term().poison();
            return Err(DriverError::replaced());
        }
        Ok(())
    }

    async fn record(
        &self,
        tx: &Transaction,
        permit: &Permit,
        requests: Arc<Cache>,
        change: Change,
    ) -> Result<Arc<Receipt>, DriverError> {
        // The guard excludes concurrent writers. The outer SELECT sees
        // the snapshot before this statement's UPSERT, including all prior
        // business statements and their immediate revision triggers.
        const WRITE: &str = "WITH written AS (
                 INSERT INTO main.broker_mutation (singleton, holder_id, generation, operation_id)
                 VALUES (true,$1,$2,$3) ON CONFLICT (singleton) DO UPDATE
                 SET holder_id=EXCLUDED.holder_id, generation=EXCLUDED.generation,
                     operation_id=EXCLUDED.operation_id
                 RETURNING singleton
             )
             SELECT r.revision, r.tag, prior.singleton IS TRUE AS had_prior,
                    prior.holder_id, prior.generation, prior.operation_id,
                    r.imports_revision, r.resources_revision, r.oauth_revision
             FROM written JOIN main.request_snapshot_revision r USING (singleton)
             LEFT JOIN main.broker_mutation prior USING (singleton)";
        let term = permit.term().id();
        let id = Uuid::new_v4();
        let row = tx
            .query_typed_one(
                WRITE,
                &[
                    (&term.holder_id, Type::UUID),
                    (&term.generation, Type::INT8),
                    (&id, Type::UUID),
                ],
            )
            .await?;
        let revision = Revision::decode(&row)?;
        let predecessor = row
            .try_get::<_, bool>("had_prior")
            .map_err(|_| DriverError::failed())?
            .then(|| Marker::decode(&row))
            .transpose()?;
        let receipt = Arc::new(Receipt {
            written: Marker { term, id },
            predecessor,
            requests,
            result: AtomicU8::new(PENDING),
        });
        let mut pending = self.0.lock().expect("pending mutation");
        if pending.is_some() {
            return Err(DriverError::failed());
        }
        receipt.requests.committing(id, revision, change);
        *pending = Some(receipt.clone());
        Ok(receipt)
    }
}

#[cfg(test)]
mod receipt_tests;

/// A policy writer reloads the full policy under the exclusive guard, but
/// validates against installed providers. Catalog preparation uses both.
#[derive(Clone, Copy)]
pub(super) enum PublicationBasis {
    Policy,
    Catalog,
}

impl PublicationBasis {
    fn check(self, store: &ManagedStore, locked: PolicyVersions) -> Result<(), ManagedStoreError> {
        // The host already serializes publication. The exclusive database
        // guard keeps both revisions stable through this transaction.
        let Some(installed) = store.installed_policy_versions() else {
            // No managed policy is installed (e.g. offline store tools).
            return Ok(());
        };
        if locked.generation < installed.generation || locked.catalog < installed.catalog {
            // A regression is never a reason to repeat an intent. Leave
            // classification to the coordinated policy monitor.
            return Err(ManagedStoreError::VersionConflict);
        }
        if locked.catalog != installed.catalog
            || matches!(self, Self::Catalog) && locked.generation != installed.generation
        {
            return Err(ManagedStoreError::PublicationBehind {
                generation: locked.generation,
                catalog: locked.catalog,
            });
        }
        Ok(())
    }
}

/// The owned transaction never leaves this module except by immutable borrow.
/// Only the caller that acquired it may commit. Domain helpers take &Session.
pub(crate) struct Session {
    tx: Transaction,
    owner: Option<(ManagedStore, Permit)>,
    change: Change,
}

impl ManagedStore {
    #[cfg(test)]
    pub(crate) async fn test_writer(&self) -> Session {
        self.begin(Class::Exclusive)
            .await
            .expect("start managed test transaction")
    }

    pub(super) async fn begin(&self, class: Class) -> Result<Session, ManagedStoreError> {
        let permit = self.term().admit()?;
        let tx = Box::pin(self.driver().begin(class)).await?;
        self.attach(tx, permit).await
    }

    pub(super) async fn begin_publication(
        &self,
        publication: PublicationBasis,
    ) -> Result<Session, ManagedStoreError> {
        let permit = self.term().admit()?;
        let tx = Box::pin(self.driver().begin(Class::Exclusive)).await?;
        let session = self.attach_checked(tx, permit, Some(publication)).await?;
        if let Err(error) = Box::pin(self.recheck_policy_writer(&session)).await {
            let _ = session.rollback().await;
            return Err(error);
        }
        Ok(session)
    }

    /// Wait for a confirmed shared guard, then combine the authority and
    /// row-locking reads in one exchange. The driver consumes both replies,
    /// and no application row is decoded without a validated approval.
    pub(super) async fn begin_usage(
        &self,
        lookup: UsageLookup<'_>,
    ) -> Result<(Session, Option<Record>), ManagedStoreError> {
        let permit = self.term().admit()?;
        let tx = Box::pin(self.driver().begin(Class::Usage)).await?;
        #[cfg(test)]
        let _ = BUSINESS_READS.try_with(|trace| trace.borrow_mut().push(lookup.sql().to_owned()));
        let row = match Box::pin(permit.checked_usage(&tx, lookup)).await {
            Ok(row) => row.map(Record),
            Err(error) => {
                let _ = tx.rollback().await;
                return Err(error.into());
            }
        };
        let session = Session {
            tx,
            owner: Some((self.clone(), permit)),
            change: Change::All,
        };
        Ok((session, row))
    }

    pub(super) async fn service_limit_row(
        &self,
        principal: &str,
        service: &str,
    ) -> Result<Option<Record>, ManagedStoreError> {
        let permit = self.term().admit()?;
        #[cfg(test)]
        let _ = BUSINESS_READS.try_with(|trace| {
            trace
                .borrow_mut()
                .push(crate::postgresql::driver::SERVICE_LIMIT_SQL.to_owned());
        });
        Ok(
            Box::pin(permit.service_limit(self.driver(), principal, service))
                .await?
                .map(Record),
        )
    }

    pub(super) async fn attach(
        &self,
        tx: Transaction,
        permit: Permit,
    ) -> Result<Session, ManagedStoreError> {
        self.attach_checked(tx, permit, None).await
    }

    async fn attach_checked(
        &self,
        tx: Transaction,
        permit: Permit,
        publication: Option<PublicationBasis>,
    ) -> Result<Session, ManagedStoreError> {
        let checked = async {
            if !Arc::ptr_eq(self.term(), permit.term()) {
                return Err(ManagedStoreError::StaleOwner);
            }
            if tx.class() == Class::Exclusive {
                let (revision, locked) = permit.checked_writer(&tx).await?;
                self.binding.pending.resolve(&tx, &permit).await?;
                self.binding.requests.observe_writer(revision);
                if let Some(publication) = publication {
                    publication.check(self, locked)?;
                }
            } else {
                permit.check(&tx).await?;
            }
            Ok(())
        }
        .await;
        if let Err(error) = checked {
            let _ = tx.rollback().await;
            return Err(error);
        }
        Ok(Session {
            tx,
            owner: Some((self.clone(), permit)),
            change: Change::All,
        })
    }
}

#[cfg(test)]
tokio::task_local! {
    pub(super) static BUSINESS_READS: std::cell::RefCell<Vec<String>>;
}

impl Session {
    pub(super) fn changing(mut self, change: Change) -> Self {
        self.change = change;
        self
    }

    pub(crate) fn raw(&self) -> &Transaction {
        &self.tx
    }

    pub(super) async fn recheck(&self) -> Result<(), ManagedStoreError> {
        let (_, permit) = self.owner.as_ref().ok_or(ManagedStoreError::StaleOwner)?;
        permit.check(&self.tx).await.map_err(Into::into)
    }

    /// The caller must establish deployment identity and exclude a live term
    /// under the offline guard before changing managed data.
    pub(super) async fn offline(driver: &Driver) -> Result<Self, ManagedStoreError> {
        Ok(Self {
            tx: driver.begin(Class::Offline).await?,
            owner: None,
            change: Change::All,
        })
    }

    pub(super) async fn verify(driver: &Driver) -> Result<Self, ManagedStoreError> {
        let tx = driver.begin(Class::Integrity).await?;
        Ok(Self {
            tx,
            owner: None,
            change: Change::All,
        })
    }

    pub(super) async fn rollback(self) -> Result<(), DriverError> {
        self.tx.rollback().await
    }
    pub(super) async fn records(
        &self,
        sql: &str,
        values: &[Argument<'_>],
    ) -> Result<Vec<Record>, DriverError> {
        #[cfg(test)]
        let _ = BUSINESS_READS.try_with(|trace| trace.borrow_mut().push(sql.to_owned()));
        Ok(self
            .tx
            .query_typed(sql, &typed(values)?)
            .await?
            .into_iter()
            .map(Record)
            .collect())
    }

    pub(super) async fn execute(
        &self,
        sql: &str,
        values: &[Argument<'_>],
    ) -> Result<u64, DriverError> {
        self.tx.execute_typed(sql, &typed(values)?).await
    }

    pub(super) async fn fetch_one<T>(
        &self,
        sql: &str,
        values: &[Argument<'_>],
        decode: impl FnOnce(&Record) -> Decoded<T>,
    ) -> Decoded<T> {
        #[cfg(test)]
        let _ = BUSINESS_READS.try_with(|trace| trace.borrow_mut().push(sql.to_owned()));
        let row = self.tx.query_typed_one(sql, &typed(values)?).await?;
        decode(&Record(row))
    }

    pub(super) async fn fetch_optional<T>(
        &self,
        sql: &str,
        values: &[Argument<'_>],
        decode: impl FnOnce(&Record) -> Decoded<T>,
    ) -> Decoded<Option<T>> {
        #[cfg(test)]
        let _ = BUSINESS_READS.try_with(|trace| trace.borrow_mut().push(sql.to_owned()));
        let row = self.tx.query_typed_opt(sql, &typed(values)?).await?;
        row.map(|r| decode(&Record(r))).transpose()
    }

    pub(super) async fn fetch<T>(
        &self,
        sql: &str,
        values: &[Argument<'_>],
        mut decode: impl FnMut(&Record) -> Decoded<T>,
    ) -> Result<Rows<T>, DriverError> {
        #[cfg(test)]
        let _ = BUSINESS_READS.try_with(|trace| trace.borrow_mut().push(sql.to_owned()));
        let rows = self.tx.query_typed(sql, &typed(values)?).await?;
        Ok(rows
            .into_iter()
            .map(|r| decode(&Record(r)))
            .collect::<Vec<_>>()
            .into_iter())
    }

    pub(super) async fn finish<T>(
        self,
        result: Result<T, ManagedStoreError>,
    ) -> Result<T, ManagedStoreError> {
        match result {
            Ok(value) => {
                self.commit().await?;
                Ok(value)
            }
            Err(error) => {
                let _ = self.tx.rollback().await;
                Err(error)
            }
        }
    }

    pub(super) async fn finish_publication<T>(
        self,
        staged: Result<T, ManagedStoreError>,
    ) -> Result<T, ManagedStoreError> {
        match staged {
            Ok(value) => {
                self.commit_for_publication().await?;
                Ok(value)
            }
            Err(error) => {
                let _ = self.rollback().await;
                Err(error)
            }
        }
    }

    pub(super) async fn finish_material(
        self,
        staged: Result<super::CredentialMetadata, ManagedStoreError>,
    ) -> Result<super::CredentialMetadata, ManagedStoreError> {
        let metadata = match staged {
            Ok(metadata) => metadata,
            Err(error) => {
                let _ = self.rollback().await;
                return Err(error);
            }
        };
        let binding = &self
            .owner
            .as_ref()
            .ok_or(ManagedStoreError::StaleOwner)?
            .0
            .binding;
        let _preparing = binding
            .requests
            .preparing_with_proofs(binding.proofs.clone());
        let commit = binding
            .proofs
            .lock()
            .expect("credential proofs")
            .prepare_commit(&metadata.credential_id);
        commit
            .publish(self.changing(Change::Material(metadata.credential_id.clone())))
            .await?;
        Ok(metadata)
    }

    /// A policy, resource or imported-service mutation feeds an in-memory
    /// authorization snapshot. If COMMIT may have landed but we cannot
    /// publish the result, this term cannot safely admit another operation.
    /// The next activation must rebuild all three from one database state.
    pub(super) async fn commit_for_publication(self) -> Result<(), DriverError> {
        struct Publication {
            term: Arc<crate::postgresql::ownership::Term>,
            witness: crate::postgresql::driver::CommitWitness,
            resolved: bool,
        }
        impl Drop for Publication {
            fn drop(&mut self) {
                if !self.resolved && self.witness.possibly_sent() {
                    self.term.poison();
                }
            }
        }
        let mut publication = Publication {
            term: self
                .owner
                .as_ref()
                .ok_or_else(DriverError::replaced)?
                .1
                .term()
                .clone(),
            witness: self.tx.commit_witness(),
            resolved: false,
        };
        let result = self.commit().await;
        // This also covers an acknowledged COMMIT followed by local
        // admission loss before returning to the publishing caller.
        publication.resolved = !result
            .as_ref()
            .is_err_and(|e| matches!(e.outcome(), Outcome::Unknown | Outcome::Replaced));
        result
    }

    pub(super) async fn commit(self) -> Result<(), DriverError> {
        let Self { tx, owner, change } = self;
        let Some((store, permit)) = owner else {
            return tx.commit().await;
        };
        if !permit.can_commit() {
            let _ = tx.rollback().await;
            return Err(DriverError::replaced());
        }
        if tx.class() != Class::Exclusive {
            tx.commit_if(|| permit.can_commit()).await?;
            return permit
                .can_commit()
                .then_some(())
                .ok_or_else(DriverError::replaced);
        }
        let receipt = match store
            .binding
            .pending
            .record(&tx, &permit, store.binding.requests.clone(), change)
            .await
        {
            Ok(receipt) => receipt,
            Err(error) => {
                let _ = tx.rollback().await;
                return Err(error);
            }
        };
        struct WakeIfPending<'a>(&'a Receipt);
        impl Drop for WakeIfPending<'_> {
            fn drop(&mut self) {
                // Do not overwrite a result concurrently settled by another writer.
                if self.0.result.load(Ordering::Acquire) == PENDING
                    && self
                        .0
                        .result
                        .compare_exchange(PENDING, INTERRUPTED, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                {
                    self.0.requests.wake_for_pending();
                }
            }
        }
        let _wake_if_pending = WakeIfPending(&receipt);
        let result = tx.commit_if(|| permit.can_commit()).await;
        match &result {
            Ok(()) => store.binding.pending.settle(&receipt, true),
            Err(e) if e.outcome() == Outcome::Unknown => {
                // Resolve only the exact ID. Never reissue the business
                // operation, even if the readback itself is interrupted.
                if receipt.result.load(Ordering::Acquire) == PENDING
                    && permit.can_commit()
                    && let Ok(next) = Box::pin(store.driver().begin(Class::Exclusive)).await
                {
                    if receipt.result.load(Ordering::Acquire) == PENDING
                        && permit.check(&next).await.is_ok()
                    {
                        let _ = Box::pin(store.binding.pending.resolve(&next, &permit)).await;
                    }
                    let _ = next.rollback().await;
                }
                // Only an ordered read of the same live term, before the
                // next writer can replace the receipt, can prove absence.
                // Failed or interrupted reads leave the outcome unknown.
                match receipt.result.load(Ordering::Acquire) {
                    APPLIED if permit.can_commit() => return Ok(()),
                    NOT_APPLIED => return Err(DriverError::not_applied()),
                    _ => {}
                }
            }
            Err(_) => store.binding.pending.settle(&receipt, false),
        }
        result?;
        permit
            .can_commit()
            .then_some(())
            .ok_or_else(DriverError::replaced)
    }
}

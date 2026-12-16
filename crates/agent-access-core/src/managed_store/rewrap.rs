//! Bounded pages for rotation of retained encrypted material.
//! Each page starts with fresh ownership admission, verifies the current
//! envelope, and commits a checked transformation under the writer guard.

use super::{Class, EncryptedSecret, ManagedStore, ManagedStoreError, Session, bind};

const LIMIT: usize = 32;

pub(super) struct Page<C> {
    pub(super) last: Option<C>,
    pub(super) visited: usize,
    pub(super) written: u64,
}

/// Bound even a busy source-key scan by its original cardinality. The
/// strictly increasing primary key also permits a same-key rewrap. A later
/// inventory must catch newly added material and unfilled return permits.
/// Count only acknowledged pages. Errors leave earlier pages committed and
/// retryable by selecting the original key again.
pub(super) struct Pages<'a, C> {
    store: &'a ManagedStore,
    after: Option<C>,
    remaining: u64,
    written: u64,
    conflicts: u64,
}

impl<'a, C: Ord> Pages<'a, C> {
    pub(super) async fn new(
        store: &'a ManagedStore,
        from: &str,
        count_sql: &str,
    ) -> Result<Self, ManagedStoreError> {
        let tx = store.begin(Class::Snapshot).await?;
        let total = tx
            .fetch_one(count_sql, bind![from], |r| r.get::<u64>(0))
            .await
            .map_err(Into::into);
        Ok(Self {
            store,
            after: None,
            remaining: tx.finish(total).await?,
            written: 0,
            conflicts: 0,
        })
    }

    fn limit(&self) -> usize {
        self.remaining.min(LIMIT as u64) as usize
    }

    pub(super) async fn next(
        &self,
    ) -> Result<Option<(Session, Option<&C>, usize)>, ManagedStoreError> {
        if self.remaining == 0 {
            return Ok(None);
        }
        let tx = self.store.begin(Class::Exclusive).await?;
        Ok(Some((tx, self.after.as_ref(), self.limit())))
    }

    pub(super) async fn finish(
        &mut self,
        tx: Session,
        result: Result<Page<C>, ManagedStoreError>,
    ) -> Result<(), ManagedStoreError> {
        let limit = self.limit();
        let result = result.and_then(|page| {
            if page.visited > limit
                || page.written > page.visited as u64
                || (page.visited == 0) != page.last.is_none()
                || (page.visited > 0 && page.last <= self.after)
            {
                return Err(ManagedStoreError::StorageFailure);
            }
            Ok(page)
        });
        let page = tx.finish(result).await?;
        self.written += page.written;
        self.conflicts += page.visited as u64 - page.written;
        if page.visited < limit {
            self.remaining = 0;
        } else {
            self.remaining -= page.visited as u64;
        }
        self.after = page.last;
        Ok(())
    }

    pub(super) fn counts(self) -> (u64, u64) {
        (self.written, self.conflicts)
    }
}

/// Parallel arrays for one `UPDATE ... FROM unnest(...)`. A locked row
/// must still match its prior nonce, key and version. A single unexpected
/// miss rolls back the page rather than reporting a partial rotation.
#[derive(Default)]
pub(super) struct Changes {
    pub(super) previous: Vec<Vec<u8>>,
    pub(super) nonces: Vec<Vec<u8>>,
    pub(super) ciphertexts: Vec<Vec<u8>>,
}

impl Changes {
    pub(super) fn push(&mut self, previous: Vec<u8>, replacement: EncryptedSecret) {
        self.previous.push(previous);
        self.nonces.push(replacement.nonce);
        self.ciphertexts.push(replacement.ciphertext);
    }

    pub(super) fn checked<C>(
        self,
        last: Option<C>,
        written: u64,
    ) -> Result<Page<C>, ManagedStoreError> {
        let visited = self.previous.len();
        if written != visited as u64 {
            return Err(ManagedStoreError::VersionConflict);
        }
        Ok(Page {
            last,
            visited,
            written,
        })
    }
}

/// OAuth slots, imported service credentials and resource attributes all
/// use a two-column text primary key and a text material version.
#[derive(Default)]
pub(super) struct Pairs {
    first: Vec<String>,
    second: Vec<String>,
    versions: Vec<String>,
    changes: Changes,
}

impl Pairs {
    pub(super) fn push(
        &mut self,
        first: String,
        second: String,
        version: String,
        previous: Vec<u8>,
        encrypted: EncryptedSecret,
    ) {
        self.first.push(first);
        self.second.push(second);
        self.versions.push(version);
        self.changes.push(previous, encrypted);
    }

    pub(super) async fn apply(
        mut self,
        tx: &Session,
        from: &str,
        to: &str,
        statement: &'static str,
    ) -> Result<Page<(String, String)>, ManagedStoreError> {
        let written = tx
            .execute(
                statement,
                bind![
                    from,
                    to,
                    self.first,
                    self.second,
                    self.versions,
                    self.changes.previous,
                    self.changes.nonces,
                    self.changes.ciphertexts,
                ],
            )
            .await?;
        let last = self.first.pop().zip(self.second.pop());
        self.changes.checked(last, written)
    }
}

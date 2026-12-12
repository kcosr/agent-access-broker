//! A cut pins one WAL read view. Only the sequence write and initial SELECT share
//! the store's ordering gate; enumeration never locks the point-lookup connection.
use super::*;

#[derive(Debug, PartialEq, Eq)]
pub struct ResolutionStamp {
    pub stream_id: String,
    pub generation: u64,
}

pub(super) fn read_stamp(conn: &Connection) -> Result<ResolutionStamp, ManagedStoreError> {
    let stamp = conn
        .query_row(
            "SELECT stream_id, generation FROM access_key_snapshot_sequence WHERE singleton = 1",
            [],
            |row| {
                Ok(ResolutionStamp {
                    stream_id: row.get(0)?,
                    generation: u64::from_be_bytes(row.get(1)?),
                })
            },
        )
        .map_err(sql_unavailable)?;
    if stamp.stream_id.len() != 32
        || !stamp
            .stream_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ManagedStoreError::SchemaInvalid(
            "invalid access key resolution stream".into(),
        ));
    }
    Ok(stamp)
}

/// A dedicated read-only connection with a transaction already pinned to this cut.
/// Closing the connection (including on error) releases its WAL read mark.
pub struct AccessKeySnapshotCut {
    reader: Connection,
    microsoft_directory: bool,
    policy: Arc<AccountUsernamePolicy>,
    types: AccessKeyTypes,
    stamp: ResolutionStamp,
    as_of: DateTime<Utc>,
}

#[derive(Clone, Copy)]
pub struct AccessKeySnapshotLimits {
    pub max_candidates: usize,
    pub max_entries: usize,
    pub max_bytes: usize,
    pub deadline: Instant,
}

#[derive(Debug, Error)]
pub enum AccessKeySnapshotError {
    #[error("an eligible access key has no cache fingerprint")]
    Incomplete,
    #[error("access key snapshot exceeded its capacity limits")]
    CapacityExceeded,
    #[error("access key snapshot exceeded its execution deadline")]
    DeadlineExceeded,
    #[error(transparent)]
    Store(#[from] ManagedStoreError),
}

impl ManagedStore {
    pub(crate) fn resolve_access_key_ordered(
        &self,
        hasher: &BrokerTokenHasher,
        types: &AccessKeyTypes,
        registration: &dyn Fn(&str) -> Option<crate::ApplicationRegistration>,
        raw_token: &str,
    ) -> Result<(ResolutionStamp, AccessKeyResolution), ManagedStoreError> {
        let gate = self.resolution_cuts.read().unwrap();
        let policy = self.account_username_policy();
        let mut conn = self.connection.lock().unwrap();
        let tx = conn.transaction().map_err(sql_unavailable)?;
        let stamp = read_stamp(&tx)?;
        let now = Utc::now();
        drop(gate);
        let (answer, last_used) = resolve_key_in_view(
            self.microsoft_directory,
            &tx,
            &policy,
            hasher,
            types,
            registration,
            raw_token,
            now,
        )?;
        tx.commit().map_err(sql_unavailable)?;
        record_key_use(&conn, &answer, last_used, now);
        Ok((stamp, answer))
    }

    pub(crate) fn begin_access_key_resolution_snapshot(
        &self,
        types: &AccessKeyTypes,
    ) -> Result<AccessKeySnapshotCut, ManagedStoreError> {
        let reader = Connection::open_with_flags(&self.path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(sql_unavailable)?;
        let _gate = self.resolution_cuts.write().unwrap();
        let mut writer = self.connection.lock().unwrap();
        let tx = writer
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_unavailable)?;
        let previous = read_stamp(&tx)?;
        reader
            .execute_batch("BEGIN DEFERRED")
            .map_err(sql_unavailable)?;
        // BEGIN alone does not establish a WAL read snapshot.
        if read_stamp(&reader)? != previous {
            return Err(ManagedStoreError::Unavailable(
                "snapshot read view does not match writer".into(),
            ));
        }
        let as_of = Utc::now();
        let generation = previous
            .generation
            .checked_add(1)
            .ok_or_else(|| ManagedStoreError::Unavailable("snapshot sequence exhausted".into()))?;
        tx.execute(
            "UPDATE access_key_snapshot_sequence SET generation = ?1 WHERE singleton = 1",
            [generation.to_be_bytes()],
        )
        .map_err(sql_unavailable)?;
        tx.commit().map_err(sql_unavailable)?;
        Ok(AccessKeySnapshotCut {
            reader,
            microsoft_directory: self.microsoft_directory,
            policy: self.account_username_policy(),
            types: types.clone(),
            stamp: ResolutionStamp {
                stream_id: previous.stream_id,
                generation,
            },
            as_of,
        })
    }
}

#[derive(Serialize)]
struct Scope<'a> {
    types: &'a [String],
    origins: [&'static str; 2],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Header<'a> {
    version: u8,
    scope: Scope<'a>,
    covered_types: &'a [String],
    stream_id: &'a str,
    generation: String,
    as_of: String,
    complete: bool,
}

impl AccessKeySnapshotCut {
    /// Build a complete bounded response using the caller's canonical scope and
    /// the authorized subset captured at reservation. No rows escape on failure.
    pub fn export(
        mut self,
        requested_types: &[String],
        covered_types: &[String],
        limits: AccessKeySnapshotLimits,
    ) -> Result<(Vec<u8>, usize), AccessKeySnapshotError> {
        if covered_types.is_empty()
            || requested_types.windows(2).any(|w| w[0] >= w[1])
            || covered_types.windows(2).any(|w| w[0] >= w[1])
            || covered_types
                .iter()
                .any(|name| requested_types.binary_search(name).is_err())
        {
            return Err(input_invalid("snapshot scope is invalid").into());
        }
        read_before(&mut self.reader, limits.deadline, |reader| {
            let header = Header {
                version: 1,
                scope: Scope {
                    types: requested_types,
                    origins: ["portal", "administrator"],
                },
                covered_types,
                stream_id: &self.stamp.stream_id,
                generation: self.stamp.generation.to_string(),
                as_of: self.as_of.to_rfc3339_opts(SecondsFormat::AutoSi, true),
                complete: true,
            };
            let mut output = serde_json::to_vec(&header).map_err(encoding_error)?;
            output.pop(); // Extend the header object as rows are encoded.
            append(&mut output, br#","entries":["#, limits.max_bytes)?;
            // Stream indexed type links and fetch each key by primary key. Select only
            // its earliest covered link, avoiding a DISTINCT or an unbounded list of
            // candidate IDs before SQLite can yield the first result.
            let placeholders = (1..=covered_types.len())
                .map(|n| format!("?{n}"))
                .collect::<Vec<_>>()
                .join(",");
            let query = format!(
            "SELECT {TOKEN_COLUMNS}, lower(hex(cache_fingerprint))
             FROM access_key_type_links AS matched INDEXED BY access_key_type_links_by_type
             CROSS JOIN access_keys USING (key_id)
             WHERE matched.access_key_type IN ({placeholders})
               AND origin IN ('portal','administrator') AND revoked_at IS NULL
               AND (expires_at IS NULL OR expires_at > ?)
               AND NOT EXISTS (
                   SELECT 1 FROM access_key_type_links AS prior WHERE prior.key_id = matched.key_id
                   AND prior.access_key_type < matched.access_key_type AND prior.access_key_type IN ({placeholders})
               )"
        );
            let as_of = normalized_timestamp(self.as_of);
            let args = covered_types.iter().chain(std::iter::once(&as_of));
            let mut stmt = reader.prepare(&query).map_err(sql_unavailable)?;
            let mut rows = stmt
                .query(rusqlite::params_from_iter(args))
                .map_err(sql_unavailable)?;
            let mut scanned = 0;
            let mut count = 0;
            while let Some(row) = rows.next().map_err(sql_unavailable)? {
                if Instant::now() >= limits.deadline {
                    return Err(AccessKeySnapshotError::DeadlineExceeded);
                }
                scanned += 1;
                if scanned > limits.max_candidates {
                    return Err(AccessKeySnapshotError::CapacityExceeded);
                }
                let mut record = token_from_row(row).map_err(sql_unavailable)??;
                load_access_key_types(reader, &mut record)?;
                let mut answer = evaluate(
                    self.microsoft_directory,
                    reader,
                    &self.policy,
                    &self.types,
                    &|_| None,
                    &record,
                    self.as_of,
                )?;
                let AccessKeyResolution::Active(facts) = &mut answer else {
                    continue;
                };
                facts
                    .access_key_types
                    .retain(|grant| covered_types.binary_search(&grant.name).is_ok());
                if facts.access_key_types.is_empty() {
                    continue;
                }
                let fingerprint: String = row.get(11).map_err(sql_unavailable)?;
                if fingerprint.is_empty() {
                    return Err(AccessKeySnapshotError::Incomplete);
                }
                if count >= limits.max_entries {
                    return Err(AccessKeySnapshotError::CapacityExceeded);
                }
                let answer = serde_json::value::to_raw_value(&answer).map_err(encoding_error)?;
                if answer.get().len() > ACCESS_KEY_RESOLUTION_MAX_ANSWER_BYTES {
                    return Err(AccessKeySnapshotError::CapacityExceeded);
                }
                #[derive(Serialize)]
                #[serde(rename_all = "camelCase")]
                struct Entry {
                    cache_fingerprint: String,
                    answer: Box<serde_json::value::RawValue>,
                }
                let entry = Entry {
                    cache_fingerprint: format!("sha256:{fingerprint}"),
                    answer,
                };
                let encoded = serde_json::to_vec(&entry).map_err(encoding_error)?;
                if count > 0 {
                    append(&mut output, b",", limits.max_bytes)?;
                }
                append(&mut output, &encoded, limits.max_bytes)?;
                count += 1;
            }
            append(
                &mut output,
                format!("],\"entryCount\":{count}}}").as_bytes(),
                limits.max_bytes,
            )?;
            Ok((output, count))
        })
    }
}

/// Apply the effective budget around the entire read, including nested evaluation
/// queries which translate SQLite's interrupt into a managed-store error.
fn read_before<T>(
    reader: &mut Connection,
    deadline: Instant,
    read: impl FnOnce(&Connection) -> Result<T, AccessKeySnapshotError>,
) -> Result<T, AccessKeySnapshotError> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(AccessKeySnapshotError::DeadlineExceeded);
    }
    reader
        .busy_timeout(MANAGED_STORE_BUSY_TIMEOUT.min(remaining))
        .map_err(sql_unavailable)?;
    reader
        .progress_handler(1_000, Some(move || Instant::now() >= deadline))
        .map_err(sql_unavailable)?;
    match read(reader) {
        Ok(_) | Err(AccessKeySnapshotError::Store(_)) if Instant::now() >= deadline => {
            Err(AccessKeySnapshotError::DeadlineExceeded)
        }
        result => result,
    }
}

fn encoding_error(_: serde_json::Error) -> ManagedStoreError {
    ManagedStoreError::Unavailable("could not encode access key snapshot".into())
}

fn append(output: &mut Vec<u8>, bytes: &[u8], limit: usize) -> Result<(), AccessKeySnapshotError> {
    if output.len().saturating_add(bytes.len()) > limit {
        return Err(AccessKeySnapshotError::CapacityExceeded);
    }
    output.extend_from_slice(bytes);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_interrupt_during_snapshot_read_returns_deadline_exceeded() {
        let mut reader = Connection::open_in_memory().unwrap();
        let deadline = Instant::now() + StdDuration::from_millis(100);
        let mut interrupted = false;
        let result: Result<(), _> = read_before(&mut reader, deadline, |conn| {
            let busy_ms: u32 = conn
                .query_row("PRAGMA busy_timeout", [], |row| row.get(0))
                .unwrap();
            assert!(busy_ms <= 100);
            // No row can be returned before the progress handler interrupts the VM.
            let err = conn
                .query_row(
                    "WITH RECURSIVE n(x) AS (VALUES (0) UNION ALL SELECT x + 1 FROM n)
                 SELECT sum(x) FROM n",
                    [],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap_err();
            assert_eq!(
                err.sqlite_error_code(),
                Some(rusqlite::ErrorCode::OperationInterrupted)
            );
            interrupted = true;
            Err(sql_unavailable(err).into())
        });
        assert!(interrupted);
        assert!(matches!(
            result,
            Err(AccessKeySnapshotError::DeadlineExceeded)
        ));
    }
}

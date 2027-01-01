//! Reserve the export reader before taking writer serialization. Pin its
//! PostgreSQL snapshot only while the writer guard is held. Point lookups
//! never wait for the export scan.
use super::*;
use std::time::Instant;

#[derive(Debug, PartialEq, Eq)]
pub struct ResolutionStamp {
    pub stream_id: String,
    pub generation: u64,
}

pub(super) async fn read_stamp(conn: &Session) -> Result<ResolutionStamp, ManagedStoreError> {
    let (stream_id, generation): (String, Vec<u8>) = conn
        .fetch_one(
            "SELECT stream_id,generation FROM main.access_key_snapshot_sequence WHERE singleton=1",
            &[],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .await?;
    let bytes = generation.try_into().map_err(|_| {
        ManagedStoreError::SchemaInvalid("invalid access key resolution generation".into())
    })?;
    let stamp = ResolutionStamp {
        stream_id,
        generation: u64::from_be_bytes(bytes),
    };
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
/// Cancellation discards the reader and its original term permit.
pub struct AccessKeySnapshotCut {
    reader: Session,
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
    pub(crate) async fn resolve_access_key_ordered(
        &self,
        hasher: &BrokerTokenHasher,
        types: &AccessKeyTypes,
        registration: &(dyn Fn(&str) -> Option<crate::ApplicationRegistration> + Sync),
        raw_token: &str,
    ) -> Result<(ResolutionStamp, AccessKeyResolution), ManagedStoreError> {
        self.record_live_access_key_resolution();
        let policy = self.account_username_policy();
        let tx = self.begin(Class::Snapshot).await?;
        let result = async {
            let stamp = read_stamp(&tx).await?;
            let now = Utc::now();
            let (answer, last_used) = resolve_key_in_view(
                self.microsoft_directory,
                &tx,
                &policy,
                hasher,
                types,
                registration,
                raw_token,
                now,
            )
            .await?;
            Ok((stamp, answer, last_used, now))
        }
        .await;
        let (stamp, answer, last_used, now) = tx.finish(result).await?;
        record_key_use(self, &answer, last_used, now).await;
        Ok((stamp, answer))
    }

    pub(crate) async fn begin_access_key_resolution_snapshot(
        &self,
        types: &AccessKeyTypes,
    ) -> Result<AccessKeySnapshotCut, ManagedStoreError> {
        // Admission performs SQL. Defer attachment until the exclusive
        // advisory guard has been acknowledged. Otherwise the very first
        // approval check could pin an older view than the writer.
        let permit = self.term().admit()?;
        let reader = self.driver().begin(Class::Export).await?;
        let writer = match self.begin(Class::Exclusive).await {
            Ok(tx) => tx,
            Err(error) => {
                let _ = reader.rollback().await;
                return Err(error);
            }
        };
        let reader = match self.attach(reader, permit).await {
            Ok(tx) => tx,
            Err(error) => {
                let _ = writer.rollback().await;
                return Err(error);
            }
        };
        let reserved = async {
            let previous = read_stamp(&writer).await?;
            if read_stamp(&reader).await? != previous {
                return Err(ManagedStoreError::Unavailable(
                    "snapshot read view does not match writer".into(),
                ));
            }
            let as_of = Utc::now();
            let policy = self.account_username_policy();
            let types = types.clone();
            let microsoft_directory = self.microsoft_directory;
            let generation = previous.generation.checked_add(1).ok_or_else(|| {
                ManagedStoreError::Unavailable("snapshot sequence exhausted".into())
            })?;
            if writer
                .execute(
                    "UPDATE main.access_key_snapshot_sequence SET generation=$1
               WHERE singleton=1 AND stream_id=$2 AND generation=$3",
                    bind![
                        generation.to_be_bytes(),
                        previous.stream_id,
                        previous.generation.to_be_bytes()
                    ],
                )
                .await?
                != 1
            {
                return Err(ManagedStoreError::Unavailable(
                    "snapshot sequence changed".into(),
                ));
            }
            Ok((
                previous,
                generation,
                as_of,
                policy,
                types,
                microsoft_directory,
            ))
        }
        .await;
        let (previous, generation, as_of, policy, types, microsoft_directory) =
            match writer.finish(reserved).await {
                Ok(reserved) => reserved,
                Err(error) => {
                    let _ = reader.rollback().await;
                    return Err(error);
                }
            };
        Ok(AccessKeySnapshotCut {
            reader,
            microsoft_directory,
            policy,
            types,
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
    #[cfg(test)]
    pub(super) fn at(mut self, as_of: DateTime<Utc>) -> Self {
        self.as_of = as_of;
        self
    }

    /// Build a complete bounded response using the caller's canonical scope and
    /// the authorized subset captured at reservation. No rows escape on failure.
    pub async fn export(
        self,
        requested_types: &[String],
        covered_types: &[String],
        limits: AccessKeySnapshotLimits,
    ) -> Result<(Vec<u8>, usize), AccessKeySnapshotError> {
        read_before(limits.deadline, async {
            match self.encode(requested_types, covered_types, limits).await {
                Ok(output) => {
                    self.reader.commit().await.map_err(sql_unavailable)?;
                    Ok(output)
                }
                Err(error) => {
                    let _ = self.reader.rollback().await;
                    Err(error)
                }
            }
        })
        .await
    }

    async fn encode(
        &self,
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
        // Visit each candidate at its earliest covered type. Both cursor
        // columns are nonempty with C collation. Bound every fetch, even
        // when almost all candidates are ineligible.
        const PAGE: usize = 64;
        let scope = (4..4 + covered_types.len())
            .map(|n| format!("${n}"))
            .collect::<Vec<_>>()
            .join(",");
        let sql = format!(
            "SELECT {TOKEN_COLUMNS}, encode(cache_fingerprint,'hex'), matched.access_key_type,
                      ARRAY(SELECT l.access_key_type FROM main.access_key_type_links l
                            WHERE l.key_id=matched.key_id ORDER BY l.access_key_type_order)
               FROM main.access_key_type_links AS matched
               JOIN main.access_keys USING (key_id)
              WHERE (matched.access_key_type,matched.key_id)>($1,$2)
                AND matched.access_key_type IN ({scope})
                AND origin IN ('portal','administrator') AND revoked_at IS NULL
                AND (expires_at IS NULL OR expires_at>$3)
                AND NOT EXISTS (
                    SELECT FROM main.access_key_type_links prior
                     WHERE prior.key_id=matched.key_id
                       AND prior.access_key_type<matched.access_key_type
                       AND prior.access_key_type IN ({scope})
                )
              ORDER BY matched.access_key_type,matched.key_id LIMIT {PAGE}"
        );
        let lower_bound = expiration_floor(self.as_of);
        let mut cursor = (String::new(), String::new());
        let mut scanned = 0;
        let mut count = 0;
        loop {
            let mut args = vec![
                query::arg(&cursor.0),
                query::arg(&cursor.1),
                query::arg(&lower_bound),
            ];
            args.extend(covered_types.iter().map(query::arg));
            let rows = self
                .reader
                .records(&sql, &args)
                .await
                .map_err(sql_unavailable)?;
            let more = rows.len() == PAGE;
            let mut candidates = Vec::with_capacity(rows.len());
            for row in rows {
                if Instant::now() >= limits.deadline {
                    return Err(AccessKeySnapshotError::DeadlineExceeded);
                }
                let mut record = token_from_row(&row).map_err(sql_unavailable)??;
                cursor = (
                    row.get::<String>(12).map_err(sql_unavailable)?,
                    record.key_id.clone(),
                );
                if record
                    .expires_at
                    .as_deref()
                    .map(stored_time)
                    .transpose()?
                    .is_some_and(|expiry| expiry <= self.as_of)
                {
                    continue;
                }
                if scanned >= limits.max_candidates {
                    return Err(AccessKeySnapshotError::CapacityExceeded);
                }
                scanned += 1;
                record.access_key_types = row.get(13).map_err(sql_unavailable)?;
                candidates.push((
                    record,
                    row.get::<Option<String>>(11).map_err(sql_unavailable)?,
                ));
            }
            let accounts = key_accounts(
                self.microsoft_directory,
                &self.reader,
                &self.policy,
                candidates
                    .iter()
                    .map(|(r, _)| r.principal_id.as_str())
                    .collect(),
                self.as_of,
            )
            .await?;
            for (record, fingerprint) in candidates {
                if Instant::now() >= limits.deadline {
                    return Err(AccessKeySnapshotError::DeadlineExceeded);
                }
                let mut answer = evaluate_record(
                    &self.reader,
                    &self.types,
                    &|_| None,
                    &record,
                    accounts.get(&record.principal_id),
                    self.as_of,
                )
                .await?;
                let AccessKeyResolution::Active(facts) = &mut answer else {
                    continue;
                };
                facts
                    .access_key_types
                    .retain(|grant| covered_types.binary_search(&grant.name).is_ok());
                if facts.access_key_types.is_empty() {
                    continue;
                }
                let fingerprint = fingerprint
                    .filter(|s| !s.is_empty())
                    .ok_or(AccessKeySnapshotError::Incomplete)?;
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
            if !more {
                break;
            }
        }
        append(
            &mut output,
            format!("],\"entryCount\":{count}}}").as_bytes(),
            limits.max_bytes,
        )?;
        Ok((output, count))
    }
}

async fn read_before<T>(
    deadline: Instant,
    read: impl Future<Output = Result<T, AccessKeySnapshotError>>,
) -> Result<T, AccessKeySnapshotError> {
    if Instant::now() >= deadline {
        return Err(AccessKeySnapshotError::DeadlineExceeded);
    }
    let result = tokio::time::timeout_at(deadline.into(), read)
        .await
        .map_err(|_| AccessKeySnapshotError::DeadlineExceeded)?;
    if Instant::now() >= deadline {
        return Err(AccessKeySnapshotError::DeadlineExceeded);
    }
    result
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

    use crate::postgresql::{driver::Driver, test_support::Database};

    #[tokio::test]
    async fn deadline_interrupts_a_blocked_read_and_frees_the_export_lane() {
        let db = Database::new().await;
        let driver = Driver::new(db.config());
        let reader = driver.begin(Class::Export).await.unwrap();
        let old: i32 = reader
            .query_typed_one("SELECT pg_backend_pid()", &[])
            .await
            .unwrap()
            .get(0);
        let deadline = Instant::now() + std::time::Duration::from_millis(100);
        let result = read_before(deadline, async move {
            reader
                .query_typed_one("SELECT pg_sleep(5)", &[])
                .await
                .map_err(sql_unavailable)?;
            Ok(())
        })
        .await;
        assert!(matches!(
            result,
            Err(AccessKeySnapshotError::DeadlineExceeded)
        ));
        let next = driver.begin(Class::Export).await.unwrap();
        let fresh: i32 = next
            .query_typed_one("SELECT pg_backend_pid()", &[])
            .await
            .unwrap()
            .get(0);
        assert_ne!(fresh, old);
        next.commit().await.unwrap();
    }
}

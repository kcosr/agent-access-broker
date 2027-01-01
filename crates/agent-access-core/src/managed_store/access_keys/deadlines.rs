//! Owner-only personal key reminders. Read metadata and evaluate current
//! standing without resolving a bearer or writing a usage observation.
use super::*;

fn first_loss(
    record: AccessKeyRecord,
    active: &[ResolvedAccessKeyType],
    types: &AccessKeyTypes,
) -> Result<Option<KeyDeadline>, ManagedStoreError> {
    let mut earliest = None;
    let mut affected_types = Vec::new();
    for held in active {
        let Some(until) = held.valid_until.as_deref().map(stored_time).transpose()? else {
            continue;
        };
        if earliest.is_some_and(|at| at < until) {
            continue;
        }
        if earliest != Some(until) {
            earliest = Some(until);
            affected_types.clear();
        }
        affected_types.push(
            types
                .get(&held.name)
                .ok_or_else(invalid_row)?
                .display_name
                .clone(),
        );
    }
    let Some(expires_at) = earliest else {
        return Ok(None);
    };
    Ok(Some(KeyDeadline {
        key_id: record.key_id,
        name: record.name,
        created_at: stored_time(&record.created_at)?,
        whole_key: record.expires_at.as_deref().map(stored_time).transpose()? == Some(expires_at),
        all_uses_end: affected_types.len() == active.len(),
        affected_types,
        expires_at,
    }))
}

impl ManagedStore {
    pub(in crate::managed_store) async fn key_deadlines(
        &self,
        principal: &str,
        types: &AccessKeyTypes,
        as_of: DateTime<Utc>,
    ) -> Result<Vec<KeyDeadline>, ManagedStoreError> {
        validate_principal_id(principal)?;
        if types.is_empty() {
            return Ok(Vec::new());
        }
        let policy = self.account_username_policy();
        let tx = self.begin(Class::Snapshot).await?;
        let result = async {
            let mut deadlines = Vec::new();
            let mut after = String::new();
            let floor = expiration_floor(as_of);
            let sql = format!(
                "SELECT {TOKEN_COLUMNS} FROM main.access_keys
                 WHERE principal_id = $1 AND origin <> 'application' AND revoked_at IS NULL
                   AND (expires_at IS NULL OR expires_at > $2)
                   AND key_id > $3 ORDER BY key_id LIMIT $4"
            );
            // Most owners have no keys. Defer standing and type reads until
            // there is a candidate, then reuse the account for all batches.
            let mut accounts = BTreeMap::new();
            loop {
                let rows = tx
                    .records(&sql, bind![principal, floor, after, DEADLINE_BATCH])
                    .await?;
                let mut records = Vec::with_capacity(rows.len());
                for row in &rows {
                    let record = token_from_row(row)??;
                    after.clone_from(&record.key_id);
                    if record
                        .expires_at
                        .as_deref()
                        .map(stored_time)
                        .transpose()?
                        .is_none_or(|v| v > as_of)
                    {
                        records.push(record);
                    }
                }
                if !records.is_empty() {
                    if accounts.is_empty() {
                        accounts = key_accounts(
                            self.microsoft_directory,
                            &tx,
                            &policy,
                            BTreeSet::from([principal]),
                            as_of,
                        )
                        .await?;
                    }
                    let account = accounts.get(principal).ok_or_else(invalid_row)?;
                    load_page_types(&tx, &mut records).await?;
                    for record in records {
                        if let AccessKeyResolution::Active(facts) = evaluate_record_with_access(
                            types,
                            &|_| None,
                            &record,
                            None,
                            Some(account),
                            as_of,
                        )? && let Some(loss) =
                            first_loss(record, &facts.access_key_types, types)?
                        {
                            deadlines.push(loss);
                        }
                    }
                }
                if rows.len() < DEADLINE_BATCH {
                    return Ok(deadlines);
                }
            }
        }
        .await;
        tx.finish(result).await
    }
}

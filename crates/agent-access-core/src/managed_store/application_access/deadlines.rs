//! A sign-in's refresh clock belongs to a single grant. Multiple installed
//! clients can share an access and even the same client ID.
use super::*;
use crate::RegisteredApplications;

struct Grant {
    application_id: String,
    grant_id: String,
    client_id: Option<String>,
    rotates: bool,
    last_used_at: String,
}

impl Grant {
    fn from_row(row: &Record) -> Result<Self, ManagedStoreError> {
        Ok(Self {
            application_id: row.get(0)?,
            grant_id: row.get(1)?,
            client_id: row.get(2)?,
            rotates: row.get(3)?,
            last_used_at: row.get(4)?,
        })
    }
}

impl ManagedStore {
    fn grant_deadline(
        &self,
        applications: &RegisteredApplications,
        grant: Grant,
        as_of: DateTime<Utc>,
    ) -> Result<Option<GrantDeadline>, ManagedStoreError> {
        // Resolve the saved client against this runtime generation. A URL
        // can change owners, and an unlisted ID can become a listed client.
        let client = grant.client_id.as_deref().unwrap_or(&grant.application_id);
        let Some(application) = applications.resolve_client_id(client) else {
            return Ok(None);
        };
        let registration = application.registration_for_client(client);
        let Some(terms) = registration.terms.as_ref() else {
            return Ok(None);
        };
        if registration.application_id != grant.application_id
            || registration.client_id != grant.client_id
            || (registration.client_type == ApplicationClientType::Public) != grant.rotates
        {
            return Ok(None);
        }
        let ttl = if grant.rotates {
            self.installed_idle_ttl(&registration)
                .unwrap_or(terms.refresh_idle_ttl_seconds)
        } else {
            terms.refresh_idle_ttl_seconds
        };
        let last_used = stored_instant(&grant.last_used_at)?;
        let deadline = i64::try_from(ttl)
            .ok()
            .and_then(Duration::try_seconds)
            .and_then(|idle| last_used.checked_add_signed(idle))
            .ok_or_else(|| {
                ManagedStoreError::SchemaInvalid("invalid grant idle deadline".into())
            })?;
        let lapsed = if grant.rotates {
            rotating_grant_lapsed(&grant.last_used_at, as_of, ttl)?
        } else {
            deadline <= as_of
        };
        Ok(Some(GrantDeadline {
            application_id: grant.application_id,
            grant_id: grant.grant_id,
            name: application.display_name().to_owned(),
            deadline,
            rotates: grant.rotates,
            lapsed,
            short_idle: ttl <= 7 * 24 * 60 * 60,
            live_until: None,
        }))
    }

    /// Preserve the management list's grant visibility. A confidential
    /// grant stays on this list after its last issued credential expires.
    pub(super) fn project_renewal_deadlines(
        &self,
        access: &mut ApplicationAccessRecord,
        applications: &RegisteredApplications,
        as_of: DateTime<Utc>,
    ) -> Result<(), ManagedStoreError> {
        if access.enabled {
            for row in &mut access.grants {
                let grant = Grant {
                    application_id: access.application_id.clone(),
                    grant_id: row.grant_id.clone(),
                    client_id: row.client_id.clone(),
                    rotates: row.rotates,
                    last_used_at: row.last_used_at.clone(),
                };
                if let Some(fact) = self.grant_deadline(applications, grant, as_of)? {
                    row.refresh_idle_deadline =
                        Some(fact.deadline.to_rfc3339_opts(SecondsFormat::AutoSi, true));
                    row.lapsed = fact.lapsed;
                }
            }
        }
        Ok(())
    }

    pub(in crate::managed_store) async fn grant_deadlines(
        &self,
        principal: &str,
        applications: &RegisteredApplications,
        as_of: DateTime<Utc>,
    ) -> Result<Vec<GrantDeadline>, ManagedStoreError> {
        validate_principal_id(principal)?;
        if applications.is_empty() {
            return Ok(Vec::new());
        }
        let tx = self.begin(Class::Snapshot).await?;
        let result = async {
            let sql = "SELECT a.application_id, g.grant_id, g.client_id, g.rotates, g.last_used_at
                 FROM main.application_access a
                 JOIN main.application_grants g ON g.access_id = a.access_id
                 JOIN main.principals p ON p.principal_id = a.principal_id
                 WHERE a.principal_id = $1 AND a.enabled = 1
                   AND p.kind = 'user' AND p.status = 'active'
                   AND g.grant_id > $2 ORDER BY g.grant_id LIMIT $3";
            let mut after = String::new();
            let mut deadlines = Vec::new();
            loop {
                let rows = tx
                    .records(sql, bind![principal, after, DEADLINE_BATCH])
                    .await?;
                let mut lapsed = BTreeMap::new();
                for row in &rows {
                    let grant = Grant::from_row(row)?;
                    after.clone_from(&grant.grant_id);
                    if let Some(fact) = self.grant_deadline(applications, grant, as_of)? {
                        if fact.lapsed {
                            lapsed.insert(fact.grant_id.clone(), fact);
                        } else {
                            deadlines.push(fact);
                        }
                    }
                }
                if !lapsed.is_empty() {
                    deadlines.extend(live_lapsed_grants(&tx, principal, lapsed, as_of).await?);
                }
                if rows.len() < DEADLINE_BATCH {
                    return Ok(deadlines);
                }
            }
        }
        .await;
        tx.finish(result).await
    }

    /// Always resolve the exact link. An application with a mismatched or
    /// missing grant is indeterminate and cannot become a manual token.
    pub(in crate::managed_store) async fn presented_deadline(
        &self,
        principal: &str,
        token_id: &str,
        class: &BrokerTokenClass,
        applications: &RegisteredApplications,
        as_of: DateTime<Utc>,
    ) -> Result<(CallerTokenDeadline, Option<String>), ManagedStoreError> {
        let tx = self.begin(Class::Snapshot).await?;
        let result = async {
            let rows = tx.records(
                "SELECT a.application_id, g.grant_id, g.client_id, g.rotates, g.last_used_at,
                        t.expires_at, t.application_access_id IS NOT NULL, a.enabled, p.kind = 'user',
                        t.created_at
                 FROM main.broker_tokens t
                 JOIN main.principals p ON p.principal_id = t.principal_id
                 LEFT JOIN main.application_access a ON a.access_id = t.application_access_id
                                                    AND a.principal_id = t.principal_id
                 LEFT JOIN main.application_grants g ON g.grant_id = t.application_grant_id
                                                     AND g.access_id = a.access_id
                 WHERE t.principal_id = $1 AND t.token_id = $2 AND t.token_class = $3
                   AND p.status = 'active' AND t.revoked_at IS NULL
                   AND t.paused_at IS NULL AND t.paused_by IS NULL",
                bind![principal, token_id, class.as_str()],
            ).await?;
            let row = rows.first().ok_or(ManagedStoreError::BrokerTokenNotFound)?;
            let expires_at = row.get::<Option<String>>(5)?.as_deref().map(token_time).transpose()?;
            if expires_at.is_some_and(|at| at <= as_of) {
                return Err(ManagedStoreError::BrokerTokenExpired);
            }
            let application = row.get::<bool>(6)?;
            let grant = if application {
                let grant = Grant::from_row(row)?;
                if row.get::<bool>(7)? && row.get::<bool>(8)? {
                    self.grant_deadline(applications, grant, as_of)?
                } else {
                    None
                }
            } else {
                None
            };
            Ok((CallerTokenDeadline {
                token_id: token_id.to_owned(),
                created_at: token_time(&row.get::<String>(9)?)?,
                expires_at,
                application,
                grant,
            }, row.get(0)?))
        }.await;
        tx.finish(result).await
    }
}

/// Keep a lapsed sign-in in the owner's banner through its last live
/// credential, including application keys. Compute this only for lapsed
/// grants, with at most one returned row per grant and full RFC3339 precision.
async fn live_lapsed_grants(
    tx: &Session,
    principal: &str,
    mut lapsed: BTreeMap<String, GrantDeadline>,
    as_of: DateTime<Utc>,
) -> Result<Vec<GrantDeadline>, ManagedStoreError> {
    let ids = lapsed.keys().cloned().collect::<Vec<_>>();
    let sql = format!(
        "WITH owned AS (
             SELECT g.grant_id, g.access_id, g.rotates FROM main.application_grants g
             JOIN main.application_access a ON a.access_id = g.access_id
             WHERE a.principal_id = $1 AND g.grant_id = ANY($2)
         ), issued AS (
             SELECT g.grant_id, t.expires_at FROM owned g
             JOIN main.broker_tokens t ON t.application_grant_id = g.grant_id
                                      AND t.application_access_id = g.access_id
             WHERE t.principal_id = $1 AND t.revoked_at IS NULL
             UNION ALL
             SELECT g.grant_id, k.expires_at FROM owned g
             JOIN main.access_keys k ON k.application_grant_id = g.grant_id
                                    AND k.application_access_id = g.access_id
             WHERE g.rotates = 0 AND k.principal_id = $1
               AND k.origin = 'application' AND k.revoked_at IS NULL
         )
         SELECT DISTINCT ON (grant_id) grant_id, expires_at FROM issued
         WHERE expires_at IS NULL OR expires_at > $3
         ORDER BY grant_id, (expires_at IS NULL) DESC, {} DESC",
        instant_sql("expires_at")
    );
    let rows = tx
        .records(
            &sql,
            bind![principal, ids, access_keys::expiration_floor(as_of)],
        )
        .await?;
    let mut visible = Vec::with_capacity(rows.len());
    for row in rows {
        let mut fact = lapsed
            .remove(&row.get::<String>(0)?)
            .ok_or(ManagedStoreError::StorageFailure)?;
        fact.live_until = row
            .get::<Option<String>>(1)?
            .as_deref()
            .map(stored_instant)
            .transpose()?;
        if fact.live_until.is_none_or(|at| at > as_of) {
            visible.push(fact);
        }
    }
    Ok(visible)
}

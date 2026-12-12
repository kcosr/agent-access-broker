use super::*;
use crate::microsoft_oidc::directory::User;
use rusqlite::params;
use std::collections::BTreeMap;

impl ManagedStore {
    pub(crate) fn with_microsoft_directory(mut self, enabled: bool) -> Self {
        self.microsoft_directory = enabled;
        self
    }

    pub fn microsoft_directory_enabled(&self) -> bool {
        self.microsoft_directory
    }

    /// For directory searches and member previews, prefer a tenant-scoped object
    /// ID match, then a pending reservation in that tenant for the canonical email.
    pub fn directory_owners(
        &self,
        tenant: &str,
        users: &[(String, Option<String>)],
    ) -> Result<BTreeMap<String, String>, ManagedStoreError> {
        let conn = self.connection.lock().unwrap();
        let mut stmt = conn.prepare(
            "WITH requested AS (SELECT value ->> 0 AS oid, value ->> 1 AS email FROM json_each(?1))
             SELECT r.oid, COALESCE(m.principal_id,p.principal_id)
             FROM requested r
             LEFT JOIN principal_login_methods m ON m.method='oidc' AND m.external_provider='microsoft'
                  AND m.external_subject='entra:v1:' || ?2 || ':' || r.oid
             LEFT JOIN pending_microsoft_enrollments p ON p.tenant_id=?2 AND p.match_email=r.email
             WHERE m.principal_id IS NOT NULL OR p.principal_id IS NOT NULL"
        ).map_err(sql_unavailable)?;
        stmt.query_map(
            params![serde_json::json!(users).to_string(), tenant],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(sql_unavailable)?
        .collect::<Result<_, _>>()
        .map_err(sql_unavailable)
    }

    pub fn directory_group_owners(
        &self,
        ids: &[String],
    ) -> Result<BTreeMap<String, String>, ManagedStoreError> {
        let conn = self.connection.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT external_group_id,group_id FROM external_group_bindings
            WHERE external_group_id IN (SELECT value FROM json_each(?1))",
            )
            .map_err(sql_unavailable)?;
        stmt.query_map([serde_json::json!(ids).to_string()], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .map_err(sql_unavailable)?
        .collect::<Result<_, _>>()
        .map_err(sql_unavailable)
    }
}

#[derive(Debug, Default)]
pub struct DirectoryProfileUpdate {
    pub display_name_updated: bool,
    pub email_updated: bool,
    pub account_username: Option<AccountUsernameChange>,
    pub blocked: bool,
    pub unblocked: bool,
    pub no_active_administrator: bool,
    queued_revocations: usize,
}

impl DirectoryProfileUpdate {
    fn changed(&self) -> bool {
        self.display_name_updated || self.email_updated || self.blocked || self.unblocked
    }
    pub(super) fn wake_revocations(&self) {
        if self.queued_revocations > 0 {
            crate::oauth::revocation::wake();
        }
    }
}

/// Identity and method observed before the worker reads an account.
#[derive(Clone, Debug)]
pub struct MicrosoftDirectoryAccount {
    pub principal_id: String,
    pub method_id: String,
    pub object_id: String,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub blocked: bool,
}

impl MicrosoftDirectoryAccount {
    pub fn changed(&self, user: Option<&User>) -> bool {
        self.blocked == user.is_some_and(|u| u.account_enabled)
            || user.is_some_and(|u| {
                self.display_name.as_ref() != Some(&u.name())
                    || u.email().is_some_and(|email| {
                        self.email
                            .as_deref()
                            .and_then(canonical_microsoft_enrollment_email)
                            .as_ref()
                            != Some(&email)
                    })
            })
    }
}

#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MicrosoftDirectoryAccountChange {
    pub blocked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_reason: Option<&'static str>,
    pub unblocked: bool,
    pub display_name_updated: bool,
    pub email_updated: bool,
    pub account_username: Option<serde_json::Value>,
    pub no_active_administrator: bool,
}

pub(super) fn blocked_at(conn: &Connection, id: &str) -> Result<Option<String>, ManagedStoreError> {
    Ok(block_state(conn, id)?.0)
}

fn block_state(conn: &Connection, id: &str) -> Result<(Option<String>, bool), ManagedStoreError> {
    conn.query_row(
        "SELECT microsoft_blocked_at, microsoft_lifts_disable FROM principals WHERE principal_id=?1",
        [id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
    .map_err(sql_unavailable)
}

impl ManagedStore {
    pub fn microsoft_directory_failing_mappings(&self) -> Result<i64, ManagedStoreError> {
        self.connection
            .lock()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM external_group_bindings WHERE status='active' AND directory_error IS NOT NULL",
                [],
                |r| r.get(0),
            )
            .map_err(sql_unavailable)
    }

    pub fn microsoft_blocked_principals(
        &self,
    ) -> Result<BTreeMap<String, String>, ManagedStoreError> {
        let conn = self.connection.lock().unwrap();
        let mut stmt = conn.prepare("SELECT principal_id, microsoft_blocked_at FROM principals WHERE microsoft_blocked_at IS NOT NULL").map_err(sql_unavailable)?;
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(sql_unavailable)?
            .collect::<Result<_, _>>()
            .map_err(sql_unavailable)
    }

    /// Read the block and whether lifting it will restore access together.
    pub fn microsoft_block_state(
        &self,
        id: &str,
    ) -> Result<(Option<String>, bool), ManagedStoreError> {
        block_state(&self.connection.lock().unwrap(), id)
    }

    pub fn microsoft_blocked_at(&self, id: &str) -> Result<Option<String>, ManagedStoreError> {
        blocked_at(&self.connection.lock().unwrap(), id)
    }

    pub(crate) fn has_microsoft_blocked_admin(&self) -> Result<bool, ManagedStoreError> {
        self.connection.lock().unwrap().query_row("SELECT EXISTS(SELECT 1 FROM principals WHERE
            kind='user' AND role='admin' AND status='disabled' AND microsoft_blocked_at IS NOT NULL)", [], |r|r.get(0)).map_err(sql_unavailable)
    }

    /// Method timestamps have second precision. A method created in the start
    /// second waits for the next pass because its ordering is ambiguous.
    pub fn microsoft_directory_accounts(
        &self,
        generation: u64,
        start: &str,
    ) -> Result<Vec<MicrosoftDirectoryAccount>, ManagedStoreError> {
        let conn = self.connection.lock().unwrap();
        let provider = require_oidc_provider_generation(&conn, generation)?;
        let prefix = format!("entra:v1:{}:", provider.tenant_id);
        let mut stmt = conn.prepare("SELECT m.principal_id, m.login_method_id, substr(m.external_subject,length(?1)+1),
            p.display_name,p.email,p.microsoft_blocked_at IS NOT NULL
            FROM principal_login_methods m JOIN principals p USING(principal_id)
            WHERE m.status='active' AND m.method='oidc' AND m.external_provider='microsoft' AND p.kind='user'
            AND substr(m.external_subject,1,length(?1))=?1 AND m.created_at < ?2 ORDER BY m.principal_id").map_err(sql_unavailable)?;
        collect_rows(
            stmt.query_map(params![prefix, start], |r| {
                Ok(MicrosoftDirectoryAccount {
                    principal_id: r.get(0)?,
                    method_id: r.get(1)?,
                    object_id: r.get(2)?,
                    display_name: r.get(3)?,
                    email: r.get(4)?,
                    blocked: r.get(5)?,
                })
            })
            .map_err(sql_unavailable)?,
        )
    }

    /// A missing profile is a confirmed by-ID 404 or an agreed list disable
    /// with conflicting profile fields. Neither case changes the stored profile.
    pub fn apply_microsoft_directory_account(
        &self,
        generation: u64,
        account: &MicrosoftDirectoryAccount,
        user: Option<&User>,
        start: &str,
        by_id: bool,
    ) -> Result<Option<MicrosoftDirectoryAccountChange>, ManagedStoreError> {
        if !self.microsoft_directory {
            return Err(ManagedStoreError::VersionConflict);
        }
        let mut conn = self.connection.lock().unwrap();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_unavailable)?;
        let provider = require_oidc_provider_generation(&tx, generation)?;
        let id = &account.principal_id;
        let subject = format!("entra:v1:{}:{}", provider.tenant_id, account.object_id);
        // Unlinking and linking the same subject creates a different method.
        // Recheck its identity and age in the transaction that will use the read.
        let current: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM principal_login_methods
            WHERE principal_id=?1 AND login_method_id=?2 AND status='active' AND method='oidc' AND external_provider='microsoft'
            AND external_subject=?3 AND created_at < ?4)",params![id,account.method_id,subject,start],|r|r.get(0)).map_err(sql_unavailable)?;
        if !current {
            return Ok(None);
        }
        if user.is_some_and(|u| u.id != account.object_id) {
            return Err(ManagedStoreError::VersionConflict);
        }
        let update = self.directory_profile_tx(
            &tx,
            id,
            user,
            by_id,
            &now_string(),
            "system:microsoft-directory",
        )?;
        tx.commit().map_err(sql_unavailable)?;
        update.wake_revocations();
        Ok(update.changed().then(|| MicrosoftDirectoryAccountChange {
            blocked: update.blocked,
            block_reason: update.blocked.then_some(if user.is_some() || !by_id {
                "disabled"
            } else {
                "not_found"
            }),
            unblocked: update.unblocked,
            display_name_updated: update.display_name_updated,
            email_updated: update.email_updated,
            account_username: update
                .account_username
                .filter(AccountUsernameChange::changed)
                .map(|c| c.audit_details()),
            no_active_administrator: update.no_active_administrator,
        }))
    }

    fn directory_profile_tx(
        &self,
        tx: &Connection,
        id: &str,
        user: Option<&User>,
        by_id: bool,
        now: &str,
        actor: &str,
    ) -> Result<DirectoryProfileUpdate, ManagedStoreError> {
        let blocked_before = blocked_at(tx, id)?.is_some();
        let enabled = user.is_some_and(|u| u.account_enabled);

        let name = user.map(User::name);
        let email = user.and_then(User::email);
        let display_name_updated =
            microsoft_enrollments::refresh_display_name(tx, id, name.as_deref(), now)?;
        let email_updated = microsoft_enrollments::refresh_email(tx, id, email.as_deref(), now)?;
        let account_username = if email_updated {
            account_usernames::sync_after_email_change(
                tx,
                &self.account_username_policy(),
                id,
                actor,
            )?
        } else {
            None
        };
        let blocked = !enabled && !blocked_before;
        let unblocked = by_id && enabled && blocked_before;
        let mut kept = 0;
        let mut no_active_administrator = false;
        if blocked {
            // A Microsoft block ends all browser sessions, even if the
            // account was already disabled locally when Graph confirmed it.
            revoke_browser_sessions_tx(tx, id, None, actor, now)?;
            let principal = principal_by_id_without_groups(tx, id)?;
            if principal.status == "active" {
                kept = self.disable_principal_tx(tx, id, now, true)?;
                no_active_administrator = principal.role == PrincipalRole::Admin
                    && active_admin_principal_count(tx)? == 0;
            }
            tx.execute(
                "UPDATE principals SET microsoft_blocked_at=?2 WHERE principal_id=?1",
                params![id, now],
            )
            .map_err(sql_unavailable)?;
        } else if unblocked {
            tx.execute("UPDATE principals SET status=CASE WHEN microsoft_lifts_disable THEN 'active' ELSE status END,
                disabled_at=CASE WHEN microsoft_lifts_disable THEN NULL ELSE disabled_at END, updated_at=?2,
                microsoft_blocked_at=NULL, microsoft_lifts_disable=0 WHERE principal_id=?1",params![id,now]).map_err(sql_unavailable)?;
        }
        Ok(DirectoryProfileUpdate {
            blocked,
            unblocked,
            no_active_administrator,
            display_name_updated,
            email_updated,
            account_username,
            queued_revocations: kept,
        })
    }

    pub(super) fn apply_directory_person_tx(
        &self,
        tx: &Connection,
        method: &LoginMethodRecord,
        person: &DirectoryPerson,
        matched: &[(String, String)],
        window: &OidcEvidenceWindow<'_>,
        actor: &str,
    ) -> Result<DirectoryProfileUpdate, ManagedStoreError> {
        replace_oidc_membership_evidence_tx(
            tx,
            &method.login_method_id,
            if person.user.account_enabled {
                matched
            } else {
                &[]
            },
            OidcMembershipEvidence::Directory,
            window,
        )?;
        self.directory_profile_tx(
            tx,
            &method.principal_id,
            Some(&person.user),
            true,
            window.observed_at,
            actor,
        )
    }
}

impl ManagedStore {
    /// Called at startup and as the final fallible step of an accepted reload.
    pub fn apply_directory_switch(&self) -> Result<(), ManagedStoreError> {
        let mut conn = self.connection.lock().unwrap();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_unavailable)?;
        apply_switch_tx(&tx, self.microsoft_directory)?;
        tx.commit().map_err(sql_unavailable)
    }
}

pub(super) fn directory_applied(tx: &Connection) -> Result<Option<bool>, ManagedStoreError> {
    tx.query_row(
        "SELECT directory_applied FROM oidc_provider_state WHERE provider_id='microsoft'",
        [],
        |row| row.get(0),
    )
    .optional()
    .map_err(sql_unavailable)
}

/// Final SQL operations of OAuth activation at reload; startup reconciles
/// the OIDC provider before calling this on its own transaction.
pub(super) fn apply_switch_tx(tx: &Connection, enabled: bool) -> Result<(), ManagedStoreError> {
    if directory_applied(tx)?.is_some_and(|old| old != enabled) {
        // A login-level token window and a binding-level Graph observation
        // are independent. Freeze the earlier deadline on transfer, then
        // never restart that clock until a successful read replaces the row.
        let now = Utc::now();
        if enabled {
            tx.execute(
                "UPDATE external_principal_groups AS epg
                 SET transition_until = min(?1, epg.valid_until, coalesce(epg.transition_until,
                      (SELECT rs.valid_until FROM oidc_membership_refresh_state rs
                       WHERE rs.login_method_id=epg.login_method_id AND rs.groups_received=1), ?2))",
                [normalized_timestamp(now + Duration::hours(8)), normalized_timestamp(now)],
            ).map_err(sql_unavailable)?;
        } else {
            // Every Graph read, including an unchanged list, records its
            // confirmation plus the membership lifetime in valid_until.
            tx.execute(
                "UPDATE external_principal_groups SET transition_until=valid_until
                 WHERE directory_confirmed=1 AND transition_until IS NULL",
                [],
            )
            .map_err(sql_unavailable)?;
            // A token window from before the Graph reads must not defer
            // the first renewal after switch-off, even for an empty list.
            tx.execute("DELETE FROM oidc_membership_refresh_state", [])
                .map_err(sql_unavailable)?;
        }
        tx.execute(
            "DELETE FROM external_principal_groups WHERE transition_until <= ?1",
            [normalized_timestamp(now)],
        )
        .map_err(sql_unavailable)?;
        tx.execute(
            "UPDATE oidc_provider_state SET directory_applied=?1 WHERE provider_id='microsoft'",
            [enabled],
        )
        .map_err(sql_unavailable)?;
    }
    Ok(())
}

#[derive(Clone, Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DirectoryMapping {
    pub binding_id: String,
    pub external_group_id: String,
    pub group_id: String,
    pub status: String,
    pub directory_name: Option<String>,
    pub directory_refreshed_at: Option<String>,
    pub directory_error: Option<String>,
    #[serde(skip)]
    pub read_seq: i64,
    /// Whether this mapping could grant membership when the person read began.
    #[serde(skip)]
    pub eligible_for_membership: bool,
}

#[derive(Clone, Debug)]
pub struct DirectoryPerson {
    pub user: User,
    pub groups: BTreeSet<String>,
    pub targets: Vec<DirectoryMapping>,
}

pub struct MappingRead {
    pub binding_id: String,
    pub sequence: i64,
    pub started: String,
    pub result: Result<(String, Vec<User>), crate::microsoft_oidc::directory::DirectoryError>,
}

#[derive(Default, Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MembershipDelta {
    pub binding_id: String,
    pub group_id: String,
    pub added_count: usize,
    pub removed_count: usize,
    pub added: Vec<String>,
    pub removed: Vec<String>,
}

fn directory_mappings(
    conn: &Connection,
    group: Option<&str>,
    active: bool,
) -> Result<Vec<DirectoryMapping>, ManagedStoreError> {
    let mut stmt=conn.prepare("SELECT b.binding_id, b.external_group_id, b.group_id, b.directory_name, b.directory_refreshed_at, b.directory_error, b.directory_read_seq, b.status,
            b.status='active' AND g.status='active' AND b.directory_refreshed_at IS NOT NULL AND b.directory_error IS NULL
        FROM external_group_bindings b JOIN groups g USING(group_id)
        WHERE (?1 IS NULL OR b.group_id=?1) AND (NOT ?2 OR b.status='active') ORDER BY b.group_id, b.binding_id").map_err(sql_unavailable)?;
    collect_rows(
        stmt.query_map(params![group, active], |r| {
            Ok(DirectoryMapping {
                binding_id: r.get(0)?,
                external_group_id: r.get(1)?,
                group_id: r.get(2)?,
                directory_name: r.get(3)?,
                directory_refreshed_at: r.get(4)?,
                directory_error: r.get(5)?,
                read_seq: r.get(6)?,
                status: r.get(7)?,
                eligible_for_membership: r.get(8)?,
            })
        })
        .map_err(sql_unavailable)?,
    )
}

pub(super) fn matched_directory_groups(
    tx: &Connection,
    person: &DirectoryPerson,
) -> Result<Vec<(String, String)>, ManagedStoreError> {
    let targets: Vec<_> = person
        .targets
        .iter()
        .filter(|target| {
            target.eligible_for_membership && person.groups.contains(&target.external_group_id)
        })
        .map(|target| {
            (
                &target.binding_id,
                &target.external_group_id,
                target.read_seq,
            )
        })
        .collect();
    if targets.is_empty() {
        return Ok(Vec::new());
    }
    let mut stmt = tx
        .prepare(
            "SELECT b.binding_id, b.external_group_id FROM json_each(?1) target
         JOIN external_group_bindings b ON b.binding_id=target.value->>0
            AND b.external_group_id=target.value->>1 AND b.directory_read_seq=target.value->>2
         JOIN groups g USING(group_id)
         WHERE b.status='active' AND g.status='active'
           AND b.directory_refreshed_at IS NOT NULL AND b.directory_error IS NULL",
        )
        .map_err(sql_unavailable)?;
    let matched = collect_rows(
        stmt.query_map([serde_json::json!(targets).to_string()], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .map_err(sql_unavailable)?,
    )?;
    if matched.is_empty() {
        return Err(ManagedStoreError::DirectoryMembershipChanged);
    }
    Ok(matched)
}

impl ManagedStore {
    pub fn directory_mappings(
        &self,
        group: Option<&str>,
        active_only: bool,
    ) -> Result<Vec<DirectoryMapping>, ManagedStoreError> {
        directory_mappings(&self.connection.lock().unwrap(), group, active_only)
    }

    pub fn group_directory_summaries(
        &self,
        group: Option<&str>,
    ) -> Result<BTreeMap<String, (bool, u64, u64)>, ManagedStoreError> {
        let conn = self.connection.lock().unwrap();
        let mut stmt=conn.prepare("SELECT g.group_id,
            EXISTS(SELECT 1 FROM external_group_bindings b WHERE b.group_id=g.group_id),
            (SELECT COUNT(*) FROM principal_groups p WHERE p.group_id=g.group_id),
            (SELECT COUNT(*) FROM external_group_bindings b WHERE b.group_id=g.group_id AND b.status='active' AND b.directory_error IS NOT NULL)
            FROM groups g WHERE ?1 IS NULL OR g.group_id=?1").map_err(sql_unavailable)?;
        stmt.query_map([group], |r| {
            Ok((
                r.get(0)?,
                (
                    r.get(1)?,
                    r.get::<_, i64>(2)? as u64,
                    r.get::<_, i64>(3)? as u64,
                ),
            ))
        })
        .map_err(sql_unavailable)?
        .collect::<Result<_, _>>()
        .map_err(sql_unavailable)
    }

    pub fn directory_sequence_max(&self) -> Result<i64, ManagedStoreError> {
        self.connection
            .lock()
            .unwrap()
            .query_row(
                "SELECT COALESCE(MAX(directory_read_seq),0) FROM external_group_bindings",
                [],
                |r| r.get(0),
            )
            .map_err(sql_unavailable)
    }

    pub fn sign_in_read_targets(
        &self,
        generation: u64,
        subject: &str,
        email: Option<&str>,
        jit: bool,
    ) -> Result<Option<Vec<DirectoryMapping>>, ManagedStoreError> {
        let mut conn = self.connection.lock().unwrap();
        let tx = conn.transaction().map_err(sql_unavailable)?;
        let provider = require_oidc_provider_generation(&tx, generation)?;
        if oidc_login_method_for_subject(&tx, subject)?.is_some()
            || (!jit
                && microsoft_enrollments::find_match(&tx, &provider.tenant_id, email)?.is_none())
        {
            return Ok(None);
        }
        directory_mappings(&tx, None, true).map(Some)
    }

    /// Apply every result in one write transaction; readers observe the complete
    /// move even when the old and new mappings both grant the same local group.
    pub fn apply_mapping_results(
        &self,
        generation: u64,
        reads: &[MappingRead],
        disputed: &BTreeMap<String, Option<bool>>,
        observed: &str,
    ) -> Result<Vec<(String, Option<MembershipDelta>)>, ManagedStoreError> {
        if !self.microsoft_directory {
            return Err(ManagedStoreError::VersionConflict);
        }
        let mut conn = self.connection.lock().unwrap();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_unavailable)?;
        let provider = require_oidc_provider_generation(&tx, generation)?;
        let mut applied = Vec::new();
        for read in reads {
            let binding = &read.binding_id;
            let group: Option<String> = tx.query_row("UPDATE external_group_bindings SET directory_read_seq=?2 WHERE binding_id=?1 AND status='active' AND directory_read_seq<?2 RETURNING group_id",
                params![binding,read.sequence], |r|r.get(0)).optional().map_err(sql_unavailable)?;
            let Some(group) = group else { continue };
            let (name, users) = match &read.result {
                Ok(result) => result,
                Err(error) => {
                    tx.execute(
                        "UPDATE external_group_bindings SET directory_error=?2 WHERE binding_id=?1",
                        params![binding, error.reason().as_str()],
                    )
                    .map_err(sql_unavailable)?;
                    applied.push((binding.clone(), None));
                    continue;
                }
            };
            let prefix = format!("entra:v1:{}:", provider.tenant_id);
            let listed: BTreeMap<_, _> = users
                .iter()
                .map(|user| {
                    let enabled = disputed
                        .get(&user.id)
                        .copied()
                        .unwrap_or(Some(user.account_enabled));
                    (user.id.as_str(), enabled)
                })
                .collect();
            let started = DateTime::parse_from_rfc3339(&read.started)
                .map_err(|_| input_invalid("directory read time is invalid"))?
                .with_timezone(&Utc);
            let until = normalized_timestamp(
                started + Duration::seconds(provider.external_membership_ttl_seconds as i64),
            );
            let mut delta = MembershipDelta {
                binding_id: binding.clone(),
                group_id: group,
                ..Default::default()
            };
            let mut stmt=tx.prepare("SELECT m.login_method_id,m.principal_id,m.external_subject,m.status,e.login_method_id IS NOT NULL
                FROM principal_login_methods m LEFT JOIN external_principal_groups e ON e.login_method_id=m.login_method_id AND e.binding_id=?1
                WHERE m.method='oidc' AND m.external_provider='microsoft' AND m.created_at<?2 ORDER BY m.principal_id").map_err(sql_unavailable)?;
            let methods = collect_rows(
                stmt.query_map(params![binding, read.started], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, bool>(4)?,
                    ))
                })
                .map_err(sql_unavailable)?,
            )?;
            drop(stmt);
            let observed = observed.max(&read.started);
            let mut confirm = tx.prepare(
                "INSERT INTO external_principal_groups
                 (login_method_id,binding_id,observed_at,evidence_at,valid_until,updated_at,directory_confirmed)
                 VALUES(?1,?2,?3,?4,?5,?3,1)
                 ON CONFLICT(login_method_id,binding_id) DO UPDATE SET
                   observed_at=excluded.observed_at, evidence_at=excluded.evidence_at,
                   valid_until=excluded.valid_until, updated_at=excluded.updated_at,
                   directory_confirmed=1, transition_until=NULL",
            ).map_err(sql_unavailable)?;
            for (method, principal, subject, status, held) in methods {
                let object = subject.strip_prefix(&prefix);
                let wanted = match object.and_then(|id| listed.get(id)) {
                    Some(None) => continue, // This list named the person and the conflict is unresolved.
                    Some(Some(enabled)) => status == "active" && *enabled,
                    None => false,
                };
                if wanted {
                    confirm
                        .execute(params![method, binding, observed, read.started, until])
                        .map_err(sql_unavailable)?;
                    if held {
                        continue;
                    }
                    delta.added_count += 1;
                    if delta.added.len() < 20 {
                        delta.added.push(principal);
                    }
                } else if held {
                    tx.execute("DELETE FROM external_principal_groups WHERE login_method_id=?1 AND binding_id=?2",params![method,binding]).map_err(sql_unavailable)?;
                    delta.removed_count += 1;
                    if delta.removed.len() < 20 {
                        delta.removed.push(principal);
                    }
                }
            }
            tx.execute("UPDATE external_group_bindings SET directory_name=?2,directory_refreshed_at=?3,directory_error=NULL WHERE binding_id=?1",
                params![binding,name,read.started]).map_err(sql_unavailable)?;
            let changed = delta.added_count != 0 || delta.removed_count != 0;
            applied.push((binding.clone(), changed.then_some(delta)));
        }
        tx.commit().map_err(sql_unavailable)?;
        Ok(applied)
    }
}
impl ManagedStore {
    pub fn link_directory_person(
        &self,
        principal: &str,
        person: &DirectoryPerson,
        generation: u64,
        actor: &str,
        clock: &dyn crate::microsoft_oidc::MicrosoftOidcClock,
    ) -> Result<(LoginMethodRecord, DirectoryProfileUpdate), ManagedStoreError> {
        validate_principal_id(principal)?;
        validate_actor(actor)?;
        let mut conn = self.connection.lock().unwrap();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_unavailable)?;
        let now = clock.now();
        let result =
            self.attach_directory_person_tx(&tx, principal, person, generation, actor, now)?;
        tx.commit().map_err(sql_unavailable)?;
        result.1.wake_revocations();
        Ok(result)
    }

    pub(super) fn attach_directory_person_tx(
        &self,
        tx: &Connection,
        principal: &str,
        person: &DirectoryPerson,
        generation: u64,
        actor: &str,
        now: DateTime<Utc>,
    ) -> Result<(LoginMethodRecord, DirectoryProfileUpdate), ManagedStoreError> {
        if !self.microsoft_directory {
            return Err(ManagedStoreError::VersionConflict);
        }
        let account = principal_by_id_without_groups(tx, principal)?;
        require_interactive_principal(&account)?;
        let provider = require_oidc_provider_generation(tx, generation)?;
        let subject = format!("entra:v1:{}:{}", provider.tenant_id, person.user.id);
        let owned = oidc_login_method_for_subject(tx, &subject)?;
        if let Some(method) = &owned {
            if method.principal_id != principal {
                return Err(ManagedStoreError::DirectoryPersonOwned(
                    method.principal_id.clone(),
                ));
            }
            if method.status == "active" {
                return Ok((method.clone(), DirectoryProfileUpdate::default()));
            }
        }
        if account.microsoft_enrollment.is_some() {
            return Err(ManagedStoreError::DirectoryPersonOwned(
                principal.to_owned(),
            ));
        }
        if let Some(pending) = microsoft_enrollments::find_match(
            tx,
            &provider.tenant_id,
            person.user.email().as_deref(),
        )? {
            return Err(ManagedStoreError::DirectoryPersonOwned(
                pending.principal_id,
            ));
        }
        let until = normalized_timestamp(
            now + Duration::seconds(provider.external_membership_ttl_seconds as i64),
        );
        let now = normalized_timestamp(now);
        let method = if let Some(method) = owned {
            tx.execute("UPDATE principal_login_methods SET status='active', created_at=?2, updated_at=?2, updated_by=?3 WHERE login_method_id=?1",
                params![method.login_method_id,now,actor]).map_err(sql_unavailable)?;
            login_method_by_id(tx, &method.login_method_id)?
        } else {
            if oidc_login_method_for_principal(tx, principal)?.is_some() {
                return Err(ManagedStoreError::DirectoryPersonOwned(
                    principal.to_owned(),
                ));
            }
            insert_microsoft_login_method_tx(tx, principal, &subject, &now, actor)?
        };
        let matched = matched_directory_groups(tx, person)?;
        let change = self.apply_directory_person_tx(
            tx,
            &method,
            person,
            &matched,
            &OidcEvidenceWindow {
                observed_at: &now,
                evidence_at: &now,
                valid_until: &until,
            },
            actor,
        )?;
        Ok((method, change))
    }
}

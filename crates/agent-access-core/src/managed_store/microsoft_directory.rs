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

    /// Matches exact tenant-scoped identities. Only the picker supplies email
    /// addresses, so an email reservation never supplies a member's principal.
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
    conn.query_row(
        "SELECT microsoft_blocked_at FROM principals WHERE principal_id=?1",
        [id],
        |row| row.get(0),
    )
    .map_err(sql_unavailable)
}

impl ManagedStore {
    pub fn microsoft_directory_failing_mappings(&self) -> Result<i64, ManagedStoreError> {
        self.connection
            .lock()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM external_group_bindings WHERE directory_error IS NOT NULL",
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

    /// A missing user represents a confirmed 404 on the by-ID user request.
    pub fn apply_microsoft_directory_account(
        &self,
        generation: u64,
        account: &MicrosoftDirectoryAccount,
        user: Option<&User>,
        start: &str,
    ) -> Result<Option<MicrosoftDirectoryAccountChange>, ManagedStoreError> {
        if !self.microsoft_directory {
            return Err(ManagedStoreError::VersionConflict);
        }
        let policy = self.account_username_policy();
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
        let blocked_before = blocked_at(&tx, id)?.is_some();
        let enabled = user.is_some_and(|u| u.account_enabled);
        let now = now_string();
        let name = user.map(User::name);
        let email = user.and_then(User::email);
        let display_name_updated =
            microsoft_enrollments::refresh_display_name(&tx, id, name.as_deref(), &now)?;
        let email_updated = microsoft_enrollments::refresh_email(&tx, id, email.as_deref(), &now)?;
        let account_username = if email_updated {
            account_usernames::sync_after_email_change(
                &tx,
                &policy,
                id,
                "system:microsoft-directory",
            )?
            .filter(AccountUsernameChange::changed)
            .map(|c| c.audit_details())
        } else {
            None
        };
        let blocked = !enabled && !blocked_before;
        let unblocked = enabled && blocked_before;
        let mut kept = 0;
        let mut no_active_administrator = false;
        if blocked {
            let principal = principal_by_id_without_groups(&tx, id)?;
            if principal.status == "active" {
                kept = self.disable_principal_tx(&tx, id, &now, true)?;
                no_active_administrator = principal.role == PrincipalRole::Admin
                    && active_admin_principal_count(&tx)? == 0;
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
        tx.commit().map_err(sql_unavailable)?;
        if kept > 0 {
            crate::oauth::revocation::wake();
        }
        Ok(
            (blocked || unblocked || display_name_updated || email_updated).then_some(
                MicrosoftDirectoryAccountChange {
                    blocked,
                    block_reason: blocked.then_some(if user.is_some() {
                        "disabled"
                    } else {
                        "not_found"
                    }),
                    unblocked,
                    display_name_updated,
                    email_updated,
                    account_username,
                    no_active_administrator,
                },
            ),
        )
    }
}

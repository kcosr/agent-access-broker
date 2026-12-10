use super::{ManagedStore, ManagedStoreError, sql_unavailable};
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

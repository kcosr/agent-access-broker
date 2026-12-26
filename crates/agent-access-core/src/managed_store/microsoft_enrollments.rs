use super::*;

/// The one-time Microsoft email match. Ordinary profile email is independent.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MicrosoftEnrollmentRecord {
    pub enrollment_id: String,
    pub principal_id: String,
    pub tenant_id: String,
    pub match_email: String,
    pub revision: u64,
    pub created_at: String,
    pub updated_at: String,
    pub created_by: String,
    pub updated_by: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MicrosoftEnrollmentCreate {
    pub email: String,
}
// An object only, also as a member of the principal creation body: an array
// that holds the email is not an enrollment.
impl<'de> Deserialize<'de> for MicrosoftEnrollmentCreate {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Wire {
            email: String,
        }
        let wire: Wire = crate::object_only(deserializer)?;
        Ok(Self { email: wire.email })
    }
}

#[derive(Debug, Clone)]
pub struct MicrosoftEnrollmentCreateRequest {
    pub principal_id: String,
    pub email: String,
    pub provider_generation: u64,
    pub actor: String,
}

#[derive(Debug, Clone)]
pub struct MicrosoftEnrollmentUpdateRequest {
    pub principal_id: String,
    pub enrollment_id: String,
    pub expected_revision: u64,
    pub email: String,
    pub provider_generation: u64,
    pub actor: String,
}

#[derive(Debug, Clone)]
pub struct MicrosoftEnrollmentCancelRequest {
    pub principal_id: String,
    pub enrollment_id: String,
    pub expected_revision: u64,
    pub actor: String,
}

/// Match only a bounded email claim, with the same rules for administrator input.
pub fn canonical_microsoft_enrollment_email(value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty() || value.len() > 320 || value.chars().any(char::is_control) {
        return None;
    }
    let (local, domain) = value.split_once('@')?;
    (value.matches('@').count() == 1
        && !local.is_empty()
        && !domain.is_empty()
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.'))
    .then(|| value.to_ascii_lowercase())
}

impl ManagedStore {
    pub async fn microsoft_enrollment(
        &self,
        principal_id: &str,
    ) -> Result<Option<MicrosoftEnrollmentRecord>, ManagedStoreError> {
        validate_principal_id(principal_id)?;
        let conn = self.begin(Class::Snapshot).await?;
        let result = async {
            Ok(principal_by_id_without_groups(&conn, principal_id)
                .await?
                .microsoft_enrollment)
        }
        .await;
        conn.finish(result).await
    }

    pub async fn create_microsoft_enrollment(
        &self,
        request: MicrosoftEnrollmentCreateRequest,
    ) -> Result<MicrosoftEnrollmentRecord, ManagedStoreError> {
        if self.microsoft_directory {
            return Err(ManagedStoreError::MicrosoftObjectIdRequired);
        }
        let tx = self.begin(Class::Exclusive).await?;
        let staged = create_tx(&tx, &request).await;
        tx.finish(staged).await
    }

    pub async fn update_microsoft_enrollment(
        &self,
        request: MicrosoftEnrollmentUpdateRequest,
    ) -> Result<MicrosoftEnrollmentRecord, ManagedStoreError> {
        validate_principal_id(&request.principal_id)?;
        validate_canonical_uuid(&request.enrollment_id, "enrollmentId")?;
        validate_actor(&request.actor)?;
        let email = canonical_microsoft_enrollment_email(&request.email)
            .ok_or_else(|| input_invalid("Microsoft enrollment email is invalid"))?;
        if self.microsoft_directory {
            return Err(ManagedStoreError::MicrosoftObjectIdRequired);
        }
        let tx = self.begin(Class::Exclusive).await?;
        let staged = async {
            let principal = principal_by_id_without_groups(&tx, &request.principal_id).await?;
            require_interactive_principal(&principal)?;
            let current = require_current(
                &tx,
                &request.principal_id,
                &request.enrollment_id,
                request.expected_revision,
            )
            .await?;
            let provider = require_preparation_provider(&tx, request.provider_generation).await?;
            if current.tenant_id != provider.tenant_id {
                return Err(ManagedStoreError::OidcLoginMethodConflict);
            }
            if current.match_email == email {
                return Ok(current);
            }
            let revision = current
                .revision
                .checked_add(1)
                .filter(|revision| *revision <= i64::MAX as u64)
                .ok_or_else(|| input_invalid("Microsoft enrollment revision is exhausted"))?;
            tx.execute(
                "UPDATE pending_microsoft_enrollments SET match_email = $2, revision = $3,
             updated_at = $4, updated_by = $5 WHERE enrollment_id = $1",
                bind![
                    current.enrollment_id,
                    email,
                    revision as i64,
                    normalized_now_string(),
                    request.actor
                ],
            )
            .await
            .map_err(map_oidc_method_insert_error)?;
            let record = read(&tx, &request.principal_id)
                .await?
                .ok_or(ManagedStoreError::OidcLoginMethodConflict)?;
            Ok(record)
        }
        .await;
        tx.finish(staged).await
    }

    pub async fn cancel_microsoft_enrollment(
        &self,
        request: MicrosoftEnrollmentCancelRequest,
    ) -> Result<MicrosoftEnrollmentRecord, ManagedStoreError> {
        validate_principal_id(&request.principal_id)?;
        validate_canonical_uuid(&request.enrollment_id, "enrollmentId")?;
        validate_actor(&request.actor)?;
        let tx = self.begin(Class::Exclusive).await?;
        let staged = async {
            principal_by_id_without_groups(&tx, &request.principal_id).await?;
            let current = require_current(
                &tx,
                &request.principal_id,
                &request.enrollment_id,
                request.expected_revision,
            )
            .await?;
            tx.execute(
                "DELETE FROM pending_microsoft_enrollments WHERE enrollment_id = $1",
                bind![&current.enrollment_id],
            )
            .await
            .map_err(sql_unavailable)?;
            Ok(current)
        }
        .await;
        tx.finish(staged).await
    }
}

async fn require_preparation_provider(
    conn: &Session,
    generation: u64,
) -> Result<OidcProviderStateRecord, ManagedStoreError> {
    let provider = oidc_provider_state(conn)
        .await?
        .ok_or(ManagedStoreError::OidcProviderUnavailable)?;
    if provider.config_generation != generation {
        return Err(ManagedStoreError::OidcProviderUnavailable);
    }
    Ok(provider)
}

pub(super) async fn create_tx(
    conn: &Session,
    request: &MicrosoftEnrollmentCreateRequest,
) -> Result<MicrosoftEnrollmentRecord, ManagedStoreError> {
    validate_principal_id(&request.principal_id)?;
    validate_actor(&request.actor)?;
    let email = canonical_microsoft_enrollment_email(&request.email)
        .ok_or_else(|| input_invalid("Microsoft enrollment email is invalid"))?;
    let principal = principal_by_id_without_groups(conn, &request.principal_id).await?;
    require_interactive_principal(&principal)?;
    let provider = require_preparation_provider(conn, request.provider_generation).await?;
    if principal.microsoft_enrollment.is_some()
        || oidc_login_method_for_principal(conn, &request.principal_id)
            .await?
            .is_some()
    {
        return Err(ManagedStoreError::OidcLoginMethodConflict);
    }
    let enrollment_id = Uuid::new_v4().to_string();
    let now = normalized_now_string();
    conn.execute(
        "INSERT INTO pending_microsoft_enrollments (enrollment_id, principal_id, tenant_id,
         match_email, revision, created_at, updated_at, created_by, updated_by)
         VALUES ($1, $2, $3, $4, 1, $5, $5, $6, $6)",
        bind![
            enrollment_id,
            request.principal_id,
            provider.tenant_id,
            email,
            now,
            request.actor
        ],
    )
    .await
    .map_err(map_oidc_method_insert_error)?;
    read(conn, &request.principal_id)
        .await?
        .ok_or(ManagedStoreError::OidcLoginMethodConflict)
}

async fn require_current(
    conn: &Session,
    principal_id: &str,
    enrollment_id: &str,
    revision: u64,
) -> Result<MicrosoftEnrollmentRecord, ManagedStoreError> {
    read(conn, principal_id)
        .await?
        .filter(|record| record.enrollment_id == enrollment_id && record.revision == revision)
        .ok_or(ManagedStoreError::OidcLoginMethodConflict)
}

pub(super) const PROJECTION: &str = "SELECT enrollment_id, principal_id, tenant_id, match_email,
    revision, created_at, updated_at, created_by, updated_by FROM pending_microsoft_enrollments";

pub(super) fn from_row(row: &Record, start: usize) -> Decoded<MicrosoftEnrollmentRecord> {
    Ok(MicrosoftEnrollmentRecord {
        enrollment_id: row.get(start)?,
        principal_id: row.get(start + 1)?,
        tenant_id: row.get(start + 2)?,
        match_email: row.get(start + 3)?,
        revision: u64::try_from(row.get::<i64>(start + 4)?).map_err(|_| DriverError::failed())?,
        created_at: row.get(start + 5)?,
        updated_at: row.get(start + 6)?,
        created_by: row.get(start + 7)?,
        updated_by: row.get(start + 8)?,
    })
}

pub(super) async fn read(
    conn: &Session,
    principal_id: &str,
) -> Result<Option<MicrosoftEnrollmentRecord>, ManagedStoreError> {
    conn.fetch_optional(
        &format!("{PROJECTION} WHERE principal_id = $1"),
        bind![principal_id],
        |row| from_row(row, 0),
    )
    .await
    .map_err(sql_unavailable)
}

pub(super) async fn find_match(
    conn: &Session,
    tenant_id: &str,
    email: Option<&str>,
) -> Result<Option<MicrosoftEnrollmentRecord>, ManagedStoreError> {
    let Some(email) = email.and_then(canonical_microsoft_enrollment_email) else {
        return Ok(None);
    };
    let owner: Option<String> = conn
        .fetch_optional(
            "SELECT principal_id FROM pending_microsoft_enrollments
         WHERE tenant_id = $1 AND match_email = $2",
            bind![tenant_id, email],
            |row| row.get(0),
        )
        .await
        .map_err(sql_unavailable)?;
    match owner {
        Some(principal) => read(conn, &principal).await,
        None => Ok(None),
    }
}

pub(super) async fn enroll_initial_groups(
    directory_on: bool,
    conn: &Session,
    principal_id: &str,
    now: &str,
    actor: &str,
) -> Result<Vec<String>, ManagedStoreError> {
    let processed: bool = conn
        .fetch_one(
            "SELECT microsoft_group_enrollment_processed FROM principals WHERE principal_id = $1",
            bind![principal_id],
            |row| row.get(0),
        )
        .await
        .map_err(sql_unavailable)?;
    if processed {
        return Ok(Vec::new());
    }
    let statement = "SELECT group_id FROM groups WHERE status = 'active'
         AND auto_enroll_new_microsoft_users = 1 AND ($1 = 0 OR NOT EXISTS (
             SELECT 1 FROM external_group_bindings b WHERE b.group_id=groups.group_id)) ORDER BY group_id";
    let groups: Vec<String> = collect_rows(
        conn.fetch(statement, bind![directory_on], |row| row.get(0))
            .await
            .map_err(sql_unavailable)?,
    )?;
    let mut inserted = Vec::new();
    for group_id in groups {
        if conn
            .execute(
                "INSERT INTO principal_groups (principal_id, group_id, created_at, created_by)
             VALUES ($1, $2, $3, $4) ON CONFLICT(principal_id, group_id) DO NOTHING",
                bind![principal_id, group_id, now, actor],
            )
            .await
            .map_err(sql_unavailable)?
            != 0
        {
            inserted.push(group_id);
        }
    }
    conn.execute(
        "UPDATE principals SET microsoft_group_enrollment_processed = 1
        WHERE principal_id = $1",
        bind![principal_id],
    )
    .await
    .map_err(sql_unavailable)?;
    Ok(inserted)
}

pub(super) async fn refresh_email(
    conn: &Session,
    principal_id: &str,
    value: Option<&str>,
    now: &str,
) -> Result<bool, ManagedStoreError> {
    let Some(email) = value.map(str::trim) else {
        return Ok(false);
    };
    let Some(canonical) = canonical_microsoft_enrollment_email(email) else {
        return Ok(false);
    };
    let stored: Option<String> = conn
        .fetch_one(
            "SELECT email FROM principals WHERE principal_id = $1",
            bind![principal_id],
            |row| row.get(0),
        )
        .await
        .map_err(sql_unavailable)?;
    if stored
        .as_deref()
        .and_then(canonical_microsoft_enrollment_email)
        == Some(canonical)
    {
        return Ok(false);
    }
    conn.execute(
        "UPDATE principals SET email = $2, updated_at = $3 WHERE principal_id = $1",
        bind![principal_id, email, now],
    )
    .await
    .map_err(sql_unavailable)?;
    Ok(true)
}

pub(super) async fn refresh_display_name(
    conn: &Session,
    principal_id: &str,
    value: Option<&str>,
    now: &str,
) -> Result<bool, ManagedStoreError> {
    let Some(value) = value.map(str::trim).filter(|value| {
        !value.is_empty() && value.len() <= 256 && !value.chars().any(char::is_control)
    }) else {
        return Ok(false);
    };
    Ok(conn
        .execute(
            "UPDATE principals SET display_name = $2, updated_at = $3
         WHERE principal_id = $1 AND display_name IS DISTINCT FROM $2",
            bind![principal_id, value, now],
        )
        .await
        .map_err(sql_unavailable)?
        != 0)
}

pub(super) async fn check_rows(conn: &Session) -> Result<(), ManagedStoreError> {
    let invalid =
        || ManagedStoreError::SchemaInvalid("pending Microsoft enrollment is invalid".into());
    // Every pending enrollment must have a human owner and no Microsoft
    // login, including a disabled login. Keep unmatched owners visible.
    let sql = format!(
        "SELECT p.kind, m.login_method_id IS NOT NULL, e.*
         FROM ({PROJECTION}) e
         LEFT JOIN principals p ON p.principal_id=e.principal_id
         LEFT JOIN principal_login_methods m ON m.principal_id=e.principal_id
              AND m.method='oidc' AND m.external_provider='microsoft'"
    );
    let rows = conn.records(&sql, bind![]).await?;
    let provider = oidc_provider_state(conn).await?;
    for row in rows {
        let record = from_row(&row, 2)?;
        let kind: String = row.get(0)?;
        let has_login: bool = row.get(1)?;
        if kind != "user"
            || record.revision == 0
            || record.revision > i64::MAX as u64
            || validate_canonical_uuid(&record.enrollment_id, "enrollmentId").is_err()
            || validate_canonical_uuid(&record.tenant_id, "tenantId").is_err()
            || canonical_microsoft_enrollment_email(&record.match_email).as_deref()
                != Some(&record.match_email)
            || provider
                .as_ref()
                .is_none_or(|provider| provider.tenant_id != record.tenant_id)
            || has_login
            || validate_actor(&record.created_by).is_err()
            || validate_actor(&record.updated_by).is_err()
            || DateTime::parse_from_rfc3339(&record.created_at).is_err()
            || DateTime::parse_from_rfc3339(&record.updated_at).is_err()
        {
            return Err(invalid());
        }
    }
    Ok(())
}

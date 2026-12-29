use super::*;

#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalRole {
    #[default]
    User,
    Auditor,
    ServicePolicyManager,
    Admin,
}
// A string only. The derived form of an enum also reads an object with the
// variant as its one key, so `{"admin": null}` would be a role.
impl<'de> Deserialize<'de> for PrincipalRole {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        const ROLES: &[&str] = &["user", "auditor", "service_policy_manager", "admin"];
        let text = String::deserialize(deserializer)?;
        text.parse()
            .map_err(|_| serde::de::Error::unknown_variant(&text, ROLES))
    }
}
impl PrincipalRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Auditor => "auditor",
            Self::ServicePolicyManager => "service_policy_manager",
            Self::Admin => "admin",
        }
    }
    pub fn can_read_admin(self) -> bool {
        matches!(self, Self::Admin | Self::Auditor)
    }
}
impl std::str::FromStr for PrincipalRole {
    type Err = ManagedStoreError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "user" => Ok(Self::User),
            "auditor" => Ok(Self::Auditor),
            "service_policy_manager" => Ok(Self::ServicePolicyManager),
            "admin" => Ok(Self::Admin),
            _ => Err(input_invalid("principal role is invalid")),
        }
    }
}
impl std::fmt::Display for PrincipalRole {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", tag = "kind")]
pub enum PolicyReadScope {
    Global,
    Services { services: BTreeSet<String> },
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", tag = "kind")]
pub enum PolicyWriteScope {
    Global,
    Services { services: BTreeSet<String> },
}
macro_rules! scope_methods {
    ($scope:ident) => {
        impl $scope {
            pub fn services(&self) -> Option<&BTreeSet<String>> {
                match self {
                    Self::Global => None,
                    Self::Services { services } => Some(services),
                }
            }
            pub fn authorizes_service(&self, service: &str) -> bool {
                match self {
                    Self::Global => true,
                    Self::Services { services } => services.contains(service),
                }
            }
            pub fn is_empty(&self) -> bool {
                self.services().is_some_and(BTreeSet::is_empty)
            }
        }
    };
}
scope_methods!(PolicyReadScope);
scope_methods!(PolicyWriteScope);
impl PolicyWriteScope {
    pub fn as_read_scope(&self) -> PolicyReadScope {
        match self {
            Self::Global => PolicyReadScope::Global,
            Self::Services { services } => PolicyReadScope::Services {
                services: services.clone(),
            },
        }
    }
}

#[derive(Debug, Clone)]
pub struct ManagedManagementAuthority {
    pub principal: PrincipalRecord,
    pub policy_read_scope: PolicyReadScope,
    pub policy_write_scope: PolicyWriteScope,
    pub authorities: Vec<EffectiveServicePolicyManagementAuthority>,
}
#[derive(Debug, Clone)]
pub struct PrincipalAccessPatchRequest {
    pub principal_id: String,
    pub role: Option<PrincipalRole>,
    pub self_service_enabled: Option<bool>,
    pub agent_token_issuance: Option<PrincipalAgentTokenIssuanceSetting>,
    pub actor: String,
}
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PrincipalAccessChange {
    pub principal: PrincipalRecord,
    pub previous_role: PrincipalRole,
    pub previous_self_service_enabled: bool,
    pub previous_agent_token_issuance: PrincipalAgentTokenIssuanceSetting,
    /// The account's access key type setting before and after, read in the
    /// transaction; equal when the change did not alter it. `None` from the
    /// entry point that takes no access key types.
    #[serde(skip)]
    pub access_key_types: Option<AccessKeyTypesChange<PrincipalAccessKeyTypes>>,
    pub removed_services: Vec<String>,
    pub revoked_admin_token_ids: Vec<String>,
}
#[derive(Debug, Clone)]
pub struct ServicePolicyManagementAssignmentPutRequest {
    pub service: String,
    pub principal_id: String,
    pub created_by: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ServicePolicyManagementAssignmentRecord {
    pub assignment_id: String,
    pub service: String,
    pub principal_id: String,
    pub display_name: Option<String>,
    pub principal_status: String,
    pub created_at: String,
    pub created_by: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub struct EffectiveServicePolicyManagementAuthority {
    pub service: String,
    pub assignment_id: String,
    pub principal_id: String,
}

pub(super) fn validate_principal_access(
    kind: &str,
    role: PrincipalRole,
    self_service_enabled: bool,
) -> Result<(), ManagedStoreError> {
    let allowed = match kind {
        "user" => true,
        "system" => matches!(
            role,
            PrincipalRole::User | PrincipalRole::ServicePolicyManager
        ),
        "service_account" => role == PrincipalRole::User && !self_service_enabled,
        _ => false,
    };
    if allowed {
        Ok(())
    } else {
        Err(input_invalid(
            "principal kind does not permit this role or self-service setting",
        ))
    }
}
pub(super) async fn require_self_service(
    conn: &Session,
    principal_id: &str,
) -> Result<(), ManagedStoreError> {
    let principal = principal_by_id_without_groups(conn, principal_id).await?;
    if principal.status != "active" {
        return Err(ManagedStoreError::PrincipalDisabled);
    }
    if !principal.self_service_enabled {
        return Err(ManagedStoreError::SelfServiceDisabled);
    }
    Ok(())
}
pub(super) async fn management_authority_conn(
    directory_on: bool,
    conn: &Session,
    principal_id: &str,
) -> Result<ManagedManagementAuthority, ManagedStoreError> {
    let principal = principal_by_id(directory_on, conn, principal_id).await?;
    if principal.status != "active" {
        return Err(ManagedStoreError::PrincipalDisabled);
    }
    let authorities = if principal.role == PrincipalRole::ServicePolicyManager {
        let statement = "SELECT service, assignment_id FROM service_policy_management_assignments WHERE principal_id=$1 ORDER BY service, assignment_id";
        collect_rows(
            conn.fetch(statement, bind![principal_id], |row| {
                Ok(EffectiveServicePolicyManagementAuthority {
                    service: row.get(0)?,
                    assignment_id: row.get(1)?,
                    principal_id: principal_id.into(),
                })
            })
            .await
            .map_err(sql_unavailable)?,
        )?
    } else {
        Vec::new()
    };
    let services = authorities
        .iter()
        .map(|authority| authority.service.clone())
        .collect();
    let policy_write_scope = if principal.role == PrincipalRole::Admin {
        PolicyWriteScope::Global
    } else {
        PolicyWriteScope::Services { services }
    };
    let policy_read_scope = if principal.role.can_read_admin() {
        PolicyReadScope::Global
    } else {
        policy_write_scope.as_read_scope()
    };
    Ok(ManagedManagementAuthority {
        principal,
        policy_read_scope,
        policy_write_scope,
        authorities,
    })
}

/// An already admitted portal write that had to yield before effects. Carry
/// this only inside the mutation owner's future, never on a runtime that
/// might be published to later callers.
pub struct DeferredPolicyWriter {
    pub deadline: tokio::time::Instant,
    pub actor: Option<(crate::IdentityContext, PolicyWriteScope)>,
}

tokio::task_local! {
    static DEFERRED_WRITER: Arc<DeferredPolicyWriter>;
}

impl DeferredPolicyWriter {
    pub async fn run<T>(check: Option<Self>, write: impl Future<Output = T>) -> T {
        match check {
            Some(check) => DEFERRED_WRITER.scope(Arc::new(check), write).await,
            None => write.await,
        }
    }
}

impl ManagedStore {
    /// Only a deferred publisher rechecks the original authority. Run inside
    /// the exclusive transaction so a token or role change cannot intervene.
    pub(super) async fn recheck_policy_writer(
        &self,
        tx: &Session,
    ) -> Result<(), ManagedStoreError> {
        let Ok(check) = DEFERRED_WRITER.try_with(Arc::clone) else {
            return Ok(());
        };
        if let Some((identity, original)) = &check.actor {
            let source = identity
                .source
                .as_ref()
                .ok_or(ManagedStoreError::BrokerTokenNotFound)?;
            let token = broker_token_by_id_principal_class(
                tx,
                source
                    .token_id
                    .as_deref()
                    .ok_or(ManagedStoreError::BrokerTokenNotFound)?,
                &identity.principal,
                source
                    .token_class
                    .clone()
                    .ok_or(ManagedStoreError::BrokerTokenClassDenied)?,
            )
            .await?;
            if token.revoked_at.is_some() {
                return Err(ManagedStoreError::BrokerTokenRevoked);
            }
            if timestamp_is_past(token.expires_at.as_deref()) {
                return Err(ManagedStoreError::BrokerTokenExpired);
            }
            if token.paused_at.is_some() {
                return Err(ManagedStoreError::BrokerTokenPaused);
            }
            let current =
                management_authority_conn(self.microsoft_directory, tx, &identity.principal)
                    .await?;
            if current.principal.kind != "user" {
                return Err(ManagedStoreError::BrokerTokenClassDenied);
            }
            match (&current.policy_write_scope, original) {
                (PolicyWriteScope::Global, _) => (),
                (
                    PolicyWriteScope::Services { services },
                    PolicyWriteScope::Services { services: admitted },
                ) if !admitted.is_empty() && admitted.is_subset(services) => (),
                _ => return Err(ManagedStoreError::RightMissing),
            }
        }
        if tokio::time::Instant::now() >= check.deadline {
            return Err(ManagedStoreError::Unavailable(
                "managed publication wait expired".into(),
            ));
        }
        Ok(())
    }

    pub async fn management_authority(
        &self,
        principal_id: &str,
    ) -> Result<ManagedManagementAuthority, ManagedStoreError> {
        validate_principal_id(principal_id)?;
        let tx = self.begin(Class::Snapshot).await?;
        let staged = management_authority_conn(self.microsoft_directory, &tx, principal_id).await;
        tx.finish(staged).await
    }
    pub async fn effective_service_policy_management_services(
        &self,
        principal_id: &str,
    ) -> Result<Vec<String>, ManagedStoreError> {
        Ok(self
            .management_authority(principal_id)
            .await?
            .authorities
            .into_iter()
            .map(|authority| authority.service)
            .collect())
    }
    pub async fn effective_service_policy_management_authorities(
        &self,
        principal_id: &str,
    ) -> Result<Vec<EffectiveServicePolicyManagementAuthority>, ManagedStoreError> {
        Ok(self.management_authority(principal_id).await?.authorities)
    }
    pub async fn patch_principal_access(
        &self,
        request: PrincipalAccessPatchRequest,
        registry: &ConfiguredExecutionContexts,
    ) -> Result<PrincipalAccessChange, ManagedStoreError> {
        self.patch_principal_access_inner(request, None, false, registry)
            .await
    }

    /// Changes an account's access settings in one transaction, replacing
    /// its access key type setting when one is given. A setting equal to the
    /// stored one writes nothing.
    pub async fn patch_principal_access_with_access_key_types(
        &self,
        request: PrincipalAccessPatchRequest,
        access_key_types: Option<AccessKeyTypesWrite<'_, PrincipalAccessKeyTypes>>,
        registry: &ConfiguredExecutionContexts,
    ) -> Result<PrincipalAccessChange, ManagedStoreError> {
        self.patch_principal_access_inner(request, access_key_types, true, registry)
            .await
    }

    async fn patch_principal_access_inner(
        &self,
        request: PrincipalAccessPatchRequest,
        access_key_types: Option<AccessKeyTypesWrite<'_, PrincipalAccessKeyTypes>>,
        report_access_key_types: bool,
        registry: &ConfiguredExecutionContexts,
    ) -> Result<PrincipalAccessChange, ManagedStoreError> {
        let mut request = request;
        request.agent_token_issuance = request
            .agent_token_issuance
            .as_ref()
            .map(|setting| setting.canonicalized(registry))
            .transpose()?;
        validate_principal_id(&request.principal_id)?;
        validate_actor(&request.actor)?;
        if request.role.is_none()
            && request.self_service_enabled.is_none()
            && request.agent_token_issuance.is_none()
            && access_key_types.is_none()
        {
            return Err(input_invalid("at least one access setting is required"));
        }
        if let Some(write) = &access_key_types {
            write.setting.validate(write.configured)?;
        }
        let tx = self.begin(Class::Exclusive).await?;
        let staged = async {
        let principal =
            principal_by_id(self.microsoft_directory, &tx, &request.principal_id).await?;
        let role = request.role.unwrap_or(principal.role);
        let self_service_enabled = request
            .self_service_enabled
            .unwrap_or(principal.self_service_enabled);
        validate_principal_access(&principal.kind, role, self_service_enabled)?;
        let agent_token_issuance = request
            .agent_token_issuance
            .unwrap_or_else(|| principal.agent_token_issuance.clone());
        let role_changed = role != principal.role;
        if role_changed
            && principal_is_active_admin(&tx, &request.principal_id).await?
            && active_admin_principal_count(&tx).await? <= 1
        {
            return Err(input_invalid("last active admin cannot lose admin role"));
        }
        let mut removed_services = Vec::new();
        let mut revoked_admin_token_ids = Vec::new();
        let now = normalized_now_string();
        if role_changed {
            let statement = "SELECT service FROM service_policy_management_assignments WHERE principal_id=$1 ORDER BY service";
            removed_services = collect_rows(
                tx.fetch(statement, bind![&request.principal_id], |row| row.get(0))
                    .await
                    .map_err(sql_unavailable)?,
            )?;
            tx.execute(
                "DELETE FROM service_policy_management_assignments WHERE principal_id=$1",
                bind![&request.principal_id],
            )
            .await
            .map_err(sql_unavailable)?;
            let statement = "SELECT token_id FROM broker_tokens WHERE principal_id=$1 AND token_class='admin' AND revoked_at IS NULL ORDER BY token_id";
            revoked_admin_token_ids = collect_rows(
                tx.fetch(statement, bind![&request.principal_id], |row| row.get(0))
                    .await
                    .map_err(sql_unavailable)?,
            )?;
            tx.execute("UPDATE broker_tokens SET revoked_at=$2, revoked_by=$3 WHERE principal_id=$1 AND token_class='admin' AND revoked_at IS NULL", bind![request.principal_id,now,request.actor]).await.map_err(sql_unavailable)?;
        }
        if role_changed
            || self_service_enabled != principal.self_service_enabled
            || agent_token_issuance != principal.agent_token_issuance
        {
            tx.execute("UPDATE principals SET role=$2,self_service_enabled=$3,agent_token_issuance=$4,updated_at=$5 WHERE principal_id=$1",bind![request.principal_id,role.as_str(),self_service_enabled,agent_token_issuance.mode.as_str(),now]).await.map_err(sql_unavailable)?;
        }
        if agent_token_issuance != principal.agent_token_issuance {
            agent_token_issuance::replace_contexts(
                &tx,
                true,
                &request.principal_id,
                &agent_token_issuance.allowed_execution_contexts,
            )
            .await?;
        }
        let access_key_types = access_key_types::write_principal_setting(
            &tx,
            &request.principal_id,
            access_key_types,
            report_access_key_types,
        )
        .await?;
        if access_key_types
            .as_ref()
            .is_some_and(|change| change.previous != change.current)
        {
            tx.execute(
                "UPDATE principals SET updated_at = $2 WHERE principal_id = $1",
                bind![request.principal_id, now],
            )
            .await
            .map_err(sql_unavailable)?;
        }
        let result = PrincipalAccessChange {
            principal: principal_by_id(self.microsoft_directory, &tx, &request.principal_id)
                .await?,
            previous_role: principal.role,
            previous_self_service_enabled: principal.self_service_enabled,
            previous_agent_token_issuance: principal.agent_token_issuance,
            access_key_types,
            removed_services,
            revoked_admin_token_ids,
        };
        Ok(result)
        }.await;
        tx.finish(staged).await
    }
    pub async fn put_service_policy_management_assignment(
        &self,
        request: ServicePolicyManagementAssignmentPutRequest,
    ) -> Result<ServicePolicyManagementAssignmentRecord, ManagedStoreError> {
        validate_policy_grant_service_field(&request.service)?;
        validate_principal_id(&request.principal_id)?;
        validate_actor(&request.created_by)?;
        let tx = self.begin(Class::Exclusive).await?;
        let staged = async {
        let authority =
            management_authority_conn(self.microsoft_directory, &tx, &request.principal_id).await?;
        if authority.principal.role != PrincipalRole::ServicePolicyManager {
            return Err(input_invalid(
                "service policy scope requires the service_policy_manager role",
            ));
        }
        tx.execute("INSERT INTO service_policy_management_assignments (assignment_id,service,principal_id,created_at,created_by) VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING",bind![Uuid::new_v4().to_string(),request.service,request.principal_id,normalized_now_string(),request.created_by]).await.map_err(sql_unavailable)?;
        let assignment = service_policy_management_assignments(&tx, Some(&request.service))
            .await?
            .into_iter()
            .find(|assignment| assignment.principal_id == request.principal_id)
            .ok_or(ManagedStoreError::PrincipalNotFound)?;
        Ok(assignment)
        }.await;
        tx.finish(staged).await
    }
    pub async fn delete_service_policy_management_assignment(
        &self,
        service: &str,
        principal_id: &str,
    ) -> Result<bool, ManagedStoreError> {
        validate_policy_grant_service_field(service)?;
        validate_principal_id(principal_id)?;
        let tx = self.begin(Class::Exclusive).await?;
        let staged = async {
        let changed = tx.execute("DELETE FROM service_policy_management_assignments WHERE service=$1 AND principal_id=$2",bind![service,principal_id]).await.map_err(sql_unavailable)?;
        Ok(changed != 0)
        }.await;
        tx.finish(staged).await
    }
    pub async fn service_policy_management_assignments(
        &self,
        service: Option<&str>,
    ) -> Result<Vec<ServicePolicyManagementAssignmentRecord>, ManagedStoreError> {
        let conn = self.begin(Class::Snapshot).await?;
        let result = async {
            if let Some(service) = service {
                validate_policy_grant_service_field(service)?;
            }
            service_policy_management_assignments(&conn, service).await
        }
        .await;
        conn.finish(result).await
    }
}
async fn service_policy_management_assignments(
    conn: &Session,
    service: Option<&str>,
) -> Result<Vec<ServicePolicyManagementAssignmentRecord>, ManagedStoreError> {
    let statement = "SELECT a.assignment_id,a.service,a.principal_id,p.display_name,p.status,a.created_at,a.created_by FROM service_policy_management_assignments a JOIN principals p ON p.principal_id=a.principal_id WHERE ($1::text IS NULL OR a.service=$1) ORDER BY a.service,a.principal_id";
    collect_rows(
        conn.fetch(statement, bind![service], |row| {
            Ok(ServicePolicyManagementAssignmentRecord {
                assignment_id: row.get(0)?,
                service: row.get(1)?,
                principal_id: row.get(2)?,
                display_name: row.get(3)?,
                principal_status: row.get(4)?,
                created_at: row.get(5)?,
                created_by: row.get(6)?,
            })
        })
        .await
        .map_err(sql_unavailable)?,
    )
}

/// The operation's authorization purpose is independent of its target owner.
/// Administrative token management remains available when personal access is off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentTokenManagementPurpose {
    Personal,
    Administrative,
}

/// Distinguishes personal management from an administrator acting on a target,
/// including an administrator explicitly managing their own principal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialManagementPurpose {
    Personal,
    Administrative,
}
impl CredentialManagementPurpose {
    pub(super) async fn check_active_owner(
        self,
        conn: &Session,
        principal_id: &str,
    ) -> Result<(), ManagedStoreError> {
        if self == Self::Personal {
            return require_self_service(conn, principal_id).await;
        }
        if principal_by_id_without_groups(conn, principal_id)
            .await?
            .status
            != "active"
        {
            return Err(ManagedStoreError::PrincipalDisabled);
        }
        Ok(())
    }
}

use super::*;

/// The administrator-owned principal setting. Inheritance grants nothing by itself.
#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalAgentTokenIssuance {
    #[default]
    Inherit,
    Disabled,
    ReadOnly,
    WriteCapable,
}

/// Effective permission, also used for a managed group's contribution.
#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum AgentTokenIssuanceMode {
    #[default]
    Disabled,
    ReadOnly,
    WriteCapable,
}

macro_rules! issuance_enum_text {
    ($name:ident, $message:literal, {$($variant:ident => $text:literal),+ $(,)?}) => {
        impl $name {
            pub fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $text),+ }
            }
        }
        impl std::str::FromStr for $name {
            type Err = ManagedStoreError;
            fn from_str(value: &str) -> Result<Self, Self::Err> {
                match value { $($text => Ok(Self::$variant),)+ _ => Err(input_invalid($message)) }
            }
        }
        impl std::fmt::Display for $name {
            fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str(self.as_str())
            }
        }
    };
}
issuance_enum_text!(PrincipalAgentTokenIssuance, "principal agent token issuance is invalid", {
    Inherit => "inherit", Disabled => "disabled", ReadOnly => "read_only", WriteCapable => "write_capable"
});
issuance_enum_text!(AgentTokenIssuanceMode, "group agent token issuance is invalid", {
    Disabled => "disabled", ReadOnly => "read_only", WriteCapable => "write_capable"
});

/// Reads a mode from a string only. The derived form of an enum also reads
/// an object with the variant as its one key, so `{"read_only": null}`
/// would be a mode.
macro_rules! issuance_mode_from_string {
    ($name:ident, [$($text:literal),+ $(,)?]) => {
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let text = String::deserialize(deserializer)?;
                text.parse()
                    .map_err(|_| serde::de::Error::unknown_variant(&text, &[$($text),+]))
            }
        }
    };
}
issuance_mode_from_string!(
    PrincipalAgentTokenIssuance,
    ["inherit", "disabled", "read_only", "write_capable"]
);
issuance_mode_from_string!(
    AgentTokenIssuanceMode,
    ["disabled", "read_only", "write_capable"]
);

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AgentTokenIssuanceSource {
    User,
    Groups,
    Default,
}
issuance_enum_text!(AgentTokenIssuanceSource, "agent token issuance source is invalid", {
    User => "user", Groups => "groups", Default => "default"
});

/// Trusted runtime context, never a request-controlled bypass or persisted authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentTokenIssuanceAuthority {
    Managed,
    Toml,
}
issuance_enum_text!(AgentTokenIssuanceAuthority, "identity authority is invalid", {
    Managed => "managed", Toml => "toml"
});

/// Trusted snapshot inputs for policy projection and personal token issuance.
#[derive(Debug, Clone)]
pub struct AgentTokenIssuanceEnvironment {
    authority: AgentTokenIssuanceAuthority,
    contexts: ConfiguredExecutionContexts,
}
impl AgentTokenIssuanceEnvironment {
    pub fn new(
        authority: AgentTokenIssuanceAuthority,
        contexts: ConfiguredExecutionContexts,
    ) -> Self {
        Self {
            authority,
            contexts,
        }
    }
    pub fn authority(&self) -> AgentTokenIssuanceAuthority {
        self.authority
    }
    pub fn contexts(&self) -> &ConfiguredExecutionContexts {
        &self.contexts
    }
}

macro_rules! configured_setting {
    ($name:ident, $mode:ty, $enabled:expr) => {
        #[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
        #[serde(rename_all = "camelCase")]
        #[non_exhaustive]
        pub struct $name {
            pub mode: $mode,
            pub allowed_execution_contexts: Vec<String>,
        }
        impl $name {
            pub fn new(
                mode: $mode,
                mut allowed_execution_contexts: Vec<String>,
            ) -> Result<Self, ManagedStoreError> {
                validate_contexts(&allowed_execution_contexts, ($enabled)(mode))?;
                allowed_execution_contexts.sort();
                Ok(Self {
                    mode,
                    allowed_execution_contexts,
                })
            }
            pub fn validate(
                &self,
                registry: &ConfiguredExecutionContexts,
            ) -> Result<(), ManagedStoreError> {
                validate_contexts(&self.allowed_execution_contexts, ($enabled)(self.mode))?;
                if self
                    .allowed_execution_contexts
                    .iter()
                    .any(|context| !registry.contains(context))
                {
                    return Err(input_invalid(
                        "agent token issuance names an unconfigured execution context",
                    ));
                }
                Ok(())
            }
            pub(super) fn validate_stored(
                &self,
                registry: &ConfiguredExecutionContexts,
            ) -> Result<(), ManagedStoreError> {
                validate_contexts(&self.allowed_execution_contexts, ($enabled)(self.mode))
                    .map_err(|_| invalid_stored_policy())?;
                // A projection may retain an admitted snapshot while a newer
                // runtime publishes a valid policy containing a newly added context.
                if self
                    .allowed_execution_contexts
                    .iter()
                    .any(|context| !registry.contains(context))
                {
                    return Err(ManagedStoreError::VersionConflict);
                }
                Ok(())
            }
            pub(super) fn canonicalized(
                &self,
                registry: &ConfiguredExecutionContexts,
            ) -> Result<Self, ManagedStoreError> {
                self.validate(registry)?;
                Self::new(self.mode, self.allowed_execution_contexts.clone())
            }
        }
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase", deny_unknown_fields)]
                struct Wire {
                    mode: $mode,
                    allowed_execution_contexts: Vec<String>,
                }
                // An object only: an array of the two members in order
                // is not a setting.
                let wire: Wire = crate::object_only(deserializer)?;
                Self::new(wire.mode, wire.allowed_execution_contexts)
                    .map_err(serde::de::Error::custom)
            }
        }
    };
}
configured_setting!(
    PrincipalAgentTokenIssuanceSetting,
    PrincipalAgentTokenIssuance,
    |mode| matches!(
        mode,
        PrincipalAgentTokenIssuance::ReadOnly | PrincipalAgentTokenIssuance::WriteCapable
    )
);
configured_setting!(
    GroupAgentTokenIssuanceSetting,
    AgentTokenIssuanceMode,
    |mode| mode != AgentTokenIssuanceMode::Disabled
);

pub(super) fn invalid_stored_policy() -> ManagedStoreError {
    ManagedStoreError::SchemaInvalid("stored agent token issuance setting is invalid".into())
}

fn validate_contexts(contexts: &[String], enabled: bool) -> Result<(), ManagedStoreError> {
    if contexts.len() > EXECUTION_CONTEXT_MAX_VALUES
        || contexts
            .iter()
            .any(|value| !is_valid_execution_context_value(value))
        || contexts.iter().collect::<BTreeSet<_>>().len() != contexts.len()
        || enabled == contexts.is_empty()
    {
        return Err(input_invalid(
            "agent token issuance requires unique valid contexts and a nonempty list exactly when enabled",
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[non_exhaustive]
pub struct AgentTokenIssuanceContextPolicy {
    pub execution_context: String,
    pub mode: AgentTokenIssuanceMode,
    pub group_ids: Vec<String>,
}
impl AgentTokenIssuanceContextPolicy {
    pub fn new(
        execution_context: String,
        mode: AgentTokenIssuanceMode,
        group_ids: Vec<String>,
    ) -> Self {
        Self {
            execution_context,
            mode,
            group_ids,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AgentTokenIssuancePolicy {
    pub source: AgentTokenIssuanceSource,
    pub contexts: Vec<AgentTokenIssuanceContextPolicy>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum TokenIssuanceDenial {
    Disabled,
    ContextNotAllowed,
    ReadOnlyRequired,
}
issuance_enum_text!(TokenIssuanceDenial, "agent token issuance denial is invalid", {
    Disabled => "disabled", ContextNotAllowed => "context_not_allowed", ReadOnlyRequired => "read_only_required"
});
impl TokenIssuanceDenial {
    pub fn message(self) -> &'static str {
        match self {
            Self::Disabled => "Agent token issuance is disabled for this account",
            Self::ContextNotAllowed => {
                "Personal agent tokens are not allowed in every requested execution context"
            }
            Self::ReadOnlyRequired => {
                "The selected execution contexts require a read-only agent token"
            }
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupAgentTokenIssuanceChange {
    pub previous: GroupAgentTokenIssuanceSetting,
    pub current: GroupAgentTokenIssuanceSetting,
}

pub(super) fn resolve_policy(
    setting: &PrincipalAgentTokenIssuanceSetting,
    contributions: impl IntoIterator<Item = (String, GroupAgentTokenIssuanceSetting)>,
    registry: &ConfiguredExecutionContexts,
) -> AgentTokenIssuancePolicy {
    let contributions: Vec<_> = contributions.into_iter().collect();
    let override_mode = match setting.mode {
        PrincipalAgentTokenIssuance::Inherit => None,
        PrincipalAgentTokenIssuance::Disabled => Some(AgentTokenIssuanceMode::Disabled),
        PrincipalAgentTokenIssuance::ReadOnly => Some(AgentTokenIssuanceMode::ReadOnly),
        PrincipalAgentTokenIssuance::WriteCapable => Some(AgentTokenIssuanceMode::WriteCapable),
    };
    let mut contexts = Vec::new();
    for context in registry.iter() {
        let mut mode = AgentTokenIssuanceMode::Disabled;
        let mut group_ids = BTreeSet::new();
        if let Some(value) = override_mode {
            if setting
                .allowed_execution_contexts
                .iter()
                .any(|value| value == context)
            {
                mode = value;
            }
        } else {
            for (group_id, contribution) in &contributions {
                if !contribution
                    .allowed_execution_contexts
                    .iter()
                    .any(|value| value == context)
                    || contribution.mode == AgentTokenIssuanceMode::Disabled
                    || contribution.mode < mode
                {
                    continue;
                }
                if contribution.mode > mode {
                    group_ids.clear();
                    mode = contribution.mode;
                }
                group_ids.insert(group_id.clone());
            }
        }
        if mode != AgentTokenIssuanceMode::Disabled {
            contexts.push(AgentTokenIssuanceContextPolicy {
                execution_context: context.to_owned(),
                mode,
                group_ids: group_ids.into_iter().collect(),
            });
        }
    }
    AgentTokenIssuancePolicy {
        source: if override_mode.is_some() {
            AgentTokenIssuanceSource::User
        } else if contexts.is_empty() {
            AgentTokenIssuanceSource::Default
        } else {
            AgentTokenIssuanceSource::Groups
        },
        contexts,
    }
}

// A left join retains owners with no contexts, including invalid enabled
// settings. Decode those as an empty list for the usual policy validation.
const CONTEXTS: &str = "COALESCE(
    array_agg(c.execution_context ORDER BY c.execution_context)
        FILTER (WHERE c.execution_context IS NOT NULL),
    ARRAY[]::text[])";

pub(super) async fn policy_at_conn(
    directory_on: bool,
    conn: &Session,
    principal: &PrincipalRecord,
    environment: &AgentTokenIssuanceEnvironment,
    resolved_at: &str,
) -> Result<AgentTokenIssuancePolicy, ManagedStoreError> {
    principal
        .agent_token_issuance
        .validate_stored(environment.contexts())?;
    let mut contributions = Vec::new();
    if principal.agent_token_issuance.mode == PrincipalAgentTokenIssuance::Inherit
        && environment.authority() == AgentTokenIssuanceAuthority::Managed
    {
        let external = microsoft_contributions(directory_on);
        let sql = format!(
            "WITH membership AS (
                SELECT group_id FROM principal_groups WHERE principal_id=$3
                UNION
                SELECT group_id FROM ({external}) AS microsoft WHERE principal_id=$3
             )
             SELECT g.group_id, g.agent_token_issuance, {CONTEXTS}
             FROM membership m JOIN groups g USING (group_id)
             LEFT JOIN group_agent_token_issuance_contexts c USING (group_id)
             WHERE g.status='active'
             GROUP BY g.group_id, g.agent_token_issuance ORDER BY g.group_id"
        );
        let rows = conn
            .records(
                &sql,
                bind![resolved_at, directory_on, &principal.principal_id],
            )
            .await?;
        for row in rows {
            let mode = row.get::<String>(1)?;
            let setting = GroupAgentTokenIssuanceSetting::new(
                mode.parse().map_err(|_| invalid_stored_policy())?,
                row.get(2)?,
            )
            .map_err(|_| invalid_stored_policy())?;
            setting.validate_stored(environment.contexts())?;
            contributions.push((row.get(0)?, setting));
        }
    }
    Ok(resolve_policy(
        &principal.agent_token_issuance,
        contributions,
        environment.contexts(),
    ))
}

pub(super) fn authorize(
    policy: &AgentTokenIssuancePolicy,
    read_only: bool,
    requested_contexts: &[crate::ExecutionContext],
) -> Result<(), ManagedStoreError> {
    let category = if policy.contexts.is_empty() {
        Some(TokenIssuanceDenial::Disabled)
    } else if requested_contexts.iter().any(|requested| {
        !policy
            .contexts
            .iter()
            .any(|row| row.execution_context == requested.as_str())
    }) {
        Some(TokenIssuanceDenial::ContextNotAllowed)
    } else if !read_only
        && requested_contexts.iter().any(|requested| {
            policy.contexts.iter().any(|row| {
                row.execution_context == requested.as_str()
                    && row.mode == AgentTokenIssuanceMode::ReadOnly
            })
        })
    {
        Some(TokenIssuanceDenial::ReadOnlyRequired)
    } else {
        None
    };
    match category {
        Some(category) => Err(ManagedStoreError::TokenIssuanceDenied { category }),
        None => Ok(()),
    }
}

impl ManagedStore {
    pub async fn agent_token_issuance_policy(
        &self,
        principal_id: &str,
        environment: &AgentTokenIssuanceEnvironment,
    ) -> Result<AgentTokenIssuancePolicy, ManagedStoreError> {
        validate_principal_id(principal_id)?;
        let tx = self.begin(Class::Snapshot).await?;
        let result = async {
            let principal = principal_by_id_without_groups(&tx, principal_id).await?;
            let policy = policy_at_conn(
                self.microsoft_directory,
                &tx,
                &principal,
                environment,
                &normalized_now_string(),
            )
            .await?;
            Ok(policy)
        }
        .await;
        tx.finish(result).await
    }
    pub async fn validate_agent_token_issuance_context_references(
        &self,
        environment: &AgentTokenIssuanceEnvironment,
    ) -> Result<(), ManagedStoreError> {
        let conn = self.begin(Class::Snapshot).await?;
        let result = async {
        for (table, owner_column) in [
            ("principal_agent_token_issuance_contexts", "principal_id"),
            ("group_agent_token_issuance_contexts", "group_id"),
        ] {
            if owner_column == "group_id"
                && environment.authority() == AgentTokenIssuanceAuthority::Toml
            {
                continue;
            }
            let statement = &format!("SELECT {owner_column}, execution_context FROM {table} ORDER BY {owner_column}, execution_context");
            let rows = collect_rows(
                conn.fetch(statement, bind![], |row| {
                        Ok((row.get::<String>(0)?, row.get::<String>(1)?))
                    }).await
                    .map_err(sql_unavailable)?,
            )?;
            let invalid: Vec<_> = rows
                .iter()
                .filter(|(_, context)| !environment.contexts().contains(context))
                .take(10)
                .map(|(owner, context)| {
                    format!("{owner_column}={owner:.128} context={context:.64}")
                })
                .collect();
            if !invalid.is_empty() {
                return Err(ManagedStoreError::SchemaInvalid(format!(
                    "stored agent token issuance references unconfigured contexts: {}",
                    invalid.join(", ")
                )));
            }
        }
        Ok(())
    }.await;
        conn.finish(result).await
    }
}

pub(super) async fn load_contexts(
    conn: &Session,
    principal: bool,
    owner: &str,
) -> Result<Vec<String>, ManagedStoreError> {
    let (table, column) = if principal {
        ("principal_agent_token_issuance_contexts", "principal_id")
    } else {
        ("group_agent_token_issuance_contexts", "group_id")
    };
    let statement = &format!(
        "SELECT execution_context FROM {table} WHERE {column}=$1 ORDER BY execution_context"
    );
    collect_rows(
        conn.fetch(statement, bind![owner], |row| row.get(0))
            .await
            .map_err(sql_unavailable)?,
    )
}
pub(super) async fn replace_contexts(
    conn: &Session,
    principal: bool,
    owner: &str,
    contexts: &[String],
) -> Result<(), ManagedStoreError> {
    let (table, column) = if principal {
        ("principal_agent_token_issuance_contexts", "principal_id")
    } else {
        ("group_agent_token_issuance_contexts", "group_id")
    };
    conn.execute(
        &format!("DELETE FROM {table} WHERE {column}=$1"),
        bind![owner],
    )
    .await
    .map_err(sql_unavailable)?;
    for context in contexts {
        conn.execute(
            &format!("INSERT INTO {table} ({column}, execution_context) VALUES ($1,$2)"),
            bind![owner, context],
        )
        .await
        .map_err(sql_unavailable)?;
    }
    Ok(())
}

pub(super) async fn validate_context_rows(conn: &Session) -> Result<(), ManagedStoreError> {
    for (owners, column, children, principal) in [
        (
            "principals",
            "principal_id",
            "principal_agent_token_issuance_contexts",
            true,
        ),
        (
            "groups",
            "group_id",
            "group_agent_token_issuance_contexts",
            false,
        ),
    ] {
        let sql = format!(
            "SELECT o.{column}, o.agent_token_issuance, {CONTEXTS}
             FROM {owners} o LEFT JOIN {children} c USING ({column})
             GROUP BY o.{column}, o.agent_token_issuance ORDER BY o.{column}"
        );
        for row in conn.records(&sql, bind![]).await? {
            let owner: String = row.get(0)?;
            let mode: String = row.get(1)?;
            let contexts = row.get(2)?;
            let valid = if principal {
                mode.parse().and_then(|mode| {
                    PrincipalAgentTokenIssuanceSetting::new(mode, contexts).map(|_| ())
                })
            } else {
                mode.parse().and_then(|mode| {
                    GroupAgentTokenIssuanceSetting::new(mode, contexts).map(|_| ())
                })
            };
            valid.map_err(|_| {
                ManagedStoreError::SchemaInvalid(format!(
                    "invalid agent token issuance mode/context list for {column}={owner:.128}"
                ))
            })?;
        }
    }
    Ok(())
}

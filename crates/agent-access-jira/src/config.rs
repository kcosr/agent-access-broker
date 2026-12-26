//! `[providers.jira]` configuration, validation, and registration.
use super::*;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JiraProviderConfig {
    pub tenant_host: String,
    pub cloud_id: Option<String>,
    pub egress_proxy: Option<EgressProxyConfig>,
    #[serde(default)]
    pub allowed_upstream_hosts: Vec<String>,
    #[serde(default)]
    pub attachments: AttachmentLimitsConfig,
    #[serde(default)]
    pub content: JiraContentConfig,
    #[serde(default)]
    pub search: SearchLimitsConfig,
    #[serde(default)]
    pub listing: JiraListingConfig,
    #[serde(default)]
    pub comments: JiraCommentsConfig,
    #[serde(default)]
    pub issue_links: JiraIssueLinksConfig,
    #[serde(default)]
    pub custom_fields: JiraCustomFieldsConfig,
}

/// Independent custom-field policies for editing and creating issues.
/// Ordinary project and action grants still authorize each request.
#[derive(Debug, Clone, Default, Deserialize, serde::Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct JiraCustomFieldsConfig {
    pub update_default_policy: JiraCustomFieldDefaultPolicy,
    pub update_allowed_field_ids: Vec<String>,
    pub update_denied_field_ids: Vec<String>,
    pub create_default_policy: JiraCustomFieldDefaultPolicy,
    pub create_allowed_field_ids: Vec<String>,
    pub create_denied_field_ids: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(try_from = "String")]
pub enum JiraCustomFieldDefaultPolicy {
    #[default]
    Deny,
    Allow,
}

impl JiraCustomFieldDefaultPolicy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Deny => "deny",
            Self::Allow => "allow",
        }
    }
}

impl TryFrom<String> for JiraCustomFieldDefaultPolicy {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "deny" => Ok(Self::Deny),
            "allow" => Ok(Self::Allow),
            _ => Err("custom-field default policy must be \"deny\" or \"allow\""),
        }
    }
}

impl JiraCustomFieldsConfig {
    pub(super) fn update_policy(&self) -> CustomFieldPolicy<'_> {
        CustomFieldPolicy {
            default_policy: self.update_default_policy,
            allowed: &self.update_allowed_field_ids,
            denied: &self.update_denied_field_ids,
        }
    }

    pub(super) fn create_policy(&self) -> CustomFieldPolicy<'_> {
        CustomFieldPolicy {
            default_policy: self.create_default_policy,
            allowed: &self.create_allowed_field_ids,
            denied: &self.create_denied_field_ids,
        }
    }
}

pub(super) struct CustomFieldPolicy<'a> {
    default_policy: JiraCustomFieldDefaultPolicy,
    allowed: &'a [String],
    denied: &'a [String],
}

impl CustomFieldPolicy<'_> {
    /// Tests a field ID already checked for canonical spelling.
    pub(super) fn allows(&self, field_id: &str) -> bool {
        match self.default_policy {
            JiraCustomFieldDefaultPolicy::Deny => self.allowed.iter().any(|id| id == field_id),
            JiraCustomFieldDefaultPolicy::Allow => !self.denied.iter().any(|id| id == field_id),
        }
    }

    pub(super) fn documentation(&self) -> Value {
        let policy = self.default_policy.as_str();
        match self.default_policy {
            JiraCustomFieldDefaultPolicy::Deny => {
                json!({"customFieldDefaultPolicy": policy, "allowedFieldIds": self.allowed})
            }
            JiraCustomFieldDefaultPolicy::Allow => {
                json!({"customFieldDefaultPolicy": policy, "deniedFieldIds": self.denied})
            }
        }
    }

    fn validate(&self, operation: &str, errors: &mut Vec<String>) {
        for (list, ids, required_policy) in [
            ("allowed", self.allowed, JiraCustomFieldDefaultPolicy::Deny),
            ("denied", self.denied, JiraCustomFieldDefaultPolicy::Allow),
        ] {
            let label = format!("providers.jira.custom_fields.{operation}_{list}_field_ids");
            if !ids.is_empty() && self.default_policy != required_policy {
                errors.push(format!(
                    "{label} must be empty when {operation}_default_policy is \"{}\"",
                    self.default_policy.as_str()
                ));
            }
            let mut field_ids = BTreeSet::new();
            if ids.len() > 100
                || ids
                    .iter()
                    .any(|id| !create_fields::valid_field_id(id) || !field_ids.insert(id))
            {
                errors.push(format!("{label} must contain at most 100 unique canonical custom-field IDs of at most 128 bytes"));
            }
        }
    }
}

/// Work limits for live project enumeration.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct JiraListingConfig {
    pub max_results: u32,
    pub max_candidate_pages: u32,
    pub max_upstream_requests: u32,
    pub max_scan_bytes: u64,
}

impl Default for JiraListingConfig {
    fn default() -> Self {
        Self {
            max_results: 50,
            max_candidate_pages: 4,
            max_upstream_requests: 8,
            max_scan_bytes: 16 * 1024 * 1024,
        }
    }
}

impl JiraProviderConfig {
    /// The Atlassian site this configuration routes by.
    pub(crate) fn site(&self) -> agent_access_atlassian::AtlassianSite<'_> {
        agent_access_atlassian::AtlassianSite {
            tenant_host: &self.tenant_host,
            cloud_id: self.cloud_id.as_deref(),
            egress_proxy: self.egress_proxy.as_ref(),
            allowed_upstream_hosts: &self.allowed_upstream_hosts,
        }
    }
}

#[derive(Debug, Clone, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct JiraContentConfig {
    #[serde(default)]
    pub preferred_output_format: Option<OutputContentFormat>,
    #[serde(default)]
    pub comment_formats: Vec<String>,
    #[serde(default = "default_jira_body_max_bytes")]
    pub max_body_bytes: u64,
}

impl Default for JiraContentConfig {
    fn default() -> Self {
        Self {
            preferred_output_format: None,
            comment_formats: vec![],
            max_body_bytes: default_jira_body_max_bytes(),
        }
    }
}

pub(crate) fn default_jira_body_max_bytes() -> u64 {
    1024 * 1024
}

#[derive(Debug, Clone, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct JiraCommentsConfig {
    #[serde(default = "default_comment_max_results")]
    pub max_results: u32,
    #[serde(default = "default_comment_body_max_results")]
    pub body_max_results: u32,
    /// Aggregate native ADF bytes per body page; omission inherits the per-body cap.
    pub max_page_body_bytes: Option<u64>,
    #[serde(default = "default_comment_property_value_max_bytes")]
    pub max_property_value_bytes: u64,
    #[serde(default = "default_comment_property_key_prefixes")]
    pub allowed_property_key_prefixes: Vec<String>,
    #[serde(default)]
    pub allowed_visibility: Vec<JiraCommentVisibilityConfig>,
}

impl Default for JiraCommentsConfig {
    fn default() -> Self {
        Self {
            max_results: default_comment_max_results(),
            body_max_results: default_comment_body_max_results(),
            max_page_body_bytes: None,
            max_property_value_bytes: default_comment_property_value_max_bytes(),
            allowed_property_key_prefixes: default_comment_property_key_prefixes(),
            allowed_visibility: vec![],
        }
    }
}

pub(crate) fn default_comment_max_results() -> u32 {
    50
}

pub(crate) fn default_comment_body_max_results() -> u32 {
    20
}

pub(crate) fn default_comment_property_value_max_bytes() -> u64 {
    32_768
}

pub(crate) fn default_comment_property_key_prefixes() -> Vec<String> {
    vec!["agent-access.".to_string()]
}

#[derive(Debug, Clone, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct JiraIssueLinksConfig {
    #[serde(default = "default_jira_dependency_link_type")]
    pub dependency_link_type: String,
    #[serde(default = "default_jira_dependency_outward")]
    pub dependency_outward: String,
    #[serde(default = "default_jira_dependency_inward")]
    pub dependency_inward: String,
}

impl Default for JiraIssueLinksConfig {
    fn default() -> Self {
        Self {
            dependency_link_type: default_jira_dependency_link_type(),
            dependency_outward: default_jira_dependency_outward(),
            dependency_inward: default_jira_dependency_inward(),
        }
    }
}

pub(crate) fn default_jira_dependency_link_type() -> String {
    "Blocks".to_string()
}

pub(crate) fn default_jira_dependency_outward() -> String {
    "blocks".to_string()
}

pub(crate) fn default_jira_dependency_inward() -> String {
    "is blocked by".to_string()
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct JiraCommentVisibilityConfig {
    #[serde(rename = "type")]
    pub visibility_type: String,
    pub value: Option<String>,
    pub identifier: Option<String>,
}

pub(crate) fn validate_jira_comments_config(
    label: &str,
    config: &JiraCommentsConfig,
    errors: &mut Vec<String>,
) {
    if config.max_results == 0 {
        errors.push(format!("{label}.max_results must be non-zero"));
    }
    if config.body_max_results == 0 {
        errors.push(format!("{label}.body_max_results must be non-zero"));
    }
    if config.max_page_body_bytes == Some(0) {
        errors.push(format!("{label}.max_page_body_bytes must be non-zero"));
    }
    if config.max_property_value_bytes == 0 {
        errors.push(format!("{label}.max_property_value_bytes must be non-zero"));
    }
    if config.max_property_value_bytes > 32_768 {
        errors.push(format!(
            "{label}.max_property_value_bytes must not exceed 32768"
        ));
    }

    if config.allowed_property_key_prefixes.is_empty() {
        errors.push(format!(
            "{label}.allowed_property_key_prefixes must not be empty"
        ));
    }
    let mut prefixes = BTreeSet::new();
    for prefix in &config.allowed_property_key_prefixes {
        if !valid_jira_comment_property_prefix(prefix) {
            errors.push(format!(
                "{label}.allowed_property_key_prefixes contains invalid prefix {prefix}"
            ));
        }
        if jira_comment_property_prefix_reserved(prefix) {
            errors.push(format!(
                "{label}.allowed_property_key_prefixes contains reserved prefix {prefix}"
            ));
        }
        if !prefixes.insert(prefix) {
            errors.push(format!(
                "{label}.allowed_property_key_prefixes contains duplicate prefix {prefix}"
            ));
        }
    }

    let mut visibility_entries = BTreeSet::new();
    for visibility in &config.allowed_visibility {
        match visibility.visibility_type.as_str() {
            "group" => {
                if visibility
                    .identifier
                    .as_ref()
                    .is_none_or(|identifier| identifier.trim().is_empty())
                {
                    errors.push(format!(
                        "{label}.allowed_visibility group entries require identifier"
                    ));
                }
            }
            "role" => {
                if visibility
                    .value
                    .as_ref()
                    .is_none_or(|value| value.trim().is_empty())
                {
                    errors.push(format!(
                        "{label}.allowed_visibility role entries require value"
                    ));
                }
            }
            _ => errors.push(format!(
                "{label}.allowed_visibility type must be role or group"
            )),
        }
        let key = match visibility.visibility_type.as_str() {
            "group" => (
                visibility.visibility_type.as_str(),
                None,
                visibility.identifier.as_deref(),
            ),
            _ => (
                visibility.visibility_type.as_str(),
                visibility.value.as_deref(),
                visibility.identifier.as_deref(),
            ),
        };
        if !visibility_entries.insert(key) {
            errors.push(format!(
                "{label}.allowed_visibility contains duplicate entry"
            ));
        }
    }
}

pub(crate) fn validate_jira_issue_links_config(
    label: &str,
    config: &JiraIssueLinksConfig,
    errors: &mut Vec<String>,
) {
    validate_non_empty_control_free_string(
        &format!("{label}.dependency_link_type"),
        &config.dependency_link_type,
        errors,
    );
    validate_non_empty_control_free_string(
        &format!("{label}.dependency_outward"),
        &config.dependency_outward,
        errors,
    );
    validate_non_empty_control_free_string(
        &format!("{label}.dependency_inward"),
        &config.dependency_inward,
        errors,
    );
}

pub(crate) fn valid_jira_comment_property_prefix(prefix: &str) -> bool {
    !prefix.is_empty()
        && prefix.is_ascii()
        && !prefix.contains('/')
        && !prefix.chars().any(char::is_whitespace)
}

pub(crate) fn jira_comment_property_prefix_reserved(prefix: &str) -> bool {
    let prefix = prefix.to_ascii_lowercase();
    ["sd.", "jira.", "atlassian.", "com.atlassian."]
        .iter()
        .any(|reserved| prefix.starts_with(reserved))
}

pub static JIRA_BACKEND: BackendRegistration = BackendRegistration::new(
    agent_access_provider::module_metadata!(),
    "jira",
    parse_backend_config::<JiraProviderConfig>,
)
.with_resource_types(&[&JIRA_PROJECT_RESOURCE])
.with_domain_reasons(&[
    &update_fields::CUSTOM_FIELD_NOT_ALLOWED,
    &transitions::UNAVAILABLE,
    &transitions::REJECTED,
]);

impl BackendConfig for JiraProviderConfig {
    fn deployment_settings(&self) -> serde_json::Value {
        let Self {
            tenant_host,
            cloud_id,
            egress_proxy: _,
            allowed_upstream_hosts,
            attachments,
            content,
            search,
            listing,
            comments,
            issue_links,
            custom_fields,
        } = self;
        serde_json::json!({
            "tenant_host": tenant_host,
            "cloud_id": cloud_id,
            "allowed_upstream_hosts": allowed_upstream_hosts,
            "attachments": attachments,
            "content": content,
            "search": search,
            "listing": listing,
            "comments": comments,
            "issue_links": issue_links,
            "custom_fields": custom_fields,
        })
    }

    fn kind(&self) -> &'static str {
        "jira"
    }

    fn validate(&self, context: &ValidationContext<'_>, errors: &mut Vec<String>) {
        validate_tenant_host("providers.jira.tenant_host", &self.tenant_host, errors);
        validate_egress_proxy_config(
            "providers.jira.egress_proxy",
            self.egress_proxy.as_ref(),
            errors,
        );
        validate_upstream_allowlist(
            "providers.jira.allowed_upstream_hosts",
            &self.allowed_upstream_hosts,
            true,
            errors,
        );
        validate_atlassian_routes(
            crate::backend::JIRA_PRODUCT,
            &self.site(),
            context.credentials,
            errors,
        );
        validate_attachment_limits("providers.jira.attachments", &self.attachments, errors);
        if self.content.max_body_bytes == 0 {
            errors.push("providers.jira.content.max_body_bytes must be non-zero".to_string());
        }
        validate_formats_allow_empty(
            "providers.jira.content.comment_formats",
            &self.content.comment_formats,
            &["adf"],
            errors,
        );
        if self.search.max_results == 0 {
            errors.push("providers.jira.search.max_results must be non-zero".to_string());
        }
        validate_jira_comments_config("providers.jira.comments", &self.comments, errors);
        if self
            .comments
            .max_page_body_bytes
            .is_some_and(|cap| cap < self.content.max_body_bytes)
        {
            errors.push("providers.jira.comments.max_page_body_bytes must be at least content.max_body_bytes".to_string());
        }
        if !(1..=100).contains(&self.listing.max_results)
            || self.listing.max_candidate_pages == 0
            || self.listing.max_upstream_requests == 0
            || self.listing.max_scan_bytes == 0
        {
            errors.push(
                "providers.jira.listing requires max_results in 1..100 and positive work limits"
                    .to_string(),
            );
        }
        validate_jira_issue_links_config("providers.jira.issue_links", &self.issue_links, errors);
        self.custom_fields
            .update_policy()
            .validate("update", errors);
        self.custom_fields
            .create_policy()
            .validate("create", errors);
        validate_provider_limit_relation("jira", &self.attachments, context.limits, errors);
    }

    fn descriptor(&self) -> ServiceDescriptor {
        jira_descriptor(self)
    }

    fn egress_proxies(&self) -> Vec<(String, &EgressProxyConfig)> {
        self.egress_proxy
            .iter()
            .map(|proxy| ("providers.jira.egress_proxy".to_string(), proxy))
            .collect()
    }

    fn build(&self, host: &BuildContext<'_>) -> Result<Arc<dyn Provider>, ProviderBuildError> {
        Ok(Arc::new(JiraProvider::new(self.clone(), host)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use JiraCustomFieldDefaultPolicy::{Allow, Deny};

    fn validation_errors(custom_fields: JiraCustomFieldsConfig) -> Vec<String> {
        let mut config = crate::tests::jira_config();
        config.custom_fields = custom_fields;
        let limits = ProviderLimits::default();
        let context = ValidationContext::new(
            "development",
            "managed",
            &limits,
            ServiceCredentialKinds::default()
                .with_service(Some(CredentialSource::static_kind("basic_api_token"))),
        );
        let mut errors = Vec::new();
        config.validate(&context, &mut errors);
        errors
    }

    #[test]
    fn custom_field_defaults_are_deny_and_operations_are_independent() {
        for (settings, update, create) in [
            (json!({}), Deny, Deny),
            (
                json!({"update_allowed_field_ids":["customfield_12345"],
                       "create_allowed_field_ids":["customfield_10421"]}),
                Deny,
                Deny,
            ),
            (
                json!({"update_default_policy":"allow","update_denied_field_ids":["customfield_12345"],
                       "create_default_policy":"deny","create_allowed_field_ids":["customfield_10421"]}),
                Allow,
                Deny,
            ),
            (
                json!({"update_default_policy":"deny","update_allowed_field_ids":["customfield_12345"],
                       "create_default_policy":"allow","create_denied_field_ids":["customfield_10421"]}),
                Deny,
                Allow,
            ),
            (
                json!({"update_default_policy":"allow","create_default_policy":"allow"}),
                Allow,
                Allow,
            ),
        ] {
            let fields: JiraCustomFieldsConfig = serde_json::from_value(settings).unwrap();
            assert_eq!(fields.update_default_policy, update);
            assert_eq!(fields.create_default_policy, create);
            assert_eq!(
                fields.update_policy().allows("customfield_10001"),
                update == Allow
            );
            assert_eq!(
                fields.create_policy().allows("customfield_10001"),
                create == Allow
            );
            let errors = validation_errors(fields);
            assert!(errors.is_empty(), "{errors:?}");
        }
    }

    #[test]
    fn custom_field_settings_reject_invalid_policies_and_exception_lists() {
        for operation in ["update", "create"] {
            let policy_key = format!("{operation}_default_policy");
            for invalid in [
                json!("review"),
                json!("Allow"),
                json!(true),
                json!({"allow": null}),
            ] {
                assert!(
                    serde_json::from_value::<JiraCustomFieldsConfig>(
                        json!({(&policy_key): invalid})
                    )
                    .is_err(),
                    "{operation}: {invalid}"
                );
            }
            for (policy, list) in [("allow", "allowed"), ("deny", "denied")] {
                let key = format!("{operation}_{list}_field_ids");
                let fields = serde_json::from_value(json!({
                    (&policy_key): policy, (&key): ["customfield_12345"],
                }))
                .unwrap();
                assert_eq!(
                    validation_errors(fields),
                    [format!(
                        "providers.jira.custom_fields.{key} must be empty when {policy_key} is \"{policy}\""
                    )]
                );
            }
            let key = format!("{operation}_denied_field_ids");
            for invalid in [
                vec!["customfield_01".into()],
                vec!["customfield_12345".into(), "customfield_12345".into()],
                (1..=101).map(|id| format!("customfield_{id}")).collect(),
                vec![format!("customfield_{}", "1".repeat(117))],
            ] {
                let fields = serde_json::from_value(json!({
                    (&policy_key): "allow", (&key): invalid,
                }))
                .unwrap();
                assert_eq!(
                    validation_errors(fields),
                    [format!(
                        "providers.jira.custom_fields.{key} must contain at most 100 unique canonical custom-field IDs of at most 128 bytes"
                    )]
                );
            }
        }
    }
}

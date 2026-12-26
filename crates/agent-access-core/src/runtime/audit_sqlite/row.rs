//! Prepared `audit_events` rows: the record JSON exactly as JSONL writes it,
//! the derived query columns, and the broker-built full-text index text.

use super::super::{AuditRecord, SearchAuthorizationAudit, StampedAuditRecord};
use agent_access_provider::{ResourceSelector, ScalarResourceSelector};
use chrono::{DateTime, Utc};
use serde_json::Value;
use std::borrow::Cow;
use std::collections::HashSet;

/// The largest prepared size (record JSON plus full-text text) the SQLite
/// backend accepts, and the most prepared bytes in one batch transaction.
pub(in crate::runtime) const MAX_PREPARED_BYTES: usize = 16 * 1024 * 1024;
/// The full-text text cap per record.
pub(in crate::runtime) const FTS_TEXT_MAX_BYTES: usize = 32 * 1024;
/// The cap on values stored in indexed text columns.
pub(in crate::runtime) const INDEXED_TEXT_MAX_BYTES: usize = 1024;
/// The prepared size of the synthetic record recovery uses when no failed
/// rows were retained.
pub(in crate::runtime) const SYNTHETIC_RECORD_BYTES: usize = 4 * 1024;

/// One `audit_events` row and its full-text text, prepared before any
/// transaction starts.
#[derive(Clone, Debug)]
pub(in crate::runtime) struct PreparedRow {
    pub(in crate::runtime) audit_id: String,
    pub(in crate::runtime) node_id: String,
    pub(in crate::runtime) ts_us: i64,
    pub(in crate::runtime) broker_request_id: String,
    pub(in crate::runtime) agent_request_id: String,
    pub(in crate::runtime) principal: String,
    pub(in crate::runtime) service: String,
    pub(in crate::runtime) scope_service: Option<String>,
    pub(in crate::runtime) action: String,
    pub(in crate::runtime) decision: &'static str,
    pub(in crate::runtime) reason_code: Option<String>,
    pub(in crate::runtime) phase: Option<String>,
    pub(in crate::runtime) token_id: Option<String>,
    pub(in crate::runtime) token_class: Option<&'static str>,
    pub(in crate::runtime) grant_id: Option<String>,
    pub(in crate::runtime) execution_context: Option<String>,
    pub(in crate::runtime) upstream_status: Option<i64>,
    pub(in crate::runtime) upstream_duration_ms: Option<i64>,
    pub(in crate::runtime) remote: String,
    pub(in crate::runtime) record_json: String,
    pub(in crate::runtime) fts_text: String,
}

impl PreparedRow {
    /// Serializes `stamped` and derives its columns and full-text text.
    pub(in crate::runtime) fn prepare(
        stamped: &StampedAuditRecord,
    ) -> Result<Self, serde_json::Error> {
        let record_json = serde_json::to_string(stamped)?;
        let record = &stamped.record;
        let provider_audit = record.provider_audit.as_ref();
        let ts_us = match parse_timestamp_us(&record.timestamp) {
            Some(ts_us) => ts_us,
            None => {
                let audit_id = stamped.audit_id.clone();
                let request = record.broker_request_id.clone();
                let node = stamped.node_id.clone();
                super::super::audit_delivery::report(move || {
                    tracing::warn!(
                        event = "audit_timestamp_invalid",
                        auditId = audit_id,
                        brokerRequestId = request,
                        nodeId = node,
                        "audit record timestamp is not RFC 3339; indexing it at the insert time",
                    )
                });
                Utc::now().timestamp_micros()
            }
        };
        let identity = record.identity_source.as_ref();
        Ok(Self {
            audit_id: stamped.audit_id.clone(),
            node_id: stamped.node_id.clone(),
            ts_us,
            broker_request_id: indexed_text(&record.broker_request_id),
            agent_request_id: indexed_text(&record.agent_request_id),
            principal: indexed_text(&record.principal),
            service: indexed_text(&record.service),
            scope_service: scope_service(&record.service, provider_audit).map(indexed_text),
            action: indexed_text(&record.action),
            decision: record.decision.as_str(),
            reason_code: record
                .reason_code
                .as_ref()
                .map(|reason_code| indexed_text(reason_code.as_str())),
            phase: phase(provider_audit).map(str::to_string),
            token_id: identity
                .and_then(|identity| identity.token_id.as_deref())
                .map(indexed_text),
            token_class: identity
                .and_then(|identity| identity.token_class.as_ref())
                .map(|class| class.as_str()),
            grant_id: record
                .matched_grant
                .as_ref()
                .and_then(|grant| grant.grant_id.as_deref())
                .map(indexed_text),
            execution_context: record
                .execution_context
                .as_ref()
                .map(|context| context.as_str().to_string()),
            upstream_status: record.upstream_status.map(i64::from),
            upstream_duration_ms: record
                .upstream_duration_ms
                .map(|duration| i64::try_from(duration).unwrap_or(i64::MAX)),
            remote: record.source.remote.clone(),
            fts_text: fts_text(record),
            record_json,
        })
    }

    /// A fixed 4 KiB stand-in for a failed batch that had no prepared rows.
    pub(in crate::runtime) fn synthetic(node_id: &str) -> Self {
        let mut row = Self {
            audit_id: String::new(),
            node_id: node_id.to_string(),
            ts_us: Utc::now().timestamp_micros(),
            broker_request_id: String::new(),
            agent_request_id: String::new(),
            principal: "system".to_string(),
            service: "broker".to_string(),
            scope_service: None,
            action: "audit.recovery".to_string(),
            decision: "allow",
            reason_code: None,
            phase: None,
            token_id: None,
            token_class: None,
            grant_id: None,
            execution_context: None,
            upstream_status: None,
            upstream_duration_ms: None,
            remote: "unknown".to_string(),
            record_json: String::new(),
            fts_text: "system broker audit recovery".to_string(),
        };
        let prefix = r#"{"synthetic":""#;
        let suffix = r#""}"#;
        let fill = SYNTHETIC_RECORD_BYTES - prefix.len() - suffix.len() - row.fts_text.len();
        row.record_json = format!("{prefix}{}{suffix}", "x".repeat(fill));
        row
    }

    /// The record JSON plus the full-text text, in bytes.
    pub(in crate::runtime) fn prepared_bytes(&self) -> usize {
        self.record_json.len() + self.fts_text.len()
    }
}

fn parse_timestamp_us(timestamp: &str) -> Option<i64> {
    DateTime::parse_from_rfc3339(timestamp)
        .ok()
        .map(|timestamp| timestamp.with_timezone(&Utc).timestamp_micros())
}

/// Truncates a value for an indexed text column to at most 1024 bytes at a
/// UTF-8 boundary. The full value stays in the record JSON.
pub(in crate::runtime) fn indexed_text(value: &str) -> String {
    truncate_at_char_boundary(value, INDEXED_TEXT_MAX_BYTES).to_string()
}

fn truncate_at_char_boundary(value: &str, max: usize) -> &str {
    if value.len() <= max {
        return value;
    }
    let mut end = max;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}

/// The configured service a record is about: the record's `service` unless
/// that is `broker` (then `providerAudit.management.targetService`, if any).
fn scope_service<'a>(service: &'a str, provider_audit: Option<&'a Value>) -> Option<&'a str> {
    match service {
        "broker" => provider_audit
            .and_then(|audit| audit.get("management"))
            .and_then(|management| management.get("targetService"))
            .and_then(Value::as_str),
        service => Some(service),
    }
}

/// The first present of `providerAudit.streamPhase`,
/// `providerAudit.gateway.phase`, `providerAudit.gatewayPhase`, and
/// `providerAudit.management.phase`, and `providerAudit.auth.phase`.
fn phase(provider_audit: Option<&Value>) -> Option<&str> {
    let audit = provider_audit?;
    [
        audit.get("streamPhase"),
        audit
            .get("gateway")
            .and_then(|gateway| gateway.get("phase")),
        audit.get("gatewayPhase"),
        audit
            .get("management")
            .and_then(|management| management.get("phase")),
        audit.get("auth").and_then(|auth| auth.get("phase")),
    ]
    .into_iter()
    .flatten()
    .find_map(Value::as_str)
}

/// The indexed text: the curated fields below, never raw JSON keys, each
/// distinct value once, capped at 32 KiB at a token boundary.
fn fts_text(record: &AuditRecord) -> String {
    let mut text = FtsText::with_capacity();
    text.push(&record.principal);
    if let Some(subject) = &record.principal_subject {
        text.push(subject);
    }
    for group in &record.groups {
        text.push(group);
    }
    if let Some(identity) = &record.identity_source {
        text.push(&identity.name);
        if let Some(token_id) = &identity.token_id {
            text.push(token_id);
        }
    }
    text.push(&record.source.remote);
    for hop in &record.source.proxy_chain {
        text.push(hop);
    }
    text.push(&record.service);
    text.push(&record.action);
    for required in &record.required_actions {
        text.push(&required.action);
    }
    if let Some(reason_code) = &record.reason_code {
        text.push(reason_code.as_str());
    }
    if let Some(context) = &record.execution_context {
        text.push(context.as_str());
    }
    for (key, values) in &record.resource_scopes {
        text.push(key);
        for value in values {
            text.push(value);
        }
    }
    if let Some(object_ids) = &record.object_ids {
        text.push_leaves(object_ids, true);
    }
    let search_grants = record
        .search_authorization
        .iter()
        .flat_map(|plan| plan.matched_grants().iter());
    let required_grants = record
        .required_actions
        .iter()
        .filter_map(|required| required.matched_grant.as_ref());
    for grant in record
        .matched_grant
        .iter()
        .chain(search_grants)
        .chain(required_grants)
    {
        if let Some(grant_id) = &grant.grant_id {
            text.push(grant_id);
        }
        text.push(&grant.subject);
    }
    if let Some(SearchAuthorizationAudit::Scalar(plan)) = &record.search_authorization {
        for selector in plan
            .scope
            .clauses()
            .iter()
            .flat_map(|clause| clause.included().iter().chain(clause.excluded()))
        {
            match selector {
                ScalarResourceSelector::Exact { value }
                | ScalarResourceSelector::Namespace { value } => text.push(value),
                _ => {}
            }
        }
    }
    if let Some(SearchAuthorizationAudit::Location(plan)) = &record.search_authorization {
        for selector in plan
            .grant_boundaries
            .iter()
            .chain(plan.token_boundary.iter())
            .flat_map(|boundary| boundary.included.iter().chain(boundary.excluded.iter()))
        {
            text.push(selector.resource_type.as_str());
            match &selector.selector {
                ResourceSelector::Exact { value } | ResourceSelector::Subtree { value } => {
                    text.push(value);
                }
                _ => {}
            }
        }
    }
    // Before provider audit, which the cap cuts first.
    for captured in &record.audit_inputs {
        text.push(&captured.label);
        text.push_input_leaves(&captured.value);
    }
    if let Some(provider_audit) = &record.provider_audit {
        text.push_leaves(provider_audit, false);
    }
    text.finish()
}

struct FtsText<'a> {
    text: String,
    seen: HashSet<Cow<'a, str>>,
}

impl<'a> FtsText<'a> {
    fn with_capacity() -> Self {
        Self {
            text: String::with_capacity(256),
            seen: HashSet::with_capacity(24),
        }
    }

    fn is_full(&self) -> bool {
        self.text.len() > FTS_TEXT_MAX_BYTES
    }

    fn push(&mut self, value: &'a str) {
        let value = value.trim();
        if value.is_empty() || self.is_full() || !self.seen.insert(Cow::Borrowed(value)) {
            return;
        }
        if !self.text.is_empty() {
            self.text.push(' ');
        }
        self.text.push_str(value);
    }

    fn push_owned(&mut self, value: String) {
        let trimmed = value.trim();
        if trimmed.is_empty() || self.is_full() {
            return;
        }
        let owned = if trimmed.len() == value.len() {
            value
        } else {
            trimmed.to_owned()
        };
        if self.seen.contains(owned.as_str()) {
            return;
        }
        if !self.text.is_empty() {
            self.text.push(' ');
        }
        self.text.push_str(&owned);
        self.seen.insert(Cow::Owned(owned));
    }

    /// Pushes the string leaves of `value` (and number leaves when
    /// `numbers`), skipping object fields whose names end in `Sha256`.
    fn push_leaves(&mut self, value: &'a Value, numbers: bool) {
        self.push_leaves_where(value, numbers, &|key| !key.ends_with("Sha256"));
    }

    /// Every string leaf of a captured input, whatever its object keys.
    fn push_input_leaves(&mut self, value: &'a Value) {
        self.push_leaves_where(value, false, &|_| true);
    }

    fn push_leaves_where(&mut self, value: &'a Value, numbers: bool, field: &dyn Fn(&str) -> bool) {
        if self.is_full() {
            return;
        }
        match value {
            Value::String(value) => self.push(value),
            Value::Number(number) if numbers => self.push_owned(number.to_string()),
            Value::Array(values) => {
                for value in values {
                    self.push_leaves_where(value, numbers, field);
                }
            }
            Value::Object(fields) => {
                for (key, value) in fields {
                    if field(key) {
                        self.push_leaves_where(value, numbers, field);
                    }
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }

    fn finish(self) -> String {
        cap_at_token_boundary(self.text, FTS_TEXT_MAX_BYTES)
    }
}

/// Cuts `text` to at most `max` bytes without splitting a token: the cut
/// lands before a character that is not alphanumeric (the tokenizer's
/// separators), and trailing separators are trimmed.
fn cap_at_token_boundary(mut text: String, max: usize) -> String {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    loop {
        if end == 0 {
            // One token longer than the cap: cut it at a character boundary.
            end = truncate_at_char_boundary(&text, max).len();
            break;
        }
        if text.is_char_boundary(end)
            && text[end..]
                .chars()
                .next()
                .is_none_or(|next| !next.is_alphanumeric())
        {
            break;
        }
        end -= 1;
    }
    text.truncate(end);
    let trimmed = text
        .trim_end_matches(|ch: char| !ch.is_alphanumeric())
        .len();
    text.truncate(trimmed);
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::{MatchedGrantAudit, RequiredActionAudit};
    use agent_access_provider::Decision;

    fn tag_requirement(subject: &str) -> RequiredActionAudit {
        RequiredActionAudit {
            action: "repo.tag.create".into(),
            decision: Decision::Allow,
            reason_code: None,
            matched_grant: Some(MatchedGrantAudit {
                config_index: None,
                grant_id: Some("release-tags".into()),
                grant_version: Some(2),
                policy_generation: Some(3),
                subject: subject.into(),
                priority: None,
                resources: Default::default(),
                execution_contexts: vec![],
            }),
            credential_mode: Some("service".into()),
            policy_generation: 3,
        }
    }

    #[test]
    fn required_actions_index_action_and_grant_without_changing_primary_columns() {
        let mut record = crate::runtime::tests::test_audit_record();
        record.action = "repo.push".into();
        record.required_actions = vec![tag_requirement("group:release-managers")];
        // Later, oversized provider facts must not displace the host-owned evidence.
        record.provider_audit = Some(serde_json::json!({
            "note": format!("{} beyondcap", "providerfact ".repeat(FTS_TEXT_MAX_BYTES))
        }));
        let stamped = StampedAuditRecord::new(record, "node-1");
        let row = PreparedRow::prepare(&stamped).unwrap();
        assert_eq!(row.action, "repo.push");
        assert_eq!(row.grant_id, None);
        assert_eq!(row.record_json, serde_json::to_string(&stamped).unwrap());
        for term in ["repo.tag.create", "release-tags", "group:release-managers"] {
            assert!(row.fts_text.contains(term), "{term}: {}", row.fts_text);
        }
        assert!(row.fts_text.len() <= FTS_TEXT_MAX_BYTES);
        assert!(!row.fts_text.contains("beyondcap"));
        assert!(!row.fts_text.contains("requiredActions"));
    }

    #[test]
    fn required_action_values_share_the_existing_full_text_cap() {
        let mut record = crate::runtime::tests::test_audit_record();
        let subject = format!("{} beyondcap", "équipe ".repeat(FTS_TEXT_MAX_BYTES));
        record.required_actions = vec![tag_requirement(&subject)];
        record.provider_audit = Some(serde_json::json!({"note": "providerfact"}));
        let text = fts_text(&record);
        assert!(text.contains("repo.tag.create"));
        assert!(text.contains("release-tags"));
        assert!(text.contains("équipe"));
        assert!(text.len() <= FTS_TEXT_MAX_BYTES);
        assert!(text.ends_with("équipe"));
        assert!(!text.contains("beyondcap"));
        assert!(!text.contains("providerfact"));
    }

    #[test]
    fn prepared_auth_rows_expose_write_phase_without_changing_record_json() {
        for expected_phase in ["preflight", "success"] {
            let mut record = crate::runtime::tests::test_audit_record();
            record.service = "broker".into();
            record.action = "auth.local.password_change".into();
            record.provider_audit = Some(serde_json::json!({
                "auth": { "phase": expected_phase, "loginMethod": "local_password" }
            }));
            let stamped = StampedAuditRecord::new(record, "node-1");
            let row = PreparedRow::prepare(&stamped).unwrap();
            assert_eq!(row.phase.as_deref(), Some(expected_phase));
            assert_eq!(row.record_json, serde_json::to_string(&stamped).unwrap());
        }
        let audit = serde_json::json!({
            "management": { "phase": "management-phase" },
            "auth": { "phase": "auth-phase" }
        });
        assert_eq!(phase(Some(&audit)), Some("management-phase"));
    }

    #[test]
    fn search_audit_preserves_clauses_and_indexes_policy_selectors() {
        use agent_access_provider::SearchAuthorizationScope;
        let mut record = crate::runtime::tests::test_audit_record();
        let authority = SearchAuthorizationScope::from_selectors(
            vec![ScalarResourceSelector::Namespace {
                value: "engineering".into(),
            }],
            vec![ScalarResourceSelector::Namespace {
                value: "engineering/private".into(),
            }],
        )
        .union(&SearchAuthorizationScope::from_exact_values(vec![
            "engineering/private/tool".into(),
        ]));
        let plan = crate::runtime::SearchAuthorizationPlan {
            scope_type: "repository".into(),
            scope: authority.clone(),
            credential_mode: "service".into(),
            matched_grants: vec![],
        };
        let summary = plan.resource_scope_summary();
        record.search_authorization = Some(plan.into());
        assert_eq!(summary["repository"], ["*"]);
        let stamped = StampedAuditRecord::new(record.clone(), "node-1");
        let row = PreparedRow::prepare(&stamped).unwrap();
        let json: Value = serde_json::from_str(&row.record_json).unwrap();
        assert_eq!(
            json["searchAuthorization"]["scope"],
            serde_json::to_value(authority).unwrap()
        );
        let text = fts_text(&record);
        for selector in [
            "engineering",
            "engineering/private",
            "engineering/private/tool",
        ] {
            assert!(text.contains(selector), "{selector}: {text}");
        }
        assert!(!text.contains("clauses"));
        assert!(!text.contains("included"));
    }

    #[test]
    fn location_search_audit_preserves_and_indexes_typed_boundaries() {
        let mut record = crate::runtime::tests::test_audit_record();
        let authority = serde_json::json!({
            "scope":"location", "scopeType":"location", "domain":"page",
            "resourceTypes":["confluence_space", "confluence_content"],
            "evidenceLevel":"complete_lineage", "credentialMode":"per_user",
            "authorityDigest":"d".repeat(64), "matchedGrants":[],
            "grantBoundaries":[{
                "included":[{"resourceType":"confluence_content","selector":{"kind":"subtree","value":"https://example.atlassian.net/wiki/content/folder/100"}}],
                "excluded":[{"resourceType":"confluence_content","selector":{"kind":"exact","value":"https://example.atlassian.net/wiki/content/page/200"}}]
            }],
            "tokenBoundary":{
                "included":[{"resourceType":"confluence_space","selector":{"kind":"exact","value":"ENG"}}],
                "excluded":[]
            }
        });
        record.search_authorization = Some(serde_json::from_value(authority.clone()).unwrap());
        let stamped = StampedAuditRecord::new(record.clone(), "node-1");
        let row = PreparedRow::prepare(&stamped).unwrap();
        let json: Value = serde_json::from_str(&row.record_json).unwrap();
        assert_eq!(json["searchAuthorization"], authority);
        let text = fts_text(&record);
        for value in [
            "confluence_content",
            "confluence_space",
            "/folder/100",
            "/page/200",
            "ENG",
        ] {
            assert!(text.contains(value), "{value}: {text}");
        }
        assert!(!text.contains(&"d".repeat(64)));
        assert!(!text.contains("grantBoundaries"));
    }

    #[test]
    fn audit_inputs_index_labels_and_string_leaves_before_provider_audit() {
        let mut record = crate::runtime::tests::test_audit_record();
        record.audit_inputs = vec![crate::runtime::AuditInputValue {
            input: "query".into(),
            label: "Search".into(),
            value: serde_json::json!({
                "terms": ["zephyr"],
                "limit": 424242,
                "revisionSha256": "capturedigest"
            }),
            truncated: false,
        }];
        record.provider_audit = Some(serde_json::json!({"note": "providerfact"}));
        let text = fts_text(&record);
        let label = text.find("Search").unwrap();
        let value = text.find("zephyr").unwrap();
        let provider = text.find("providerfact").unwrap();
        assert!(label < value && value < provider, "{text}");
        // Captured inputs keep fields the provider-audit rule skips.
        assert!(text.contains("capturedigest"), "{text}");
        // Neither input names, object keys nor numbers are terms.
        for absent in ["query", "terms", "424242"] {
            assert!(!text.contains(absent), "{absent}: {text}");
        }
    }

    #[test]
    fn indexed_text_truncates_at_a_utf8_boundary() {
        let value = format!("{}é", "a".repeat(1023));
        let truncated = indexed_text(&value);
        assert_eq!(truncated, "a".repeat(1023));
        assert_eq!(indexed_text("short"), "short");
        let exact = "b".repeat(1024);
        assert_eq!(indexed_text(&exact), exact);
    }

    #[test]
    fn token_boundary_cap_never_splits_a_token() {
        let text = format!("{} tail", "word ".repeat(10));
        let capped = cap_at_token_boundary(text.clone(), 12);
        assert_eq!(capped, "word word");
        let capped = cap_at_token_boundary("alpha-beta".to_string(), 8);
        assert_eq!(capped, "alpha");
        let capped = cap_at_token_boundary("x".repeat(20), 8);
        assert_eq!(capped, "x".repeat(8));
        assert_eq!(cap_at_token_boundary("short".to_string(), 8), "short");
    }

    #[test]
    fn synthetic_record_is_four_kib() {
        let row = PreparedRow::synthetic("node-1");
        assert_eq!(row.prepared_bytes(), SYNTHETIC_RECORD_BYTES);
        serde_json::from_str::<Value>(&row.record_json).unwrap();
    }
}

//! Detailed action guidance, separate from initial tool descriptions and schemas.
use agent_access_provider::{ActionDescriptor, MediaTypePolicyConfig, validate_tenant_host};
use serde_json::{Map, Value, json};
use std::sync::OnceLock;

const EXAMPLE_KEYS: [&str; 3] = ["inputExamples", "inputTemplates", "uploadLocators"];

fn guidance() -> &'static Map<String, Value> {
    static GUIDANCE: OnceLock<Map<String, Value>> = OnceLock::new();
    GUIDANCE.get_or_init(|| {
        serde_json::from_str(include_str!("action-documentation.json"))
            .expect("valid bundled action documentation")
    })
}

pub(super) fn with_guidance(
    mut action: ActionDescriptor,
    tenant_host: &str,
    download_media_types: &MediaTypePolicyConfig,
) -> ActionDescriptor {
    let additions = guidance()
        .get(&action.action)
        .and_then(Value::as_object)
        .expect("documentation for each native action");
    let metadata_only_page = action.action == "page.view" && action.presentation.is_none();
    let mut fields = Map::new();
    for (key, value) in additions {
        let value = if key == "presentation" && action.presentation.is_none() {
            // Page and comment reads stay available when their content sources
            // are disabled, but then have no exact output selector.
            json!("The configured action returns structured JSON metadata without a rich body.")
        } else if metadata_only_page && key == "pageProperties" {
            json!(
                "Page bodies are disabled. Requesting includePageProperties returns pagePropertiesStatus unavailable, an empty pageProperties array and hiddenPagePropertiesCount zero."
            )
        } else if EXAMPLE_KEYS.contains(&key.as_str()) {
            let examples = value
                .as_array()
                .expect("documentation example array")
                .iter()
                .filter_map(|example| {
                    configured_example(example, &action.input_schema, tenant_host)
                })
                .collect::<Vec<_>>();
            if examples.is_empty() {
                continue;
            }
            Value::Array(examples)
        } else {
            value.clone()
        };
        fields.insert(key.clone(), value);
    }
    if super::present::mention_reads().any(|(name, _)| name == action.action) {
        let note = if action.presentation.is_none() {
            "Bodies are disabled. When automatic name lookup is authorized, mentionResolution can report unavailable with reason no_body and empty users. No directory request is made."
        } else {
            "When authorized, missing mention names are looked up automatically across the returned bodies. Text and Markdown can show the names inline. Native content and author summaries stay unchanged. Optional mentionResolution covers this response only. Check status (not_needed, complete, partial or unavailable), reason (including no_body or insufficient_permissions) and users (accountId and displayName). A missing name does not establish account absence."
        };
        fields.insert("mentionResolution".into(), json!(note));
    }
    if matches!(
        action.action.as_str(),
        "attachment.download"
            | "blog.attachment.download"
            | "page.draft.attachment.download"
            | "blog.draft.attachment.download"
    ) {
        fields.insert(
            "downloadMediaTypes".into(),
            json!({
                "allow": download_media_types.allow,
                "deny": download_media_types.deny,
                "matching": "Every concrete metadata and response media type must match allow and no deny. Generic declarations are ignored alongside a concrete type; wholly unspecified types use application/octet-stream. Malformed declarations are accepted only when allow contains */* and deny is empty. Patterns are exact type/subtype, type/* or */*, case-insensitive; parameters on declarations are ignored."
            }),
        );
    }
    let documentation = action
        .documentation
        .get_or_insert_with(|| Value::Object(Map::new()));
    let documentation = documentation
        .as_object_mut()
        .expect("action documentation object");
    for (key, value) in fields {
        assert!(
            !documentation.contains_key(&key),
            "action documentation key already exists: {}.{key}",
            action.action
        );
        documentation.insert(key, value);
    }
    action
}

fn configured_example(example: &Value, schema: &Value, tenant_host: &str) -> Option<Value> {
    let inputs = example.get("inputs").expect("canonical example inputs");
    if let Some(format) = inputs.get("contentFormat") {
        let formats = schema
            .pointer("/properties/contentFormat/enum")?
            .as_array()?;
        if !formats.contains(format) {
            return None;
        }
    }
    let mut example = example.clone();
    if let Some(value) = inputs.get("url").and_then(Value::as_str) {
        // Descriptors are built before configuration validation. Invalid hosts
        // cannot produce a usable URL example; validation reports them later.
        let mut errors = Vec::new();
        validate_tenant_host("tenant_host", tenant_host, &mut errors);
        if !errors.is_empty() {
            return None;
        }
        let mut url = url::Url::parse(value).expect("valid bundled example URL");
        url.set_host(Some(tenant_host)).ok()?;
        example["inputs"]["url"] = Value::String(url.to_string());
    }
    if let (Some(requested), Some(maximum)) = (
        inputs.get("maxResults").and_then(Value::as_u64),
        schema
            .pointer("/properties/maxResults/maximum")
            .and_then(Value::as_u64),
    ) {
        example["inputs"]["maxResults"] = Value::from(requested.min(maximum));
    }
    Some(example)
}

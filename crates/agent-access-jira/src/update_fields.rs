//! Validated standard and allowlisted custom fields for Jira issue edits.
use super::*;
use create_fields::{standard, valid_field_id};
use serde_json::Map;

const CUSTOM_LIMIT: usize = 20;

pub(super) static CUSTOM_FIELD_NOT_ALLOWED: ProviderReasonDefinition =
    ProviderReasonDefinition::deny(
        "jira_custom_field_not_allowed",
        ProviderFailureStatus::Forbidden,
    );

pub(super) fn descriptor(config: &JiraProviderConfig) -> ActionDescriptor {
    let clear_inputs: Vec<_> = standard::FIELDS
        .iter()
        .filter(|field| field.clear_value().is_some())
        .map(|field| field.input)
        .collect();
    let mut properties = json!({
        "issue": {"type": "string", "description": "Issue key. Give exactly one of issue or url."},
        "url": {"type": "string", "description": "Issue web URL. Give exactly one of issue or url."},
        "expectedIssueId": {
            "type": "string", "pattern": "^[1-9][0-9]*$", "maxLength": 32,
            "description": "Optional immutable Jira issue ID to confirm before editing."
        },
        "summary": {
            "type": "string",
            "description": "1–1024 UTF-8 bytes after broker validation, without NUL, CR, or LF. Supply at least one field edit per request."
        },
        "contentFormat": {
            "type": "string", "enum": ["adf", "markdown", "plain_text"],
            "description": "Required with content. Use adf for an ADF document object, or markdown or plain_text for a string."
        },
        "content": {
            "type": ["string", "object"],
            "description": "Text for markdown or plain_text, or an ADF document object. Required with contentFormat."
        },
        "notifyUsers": {"type": "boolean"},
        "clearFields": {
            "type": "array", "minItems": 1, "maxItems": clear_inputs.len(), "uniqueItems": true,
            "items": {"type": "string", "enum": clear_inputs},
            "description": "Explicitly clear these fields. Give each by its input name. A field can be set or cleared in one edit."
        },
        "customFields": {
            "type": "array", "minItems": 1, "maxItems": CUSTOM_LIMIT,
            "description": "Edit unique custom fields on the operator's update allowlist.",
            "items": {
                "type": "object", "required": ["fieldId", "value"], "additionalProperties": false,
                "properties": {
                    "fieldId": {"type": "string", "maxLength": 128, "pattern": "^customfield_[1-9][0-9]*$"},
                    "value": {"description": "Required JSON value. Null requests clearing if Jira permits it."}
                }
            }
        },
    });
    for field in standard::FIELDS {
        properties[field.input] = field.update_schema();
    }
    properties["labelChanges"] = json!({
        "type": "object", "additionalProperties": false,
        "properties": {"add": properties["labels"], "remove": properties["labels"]},
        "description": "Native Jira label additions, removals, or both. Supply 1–20 unique labels across the two lists. Use instead of replacing or clearing labels."
    });
    jira_action(
        "issue.update",
        "Edit an authorized Jira issue's summary, description, standard fields, and approved custom fields",
        json!({
            "type": "object",
            "properties": properties,
            "additionalProperties": false
        }),
    )
    .lookup(LookupRequirement::ScopeResolution)
    .attribution(AttributionCapability::optional(
        AttributionVerb::Update,
        "description",
        AttributionRepresentation::Adf,
    ))
    .documentation(json!({"allowedFieldIds": config.custom_fields.update_allowed_field_ids}))
    .audit_input("issue", "Issue")
    .audit_input("url", "URL")
}

pub(super) fn recognizes_input(input: &str) -> bool {
    matches!(input, "clearFields" | "labelChanges" | "customFields")
        || standard::FIELDS.iter().any(|field| field.input == input)
}

pub(super) struct AdditionalFields {
    pub(super) values: Map<String, Value>,
    pub(super) label_changes: Option<JiraIssueLabelChanges>,
}

impl std::fmt::Debug for AdditionalFields {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AdditionalFields")
            .field("standard_field_ids", &self.standard_field_ids())
            .field("custom_field_ids", &self.custom_field_ids())
            .finish_non_exhaustive()
    }
}

impl AdditionalFields {
    pub(super) fn parse(inputs: &Map<String, Value>) -> Result<Self, ProviderError> {
        let mut values: Map<_, _> = standard::parse(inputs)?
            .into_iter()
            .map(|field| (field.id().to_string(), field.jira_value()))
            .collect();
        if let Some(clears) = inputs.get("clearFields") {
            add_clears(clears, &mut values)?;
        }
        let label_changes = inputs
            .get("labelChanges")
            .map(parse_label_changes)
            .transpose()?;
        if label_changes.is_some() && values.contains_key("labels") {
            return Err(invalid(
                "labelChanges cannot be combined with setting or clearing labels",
            ));
        }
        if let Some(fields) = inputs.get("customFields") {
            add_custom_fields(fields, &mut values)?;
        }
        Ok(Self {
            values,
            label_changes,
        })
    }

    pub(super) fn is_empty(&self) -> bool {
        self.values.is_empty() && self.label_changes.is_none()
    }

    pub(super) fn standard_field_ids(&self) -> Vec<&'static str> {
        standard::FIELDS
            .iter()
            .filter(|field| {
                self.values.contains_key(field.id)
                    || (field.id == "labels" && self.label_changes.is_some())
            })
            .map(|field| field.id)
            .collect()
    }

    pub(super) fn custom_field_ids(&self) -> Vec<&str> {
        let mut ids: Vec<_> = self
            .values
            .keys()
            .filter(|id| valid_field_id(id))
            .map(String::as_str)
            .collect();
        ids.sort_unstable_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
        ids
    }

    pub(super) fn check_configuration(
        &self,
        config: &JiraProviderConfig,
    ) -> Result<(), ProviderError> {
        if self.is_empty() {
            return Ok(());
        }
        if self.custom_field_ids().iter().any(|id| {
            !config
                .custom_fields
                .update_allowed_field_ids
                .iter()
                .any(|allowed| allowed == id)
        }) {
            return Err(ProviderError::domain(
                &CUSTOM_FIELD_NOT_ALLOWED,
                "Jira custom field is not allowlisted for issue updates",
            ));
        }
        let additional_body =
            issue_update_body_from_parts(self.values.clone(), self.label_changes.as_ref());
        let bytes = serde_json::to_vec(&additional_body)
            .map_err(|_| invalid("additional Jira issue fields must be JSON"))?;
        if bytes.len() as u64 > config.content.max_body_bytes {
            return Err(ProviderError::deny(
                ReasonCode::BodySizeDenied,
                "Additional Jira issue update fields exceed the configured content body limit",
            ));
        }
        Ok(())
    }
}

fn add_clears(value: &Value, fields: &mut Map<String, Value>) -> Result<(), ProviderError> {
    let clears = value
        .as_array()
        .filter(|clears| (1..=6).contains(&clears.len()))
        .ok_or_else(|| invalid("clearFields must contain 1 to 6 unique field input names"))?;
    for clear in clears {
        let field = standard::FIELDS
            .iter()
            .find(|field| clear.as_str() == Some(field.input))
            .ok_or_else(|| invalid("clearFields contains an unsupported field input name"))?;
        let value = field.clear_value().ok_or_else(|| {
            invalid("clearFields contains a field that does not support clearing")
        })?;
        if fields.insert(field.id.to_string(), value).is_some() {
            return Err(invalid(
                "clearFields cannot repeat a field or name a field that is also set",
            ));
        }
    }
    Ok(())
}

fn add_custom_fields(values: &Value, fields: &mut Map<String, Value>) -> Result<(), ProviderError> {
    let custom = values
        .as_array()
        .filter(|custom| (1..=CUSTOM_LIMIT).contains(&custom.len()))
        .ok_or_else(|| invalid("customFields must contain 1 to 20 entries"))?;
    for entry in custom {
        let entry = entry
            .as_object()
            .filter(|entry| entry.len() == 2 && entry.contains_key("value"))
            .ok_or_else(|| invalid("customFields entries require fieldId and value"))?;
        let id = entry
            .get("fieldId")
            .and_then(Value::as_str)
            .filter(|id| valid_field_id(id))
            .ok_or_else(|| {
                invalid(
                    "customFields fieldId must be a canonical custom-field ID of at most 128 bytes",
                )
            })?;
        if fields
            .insert(id.to_string(), entry["value"].clone())
            .is_some()
        {
            return Err(invalid("customFields field IDs must be unique"));
        }
    }
    Ok(())
}

fn parse_label_changes(value: &Value) -> Result<JiraIssueLabelChanges, ProviderError> {
    let changes = value
        .as_object()
        .filter(|changes| {
            !changes.is_empty()
                && changes
                    .keys()
                    .all(|key| matches!(key.as_str(), "add" | "remove"))
        })
        .ok_or_else(|| invalid("labelChanges requires add, remove, or both"))?;
    let labels = |operation| {
        changes
            .get(operation)
            .map(|value| {
                standard::parse_labels(value).ok_or_else(|| {
                    invalid("labelChanges lists must contain 1 to 20 unique labels of 1 to 255 UTF-8 bytes without whitespace or control characters")
                })
            })
            .transpose()
            .map(|labels| labels.unwrap_or_default())
    };
    let add = labels("add")?;
    let remove = labels("remove")?;
    if add.len() + remove.len() > standard::LIST_LIMIT {
        return Err(invalid(
            "labelChanges permits at most 20 labels across add and remove",
        ));
    }
    if add.iter().any(|label| remove.contains(label)) {
        return Err(invalid("labelChanges cannot add and remove the same label"));
    }
    Ok(JiraIssueLabelChanges { add, remove })
}

fn invalid(message: &'static str) -> ProviderError {
    ProviderError::deny(ReasonCode::InputInvalid, message)
}

pub(super) fn validation_message(response: &Value, submitted: &Value) -> String {
    const HINT: &str = "Check the field values, context, permissions, and editability.";
    let Some(errors) = response.get("errors").and_then(Value::as_object) else {
        return HINT.to_string();
    };
    let mut fields = Vec::new();
    let mut length = HINT.len() + 64;
    for key in errors.keys().filter(|key| {
        let key = key.as_str();
        let known = matches!(key, "summary" | "description")
            || standard::FIELDS.iter().any(|field| field.id == key)
            || valid_field_id(key);
        known && (submitted["fields"].get(key).is_some() || submitted["update"].get(key).is_some())
    }) {
        length += key.len() + 2;
        if length > VALIDATION_MESSAGE_MAX_BYTES {
            return format!(
                "Fields {} (additional field IDs omitted). {HINT}",
                fields.join(", ")
            );
        }
        fields.push(key.as_str());
    }
    if fields.is_empty() {
        HINT.to_string()
    } else {
        format!("Fields {}. {HINT}", fields.join(", "))
    }
}

use super::{Choice, Field, OPTION_ID_CAP, invalid, valid_option_id};
use agent_access_provider::ProviderError;
use chrono::NaiveDate;
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;

pub(crate) const LIST_LIMIT: usize = 20;
const LABEL_BYTES: usize = 255;
const ACCOUNT_ID_BYTES: usize = 128;
const OPTION_ID_PATTERN: &str = "^[1-9][0-9]*$";
const ACCOUNT_ID_PATTERN: &str = "^[A-Za-z0-9][A-Za-z0-9:-]*$";
const DATE_PATTERN: &str = "^[0-9]{4}-[0-9]{2}-[0-9]{2}$";

// This order is also the order of the acknowledged standard field IDs.
pub(crate) const FIELDS: [StandardField; 7] = [
    StandardField::new("priority", "priorityId", Kind::Priority),
    StandardField::new("labels", "labels", Kind::Labels),
    StandardField::new("assignee", "assigneeAccountId", Kind::Assignee),
    StandardField::new("duedate", "dueDate", Kind::Date),
    StandardField::new("components", "componentIds", Kind::Component),
    StandardField::new("versions", "affectedVersionIds", Kind::Version),
    StandardField::new("fixVersions", "fixVersionIds", Kind::Version),
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Priority,
    Labels,
    Assignee,
    Date,
    Component,
    Version,
}

#[derive(Clone, Copy)]
pub(crate) struct StandardField {
    pub(crate) id: &'static str,
    pub(crate) input: &'static str,
    kind: Kind,
}

impl StandardField {
    const fn new(id: &'static str, input: &'static str, kind: Kind) -> Self {
        Self { id, input, kind }
    }

    pub(super) fn result_type(self) -> &'static str {
        match self.kind {
            Kind::Priority => "priority",
            Kind::Labels => "labels",
            Kind::Assignee => "user",
            Kind::Date => "date",
            Kind::Component => "component",
            Kind::Version => "version",
        }
    }

    pub(super) fn has_choices(self) -> bool {
        matches!(self.kind, Kind::Priority | Kind::Component | Kind::Version)
    }

    pub(super) fn matches(self, field: &Field<'_>) -> bool {
        let (schema_type, items) = match self.kind {
            Kind::Labels => ("array", Some("string")),
            Kind::Component | Kind::Version => ("array", Some(self.result_type())),
            _ => (self.result_type(), None),
        };
        let Some(schema) = field.value.get("schema") else {
            return false;
        };
        field.id == self.id
            && field.same_key()
            && schema.get("system").and_then(Value::as_str) == Some(self.id)
            && schema.get("type").and_then(Value::as_str) == Some(schema_type)
            && items.is_none_or(|items| schema.get("items").and_then(Value::as_str) == Some(items))
    }

    pub(super) fn choices(self, field: &Value) -> Option<Vec<Choice<'_>>> {
        let mut seen = BTreeSet::new();
        let mut enabled = Vec::new();
        for option in field.get("allowedValues")?.as_array()? {
            let id = option
                .get("id")?
                .as_str()
                .filter(|id| valid_option_id(id))?;
            let label = option.get("name")?.as_str()?;
            if !seen.insert(id) {
                return None;
            }
            if self.kind == Kind::Version
                && let Some(archived) = option.get("archived")
                && archived.as_bool()?
            {
                continue;
            }
            enabled.push(Choice { id, label });
        }
        Some(enabled)
    }

    pub(super) fn input_schema(self) -> Value {
        let id = || {
            json!({
                "type": "string", "pattern": OPTION_ID_PATTERN, "maxLength": OPTION_ID_CAP
            })
        };
        let list = |items, description| {
            json!({
                "type": "array", "minItems": 1, "maxItems": LIST_LIMIT, "uniqueItems": true,
                "items": items, "description": description
            })
        };
        match self.kind {
            Kind::Priority => {
                let mut schema = id();
                schema["description"] = json!("Priority ID from Jira create field metadata.");
                schema
            }
            Kind::Labels => list(
                json!({"type": "string", "minLength": 1, "maxLength": LABEL_BYTES}),
                "Unique labels, each 1–255 UTF-8 bytes without whitespace or control characters.",
            ),
            Kind::Assignee => json!({
                "type": "string", "pattern": ACCOUNT_ID_PATTERN, "maxLength": ACCOUNT_ID_BYTES,
                "description": "Explicit Jira assignee account ID. Jira verifies assignability."
            }),
            Kind::Date => json!({
                "type": "string", "pattern": DATE_PATTERN,
                "description": "Valid calendar date in YYYY-MM-DD form. Jira verifies scheduling permission."
            }),
            Kind::Component => list(
                id(),
                "Unique component IDs from Jira create field metadata.",
            ),
            Kind::Version => list(
                id(),
                "Unique unarchived IDs from this Jira create version field.",
            ),
        }
    }

    pub(crate) fn update_schema(self) -> Value {
        let mut schema = self.input_schema();
        let description = match self.kind {
            Kind::Priority => "Positive decimal Jira priority ID.",
            Kind::Component => "Unique Jira component IDs for the issue.",
            Kind::Version => "Unique Jira version IDs for the issue.",
            _ => return schema,
        };
        schema["description"] = json!(description);
        schema
    }

    pub(crate) fn clear_value(self) -> Option<Value> {
        match self.kind {
            Kind::Priority => None,
            Kind::Assignee | Kind::Date => Some(Value::Null),
            Kind::Labels | Kind::Component | Kind::Version => Some(Value::Array(vec![])),
        }
    }

    fn parse(self, value: &Value) -> Result<Selection, ProviderError> {
        let string = value.as_str();
        let parsed = match self.kind {
            Kind::Priority => string
                .filter(|id| valid_option_id(id))
                .map(|id| SelectedValue::OptionId(id.to_string())),
            Kind::Labels => parse_labels(value).map(SelectedValue::Labels),
            Kind::Assignee => string
                .filter(|id| valid_account_id(id))
                .map(|id| SelectedValue::AccountId(id.to_string())),
            Kind::Date => string.and_then(calendar_date).map(SelectedValue::Date),
            Kind::Component | Kind::Version => {
                string_list(value, valid_option_id).map(SelectedValue::OptionIds)
            }
        };
        let value = parsed.ok_or_else(|| {
            let rules = match self.kind {
                Kind::Priority => "must be a positive decimal string of at most 32 bytes",
                Kind::Labels => "must contain 1 to 20 unique labels of 1 to 255 UTF-8 bytes without whitespace or control characters",
                Kind::Assignee => "must be a 1 to 128 byte Jira account ID starting with an ASCII letter or digit and containing only ASCII letters, digits, hyphens or colons",
                Kind::Date => "must be a valid YYYY-MM-DD date with year 0001 to 9999",
                Kind::Component | Kind::Version => "must contain 1 to 20 unique positive decimal strings of at most 32 bytes",
            };
            invalid(format!("{} {rules}", self.input))
        })?;
        Ok(Selection { field: self, value })
    }
}

fn string_list(value: &Value, valid: impl Fn(&str) -> bool) -> Option<Vec<String>> {
    let items = value.as_array()?;
    if !(1..=LIST_LIMIT).contains(&items.len()) {
        return None;
    }
    let mut seen = BTreeSet::new();
    items
        .iter()
        .map(|item| {
            let item = item.as_str()?;
            (valid(item) && seen.insert(item)).then(|| item.to_string())
        })
        .collect()
}

pub(crate) fn parse_labels(value: &Value) -> Option<Vec<String>> {
    string_list(value, valid_label)
}

fn valid_label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= LABEL_BYTES
        && !value
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
}

fn valid_account_id(id: &str) -> bool {
    id.len() <= ACCOUNT_ID_BYTES
        && id.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b':'))
}

fn calendar_date(date: &str) -> Option<NaiveDate> {
    let bytes = date.as_bytes();
    if bytes.len() != 10
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes.starts_with(b"0000")
        || ![&bytes[..4], &bytes[5..7], &bytes[8..]]
            .into_iter()
            .flatten()
            .all(u8::is_ascii_digit)
    {
        return None;
    }
    NaiveDate::parse_from_str(date, "%Y-%m-%d").ok()
}

pub(crate) struct Selection {
    field: StandardField,
    value: SelectedValue,
}

impl std::fmt::Debug for Selection {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Selection")
            .field("id", &self.field.id)
            .finish_non_exhaustive()
    }
}

enum SelectedValue {
    OptionId(String),
    Labels(Vec<String>),
    AccountId(String),
    Date(NaiveDate),
    OptionIds(Vec<String>),
}

impl Selection {
    pub(crate) fn id(&self) -> &'static str {
        self.field.id
    }

    pub(crate) fn jira_value(&self) -> Value {
        match &self.value {
            SelectedValue::OptionId(id) | SelectedValue::AccountId(id) => json!({"id": id}),
            SelectedValue::Labels(labels) => json!(labels),
            SelectedValue::Date(date) => json!(date.to_string()),
            SelectedValue::OptionIds(ids) => {
                Value::Array(ids.iter().map(|id| json!({"id": id})).collect())
            }
        }
    }

    pub(super) fn verify(&self, row: &Field<'_>) -> Result<(), ProviderError> {
        if !self.field.matches(row) || !row.has_set_operation() {
            return Err(invalid(format!(
                "{} does not have supported Jira create metadata",
                self.field.input
            )));
        }
        let ids = match &self.value {
            SelectedValue::OptionId(id) => std::slice::from_ref(id),
            SelectedValue::OptionIds(ids) => ids,
            _ => return Ok(()),
        };
        if self.field.choices(row.value).is_some_and(|choices| {
            ids.iter()
                .all(|id| choices.iter().any(|choice| choice.id == id))
        }) {
            return Ok(());
        }
        Err(invalid(format!(
            "{} requires IDs enabled in Jira create metadata",
            self.field.input
        )))
    }
}

pub(crate) fn parse(inputs: &Map<String, Value>) -> Result<Vec<Selection>, ProviderError> {
    FIELDS
        .iter()
        .filter_map(|field| inputs.get(field.input).map(|value| field.parse(value)))
        .collect()
}

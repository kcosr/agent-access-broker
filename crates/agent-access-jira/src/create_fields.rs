//! Project-scoped Jira create-field metadata and typed writes.
pub(super) mod standard;

use super::*;
use custom_fields::FieldType;
use serde_json::{Map, Number};

pub(super) const LIST: &str = "issue_type.fields.list";
pub(super) const RESPONSE_CAP: u64 = 1024 * 1024;
const FIELD_ID_CAP: usize = 128;
const TYPE_ID_CAP: usize = 32;
const OPTION_ID_CAP: usize = 32;
const PAGE_SIZE: u32 = 50;
const DEFAULT_PAGE_SIZE: u32 = 20;
const MAX_OFFSET: u32 = i32::MAX as u32;
const PREFLIGHT_PAGES: usize = 8;
const CHOICE_LIMIT: usize = 20;
const LABEL_CAP: usize = 256;
const CUSTOM_LIMIT: usize = 16;
const FIELD_BYTE_CAP: u64 = 16 * 1024;

pub(super) fn create_descriptor(config: &JiraProviderConfig) -> ActionDescriptor {
    let mut properties = json!({
        "project": {
            "type": "string",
            "description": "Uppercase Jira project key"
        },
        "issueTypeId": {
            "type": "string",
            "description": "Decimal ID from jira.issue_type.list for this project. Maximum 32 bytes when standard or custom fields are supplied."
        },
        "summary": {
            "type": "string",
            "description": "1-1024 UTF-8 bytes after broker validation; must not contain NUL, CR, or LF"
        },
        "contentFormat": { "type": "string", "enum": ["adf", "markdown", "plain_text"], "description": "Required with content. Use adf for an ADF document object, or markdown or plain_text for a string." },
        "content": { "type": ["string", "object"], "description": "Text for markdown and plain_text; an ADF document object for adf. Required with contentFormat." },
        "customFields": custom_fields_input_schema(),
    });
    for field in standard::FIELDS {
        properties[field.input] = field.input_schema();
    }
    jira_action(
        "issue.create",
        "Create a Jira issue in an authorized project with optional description, standard fields, and approved custom fields",
        json!({
            "type": "object",
            "required": ["project", "issueTypeId", "summary"],
            "properties": properties,
            "additionalProperties": false
        }),
    )
    .attribution(AttributionCapability::optional(
        AttributionVerb::Add,
        "description",
        AttributionRepresentation::Adf,
    ))
    .documentation(json!({"allowedFieldIds": config.custom_fields.create_allowed_field_ids}))
    .audit_input("project", "Project")
    .audit_input("summary", "Summary")
}

pub(super) fn list_descriptor() -> ActionDescriptor {
    jira_read_action(
        LIST,
        "List the fields Jira reports when creating a given issue type in an authorized project",
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["project", "issueTypeId"],
            "properties": {
                "project": {"type": "string", "pattern": JIRA_PROJECT_KEY_PATTERN},
                "issueTypeId": {"type": "string", "pattern": "^[0-9]+$", "maxLength": TYPE_ID_CAP},
                "startAt": {"type": "integer", "minimum": 0, "maximum": MAX_OFFSET, "default": 0},
                "maxResults": {"type": "integer", "minimum": 1, "maximum": PAGE_SIZE, "default": DEFAULT_PAGE_SIZE}
            }
        }),
    )
    .sensitive_output("/result/fields")
    .audit_input("project", "Project")
    .audit_input("issueTypeId", "Issue Type ID")
}

fn custom_fields_input_schema() -> Value {
    json!({
        "type": "array",
        "minItems": 1,
        "maxItems": CUSTOM_LIMIT,
        "description": "Optional operator-approved custom fields. When supplied, Jira create metadata verifies each value.",
        "items": {
            "type": "object",
            "additionalProperties": false,
            "required": ["fieldId", "value"],
            "properties": {
                "fieldId": {"type": "string", "pattern": "^customfield_[1-9][0-9]*$", "maxLength": FIELD_ID_CAP},
                "value": {
                    "type": ["string", "number", "object"],
                    "description": "A nonempty string for text, a JSON number for number, or an object containing only a string optionId for a single select."
                }
            }
        }
    })
}

pub(super) struct ListInputs {
    pub(super) project: String,
    issue_type_id: String,
    page: JiraIssueTypeListRequest,
}

pub(super) fn parse_list(inputs: &Value) -> Result<ListInputs, ProviderError> {
    let object = inputs
        .as_object()
        .ok_or_else(|| invalid("create-field inputs must be an object"))?;
    if object.keys().any(|key| {
        !matches!(
            key.as_str(),
            "project" | "issueTypeId" | "startAt" | "maxResults"
        )
    }) {
        return Err(invalid(
            "create-field inputs contain an unsupported property",
        ));
    }
    let start_at = match object.get("startAt") {
        None => 0,
        Some(value) => page_integer(value)
            .ok_or_else(|| invalid("startAt must be an integer from 0 to 2147483647"))?,
    };
    let max_results = match object.get("maxResults") {
        None => DEFAULT_PAGE_SIZE,
        Some(value) => page_integer(value)
            .filter(|&value| (1..=PAGE_SIZE).contains(&value))
            .ok_or_else(|| invalid("maxResults must be an integer from 1 to 50"))?,
    };
    Ok(ListInputs {
        project: parse_project(inputs)?,
        issue_type_id: parse_type_id(inputs)?,
        page: JiraIssueTypeListRequest {
            start_at,
            max_results,
        },
    })
}

fn parse_project(inputs: &Value) -> Result<String, ProviderError> {
    let project = inputs
        .get("project")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("project must be an uppercase Jira project key"))?;
    validate_project_key(project)
}

fn parse_type_id(inputs: &Value) -> Result<String, ProviderError> {
    inputs
        .get("issueTypeId")
        .and_then(Value::as_str)
        .filter(|id| {
            !id.is_empty()
                && id.len() <= TYPE_ID_CAP
                && id.bytes().all(|byte| byte.is_ascii_digit())
        })
        .map(str::to_owned)
        .ok_or_else(|| invalid("issueTypeId must be a decimal string of at most 32 bytes"))
}

fn invalid(message: impl Into<String>) -> ProviderError {
    ProviderError::deny(ReasonCode::InputInvalid, message)
}

fn protocol(message: &'static str) -> ProviderError {
    ProviderError::error(ReasonCode::UpstreamProtocolFailed, message)
}

fn page_protocol() -> ProviderError {
    protocol("Jira create-field metadata page was invalid")
}

pub(super) fn valid_field_id(id: &str) -> bool {
    id.len() <= FIELD_ID_CAP && custom_fields::is_custom_field_id(id)
}

pub(super) fn valid_option_id(id: &str) -> bool {
    id.len() <= OPTION_ID_CAP && positive_decimal(id)
}

fn positive_decimal(id: &str) -> bool {
    matches!(id.as_bytes().first(), Some(b'1'..=b'9')) && id.bytes().all(|n| n.is_ascii_digit())
}

enum FieldValue {
    Text(String),
    Number(Number),
    OptionId(String),
}

struct CustomField {
    id: String,
    value: FieldValue,
}

impl std::fmt::Debug for CustomField {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CustomField")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// One validated issue-create request including the fields proved against Jira
/// metadata. Its body is available to backend implementations and test fixtures.
pub struct JiraIssueCreateWithFieldsRequest {
    project_id: u64,
    issue: IssueCreateInputs,
}

impl JiraIssueCreateWithFieldsRequest {
    pub fn body(&self) -> Value {
        let mut fields = backend::issue_create_standard_fields(
            json!({"id": self.project_id.to_string()}),
            &self.issue.issue_type_id,
            &self.issue.summary,
            None,
            self.issue.description.as_ref(),
        );
        fields.extend(self.issue.additional_fields.jira_values());
        json!({"fields": fields})
    }
}

#[derive(Debug)]
pub(super) struct AdditionalFields {
    standard: Vec<standard::Selection>,
    custom: Vec<CustomField>,
}

impl AdditionalFields {
    pub(super) fn parse(
        inputs: &Map<String, Value>,
        issue_type_id: &str,
        config: &JiraContentConfig,
    ) -> Result<Self, ProviderError> {
        let has_standard = standard::FIELDS
            .iter()
            .any(|field| inputs.contains_key(field.input));
        let custom_fields = inputs.get("customFields");
        if (has_standard || custom_fields.is_some()) && issue_type_id.len() > TYPE_ID_CAP {
            return Err(invalid(if has_standard {
                "jira.issue.create issueTypeId must fit 32 bytes when additional fields are supplied"
            } else {
                "jira.issue.create issueTypeId must fit 32 bytes when customFields is supplied"
            }));
        }
        let custom = custom_fields
            .map(|fields| parse_custom_fields(fields, config))
            .transpose()?
            .unwrap_or_default();
        Ok(Self {
            standard: standard::parse(inputs)?,
            custom,
        })
    }

    pub(super) fn is_empty(&self) -> bool {
        self.standard.is_empty() && self.custom.is_empty()
    }

    fn jira_values(&self) -> Map<String, Value> {
        let mut fields: Map<_, _> = self
            .standard
            .iter()
            .map(|field| (field.id().to_string(), field.jira_value()))
            .collect();
        fields.extend(self.custom.iter().map(|field| {
            let value = match &field.value {
                FieldValue::Text(text) => json!(text),
                FieldValue::Number(number) => json!(number),
                FieldValue::OptionId(id) => json!({"id": id}),
            };
            (field.id.clone(), value)
        }));
        fields
    }

    pub(super) fn check_configuration(
        &self,
        config: &JiraProviderConfig,
    ) -> Result<(), ProviderError> {
        if self.custom.iter().any(|field| {
            !config
                .custom_fields
                .create_allowed_field_ids
                .contains(&field.id)
        }) {
            return Err(ProviderError::domain(
                &update_fields::CUSTOM_FIELD_NOT_ALLOWED,
                "Jira custom field is not allowlisted for issue creation",
            ));
        }
        if self.is_empty() {
            return Ok(());
        }
        check_field_bytes(
            &self.jira_values(),
            &config.content,
            !self.standard.is_empty(),
        )
    }
}

fn parse_custom_fields(
    inputs: &Value,
    config: &JiraContentConfig,
) -> Result<Vec<CustomField>, ProviderError> {
    let raw_fields = inputs
        .as_array()
        .filter(|fields| (1..=CUSTOM_LIMIT).contains(&fields.len()))
        .ok_or_else(|| invalid("customFields must contain 1 to 16 entries"))?;
    check_field_bytes(raw_fields, config, false)?;
    let mut seen = BTreeSet::new();
    let mut fields = Vec::with_capacity(raw_fields.len());
    for field in raw_fields {
        let id = field
            .get("fieldId")
            .and_then(Value::as_str)
            .filter(|id| valid_field_id(id))
            .ok_or_else(|| invalid("customFields fieldId must be a canonical custom-field ID"))?;
        let raw_value = field
            .as_object()
            .filter(|field| field.len() == 2)
            .and_then(|field| field.get("value"))
            .ok_or_else(|| invalid("each customFields entry requires only fieldId and value"))?;
        if !seen.insert(id) {
            return Err(invalid("customFields contains duplicate field IDs"));
        }
        let value = match raw_value {
            Value::String(text) => {
                if text.trim().is_empty() || text.len() > 1024 || text.contains(['\0', '\r', '\n'])
                {
                    return Err(invalid(
                        "customFields text values must contain 1 to 1024 UTF-8 bytes and no NUL, CR, or LF",
                    ));
                }
                FieldValue::Text(text.clone())
            }
            Value::Number(number) => FieldValue::Number(number.clone()),
            Value::Object(option) if option.len() == 1 => {
                let id = option.get("optionId").and_then(Value::as_str)
                    .filter(|id| valid_option_id(id))
                    .ok_or_else(|| invalid("customFields option values must contain only a positive decimal string optionId"))?;
                FieldValue::OptionId(id.to_string())
            }
            _ => {
                return Err(invalid(
                    "customFields values must be text, numbers, or objects containing optionId",
                ));
            }
        };
        fields.push(CustomField {
            id: id.to_string(),
            value,
        });
    }
    Ok(fields)
}

fn check_field_bytes(
    value: &impl Serialize,
    config: &JiraContentConfig,
    includes_standard_fields: bool,
) -> Result<(), ProviderError> {
    let cap = FIELD_BYTE_CAP.min(config.max_body_bytes);
    let bytes = serde_json::to_vec(value).map_err(|_| {
        invalid(if includes_standard_fields {
            "Jira create fields must be valid JSON"
        } else {
            "customFields must be valid JSON"
        })
    })?;
    if bytes.len() as u64 > cap {
        return Err(ProviderError::deny(
            ReasonCode::BodySizeDenied,
            if includes_standard_fields {
                "Jira additional create fields exceed the configured byte cap"
            } else {
                "Jira create custom fields exceed the configured byte cap"
            },
        ));
    }
    Ok(())
}

pub(super) fn project_id(value: &Value) -> Option<u64> {
    let id = value.get("id")?.as_str()?;
    if !positive_decimal(id) {
        return None;
    }
    id.parse::<i64>().ok().map(|id| id as u64)
}

fn matching_project(
    value: &Value,
    project: &str,
    expected_id: Option<u64>,
) -> Result<u64, ProviderError> {
    let key = value
        .get("key")
        .and_then(Value::as_str)
        .filter(|key| is_project_key(key))
        .ok_or_else(|| protocol("Jira project confirmation did not include a valid current key"))?;
    let id = project_id(value)
        .ok_or_else(|| protocol("Jira project confirmation did not include a valid project ID"))?;
    if key != project || expected_id.is_some_and(|expected| expected != id) {
        return Err(ProviderError::deny(
            ReasonCode::ScopeUnresolved,
            "Jira project no longer matches the authorized identity",
        ));
    }
    Ok(id)
}

struct Field<'a> {
    id: &'a str,
    name: &'a str,
    required: bool,
    value: &'a Value,
}

fn page_integer(value: &Value) -> Option<u32> {
    value
        .as_u64()
        .filter(|&value| value <= u64::from(MAX_OFFSET))
        .map(|value| value as u32)
}

struct FieldPage<'a> {
    fields: Vec<Field<'a>>,
    total: u32,
    max_results: u32,
    next: Option<u32>,
}

fn parse_page<'a>(
    value: &'a Value,
    request: &JiraIssueTypeListRequest,
) -> Result<FieldPage<'a>, ProviderError> {
    let rows = value
        .get("fields")
        .and_then(Value::as_array)
        .ok_or_else(page_protocol)?;
    let start = value
        .get("startAt")
        .and_then(page_integer)
        .ok_or_else(page_protocol)?;
    let max_results = value
        .get("maxResults")
        .and_then(page_integer)
        .ok_or_else(page_protocol)?;
    let total = value
        .get("total")
        .and_then(page_integer)
        .ok_or_else(page_protocol)?;
    if start != request.start_at
        || !(1..=request.max_results).contains(&max_results)
        || rows.len() > max_results as usize
    {
        return Err(page_protocol());
    }
    let end = start
        .checked_add(rows.len() as u32)
        .filter(|&end| end <= MAX_OFFSET)
        .ok_or_else(page_protocol)?;
    if (rows.is_empty() && start < total) || (!rows.is_empty() && end > total) {
        return Err(page_protocol());
    }
    let mut seen = BTreeSet::new();
    let fields = rows
        .iter()
        .map(|value| {
            let id = value
                .get("fieldId")
                .and_then(Value::as_str)
                .filter(|id| {
                    !id.is_empty()
                        && id.len() <= FIELD_ID_CAP
                        && id.as_bytes()[0].is_ascii_alphabetic()
                        && id.bytes().all(|byte| {
                            byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-')
                        })
                })
                .ok_or_else(page_protocol)?;
            if !seen.insert(id) {
                return Err(page_protocol());
            }
            let name = value
                .get("name")
                .and_then(Value::as_str)
                .filter(|name| !name.trim().is_empty())
                .ok_or_else(page_protocol)?;
            let required = value
                .get("required")
                .and_then(Value::as_bool)
                .ok_or_else(page_protocol)?;
            Ok(Field {
                id,
                name,
                required,
                value,
            })
        })
        .collect::<Result<_, ProviderError>>()?;
    Ok(FieldPage {
        fields,
        total,
        max_results,
        next: (end < total).then_some(end),
    })
}

fn clipped_label(label: &str) -> String {
    let mut text = String::new();
    for ch in label.chars() {
        let ch = if ch.is_control() { '�' } else { ch };
        if text.len() + ch.len_utf8() > LABEL_CAP {
            break;
        }
        text.push(ch);
    }
    text
}

struct Choice<'a> {
    id: &'a str,
    label: &'a str,
}

fn options(field: &Value) -> Option<Vec<Choice<'_>>> {
    let mut seen = BTreeSet::new();
    let mut enabled = Vec::new();
    for option in field.get("allowedValues")?.as_array()? {
        let id = option
            .get("id")?
            .as_str()
            .filter(|id| valid_option_id(id))?;
        let label = option.get("value")?.as_str()?;
        let disabled = match option.get("disabled") {
            Some(value) => value.as_bool()?,
            None => false,
        };
        if !seen.insert(id) {
            return None;
        }
        if !disabled {
            enabled.push(Choice { id, label });
        }
    }
    Some(enabled)
}

impl Field<'_> {
    fn same_key(&self) -> bool {
        self.value.get("key").and_then(Value::as_str) == Some(self.id)
    }

    fn custom_kind(&self) -> Option<FieldType> {
        valid_field_id(self.id).then_some(())?;
        FieldType::from_schema(self.value.get("schema")?)
    }

    fn has_set_operation(&self) -> bool {
        self.value
            .get("operations")
            .and_then(Value::as_array)
            .is_some_and(|operations| {
                operations
                    .iter()
                    .any(|operation| operation.as_str() == Some("set"))
            })
    }

    fn writable_kind(&self) -> Option<FieldType> {
        let kind = self.custom_kind()?;
        if !self.same_key()
            || !matches!(
                kind,
                FieldType::Text | FieldType::Number | FieldType::Option
            )
        {
            return None;
        }
        let schema = self.value.get("schema")?;
        if let Some(custom_id) = schema.get("customId") {
            let schema_id = custom_id.as_i64().filter(|&id| id > 0)?;
            if self.id.strip_prefix("customfield_") != Some(schema_id.to_string().as_str()) {
                return None;
            }
        }
        self.has_set_operation().then_some(kind)
    }

    fn projection(&self, config: &JiraCustomFieldsConfig) -> Value {
        let (mut standard_type, mut broker_input) = match self.id {
            "project" if self.same_key() => (Some("project"), Some("project")),
            "issuetype" if self.same_key() => (Some("issueType"), Some("issueTypeId")),
            "summary" if self.same_key() => (Some("text"), Some("summary")),
            "description" if self.same_key() => (Some("adf"), Some("content")),
            _ => (None, None),
        };
        let kind = self.custom_kind();
        let standard = standard::FIELDS
            .into_iter()
            .find(|field| field.matches(self));
        let choices = standard
            .filter(|field| field.has_choices())
            .map(|field| field.choices(self.value))
            .or_else(|| matches!(kind, Some(FieldType::Option)).then(|| options(self.value)));
        let choices_usable = choices
            .as_ref()
            .is_none_or(|choices| choices.as_ref().is_some_and(|choices| !choices.is_empty()));
        if let Some(field) = standard {
            standard_type = Some(field.result_type());
            broker_input = (choices_usable && self.has_set_operation()).then_some(field.input);
        } else if choices_usable
            && self.writable_kind().is_some()
            && config
                .create_allowed_field_ids
                .iter()
                .any(|id| id == self.id)
        {
            broker_input = Some("customFields");
        }
        let mut row = json!({
            "id": self.id,
            "name": clipped_label(self.name),
            "type": standard_type.or_else(|| kind.map(FieldType::name)),
            "required": self.required,
            "hasDefaultValue": self.value.get("hasDefaultValue").and_then(Value::as_bool),
            "brokerInput": broker_input,
        });
        if let Some(choices) = choices {
            let (choices, status) = match choices {
                Some(choices) => {
                    let status = if choices.len() > CHOICE_LIMIT {
                        "truncated"
                    } else {
                        "complete"
                    };
                    let choices: Vec<_> = choices
                        .into_iter()
                        .take(CHOICE_LIMIT)
                        .map(
                            |choice| json!({"id": choice.id, "label": clipped_label(choice.label)}),
                        )
                        .collect();
                    (choices, status)
                }
                None => (vec![], "unavailable"),
            };
            row["options"] = json!(choices);
            row["optionsStatus"] = json!(status);
        }
        row
    }

    fn verify_value(&self, value: &FieldValue) -> Result<(), ProviderError> {
        let kind = self.writable_kind().ok_or_else(|| {
            invalid("a submitted custom field does not have supported Jira create metadata")
        })?;
        match (kind, value) {
            (FieldType::Text, FieldValue::Text(_)) | (FieldType::Number, FieldValue::Number(_)) => {
                Ok(())
            }
            (FieldType::Option, FieldValue::OptionId(id))
                if options(self.value)
                    .is_some_and(|choices| choices.iter().any(|choice| choice.id == id)) =>
            {
                Ok(())
            }
            (FieldType::Option, FieldValue::OptionId(_)) => Err(invalid(
                "a submitted optionId is not enabled for its Jira create field",
            )),
            _ => Err(invalid(
                "a submitted custom field value does not match its Jira create type",
            )),
        }
    }
}

pub(super) fn create_validation_message(response: &Value, submitted_fields: &Value) -> String {
    const GENERIC: &str = "issue create inputs were invalid";
    let Some(errors) = response.get("errors").and_then(Value::as_object) else {
        return GENERIC.to_string();
    };
    let includes_standard_fields = standard::FIELDS
        .iter()
        .any(|field| submitted_fields.get(field.id).is_some());
    let mut fields: Vec<&str> = ["summary", "description"]
        .into_iter()
        .chain(
            standard::FIELDS
                .into_iter()
                .filter(|_| includes_standard_fields)
                .map(|field| field.id),
        )
        .filter(|key| errors.contains_key(*key))
        .collect();
    let mut custom_ids: Vec<_> = errors
        .keys()
        .map(String::as_str)
        .filter(|id| valid_field_id(id))
        .collect();
    custom_ids.sort_unstable();
    let truncated = custom_ids.len() > CUSTOM_LIMIT;
    fields.extend(custom_ids.into_iter().take(CUSTOM_LIMIT));
    if fields.is_empty() {
        return GENERIC.to_string();
    }
    let extra = if truncated {
        " (additional custom fields omitted)"
    } else {
        ""
    };
    format!("{GENERIC} for fields {}{extra}", fields.join(", "))
}

impl JiraProvider {
    pub(super) async fn invoke_create_field_list(
        &self,
        request: ProviderInvocation,
    ) -> Result<ProviderResult, ProviderError> {
        let inputs = parse_list(request.inputs())?;
        ensure_authorized_project_scope(&inputs.project, request.resource_scopes()?)?;
        let credential = self.execution_credential(request.admitted())?;
        let started = Instant::now();
        let project_id = self
            .confirm_create_field_project(&inputs.project, None, LIST, &credential)
            .await?;
        let response = self
            .backend
            .issue_create_fields(
                project_id,
                &inputs.issue_type_id,
                &inputs.page,
                LIST,
                &credential,
            )
            .await
            .map_err(jira_backend_error)?;
        let page = parse_page(&response.value, &inputs.page)?;
        let fields: Vec<_> = page
            .fields
            .iter()
            .map(|field| field.projection(&self.config.custom_fields))
            .collect();
        let result = json!({
            "operation": LIST,
            "project": inputs.project,
            "issueTypeId": inputs.issue_type_id,
            "fields": fields,
            "startAt": inputs.page.start_at,
            "maxResults": page.max_results,
            "total": page.total,
            "count": fields.len(),
            "isLast": page.next.is_none(),
            "nextStartAt": page.next,
        });
        enforce_result_size(
            &result,
            self.limits.max_upstream_response_bytes.min(RESPONSE_CAP),
        )?;
        self.confirm_create_field_project(&inputs.project, Some(project_id), LIST, &credential)
            .await?;
        Ok(ProviderResult::new(result)
            .with_audit(json!({
                "provider": "jira",
                "operation": LIST,
                "project": inputs.project,
                "issueTypeId": inputs.issue_type_id,
                "startAt": inputs.page.start_at,
                "maxResults": inputs.page.max_results,
                "count": fields.len(),
                "credentialMode": request.credential_mode(),
                "egressProxy": self.backend.egress_proxy_audit(&credential),
            }))
            .with_upstream(Some(response.status), Some(elapsed_ms(started))))
    }

    async fn confirm_create_field_project(
        &self,
        project: &str,
        expected_id: Option<u64>,
        action: &'static str,
        credential: &AtlassianCredential,
    ) -> Result<u64, ProviderError> {
        let by_id;
        let locator = match expected_id {
            Some(id) => {
                by_id = id.to_string();
                &by_id
            }
            None => project,
        };
        let response = self
            .backend
            .create_field_project(locator, action, credential)
            .await
            .map_err(jira_backend_error)?;
        matching_project(&response.value, project, expected_id)
    }

    async fn preflight_additional_fields(
        &self,
        project_id: u64,
        type_id: &str,
        fields: &AdditionalFields,
        credential: &AtlassianCredential,
    ) -> Result<(), ProviderError> {
        let mut seen = BTreeSet::new();
        let mut validated = 0;
        let mut request = JiraIssueTypeListRequest {
            start_at: 0,
            max_results: PAGE_SIZE,
        };
        let mut total = None;
        for _ in 0..PREFLIGHT_PAGES {
            let response = self
                .backend
                .issue_create_fields(project_id, type_id, &request, "issue.create", credential)
                .await
                .map_err(jira_backend_error)?;
            let page = parse_page(&response.value, &request)?;
            if total.is_some_and(|previous| previous != page.total) {
                return Err(page_protocol());
            }
            total = Some(page.total);
            for row in page.fields {
                if !seen.insert(row.id.to_string()) {
                    return Err(page_protocol());
                }
                if let Some(submitted) = fields.standard.iter().find(|field| field.id() == row.id) {
                    submitted.verify(&row)?;
                    validated += 1;
                } else if let Some(submitted) =
                    fields.custom.iter().find(|field| field.id == row.id)
                {
                    row.verify_value(&submitted.value)?;
                    validated += 1;
                }
            }
            if validated == fields.standard.len() + fields.custom.len() {
                return Ok(());
            }
            let Some(next) = page.next else {
                if fields
                    .standard
                    .iter()
                    .any(|field| !seen.contains(field.id()))
                {
                    return Err(invalid(
                        "a submitted standard field is absent from the Jira create metadata",
                    ));
                }
                return Err(invalid(
                    "a submitted custom field is absent from the Jira create metadata",
                ));
            };
            request.start_at = next;
        }
        Err(protocol(
            "Jira create-field preflight page limit was reached",
        ))
    }

    pub(super) async fn invoke_create_with_fields(
        &self,
        request: ProviderInvocation,
        issue: IssueCreateInputs,
        attribution: Option<Value>,
        credential: &AtlassianCredential,
    ) -> Result<ProviderResult, ProviderError> {
        let project = issue.project.clone();
        let started = Instant::now();
        let project_id = self
            .confirm_create_field_project(&project, None, "issue.create", credential)
            .await?;
        self.preflight_additional_fields(
            project_id,
            &issue.issue_type_id,
            &issue.additional_fields,
            credential,
        )
        .await?;
        self.confirm_create_field_project(&project, Some(project_id), "issue.create", credential)
            .await?;
        let custom_field_ids: Vec<_> = issue
            .additional_fields
            .custom
            .iter()
            .map(|field| field.id.clone())
            .collect();
        let standard_field_ids: Vec<_> = issue
            .additional_fields
            .standard
            .iter()
            .map(standard::Selection::id)
            .collect();
        let mut audit = json!({
            "provider": "jira",
            "operation": "issue.create",
            "project": project,
            "issueTypeId": issue.issue_type_id,
            "descriptionProvided": issue.description.is_some(),
            "credentialMode": request.credential_mode(),
            "egressProxy": self.backend.egress_proxy_audit(credential),
        });
        if !custom_field_ids.is_empty() {
            audit["customFieldIds"] = json!(custom_field_ids);
            audit["customFieldCount"] = json!(custom_field_ids.len());
        }
        if !standard_field_ids.is_empty() {
            audit["standardFieldIds"] = json!(standard_field_ids);
            audit["standardFieldCount"] = json!(standard_field_ids.len());
        }
        let create = JiraIssueCreateWithFieldsRequest { project_id, issue };
        merge_attribution_audit(&mut audit, attribution);
        merge_content_write_audit(&mut audit, create.issue.content_audit.as_ref());
        let write = JiraWrite::new(json!({"project": project}));
        let response = match self
            .backend
            .create_issue_with_fields(create, credential)
            .await
        {
            Ok(response) => response,
            Err(JiraBackendError::IssueCreateResponseInvalid {
                id, key, status, ..
            }) => {
                let locators = create_locators(&project, id.as_deref(), key.as_deref());
                record_create_response_failure(&mut audit, &locators);
                return Err(protocol("Jira issue create response was invalid")
                    .with_mutation_receipt(write.receipt())
                    .with_audit(audit)
                    .with_upstream(status, Some(elapsed_ms(started)))
                    .with_object_ids(locators));
            }
            Err(error) => return Err(write.failed(error).with_audit(audit)),
        };
        let created = response.value;
        let status = response.status;
        let locators = create_locators(&project, Some(&created.id), Some(&created.key));
        let shape_error = if status != 201 || !valid_created_id(&created.id) {
            Some(protocol("Jira issue create response was invalid"))
        } else {
            created_issue_scope_error(&created.key, &project)
        };
        if let Some(error) = shape_error {
            record_create_response_failure(&mut audit, &locators);
            return Err(error
                .with_mutation_receipt(write.receipt())
                .with_audit(audit)
                .with_upstream(Some(status), Some(elapsed_ms(started)))
                .with_object_ids(locators));
        }
        audit["issueId"] = json!(created.id);
        audit["issueKey"] = json!(created.key);
        let readback = after_accepted_write("post_create_readback", locators.clone(), async {
            let readback = self
                .backend
                .issue_create_readback(&created.id, credential)
                .await
                .map_err(jira_backend_error)?;
            let (issue, confirmed_project_id) = readback.value;
            if !valid_created_id(&issue.id)
                || !is_issue_key(&issue.key)
                || !is_project_key(&issue.project)
            {
                return Err(protocol("Jira created issue readback was invalid"));
            }
            if issue.id != created.id
                || issue.key != created.key
                || issue.project != project
                || confirmed_project_id != project_id
            {
                return Err(ProviderError::deny(
                    ReasonCode::ScopeUnresolved,
                    "Jira created issue readback did not match the authorized project and issue",
                ));
            }
            validate_returned_issue_description(&issue, &self.config)?;
            Ok(issue)
        })
        .await
        .map_err(|error| {
            error
                .with_audit(audit.clone())
                .with_object_ids(locators.clone())
                .with_upstream(Some(status), Some(elapsed_ms(started)))
        })?;
        let mut result = json!({
            "operation": "issue.create",
            "issue": issue_view_result(&readback, &self.config),
        });
        if !custom_field_ids.is_empty() {
            result["customFieldIds"] = json!(custom_field_ids);
        }
        if !standard_field_ids.is_empty() {
            result["standardFieldIds"] = json!(standard_field_ids);
        }
        enforce_result_size(&result, self.limits.max_upstream_response_bytes).map_err(|error| {
            error
                .with_mutation_receipt(MutationReceipt::applied())
                .with_audit(audit.clone())
                .with_object_ids(locators.clone())
                .with_upstream(Some(status), Some(elapsed_ms(started)))
        })?;
        Ok(ProviderResult::new(result)
            .with_presentation_recovery_receipt(MutationReceipt::applied())
            .with_audit(audit)
            .with_upstream(Some(status), Some(elapsed_ms(started)))
            .with_object_ids(locators))
    }
}

fn record_create_response_failure(audit: &mut Value, locators: &Value) {
    audit["failurePhase"] = json!("create_response_validation");
    for field in ["issueId", "issueKey"] {
        if let Some(value) = locators.get(field) {
            audit[field] = value.clone();
        }
    }
}

fn valid_created_id(id: &str) -> bool {
    id.len() <= 32 && positive_decimal(id)
}

fn create_locators(project: &str, id: Option<&str>, key: Option<&str>) -> Value {
    let mut locators = json!({"project": project});
    if let Some(id) = id.filter(|id| valid_created_id(id)) {
        locators["issueId"] = json!(id);
    }
    if let Some(key) = key.filter(|key| key.len() <= 128 && is_issue_key(key)) {
        locators["issueKey"] = json!(key);
    }
    locators
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_values_keep_number_text_and_option_distinct() {
        let inputs = json!({
            "project": "PROJ",
            "issueTypeId": "10003",
            "summary": "Fix rollout",
            "customFields": [
                {"fieldId": "customfield_10001", "value": " 42 "},
                {"fieldId": "customfield_10002", "value": 42},
                {"fieldId": "customfield_10003", "value": {"optionId": "10114"}}
            ]
        });
        let issue = parse_issue_create_inputs(&inputs, &crate::tests::jira_config()).unwrap();
        let custom_fields = &issue.additional_fields.custom;
        let upstream = json!({"fields": [
            {"fieldId": "customfield_10001", "key": "customfield_10001", "required": true,
             "name": "Text", "operations": ["set"], "schema": {"type": "string",
             "custom": "com.atlassian.jira.plugin.system.customfieldtypes:textfield"}},
            {"fieldId": "customfield_10002", "key": "customfield_10002", "required": true,
             "name": "Number", "operations": ["set"], "schema": {"type": "number",
             "custom": "com.atlassian.jira.plugin.system.customfieldtypes:float"}},
            {"fieldId": "customfield_10003", "key": "customfield_10003", "required": true,
             "name": "Option", "operations": ["set"], "schema": {"type": "option",
             "custom": "com.atlassian.jira.plugin.system.customfieldtypes:radiobuttons"},
             "allowedValues": [{"id": "10114", "value": "Choose me"}]}
        ], "startAt": 0, "maxResults": 50, "total": 3});
        let page = parse_page(
            &upstream,
            &JiraIssueTypeListRequest {
                start_at: 0,
                max_results: 50,
            },
        )
        .unwrap();
        for (metadata, submitted) in page.fields.iter().zip(custom_fields) {
            metadata.verify_value(&submitted.value).unwrap();
        }
        for (metadata, wrong_index) in page.fields.iter().zip([1, 0, 0]) {
            assert_eq!(
                metadata
                    .verify_value(&custom_fields[wrong_index].value)
                    .unwrap_err()
                    .reason_code(),
                ReasonCode::InputInvalid
            );
        }
        let request = JiraIssueCreateWithFieldsRequest {
            project_id: 77,
            issue,
        };
        assert_eq!(
            request.body(),
            json!({"fields": {
                "project": {"id": "77"},
                "issuetype": {"id": "10003"},
                "summary": "Fix rollout",
                "customfield_10001": " 42 ",
                "customfield_10002": 42,
                "customfield_10003": {"id": "10114"}
            }})
        );
    }

    #[test]
    fn custom_value_and_locator_parse_errors_withhold_submitted_values() {
        let mut config = crate::tests::jira_config();
        let field = json!({"fieldId": "customfield_10001", "value": "redacted"});
        let valid = json!({
            "project": "PROJ", "issueTypeId": "10003", "summary": "Fix rollout",
            "customFields": [field]
        });
        for fields in [
            json!([field, field]),
            json!([{"fieldId": "customfield_001", "value": "redacted"}]),
            json!([{"fieldId": "customfield_10001", "value": null}]),
            json!([{"fieldId": "customfield_10001", "value": {"optionId": "redacted"}}]),
            json!([{"fieldId": "customfield_10001", "value": {"optionId": "8", "extra": "redacted"}}]),
        ] {
            let mut inputs = valid.clone();
            inputs["customFields"] = fields;
            let error = parse_issue_create_inputs(&inputs, &config).unwrap_err();
            assert_eq!(error.reason_code(), ReasonCode::InputInvalid);
            assert!(!error.message.contains("redacted"));
        }
        let mut inputs = valid.clone();
        inputs["issueTypeId"] = json!("1".repeat(33));
        assert!(parse_issue_create_inputs(&inputs, &config).is_err());
        config.content.max_body_bytes = 32;
        assert_eq!(
            parse_issue_create_inputs(&valid, &config)
                .unwrap_err()
                .reason_code(),
            ReasonCode::BodySizeDenied
        );
    }
}

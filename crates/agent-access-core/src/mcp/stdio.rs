//! Shared, versioned contract for local MCP discovery. A reply describes a
//! tool. It cannot supply an invocation URL, argument values or local paths.
use super::*;
use agent_access_provider::presentation::BodyField;
use agent_access_provider::{
    HeaderEncoding, RESULT_METADATA_HEADER, is_action_name, is_service_name,
};

pub const STDIO_FORMAT: &str = "stdio-v1";
pub const STDIO_MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
pub const STDIO_PAGE_SIZE: usize = 100;
pub const STDIO_DETAIL_ERROR: &str = "action detail is unavailable in the caller-visible catalog; request service capabilities or refresh discovery";
pub const STDIO_ACTION_ERROR: &str = "action is not visible or does not exist";
pub const STDIO_SELECTION_ERROR: &str = "discovery data changed between requests; retry discovery";
pub const STDIO_RESPONSE_LIMIT: &str = "stdio response exceeds the 16 MiB limit";
pub const CATALOG_WORK_LIMIT: &str = "catalog exceeds work limit";
pub const STDIO_CURSOR_ERROR: &str =
    "Invalid or stale catalog cursor; restart tools/list without a cursor";
pub const STDIO_VIEW_ERROR: &str = "service view is unavailable";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum StdioFormat {
    #[serde(rename = "stdio-v1")]
    V1,
}

/// The service is explicitly null on aggregate replies. The consumer checks
/// the selected view and operation before using any returned metadata.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StdioReply<T> {
    pub format: StdioFormat,
    #[serde(deserialize_with = "Option::deserialize")]
    pub service: Option<String>,
    pub result: StdioResult<T>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(
    tag = "op",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum StdioResult<T> {
    List {
        tools: Vec<T>,
        #[serde(skip_serializing_if = "Option::is_none")]
        next_cursor: Option<String>,
    },
    Resolve {
        name: String,
        target: StdioTarget,
    },
    Describe {
        target_service: String,
        action: String,
        detail: Value,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum StdioTarget {
    Action(Box<StdioAction>),
    Helper(String),
    Unavailable,
}

/// Only the fields needed by the local invocation adapter. In particular the
/// sensitivity lists are required even if empty. Missing one must fail before
/// opening files, consulting the environment or making a provider request.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StdioAction {
    pub service: String,
    pub action: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub scoped_mcp_name: Option<String>,
    pub io: ActionIo,
    pub sensitive_input_pointers: Vec<String>,
    pub sensitive_output_pointers: Vec<String>,
    pub output_content_formats: Vec<OutputContentFormat>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub native_output_content_format: Option<OutputContentFormat>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub default_output_content_format: Option<OutputContentFormat>,
    pub body_fields: Vec<BodyField>,
}

impl StdioAction {
    pub fn new(service: &str, spec: &ApiActionSpec) -> Self {
        Self {
            service: service.to_owned(),
            action: spec.action.clone(),
            scoped_mcp_name: spec.scoped_mcp_name.clone(),
            io: spec.io.clone(),
            sensitive_input_pointers: spec.sensitive_input_pointers.clone(),
            sensitive_output_pointers: spec.sensitive_output_pointers.clone(),
            output_content_formats: spec.output_content_formats.clone(),
            native_output_content_format: spec.native_output_content_format,
            default_output_content_format: spec.default_output_content_format,
            body_fields: spec.body_fields.clone(),
        }
    }

    pub fn validate(&self, view: &McpView, name: &str) -> Result<(), ProjectionError> {
        let named = match view {
            McpView::Aggregate => {
                name.len() <= MAX_AGGREGATE_TOOL_NAME_BYTES
                    && !is_helper(name)
                    && tool_name(&self.service, &self.action) == name
            }
            McpView::Service(selected) => {
                selected == &self.service
                    && self.scoped_mcp_name.as_deref() == Some(name)
                    && scoped_name_issue(Some(name)).is_none()
            }
        };
        if !named || !is_service_name(&self.service) || !is_action_name(&self.action) {
            return Err(ProjectionError("invalid resolved tool identity"));
        }
        let valid_io = match &self.io {
            ActionIo::Json => true,
            ActionIo::RawDownload {
                metadata_header,
                metadata_encoding: HeaderEncoding::Base64Json,
            } => {
                metadata_header == RESULT_METADATA_HEADER && self.output_content_formats.is_empty()
            }
            ActionIo::MultipartUpload { plan } => {
                !plan.role.is_empty()
                    && !plan.field_name_prefix.is_empty()
                    && pointer(&plan.metadata_pointer)
                    && plan.max_files.is_none_or(|max| max >= plan.min_files)
            }
            _ => false,
        };
        if !valid_io
            || !self
                .sensitive_input_pointers
                .iter()
                .all(|p| (p == "/inputs" || p.starts_with("/inputs/")) && pointer(p))
            || !self
                .sensitive_output_pointers
                .iter()
                .all(|p| (p == "/result" || p.starts_with("/result/")) && pointer(p))
        {
            return Err(ProjectionError("invalid resolved tool metadata"));
        }
        validate_presentation(
            &self.output_content_formats,
            self.native_output_content_format,
            self.default_output_content_format,
            &self.body_fields,
        )
    }

    pub fn supports_json_file_output(&self) -> bool {
        matches!(self.io, ActionIo::Json | ActionIo::MultipartUpload { .. })
    }

    pub fn check_declared_arguments(
        &self,
        arguments: &Map<String, Value>,
    ) -> Result<(), ArgumentError> {
        let names = [
            Some("inputs"),
            Some("requestFile"),
            Some("outputPath"),
            matches!(self.io, ActionIo::MultipartUpload { .. }).then_some("files"),
            (!self.sensitive_input_pointers.is_empty()).then_some("secretSources"),
            (!self.output_content_formats.is_empty()).then_some("outputContentFormat"),
        ];
        check_argument_keys(arguments, names.into_iter().flatten())
    }
}

fn pointer(value: &str) -> bool {
    value.starts_with('/')
        && value
            .split('~')
            .skip(1)
            .all(|part| part.starts_with(['0', '1']))
}

/// Preserve service discovery's denial envelope for a hidden service.
#[derive(Debug)]
pub enum StdioError {
    HiddenService(String),
    Projection(ProjectionError),
}

impl From<ProjectionError> for StdioError {
    fn from(error: ProjectionError) -> Self {
        Self::Projection(error)
    }
}

/// A validated caller request. The target of Describe need not be the view:
/// aggregate names are checked against all services visible to the caller.
#[derive(Debug)]
pub struct StdioRequest {
    pub view: McpView,
    pub schemas: OutputSchemas,
    pub preference: Option<OutputContentFormat>,
    pub operation: StdioOperation,
}

#[derive(Debug)]
pub enum StdioOperation {
    List { cursor: Option<String> },
    Resolve { name: String },
    Describe { service: String, action: String },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stdio_resolve_requires_local_identity_sensitivity_and_declared_arguments() {
        let catalog = super::super::tests::catalog();
        let mut actions = catalog.services[0].actions.clone();
        actions.push(super::super::tests::content_action());
        for mut spec in actions {
            if let ActionIo::RawDownload {
                metadata_header, ..
            } = &mut spec.io
            {
                *metadata_header = RESULT_METADATA_HEADER.into();
            }
            let action = StdioAction::new("gitlab", &spec);
            let name = tool_name("gitlab", &spec.action);
            action.validate(&McpView::Aggregate, &name).unwrap();
            assert!(action.validate(&McpView::Aggregate, "other").is_err());
            assert!(
                action
                    .validate(&McpView::Service("another".into()), &spec.action)
                    .is_err()
            );
            let definition = input_schema(&spec, ProjectionMode::Stdio);
            let declared = definition["properties"].as_object().unwrap();
            action.check_declared_arguments(declared).unwrap();
            for arg in [
                "inputs",
                "outputPath",
                "requestFile",
                "files",
                "secretSources",
                "outputContentFormat",
                "url",
            ] {
                let params = Map::from_iter([(arg.to_owned(), Value::Null)]);
                assert_eq!(
                    action.check_declared_arguments(&params).is_ok(),
                    declared.contains_key(arg),
                    "{arg}"
                );
            }
            for field in [
                "sensitiveInputPointers",
                "sensitiveOutputPointers",
                "bodyFields",
                "io",
            ] {
                let mut wire = serde_json::to_value(&action).unwrap();
                wire.as_object_mut().unwrap().remove(field);
                assert!(serde_json::from_value::<StdioAction>(wire).is_err());
            }
        }
    }
}

//! Pure MCP tool projections and discovery shapes shared by HTTP and local stdio adapters.
//! No transport, credentials, filesystem access, or policy decisions belong here.
use crate::{ApiActionSpec, ApiCatalog};
use agent_access_provider::ActionIo;
use agent_access_provider::presentation::{OutputContentFormat, validate_body_fields};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
mod access;
mod prepared;
mod registry;
pub mod stdio;
pub use access::{deserialize_personal_credential, validate_caller_access};
pub use prepared::*;
pub use registry::*;
pub use stdio::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectionMode {
    Stdio,
    Http,
}

/// Whether one connection's MCP projection advertises output-schema
/// metadata: each tool's `outputSchema`, and the action-detail
/// `mcpTool.outputSchema` and `resultSchemas`. It is a projection dimension
/// beside [`ProjectionMode`] and [`McpView`]; every caller states it.
/// [`OutputSchemas::Off`] composes no schema at all. Neither value changes
/// tool names, inputs, dispatch, invocation results, the caller catalog's
/// `resultSchemas` or OpenAPI responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputSchemas {
    /// MCP output-schema metadata is omitted.
    Off,
    /// Tools and action details advertise the composed output schemas.
    On,
}

impl OutputSchemas {
    /// The built-in selection when neither an explicit override nor a TOML default is set.
    pub const CONNECTION_DEFAULT: Self = Self::Off;

    /// The exact `on`/`off` spelling of the HTTP `outputSchemas` query
    /// parameter and the stdio `--output-schemas` option.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "on" => Some(Self::On),
            "off" => Some(Self::Off),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::On => "on",
            Self::Off => "off",
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct ProjectionError(pub &'static str);

/// Rejected MCP tool arguments. Messages never include argument values.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct ArgumentError(String);

impl From<ProjectionError> for ArgumentError {
    fn from(error: ProjectionError) -> Self {
        Self(error.0.to_owned())
    }
}

/// At most this many rejected argument names appear in one error.
const NAMED_ARGUMENT_LIMIT: usize = 3;

/// Rejects top-level arguments that `schema` does not declare in `properties`.
/// The error names rejected keys only when they are plain identifiers, lists
/// the declared argument names in sorted order, and never echoes values.
pub fn check_declared_arguments(
    arguments: &Map<String, Value>,
    schema: &Value,
) -> Result<(), ArgumentError> {
    check_argument_keys(
        arguments,
        schema
            .get("properties")
            .and_then(Value::as_object)
            .into_iter()
            .flat_map(|properties| properties.keys().map(String::as_str)),
    )
}

fn check_argument_keys<'a>(
    arguments: &Map<String, Value>,
    declared: impl Iterator<Item = &'a str> + Clone,
) -> Result<(), ArgumentError> {
    let rejected: Vec<&str> = arguments
        .keys()
        .map(String::as_str)
        .filter(|key| !declared.clone().any(|name| name == *key))
        .collect();
    if rejected.is_empty() {
        return Ok(());
    }
    let named: Vec<String> = rejected
        .iter()
        .filter(|key| is_plain_identifier(key))
        .take(NAMED_ARGUMENT_LIMIT)
        .map(|key| format!("`{key}`"))
        .collect();
    let mut message = String::from(if rejected.len() == 1 {
        "unsupported argument"
    } else {
        "unsupported arguments"
    });
    if !named.is_empty() {
        message.push(' ');
        message.push_str(&named.join(", "));
        if named.len() < rejected.len() {
            message.push_str(" and others");
        }
    }
    let mut accepted = declared.collect::<Vec<_>>();
    accepted.sort_unstable();
    if accepted.is_empty() {
        message.push_str("; this tool accepts no arguments");
    } else {
        message.push_str("; this tool accepts: ");
        message.push_str(&accepted.join(", "));
    }
    Err(ArgumentError(message))
}

/// `^[A-Za-z][A-Za-z0-9_]{0,63}$`: safe to echo in an error message.
fn is_plain_identifier(key: &str) -> bool {
    let mut chars = key.chars();
    key.len() <= 64
        && chars
            .next()
            .is_some_and(|first| first.is_ascii_alphabetic())
        && chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
}

/// Whether `mode` can serve the action: HTTP serves JSON I/O only, and stdio
/// also stages multipart uploads and raw downloads locally. An I/O kind this
/// build does not know is never served.
pub fn action_eligible(action: &ApiActionSpec, mode: ProjectionMode) -> bool {
    match action.io {
        ActionIo::Json => true,
        ActionIo::MultipartUpload { .. } | ActionIo::RawDownload { .. } => {
            mode == ProjectionMode::Stdio
        }
        _ => false,
    }
}

fn json_pointer_unescape(value: &str) -> String {
    value.replace("~1", "/").replace("~0", "~")
}

/// Applies a connection preference to an owned catalog projection. A missing
/// preference retains each canonical service-resolved default.
pub fn apply_output_content_preference(
    catalog: &mut ApiCatalog,
    preference: Option<OutputContentFormat>,
) {
    for service in &mut catalog.services {
        for action in &mut service.actions {
            apply_action_output_content_preference(action, preference);
        }
    }
}

/// Resolves a connection preference using the action's published capabilities,
/// without changing those capabilities or its native format.
pub fn apply_action_output_content_preference(
    action: &mut ApiActionSpec,
    preference: Option<OutputContentFormat>,
) {
    let Some(preference) = preference else {
        return;
    };
    if !action.output_content_formats.is_empty() {
        action.default_output_content_format = preferred_format(
            &action.output_content_formats,
            action.native_output_content_format,
            preference,
        );
    }
}

fn preferred_format(
    formats: &[OutputContentFormat],
    native: Option<OutputContentFormat>,
    preference: OutputContentFormat,
) -> Option<OutputContentFormat> {
    if formats.contains(&preference) {
        Some(preference)
    } else {
        native
    }
}

/// Adds the selected-content metadata from this catalog projection to an
/// action-detail object. The catalog supplies the effective connection default.
pub fn merge_action_content_detail(detail: &mut Value, action: &ApiActionSpec) {
    let Some(detail) = detail.as_object_mut() else {
        return;
    };
    for key in [
        "outputContentFormats",
        "nativeOutputContentFormat",
        "defaultOutputContentFormat",
        "bodyFields",
    ] {
        detail.remove(key);
    }
    if !action.output_content_formats.is_empty() {
        detail.insert(
            "outputContentFormats".into(),
            json!(action.output_content_formats),
        );
        detail.insert(
            "nativeOutputContentFormat".into(),
            json!(action.native_output_content_format),
        );
        detail.insert(
            "defaultOutputContentFormat".into(),
            json!(action.default_output_content_format),
        );
        detail.insert("bodyFields".into(), json!(action.body_fields));
    }
}

fn presentation_property(
    formats: &[OutputContentFormat],
    default: Option<OutputContentFormat>,
) -> Option<Value> {
    if formats.is_empty() {
        return None;
    }
    let default = default.map(|format| format.as_str()).unwrap_or("markdown");
    Some(json!({
        "type":"string",
        "enum":formats,
        "description": format!("Exact format for every returned rich body; unsupported selections fail before execution. Omit to use this connection's preference (currently resolves to {default}).")
    }))
}

fn helper_description<'a>(name: &str, local: &'a str, mode: ProjectionMode) -> &'a str {
    if mode == ProjectionMode::Stdio {
        return local;
    }
    match name {
        "services_list" => {
            "List visible services, canonical IDs and actions, access surfaces, and local credential availability. Unavailable services retain status details with empty action lists. This endpoint executes listed JSON actions; local stdio MCP supports file actions. Resource grants still constrain each action."
        }
        "actions_describe" => {
            "Describe one caller-visible action: usage documentation, input schema and execution requirements. Executable JSON actions include mcpTool with this connection's wire name and full arguments; naming conflicts and overlong names report mcpToolUnavailable. File actions are described here and execute through local stdio MCP. Use your client's exposed names for calls."
        }
        _ => local,
    }
}

pub fn project_catalog(
    catalog: &ApiCatalog,
    mode: ProjectionMode,
    output_schemas: OutputSchemas,
) -> Result<Vec<Value>, ProjectionError> {
    project_catalog_bounded(catalog, mode, output_schemas, STDIO_MAX_CATALOG_BYTES)
}

/// Bound the complete definition projection, including tools not in the first page.
pub fn project_catalog_bounded(
    catalog: &ApiCatalog,
    mode: ProjectionMode,
    output_schemas: OutputSchemas,
    max_bytes: usize,
) -> Result<Vec<Value>, ProjectionError> {
    ToolRegistry::build(
        catalog,
        &McpView::Aggregate,
        mode,
        output_schemas,
        max_bytes,
    )
    .map(|registry| registry.definitions())
}

pub fn validate_catalog_action(
    service: &str,
    action: &ApiActionSpec,
) -> Result<(), ProjectionError> {
    if !agent_access_provider::is_service_name(service)
        || !agent_access_provider::is_action_name(&action.action)
    {
        return Err(ProjectionError(
            "runtime catalog contains an invalid action identifier",
        ));
    }
    validate_presentation(
        &action.output_content_formats,
        action.native_output_content_format,
        action.default_output_content_format,
        &action.body_fields,
    )
}

fn validate_presentation(
    formats: &[OutputContentFormat],
    native: Option<OutputContentFormat>,
    default: Option<OutputContentFormat>,
    fields: &[agent_access_provider::presentation::BodyField],
) -> Result<(), ProjectionError> {
    let known = |format: &OutputContentFormat| {
        matches!(
            format,
            OutputContentFormat::Markdown
                | OutputContentFormat::Text
                | OutputContentFormat::Adf
                | OutputContentFormat::Storage
        )
    };
    let valid_format = |format: Option<OutputContentFormat>| {
        format.is_some_and(|format| formats.contains(&format))
    };
    let valid = if formats.is_empty() {
        native.is_none() && default.is_none() && fields.is_empty()
    } else {
        formats.len() <= 4
            && formats.iter().all(known)
            && formats
                .iter()
                .enumerate()
                .all(|(index, format)| !formats[..index].contains(format))
            && valid_format(native)
            && valid_format(default)
            && !fields.is_empty()
            && validate_body_fields(fields).is_ok()
    };
    if !valid {
        return Err(ProjectionError(
            "runtime catalog contains invalid output content metadata",
        ));
    }
    Ok(())
}

pub fn tool_name(service: &str, action: &str) -> String {
    format!("{service}_{action}")
        .chars()
        .map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '_' })
        .collect()
}

// Both output paths use this shape. HTTP publication can retain the relocated
// inputs independently of the preference-dependent presentation property.
fn http_input<'a, T: Serialize + ?Sized>(
    inputs: &'a T,
    output_content_format: Option<&'a T>,
) -> impl Serialize + 'a {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Properties<'a, T: ?Sized> {
        inputs: &'a T,
        #[serde(skip_serializing_if = "Option::is_none")]
        output_content_format: Option<&'a T>,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Schema<'a, T: ?Sized> {
        additional_properties: bool,
        properties: Properties<'a, T>,
        required: [&'static str; 1],
        r#type: &'static str,
    }
    Schema {
        additional_properties: false,
        properties: Properties {
            inputs,
            output_content_format,
        },
        required: ["inputs"],
        r#type: "object",
    }
}

pub fn input_schema(action: &ApiActionSpec, mode: ProjectionMode) -> Value {
    if mode == ProjectionMode::Http {
        let mut inputs = action.input_schema.clone();
        crate::api::relocate_local_schema_refs(&mut inputs, "#/properties/inputs");
        let preference = presentation_property(
            &action.output_content_formats,
            action.default_output_content_format,
        );
        let mut schema = serde_json::to_value(http_input(&Value::Null, preference.as_ref()))
            .expect("HTTP MCP input serializes");
        schema["properties"]["inputs"] = inputs;
        return schema;
    }
    let mut inputs = action.input_schema.clone();
    // Metadata is produced from local file snapshots, never supplied by the agent.
    if let ActionIo::MultipartUpload { plan } = &action.io {
        remove_generated_input(&mut inputs, &plan.metadata_pointer);
    }
    for pointer in &action.sensitive_input_pointers {
        if let Some(pointer) = pointer.strip_prefix("/inputs") {
            omit_required_pointer(&mut inputs, pointer);
        }
    }
    crate::api::relocate_local_schema_refs(&mut inputs, "#/properties/inputs");
    describe_local_inputs(&mut inputs);
    let mut properties = json!({
        "inputs": null,
        "requestFile": {"type":"string", "description":"Absolute local path to a JSON object containing action inputs (not an invoke envelope); use instead of inputs. Maximum 16 MiB."}
    });
    properties["inputs"] = inputs;
    if !action.sensitive_input_pointers.is_empty() {
        properties["secretSources"] = json!({"type":"array","description":"Inject catalog-declared sensitive fields from local environment variables or files; pointers address /inputs/... . stdin is unavailable.", "items": {
            "type":"object","additionalProperties":false,"required":["pointer","source"],"properties":{
                "pointer":{"type":"string","description":format!("Declared sensitive pointers (descendants also accepted): {}", action.sensitive_input_pointers.join(", "))},
                "source":{"oneOf":[
                    {"type":"object","additionalProperties":false,"required":["type","name"],"properties":{"type":{"const":"env"},"name":{"type":"string"}}},
                    {"type":"object","additionalProperties":false,"required":["type","path"],"properties":{"type":{"const":"file"},"path":{"type":"string","description":"Absolute local file path; maximum 1 MiB."}}}
                ]}
            }
        }});
    }
    let mut required = Vec::new();
    match &action.io {
        ActionIo::MultipartUpload { plan } => {
            let mut file_properties = json!({"role":{"const":plan.role},"path":{"type":"string","description":"Absolute local regular-file path."},"filename":{"type":"string"}});
            if plan.caller_content_type_allowed {
                file_properties["contentType"] = json!({"type":"string"});
            }
            properties["files"] = json!({"type":"array","minItems":plan.min_files,"description":"Upload files; combined maximum 512 MiB. File metadata is generated locally.","items":{"type":"object","additionalProperties":false,"required":["role","path"],"properties":file_properties}});
            if let Some(maximum) = plan.max_files {
                properties["files"]["maxItems"] = json!(maximum);
            }
            required.push("files");
        }
        ActionIo::RawDownload { .. } => {
            properties["outputPath"] = json!({"type":"string","description":"Absolute local destination path. Verified downloads atomically replace the destination. The Broker's configured download cap applies."});
            required.push("outputPath");
        }
        ActionIo::Json => {}
        // Never eligible for projection: see `action_eligible`.
        _ => {}
    }
    if action.supports_json_file_output() {
        properties["outputPath"] = json_output_path_schema();
    }
    if let Some(property) = presentation_property(
        &action.output_content_formats,
        action.default_output_content_format,
    ) {
        properties["outputContentFormat"] = property;
    }
    // Keep the top level a plain object: clients that render input schemas as
    // type declarations replace one with a top-level oneOf/anyOf/allOf by an
    // untyped map, hiding every argument. `not` forbids sending both inputs
    // and requestFile; the adapter requires exactly one at call time.
    let mut schema = json!({"type":"object","additionalProperties":false,"properties":null,"required":required,
        "not":{"required":["inputs","requestFile"]}});
    schema["properties"] = properties;
    schema
}

/// State the stdio `inputs`/`requestFile` choice where clients display it,
/// keeping any description the action's input schema already has.
fn describe_local_inputs(inputs: &mut Value) {
    const RULE: &str = "Required unless requestFile is given.";
    let Some(schema) = inputs.as_object_mut() else {
        return;
    };
    let description = match schema
        .get("description")
        .and_then(Value::as_str)
        .map(|existing| existing.trim_end().trim_end_matches('.'))
    {
        Some(existing) if !existing.is_empty() => format!("{existing}. {RULE}"),
        _ => format!("Action inputs. {RULE}"),
    };
    schema.insert("description".into(), json!(description));
}

fn remove_generated_input(schema: &mut Value, pointer: &str) {
    omit_required_pointer(schema, pointer);
    let parts: Vec<_> = pointer
        .trim_start_matches('/')
        .split('/')
        .map(json_pointer_unescape)
        .collect();
    let Some((property, parents)) = parts.split_last() else {
        return;
    };
    let mut current = schema;
    for parent in parents {
        let Some(child) = current
            .get_mut("properties")
            .and_then(|properties| properties.get_mut(parent))
        else {
            return;
        };
        current = child;
    }
    if let Some(properties) = current.get_mut("properties").and_then(Value::as_object_mut) {
        properties.remove(property);
    }
}

fn omit_required_pointer(schema: &mut Value, pointer: &str) {
    let parts: Vec<_> = pointer
        .trim_start_matches('/')
        .split('/')
        .map(json_pointer_unescape)
        .collect();
    omit_required_path(schema, &parts);
}

fn omit_required_path(schema: &mut Value, parts: &[String]) {
    let Some((part, remaining)) = parts.split_first() else {
        return;
    };
    // A secret supplied outside inputs may satisfy a positive requirement in
    // any conjunction/disjunction. Preserve negative and conditional schemas:
    // blindly removing requirements beneath `not`, `if`, or `oneOf` changes
    // their meaning (and can make formerly exclusive branches overlap).
    // The broker validates the complete request after local secret injection.
    for keyword in ["allOf", "anyOf"] {
        if let Some(branches) = schema.get_mut(keyword).and_then(Value::as_array_mut) {
            for branch in branches {
                omit_required_path(branch, parts);
            }
        }
    }
    if remaining.is_empty() {
        if let Some(required) = schema.get_mut("required").and_then(Value::as_array_mut) {
            required.retain(|value| value.as_str() != Some(part));
        }
    } else if let Some(child) = schema
        .get_mut("properties")
        .and_then(|properties| properties.get_mut(part))
    {
        omit_required_path(child, remaining);
    }
}

const NAMES: [&str; 6] = [
    "services_list",
    "resource_access_describe",
    "actions_list",
    "actions_describe",
    "services_describe",
    "broker_whoami",
];

pub fn is_helper(name: &str) -> bool {
    NAMES.contains(&name)
}

fn json_output_path_schema() -> Value {
    json!({"type":"string","minLength":1,"description":"Absolute local path for the complete successful JSON response. Atomically replaces the file and returns a compact receipt. Read limits and pagination still apply."})
}

/// The discovery helpers on the `mode` transport, with their output
/// schemas only when `output_schemas` advertises them.
pub fn helper_definitions(mode: ProjectionMode, output_schemas: OutputSchemas) -> Vec<Value> {
    let mut definitions = helper_contracts(mode);
    if output_schemas == OutputSchemas::On {
        for definition in &mut definitions {
            let helper = HelperKind::from_name(definition["name"].as_str().expect("static name"))
                .expect("static helper kind");
            definition["outputSchema"] = crate::output_schema::helper_output_schema(helper, mode);
        }
    }
    definitions
}

/// Helper names, descriptions, input schemas and annotations: everything but
/// the output schema, which argument validation never needs.
fn helper_contracts(mode: ProjectionMode) -> Vec<Value> {
    let string =
        |description: &str| json!({"type":"string","minLength":1,"description":description});
    let service = string("Canonical configured service ID from discovery.");
    let definitions = [
        (
            "services_list",
            "List visible services, canonical IDs and actions, access surfaces, and local credential availability. Unavailable services retain status details with empty action lists. Resource grants still constrain each action.",
            json!({"prefix":string("Filter canonical service IDs by this prefix.")}),
            json!([]),
        ),
        (
            "resource_access_describe",
            "Describe local single-target coverage, configured references and separately authorized live listings. Coverage uses exact, namespace or all selectors; restricted marks withheld targets and unscoped marks actions without resource scopes. References are not upstream inventory. Invocation still checks upstream access and all requested resources. Page only registeredResources.items with registeredResources.nextCursor and identical filters; coverage repeats on each page.",
            json!({"service":service,"action":string("Canonical action ID to describe exactly; omit to include all available actions."),"resourceType":string("Resource type ID to describe. Omit to include all types and unscoped actions."),"prefix":string("Filter registered reference values by this prefix. Coverage and live-listing hints remain complete for the action/type filters."),"limit":{"type":"integer","minimum":1,"maximum":100,"default":50,"description":"Maximum registered references per page. Does not bound the repeated coverage summary or fetch other pages."},"cursor":string("Use registeredResources.nextCursor with the same service, action, resourceType, prefix and limit. Restart without a cursor after discovery changes.")}),
            json!(["service"]),
        ),
        (
            "actions_list",
            "List canonical action IDs for one visible service. Optional resource and resourceType filters check local single-target policy and usable credentials. Invocation still checks upstream access and every requested resource.",
            json!({"service":service,"resource":string("Concrete value for the selected resource type, such as a project key or repository path. Broad grants can permit values without a registered reference; a Broker resource ID is not a target value."),"resourceType":string("Resource type ID. Required with resource when the service authorizes more than one type."),"prefix":string("Filter canonical action IDs by this prefix.")}),
            json!(["service"]),
        ),
        (
            "actions_describe",
            "Describe one caller-visible action: usage documentation, input schema and execution requirements. Executable actions include mcpTool with this connection's wire name and full arguments. Naming conflicts and overlong names report mcpToolUnavailable. Use the exact tool names exposed by your client for calls and canonical service/action IDs for discovery.",
            json!({"service":service,"action":string("Canonical action ID within the selected service, such as issue.view. Use the service/action IDs supplied by discovery; executable tool names may differ.")}),
            json!(["service", "action"]),
        ),
        (
            "services_describe",
            "Describe one visible service's capabilities, surface, resource types, action definitions and current limits when available. For smaller replies, request details for one action. Gateway services execute through their own interfaces.",
            json!({"service":service}),
            json!(["service"]),
        ),
        (
            "broker_whoami",
            "Show the current Broker identity, local personal credential availability, expiration dates and access reminders for this connection. Check status and incompleteSources before relying on counts. No upstream verification.",
            json!({}),
            json!([]),
        ),
    ];
    definitions.into_iter().map(|(name, description, mut properties, required)| {
        if mode == ProjectionMode::Stdio {
            properties["outputPath"] = json_output_path_schema();
        }
        json!({
            "name":name,"description":helper_description(name, description, mode),
            "inputSchema":{"type":"object","additionalProperties":false,"properties":properties,"required":required},
            "annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false}
        })
    }).collect()
}

pub fn helper_definitions_for_view(
    mode: ProjectionMode,
    view: &McpView,
    output_schemas: OutputSchemas,
) -> Vec<Value> {
    let mut definitions = helper_definitions(mode, output_schemas);
    if let McpView::Service(service) = view {
        for definition in &mut definitions {
            let description = definition["description"]
                .as_str()
                .expect("static helper description");
            definition["description"] = json!(format!(
                "{description} This connection is limited to service {service}; discovery action IDs remain canonical Broker IDs."
            ));
            if let Some(schema) = definition["inputSchema"]["properties"].get_mut("service") {
                schema["const"] = json!(service);
            }
        }
    }
    definitions
}

pub fn validate_helper_arguments_for_view(
    name: &str,
    arguments: &Map<String, Value>,
    mode: ProjectionMode,
    view: &McpView,
) -> Result<(), ArgumentError> {
    validate_helper_arguments(name, arguments, mode)?;
    validate_helper_view(arguments, view)
}

fn validate_helper_view(
    arguments: &Map<String, Value>,
    view: &McpView,
) -> Result<(), ArgumentError> {
    if view.service().is_some_and(|service| {
        arguments
            .get("service")
            .and_then(Value::as_str)
            .is_some_and(|requested| requested != service)
    }) {
        return Err(ProjectionError("service is outside this MCP view").into());
    }
    Ok(())
}

pub fn validate_helper_arguments(
    name: &str,
    arguments: &Map<String, Value>,
    mode: ProjectionMode,
) -> Result<(), ArgumentError> {
    let definition = helper_contracts(mode)
        .into_iter()
        .find(|tool| tool["name"] == name)
        .ok_or(ProjectionError("unknown discovery helper"))?;
    let schema = &definition["inputSchema"];
    check_declared_arguments(arguments, schema)?;
    validate_helper_values(
        arguments,
        schema["required"]
            .as_array()
            .expect("static required fields")
            .iter()
            .map(|key| key.as_str().expect("static field name")),
    )
}

fn validate_helper_values<'a>(
    arguments: &Map<String, Value>,
    required: impl Iterator<Item = &'a str>,
) -> Result<(), ArgumentError> {
    for key in required {
        if !arguments.contains_key(key) {
            return Err(
                ProjectionError("invalid tool arguments: required field is missing").into(),
            );
        }
    }
    for (key, value) in arguments {
        if key == "limit" {
            if !value
                .as_u64()
                .is_some_and(|value| (1..=100).contains(&value))
            {
                return Err(ProjectionError("limit must be between 1 and 100").into());
            }
        } else if !value.is_string() {
            return Err(ProjectionError("invalid tool arguments: expected a string").into());
        }
    }
    if arguments
        .get("service")
        .and_then(Value::as_str)
        .is_some_and(|value| !agent_access_provider::is_service_name(value))
    {
        return Err(ProjectionError("service name is invalid").into());
    }
    if arguments
        .get("action")
        .and_then(Value::as_str)
        .is_some_and(|value| !agent_access_provider::is_action_name(value))
    {
        return Err(ProjectionError("action name is invalid").into());
    }
    for (key, message) in [
        ("prefix", "prefix must not be empty"),
        ("resource", "resource must not be empty"),
        ("resourceType", "resourceType must not be empty"),
        ("cursor", "cursor must not be empty"),
        ("outputPath", "outputPath must not be empty"),
    ] {
        if arguments.get(key).and_then(Value::as_str) == Some("") {
            return Err(ProjectionError(message).into());
        }
    }
    Ok(())
}

/// A validated capability value retaining fields unknown to this client version.
#[derive(Debug)]
pub struct DiscoveryServiceValue {
    pub capabilities: agent_access_provider::ServiceCapabilities,
    pub raw: Value,
}

pub fn project_service_list(
    value: Value,
    prefix: Option<&str>,
    verbose: bool,
) -> Result<Value, ProjectionError> {
    let mut services = parse_discovery_services(value)?;
    services.retain(|service| service.capabilities.surface == "invoke");
    if let Some(prefix) = prefix {
        services.retain(|service| service.capabilities.service.starts_with(prefix));
    }
    services.sort_by(|left, right| left.capabilities.service.cmp(&right.capabilities.service));
    if verbose {
        return Ok(Value::Array(
            services.into_iter().map(|service| service.raw).collect(),
        ));
    }
    Ok(json!({"services":
        services
            .into_iter()
            .map(|service| {
                let mut names: Vec<_> = service.capabilities.actions.into_iter().map(|action| action.action).collect();
                names.sort();
                let mut summary = json!({
                    "service": service.capabilities.service,
                    "displayName": service.capabilities.display_name,
                    "surface": service.capabilities.surface,
                    "actions": names,
                    "availability": service.raw["availability"],
                });
                if let Some(credential) = service.raw.get("personalCredential") {
                    summary["personalCredential"] = credential.clone();
                }
                summary
            })
            .collect::<Vec<_>>()
    }))
}

fn parse_discovery_services(value: Value) -> Result<Vec<DiscoveryServiceValue>, ProjectionError> {
    let raw_services = value
        .as_array()
        .ok_or(ProjectionError("services response must be an array"))?
        .clone();
    let capabilities =
        serde_json::from_value::<Vec<agent_access_provider::ServiceCapabilities>>(value)
            .map_err(|_| ProjectionError("services response contains an invalid service"))?;
    capabilities
        .into_iter()
        .zip(raw_services)
        .map(|(capabilities, raw)| validate_discovery_service(capabilities, raw))
        .collect()
}

pub fn parse_discovery_service(value: Value) -> Result<DiscoveryServiceValue, ProjectionError> {
    let capabilities =
        serde_json::from_value::<agent_access_provider::ServiceCapabilities>(value.clone())
            .map_err(|_| ProjectionError("service response is invalid"))?;
    let service = validate_discovery_service(capabilities, value)?;
    if service.capabilities.surface != "invoke" {
        return Err(ProjectionError("service is not visible or does not exist"));
    }
    Ok(service)
}

fn validate_discovery_service(
    capabilities: agent_access_provider::ServiceCapabilities,
    raw: Value,
) -> Result<DiscoveryServiceValue, ProjectionError> {
    if !agent_access_provider::is_service_name(&capabilities.service) {
        return Err(ProjectionError(
            "service response contains an invalid service name",
        ));
    }
    if capabilities
        .actions
        .iter()
        .any(|action| !agent_access_provider::is_action_name(&action.action))
    {
        return Err(ProjectionError(
            "service response contains an invalid action name",
        ));
    }
    serde_json::from_value::<crate::ServiceAvailability>(raw["availability"].clone())
        .map_err(|_| ProjectionError("service response availability is invalid"))?;
    if let Some(value) = raw.get("personalCredential") {
        deserialize_personal_credential(value)
            .map_err(|_| ProjectionError("service response personal credential is invalid"))?;
    }
    Ok(DiscoveryServiceValue { capabilities, raw })
}

pub fn discovery_actions(
    service: DiscoveryServiceValue,
) -> Result<Vec<(agent_access_provider::ActionCapabilities, Value)>, ProjectionError> {
    let raw_actions = service
        .raw
        .get("actions")
        .and_then(Value::as_array)
        .ok_or(ProjectionError("service response actions must be an array"))?;
    if raw_actions.len() != service.capabilities.actions.len() {
        return Err(ProjectionError("service response actions are inconsistent"));
    }
    Ok(service
        .capabilities
        .actions
        .into_iter()
        .zip(raw_actions.iter().cloned())
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn action(name: &str, io: Value) -> ApiActionSpec {
        serde_json::from_value(json!({
            "action":name,"scopedMcpName":name,"description":"Read or change project data","readOnly":false,"requiredScopeTypes":["project"],"credentialModes":["service"],
            "inputSchema":{"type":"object","additionalProperties":false,"required":["project","secret"],"$defs":{"Secret":{"type":"string","minLength":1}},"properties":{"project":{"type":"string"},"secret":{"$ref":"#/$defs/Secret","writeOnly":true}}},
            "sensitiveInputPointers":["/inputs/secret"],"sensitiveOutputPointers":["/result/issuedToken"],
            "io":io,"responseKind":"response_envelope","exitPolicy":"invoke_decision"
        })).unwrap()
    }

    pub(super) fn catalog() -> ApiCatalog {
        let mut catalog = crate::empty_catalog(json!({}));
        catalog.services.push(crate::ApiServiceSpec {
            availability: None,
            scoped_mcp_ready: true,
            service:"gitlab".into(), display_name:"GitLab".into(), surface:"invoke".into(), scope_types:vec!["project".into()], resource_scopes:Default::default(),
            actions:vec![
                action("file.write", json!({"type":"json"})),
                action("project.download",json!({"type":"raw_download", "metadataHeader":"X-Metadata", "metadataEncoding":"base64_json"})),
                action("project.upload",json!({"type":"multipart_upload", "plan":{"role":"attachment","metadataPointer":"/attachments","fieldNamePrefix":"file","minFiles":1,"maxFiles":1,"locatorInputs":["project"],"metadataFields":[],"callerContentTypeAllowed":false}})),
            ],
        });
        catalog
    }

    pub(super) fn content_action() -> ApiActionSpec {
        let mut action = action("issue.view", json!({"type":"json"}));
        action.output_content_formats = vec![
            OutputContentFormat::Markdown,
            OutputContentFormat::Text,
            OutputContentFormat::Adf,
        ];
        action.native_output_content_format = Some(OutputContentFormat::Adf);
        action.default_output_content_format = Some(OutputContentFormat::Text);
        action.body_fields = vec![
            agent_access_provider::presentation::BodyField::new("/result", "description")
                .nullable(),
        ];
        action
    }

    #[test]
    fn connection_preference_changes_only_projection_defaults_and_detail_overlay() {
        let mut canonical = catalog();
        canonical.services[0].actions.insert(0, content_action());
        let original = canonical.clone();
        let mut projection = canonical.clone();
        apply_output_content_preference(&mut projection, None);
        assert_eq!(projection, canonical);
        apply_output_content_preference(&mut projection, Some(OutputContentFormat::Storage));
        assert_eq!(
            projection.services[0].actions[0].default_output_content_format,
            Some(OutputContentFormat::Adf)
        );
        assert_eq!(
            projection.services[0].actions[1].default_output_content_format,
            None
        );
        assert_eq!(canonical, original);
        apply_output_content_preference(&mut projection, Some(OutputContentFormat::Markdown));
        let action = &projection.services[0].actions[0];
        assert_eq!(
            action.default_output_content_format,
            Some(OutputContentFormat::Markdown)
        );
        assert_eq!(
            action.native_output_content_format,
            Some(OutputContentFormat::Adf)
        );
        assert_eq!(
            action.output_content_formats,
            canonical.services[0].actions[0].output_content_formats
        );
        let mut detail =
            json!({"action":"issue.view","defaultOutputContentFormat":"text","other":"retained"});
        merge_action_content_detail(&mut detail, action);
        assert_eq!(detail["defaultOutputContentFormat"], "markdown");
        assert_eq!(detail["other"], "retained");
        assert_eq!(detail["bodyFields"], json!(action.body_fields));
    }

    #[test]
    fn mcp_exposes_only_strict_output_selector_and_no_schema_default() {
        let action = content_action();
        for mode in [ProjectionMode::Http, ProjectionMode::Stdio] {
            let schema = input_schema(&action, mode);
            let props = &schema["properties"];
            assert_eq!(
                props["outputContentFormat"]["enum"],
                json!(["markdown", "text", "adf"])
            );
            assert!(props["outputContentFormat"].get("default").is_none());
            assert!(
                props["outputContentFormat"]["description"]
                    .as_str()
                    .unwrap()
                    .contains("text")
            );
            for absent in [
                "preferredOutputContentFormat",
                "readContentFormat",
                "responseFormat",
            ] {
                assert!(props.get(absent).is_none());
            }
            let validator = jsonschema::validator_for(&schema).unwrap();
            let mut request = json!({"inputs":{"project":"team/repo","secret":"value"}});
            assert!(validator.is_valid(&request));
            request["outputContentFormat"] = json!("adf");
            assert!(validator.is_valid(&request));
            for invalid in [Value::Null, json!("native"), json!("storage")] {
                request["outputContentFormat"] = invalid;
                assert!(!validator.is_valid(&request));
            }
        }
    }

    #[test]
    fn invalid_content_metadata_is_rejected_before_tool_publication() {
        let action = content_action();
        validate_catalog_action("example", &action).unwrap();
        let mut invalid = Vec::new();
        let mut a = action.clone();
        a.body_fields.clear();
        invalid.push(a);
        let mut a = action.clone();
        a.native_output_content_format = None;
        invalid.push(a);
        let mut a = action.clone();
        a.default_output_content_format = Some(OutputContentFormat::Storage);
        invalid.push(a);
        let mut a = action.clone();
        a.output_content_formats.push(OutputContentFormat::Adf);
        invalid.push(a);
        let mut a = action.clone();
        a.body_fields.push(a.body_fields[0].clone());
        invalid.push(a);
        let mut a = action.clone();
        a.output_content_formats.clear();
        invalid.push(a);
        for action in invalid {
            assert!(validate_catalog_action("example", &action).is_err());
        }
    }

    #[test]
    fn http_schema_preserves_required_sensitive_values_and_rejects_local_sources() {
        let action = action("file.write", json!({"type":"json"}));
        let schema = input_schema(&action, ProjectionMode::Http);
        let validator = jsonschema::validator_for(&schema).unwrap();
        assert!(
            validator.is_valid(&json!({"inputs":{"project":"team/repo","secret":"new secret"}}))
        );
        for invalid in [
            json!({"inputs":{"project":"team/repo"}}),
            json!({"inputs":{"project":"team/repo","secret":""}}),
            json!({"requestFile":"/tmp/input.json"}),
            json!({"inputs":{"project":"team/repo","secret":"value"}, "secretSources":[]}),
            json!({"inputs":{"project":"team/repo","secret":"value"}, "outputPath":"/tmp/output"}),
            json!({"inputs":{"project":"team/repo","secret":"value"}, "files":[]}),
            json!({"inputs":{"project":"team/repo","secret":"value"}, "responseFormat":"unsupported"}),
        ] {
            assert!(!validator.is_valid(&invalid), "accepted {invalid}");
        }
        assert_eq!(
            schema["properties"]["inputs"]["properties"]["secret"]["writeOnly"],
            true
        );
        let local = input_schema(&action, ProjectionMode::Stdio);
        let local_validator = jsonschema::validator_for(&local).unwrap();
        assert!(local_validator.is_valid(&json!({"requestFile":"/tmp/input.json"})));
        assert!(local_validator.is_valid(&json!({"inputs":{"project":"team/repo"},"secretSources":[{"pointer":"/inputs/secret","source":{"type":"env","name":"SECRET"}}]})));
    }

    #[test]
    fn http_catalog_filters_io_by_metadata_and_matches_action_details() {
        let mut catalog = catalog();
        let mut gateway = catalog.services[0].clone();
        gateway.service = "git".into();
        gateway.surface = "gateway".into();
        catalog.services.push(gateway);
        let http = project_catalog(&catalog, ProjectionMode::Http, OutputSchemas::On).unwrap();
        let local = project_catalog(&catalog, ProjectionMode::Stdio, OutputSchemas::On).unwrap();
        assert_eq!(http.len(), NAMES.len() + 1);
        assert_eq!(local.len(), NAMES.len() + 3);
        let http_registry = ToolRegistry::build(
            &catalog,
            &McpView::Aggregate,
            ProjectionMode::Http,
            OutputSchemas::On,
            STDIO_MAX_CATALOG_BYTES,
        )
        .unwrap();
        let local_registry = ToolRegistry::build(
            &catalog,
            &McpView::Aggregate,
            ProjectionMode::Stdio,
            OutputSchemas::On,
            STDIO_MAX_CATALOG_BYTES,
        )
        .unwrap();
        let action = &catalog.services[0].actions[0];
        let name = tool_name("gitlab", &action.action);
        let tool = http.iter().find(|value| value["name"] == name).unwrap();
        // A JSON action with "file" in its name is still callable remotely.
        assert_eq!(tool["_meta"]["agent-access/action"], "file.write");
        assert_eq!(
            tool["_meta"]["agent-access/sensitive-output-pointers"],
            json!(["/result/issuedToken"])
        );
        assert_eq!(
            http_registry
                .action_detail("gitlab", &action.action)
                .unwrap(),
            json!({"name":name,"inputSchema":tool["inputSchema"]})
        );
        for action in &catalog.services[0].actions[1..] {
            assert!(
                http_registry
                    .action_detail("gitlab", &action.action)
                    .is_none()
            );
            assert!(
                local_registry
                    .action_detail("gitlab", &action.action)
                    .is_some()
            );
        }
        catalog.services.push(catalog.services[0].clone());
        assert!(project_catalog(&catalog, ProjectionMode::Http, OutputSchemas::On).is_err());
    }

    #[test]
    fn helper_guidance_preserves_flat_contracts_and_scoped_ids() {
        fn strip_descriptions(value: &mut Value) {
            match value {
                Value::Object(object) => {
                    object.remove("description");
                    object.values_mut().for_each(strip_descriptions);
                }
                Value::Array(values) => values.iter_mut().for_each(strip_descriptions),
                _ => {}
            }
        }
        let string = json!({"type":"string","minLength":1});
        let expected = [
            ("services_list", json!({"prefix":string}), json!([])),
            (
                "resource_access_describe",
                json!({"service":string,"action":string,"resourceType":string,"prefix":string,"limit":{"type":"integer","minimum":1,"maximum":100,"default":50},"cursor":string}),
                json!(["service"]),
            ),
            (
                "actions_list",
                json!({"service":string,"resource":string,"resourceType":string,"prefix":string}),
                json!(["service"]),
            ),
            (
                "actions_describe",
                json!({"service":string,"action":string}),
                json!(["service", "action"]),
            ),
            (
                "services_describe",
                json!({"service":string}),
                json!(["service"]),
            ),
            ("broker_whoami", json!({}), json!([])),
        ];
        for mode in [ProjectionMode::Http, ProjectionMode::Stdio] {
            let definitions = helper_definitions(mode, OutputSchemas::On);
            assert_eq!(definitions.len(), expected.len());
            for (tool, (name, properties, required)) in definitions.iter().zip(&expected) {
                let mut expected_properties = properties.clone();
                if mode == ProjectionMode::Stdio {
                    expected_properties["outputPath"] = string.clone();
                }
                let mut schema = tool["inputSchema"].clone();
                strip_descriptions(&mut schema);
                assert_eq!(tool["name"], *name);
                assert_eq!(
                    schema,
                    json!({"type":"object","additionalProperties":false,"properties":expected_properties,"required":required})
                );
                let description = tool["description"].as_str().unwrap();
                for helper in NAMES {
                    assert!(!description.contains(helper), "{name}: {description}");
                }
                for property in tool["inputSchema"]["properties"]
                    .as_object()
                    .unwrap()
                    .values()
                {
                    assert!(
                        property["description"]
                            .as_str()
                            .is_some_and(|description| !description.is_empty())
                    );
                }
            }
            for service in ["synthetic-service".to_owned(), "s".repeat(63)] {
                assert!(agent_access_provider::is_service_name(&service));
                let scoped = helper_definitions_for_view(
                    mode,
                    &McpView::Service(service.clone()),
                    OutputSchemas::On,
                );
                for (original, selected) in definitions.iter().zip(&scoped) {
                    assert!(selected["description"].as_str().unwrap().ends_with(&format!("This connection is limited to service {service}; discovery action IDs remain canonical Broker IDs.")));
                    let mut expected = original.clone();
                    if let Some(property) = expected["inputSchema"]["properties"].get_mut("service")
                    {
                        property["const"] = json!(service);
                    }
                    let mut selected = selected.clone();
                    strip_descriptions(&mut expected);
                    strip_descriptions(&mut selected);
                    assert_eq!(selected, expected);
                }
                println!(
                    "helper bytes mode={mode:?} service_bytes={}: {}",
                    service.len(),
                    serde_json::to_vec(&scoped).unwrap().len()
                );
            }
            println!(
                "helper bytes mode={mode:?} aggregate: {}",
                serde_json::to_vec(&definitions).unwrap().len()
            );
        }
    }

    #[test]
    fn helper_contracts_are_shared_with_transport_specific_execution_guidance() {
        let http = helper_definitions(ProjectionMode::Http, OutputSchemas::On);
        let local = helper_definitions(ProjectionMode::Stdio, OutputSchemas::On);
        assert!(!is_helper("resources_list"));
        assert!(!http.iter().any(|helper| helper["name"] == "resources_list"));
        for (http, local) in http.iter().zip(&local) {
            assert_eq!(http["name"], local["name"]);
            let mut local_schema = local["inputSchema"].clone();
            assert!(
                local_schema["properties"]
                    .as_object_mut()
                    .unwrap()
                    .remove("outputPath")
                    .is_some()
            );
            assert_eq!(http["inputSchema"], local_schema);
            assert_eq!(
                http["annotations"],
                json!({"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false})
            );
            assert_eq!(local["annotations"], http["annotations"]);
            let name = http["name"].as_str().unwrap();
            assert!(is_helper(name));
            if matches!(name, "services_list" | "actions_describe") {
                assert!(http["description"].as_str().unwrap().contains("stdio MCP"));
            } else {
                assert_eq!(http["description"], local["description"]);
            }
        }
        for invalid in [
            json!({"service":"gitlab","limit":0}),
            json!({"service":"gitlab","limit":101}),
            json!({"service":"gitlab","limit":1.5}),
            json!({"service":"gitlab","cursor":""}),
            json!({"service":"gitlab","action":""}),
            json!({"service":"gitlab","unexpected":true}),
            json!({"service":""}),
            json!({}),
        ] {
            assert!(
                validate_helper_arguments(
                    "resource_access_describe",
                    invalid.as_object().unwrap(),
                    ProjectionMode::Http
                )
                .is_err()
            );
        }
        assert!(
            validate_helper_arguments(
                "resource_access_describe",
                json!({"service":"gitlab","action":"project.view","limit":100})
                    .as_object()
                    .unwrap(),
                ProjectionMode::Http
            )
            .is_ok()
        );
    }

    #[test]
    fn stdio_schema_is_a_plain_object_that_forbids_both_input_modes() {
        let mut action = action("file.write", json!({"type":"json"}));
        let schema = input_schema(&action, ProjectionMode::Stdio);
        // Clients rendering schemas as type declarations hide every argument
        // behind a top-level combinator, so none may appear.
        for keyword in ["oneOf", "anyOf", "allOf"] {
            assert!(schema.get(keyword).is_none(), "top-level {keyword}");
        }
        assert_eq!(schema["type"], "object");
        assert_eq!(schema["not"], json!({"required":["inputs","requestFile"]}));
        assert_eq!(schema["required"], json!([]));
        assert_eq!(
            schema["properties"]["inputs"]["description"],
            "Action inputs. Required unless requestFile is given."
        );
        let request_file = schema["properties"]["requestFile"]["description"]
            .as_str()
            .unwrap();
        assert!(
            request_file.contains("use instead of inputs"),
            "{request_file}"
        );
        assert!(request_file.contains("Maximum 16 MiB"), "{request_file}");
        let validator = jsonschema::validator_for(&schema).unwrap();
        assert!(validator.is_valid(&json!({"inputs":{"project":"team/repo"}})));
        assert!(validator.is_valid(&json!({"requestFile":"/tmp/input.json"})));
        assert!(
            !validator.is_valid(
                &json!({"inputs":{"project":"team/repo"},"requestFile":"/tmp/input.json"})
            )
        );
        assert!(
            !validator.is_valid(&json!({"inputs":{"secret":"value"}})),
            "inputs still follow the action schema"
        );
        // An action's own description is kept ahead of the rule.
        action.input_schema["description"] = json!("Write one file.");
        assert_eq!(
            input_schema(&action, ProjectionMode::Stdio)["properties"]["inputs"]["description"],
            "Write one file. Required unless requestFile is given."
        );
        let http = input_schema(&action, ProjectionMode::Http);
        assert_eq!(
            http["properties"]["inputs"]["description"],
            "Write one file."
        );
        assert_eq!(http["required"], json!(["inputs"]));
        assert!(http.get("not").is_none());
    }

    #[test]
    fn unsupported_arguments_are_named_only_as_identifiers_and_never_echo_values() {
        let schema = json!({"type":"object","properties":{
            "outputContentFormat":{},"inputs":{},"requestFile":{}
        }});
        let message = |arguments: Value| {
            check_declared_arguments(arguments.as_object().unwrap(), &schema)
                .unwrap_err()
                .to_string()
        };
        let accepts = "this tool accepts: inputs, outputContentFormat, requestFile";
        assert_eq!(
            message(json!({"readContentFormat":"markdown"})),
            format!("unsupported argument `readContentFormat`; {accepts}")
        );
        assert_eq!(
            message(json!({"issue":"ABC-123","project":"ABC"})),
            format!("unsupported arguments `issue`, `project`; {accepts}")
        );
        assert_eq!(
            message(json!({"alpha":1,"bravo":2,"charlie":3,"delta":4})),
            format!("unsupported arguments `alpha`, `bravo`, `charlie` and others; {accepts}")
        );
        let longest = "a".repeat(64);
        assert_eq!(
            message(json!({longest.clone():true})),
            format!("unsupported argument `{longest}`; {accepts}")
        );
        for key in [
            "a".repeat(65),
            "1st".into(),
            "_private".into(),
            "has-dash".into(),
            "has space".into(),
            "line\nbreak".into(),
            "`quoted`".into(),
            "caf\u{e9}".into(),
            String::new(),
        ] {
            assert_eq!(
                message(json!({key.clone():true})),
                format!("unsupported argument; {accepts}"),
                "{key:?}"
            );
        }
        assert_eq!(
            message(json!({"alpha":1,"not an identifier":2})),
            format!("unsupported arguments `alpha` and others; {accepts}")
        );
        let secret = "synthetic-secret-value";
        for arguments in [
            json!({"token":secret}),
            json!({"not an identifier":secret}),
            json!({"nested":{"token":secret}}),
        ] {
            let text = message(arguments);
            assert!(!text.contains(secret), "{text}");
        }
        assert!(
            check_declared_arguments(
                json!({"inputs":{},"outputContentFormat":"markdown"})
                    .as_object()
                    .unwrap(),
                &schema
            )
            .is_ok()
        );
        assert_eq!(
            check_declared_arguments(
                json!({"extra":1}).as_object().unwrap(),
                &json!({"type":"object"})
            )
            .unwrap_err()
            .to_string(),
            "unsupported argument `extra`; this tool accepts no arguments"
        );
        // Helpers share the rule on both transports.
        for (mode, accepted) in [
            (
                ProjectionMode::Http,
                "prefix, resource, resourceType, service",
            ),
            (
                ProjectionMode::Stdio,
                "outputPath, prefix, resource, resourceType, service",
            ),
        ] {
            assert_eq!(
                validate_helper_arguments(
                    "actions_list",
                    json!({"service":"gitlab","query":secret})
                        .as_object()
                        .unwrap(),
                    mode
                )
                .unwrap_err()
                .to_string(),
                format!("unsupported argument `query`; this tool accepts: {accepted}")
            );
        }
    }

    #[test]
    fn local_json_tools_and_discovery_offer_file_output_independent_of_read_only() {
        let mut action = action("project.view", json!({"type":"json"}));
        action.read_only = true;
        let request = json!({"inputs":{"project":"team/repo","secret":"value"},"outputPath":"/tmp/result.json"});
        let stdio = input_schema(&action, ProjectionMode::Stdio);
        assert!(
            jsonschema::validator_for(&stdio)
                .unwrap()
                .is_valid(&request)
        );
        assert!(
            !jsonschema::validator_for(&input_schema(&action, ProjectionMode::Http))
                .unwrap()
                .is_valid(&request)
        );
        action.read_only = false;
        assert!(
            jsonschema::validator_for(&input_schema(&action, ProjectionMode::Stdio))
                .unwrap()
                .is_valid(&request)
        );
        let helper = json!({"outputPath":"/tmp/services.json"});
        assert!(
            validate_helper_arguments(
                "services_list",
                helper.as_object().unwrap(),
                ProjectionMode::Stdio
            )
            .is_ok()
        );
        assert!(
            validate_helper_arguments(
                "services_list",
                helper.as_object().unwrap(),
                ProjectionMode::Http
            )
            .is_err()
        );
    }

    #[test]
    fn discovery_projection_preserves_raw_metadata_but_keeps_compact_results_small() {
        let service = json!({"service":"gitlab","displayName":"GitLab","surface":"invoke","credentialVerificationSupported":true,"scopeTypes":["project"],"availability":{"state":"available","requirements":[],"message":"Locally available"},"futureServiceField":42,"actions":[{
            "action":"file.write","readOnly":false,"description":"Write content","requiredScopeTypes":[],"credentialModes":[],"lookupRequired":false,"inputSchema":{"type":"object"},"futureField":"preserved"
        }]});
        assert_eq!(
            project_service_list(json!([service.clone()]), None, false).unwrap(),
            json!({"services":[{"service":"gitlab","displayName":"GitLab","surface":"invoke","actions":["file.write"],"availability":{"state":"available","requirements":[],"message":"Locally available"}}]})
        );
        assert_eq!(
            project_service_list(json!([service.clone()]), None, true).unwrap(),
            json!([service.clone()])
        );
        let parsed = parse_discovery_service(service).unwrap();
        assert_eq!(
            discovery_actions(parsed).unwrap()[0].1["futureField"],
            "preserved"
        );
    }

    #[test]
    fn discovery_projections_never_restore_gateway_metadata() {
        let gateway = json!({"service":"git","displayName":"Git","surface":"gateway","credentialVerificationSupported":true,"gatewayKind":"git_http","brokerHosts":["git.example.test"],"scopeTypes":[],"availability":{"state":"available","requirements":[],"message":"Locally available"},"actions":[]});
        for prefix in [None, Some("git")] {
            assert_eq!(
                project_service_list(json!([gateway.clone()]), prefix, false).unwrap(),
                json!({"services":[]})
            );
            assert_eq!(
                project_service_list(json!([gateway.clone()]), prefix, true).unwrap(),
                json!([])
            );
        }
        assert_eq!(
            parse_discovery_service(gateway).unwrap_err().to_string(),
            "service is not visible or does not exist"
        );
    }
}

use crate::ExecutionContext;
use agent_access_provider::presentation::{BodyField, OutputContentFormat};
use agent_access_provider::{
    ActionDescriptor, ActionIo, MultipartUploadSpec, RESULT_METADATA_HEADER, ServiceDescriptor,
    ServiceSurface, is_action_name, is_service_name,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
mod access_keys;
mod action_json;
pub use action_json::ActionJson;
mod document;
mod imports;
mod prepared;
pub use document::JsonDocument;
pub use prepared::*;
mod schema_refs;
pub(crate) use schema_refs::relocate_local_schema_refs;

pub const API_CATALOG_VERSION: &str = "agent-access.catalog.v3";
pub const SEND_SCHEMA_VERSION: &str = "agent-access.send.v2";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ApiCatalog {
    pub version: String,
    pub identity: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_context: Option<ExecutionContext>,
    /// Every resource type this broker understands, whether or not a visible
    /// service uses it.
    #[serde(default)]
    pub resource_types: Vec<agent_access_provider::ResourceTypeMetadata>,
    pub services: Vec<ApiServiceSpec>,
    pub routes: Vec<HttpRouteSpec>,
    pub send: SendCatalogSpec,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SendCatalogSpec {
    pub version: String,
    pub catalog_required: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ApiServiceSpec {
    /// Present for caller discovery; absent from the administrative catalog.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub availability: Option<crate::ServiceAvailability>,
    pub scoped_mcp_ready: bool,
    pub service: String,
    pub display_name: String,
    pub surface: String,
    pub scope_types: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub resource_scopes: BTreeMap<String, ApiResourceScopeSpec>,
    pub actions: Vec<ApiActionSpec>,
}

/// Resource scopes preserve the SDK's explicit scalar/containment discriminator.
/// The catalog exposes no service location-entry capability or instance origin.
pub type ApiResourceScopeSpec = agent_access_provider::ResourceScopeCapabilities;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ApiActionSpec {
    /// Required even when null. Missing metadata is a catalog contract error.
    #[serde(deserialize_with = "required_nullable_name")]
    pub scoped_mcp_name: Option<String>,
    pub action: String,
    /// Provider-declared read semantics; never inferred from the action name.
    pub read_only: bool,
    /// Resource type this explicitly declared live-listing action enumerates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listing_of: Option<agent_access_provider::ResourceType>,
    /// Direct companion reads required for optional action content.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub companion_read_actions: Vec<String>,
    pub description: String,
    /// Extended usage details, omitted from MCP tools/list definitions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub documentation: Option<Value>,
    pub required_scope_types: Vec<String>,
    pub credential_modes: Vec<String>,
    #[serde(default)]
    pub lookup_required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_resource_ownership: Option<agent_access_provider::UpstreamResourceOwnership>,
    pub input_schema: Value,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sensitive_input_pointers: Vec<String>,
    /// JSON pointers into sensitive values, including secret exports and opaque imported payloads.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sensitive_output_pointers: Vec<String>,
    pub io: ActionIo,
    pub response_kind: ResponseKind,
    pub exit_policy: ExitPolicy,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub output_content_formats: Vec<OutputContentFormat>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_output_content_format: Option<OutputContentFormat>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_output_content_format: Option<OutputContentFormat>,
    /// Exact locations and presence rules for the action's selected rich bodies.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub body_fields: Vec<BodyField>,
    /// The provider payload schemas the action declares, from which MCP
    /// output schemas and typed OpenAPI responses are composed; omitted when
    /// it declares none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_schemas: Option<ApiResultSchemas>,
}

/// An action's provider payload schemas: its success `result` and,
/// optionally, the `result` its provider errors carry before the shared
/// failure properties are merged in. Catalog copies share immutable JSON
/// storage with the provider descriptor; serialization retains plain schemas.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ApiResultSchemas {
    pub success: Arc<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<Arc<Value>>,
}

fn required_nullable_name<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer)
}

/// Whether this host serves `io`: JSON, multipart uploads and raw downloads.
/// An action with any other I/O kind is never published or admitted.
pub(crate) fn supported_action_io(io: &ActionIo) -> bool {
    matches!(
        io,
        ActionIo::Json | ActionIo::MultipartUpload { .. } | ActionIo::RawDownload { .. }
    )
}

impl ApiActionSpec {
    /// Whether this build serves the action's I/O kind; see
    /// [`supported_action_io`]. Clients refuse any other kind.
    pub fn supports_io(&self) -> bool {
        supported_action_io(&self.io)
    }

    /// JSON responses can be saved locally without changing execution permissions or bounds.
    pub fn supports_json_file_output(&self) -> bool {
        matches!(self.io, ActionIo::Json | ActionIo::MultipartUpload { .. })
    }

    /// Local destinations support JSON responses and dedicated raw downloads.
    pub fn supports_file_output(&self) -> bool {
        self.supports_json_file_output() || matches!(self.io, ActionIo::RawDownload { .. })
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ResponseKind {
    RawJson,
    ResponseEnvelope,
    ManagementEnvelope,
    AuthEnvelope,
    RawStream,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ExitPolicy {
    HttpStatus,
    InvokeDecision,
    ManagementOk,
    RawStream,
}

/// How a client must carry a route's JSON request body.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum RequestBodyKind {
    /// A client may parse and serialize the JSON value.
    #[default]
    Json,
    /// A client must send the original UTF-8 JSON bytes without parsing or
    /// reserialization. Generic JSON `send` cannot represent this contract.
    RawJson,
}

impl RequestBodyKind {
    fn is_json(&self) -> bool {
        matches!(self, Self::Json)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct HttpRouteSpec {
    pub method: String,
    pub route: String,
    pub operation: String,
    pub access: RouteAccess,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path_params: Vec<RouteParamSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub query_params: Vec<RouteParamSpec>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_body_schema: Option<Value>,
    /// Transport handling required for the request body, when one is allowed.
    #[serde(default, skip_serializing_if = "RequestBodyKind::is_json")]
    pub request_body_kind: RequestBodyKind,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sensitive_request_pointers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sensitive_response_pointers: Vec<String>,
    pub response_kind: ResponseKind,
    pub exit_policy: ExitPolicy,
    #[serde(default)]
    pub body_allowed: bool,
    /// Whether an HTTP request must include a body. Independent of its schema.
    pub body_required: bool,
    #[serde(default)]
    pub null_body_allowed: bool,
    /// A runtime feature the route needs. The caller-filtered catalog, and
    /// so the OpenAPI projection and send schema, omit the route when this
    /// broker's configuration does not provide the feature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_feature: Option<RouteFeature>,
    /// The route takes a signed-in browser session only: a bearer token,
    /// the person's own included, is refused. The caller-filtered catalog
    /// offers such a route to a browser session alone, and the OpenAPI
    /// projection names the session as its security.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub browser_session_only: bool,
    /// The typed `result` of a successful management envelope, when the
    /// route documents one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_schema: Option<Value>,
}

/// Runtime features a route can require (see
/// [`HttpRouteSpec::required_feature`]).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RouteFeature {
    /// Audit queries: management is enabled and `audit.type = "sqlite"`.
    AuditQuery,
    /// A person's own application routes require a registration or enabled unlisted sign-in.
    Applications,
    /// A person's own access key routes: an access key type is configured.
    AccessKeys,
    /// Administrator reads of the configured Microsoft directory.
    MicrosoftDirectory,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RouteParamSpec {
    pub name: String,
    #[serde(default)]
    pub required: bool,
    #[serde(default = "string_schema")]
    pub schema: Value,
}

fn string_schema() -> Value {
    json!({ "type": "string" })
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RouteAccess {
    Authenticated,
    AgentInvoke,
    UserManagement,
    BrowserManagement,
    UserTokenManagement,
    /// The signed-in person's own account routes, which self-service does
    /// not gate: a browser session or `user_manage` token.
    AccountManagement,
    PolicyRead,
    PolicyWrite,
    AdminRead,
    AdminWrite,
    Spec,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RenderAuthMode {
    Include,
    Omit,
}

pub fn empty_catalog(identity: Value) -> ApiCatalog {
    ApiCatalog {
        version: API_CATALOG_VERSION.to_string(),
        identity,
        execution_context: None,
        resource_types: Vec::new(),
        services: Vec::new(),
        routes: Vec::new(),
        send: SendCatalogSpec {
            version: SEND_SCHEMA_VERSION.to_string(),
            catalog_required: true,
        },
    }
}

/// Projects an invoke service descriptor into its runtime-catalog entry.
/// Gateway services are not invocable through the catalog.
pub fn api_service_spec(
    descriptor: &ServiceDescriptor,
    scoped_mcp_ready: bool,
) -> Option<ApiServiceSpec> {
    api_service_selection(descriptor, scoped_mcp_ready, descriptor.actions.iter())
}

/// Project only selected actions, applying the same service presentation
/// preference as a complete catalog. The caller supplies visible scopes.
pub(crate) fn api_service_selection<'a>(
    descriptor: &ServiceDescriptor,
    scoped_mcp_ready: bool,
    actions: impl Iterator<Item = &'a ActionDescriptor>,
) -> Option<ApiServiceSpec> {
    if !matches!(descriptor.surface, ServiceSurface::Invoke) {
        return None;
    }
    let actions = actions
        .filter_map(|action| {
            let mut spec = api_action_spec(&descriptor.service, action)?;
            crate::mcp::apply_action_output_content_preference(
                &mut spec,
                descriptor.preferred_output_content_format,
            );
            Some(spec)
        })
        .collect::<Vec<_>>();
    Some(ApiServiceSpec {
        availability: None,
        scoped_mcp_ready,
        service: descriptor.service.clone(),
        display_name: descriptor.display_name.clone(),
        surface: "invoke".to_string(),
        scope_types: descriptor.resource_scopes.keys().cloned().collect(),
        resource_scopes: descriptor.resource_scopes.clone(),
        actions,
    })
}

pub(crate) fn api_action_spec(service: &str, action: &ActionDescriptor) -> Option<ApiActionSpec> {
    if !is_service_name(service) || !is_action_name(&action.action) {
        return None;
    }
    let io = action.io.clone();
    let (response_kind, exit_policy) = match io {
        ActionIo::Json | ActionIo::MultipartUpload { .. } => {
            (ResponseKind::ResponseEnvelope, ExitPolicy::InvokeDecision)
        }
        ActionIo::RawDownload { .. } => (ResponseKind::RawStream, ExitPolicy::RawStream),
        // An I/O kind this host does not serve is never published.
        _ => return None,
    };
    let sensitive_input_pointers = sensitive_input_pointers_from_schema(&action.input_schema);
    let response_capabilities = agent_access_provider::presentation::response_capabilities(
        action.presentation.as_ref(),
        None,
    );
    let body_fields = action
        .presentation
        .as_ref()
        .map_or_else(Vec::new, |presentation| presentation.body_fields());
    Some(ApiActionSpec {
        scoped_mcp_name: action
            .raw_scoped_mcp_name()
            .filter(|name| crate::mcp::valid_scoped_name(name))
            .map(str::to_owned),
        action: action.action.clone(),
        read_only: action.read_only,
        listing_of: action.listing_of.clone(),
        companion_read_actions: action.companion_read_actions.clone(),
        description: action.description.clone(),
        documentation: action.documentation.clone(),
        required_scope_types: action.required_scope_types(),
        credential_modes: action.credential_modes.clone(),
        lookup_required: action.lookup.credential_required(),
        upstream_resource_ownership: action.upstream_resource_ownership,
        input_schema: action.input_schema.clone(),
        sensitive_input_pointers,
        sensitive_output_pointers: action.sensitive_output_pointers.clone(),
        io,
        response_kind,
        exit_policy,
        output_content_formats: response_capabilities
            .output_content_formats
            .unwrap_or_default()
            .to_vec(),
        native_output_content_format: response_capabilities.native_output_content_format,
        default_output_content_format: response_capabilities.default_output_content_format,
        body_fields,
        result_schemas: action
            .result_schemas
            .as_ref()
            .map(|schemas| ApiResultSchemas {
                success: schemas.shared_success(),
                error: schemas.shared_error(),
            }),
    })
}

fn sensitive_input_pointers_from_schema(input_schema: &Value) -> Vec<String> {
    let mut pointers = BTreeSet::new();
    collect_sensitive_schema_pointers(input_schema, "/inputs", &mut pointers);

    // Configured HTTP actions historically infer sensitive request headers from
    // their names. Keep that behavior in addition to explicit schema metadata.
    if let Some(headers) = input_schema
        .pointer("/properties/headers/properties")
        .and_then(Value::as_object)
    {
        pointers.extend(
            headers
                .keys()
                .filter(|header| sensitive_header_name(header))
                .map(|header| format!("/inputs/headers/{}", json_pointer_escape(header))),
        );
    }

    pointers.into_iter().collect()
}

fn collect_sensitive_schema_pointers(
    schema: &Value,
    pointer: &str,
    pointers: &mut BTreeSet<String>,
) -> bool {
    if schema
        .get("x-agent-access-sensitive")
        .and_then(Value::as_bool)
        == Some(true)
    {
        pointers.insert(pointer.to_string());
        return true;
    }

    let mut contains_sensitive = false;
    if let Some(properties) = schema.get("properties").and_then(Value::as_object) {
        for (name, property) in properties {
            let child_pointer = format!("{pointer}/{}", json_pointer_escape(name));
            contains_sensitive |=
                collect_sensitive_schema_pointers(property, &child_pointer, pointers);
        }
    }

    if let Some(items) = schema.get("items") {
        // A catalog pointer must address the request before its runtime array
        // indices are known. If an item contains sensitive material, mark the
        // whole array so secret-source authorization covers every descendant.
        let mut item_pointers = BTreeSet::new();
        if collect_sensitive_schema_pointers(items, pointer, &mut item_pointers) {
            pointers.insert(pointer.to_string());
            contains_sensitive = true;
        }
    }

    contains_sensitive
}

fn sensitive_header_name(header: &str) -> bool {
    let normalized = header.to_ascii_lowercase();
    normalized == "authorization"
        || normalized == "cookie"
        || normalized == "private-token"
        || normalized.contains("api-key")
        || normalized.contains("apikey")
        || normalized.contains("auth-token")
        || normalized.contains("token")
        || normalized.contains("key")
        || normalized.contains("private")
        || normalized.contains("password")
        || normalized.contains("passwd")
        || normalized.contains("pwd")
        || normalized.contains("credential")
        || normalized.contains("cred")
        || normalized.contains("bearer")
        || normalized.contains("session")
        || normalized.contains("auth")
        || normalized.contains("secret")
}

fn json_pointer_escape(value: &str) -> String {
    value.replace('~', "~0").replace('/', "~1")
}

pub fn openapi_from_catalog(
    catalog: &ApiCatalog,
    auth: RenderAuthMode,
    identity_headers: &[String],
    browser_cookie_name: &str,
) -> Value {
    let resource_type_ids = catalog
        .resource_types
        .iter()
        .map(|resource_type| resource_type.id.as_str().to_string())
        .collect::<Vec<_>>();
    let mut paths = serde_json::Map::new();
    for service in &catalog.services {
        for action in &service.actions {
            if let Some((path, operation)) = openapi_action(&service.service, action) {
                paths.insert(path, operation);
            }
        }
    }
    for route in &catalog.routes {
        let method = route.method.to_ascii_lowercase();
        let entry = paths
            .entry(route.route.clone())
            .or_insert_with(|| json!({}));
        if let Value::Object(object) = entry {
            object.insert(method, openapi_route(route, &resource_type_ids, auth));
        }
    }
    let mut document = openapi_root(
        &catalog.version,
        auth,
        identity_headers,
        browser_cookie_name,
        catalog.routes.iter().any(browser_route),
    );
    document["paths"] = Value::Object(paths);
    document
}

fn browser_route(route: &HttpRouteSpec) -> bool {
    route.access == RouteAccess::BrowserManagement || route.browser_session_only
}

fn openapi_action(service: &str, action: &ApiActionSpec) -> Option<(String, Value)> {
    let path = format!("/v1/invoke/{}/{}", service, action.action);
    let (media, schema_path) = match &action.io {
        ActionIo::MultipartUpload { .. } => (
            "multipart/form-data",
            "/schema/properties/request/contentSchema/properties/inputs",
        ),
        ActionIo::Json | ActionIo::RawDownload { .. } => {
            ("application/json", "/schema/properties/inputs")
        }
        // An I/O kind this host does not serve gets no operation.
        _ => return None,
    };
    let mut request_content = action_request_body_content(action);
    if let Some(inputs) = request_content
        .get_mut(media)
        .and_then(|content| content.pointer_mut(schema_path))
    {
        relocate_local_schema_refs(
            inputs,
            &format!(
                "#/paths/{}/post/requestBody/content/{}{schema_path}",
                json_pointer_escape(&path),
                json_pointer_escape(media)
            ),
        );
    }
    // An action with result schemas types the envelope's `result`.
    let typed_envelope = crate::output_schema::result_payload_schema(action)
        .map(crate::output_schema::envelope_schema);
    let mut responses = match &typed_envelope {
        Some(envelope) => json!({
            "200": {
                "description": "Broker response",
                "content": {"application/json": {"schema": envelope}}
            },
            "default": {
                "description": "Broker error envelope",
                "content": {"application/json": {"schema": envelope}}
            }
        }),
        None => json!({
            "200": {
                "description": "Broker response",
                "content": {
                    "application/json": {
                        "schema": envelope_schema(action.response_kind)
                    }
                }
            }
        }),
    };
    if matches!(action.io, ActionIo::RawDownload { .. }) {
        let metadata = match &typed_envelope {
            Some(envelope) => json!({
                "description": "Base64-encoded JSON ResponseEnvelope metadata; contentSchema describes the decoded envelope, whose result is the download metadata",
                "schema": {
                    "type": "string",
                    "contentEncoding": "base64",
                    "contentMediaType": "application/json",
                    "contentSchema": envelope
                }
            }),
            None => json!({
                "description": "Base64-encoded JSON ResponseEnvelope metadata",
                "schema": { "type": "string" }
            }),
        };
        let error_envelope = typed_envelope
            .clone()
            .unwrap_or_else(|| envelope_schema(ResponseKind::ResponseEnvelope));
        responses = json!({
            "200": {
                "description": "Raw download stream",
                "headers": {
                    RESULT_METADATA_HEADER: metadata,
                    "Content-Disposition": {
                        "description": "Download disposition without a filename parameter; filename metadata remains in the response envelope",
                        "schema": { "type": "string", "const": "attachment" }
                    },
                    "X-Content-Type-Options": {
                        "description": "Prevents browser media-type sniffing of the download",
                        "schema": { "type": "string", "const": "nosniff" }
                    }
                },
                "content": {
                    "application/octet-stream": {
                        "schema": { "type": "string", "format": "binary" }
                    }
                }
            },
            "4XX": {
                "description": "Broker error envelope",
                "content": {
                    "application/json": {
                        "schema": error_envelope
                    }
                }
            }
        });
    }
    let mut operation = json!({
        "post": {
            "operationId": format!("invoke.{}.{}", service, action.action),
            "x-agent-access-read-only": action.read_only,
            "x-agent-access-sensitive-output-pointers": action.sensitive_output_pointers,
            "requestBody": {
                "required": true,
                "content": request_content
            },
            "responses": responses
        }
    });
    if let Some(documentation) = &action.documentation {
        operation["post"]["x-agent-access-documentation"] = documentation.clone();
    }
    if let Some(resource_type) = &action.listing_of {
        operation["post"]["x-agent-access-listing-of"] = json!(resource_type);
    }
    if !action.companion_read_actions.is_empty() {
        operation["post"]["x-agent-access-companion-read-actions"] =
            json!(action.companion_read_actions);
    }
    operation["post"]["description"] = json!(action.description);
    Some((path, operation))
}

fn openapi_route(
    route: &HttpRouteSpec,
    resource_type_ids: &[String],
    auth: RenderAuthMode,
) -> Value {
    let mut operation = serde_json::Map::from_iter([
        ("operationId".to_string(), json!(route.operation)),
        ("parameters".to_string(), route_parameters(route)),
        (
            "responses".to_string(),
            json!({
                "200": {
                    "description": "Broker response",
                    "content": {
                        "application/json": {
                            "schema": route_response_schema(route, resource_type_ids)
                        }
                    }
                }
            }),
        ),
    ]);
    if let Some(errors) = identity_management_error_responses(&route.operation) {
        let responses = operation.get_mut("responses").expect("route responses");
        for (status, description) in errors {
            responses[status] = json!({"description":description,"content":{"application/json":{"schema":envelope_schema(ResponseKind::ManagementEnvelope)}}});
        }
    }
    if matches!(
        route.operation.as_str(),
        "resource_access.describe"
            | "admin.policy.effective_access"
            | "tokens.effective_access"
            | "admin.tokens.effective_access_principal_agent"
            | "tokens.options"
            | "admin.principals.agent_tokens.options"
    ) {
        operation.get_mut("responses").expect("route responses")["422"] = json!({
            "description":"The complete resource-access response exceeds its byte limit (resource_access_too_complex); no partial result is returned.",
            "content":{"application/json":{"schema":envelope_schema(
                if route.response_kind == ResponseKind::ManagementEnvelope { ResponseKind::ManagementEnvelope }
                else { ResponseKind::ResponseEnvelope }
            )}}
        });
    }
    if route.access == RouteAccess::BrowserManagement {
        operation.insert("description".into(), json!("Requires a signed-in browser session; writes require the configured CSRF header. Broker API tokens cannot use this personal OAuth route."));
        if matches!(auth, RenderAuthMode::Include) {
            operation.insert("security".into(), json!([{"browserSession": []}]));
        }
    }
    if route.browser_session_only {
        operation.insert("description".into(), json!("Requires a signed-in browser session; writes require the configured CSRF header. A bearer token, the person's own included, is refused."));
        if matches!(auth, RenderAuthMode::Include) {
            operation.insert("security".into(), json!([{"browserSession": []}]));
        }
    }
    if let Some(schema) = &route.request_body_schema {
        operation.insert(
            "requestBody".to_string(),
            json!({
                "required": route.body_required,
                "content": {
                    "application/json": { "schema": schema }
                }
            }),
        );
    }
    if matches!(route.request_body_kind, RequestBodyKind::RawJson) {
        operation.insert(
            "x-agent-access-request-body-kind".into(),
            json!(route.request_body_kind),
        );
        if let Some(body) = operation.get_mut("requestBody") {
            body["description"] = json!(
                "Send the original UTF-8 JSON bytes without parsing or reserialization. Generic JSON send does not support this route; use an exact-byte upload client."
            );
        }
    }
    if !route.sensitive_response_pointers.is_empty() {
        operation.insert(
            "x-agent-access-sensitive-output-pointers".to_string(),
            json!(route.sensitive_response_pointers),
        );
    }
    Value::Object(operation)
}

fn openapi_root(
    version: &str,
    auth: RenderAuthMode,
    identity_headers: &[String],
    browser_cookie_name: &str,
    browser: bool,
) -> Value {
    let (components, security) = if matches!(auth, RenderAuthMode::Include) {
        let mut headers = identity_headers.iter().cloned().collect::<BTreeSet<_>>();
        if headers.is_empty() {
            headers.insert("Authorization".to_string());
        }
        let mut schemes = serde_json::Map::new();
        let mut security = Vec::new();
        for (index, header) in headers.into_iter().enumerate() {
            let key = if index == 0 {
                "brokerIdentity".to_string()
            } else {
                format!("brokerIdentity{index}")
            };
            schemes.insert(
                key.clone(),
                json!({
                    "type": "apiKey",
                    "in": "header",
                    "name": header
                }),
            );
            security.push(json!({ (key): [] }));
        }
        // Defined whenever a listed route names it: the browser-management
        // routes and every route that takes a browser session only.
        if browser {
            schemes.insert(
                "browserSession".into(),
                json!({"type":"apiKey","in":"cookie","name":browser_cookie_name}),
            );
        }
        (
            json!({
                "securitySchemes": schemes
            }),
            security,
        )
    } else {
        (json!({}), Vec::new())
    };
    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "Agent Access Broker Runtime API",
            "version": version
        },
        "paths": {},
        "components": components,
        "security": security
    })
}

fn action_request_body_content(action: &ApiActionSpec) -> Value {
    match &action.io {
        ActionIo::MultipartUpload { plan } => json!({
            "multipart/form-data": {
                "schema": {
                    "type": "object",
                    "required": ["request"],
                    "properties": {
                        "request": {
                            "type": "string",
                            "description": "JSON InvokeRequest part",
                            "contentMediaType": "application/json",
                            "contentSchema": invoke_request_schema(action)
                        },
                        (format!("{}0", plan.field_name_prefix)): {
                            "type": "string",
                            "format": "binary",
                            "description": format!("First {} file part", plan.role)
                        }
                    },
                    "additionalProperties": {
                        "type": "string",
                        "format": "binary"
                    }
                },
                "encoding": {
                    "request": { "contentType": "application/json" }
                },
                "x-agent-access-upload-plan": plan
            }
        }),
        ActionIo::Json | ActionIo::RawDownload { .. } => json!({
            "application/json": {
                "schema": invoke_request_schema(action)
            }
        }),
        // Never projected: see `supported_action_io`.
        _ => json!({}),
    }
}

fn invoke_request_schema(action: &ApiActionSpec) -> Value {
    let mut properties =
        serde_json::Map::from_iter([("inputs".to_string(), action.input_schema.clone())]);
    add_invoke_content_properties(&mut properties, action);
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": properties
    })
}

fn add_invoke_content_properties(properties: &mut Map<String, Value>, action: &ApiActionSpec) {
    properties.insert(
        "preferredOutputContentFormat".to_string(),
        json!({
            "type": "string",
            "enum": ["markdown", "text", "adf", "storage"],
            "description": "Preferred output body format when outputContentFormat is omitted. An unsupported preference selects the action's native format; ignored by actions without rich bodies."
        }),
    );
    if !action.output_content_formats.is_empty() {
        properties.insert(
            "outputContentFormat".to_string(),
            json!({
                "type": "string",
                "enum": action.output_content_formats,
                "description": "Exact format of every returned rich body. Unsupported selections fail before execution. When omitted, the client preference, service preference, or Markdown is selected, with native fallback when unsupported."
            }),
        );
    }
}

fn route_parameters(route: &HttpRouteSpec) -> Value {
    let mut parameters = Vec::new();
    for param in &route.path_params {
        parameters.push(json!({
            "name": param.name,
            "in": "path",
            "required": true,
            "schema": param.schema
        }));
    }
    for param in &route.query_params {
        parameters.push(json!({
            "name": param.name,
            "in": "query",
            "required": param.required,
            "schema": param.schema
        }));
    }
    Value::Array(parameters)
}

pub fn send_schema_from_catalog(catalog: &ApiCatalog) -> Value {
    let mut variants = Vec::new();
    for service in &catalog.services {
        for action in service
            .actions
            .iter()
            .filter(|action| supported_action_io(&action.io))
        {
            let mut variant = invoke_send_variant(&service.service, action);
            relocate_variant(&mut variant, variants.len());
            variants.push(variant);
        }
    }
    for route in catalog
        .routes
        .iter()
        .filter(|route| matches!(route.request_body_kind, RequestBodyKind::Json))
    {
        variants.push(http_send_variant(route));
    }
    send_schema(variants)
}

fn relocate_variant(variant: &mut Value, index: usize) -> usize {
    variant
        .pointer_mut("/properties/inputs")
        .map_or(0, |inputs| {
            relocate_local_schema_refs(inputs, &format!("#/oneOf/{index}/properties/inputs"))
        })
}

fn send_schema(variants: Vec<Value>) -> Value {
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "Agent Access CLI send request",
        "oneOf": variants,
        "definitions": generic_send_definitions()
    })
}

pub fn generic_send_schema() -> Value {
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "Agent Access CLI send request",
        "oneOf": [
            {
                "type": "object",
                "additionalProperties": false,
                "required": ["version", "kind", "service", "action"],
                "dependentRequired": { "metadataOutput": ["output"] },
                "properties": {
                    "version": { "const": SEND_SCHEMA_VERSION },
                    "kind": { "const": "invoke" },
                    "service": { "type": "string" },
                    "action": { "type": "string" },
                    "inputs": { "type": "object", "default": {} },
                    "files": { "type": "array", "items": { "$ref": "#/definitions/fileDescriptor" } },
                    "secretSources": { "$ref": "#/definitions/secretSources" },
                    "responseMode": { "enum": ["json", "stream"], "default": "json" },
                    "outputContentFormat": { "type": "string", "enum": ["markdown", "text", "adf", "storage"] },
                    "preferredOutputContentFormat": { "type": "string", "enum": ["markdown", "text", "adf", "storage"] },
                    "output": { "$ref": "#/definitions/output" },
                    "metadataOutput": { "$ref": "#/definitions/metadataOutput" }
                }
            },
            {
                "type": "object",
                "additionalProperties": false,
                "required": ["version", "kind", "method", "route"],
                "properties": {
                    "version": { "const": SEND_SCHEMA_VERSION },
                    "kind": { "const": "http" },
                    "method": { "type": "string" },
                    "route": { "type": "string", "pattern": "^/v1/" },
                    "pathParams": { "type": "object", "additionalProperties": { "type": "string" } },
                    "query": { "type": "object" },
                    "body": {},
                    "secretSources": { "$ref": "#/definitions/secretSources" }
                }
            }
        ],
        "definitions": generic_send_definitions()
    })
}

/// Every HTTP route the broker serves. Resource mutation schemas enumerate
/// the registered resource types and their selector forms.
pub fn http_route_specs(
    resource_types: &agent_access_provider::ResourceTypeRegistry,
) -> Vec<HttpRouteSpec> {
    let mut routes = Vec::new();
    routes.extend(discovery_route_specs());
    routes.extend(spec_route_specs());
    routes.extend(user_management_route_specs());
    routes.extend(oauth_route_specs());
    routes.extend(admin_oauth_route_specs());
    routes.extend(application_access_route_specs());
    routes.extend(access_keys::route_specs());
    routes.extend(admin_management_route_specs());
    routes.extend(resource_policy_route_specs(resource_types));
    routes.extend(audit_query_route_specs());
    routes.extend(imports::route_specs());
    routes
}

pub fn route_path_params(route: &str) -> Vec<RouteParamSpec> {
    let mut params = Vec::new();
    let mut seen = BTreeSet::new();
    for segment in route.split('/') {
        if let Some(name) = segment
            .strip_prefix('{')
            .and_then(|value| value.strip_suffix('}'))
            && seen.insert(name.to_string())
        {
            params.push(RouteParamSpec {
                name: name.to_string(),
                required: true,
                schema: json!({ "type": "string" }),
            });
        }
    }
    params
}

fn discovery_route_specs() -> Vec<HttpRouteSpec> {
    vec![
        HttpRouteSpec {
            query_params: vec![
                RouteParamSpec {
                    name: "include".into(),
                    required: false,
                    schema: json!({"type":"string","const":"access","description":"Include personal access status and reminders for this authenticated caller."}),
                },
                RouteParamSpec {
                    name: "service".into(),
                    required: false,
                    schema: {
                        let mut schema = service_name_schema();
                        schema["description"] = json!(
                            "Narrow the caller access read to one visible service. Requires include=access. Unavailable on browser account reads."
                        );
                        schema
                    },
                },
            ],
            ..get_route(
                "/v1/me",
                "me",
                RouteAccess::Authenticated,
                ResponseKind::RawJson,
            )
        },
        get_route(
            "/v1/broker/status",
            "broker.status",
            RouteAccess::Authenticated,
            ResponseKind::RawJson,
        ),
        get_route(
            "/v1/resource-types",
            "resource_types.list",
            RouteAccess::Authenticated,
            ResponseKind::RawJson,
        ),
        get_route(
            "/v1/capabilities",
            "capabilities",
            RouteAccess::Authenticated,
            ResponseKind::RawJson,
        ),
        HttpRouteSpec {
            query_params: vec![
                RouteParamSpec {
                    name: "summary".into(),
                    required: false,
                    schema: json!({"type":"boolean","const":true,"description":"Return visible service summaries without action schemas. The service and prefix filters require this option."}),
                },
                route_param("service", false),
                route_param("prefix", false),
            ],
            ..get_route(
                "/v1/services",
                "services.list",
                RouteAccess::Authenticated,
                ResponseKind::RawJson,
            )
        },
        get_route(
            "/v1/services/{service}",
            "services.describe",
            RouteAccess::Authenticated,
            ResponseKind::RawJson,
        ),
        discovery_route(
            "resource-access",
            "resource_access.describe",
            vec![
                RouteParamSpec {
                    name: "action".into(),
                    required: false,
                    schema: json!({"type":"string", "minLength":1, "description":"Describe one canonical action's resource access."}),
                },
                RouteParamSpec {
                    name: "resourceType".into(),
                    required: false,
                    schema: json!({"type":"string", "minLength":1, "description":"Optional resource type filter; otherwise describe all action-bound types and unscoped actions."}),
                },
                RouteParamSpec {
                    name: "prefix".into(),
                    required: false,
                    schema: json!({"type":"string", "minLength":1, "description":"Filter registered resource values only; does not narrow the access summary."}),
                },
                RouteParamSpec {
                    name: "limit".into(),
                    required: false,
                    schema: json!({"type":"integer", "minimum":1, "maximum":100, "default":50}),
                },
                RouteParamSpec {
                    name: "cursor".into(),
                    required: false,
                    schema: json!({"type":"string", "minLength":1, "description":"Opaque registered-resource continuation; repeat service, action, resourceType, prefix and limit. Restart without cursor after discovery changes."}),
                },
            ],
        ),
        discovery_route(
            "actions",
            "actions.list",
            vec![
                RouteParamSpec {
                    name: "resource".into(),
                    required: false,
                    schema: json!({"type":"string", "minLength":1, "description":"Concrete canonical locator, not a broker resource ID. Performs a singleton policy check, not full request authorization."}),
                },
                RouteParamSpec {
                    name: "resourceType".into(),
                    required: false,
                    schema: json!({"type":"string", "minLength":1, "description":"Resource type of the locator. Requires resource; required when the service authorizes more than one resource type."}),
                },
                RouteParamSpec {
                    name: "prefix".into(),
                    required: false,
                    schema: json!({"type":"string", "minLength":1}),
                },
            ],
        ),
    ]
}

fn discovery_route(
    kind: &str,
    operation: &str,
    query_params: Vec<RouteParamSpec>,
) -> HttpRouteSpec {
    let mut route = get_route(
        &format!("/v1/services/{{service}}/{kind}"),
        operation,
        RouteAccess::Authenticated,
        ResponseKind::RawJson,
    );
    route.query_params = query_params;
    route
}

fn route_response_schema(route: &HttpRouteSpec, resource_type_ids: &[String]) -> Value {
    use crate::{mcp::HelperKind, output_schema::helper_result_schema};
    match route.operation.as_str() {
        "services.list" => json!({"anyOf":[
            {"type":"array","items":helper_result_schema(HelperKind::ServicesDescribe)},
            helper_result_schema(HelperKind::ServicesList)
        ]}),
        "services.describe" => helper_result_schema(HelperKind::ServicesDescribe),
        "capabilities" => json!({"type":"object","properties":{
            "identity":{"type":"object"},
            "services":{"type":"array","items":helper_result_schema(HelperKind::ServicesDescribe)}
        },"required":["identity","services"]}),
        "me" => json!({
            "type":"object",
            "description":"Resolved identity, account details and service limits, with optional access status for the admitted viewer.",
            "required":["principal","authenticated","serviceLimits"],
            "properties":{
                "principal":{"type":"string"},
                "authenticated":{"type":"boolean"},
                "serviceLimits":{"type":"array","items":caller_service_limit_schema()},
                "access":crate::output_schema::access_summary_schema(false)
            }
        }),
        "resource_types.list" => json!({
            "type":"object","additionalProperties":false,"required":["resourceTypes"],
            "description":"Every resource type this broker registers, in registration order.",
            "properties":{"resourceTypes":{"type":"array","items":{
                "type":"object","additionalProperties":false,
                "required":["id","label","pluralLabel","example","selectors","supportsExclusions"],
                "properties":{
                    "id":{"enum":resource_type_ids},
                    "label":{"type":"string"},"pluralLabel":{"type":"string"},"example":{"type":"string"},
                    "supportsExclusions":{"type":"boolean","description":"Whether resources of this type may be excluded from resource groups."},
                    "selectors":{"type":"array","items":{"enum":["exact","namespace","all","subtree"]}},
                    "namespace":{"type":"object","additionalProperties":false,
                        "required":["label","membersLabel","example"],
                        "properties":{"label":{"type":"string"},"membersLabel":{"type":"string"},"example":{"type":"string"}}},
                    "subtree":{"type":"object","additionalProperties":false,
                        "required":["label","membersLabel","example"],
                        "properties":{"label":{"type":"string"},"membersLabel":{"type":"string"},"example":{"type":"string"}}},
                    "attributes":{"type":"array","items":{"type":"object","additionalProperties":false,
                        "required":["name","label","description","required","secret"],
                        "properties":{"name":{"type":"string"},"label":{"type":"string"},"description":{"type":"string"},
                            "required":{"type":"boolean"},"secret":{"type":"boolean"}}}},
                    "removed":{"type":"boolean","const":true,
                        "description":"Present when the imported service that declared the type no longer does: it accepts no new resources."},
                    "importedService":{"type":"string","description":"The imported service that declares the type."}
                }
            }}}
        }),
        "resource_access.describe" => resource_access_response_schema(resource_type_ids),
        "actions.list" => json!({
            "type":"object","additionalProperties":false,"required":["service","actions"],
            "description":"Caller-visible actions; optional resource filtering checks one locator against effective policy. Actual execution reauthorizes all targets and credentials.",
            "properties":{"service":{"type":"string"},"resource":{"type":"string"},"actions":{"type":"array","items":{"type":"string"}}}
        }),
        _ => match (&route.result_schema, route.response_kind) {
            (Some(result), ResponseKind::ManagementEnvelope) => {
                let mut schema = envelope_schema(route.response_kind);
                schema["properties"] = json!({ "result": result });
                schema
            }
            _ => envelope_schema(route.response_kind),
        },
    }
}

fn resource_access_response_schema(resource_type_ids: &[String]) -> Value {
    let coverage = json!({"type":"array",
        "description":"Positive selectors for this action. Restricted regions withhold unnamed targets. Empty coverage does not rule out an authorized compound request.",
        "items":{
            "type":"object","additionalProperties":false,"required":["selector","restricted"],
            "properties":{
                "selector":{"oneOf":[
                    {"type":"object","additionalProperties":false,"required":["kind","value"],
                        "properties":{"kind":{"enum":["exact","namespace"]},"value":{"type":"string"}}},
                    {"type":"object","additionalProperties":false,"required":["kind"],
                        "properties":{"kind":{"const":"all"}}}
                ]},
                "inputs":{"type":"object","description":"Action inputs projected from this selector, when available."},
                "restricted":{"type":"boolean","description":"Some targets inside are withheld; denied identities are not named."}
            }
        }
    });
    let location_coverage = json!({"type":"array", "items":{
        "type":"object","additionalProperties":false,
        "required":["resourceType","selector","restricted","conditional"],
        "properties":{
            "resourceType":{"enum":resource_type_ids},
            "selector":{"oneOf":[
                {"type":"object","additionalProperties":false,"required":["kind","value"],
                    "properties":{"kind":{"enum":["exact","subtree"]},"value":{"type":"string"}}},
                {"type":"object","additionalProperties":false,"required":["kind"],
                    "properties":{"kind":{"const":"all"}}}
            ]},
            "restricted":{"type":"boolean","description":"Some targets inside are withheld; denied identities are not named."},
            "conditional":{"type":"boolean","description":"Current content ancestry must be checked at invocation."}
        }
    }});
    let access = json!({"type":"array","items":{"oneOf":[
        {"type":"object","additionalProperties":false,
            "required":["action","scope"],
            "properties":{"action":{"type":"string"},"scope":{"const":"unscoped"}}},
        {"type":"object","additionalProperties":false,
            "required":["action","scope","resourceType","enforcement","coverage"],
            "properties":{
                "action":{"type":"string"},"scope":{"const":"resource"},
                "resourceType":{"enum":resource_type_ids},
                "enforcement":{"enum":["request","results","command"],"description":"Authority is checked for the complete request, enforced over native results, or delegated to the approved command."},
                "coverage":coverage
            }
        },
        {"type":"object","additionalProperties":false,
            "required":["action","scope","resourceType","enforcement","supplementalTo","projectionStatus","coverage"],
            "properties":{
                "action":{"type":"string"},"scope":{"const":"resource"},
                "resourceType":{"enum":resource_type_ids},"enforcement":{"const":"request"},
                "supplementalTo":{"type":"string"},"projectionStatus":{"const":"complete"},
                "coverage":coverage
            }
        },
        {"type":"object","additionalProperties":false,
            "required":["action","scope","resourceType","enforcement","supplementalTo","projectionStatus","reasonCode"],
            "properties":{
                "action":{"type":"string"},"scope":{"const":"resource"},
                "resourceType":{"enum":resource_type_ids},"enforcement":{"const":"request"},
                "supplementalTo":{"type":"string"},"projectionStatus":{"const":"too_complex"},
                "reasonCode":{"const":"resource_access_too_complex"}
            }
        },
        {"type":"object","additionalProperties":false,
            "required":["action","scope","resourceTypes","domain","enforcement","containmentVerification","coverage"],
            "properties":{
                "action":{"type":"string"},"scope":{"const":"location"},
                "resourceTypes":{"type":"array","items":{"enum":resource_type_ids}},
                "domain":{"type":"string"},
                "enforcement":{"enum":["request","results"]},
                "containmentVerification":{"const":"at_invocation"},
                "coverage":location_coverage
            }
        }
    ]}});
    let registered = json!({
        "type":"object","additionalProperties":false,
        "required":["source","items","nextCursor"],
        "properties":{
            "source":{"const":"broker_configuration"},
            "items":{"type":"array","items":{
                "type":"object","additionalProperties":false,"required":["id","type","value"],
                "properties":{
                    "id":{"type":"string"},"type":{"enum":resource_type_ids},
                    "value":{"type":"string"},"displayName":{"type":"string"},
                    "inputs":{"type":"object","description":"Action inputs that address this registered resource."}
                }
            }},
            "nextCursor":{"type":["string","null"]}
        }
    });
    let availability = json!({
        "type":"object","additionalProperties":false,
        "required":["state","requirements","message"],
        "properties":{
            "state":{"enum":["available","partial","unavailable","unknown"]},
            "message":{"type":"string"},
            "requirements":{"type":"array","items":{
                "type":"object","additionalProperties":false,
                "required":["reason","credentialMode","resolution"],
                "properties":{
                    "reason":{"type":"string"},"credentialMode":{"type":"string"},
                    "resolution":{"enum":["user","administrator"]}
                }
            }}
        }
    });
    json!({
        "type":"object", "additionalProperties":false,
        "description":"Local per-action single-target policy summaries, repeated on every page. Complete requests are reauthorized at invocation; upstream existence and access are not verified. Registered resources are configuration references, not an inventory.",
        "required":["service","executionContext","availability","coverageSemantics","access","registeredResources"],
        "properties": {
            "service":{"type":"string"},
            "executionContext":{"type":"string"},
            "availability":availability,
            "coverageSemantics":{"const":"single_target"},
            "access":access,
            "registeredResources":registered,
            "liveListings":{"type":"array","minItems":1,
                "description":"Explicitly declared, caller-available enumeration actions. Each action's own grants and credentials govern its results, independently of the access summaries above.",
                "items":{
                    "type":"object","additionalProperties":false,"required":["service","action","resourceType"],
                    "properties":{"service":{"type":"string"},"action":{"type":"string"},"resourceType":{"enum":resource_type_ids}}
                }
            }
        }
    })
}

/// The audit query routes: the admin tier (all records for admins, managed
/// services for service policy managers) and the self tier (the caller's
/// own records). All six need SQLite audit storage.
fn audit_query_route_specs() -> Vec<HttpRouteSpec> {
    const ADMIN_LIST: &str = "/v1/admin/audit/events";
    const ADMIN_TIMELINE: &str = "/v1/admin/audit/requests/{brokerRequestId}";
    const SELF_LIST: &str = "/v1/audit/events";
    const SELF_TIMELINE: &str = "/v1/audit/requests/{brokerRequestId}";
    let mut routes = vec![
        get_management_route(
            "/v1/admin/audit/options",
            "admin.audit.options",
            RouteAccess::PolicyRead,
        ),
        get_management_route(
            "/v1/audit/options",
            "audit.options",
            RouteAccess::UserTokenManagement,
        ),
        get_management_route(
            ADMIN_LIST,
            "admin.audit.events.list",
            RouteAccess::PolicyRead,
        ),
        get_management_route(
            ADMIN_TIMELINE,
            "admin.audit.requests.inspect",
            RouteAccess::PolicyRead,
        ),
        get_management_route(
            SELF_LIST,
            "audit.events.list",
            RouteAccess::UserTokenManagement,
        ),
        get_management_route(
            SELF_TIMELINE,
            "audit.requests.inspect",
            RouteAccess::UserTokenManagement,
        ),
    ];
    for route in &mut routes {
        route.required_feature = Some(RouteFeature::AuditQuery);
        if route.route.ends_with("/options") {
            route.result_schema = Some(json!({
                "type": "object", "additionalProperties": false,
                "required": ["services"],
                "description": "Canonical broker audit actions available before any records exist. Service-manager suggestions contain operations that can produce records about their services. Suggestions do not depend on audit history or grant permission to invoke an operation.",
                "properties": {
                    "services": { "type": "array", "items": {
                        "type": "object", "additionalProperties": false, "required": ["service", "actions"],
                        "properties": {
                            "service": {"type": "string"},
                            "actions": {"type": "array", "uniqueItems": true, "items": {"type": "string"}}
                        }
                    }}
                }
            }));
        } else if route.route.ends_with("/events") {
            route.query_params = audit_list_query_params(route.route == ADMIN_LIST);
            route.result_schema = Some(json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["items", "nextCursor"],
                "properties": {
                    "items": {
                        "type": "array",
                        "maxItems": crate::AUDIT_QUERY_MAX_LIMIT,
                        "description": "Visible records, newest first by timestamp then insertion order; each exactly as written.",
                        "items": audit_record_schema()
                    },
                    "nextCursor": {
                        "type": ["string", "null"],
                        "description": "Pass as cursor (optionally with limit, and nothing else) for the next page; null on the last page."
                    }
                }
            }));
        } else {
            route.path_params = vec![RouteParamSpec {
                name: "brokerRequestId".to_string(),
                required: true,
                schema: json!({ "type": "string", "format": "uuid" }),
            }];
            route.result_schema = Some(json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["brokerRequestId", "items"],
                "properties": {
                    "brokerRequestId": { "type": "string", "format": "uuid" },
                    "items": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": crate::AUDIT_TIMELINE_MAX_ITEMS,
                        "description": "The request's visible records, oldest first; each exactly as written.",
                        "items": audit_record_schema()
                    }
                }
            }));
        }
    }
    routes
}

fn audit_list_query_params(include_principal: bool) -> Vec<RouteParamSpec> {
    let text = |description: &str| json!({ "type": "string", "minLength": 1, "maxLength": 256, "description": description });
    let mut params = vec![
        (
            "from",
            json!({ "type": "string", "format": "date-time", "description": "Inclusive lower bound (RFC 3339)." }),
        ),
        (
            "to",
            json!({ "type": "string", "format": "date-time", "description": "Exclusive upper bound (RFC 3339); not before from." }),
        ),
        ("principal", text("Exact principal ID.")),
        (
            "service",
            text("Exact record service, such as jira or broker."),
        ),
        (
            "scopeService",
            text("Exact scope service: the configured service a record is about."),
        ),
        (
            "action",
            text("Exact action, or a prefix ending in .* such as admin.policy.*."),
        ),
        (
            "decision",
            json!({ "type": "string", "enum": ["allow", "deny", "error"] }),
        ),
        (
            "reasonCode",
            json!({ "type": "string", "pattern": "^[a-z][a-z0-9_]{0,63}$" }),
        ),
        (
            "phase",
            json!({ "type": "string", "enum": crate::AUDIT_PHASES }),
        ),
        ("tokenId", text("Exact identitySource.tokenId.")),
        ("grantId", text("Exact matched grant ID.")),
        (
            "node",
            json!({ "type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$" }),
        ),
        (
            "requestId",
            text("Matches brokerRequestId or agentRequestId."),
        ),
        (
            "q",
            json!({
                "type": "string", "minLength": 1, "maxLength": crate::AUDIT_SEARCH_MAX_CHARS,
                "description": "Full-text search: whitespace-separated terms (at most 16), a double-quoted segment is one phrase, a trailing * makes a term a prefix. Every term must match; operators are never interpreted."
            }),
        ),
        (
            "limit",
            json!({
                "type": "integer", "minimum": 1, "maximum": crate::AUDIT_QUERY_MAX_LIMIT,
                "default": crate::AUDIT_QUERY_DEFAULT_LIMIT
            }),
        ),
        (
            "cursor",
            json!({
                "type": "string", "minLength": 1, "maxLength": crate::AUDIT_CURSOR_MAX_CHARS,
                "description": "A previous page's nextCursor. Only limit may accompany it."
            }),
        ),
    ];
    if !include_principal {
        params.retain(|(name, _)| *name != "principal");
    }
    params
        .into_iter()
        .map(|(name, schema)| RouteParamSpec {
            name: name.to_string(),
            required: false,
            schema,
        })
        .collect()
}

/// A stored audit record: open-ended, with the fields every record has.
fn audit_record_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": true,
        "required": [
            "auditId", "nodeId", "timestamp", "agentRequestId", "brokerRequestId",
            "principal", "groups", "service", "action", "resourceScopes", "decision", "source"
        ],
        "properties": {
            "auditId": { "type": "string", "format": "uuid" },
            "nodeId": { "type": "string" },
            "timestamp": { "type": "string", "format": "date-time" },
            "agentRequestId": { "type": "string" },
            "brokerRequestId": { "type": "string" },
            "principal": { "type": "string" },
            "groups": { "type": "array", "items": { "type": "string" } },
            "service": { "type": "string" },
            "action": { "type": "string" },
            "resourceScopes": { "type": "object" },
            "decision": { "enum": ["allow", "deny", "error"] },
            "reasonCode": { "type": "string" },
            "upstreamStatus": { "type": "integer" },
            "upstreamDurationMs": { "type": "integer" },
            "identitySource": { "type": "object" },
            "source": { "type": "object" },
            "requiredActions": {
                "type": "array", "maxItems": 1,
                "items": {
                    "type": "object", "additionalProperties": false,
                    "required": ["action", "decision", "policyGeneration"],
                    "properties": {
                        "action": { "type": "string" },
                        "decision": { "enum": ["allow", "deny", "error"] },
                        "reasonCode": { "type": "string" },
                        "matchedGrant": { "type": "object" },
                        "credentialMode": { "type": "string" },
                        "policyGeneration": { "type": "integer", "minimum": 0 }
                    }
                }
            },
            "providerAudit": { "type": "object" }
        }
    })
}

fn spec_route_specs() -> Vec<HttpRouteSpec> {
    [
        "/v1/spec/catalog",
        "/v1/spec/openapi.json",
        "/v1/spec/send-schema.json",
    ]
    .into_iter()
    .map(|route| {
        let mut spec = get_route(
            route,
            route.trim_start_matches("/v1/spec/"),
            RouteAccess::Spec,
            ResponseKind::RawJson,
        );
        spec.query_params = vec![
            route_param("auth", false),
            route_param("visibility", false),
            route_param("format", false),
        ];
        if route == "/v1/spec/catalog" {
            spec.query_params.extend(
                [
                    "op",
                    "service",
                    "outputSchemas",
                    "preferredOutputContentFormat",
                    "name",
                    "cursor",
                    "targetService",
                    "action",
                ]
                .map(|name| route_param(name, false)),
            );
        }
        spec
    })
    .collect()
}

/// A person's application access with the application's current configuration,
/// as the personal and administrative routes return it.
fn application_access_schema() -> Value {
    json!({
        "title":"ApplicationAccess", "type":"object", "additionalProperties":false,
        "required":["accessId","principalId","applicationId","applicationName","applicationAvailable","clientType","grants",
            "connect","enabled","readOnly","effectiveReadOnly","version","connected","createdAt",
            "connectedAt","updatedAt","updatedBy","lastUsedAt","liveTokenCount"],
        "properties":{
            "accessId":{"type":"string","format":"uuid"},
            "principalId":{"type":"string"},
            "applicationId":{"type":"string"},
            "applicationName":{"type":["string","null"],"description":"The application's display name. Null for a missing listed registration."},
            "applicationAvailable":{"type":"boolean","description":"Whether the application is currently registered or is the shared application."},
            "clientType":{"enum":["public","confidential",null],"description":"Current application type or the type shared by the listed grants. Null when neither determines the type."},
            "grants":{"type":"array","items":application_grant_schema()},
            "connect":{"enum":["none","read_only","read_write",null],"description":"The application's current level. The shared application reports none while disabled. Null for a missing listed registration."},
            "enabled":{"type":"boolean"},
            "readOnly":{"type":"boolean","description":"This person's access is limited to actions classified as reads."},
            "effectiveReadOnly":{"type":"boolean","description":"Tokens are read-only: the application's level is read_only or this access is read-only."},
            "version":{"type":"integer","minimum":1},
            "connected":{"type":"boolean","description":"Whether this access has a grant that counts toward connection. A lapsed installed grant counts while it has a live Broker token."},
            "createdAt":{"type":"string","format":"date-time"},
            "connectedAt":{"type":"string","format":"date-time"},
            "updatedAt":{"type":"string","format":"date-time"},
            "updatedBy":{"type":"string"},
            "lastUsedAt":{"type":["string","null"],"format":"date-time"},
            "liveTokenCount":{"type":"integer","minimum":0,"description":"Unexpired, unrevoked Broker tokens and application keys minted through this access; neither kind is listed individually."}
        }
    })
}

fn application_grant_schema() -> Value {
    json!({
        "title":"ApplicationGrant", "type":"object", "additionalProperties":false,
        "required":["grantId","createdAt","lastUsedAt","refreshIdleDeadline","lapsed","liveTokenCount"],
        "properties":{
            "grantId":{"type":"string","format":"uuid"},
            "clientId":{"type":"string","description":"The exact client ID of an unlisted grant, or the registered client address when the grant has one."},
            "resource":{"type":"string","format":"uri","description":"The MCP address named by the grant's sign-in, without its query."},
            "createdAt":{"type":"string","format":"date-time"},
            "lastUsedAt":{"type":"string","format":"date-time"},
            "refreshIdleDeadline":{"type":["string","null"],"format":"date-time","description":"Refresh idle deadline under the current registration, or null when renewal is ineligible."},
            "lapsed":{"type":"boolean","description":"A public sign-in lapses after its refresh idle deadline. A confidential sign-in lapses at that instant. Already issued credentials can remain live."},
            "liveTokenCount":{"type":"integer","minimum":0,"description":"Unexpired, unrevoked Broker tokens and application keys minted through this grant."}
        }
    })
}

fn application_access_list_schema() -> Value {
    json!({"type":"object", "additionalProperties":false, "required":["access"],
        "properties":{"access":{"type":"array", "items":application_access_schema()}}})
}

fn application_access_removed_schema() -> Value {
    json!({"type":"object", "additionalProperties":false,
        "required":["removed"], "properties":{"removed":{"const":true}}})
}

fn application_grant_remove_route(
    path: &str,
    operation: &str,
    access: RouteAccess,
) -> HttpRouteSpec {
    let mut route = no_body_route(
        "DELETE",
        path,
        operation,
        access,
        ResponseKind::ManagementEnvelope,
        ExitPolicy::ManagementOk,
    );
    route.browser_session_only = access == RouteAccess::AccountManagement;
    for parameter in &mut route.path_params {
        if matches!(parameter.name.as_str(), "access" | "grant") {
            parameter.schema = json!({"type":"string","format":"uuid"});
        }
    }
    route.result_schema = Some(application_access_removed_schema());
    route
}

/// The signed-in person's own application routes. The two authorization
/// routes and sign-in removal additionally require a browser session.
fn application_access_route_specs() -> Vec<HttpRouteSpec> {
    let mut routes = vec![
        get_management_route(
            "/v1/applications/authorizations/{request}",
            "applications.authorizations.inspect",
            RouteAccess::AccountManagement,
        ),
        body_route(
            "POST",
            "/v1/applications/authorizations/{request}/decision",
            "applications.authorizations.decide",
            RouteAccess::AccountManagement,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
            Vec::new(),
        ),
        get_management_route(
            "/v1/applications/access",
            "applications.access.list",
            RouteAccess::AccountManagement,
        ),
        no_body_route(
            "DELETE",
            "/v1/applications/access/{access}",
            "applications.access.remove",
            RouteAccess::AccountManagement,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
        ),
        application_grant_remove_route(
            "/v1/applications/access/{access}/grants/{grant}",
            "applications.grants.remove",
            RouteAccess::AccountManagement,
        ),
    ];
    set_request_body_schema(
        &mut routes,
        "POST",
        "/v1/applications/authorizations/{request}/decision",
        json!({"type":"object", "additionalProperties":false, "required":["decision","principalId"],
            "properties":{"decision":{"enum":["approve","cancel"]},
                "principalId":{"type":"string","description":"The signed-in account the request was shown to: the principal of the inspect response. A decision sent under another account's session is refused with version_conflict."}}}),
    );
    for route in &mut routes {
        route.required_feature = Some(RouteFeature::Applications);
        route.result_schema = match route.operation.as_str() {
            "applications.authorizations.inspect" => Some(json!({
                "title":"ApplicationAuthorizationRequest", "type":"object", "additionalProperties":false,
                "required":["applicationId","applicationName","connect","readOnly","accessKeyTypes","canConnect","denialReason","expiresAt"],
                "dependentRequired":{"clientType":["returnTo"],"clientId":["clientType","returnTo"],"returnTo":["clientType"]},
                "properties":{
                    "applicationId":{"type":"string"},
                    "applicationName":{"type":"string"},
                    "connect":{"enum":["none","read_only","read_write"],"description":"The application's level for everyone."},
                    "readOnly":{"type":"boolean","description":"Whether the application's tokens for this person will be read-only."},
                    "accessKeyTypes":{"type":"array","items":{"type":"object","additionalProperties":false,
                        "required":["id","displayName"],"properties":{"id":{"type":"string"},"displayName":{"type":"string"}}}},
                    "canConnect":{"type":"boolean"},
                    "denialReason":{"enum":["connecting_disabled","access_disabled","not_human","account_disabled",null],
                        "description":"Why the person may not connect; null when canConnect is true."},
                    "expiresAt":{"type":"string","format":"date-time"},
                    "clientType":{"const":"public","description":"The client type for an installed application."},
                    "clientId":{"type":"string","description":"The exact client ID of an unlisted application, or the registered client address of a listed application that uses one."},
                    "returnTo":{"type":"object","additionalProperties":false,"required":["kind","host"],
                        "description":"Where the browser returns when deciding an installed application's request.",
                        "properties":{"kind":{"enum":["local","address"]},"host":{"type":"string"}}}
                }
            })),
            "applications.authorizations.decide" => Some(json!({
                "type":"object", "additionalProperties":false,
                "required":["decision","redirectTo"],
                "properties":{"decision":{"enum":["approve","cancel"]},
                    "redirectTo":{"type":"string","format":"uri","description":"The application URL the browser navigates to."}}
            })),
            "applications.access.list" => Some(application_access_list_schema()),
            "applications.access.remove" => Some(application_access_removed_schema()),
            _ => route.result_schema.take(),
        };
    }
    routes
}

fn oauth_route_specs() -> Vec<HttpRouteSpec> {
    let mut routes = vec![
        get_management_route(
            "/v1/oauth/connections",
            "oauth.connections.list",
            RouteAccess::BrowserManagement,
        ),
        body_route(
            "POST",
            "/v1/oauth/connect",
            "oauth.connections.connect",
            RouteAccess::BrowserManagement,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
            Vec::new(),
        ),
        no_body_route(
            "DELETE",
            "/v1/oauth/connections/{registration}",
            "oauth.connections.disconnect",
            RouteAccess::BrowserManagement,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
        ),
    ];
    set_request_body_schema(
        &mut routes,
        "POST",
        "/v1/oauth/connect",
        json!({
            "type":"object", "required":["registration"], "additionalProperties":false,
            "properties":{
                "registration":{"type":"string"},
                "importedService":{"type":"string","description":"The imported service whose administrator discovery or catalog page the connection serves; required with returnPath /ui/admin/catalog."},
                "intent":{"type":"string","enum":["connect","reconnect","replace_account"]},
                "returnPath":{"type":"string","enum":["/ui/credentials","/ui/admin/catalog"]}
            }
        }),
    );
    let mut row_schema = oauth_connection_row_schema();
    row_schema["required"]
        .as_array_mut()
        .expect("OAuth row required fields")
        .extend([json!("canConnect"), json!("connectUnavailableReason")]);
    row_schema["properties"]["canConnect"] = json!({"type":"boolean"});
    row_schema["properties"]["connectUnavailableReason"] = json!({
        "enum":[null,"no_personal_access","service_unavailable","login_binding_required"],
        "description":"login_binding_required: the registration binds connections to a Broker sign-in the caller has not linked."
    });
    routes[0].result_schema = Some(json!({
        "type":"array",
        "description":"One row per OAuth registration the caller's credential connections select: registrations available for setup, plus existing owned connections available for local disconnect, plus cleanup-only rows for registrations whose remoteRevocation is pending, failed or unconfirmed, whatever the caller's entitlement or ownership. Setup requires self-service and a matching per-user grant on a consuming service or the administrator import-discovery exception; it does not authorize invocation.",
        "items":row_schema
    }));
    routes[1].sensitive_response_pointers = vec!["/result/authorizationUrl".into()];
    routes[2].result_schema = Some(oauth_disconnect_result_schema());
    // The redirect callback is a browser protocol endpoint, like /v1/auth/*,
    // rather than an envelope-based JSON send route. See docs/oauth.md.
    routes
}

fn admin_oauth_route_specs() -> Vec<HttpRouteSpec> {
    let mut routes = vec![
        get_management_route(
            "/v1/admin/principals/{principal}/oauth/connections",
            "admin.principals.oauth_connections.list",
            RouteAccess::AdminRead,
        ),
        no_body_route(
            "DELETE",
            "/v1/admin/principals/{principal}/oauth/connections/{registration}",
            "admin.principals.oauth_connections.disconnect",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
        ),
    ];
    routes[0].result_schema = Some(json!({
        "type":"array",
        "description":"The target principal's OAuth registrations and nonsecret connected-account metadata, including owned connections after grant loss or removal of their last consumer and pending, failed or unconfirmed remote-revocation cleanup rows. Administrative inspection and disconnect do not require the target's self-service to be enabled. Connection status is local metadata, not an upstream verification; unavailable state fails the request instead of reporting disconnected. Connect and reconnect remain owner-only.",
        "items":oauth_connection_row_schema()
    }));
    routes[1].result_schema = Some(oauth_disconnect_result_schema());
    routes
}

fn oauth_connection_schema() -> Value {
    json!({
        "type":["object","null"],"additionalProperties":false,
        "required":["registration","connectionId","subjectId","displayName","status","reason","targets"],
        "properties":{
            "registration":{"type":"string"},
            "connectionId":{"type":["string","null"]},
            "subjectId":{"type":["string","null"]},
            "displayName":{"type":["string","null"]},
            "status":{"enum":["ready","reconnect_required","operator_action_required","disconnected"]},
            "reason":{"type":["string","null"]},
            "targets":{"type":"array","items":{
                "type":"object","additionalProperties":false,
                "required":["id","name","audience","scopes"],
                "properties":{
                    "id":{"type":"string"},"name":{"type":"string"},
                    "audience":{"type":"string"},
                    "scopes":{"type":"array","items":{"type":"string"}}
                }
            }}
        }
    })
}

/// Shared nonsecret owner and administrator metadata. Owner setup capabilities
/// are added only by the browser-management list.
fn oauth_connection_row_schema() -> Value {
    json!({
        "type":"object","additionalProperties":false,
        "required":["registration","displayName","connectionDescription","consumers","otherConsumers","permissionProfile","scopeMode","requestedScopes","target","canDisconnect","remoteRevocation","connection"],
        "properties":{
            "registration":{"type":"string"},
            "displayName":{"type":"string"},
            "connectionDescription":{"type":["string","null"]},
            "consumers":connection_consumers_schema(),
            "otherConsumers":{"type":"integer","minimum":0,"description":"Consuming services the connection's owner is not entitled to; the connection serves them too."},
            "permissionProfile":{"type":["string","null"],"description":"Null, like scopeMode and target, on a cleanup-only row for a registration no credential connection selects any more: its consented profile is unknown."},
            "scopeMode":{"enum":[null,"explicit","server_default"]},
            "requestedScopes":{"type":"array","items":{"type":"string"}},
            "target":{"type":["string","null"]},
            "canDisconnect":{"type":"boolean","description":"An owned connection exists. Local disconnect remains available after setup entitlement is removed; the caller must separately have authority to disconnect."},
            "remoteRevocation":remote_revocation_schema(),
            "connection":oauth_connection_schema()
        }
    })
}

fn oauth_disconnect_result_schema() -> Value {
    json!({
        "type":"object","additionalProperties":false,
        "required":["disconnected","remoteRevocation"],
        "properties":{
            "disconnected":{"const":true},
            "remoteRevocation":remote_revocation_schema()
        }
    })
}

fn user_management_route_specs() -> Vec<HttpRouteSpec> {
    let mut routes = vec![
        get_management_route(
            "/v1/credentials",
            "credentials.list",
            RouteAccess::UserManagement,
        ),
        get_management_route(
            "/v1/credentials/targets",
            "credentials.targets",
            RouteAccess::UserManagement,
        ),
        get_management_route(
            "/v1/credentials/connections/{connection}",
            "credentials.inspect",
            RouteAccess::UserManagement,
        ),
        body_route(
            "PUT",
            "/v1/credentials/connections/{connection}",
            "credentials.put",
            RouteAccess::UserManagement,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
            vec!["/body/secret".to_string()],
        ),
        no_body_route(
            "DELETE",
            "/v1/credentials/connections/{connection}",
            "credentials.delete",
            RouteAccess::UserManagement,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
        ),
        body_route(
            "POST",
            "/v1/credentials/connections/{connection}/verify",
            "credentials.verify",
            RouteAccess::UserManagement,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
            Vec::new(),
        ),
        get_management_route(
            "/v1/credentials/connections/{connection}/input-schema",
            "credentials.input_schema",
            RouteAccess::UserManagement,
        ),
        no_body_route(
            "DELETE",
            "/v1/credentials/retained/{credential_id}",
            "credentials.retained.delete",
            RouteAccess::UserManagement,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
        ),
        get_management_route(
            "/v1/tokens/options",
            "tokens.options",
            RouteAccess::UserTokenManagement,
        ),
        get_management_route(
            "/v1/tokens",
            "tokens.list",
            RouteAccess::UserTokenManagement,
        ),
        body_route(
            "POST",
            "/v1/tokens",
            "tokens.issue",
            RouteAccess::UserTokenManagement,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
            Vec::new(),
        ),
        get_management_route(
            "/v1/tokens/{token_id}",
            "tokens.inspect",
            RouteAccess::UserTokenManagement,
        ),
        no_body_route(
            "DELETE",
            "/v1/tokens/{token_id}",
            "tokens.revoke",
            RouteAccess::UserTokenManagement,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
        ),
        no_body_route(
            "POST",
            "/v1/tokens/{token_id}/pause",
            "tokens.pause",
            RouteAccess::UserTokenManagement,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
        ),
        no_body_route(
            "POST",
            "/v1/tokens/{token_id}/resume",
            "tokens.resume",
            RouteAccess::UserTokenManagement,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
        ),
    ];
    set_query_params(
        &mut routes,
        "GET",
        "/v1/credentials/connections/{connection}/input-schema",
        vec![credential_input_schema_profile_param()],
    );
    set_request_body_schema(
        &mut routes,
        "PUT",
        "/v1/credentials/connections/{connection}",
        credential_put_body_schema(),
    );
    set_request_body_schema(
        &mut routes,
        "POST",
        "/v1/credentials/connections/{connection}/verify",
        credential_verify_body_schema(),
    );
    routes
        .iter_mut()
        .find(|route| route.operation == "credentials.verify")
        .expect("credential verification route")
        .body_required = false;
    set_result_schema(
        &mut routes,
        "GET",
        "/v1/credentials",
        personal_credentials_result_schema(),
    );
    for method in ["GET", "PUT"] {
        set_result_schema(
            &mut routes,
            method,
            "/v1/credentials/connections/{connection}",
            credential_row_schema(),
        );
    }
    set_result_schema(
        &mut routes,
        "GET",
        "/v1/credentials/targets",
        credential_targets_result_schema(),
    );
    add_query_params(
        &mut routes,
        "GET",
        "/v1/tokens",
        &["includeRevoked", "includeExpired"],
    );
    set_request_body_schema(
        &mut routes,
        "POST",
        "/v1/tokens",
        agent_token_issue_body_schema(),
    );
    routes
}

fn resource_policy_route_specs(
    resource_types: &agent_access_provider::ResourceTypeRegistry,
) -> Vec<HttpRouteSpec> {
    let mut routes = Vec::new();
    let locations = "/v1/admin/policy/resource-locations";
    let normalize = "/v1/admin/policy/resource-locations/normalize";
    routes.push(get_management_route(
        locations,
        "admin.policy.resource_locations.list",
        RouteAccess::PolicyRead,
    ));
    routes.push(body_route(
        "POST",
        normalize,
        "admin.policy.resource_locations.normalize",
        RouteAccess::PolicyRead,
        ResponseKind::ManagementEnvelope,
        ExitPolicy::ManagementOk,
        Vec::new(),
    ));
    set_request_body_schema(
        &mut routes,
        "POST",
        normalize,
        json!({
            "type":"object", "additionalProperties":false, "required":["service","url","coverage"],
            "properties": {
                "service":service_name_schema(),
                "url":{"type":"string","minLength":1,"description":"HTTPS browser location on the selected service's configured site. Normalization performs no upstream lookup."},
                "coverage":{"enum":["space","exact","subtree"]}
            }
        }),
    );
    set_result_schema(
        &mut routes,
        "GET",
        locations,
        json!({
            "type":"object", "required":["services"], "additionalProperties":false,
            "properties":{"services":{"type":"array","items":{
                "type":"object", "additionalProperties":false,
                "required":["service","resourceTypes","siteHost","locationKinds","coverageKinds","normalizationRoute"],
                "properties":{
                    "service":service_name_schema(),
                    "resourceTypes":{"type":"array","items":{"type":"string"}},
                    "siteHost":{"type":"string"},
                    "locationKinds":{"type":"array","items":{"type":"string"}},
                    "coverageKinds":{"type":"array","items":{"type":"string"}},
                    "normalizationRoute":{"const":normalize}
                }
            }}}
        }),
    );
    set_result_schema(
        &mut routes,
        "POST",
        normalize,
        json!({
            "type":"object", "additionalProperties":false,
            "required":["resourceType","selector","locationKind","verification"],
            "properties":{
                "resourceType":{"type":"string"},
                "selector":{"type":"object","additionalProperties":false,"required":["kind","value"],
                    "properties":{"kind":{"enum":["exact","subtree"]},"value":{"type":"string","minLength":1}}},
                "locationKind":{"type":"string"},
                "verification":{"const":"not_checked"}
            }
        }),
    );
    for (path, operation) in [
        ("resources", "resources"),
        ("resource-groups", "resource_groups"),
    ] {
        let base = format!("/v1/admin/policy/{path}");
        let detail = format!("{base}/{{id}}");
        routes.push(get_management_route(
            &base,
            &format!("admin.policy.{operation}.list"),
            RouteAccess::PolicyRead,
        ));
        routes.push(get_management_route(
            &detail,
            &format!("admin.policy.{operation}.get"),
            RouteAccess::PolicyRead,
        ));
        routes.push(get_management_route(
            &format!("{detail}/used-by"),
            &format!("admin.policy.{operation}.used_by"),
            RouteAccess::AdminRead,
        ));
        for (method, route, action) in [
            ("POST", base.as_str(), "create"),
            ("PATCH", detail.as_str(), "patch"),
        ] {
            routes.push(body_route(
                method,
                route,
                &format!("admin.policy.{operation}.{action}"),
                RouteAccess::AdminWrite,
                ResponseKind::ManagementEnvelope,
                ExitPolicy::ManagementOk,
                if path == "resources" {
                    vec!["/body/attributes".to_string()]
                } else {
                    Vec::new()
                },
            ));
            set_request_body_schema(
                &mut routes,
                method,
                route,
                resource_mutation_schema(
                    path == "resource-groups",
                    method == "PATCH",
                    resource_types,
                ),
            );
        }
        routes.push(no_body_route(
            "DELETE",
            &detail,
            &format!("admin.policy.{operation}.delete"),
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
        ));
        add_required_integer_query_params(&mut routes, "DELETE", &detail, &["expectedVersion"], 1);
    }
    let mut reveal = no_body_route(
        "POST",
        "/v1/admin/policy/resources/{id}/attributes/{attribute}/reveal",
        "admin.policy.resources.attribute.reveal",
        RouteAccess::AdminWrite,
        ResponseKind::ManagementEnvelope,
        ExitPolicy::ManagementOk,
    );
    reveal.sensitive_response_pointers = vec!["/result/value".to_string()];
    routes.push(reveal);
    for (path, operation, access) in [
        (
            "/v1/admin/policy/effective-access",
            "admin.policy.effective_access",
            RouteAccess::PolicyRead,
        ),
        (
            "/v1/tokens/effective-access",
            "tokens.effective_access",
            RouteAccess::UserManagement,
        ),
        (
            "/v1/admin/principals/{principal}/agent-token-effective-access",
            "admin.tokens.effective_access_principal_agent",
            RouteAccess::AdminRead,
        ),
    ] {
        routes.push(body_route(
            "POST",
            path,
            operation,
            access,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
            Vec::new(),
        ));
        let schema = if path == "/v1/admin/policy/effective-access" {
            json!({"type":"object","additionalProperties":false,"required":["service","actions","executionContexts","resources","credentialMode"],"properties":{
                "credentialMode":{"enum":["service","per_user"]},
                "service":service_name_schema(),"actions":{"type":"array","items":{"type":"string"},"minItems":1,"uniqueItems":true},
                "executionContexts":execution_contexts_schema(),"resources":resource_selection_schema()
            }})
        } else {
            agent_invoke_scopes_schema()
        };
        set_request_body_schema(&mut routes, "POST", path, schema);
        routes.last_mut().expect("preview route").result_schema =
            Some(effective_access_preview_schema());
    }
    routes
}

fn effective_access_preview_schema() -> Value {
    let selector = json!({"oneOf":[
        {"type":"object","additionalProperties":false,"required":["kind","value"],
            "properties":{"kind":{"enum":["exact","namespace"]},"value":{"type":"string"}}},
        {"type":"object","additionalProperties":false,"required":["kind"],"properties":{"kind":{"const":"all"}}}
    ]});
    let boundary = json!({"type":"object","additionalProperties":false,"required":["included","excluded"],
        "properties":{"included":{"type":"array","items":selector},"excluded":{"type":"array","items":selector}}});
    let clauses = json!({"type":"array","items":{"type":"object","additionalProperties":false,
    "required":["included","excluded"],"properties":{
        "included":{"type":"array","items":selector},"excluded":{"type":"array","items":selector},
        "excludedRequests":{"type":"array","items":boundary}
    }}});
    json!({"type":"object","additionalProperties":false,"required":["policyGeneration","access"],"properties":{
        "policyGeneration":{"type":"integer","minimum":0},
        "access":{"type":"array","items":{"type":"object","required":["service","action","executionContext","scope"],
            "properties":{"service":{"type":"string"},"action":{"type":"string"},"executionContext":{"type":"string"},
                "scope":{"enum":["resource","location","unscoped"]},"resourceType":{"type":"string"},
                "supplementalTo":{"type":"string"},"projectionStatus":{"enum":["complete","too_complex"]},
                "reasonCode":{"const":"resource_access_too_complex"}},
            "allOf":[{"if":{"properties":{"scope":{"const":"resource"}},"required":["scope"]},"then":{
                "required":["resourceType"],"properties":{"clauses":clauses},"oneOf":[
                    {"required":["clauses"],"not":{"anyOf":[{"required":["projectionStatus"]},{"required":["reasonCode"]}]}},
                    {"required":["supplementalTo","projectionStatus","clauses"],"properties":{"projectionStatus":{"const":"complete"}},"not":{"required":["reasonCode"]}},
                    {"required":["supplementalTo","projectionStatus","reasonCode"],"properties":{"projectionStatus":{"const":"too_complex"}},"not":{"required":["clauses"]}}
                ]
            }}]
        }}
    }})
}

fn policy_grant_schema(patch: bool) -> Value {
    let strings =
        json!({"type":"array","uniqueItems":true,"items":{"type":"string","minLength":1}});
    let mut properties = json!({
        "subjects":strings, "executionContexts":execution_contexts_schema(), "service":service_name_schema(),
        "actions":strings, "resources":resource_selection_schema(), "credentialMode":{"type":"string"},
        "priority":{"type":["integer","null"]}, "status":{"enum":["active","disabled"]},
        "description":{"type":["string","null"]}
    });
    let required = if patch {
        properties["expectedVersion"] = json!({"type":"integer","minimum":1});
        json!(["expectedVersion"])
    } else {
        properties["grantId"] = json!({"type":"string","minLength":1});
        json!([
            "subjects",
            "executionContexts",
            "service",
            "actions",
            "resources",
            "credentialMode"
        ])
    };
    json!({"type":"object","additionalProperties":false,"required":required,"properties":properties})
}

fn resource_mutation_schema(
    group: bool,
    patch: bool,
    resource_types: &agent_access_provider::ResourceTypeRegistry,
) -> Value {
    let type_ids = resource_types
        .ids()
        .map(|id| id.as_str().to_string())
        .collect::<Vec<_>>();
    let ids = json!({"type":"array","uniqueItems":true,"items":resource_id_schema()});
    let mut properties = if group {
        json!({"name":{"type":"string","minLength":1},"includedResourceIds":ids,"excludedResourceIds":ids})
    } else {
        json!({
            "displayName":{"type":["string","null"]},
            "browserUrl":{"type":["string","null"],"minLength":1,"maxLength":4096,"description":"Optional navigation URL, at most 4096 UTF-8 bytes, for a resource type with stable location identity. It must normalize to this resource's exact site, content kind and ID with the same coverage. It does not change access. Omission preserves the stored URL on update; null clears it."},
            "resourceType":{"type":"string","enum":type_ids},
            "selector":{"oneOf":[
                {"type":"object","additionalProperties":false,"required":["kind","value"],"properties":{"kind":{"enum":["exact","namespace","subtree"]},"value":{"type":"string","minLength":1}}},
                {"type":"object","additionalProperties":false,"required":["kind"],"properties":{"kind":{"const":"all"}}}
            ]},
            "allowedExecutionContexts":execution_contexts_schema(),"enabled":{"type":"boolean"},
            "attributes":{"type":"object","additionalProperties":{"type":"string","minLength":1,"maxLength":8192,"writeOnly":true},"writeOnly":true}
        })
    };
    let required = if patch {
        properties["expectedVersion"] = json!({"type":"integer","minimum":1});
        json!(["expectedVersion"])
    } else {
        properties["id"] = resource_id_schema();
        if group {
            json!(["name"])
        } else {
            json!(["resourceType", "selector", "allowedExecutionContexts"])
        }
    };
    let mut schema = json!({"type":"object","additionalProperties":false,"required":required,"properties":properties});
    if !group {
        let attribute_schema = |descriptor: &agent_access_provider::ResourceTypeDescriptor| {
            let properties = descriptor.attributes().iter().map(|attribute| (
                attribute.name().to_string(),
                json!({"type":"string","minLength":1,"maxLength":8192,"writeOnly":true,"description":attribute.description()}),
            )).collect::<serde_json::Map<_,_>>();
            json!({"type":"object","additionalProperties":false,"properties":properties,"writeOnly":true})
        };
        let properties =
            resource_types
                .descriptors()
                .flat_map(|descriptor| {
                    descriptor.attributes().iter().map(|attribute| (
                attribute.name().to_string(),
                json!({"type":"string","minLength":1,"maxLength":8192,"writeOnly":true}),
            ))
                })
                .collect::<serde_json::Map<_, _>>();
        schema["properties"]["attributes"] = json!({"type":"object","additionalProperties":false,"properties":properties,"writeOnly":true});
        let mut conditions = vec![json!({
            "if":{"required":["selector"],"properties":{"selector":{"properties":{"kind":{"enum":["all","namespace","subtree"]}}}}},
            "then":{"properties":{"attributes":{"maxProperties":0}}}
        })];
        for descriptor in resource_types.descriptors() {
            conditions.push(json!({
                "if":{"required":["resourceType"],"properties":{"resourceType":{"const":descriptor.id().as_str()}}},
                "then":{"properties":{"selector":{"properties":{"kind":{"enum":descriptor.selector_kinds()}}}}}
            }));
            conditions.push(json!({
                "if":{"required":["resourceType"],"properties":{"resourceType":{"const":descriptor.id().as_str()}}},
                "then":{"properties":{"attributes":attribute_schema(descriptor)}}
            }));
            let required = descriptor
                .attributes()
                .iter()
                .filter(|attribute| attribute.is_required())
                .map(|attribute| attribute.name())
                .collect::<Vec<_>>();
            if !patch && !required.is_empty() {
                conditions.push(json!({
                    "if":{"required":["resourceType","selector"],"properties":{"resourceType":{"const":descriptor.id().as_str()},"selector":{"properties":{"kind":{"const":"exact"}}}}},
                    "then":{"required":["attributes"],"properties":{"attributes":{"required":required}}}
                }));
            }
        }
        schema["allOf"] = Value::Array(conditions);
    }
    schema
}

fn managed_storage_status_schema() -> Value {
    json!({
        "description":"Local diagnostics sampled on the serving Broker. Static deployments have no managed storage.",
        "oneOf":[{"type":"null"},{"type":"object","additionalProperties":false,
            "required":["sampledAt","requestSnapshot","dataPool","policyConfirmation"],
            "properties":{
                "sampledAt":{"type":"string","format":"date-time"},
                "requestSnapshot":{"type":"object","additionalProperties":false,
                    "required":["state","fullReadAgeMs","dirtyKeys","reloadFailed",
                                "pollIntervalMs","refreshIntervalMs","maxAgeMs"],
                    "properties":{
                        "state":{"enum":["absent","present","expired"]},
                        "fullReadAgeMs":{"type":["integer","null"],"minimum":0},
                        "dirtyKeys":{"type":["integer","null"],"minimum":0},
                        "reloadFailed":{"type":"integer","minimum":0},
                        "pollIntervalMs":{"type":"integer","minimum":1000},
                        "refreshIntervalMs":{"type":"integer","minimum":1000},
                        "maxAgeMs":{"type":"integer","minimum":1000}
                    }},
                "dataPool":{"type":"object","additionalProperties":false,
                    "description":"Approximate ordinary data pool gauges, excluding dedicated connections.",
                    "required":["size","maxSize","available","waiting"],
                    "properties":{
                        "size":{"type":"integer","minimum":0},
                        "maxSize":{"type":"integer","minimum":1},
                        "available":{"type":"integer","minimum":0},
                        "waiting":{"type":"integer","minimum":0}
                    }},
                "policyConfirmation":{"oneOf":[{"type":"null"},{"type":"object","additionalProperties":false,
                    "required":["state","ageMs","maxAgeMs","available"],
                    "properties":{
                        "state":{"enum":["pending","confirmed","delayed","expired"]},
                        "available":{"type":"boolean"},
                        "ageMs":{"type":["integer","null"],"minimum":0},
                        "maxAgeMs":{"type":["integer","null"],"minimum":1000}
                    }}]}
            }
        }]
    })
}

fn admin_management_route_specs() -> Vec<HttpRouteSpec> {
    let mut routes = vec![
        get_management_route(
            "/v1/admin/store/status",
            "admin.store.status",
            RouteAccess::AdminRead,
        ),
        get_management_route(
            "/v1/admin/config/status",
            "admin.config.status",
            RouteAccess::AdminRead,
        ),
        no_body_route(
            "POST",
            "/v1/admin/config/reload",
            "admin.config.reload",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
        ),
        get_management_route(
            "/v1/admin/policy/status",
            "admin.policy.status",
            RouteAccess::PolicyRead,
        ),
        get_management_route(
            "/v1/admin/policy/catalog",
            "admin.policy.catalog",
            RouteAccess::PolicyRead,
        ),
    ];
    routes.extend(policy_admin_routes());
    routes.extend(principal_group_admin_routes());
    routes.extend(microsoft_directory_routes());
    routes.extend(right_token_credential_admin_routes());
    set_result_schema(
        &mut routes,
        "GET",
        "/v1/admin/store/status",
        json!({
            "type":"object","additionalProperties":false,
            "required":["location","schemaVersion","schemaChecksum","principals","groups",
                        "brokerTokens","rights","credentials","keyIdsInUse"],
            "properties":{
                "location":{"type":"object","additionalProperties":false,
                    "required":["type","deploymentId"],"properties":{
                        "type":{"const":"postgresql"},
                        "deploymentId":{"type":"string","format":"uuid"}
                    }},
                "schemaVersion":{"type":"string"},
                "schemaChecksum":{"type":"string"},
                "principals":{"type":"integer","minimum":0},
                "groups":{"type":"integer","minimum":0},
                "brokerTokens":{"type":"integer","minimum":0},
                "rights":{"type":"integer","minimum":0},
                "credentials":{"type":"integer","minimum":0},
                "keyIdsInUse":{"type":"array","items":{"type":"string"}}
            }
        }),
    );
    set_result_schema(
        &mut routes,
        "GET",
        "/v1/admin/config/status",
        json!({
            "type":"object","required":["ownership","managedStorage"],
            "properties":{"ownership":{
                "description":"Lease snapshot on the serving Broker. Static deployments have no managed lease.",
                "oneOf":[{"type":"null"},{"type":"object","additionalProperties":false,
                    "required":["role","generation","approvedConfigurationRevision",
                        "appliedConfigurationRevision","keySetRevision","admissionRevision",
                        "lastRenewalAgeMs","reconciliation"],
                    "properties":{
                        "role":{"const":"serving"},
                        "generation":{"type":"integer","minimum":1},
                        "approvedConfigurationRevision":{"type":"integer","minimum":1},
                        "appliedConfigurationRevision":{"type":"integer","minimum":1},
                        "keySetRevision":{"type":"integer","minimum":1},
                        "admissionRevision":{"type":"integer","minimum":1},
                        "lastRenewalAgeMs":{"type":"integer","minimum":0},
                        "reconciliation":{"enum":["complete","pending"]}
                    }
                }]
            },
            "nodeId":{"type":"string"},
            "policyGeneration":{"type":"integer","minimum":0},
            "managedStorage":managed_storage_status_schema()
            }
        }),
    );
    set_request_body_schema(
        &mut routes,
        "PUT",
        "/v1/admin/principals/{principal}/login-methods/local-password",
        json!({
            "type": "object", "additionalProperties": false,
            "required": ["password"],
            "properties": {
                "password": {"type": "string", "minLength": 1},
                "mustChangePassword": {"type": "boolean", "default": true}
            }
        }),
    );
    set_request_body_schema(
        &mut routes,
        "POST",
        "/v1/admin/principals/{principal}/login-methods/local-password/enable",
        json!({
            "type": "object", "additionalProperties": false,
            "required": ["password", "acknowledgeSeparateSignIn"],
            "properties": {
                "password": {"type": "string", "minLength": 1},
                "mustChangePassword": {"type": "boolean", "default": true},
                "acknowledgeSeparateSignIn": {"type": "boolean", "const": true}
            }
        }),
    );
    routes
}

fn policy_admin_routes() -> Vec<HttpRouteSpec> {
    let mut routes = vec![
        get_management_route(
            "/v1/admin/policy/grants",
            "admin.policy.grants.list",
            RouteAccess::PolicyRead,
        ),
        body_route(
            "POST",
            "/v1/admin/policy/grants",
            "admin.policy.grants.create",
            RouteAccess::PolicyWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
            Vec::new(),
        ),
        get_management_route(
            "/v1/admin/policy/grants/export",
            "admin.policy.grants.export",
            RouteAccess::AdminRead,
        ),
        body_route(
            "POST",
            "/v1/admin/policy/grants/validate",
            "admin.policy.grants.validate",
            RouteAccess::PolicyRead,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
            Vec::new(),
        ),
        get_management_route(
            "/v1/admin/policy/grants/{grant_ref}",
            "admin.policy.grants.inspect",
            RouteAccess::PolicyRead,
        ),
        body_route(
            "PATCH",
            "/v1/admin/policy/grants/{grant_ref}",
            "admin.policy.grants.patch",
            RouteAccess::PolicyWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
            Vec::new(),
        ),
        no_body_route(
            "DELETE",
            "/v1/admin/policy/grants/{grant_ref}",
            "admin.policy.grants.delete",
            RouteAccess::PolicyWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
        ),
        body_route(
            "POST",
            "/v1/admin/policy/grants/{grant_ref}/enable",
            "admin.policy.grants.enable",
            RouteAccess::PolicyWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
            Vec::new(),
        ),
        body_route(
            "POST",
            "/v1/admin/policy/grants/{grant_ref}/disable",
            "admin.policy.grants.disable",
            RouteAccess::PolicyWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
            Vec::new(),
        ),
        body_route(
            "POST",
            "/v1/admin/policy/grants/{grant_ref}/subjects",
            "admin.policy.grants.subjects.add",
            RouteAccess::PolicyWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
            Vec::new(),
        ),
        body_route(
            "POST",
            "/v1/admin/policy/grants/{grant_ref}/subjects/remove",
            "admin.policy.grants.subjects.remove",
            RouteAccess::PolicyWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
            Vec::new(),
        ),
        get_management_route(
            "/v1/admin/policy/service-managers",
            "admin.policy.service_managers.list",
            RouteAccess::AdminRead,
        ),
        no_body_route(
            "PUT",
            "/v1/admin/policy/services/{service}/managers/{principal}",
            "admin.policy.service_managers.grant",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
        ),
        no_body_route(
            "DELETE",
            "/v1/admin/policy/services/{service}/managers/{principal}",
            "admin.policy.service_managers.revoke",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
        ),
    ];
    set_query_params(
        &mut routes,
        "GET",
        "/v1/admin/policy/grants",
        vec![
            RouteParamSpec {
                name: "subject".to_string(),
                required: false,
                schema: json!({ "type": "string", "minLength": 1 }),
            },
            RouteParamSpec {
                name: "service".to_string(),
                required: false,
                schema: service_name_schema(),
            },
            RouteParamSpec {
                name: "executionContext".to_string(),
                required: false,
                schema: execution_context_schema(),
            },
            RouteParamSpec {
                name: "status".to_string(),
                required: false,
                schema: json!({ "type": "string", "enum": ["active", "disabled", "deleted"] }),
            },
        ],
    );
    set_query_params(
        &mut routes,
        "GET",
        "/v1/admin/policy/service-managers",
        vec![RouteParamSpec {
            name: "service".to_string(),
            required: false,
            schema: service_name_schema(),
        }],
    );
    for method in ["PUT", "DELETE"] {
        for (param, schema) in [
            ("service", service_name_schema()),
            (
                "principal",
                json!({ "type": "string", "minLength": 1, "maxLength": 256 }),
            ),
        ] {
            set_path_param_schema(
                &mut routes,
                method,
                "/v1/admin/policy/services/{service}/managers/{principal}",
                param,
                schema,
            );
        }
    }
    set_request_body_schema(
        &mut routes,
        "POST",
        "/v1/admin/policy/grants",
        policy_grant_schema(false),
    );
    set_request_body_schema(
        &mut routes,
        "PATCH",
        "/v1/admin/policy/grants/{grant_ref}",
        policy_grant_schema(true),
    );
    add_required_integer_query_params(
        &mut routes,
        "DELETE",
        "/v1/admin/policy/grants/{grant_ref}",
        &["expectedVersion"],
        1,
    );
    routes
}

fn microsoft_directory_routes() -> Vec<HttpRouteSpec> {
    let text = json!({"type":"string"});
    let nullable = json!({"type":["string","null"]});
    let object = |fields: &[(&str, Value)]| {
        let props: serde_json::Map<String, Value> = fields
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect();
        json!({"type":"object","additionalProperties":false,"required":props.keys().collect::<Vec<_>>(),"properties":props})
    };
    let group = object(&[("objectId", text.clone()), ("displayName", text.clone())]);
    let user_result = object(&[
        ("objectId", text.clone()),
        ("displayName", text.clone()),
        ("mail", nullable.clone()),
        ("userPrincipalName", nullable.clone()),
        ("accountEnabled", json!({"type":"boolean"})),
        ("linkedPrincipalId", nullable.clone()),
    ]);
    let group_result = object(&[
        ("objectId", text.clone()),
        ("displayName", text.clone()),
        ("mappedGroupId", nullable.clone()),
    ]);
    let member = object(&[
        ("objectId", text.clone()),
        ("displayName", text),
        ("mail", nullable.clone()),
        ("accountEnabled", json!({"type":"boolean"})),
        ("principalId", nullable),
    ]);
    let mut routes = Vec::new();
    for (path, operation, search, items) in [
        (
            "/v1/admin/directory/microsoft/users",
            "admin.directory.microsoft.users.search",
            true,
            user_result,
        ),
        (
            "/v1/admin/directory/microsoft/groups",
            "admin.directory.microsoft.groups.search",
            true,
            group_result,
        ),
        (
            "/v1/admin/directory/microsoft/groups/{object_id}/members",
            "admin.directory.microsoft.groups.members",
            false,
            member,
        ),
    ] {
        let mut route = get_management_route(path, operation, RouteAccess::AdminWrite);
        route.required_feature = Some(RouteFeature::MicrosoftDirectory);
        if search {
            route.query_params = vec![RouteParamSpec {
                name: "q".into(),
                required: true,
                schema: json!({"type":"string","minLength":2,"maxLength":100}),
            }];
            route.result_schema = Some(object(&[(
                "results",
                json!({"type":"array","maxItems":20,"items":items}),
            )]));
        } else {
            route.result_schema = Some(object(&[
                ("group", group.clone()),
                (
                    "count",
                    json!({"type":"integer","minimum":0,"maximum":10000}),
                ),
                (
                    "members",
                    json!({"type":"array","maxItems":10000,"items":items}),
                ),
            ]));
        }
        routes.push(route);
    }
    let mut refresh = no_body_route(
        "POST",
        "/v1/admin/groups/{group}/directory-refresh",
        "admin.groups.directory_refresh",
        RouteAccess::AdminWrite,
        ResponseKind::ManagementEnvelope,
        ExitPolicy::ManagementOk,
    );
    refresh.required_feature = Some(RouteFeature::MicrosoftDirectory);
    refresh.result_schema = Some(json!({"type":"array","items":object(&[
        ("bindingId",json!({"type":"string","format":"uuid"})),
        ("externalGroupId",json!({"type":"string","format":"uuid"})),
        ("groupId",json!({"type":"string"})),("status",json!({"enum":["active","disabled"]})),
        ("directoryName",json!({"type":["string","null"]})),("directoryRefreshedAt",json!({"type":["string","null"]})),("directoryError",json!({"type":["string","null"]})),
    ])}));
    routes.push(refresh);
    routes
}

fn principal_group_admin_routes() -> Vec<HttpRouteSpec> {
    let mut routes = vec![
        get_management_route(
            "/v1/admin/groups",
            "admin.groups.list",
            RouteAccess::AdminRead,
        ),
        body_route(
            "POST",
            "/v1/admin/groups",
            "admin.groups.create",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
            Vec::new(),
        ),
        get_management_route(
            "/v1/admin/groups/{group}",
            "admin.groups.inspect",
            RouteAccess::AdminRead,
        ),
        body_route(
            "PATCH",
            "/v1/admin/groups/{group}",
            "admin.groups.patch",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
            Vec::new(),
        ),
        get_management_route(
            "/v1/admin/groups/{group}/members",
            "admin.groups.members.list",
            RouteAccess::AdminRead,
        ),
        no_body_route(
            "PUT",
            "/v1/admin/groups/{group}/members/{principal}",
            "admin.groups.members.add",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
        ),
        no_body_route(
            "DELETE",
            "/v1/admin/groups/{group}/members/{principal}",
            "admin.groups.members.delete",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
        ),
        get_management_route(
            "/v1/admin/groups/{group}/external-group-bindings",
            "admin.groups.external_group_bindings.list",
            RouteAccess::AdminRead,
        ),
        body_route(
            "POST",
            "/v1/admin/groups/{group}/external-group-bindings",
            "admin.groups.external_group_bindings.create",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
            Vec::new(),
        ),
        body_route(
            "PATCH",
            "/v1/admin/groups/{group}/external-group-bindings/{binding}",
            "admin.groups.external_group_bindings.patch",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
            Vec::new(),
        ),
        no_body_route(
            "DELETE",
            "/v1/admin/groups/{group}/external-group-bindings/{binding}",
            "admin.groups.external_group_bindings.delete",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
        ),
        get_management_route(
            "/v1/admin/principals",
            "admin.principals.list",
            RouteAccess::AdminRead,
        ),
        body_route(
            "POST",
            "/v1/admin/principals",
            "admin.principals.create",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
            Vec::new(),
        ),
        get_management_route(
            "/v1/admin/principals/{principal}",
            "admin.principals.inspect",
            RouteAccess::AdminRead,
        ),
        body_route(
            "PATCH",
            "/v1/admin/principals/{principal}",
            "admin.principals.patch",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
            Vec::new(),
        ),
        no_body_route(
            "PUT",
            "/v1/admin/principals/{principal}/groups/{group}",
            "admin.principals.groups.add",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
        ),
        no_body_route(
            "DELETE",
            "/v1/admin/principals/{principal}/groups/{group}",
            "admin.principals.groups.delete",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
        ),
        body_route(
            "PATCH",
            "/v1/admin/principals/{principal}/access",
            "admin.principals.access.patch",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
            Vec::new(),
        ),
        get_management_route(
            "/v1/admin/principals/{principal}/identity-token",
            "admin.principals.identity_token.inspect",
            RouteAccess::AdminRead,
        ),
        body_route(
            "PUT",
            "/v1/admin/principals/{principal}/identity-token",
            "admin.principals.identity_token.set",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
            vec!["/body/token".to_string()],
        ),
        body_route(
            "PATCH",
            "/v1/admin/principals/{principal}/identity-token",
            "admin.principals.identity_token.patch",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
            Vec::new(),
        ),
        no_body_route(
            "DELETE",
            "/v1/admin/principals/{principal}/identity-token",
            "admin.principals.identity_token.remove",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
        ),
        no_body_route(
            "POST",
            "/v1/admin/principals/{principal}/identity-token/reveal",
            "admin.principals.identity_token.reveal",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
        ),
        no_body_route(
            "POST",
            "/v1/admin/principals/{principal}/identity-token/generate",
            "admin.principals.identity_token.generate",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
        ),
        get_management_route(
            "/v1/admin/principals/{principal}/identity-access",
            "admin.principals.identity_access.inspect",
            RouteAccess::AdminRead,
        ),
        body_route(
            "PATCH",
            "/v1/admin/principals/{principal}/identity-access",
            "admin.principals.identity_access.patch",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
            Vec::new(),
        ),
        get_management_route(
            "/v1/admin/principals/{principal}/identity-bindings",
            "admin.principals.identity_bindings.list",
            RouteAccess::AdminRead,
        ),
        body_route(
            "POST",
            "/v1/admin/principals/{principal}/identity-bindings",
            "admin.principals.identity_bindings.create",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
            Vec::new(),
        ),
        body_route(
            "PATCH",
            "/v1/admin/principals/{principal}/identity-bindings/{binding}",
            "admin.principals.identity_bindings.patch",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
            Vec::new(),
        ),
        no_body_route(
            "DELETE",
            "/v1/admin/principals/{principal}/identity-bindings/{binding}",
            "admin.principals.identity_bindings.delete",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
        ),
        get_management_route(
            "/v1/admin/principals/{principal}/application-access",
            "admin.principals.application_access.list",
            RouteAccess::AdminRead,
        ),
        body_route(
            "PATCH",
            "/v1/admin/principals/{principal}/application-access/{access}",
            "admin.principals.application_access.patch",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
            Vec::new(),
        ),
        no_body_route(
            "DELETE",
            "/v1/admin/principals/{principal}/application-access/{access}",
            "admin.principals.application_access.delete",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
        ),
        application_grant_remove_route(
            "/v1/admin/principals/{principal}/application-access/{access}/grants/{grant}",
            "admin.principals.application_access.grants.delete",
            RouteAccess::AdminWrite,
        ),
        get_management_route(
            "/v1/admin/principals/{principal}/login-methods",
            "admin.principals.login_methods.list",
            RouteAccess::AdminRead,
        ),
        body_route(
            "PUT",
            "/v1/admin/principals/{principal}/login-methods/local-password",
            "admin.principals.local_password.reset",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
            vec!["/body/password".to_string()],
        ),
        body_route(
            "POST",
            "/v1/admin/principals/{principal}/login-methods/local-password/enable",
            "admin.principals.local_password.enable",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
            vec!["/body/password".to_string()],
        ),
        no_body_route(
            "DELETE",
            "/v1/admin/principals/{principal}/login-methods/local-password",
            "admin.principals.local_password.disable",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
        ),
        no_body_route(
            "POST",
            "/v1/admin/principals/{principal}/login-methods/local-password/unlock",
            "admin.principals.local_password.unlock",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
        ),
        body_route(
            "PUT",
            "/v1/admin/principals/{principal}/login-methods/oidc/microsoft",
            "admin.principals.login_methods.oidc.microsoft.link",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
            Vec::new(),
        ),
        no_body_route(
            "DELETE",
            "/v1/admin/principals/{principal}/login-methods/oidc/microsoft",
            "admin.principals.login_methods.oidc.microsoft.unlink",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
        ),
        get_management_route(
            "/v1/admin/principals/{principal}/login-methods/oidc/microsoft/enrollment",
            "admin.principals.login_methods.oidc.microsoft.enrollment.inspect",
            RouteAccess::AdminRead,
        ),
        body_route(
            "POST",
            "/v1/admin/principals/{principal}/login-methods/oidc/microsoft/enrollment",
            "admin.principals.login_methods.oidc.microsoft.enrollment.create",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
            Vec::new(),
        ),
        body_route(
            "PATCH",
            "/v1/admin/principals/{principal}/login-methods/oidc/microsoft/enrollment",
            "admin.principals.login_methods.oidc.microsoft.enrollment.update",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
            Vec::new(),
        ),
        no_body_route(
            "DELETE",
            "/v1/admin/principals/{principal}/login-methods/oidc/microsoft/enrollment",
            "admin.principals.login_methods.oidc.microsoft.enrollment.cancel",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
        ),
        get_management_route(
            "/v1/admin/principals/{principal}/services",
            "admin.principals.services",
            RouteAccess::AdminRead,
        ),
        get_management_route(
            "/v1/admin/principals/{principal}/service-limits",
            "admin.principals.service_limits.list",
            RouteAccess::AdminRead,
        ),
        body_route(
            "PUT",
            "/v1/admin/principals/{principal}/service-limits/{service}",
            "admin.principals.service_limits.set",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
            Vec::new(),
        ),
        no_body_route(
            "DELETE",
            "/v1/admin/principals/{principal}/service-limits/{service}",
            "admin.principals.service_limits.clear",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
        ),
    ];
    set_request_body_schema(
        &mut routes,
        "POST",
        "/v1/admin/groups/{group}/external-group-bindings",
        external_group_binding_create_body_schema(),
    );
    set_request_body_schema(
        &mut routes,
        "PATCH",
        "/v1/admin/groups/{group}/external-group-bindings/{binding}",
        external_group_binding_patch_body_schema(),
    );
    set_request_body_schema(
        &mut routes,
        "PATCH",
        "/v1/admin/principals/{principal}/identity-access",
        json!({"type":"object", "additionalProperties":false, "required":["paused","expectedVersion"],
            "properties":{"paused":{"type":"boolean"}, "expectedVersion":{"type":"integer","minimum":1}}}),
    );
    set_request_body_schema(
        &mut routes,
        "POST",
        "/v1/admin/principals/{principal}/identity-bindings",
        json!({"type":"object", "additionalProperties":false, "required":["namespace","username"],
            "properties":{"namespace":identity_namespace_schema(), "username":identity_username_schema(),
                "readOnly":{"type":"boolean","default":false,"description":identity_read_only_description()}}}),
    );
    set_request_body_schema(
        &mut routes,
        "PATCH",
        "/v1/admin/principals/{principal}/identity-bindings/{binding}",
        identity_path_settings_body_schema("expectedVersion"),
    );
    set_request_body_schema(
        &mut routes,
        "PATCH",
        "/v1/admin/principals/{principal}/identity-token",
        identity_path_settings_body_schema("expectedRevision"),
    );
    add_required_integer_query_params(
        &mut routes,
        "DELETE",
        "/v1/admin/principals/{principal}/identity-bindings/{binding}",
        &["expectedVersion"],
        1,
    );
    set_request_body_schema(
        &mut routes,
        "PATCH",
        "/v1/admin/principals/{principal}/application-access/{access}",
        identity_path_settings_body_schema("expectedVersion"),
    );
    add_required_integer_query_params(
        &mut routes,
        "DELETE",
        "/v1/admin/principals/{principal}/application-access/{access}",
        &["expectedVersion"],
        1,
    );
    set_request_body_schema(
        &mut routes,
        "POST",
        "/v1/admin/groups",
        group_write_body_schema(false),
    );
    set_request_body_schema(
        &mut routes,
        "PATCH",
        "/v1/admin/groups/{group}",
        group_write_body_schema(true),
    );
    for route in &mut routes {
        route.result_schema = match route.operation.as_str() {
            "admin.groups.list" => {
                Some(json!({"type":"array", "items":group_record_schema(false)}))
            }
            "admin.groups.create" | "admin.groups.patch" => Some(group_record_schema(false)),
            "admin.groups.inspect" => Some(group_record_schema(true)),
            "admin.principals.service_limits.list" => {
                Some(json!({"type":"array", "items":effective_service_limit_schema()}))
            }
            "admin.principals.service_limits.set" | "admin.principals.service_limits.clear" => {
                Some(effective_service_limit_schema())
            }
            "admin.principals.login_methods.oidc.microsoft.enrollment.inspect" => Some(json!({
                "anyOf": [microsoft_enrollment_record_schema(), {"type":"null"}]
            })),
            "admin.principals.login_methods.oidc.microsoft.enrollment.create"
            | "admin.principals.login_methods.oidc.microsoft.enrollment.update" => {
                Some(microsoft_enrollment_record_schema())
            }
            "admin.principals.login_methods.oidc.microsoft.enrollment.cancel" => Some(json!({
                "type":"object", "additionalProperties":false,
                "required":["cancelled"], "properties":{"cancelled":{"const":true}}
            })),
            "admin.principals.identity_access.inspect"
            | "admin.principals.identity_access.patch" => Some(identity_access_schema()),
            "admin.principals.identity_bindings.list" => Some(json!({
                "title":"PrincipalIdentityBindingsResponse", "type":"object", "additionalProperties":false,
                "required":["bindings","configuredNamespaces"], "properties":{
                    "bindings":{"type":"array", "items":identity_binding_schema()},
                    "configuredNamespaces":{"type":"array", "items":{
                        "type":"object", "additionalProperties":false, "required":["namespace","credentialTransports"],
                        "properties":{"namespace":identity_namespace_schema(), "credentialTransports":{"type":"array","uniqueItems":true,
                            "items":{"enum":["authorization_user","caller_authorization"]}}}
                    }}
                }
            })),
            "admin.principals.identity_bindings.create"
            | "admin.principals.identity_bindings.patch" => Some(identity_binding_schema()),
            "admin.principals.application_access.list" => Some(application_access_list_schema()),
            "admin.principals.application_access.patch" => Some(application_access_schema()),
            "admin.principals.application_access.delete" => {
                Some(application_access_removed_schema())
            }
            "admin.principals.identity_bindings.delete" => {
                Some(json!({"type":"object", "additionalProperties":false,
                "required":["deleted"], "properties":{"deleted":{"const":true}}}))
            }
            "admin.principals.identity_token.inspect"
            | "admin.principals.identity_token.set"
            | "admin.principals.identity_token.patch"
            | "admin.principals.identity_token.generate"
            | "admin.principals.identity_token.remove" => Some(json!({
                "type":"object", "additionalProperties":false,
                "required":["principalId","configured","enabled","readOnly","revision","updatedAt"],
                "properties":{"principalId":{"type":"string"}, "configured":{"type":"boolean"},
                    "enabled":{"type":"boolean"}, "readOnly":{"type":"boolean"},
                    "revision":{"type":"integer","minimum":1}, "updatedAt":{"type":"string","format":"date-time"}}
            })),
            _ => route.result_schema.take(),
        };
    }
    for route in &mut routes {
        if route.operation == "admin.principals.identity_token.reveal" {
            route.sensitive_response_pointers = vec!["/result/token".to_string()];
        }
    }
    set_request_body_schema(
        &mut routes,
        "PUT",
        "/v1/admin/principals/{principal}/identity-token",
        json!({"type": "object", "additionalProperties": false, "required": ["token"],
            "properties": {"token": {"type": "string", "minLength": 32, "maxLength": 4096, "pattern": "^[!#$%&'*+.^_`|~0-9A-Za-z-]+$", "writeOnly": true}}}),
    );
    set_request_body_schema(
        &mut routes,
        "PUT",
        "/v1/admin/principals/{principal}/login-methods/oidc/microsoft",
        microsoft_oidc_link_body_schema(),
    );
    for method in ["POST", "PATCH"] {
        set_request_body_schema(
            &mut routes,
            method,
            "/v1/admin/principals/{principal}/login-methods/oidc/microsoft/enrollment",
            microsoft_enrollment_body_schema(method),
        );
    }
    set_query_params(
        &mut routes,
        "DELETE",
        "/v1/admin/principals/{principal}/login-methods/oidc/microsoft/enrollment",
        vec![
            RouteParamSpec {
                name: "enrollmentId".into(),
                required: true,
                schema: json!({"type":"string", "format":"uuid"}),
            },
            RouteParamSpec {
                name: "expectedRevision".into(),
                required: true,
                schema: json!({"type":"integer", "minimum":1}),
            },
        ],
    );
    set_request_body_schema(
        &mut routes,
        "PUT",
        "/v1/admin/principals/{principal}/service-limits/{service}",
        service_limit_put_body_schema(),
    );
    for method in ["PUT", "DELETE"] {
        set_path_param_schema(
            &mut routes,
            method,
            "/v1/admin/principals/{principal}/service-limits/{service}",
            "service",
            service_name_schema(),
        );
    }
    let role_schema =
        json!({"type":"string", "enum":["user", "auditor", "service_policy_manager", "admin"]});
    set_request_body_schema(
        &mut routes,
        "PATCH",
        "/v1/admin/principals/{principal}/access",
        json!({"type":"object", "additionalProperties":false, "minProperties":1,
            "properties":{"role":role_schema, "selfServiceEnabled":{"type":"boolean"}, "agentTokenIssuance":principal_agent_token_issuance_schema(),
                "accessKeyTypes":principal_access_key_types_schema()}}),
    );
    set_request_body_schema(
        &mut routes,
        "POST",
        "/v1/admin/principals",
        json!({"type":"object", "additionalProperties":false,
        "description":"Create a principal. A Microsoft directory pick or email enrollment creates a user with a Broker-generated usr-UUIDv4 principalId. Other accounts require an explicit principalId.",
        "properties":{
            "principalId":{"type":"string","minLength":1,"description":"Required for accounts created without microsoftEnrollment or microsoftUserObjectId."},
            "kind":{"type":"string","enum":["user","system","service_account"],"default":"user"},
            "displayName":{"type":["string","null"]}, "email":{"type":["string","null"]},
            "externalSubject":{"type":["string","null"]},
            "role":role_schema, "selfServiceEnabled":{"type":"boolean"},
            "agentTokenIssuance":principal_agent_token_issuance_schema(),
            "microsoftEnrollment":microsoft_enrollment_body_schema("POST"),
            "microsoftUserObjectId":{"type":"string","format":"uuid","description":"Microsoft user object ID. Requires directory integration."}
        },
        "if":{"required":["microsoftUserObjectId"]},
        "then":{"properties":{"kind":{"const":"user"},"principalId":false,"displayName":false,
            "email":false,"externalSubject":false,"microsoftEnrollment":false}},
        "else":{"if":{"required":["microsoftEnrollment"]},
            "then":{"properties":{"kind":{"const":"user"},"principalId":false}},
            "else":{"required":["principalId"]}}}),
    );
    routes
}

fn principal_agent_token_issuance_schema() -> Value {
    configured_agent_token_issuance_schema(true)
}

fn group_agent_token_issuance_schema() -> Value {
    configured_agent_token_issuance_schema(false)
}

fn configured_agent_token_issuance_schema(principal: bool) -> Value {
    let modes = if principal {
        vec!["inherit", "disabled", "read_only", "write_capable"]
    } else {
        vec!["disabled", "read_only", "write_capable"]
    };
    json!({
        "type":"object", "additionalProperties":false,
        "required":["mode", "allowedExecutionContexts"],
        "description": if principal {
            "Complete personal issuance policy. An explicit account setting replaces group contributions; inherit resolves the most permissive active group separately for each context. Existing tokens are unchanged."
        } else {
            "Complete group contribution to personal issuance permission, paired with its selected contexts. Disabled contributes no permission. Existing tokens are unchanged."
        },
        "properties":{
            "mode":{"type":"string", "enum":modes},
            "allowedExecutionContexts":{
                "type":"array", "maxItems":64, "uniqueItems":true,
                "items":execution_context_schema(),
                "description":"Exact configured context names, treated as a set. Required and nonempty for enabled modes; empty for inherit or disabled. New configured contexts are never added automatically."
            }
        },
        "if":{"properties":{"mode":{"enum":["inherit", "disabled"]}}},
        "then":{"properties":{"allowedExecutionContexts":{"maxItems":0}}},
        "else":{"properties":{"allowedExecutionContexts":{"minItems":1}}}
    })
}

fn access_key_types_list_schema(description: &str) -> Value {
    json!({
        "type":"array", "maxItems":crate::ACCESS_KEY_TYPES_MAX_ENTRIES, "uniqueItems":true,
        "items":execution_context_schema(), "description":description
    })
}

fn principal_access_key_types_schema() -> Value {
    json!({
        "type":"object", "additionalProperties":false, "required":["allow", "deny"],
        "description":"Complete choice, for each access key type, of whether the account may hold it. A configured access key type in deny is refused and one in allow is permitted, whatever the account's groups allow; one in neither list follows the account's active managed groups. An access_key_type cannot be in both lists. Withdrawing a type stops the account's existing access keys of that type.",
        "properties":{
            "allow":access_key_types_list_schema("Configured access key type IDs the account may hold, treated as a set. New configured access key types are never added automatically."),
            "deny":access_key_types_list_schema("Configured access key type IDs the account may not hold, treated as a set.")
        }
    })
}

fn group_access_key_types_schema() -> Value {
    json!({
        "type":"object", "additionalProperties":false, "required":["allow"],
        "description":"Complete list of the access key types this group lets its members hold, for members whose own setting names neither allow nor deny for the type. Only local membership of an active managed group counts, and a group cannot deny a type.",
        "properties":{
            "allow":access_key_types_list_schema("Configured access key type IDs, treated as a set. New configured access key types are never added automatically.")
        }
    })
}

fn group_auto_enrollment_schema() -> Value {
    json!({"type":"boolean", "description":"Automatically add missing persistent local membership in this enabled group at the first successful Microsoft sign-in of a principal created after the enrollment migration, including email-precreated, Object-ID-linked and JIT accounts. Existing principals are migration-marked processed without backfill. Later sign-ins and unlink/re-enrollment never re-add removed membership; clearing the setting does not remove memberships."})
}

fn group_write_body_schema(patch: bool) -> Value {
    let mut schema = json!({
        "type":"object", "additionalProperties":false,
        "properties":{
            "displayName":{"type":["string","null"]},
            "description":{"type":["string","null"]},
            "agentTokenIssuance":group_agent_token_issuance_schema(),
            "accessKeyTypes":group_access_key_types_schema(),
            "autoEnrollNewMicrosoftUsers":group_auto_enrollment_schema()
        }
    });
    if patch {
        schema["minProperties"] = json!(1);
        schema["properties"]["status"] = json!({"enum":["active","disabled"]});
    } else {
        schema["properties"]["externalGroupId"] = json!({"type":"string","format":"uuid"});
        schema["required"] = json!(["groupId"]);
        schema["properties"]["groupId"] = json!({"type":"string","minLength":1});
        schema["properties"]["autoEnrollNewMicrosoftUsers"]["default"] = json!(false);
        schema["properties"]["agentTokenIssuance"]["default"] =
            json!({"mode":"disabled", "allowedExecutionContexts":[]});
        schema["properties"]["accessKeyTypes"]["default"] = json!({"allow":[]});
    }
    schema
}

fn group_record_schema(detail: bool) -> Value {
    let mut schema = json!({
        "type":"object", "additionalProperties":false,
        "required":["groupId","displayName","description","status","agentTokenIssuance","accessKeyTypes","autoEnrollNewMicrosoftUsers",
            "createdAt","createdBy","updatedAt","updatedBy","disabledAt","memberCount"],
        "properties":{
            "groupId":{"type":"string"}, "displayName":{"type":["string","null"]},
            "description":{"type":["string","null"]}, "status":{"enum":["active","disabled"]},
            "agentTokenIssuance":group_agent_token_issuance_schema(),
            "accessKeyTypes":group_access_key_types_schema(),
            "autoEnrollNewMicrosoftUsers":group_auto_enrollment_schema(),
            "createdAt":{"type":["string","null"]}, "createdBy":{"type":["string","null"]},
            "updatedAt":{"type":["string","null"]}, "updatedBy":{"type":["string","null"]},
            "linked":{"type":"boolean"}, "localMemberCount":{"type":"integer","minimum":0}, "failingMappingCount":{"type":"integer","minimum":0},
            "disabledAt":{"type":["string","null"]}, "memberCount":{"type":"integer","minimum":0}
        }
    });
    if detail {
        for field in ["members", "policyReferenceSections"] {
            schema["required"]
                .as_array_mut()
                .expect("required array")
                .push(json!(field));
            schema["properties"][field] = json!({"type":"array","items":{"type":"object"}});
        }
    }
    schema
}

fn identity_namespace_schema() -> Value {
    json!({"type":"string", "minLength":1, "maxLength":128, "pattern":"^[A-Za-z0-9._\\-]{1,128}$"})
}

fn identity_username_schema() -> Value {
    json!({"type":"string", "minLength":1, "maxLength":128, "pattern":"^[A-Za-z0-9._@+-]+$",
        "description":"Exact, case-sensitive username. No trimming, normalization, account lookup or enrollment is implied."})
}

/// The documented failures of the trusted-identity administration routes
/// that change or read access-path settings.
fn identity_management_error_responses(
    operation: &str,
) -> Option<[(&'static str, &'static str); 6]> {
    let (input, not_found, conflict) = if operation == "admin.principals.identity_token.patch" {
        (
            "Invalid or missing fields, or a principal that is not a managed human; input_invalid.",
            "Unknown principal; principal_not_found.",
            "Stale expectedRevision (identity_version_conflict). Reload the metadata before a new mutation.",
        )
    } else if operation.starts_with("admin.principals.identity_access.")
        || operation.starts_with("admin.principals.identity_bindings.")
    {
        (
            "Invalid fields, username or configured namespace; input_invalid.",
            "Unknown principal or binding owned by another principal; principal_not_found or identity_binding_not_found.",
            "Stale expectedVersion (identity_version_conflict) or reserved namespace/username (identity_binding_conflict). Reload state before a new mutation.",
        )
    } else {
        return None;
    };
    Some([
        ("400", input),
        ("401", "Management authentication required."),
        (
            "403",
            "Administrator mutation or admin/auditor metadata access denied; browser writes require CSRF.",
        ),
        ("404", not_found),
        ("409", conflict),
        (
            "503",
            "Managed storage or mandatory audit preflight is unavailable.",
        ),
    ])
}

fn identity_read_only_description() -> &'static str {
    "Limits this access path to actions currently classified as reads; grants still decide which actions the person has."
}

/// A partial change to one access path's Enabled and Read-only settings,
/// fenced by `version_field`. At least one setting is required.
fn identity_path_settings_body_schema(version_field: &str) -> Value {
    json!({"type":"object", "additionalProperties":false, "required":[version_field],
        "anyOf":[{"required":["enabled"]}, {"required":["readOnly"]}],
        "properties":{"enabled":{"type":"boolean"},
            "readOnly":{"type":"boolean","description":identity_read_only_description()},
            version_field:{"type":"integer","minimum":1}}})
}

fn identity_access_schema() -> Value {
    json!({"type":"object", "additionalProperties":false,
        "required":["principalId","incarnation","paused","version","updatedAt","updatedBy"],
        "properties":{"principalId":{"type":"string"}, "incarnation":{"type":"string"},
            "paused":{"type":"boolean","description":"Blocks trusted username and fingerprint access; independent Broker tokens and sign-in remain available."},
            "version":{"type":"integer","minimum":1}, "updatedAt":{"type":"string","format":"date-time"}, "updatedBy":{"type":"string"}}})
}

fn identity_binding_schema() -> Value {
    json!({"type":"object", "additionalProperties":false,
        "required":["bindingId","principalId","namespace","username","enabled","readOnly","version","createdAt","createdBy","updatedAt","updatedBy","namespaceAvailable"],
        "properties":{"bindingId":{"type":"string","format":"uuid"}, "principalId":{"type":"string"},
            "namespace":identity_namespace_schema(), "username":identity_username_schema(), "enabled":{"type":"boolean"},
            "readOnly":{"type":"boolean"},
            "version":{"type":"integer","minimum":1}, "createdAt":{"type":"string","format":"date-time"}, "createdBy":{"type":"string"},
            "updatedAt":{"type":"string","format":"date-time"}, "updatedBy":{"type":"string"}, "namespaceAvailable":{"type":"boolean"}}})
}

/// A per-principal service invocation limit override, bounded like
/// `[limits.invocations]` configuration.
fn service_limit_put_body_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["requests", "windowSeconds"],
        "properties": {
            "requests": {
                "type": "integer",
                "minimum": crate::INVOCATION_LIMIT_MIN_REQUESTS,
                "maximum": crate::INVOCATION_LIMIT_MAX_REQUESTS
            },
            "windowSeconds": {
                "type": "integer",
                "minimum": crate::INVOCATION_LIMIT_MIN_WINDOW_SECONDS,
                "maximum": crate::INVOCATION_LIMIT_MAX_WINDOW_SECONDS
            }
        }
    })
}

fn caller_service_limit_schema() -> Value {
    let mut schema = service_limit_put_body_schema();
    schema["required"] = json!(["service", "requests", "windowSeconds"]);
    schema["properties"]["service"] = service_name_schema();
    schema
}

fn effective_service_limit_schema() -> Value {
    let mut schema = caller_service_limit_schema();
    schema["required"] = json!(["service", "requests", "windowSeconds", "source"]);
    schema["properties"]["source"] = json!({
        "type": "string",
        "enum": ["principal", "service", "default"],
        "description": "The principal override, the configured or imported service limit, or the configured or built-in default."
    });
    schema
}

fn external_group_binding_create_body_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["externalGroupId"],
        "properties": {
            "externalGroupId": { "type": "string", "format": "uuid" }
        }
    })
}

fn external_group_binding_patch_body_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["status"],
        "properties": {
            "status": { "enum": ["active", "disabled"] }
        }
    })
}

fn microsoft_enrollment_body_schema(method: &str) -> Value {
    let mut properties = serde_json::Map::new();
    let mut required = Vec::new();
    if method != "POST" {
        properties.insert(
            "enrollmentId".into(),
            json!({"type":"string", "format":"uuid"}),
        );
        properties.insert(
            "expectedRevision".into(),
            json!({"type":"integer", "minimum":1}),
        );
        required.extend(["enrollmentId", "expectedRevision"]);
    }
    properties.insert("email".into(), json!({
        "type":"string", "minLength":1,
        "description":"Pending Microsoft token email to match. Surrounding whitespace is trimmed and ASCII letters are lowercased. Must be email-shaped with a dotted domain, contain no control characters, and fit 320 UTF-8 bytes. Independent of profile email; no UPN fallback."
    }));
    required.push("email");
    json!({"type":"object", "description":"Pending Microsoft email enrollment. Refused while directory integration is on.",
           "additionalProperties":false, "required":required, "properties":properties})
}

fn microsoft_enrollment_record_schema() -> Value {
    json!({
        "type":"object", "additionalProperties":false,
        "required":["enrollmentId","principalId","tenantId","matchEmail","revision","createdAt","updatedAt","createdBy","updatedBy"],
        "properties":{
            "enrollmentId":{"type":"string","format":"uuid"},
            "principalId":{"type":"string"}, "tenantId":{"type":"string","format":"uuid"},
            "matchEmail":{"type":"string"}, "revision":{"type":"integer","minimum":1},
            "createdAt":{"type":"string","format":"date-time"}, "updatedAt":{"type":"string","format":"date-time"},
            "createdBy":{"type":"string"}, "updatedBy":{"type":"string"}
        }
    })
}

fn microsoft_oidc_link_body_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["userObjectId"],
        "properties": {
            "userObjectId": { "type": "string", "format": "uuid" }
        }
    })
}

fn right_token_credential_admin_routes() -> Vec<HttpRouteSpec> {
    let mut routes = vec![
        get_management_route(
            "/v1/admin/principals/{principal}/credentials",
            "admin.principals.credentials.list",
            RouteAccess::AdminRead,
        ),
        get_management_route(
            "/v1/admin/principals/{principal}/credentials/targets",
            "admin.principals.credentials.targets",
            RouteAccess::AdminRead,
        ),
        get_management_route(
            "/v1/admin/principals/{principal}/agent-token-options",
            "admin.principals.agent_tokens.options",
            RouteAccess::AdminRead,
        ),
        get_management_route(
            "/v1/admin/principals/{principal}/agent-tokens",
            "admin.principals.agent_tokens.list",
            RouteAccess::AdminRead,
        ),
        body_route(
            "POST",
            "/v1/admin/principals/{principal}/agent-tokens",
            "admin.principals.agent_tokens.issue",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
            Vec::new(),
        ),
        get_management_route(
            "/v1/admin/principals/{principal}/agent-tokens/{token_id}",
            "admin.principals.agent_tokens.inspect",
            RouteAccess::AdminRead,
        ),
        no_body_route(
            "DELETE",
            "/v1/admin/principals/{principal}/agent-tokens/{token_id}",
            "admin.principals.agent_tokens.revoke",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
        ),
        no_body_route(
            "POST",
            "/v1/admin/principals/{principal}/agent-tokens/{token_id}/pause",
            "admin.principals.agent_tokens.pause",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
        ),
        no_body_route(
            "POST",
            "/v1/admin/principals/{principal}/agent-tokens/{token_id}/resume",
            "admin.principals.agent_tokens.resume",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
        ),
        body_route(
            "POST",
            "/v1/admin/principals/{principal}/tokens",
            "admin.principals.tokens.issue",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
            Vec::new(),
        ),
        get_management_route(
            "/v1/admin/principals/{principal}/credentials/connections/{connection}",
            "admin.principals.credentials.inspect",
            RouteAccess::AdminRead,
        ),
        body_route(
            "PUT",
            "/v1/admin/principals/{principal}/credentials/connections/{connection}",
            "admin.principals.credentials.put",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
            vec!["/body/secret".to_string()],
        ),
        no_body_route(
            "DELETE",
            "/v1/admin/principals/{principal}/credentials/connections/{connection}",
            "admin.principals.credentials.delete",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
        ),
        body_route(
            "POST",
            "/v1/admin/principals/{principal}/credentials/connections/{connection}/verify",
            "admin.principals.credentials.verify",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
            Vec::new(),
        ),
        get_management_route(
            "/v1/admin/principals/{principal}/credentials/connections/{connection}/input-schema",
            "admin.principals.credentials.input_schema",
            RouteAccess::AdminRead,
        ),
        get_management_route(
            "/v1/admin/rights",
            "admin.rights.list",
            RouteAccess::AdminRead,
        ),
        body_route(
            "POST",
            "/v1/admin/rights",
            "admin.rights.grant",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
            Vec::new(),
        ),
        no_body_route(
            "DELETE",
            "/v1/admin/rights/{right_id}",
            "admin.rights.revoke",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
        ),
        get_management_route(
            "/v1/admin/tokens",
            "admin.tokens.list",
            RouteAccess::AdminRead,
        ),
        get_management_route(
            "/v1/admin/tokens/{token_id}",
            "admin.tokens.inspect",
            RouteAccess::AdminRead,
        ),
        no_body_route(
            "DELETE",
            "/v1/admin/tokens/{token_id}",
            "admin.tokens.revoke",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
        ),
        no_body_route(
            "POST",
            "/v1/admin/tokens/{token_id}/pause",
            "admin.tokens.pause",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
        ),
        no_body_route(
            "POST",
            "/v1/admin/tokens/{token_id}/resume",
            "admin.tokens.resume",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
        ),
        get_management_route(
            "/v1/admin/credentials",
            "admin.credentials.list",
            RouteAccess::AdminRead,
        ),
        body_route(
            "POST",
            "/v1/admin/credentials/rewrap",
            "admin.credentials.rewrap",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
            Vec::new(),
        ),
        get_management_route(
            "/v1/admin/credentials/{credential_id}",
            "admin.credentials.inspect",
            RouteAccess::AdminRead,
        ),
        no_body_route(
            "DELETE",
            "/v1/admin/credentials/{credential_id}",
            "admin.credentials.delete",
            RouteAccess::AdminWrite,
            ResponseKind::ManagementEnvelope,
            ExitPolicy::ManagementOk,
        ),
    ];
    add_query_params(
        &mut routes,
        "GET",
        "/v1/admin/principals/{principal}/agent-tokens",
        &["includeRevoked", "includeExpired"],
    );
    set_query_params(
        &mut routes,
        "GET",
        "/v1/admin/principals/{principal}/credentials/connections/{connection}/input-schema",
        vec![credential_input_schema_profile_param()],
    );
    set_request_body_schema(
        &mut routes,
        "PUT",
        "/v1/admin/principals/{principal}/credentials/connections/{connection}",
        credential_put_body_schema(),
    );
    set_request_body_schema(
        &mut routes,
        "POST",
        "/v1/admin/principals/{principal}/credentials/connections/{connection}/verify",
        credential_verify_body_schema(),
    );
    routes
        .iter_mut()
        .find(|route| route.operation == "admin.principals.credentials.verify")
        .expect("credential verification route")
        .body_required = false;
    set_result_schema(
        &mut routes,
        "GET",
        "/v1/admin/principals/{principal}/credentials",
        personal_credentials_result_schema(),
    );
    for method in ["GET", "PUT"] {
        set_result_schema(
            &mut routes,
            method,
            "/v1/admin/principals/{principal}/credentials/connections/{connection}",
            credential_row_schema(),
        );
    }
    set_result_schema(
        &mut routes,
        "GET",
        "/v1/admin/credentials",
        json!({"type": "array", "items": credential_row_schema()}),
    );
    set_result_schema(
        &mut routes,
        "GET",
        "/v1/admin/credentials/{credential_id}",
        credential_row_schema(),
    );
    set_result_schema(
        &mut routes,
        "GET",
        "/v1/admin/principals/{principal}/credentials/targets",
        credential_targets_result_schema(),
    );
    add_query_params(&mut routes, "GET", "/v1/admin/tokens", &["principal"]);
    add_query_params(&mut routes, "GET", "/v1/admin/credentials", &["principal"]);
    set_request_body_schema(
        &mut routes,
        "POST",
        "/v1/admin/principals/{principal}/agent-tokens",
        agent_token_issue_body_schema(),
    );
    set_request_body_schema(
        &mut routes,
        "POST",
        "/v1/admin/principals/{principal}/tokens",
        admin_token_issue_body_schema(),
    );
    routes
}

fn add_query_params(routes: &mut [HttpRouteSpec], method: &str, route: &str, params: &[&str]) {
    if let Some(spec) = routes
        .iter_mut()
        .find(|spec| spec.method == method && spec.route == route)
    {
        spec.query_params = params
            .iter()
            .map(|param| route_param(param, false))
            .collect();
    }
}

fn set_query_params(
    routes: &mut [HttpRouteSpec],
    method: &str,
    route: &str,
    params: Vec<RouteParamSpec>,
) {
    if let Some(spec) = routes
        .iter_mut()
        .find(|spec| spec.method == method && spec.route == route)
    {
        spec.query_params = params;
    }
}

fn set_path_param_schema(
    routes: &mut [HttpRouteSpec],
    method: &str,
    route: &str,
    param: &str,
    schema: Value,
) {
    if let Some(path_param) = routes
        .iter_mut()
        .find(|spec| spec.method == method && spec.route == route)
        .and_then(|spec| {
            spec.path_params
                .iter_mut()
                .find(|candidate| candidate.name == param)
        })
    {
        path_param.schema = schema;
    }
}

fn service_name_schema() -> Value {
    json!({ "type": "string", "pattern": "^[a-z][a-z0-9_-]{0,62}$" })
}

fn execution_context_schema() -> Value {
    json!({ "type": "string", "pattern": "^[a-z][a-z0-9_-]{0,63}$" })
}

fn set_request_body_schema(routes: &mut [HttpRouteSpec], method: &str, route: &str, schema: Value) {
    if let Some(spec) = routes
        .iter_mut()
        .find(|spec| spec.method == method && spec.route == route)
    {
        spec.request_body_schema = Some(schema);
    }
}

fn set_result_schema(routes: &mut [HttpRouteSpec], method: &str, route: &str, schema: Value) {
    if let Some(spec) = routes
        .iter_mut()
        .find(|spec| spec.method == method && spec.route == route)
    {
        spec.result_schema = Some(schema);
    }
}

/// The consuming services of a credential connection the caller is
/// entitled to.
fn connection_consumers_schema() -> Value {
    json!({
        "type": "array",
        "description": "Consuming services the caller (or, on administrator routes, the principal) holds a per_user grant on, in service ID order.",
        "items": {
            "type": "object", "additionalProperties": false,
            "required": ["service", "displayName", "credentialVerificationInputs", "credentialVerificationSupported"],
            "properties": {
                "service": {"type": "string"},
                "displayName": {"type": "string"},
                "credentialVerificationSupported": {"type":"boolean", "description":"Whether this service supports active credential verification, independently of required verification inputs."},
                "credentialVerificationInputs": {
                    "type": "array", "items": {"type": "string"},
                    "description": "Additional verification inputs. A Git gateway uses repository, a private project check uses projectKey, and a job check uses controller and job."
                },
                "credentialVerificationControllers": {
                    "type": "array", "items": service_name_schema(), "uniqueItems": true,
                    "description": "Configured controller aliases the token owner may use for job verification under applicable per_user grants. Each submitted job is authorized when verification runs."
                }
            }
        }
    })
}

fn credential_put_body_schema() -> Value {
    json!({
        "type": "object", "additionalProperties": false, "required": ["secret"],
        "properties": {
            "profile": {"type": "string", "description": "The token profile to store, one of the connection's tokenProfiles for the owner. Required when the connection accepts several; when it accepts one, optional but must equal it."},
            "secret": {"type": "object", "description": "The fields of the chosen profile's input schema."},
            "metadata": {
                "type": "object", "additionalProperties": false,
                "description": "Public metadata, at most 8192 bytes. Omit both expiration fields if unknown. Every replacement requires the complete secret.",
                "not": {"required": ["expiresAt", "neverExpires"]},
                "properties": {
                    "displayName": {"type": ["string", "null"], "description": "At most 256 bytes."},
                    "description": {"type": ["string", "null"], "description": "At most 2048 bytes."},
                    "source": {},
                    "expiresAt": {"type": ["string", "null"], "format": "date-time", "description": "Broker cutoff with an RFC 3339 offset and up to nine fractional digits. Null means unknown."},
                    "neverExpires": {"const": true, "description": "Explicitly declare no expiration."}
                }
            }
        }
    })
}

fn credential_row_schema() -> Value {
    json!({
        "type": "object",
        "required": ["credentialId", "metadata", "expiration"],
        "properties": {
            "credentialId": {"type": "string"},
            "metadata": {"type": "object", "description": "Public metadata as stored, including the original cutoff when supplied."},
            "expiration": {
                "enum": ["unknown", "never", "scheduled", "expiring_soon", "expired"],
                "description": "Computed at read time. A malformed saved cutoff is unknown and blocks use until replacement."
            }
        }
    })
}

fn credential_verify_body_schema() -> Value {
    json!({
        "type": "object", "additionalProperties": false,
        "dependentRequired": {"controller": ["job"], "job": ["controller"]},
        "not": {"anyOf": [
            {"required": ["repository", "projectKey"]},
            {"required": ["repository", "controller"]},
            {"required": ["projectKey", "controller"]}
        ]},
        "properties": {
            "service": {"type": "string", "description": "The consuming service whose probe verifies the token as the credential owner. The default selects an eligible consumer for the supplied inputs."},
            "repository": {"type": "string", "description": "The repository a Git gateway probe fetches under the owner's repo.fetch policy."},
            "projectKey": {"type": "string", "description": "The exact key of a private project covered by the owner's per_user grant."},
            "controller": {
                "type": "string", "pattern": "^[a-z][a-z0-9_-]{0,62}$",
                "description": "The configured controller alias for verifying job access."
            },
            "job": {
                "type": "string", "minLength": 1,
                "description": "The exact full job path under controller, covered by the owner's per_user grant."
            }
        }
    })
}

/// The input-schema route's `profile` query parameter.
fn credential_input_schema_profile_param() -> RouteParamSpec {
    RouteParamSpec {
        name: "profile".to_string(),
        required: false,
        schema: json!({
            "type": "string",
            "description": "The token profile whose form to return, one of the connection's tokenProfiles for the owner. Required when the connection accepts several."
        }),
    }
}

fn credential_input_schema_schema() -> Value {
    json!({
        "type": "object", "additionalProperties": false,
        "required": ["connection", "profile", "credentialKind", "fields"],
        "properties": {
            "connection": {"type": "string"},
            "profile": {"type": "string"},
            "credentialKind": {"type": "string"},
            "fields": {"type": "array", "items": {"type": "object"}},
            "inputPolicy": {"enum": ["token_header", "http_basic", "command_stdin"]}
        }
    })
}

/// The token profiles a connection accepts from the principal, in
/// configuration order.
fn token_profiles_schema() -> Value {
    json!({
        "type": "array",
        "description": "The token profiles the principal may store, in configuration order: the connection's token_profiles, or its only possible type when it sets neither a list nor oauth; for a service account or system principal, service_account_token_profiles when set. A put names one as profile when there are several.",
        "items": {
            "type": "object", "additionalProperties": false,
            "required": ["profile", "label", "credentialKind", "inputSchema"],
            "properties": {
                "profile": {"type": "string"},
                "label": {"type": ["string", "null"], "description": "The name a consuming service declares for the profile; show the profile when null."},
                "credentialKind": {"type": "string"},
                "inputSchema": credential_input_schema_schema()
            }
        }
    })
}

fn credential_targets_result_schema() -> Value {
    json!({
        "type": "array",
        "description": "Credential connections whose token can be stored now: the connection selects the token method for the principal's kind and, for Broker-issued callers, the principal holds a per_user grant on a consuming service.",
        "items": {
            "type": "object", "additionalProperties": false,
            "required": ["connection", "displayName", "consumers", "otherConsumers", "tokenProfiles"],
            "properties": {
                "connection": {"type": "string"},
                "displayName": {"type": "string"},
                "consumers": connection_consumers_schema(),
                "otherConsumers": {"type": "integer", "minimum": 0},
                "tokenProfiles": token_profiles_schema()
            }
        }
    })
}

/// What the Broker knows about revoking an owner's ended OAuth token
/// families of one registration at the provider.
fn remote_revocation_schema() -> Value {
    json!({
        "enum":["not_requested","pending","revoked","failed","unconfirmed"],
        "description":"Remote revocation of the owner's ended token families for the registration (disconnected, replaced by a reconnect or account replacement, ended by an uncertain refresh or by disablement), never of its current connection, most severe first: unconfirmed (a successor the Broker never learned may exist; revoke the application at the provider), failed (a known token could not be revoked), pending (in progress), revoked (every known token revoked and no unknown successor can exist), not_requested (nothing kept for revocation, as for dialects that do not revoke). Local access ends at disconnect whatever this reports."
    })
}

fn personal_credentials_result_schema() -> Value {
    let mut active = credential_row_schema();
    active["type"] = json!(["object", "null"]);
    active["description"] = json!(
        "The active token's metadata, keyed by connection, with its stored profile and that profile's label (null when no consumer declares one)."
    );
    json!({
        "type": "object", "additionalProperties": false,
        "required": ["connections", "retained"],
        "properties": {
            "connections": {
                "type": "array",
                "description": "Credential connections the principal is entitled to through a consuming service, plus any connection whose active token the principal still owns, plus any OAuth connection whose remoteRevocation is pending, failed or unconfirmed.",
                "items": {
                    "type": "object", "additionalProperties": false,
                    "required": ["connection", "displayName", "method", "consumers", "otherConsumers", "tokenProfiles", "registration", "remoteRevocation", "credential"],
                    "properties": {
                        "connection": {"type": "string"},
                        "displayName": {"type": "string"},
                        "method": {"enum": ["token", "oauth", "unavailable"]},
                        "consumers": connection_consumers_schema(),
                        "otherConsumers": {"type": "integer", "minimum": 0},
                        "tokenProfiles": token_profiles_schema(),
                        "registration": {"type": ["string", "null"]},
                        "remoteRevocation": {"enum": [null, "not_requested", "pending", "revoked", "failed", "unconfirmed"], "description": "For the OAuth method, the registration's remote revocation state as GET /v1/oauth/connections reports it; null for other methods or when OAuth is inactive."},
                        "credential": active
                    }
                }
            },
            "retained": {
                "type": "array",
                "description": "Stored rows the current configuration does not select, read-only, each with its stored profile and that profile's label (null when no consumer of its connection declares one); delete them by credentialId.",
                "items": credential_row_schema()
            }
        }
    })
}

fn execution_contexts_schema() -> Value {
    json!({
        "type": "array",
        "minItems": 1,
        "maxItems": 64,
        "uniqueItems": true,
        "items": {
            "type": "string",
            "pattern": "^[a-z][a-z0-9_-]{0,63}$"
        }
    })
}

fn allowed_services_schema() -> Value {
    json!({
        "type": "array",
        "minItems": 1,
        "uniqueItems": true,
        "items": {
            "type": "string",
            "pattern": "^[a-z][a-z0-9_-]{0,62}$"
        }
    })
}

fn resource_id_schema() -> Value {
    json!({"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9._-]{1,128}$","not":{"enum":[".",".."]}})
}

fn resource_selection_schema() -> Value {
    let ids = json!({"type":"array", "uniqueItems":true, "items":resource_id_schema()});
    json!({"type":"object","additionalProperties":false,"properties":{
        "resourceIds":ids,"resourceGroupIds":ids
    }})
}

fn service_restrictions_schema() -> Value {
    json!({
        "type":"object", "minProperties":1, "propertyNames":service_name_schema(),
        "additionalProperties": {
            "type":"object", "additionalProperties":false, "required":["actions"],
            "properties": {
                "actions":{"type":"array","minItems":1,"uniqueItems":true,
                    "items":{"type":"string","pattern":"^[a-z][a-z0-9_-]*(\\.[a-z][a-z0-9_-]*)*$"}},
                "resources":resource_selection_schema()
            }
        }
    })
}

fn agent_invoke_scopes_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["allowedExecutionContexts", "readOnly"],
        "properties": {
            "readOnly": {"type":"boolean", "description":"Immutable token ceiling: true permits only actions currently classified as reads, intersected with current grants and the other token restrictions."},
            "allowedExecutionContexts": execution_contexts_schema(),
            "allowedServices": allowed_services_schema(),
            "serviceRestrictions": service_restrictions_schema()
        },
        "allOf": [{
            "if": { "required": ["serviceRestrictions"] },
            "then": { "required": ["allowedServices"] }
        }]
    })
}

fn agent_token_issue_body_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["name", "allowedExecutionContexts", "readOnly"],
        "properties": {
            "readOnly": {"type":"boolean", "description":"Immutable token ceiling: true permits only actions currently classified as reads, intersected with current grants and the other token restrictions."},
            "name": { "type": "string", "minLength": 1 },
            "ttl": { "type": "string", "pattern": "^[0-9]+[smhd]$" },
            "expiresAt": { "type": "string", "format": "date-time" },
            "never": { "type": "boolean" },
            "allowedExecutionContexts": execution_contexts_schema(),
            "allowedServices": allowed_services_schema(),
            "serviceRestrictions": service_restrictions_schema()
        },
        "allOf": expiry_input_exclusions(false).into_iter().chain([json!({
            "if": { "required": ["serviceRestrictions"] },
            "then": { "required": ["allowedServices"] }
        })]).collect::<Vec<_>>()
    })
}

fn admin_token_issue_body_schema() -> Value {
    let mut all_of = expiry_input_exclusions(true);
    all_of.push(json!({
        "if": {
            "required": ["tokenClass"],
            "properties": { "tokenClass": { "const": "agent_invoke" } }
        },
        "then": {
            "required": ["scopes"],
            "properties": {
                "scopes": agent_invoke_scopes_schema()
            }
        },
        "else": {
            "properties": {
                "scopes": {
                    "type": "object",
                    "not": {
                        "anyOf": [
                            { "required": ["allowedExecutionContexts"] },
                            { "required": ["allowedServices"] },
                            { "required": ["serviceRestrictions"] },
                            { "required": ["readOnly"] }
                        ]
                    }
                }
            }
        }
    }));
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["name", "tokenClass"],
        "properties": {
            "name": { "type": "string", "minLength": 1 },
            "tokenClass": { "enum": ["agent_invoke", "user_manage", "admin"] },
            "scopes": { "type": "object" },
            "ttl": { "type": "string", "pattern": "^[0-9]+[smhd]$" },
            "ttlSeconds": { "type": "integer", "minimum": 1 },
            "expiresAt": { "type": "string", "format": "date-time" },
            "never": { "type": "boolean" }
        },
        "allOf": all_of
    })
}

fn expiry_input_exclusions(include_ttl_seconds: bool) -> Vec<Value> {
    let mut inputs = vec!["ttl", "expiresAt", "never"];
    if include_ttl_seconds {
        inputs.push("ttlSeconds");
    }
    let mut exclusions = Vec::new();
    for (index, left) in inputs.iter().enumerate() {
        for right in inputs.iter().skip(index + 1) {
            exclusions.push(json!({
                "not": {
                    "allOf": [
                        expiry_input_active_schema(left),
                        expiry_input_active_schema(right)
                    ]
                }
            }));
        }
    }
    if include_ttl_seconds {
        exclusions.push(json!({
            "if": {
                "required": ["never"],
                "properties": { "never": { "const": true } }
            },
            "then": {
                "properties": { "tokenClass": { "const": "agent_invoke" } }
            }
        }));
    }
    exclusions
}

fn expiry_input_active_schema(input: &str) -> Value {
    if input == "never" {
        json!({
            "required": ["never"],
            "properties": { "never": { "const": true } }
        })
    } else {
        json!({ "required": [input] })
    }
}

fn add_required_integer_query_params(
    routes: &mut [HttpRouteSpec],
    method: &str,
    route: &str,
    params: &[&str],
    minimum: i64,
) {
    if let Some(spec) = routes
        .iter_mut()
        .find(|spec| spec.method == method && spec.route == route)
    {
        spec.query_params = params
            .iter()
            .map(|param| RouteParamSpec {
                name: (*param).to_string(),
                required: true,
                schema: json!({ "type": "integer", "minimum": minimum }),
            })
            .collect();
    }
}

fn get_management_route(route: &str, operation: &str, access: RouteAccess) -> HttpRouteSpec {
    get_route(route, operation, access, ResponseKind::ManagementEnvelope)
}

fn get_route(
    route: &str,
    operation: &str,
    access: RouteAccess,
    response_kind: ResponseKind,
) -> HttpRouteSpec {
    HttpRouteSpec {
        method: "GET".to_string(),
        route: route.to_string(),
        operation: operation.to_string(),
        access,
        path_params: route_path_params(route),
        query_params: Vec::new(),
        request_body_schema: None,
        request_body_kind: RequestBodyKind::Json,
        sensitive_request_pointers: Vec::new(),
        sensitive_response_pointers: Vec::new(),
        response_kind,
        exit_policy: match response_kind {
            ResponseKind::ManagementEnvelope => ExitPolicy::ManagementOk,
            _ => ExitPolicy::HttpStatus,
        },
        body_allowed: false,
        body_required: false,
        null_body_allowed: false,
        required_feature: None,
        browser_session_only: false,
        result_schema: None,
    }
}

fn no_body_route(
    method: &str,
    route: &str,
    operation: &str,
    access: RouteAccess,
    response_kind: ResponseKind,
    exit_policy: ExitPolicy,
) -> HttpRouteSpec {
    HttpRouteSpec {
        method: method.to_string(),
        route: route.to_string(),
        operation: operation.to_string(),
        access,
        path_params: route_path_params(route),
        query_params: Vec::new(),
        request_body_schema: None,
        request_body_kind: RequestBodyKind::Json,
        sensitive_request_pointers: Vec::new(),
        sensitive_response_pointers: Vec::new(),
        response_kind,
        exit_policy,
        body_allowed: false,
        body_required: false,
        null_body_allowed: false,
        required_feature: None,
        browser_session_only: false,
        result_schema: None,
    }
}

fn body_route(
    method: &str,
    route: &str,
    operation: &str,
    access: RouteAccess,
    response_kind: ResponseKind,
    exit_policy: ExitPolicy,
    sensitive_request_pointers: Vec<String>,
) -> HttpRouteSpec {
    HttpRouteSpec {
        method: method.to_string(),
        route: route.to_string(),
        operation: operation.to_string(),
        access,
        path_params: route_path_params(route),
        query_params: Vec::new(),
        request_body_schema: Some(permissive_object_schema()),
        request_body_kind: RequestBodyKind::Json,
        sensitive_request_pointers,
        sensitive_response_pointers: Vec::new(),
        response_kind,
        exit_policy,
        body_allowed: true,
        body_required: true,
        null_body_allowed: false,
        required_feature: None,
        browser_session_only: false,
        result_schema: None,
    }
}

fn route_param(name: &str, required: bool) -> RouteParamSpec {
    RouteParamSpec {
        name: name.to_string(),
        required,
        schema: json!({ "type": "string" }),
    }
}

fn permissive_object_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": true
    })
}

fn invoke_send_variant(service: &str, action: &ApiActionSpec) -> Value {
    let mut required = vec!["version", "kind", "service", "action"];
    let inputs_schema = send_inputs_schema_for_action(action);
    if schema_requires_property_inputs(&inputs_schema) {
        required.push("inputs");
    }
    if matches!(action.io, ActionIo::RawDownload { .. }) {
        required.push("responseMode");
        required.push("output");
    }
    if matches!(action.io, ActionIo::MultipartUpload { .. }) {
        required.push("files");
    }
    let mut properties = serde_json::Map::from_iter([
        (
            "version".to_string(),
            json!({ "const": SEND_SCHEMA_VERSION }),
        ),
        ("kind".to_string(), json!({ "const": "invoke" })),
        ("service".to_string(), json!({ "const": service })),
        ("action".to_string(), json!({ "const": action.action })),
        ("inputs".to_string(), inputs_schema),
        (
            "responseMode".to_string(),
            if matches!(action.io, ActionIo::RawDownload { .. }) {
                json!({ "const": "stream" })
            } else {
                json!({ "enum": ["json"], "default": "json" })
            },
        ),
    ]);
    if action.supports_file_output() {
        properties.insert(
            "output".to_string(),
            json!({ "$ref": "#/definitions/output" }),
        );
        properties.insert(
            "metadataOutput".to_string(),
            json!({ "$ref": "#/definitions/metadataOutput" }),
        );
    }
    if !action.sensitive_input_pointers.is_empty() {
        properties.insert(
            "secretSources".to_string(),
            json!({ "$ref": "#/definitions/secretSources" }),
        );
    }
    if let ActionIo::MultipartUpload { plan } = &action.io {
        properties.insert("files".to_string(), multipart_upload_files_schema(plan));
    }
    add_invoke_content_properties(&mut properties, action);
    let mut schema = json!({
        "type": "object",
        "additionalProperties": false,
        "required": required,
        "properties": properties,
        "dependentRequired": { "metadataOutput": ["output"] },
        "x-agent-access-read-only": action.read_only,
        "x-agent-access-response-kind": action.response_kind,
        "x-agent-access-exit-policy": action.exit_policy,
        "x-agent-access-io": action.io,
        "x-agent-access-sensitive-pointers": action.sensitive_input_pointers,
        "x-agent-access-sensitive-output-pointers": action.sensitive_output_pointers
    });
    if let Some(documentation) = &action.documentation {
        schema["x-agent-access-documentation"] = documentation.clone();
    }
    if let Some(resource_type) = &action.listing_of {
        schema["x-agent-access-listing-of"] = json!(resource_type);
    }
    if !action.companion_read_actions.is_empty() {
        schema["x-agent-access-companion-read-actions"] = json!(action.companion_read_actions);
    }
    schema
}

fn schema_requires_property_inputs(schema: &Value) -> bool {
    schema
        .get("required")
        .and_then(Value::as_array)
        .is_some_and(|required| !required.is_empty())
}

fn send_inputs_schema_for_action(action: &ApiActionSpec) -> Value {
    let mut schema = action.input_schema.clone();
    if let ActionIo::MultipartUpload { plan } = &action.io {
        remove_upload_metadata_schema_property(&mut schema, &plan.metadata_pointer);
    }
    schema
}

fn remove_upload_metadata_schema_property(schema: &mut Value, pointer: &str) {
    let segments = pointer
        .trim_start_matches('/')
        .split('/')
        .filter(|segment| !segment.is_empty())
        .map(unescape_json_pointer_segment)
        .collect::<Vec<_>>();
    if segments.is_empty() {
        return;
    }
    remove_schema_property_path(schema, &segments);
}

fn unescape_json_pointer_segment(segment: &str) -> String {
    segment.replace("~1", "/").replace("~0", "~")
}

fn remove_schema_property_path(schema: &mut Value, path: &[String]) {
    let Value::Object(schema_object) = schema else {
        return;
    };
    let Some(property) = path.first() else {
        return;
    };
    if path.len() == 1 {
        if let Some(Value::Object(properties)) = schema_object.get_mut("properties") {
            properties.remove(property);
        }
        if let Some(Value::Array(required)) = schema_object.get_mut("required") {
            required.retain(|value| value.as_str() != Some(property));
            if required.is_empty() {
                schema_object.remove("required");
            }
        }
        return;
    }
    let Some(Value::Object(properties)) = schema_object.get_mut("properties") else {
        return;
    };
    let Some(child) = properties.get_mut(property) else {
        return;
    };
    remove_schema_property_path(child, &path[1..]);
}

fn multipart_upload_files_schema(plan: &MultipartUploadSpec) -> Value {
    let mut schema = serde_json::Map::from_iter([
        ("type".to_string(), json!("array")),
        ("minItems".to_string(), json!(plan.min_files)),
        (
            "items".to_string(),
            json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["role", "path"],
                "properties": {
                    "role": { "const": plan.role },
                    "path": { "type": "string" },
                    "filename": { "type": "string" }
                }
            }),
        ),
    ]);
    if let Some(max_files) = plan.max_files {
        schema.insert("maxItems".to_string(), json!(max_files));
    }
    if plan.caller_content_type_allowed
        && let Some(Value::Object(items)) = schema.get_mut("items")
        && let Some(Value::Object(properties)) = items.get_mut("properties")
    {
        properties.insert("contentType".to_string(), json!({ "type": "string" }));
    }
    Value::Object(schema)
}

fn http_send_variant(route: &HttpRouteSpec) -> Value {
    let mut required = vec!["version", "kind", "method", "route"];
    if !route.path_params.is_empty() {
        required.push("pathParams");
    }
    if route.query_params.iter().any(|param| param.required) {
        required.push("query");
    }
    let mut properties = serde_json::Map::from_iter([
        (
            "version".to_string(),
            json!({ "const": SEND_SCHEMA_VERSION }),
        ),
        ("kind".to_string(), json!({ "const": "http" })),
        ("method".to_string(), json!({ "const": route.method })),
        ("route".to_string(), json!({ "const": route.route })),
        (
            "pathParams".to_string(),
            object_schema_for_params(&route.path_params, true),
        ),
        (
            "query".to_string(),
            object_schema_for_params(&route.query_params, false),
        ),
    ]);
    if !route.sensitive_request_pointers.is_empty() {
        properties.insert(
            "secretSources".to_string(),
            json!({ "$ref": "#/definitions/secretSources" }),
        );
    }
    if route.body_allowed {
        if route.body_required {
            required.push("body");
        }
        properties.insert(
            "body".to_string(),
            route
                .request_body_schema
                .clone()
                .unwrap_or_else(|| json!({ "type": "object" })),
        );
    }
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": required,
        "properties": properties,
        "x-agent-access-response-kind": route.response_kind,
        "x-agent-access-exit-policy": route.exit_policy,
        "x-agent-access-sensitive-pointers": route.sensitive_request_pointers,
        "x-agent-access-sensitive-output-pointers": route.sensitive_response_pointers
    })
}

fn object_schema_for_params(params: &[RouteParamSpec], all_required: bool) -> Value {
    let properties = params
        .iter()
        .map(|param| (param.name.clone(), param.schema.clone()))
        .collect::<serde_json::Map<_, _>>();
    let required = params
        .iter()
        .filter(|param| all_required || param.required)
        .map(|param| Value::String(param.name.clone()))
        .collect::<Vec<_>>();
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": required,
        "properties": properties
    })
}

fn generic_send_definitions() -> Value {
    json!({
        "secretSources": {
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": false,
                "required": ["pointer", "source"],
                "properties": {
                    "pointer": { "type": "string", "pattern": "^/" },
                    "source": {
                        "oneOf": [
                            {
                                "type": "object",
                                "additionalProperties": false,
                                "required": ["type", "name"],
                                "properties": {
                                    "type": { "const": "env" },
                                    "name": { "type": "string" }
                                }
                            },
                            {
                                "type": "object",
                                "additionalProperties": false,
                                "required": ["type", "path"],
                                "properties": {
                                    "type": { "const": "file" },
                                    "path": { "type": "string" }
                                }
                            },
                            {
                                "type": "object",
                                "additionalProperties": false,
                                "required": ["type"],
                                "properties": {
                                    "type": { "const": "stdin" }
                                }
                            }
                        ]
                    }
                }
            }
        },
        "fileDescriptor": {
            "type": "object",
            "additionalProperties": false,
            "required": ["role", "path"],
            "properties": {
                "role": { "type": "string" },
                "path": { "type": "string" },
                "filename": { "type": "string" },
                "contentType": { "type": "string" }
            }
        },
        "output": {
            "oneOf": [
                {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["type", "path"],
                    "properties": {
                        "type": { "const": "file" },
                        "path": { "type": "string", "not": { "const": "-" } }
                    }
                },
                {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["type"],
                    "properties": { "type": { "const": "stdout" } }
                }
            ]
        },
        "metadataOutput": {
            "oneOf": [
                {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["type"],
                    "properties": { "type": { "const": "stderr" } }
                },
                {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["type", "path"],
                    "properties": {
                        "type": { "const": "file" },
                        "path": { "type": "string" }
                    }
                }
            ]
        }
    })
}

fn envelope_schema(kind: ResponseKind) -> Value {
    let required = match kind {
        ResponseKind::ManagementEnvelope => vec!["requestId", "brokerRequestId", "decision"],
        ResponseKind::AuthEnvelope => vec!["requestId", "brokerRequestId", "decision"],
        ResponseKind::RawJson => Vec::new(),
        ResponseKind::ResponseEnvelope | ResponseKind::RawStream => {
            vec!["agentRequestId", "brokerRequestId", "decision"]
        }
    };
    if required.is_empty() {
        json!({ "type": ["object", "array"] })
    } else {
        json!({
            "type": "object",
            "required": required,
            "additionalProperties": true
        })
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod managed_identity_contract_tests {
    use super::*;

    #[test]
    fn status_returns_deployment_identity_and_an_optional_lease_snapshot() {
        let routes = admin_management_route_specs();
        let validator = |name: &str| {
            let route = routes.iter().find(|r| r.operation == name).unwrap();
            assert_eq!(route.access, RouteAccess::AdminRead);
            jsonschema::validator_for(route.result_schema.as_ref().unwrap()).unwrap()
        };
        let store = validator("admin.store.status");
        let mut example = json!({
            "location":{"type":"postgresql","deploymentId":uuid::Uuid::new_v4()},
            "schemaVersion":"1","schemaChecksum":"abc","principals":0,"groups":0,
            "brokerTokens":0,"rights":0,"credentials":0,"keyIdsInUse":[]
        });
        assert!(store.is_valid(&example));
        example["location"]["path"] = json!("/private");
        assert!(!store.is_valid(&example));
        let config = validator("admin.config.status");
        assert!(config.is_valid(&json!({"ownership":null,"managedStorage":null})));
        let mut snapshot = json!({"ownership":{
            "role":"serving","generation":1,"approvedConfigurationRevision":2,
            "appliedConfigurationRevision":2,"keySetRevision":1,"admissionRevision":3,
            "lastRenewalAgeMs":0,"reconciliation":"complete"
        },"managedStorage":{
            "sampledAt":"2026-12-27T14:36:08Z",
            "requestSnapshot":{"state":"absent","fullReadAgeMs":null,"dirtyKeys":null,
                "reloadFailed":0,"pollIntervalMs":5000,"refreshIntervalMs":240000,"maxAgeMs":300000},
            "dataPool":{"size":2,"maxSize":8,"available":1,"waiting":0},
            "policyConfirmation":null
        }});
        assert!(config.is_valid(&snapshot));
        snapshot["managedStorage"]["policyConfirmation"] =
            json!({"state":"confirmed","ageMs":900,"maxAgeMs":null,"available":true});
        assert!(config.is_valid(&snapshot));
        let mut exposed = snapshot.clone();
        exposed["managedStorage"]["dataPool"]["host"] = json!("private.example");
        assert!(!config.is_valid(&exposed));
        snapshot["ownership"]["generation"] = json!(0);
        assert!(!config.is_valid(&snapshot));
    }

    #[test]
    fn identity_management_schemas_require_versions_and_keep_inventory_separate() {
        let routes = principal_group_admin_routes();
        let route = |operation: &str| {
            routes
                .iter()
                .find(|route| route.operation == operation)
                .unwrap()
        };
        let gate = route("admin.principals.identity_access.patch");
        assert_eq!(gate.access, RouteAccess::AdminWrite);
        let validator =
            jsonschema::validator_for(gate.request_body_schema.as_ref().unwrap()).unwrap();
        assert!(validator.is_valid(&json!({"paused":true,"expectedVersion":1})));
        assert!(!validator.is_valid(&json!({"paused":true})));
        assert!(!validator.is_valid(&json!({"paused":true,"expectedVersion":0})));
        assert!(
            !validator
                .is_valid(&json!({"paused":true,"expectedVersion":1,"username":"replacement"}))
        );
        // Both access-path settings routes take partial Enabled/Read-only
        // changes fenced by their own version field.
        for (operation, fence, other) in [
            (
                "admin.principals.identity_bindings.patch",
                "expectedVersion",
                "expectedRevision",
            ),
            (
                "admin.principals.identity_token.patch",
                "expectedRevision",
                "expectedVersion",
            ),
        ] {
            let route = route(operation);
            assert_eq!(route.method, "PATCH");
            assert_eq!(route.access, RouteAccess::AdminWrite);
            assert_eq!(route.response_kind, ResponseKind::ManagementEnvelope);
            let validator =
                jsonschema::validator_for(route.request_body_schema.as_ref().unwrap()).unwrap();
            for body in [
                json!({"enabled":false, fence:1}),
                json!({"readOnly":true, fence:1}),
                json!({"enabled":true,"readOnly":false, fence:7}),
            ] {
                assert!(validator.is_valid(&body), "{operation}: {body}");
            }
            for body in [
                json!({fence:1}),
                json!({"enabled":true}),
                json!({"readOnly":true, fence:0}),
                json!({"enabled":null, fence:1}),
                json!({"readOnly":"true", fence:1}),
                json!({"enabled":true, other:1}),
                json!({"enabled":true, fence:1, "paused":true}),
                json!([true, 1]),
            ] {
                assert!(!validator.is_valid(&body), "{operation}: {body}");
            }
            let result = route.result_schema.as_ref().unwrap();
            for field in ["enabled", "readOnly"] {
                assert!(
                    result["required"]
                        .as_array()
                        .unwrap()
                        .contains(&json!(field)),
                    "{operation}: {field}"
                );
                assert_eq!(result["properties"][field]["type"], "boolean");
            }
        }
        assert_eq!(
            route("admin.principals.identity_token.patch").result_schema,
            route("admin.principals.identity_token.inspect").result_schema
        );
        let create = route("admin.principals.identity_bindings.create");
        let validator =
            jsonschema::validator_for(create.request_body_schema.as_ref().unwrap()).unwrap();
        assert!(
            validator.is_valid(
                &json!({"namespace":"Managed.Linux","username":"Alice+team@example.test"})
            )
        );
        for read_only in [true, false] {
            assert!(validator.is_valid(
                &json!({"namespace":"Managed.Linux","username":"alice","readOnly":read_only})
            ));
        }
        for read_only in [json!(null), json!("true"), json!(1)] {
            assert!(!validator.is_valid(
                &json!({"namespace":"Managed.Linux","username":"alice","readOnly":read_only})
            ));
        }
        assert_eq!(
            create.request_body_schema.as_ref().unwrap()["properties"]["readOnly"]["default"],
            false
        );
        for username in ["", " alice", "alice,bob", "alice/bob", "alîce"] {
            assert!(!validator.is_valid(&json!({"namespace":"managed_linux","username":username})));
        }
        assert!(!validator.is_valid(
            &json!({"namespace":"managed_linux","username":"alice","bindingId":"chosen"})
        ));
        let delete = route("admin.principals.identity_bindings.delete");
        assert_eq!(delete.query_params[0].name, "expectedVersion");
        assert!(delete.query_params[0].required);
        assert_eq!(delete.query_params[0].schema["minimum"], 1);
        for operation in [
            "admin.principals.identity_access.inspect",
            "admin.principals.identity_bindings.list",
        ] {
            assert_eq!(route(operation).access, RouteAccess::AdminRead);
        }
        let inventory = route("admin.principals.identity_token.inspect")
            .result_schema
            .as_ref()
            .unwrap();
        assert!(inventory["properties"].get("paused").is_none());
        assert_eq!(
            inventory["required"],
            json!([
                "principalId",
                "configured",
                "enabled",
                "readOnly",
                "revision",
                "updatedAt"
            ])
        );
        assert_eq!(inventory["properties"]["revision"]["type"], "integer");
        assert!(
            routes
                .iter()
                .all(|route| !route.route.ends_with("identity-token/pause")
                    && !route.route.ends_with("identity-token/resume"))
        );
        let listed = route("admin.principals.identity_bindings.list")
            .result_schema
            .as_ref()
            .unwrap();
        assert!(listed["properties"].get("configuredNamespaces").is_some());
        assert!(
            listed["properties"]["bindings"]["items"]["properties"]
                .get("namespaceAvailable")
                .is_some()
        );
        for operation in [
            "admin.principals.identity_bindings.create",
            "admin.principals.identity_bindings.patch",
        ] {
            let binding = route(operation).result_schema.as_ref().unwrap();
            assert!(
                binding["required"]
                    .as_array()
                    .unwrap()
                    .contains(&json!("readOnly"))
            );
            assert_eq!(binding["properties"]["readOnly"]["type"], "boolean");
        }
        assert!(
            listed["properties"]["bindings"]["items"]["required"]
                .as_array()
                .unwrap()
                .contains(&json!("readOnly"))
        );
    }

    #[test]
    fn identity_inventory_routes_are_admin_only_and_mark_secrets() {
        let routes = principal_group_admin_routes();
        let inventory: Vec<_> = routes
            .iter()
            .filter(|r| r.operation.starts_with("admin.principals.identity_token."))
            .collect();
        assert_eq!(inventory.len(), 6);
        for route in &inventory {
            assert_eq!(
                route.access,
                if route.method == "GET" {
                    RouteAccess::AdminRead
                } else {
                    RouteAccess::AdminWrite
                }
            );
        }
        let set = inventory
            .iter()
            .find(|r| r.operation.ends_with(".set"))
            .unwrap();
        assert_eq!(set.sensitive_request_pointers, ["/body/token"]);
        let schema = set.request_body_schema.as_ref().unwrap();
        assert_eq!(schema["additionalProperties"], false);
        assert_eq!(schema["properties"]["token"]["minLength"], 32);
        assert_eq!(schema["properties"]["token"]["writeOnly"], true);
        let reveal = inventory
            .iter()
            .find(|r| r.operation.ends_with(".reveal"))
            .unwrap();
        assert_eq!(reveal.method, "POST");
        assert_eq!(reveal.sensitive_response_pointers, ["/result/token"]);
        let send = http_send_variant(reveal);
        assert_eq!(
            send["x-agent-access-sensitive-output-pointers"],
            json!(["/result/token"])
        );
        let patch = inventory
            .iter()
            .find(|r| r.operation.ends_with(".patch"))
            .unwrap();
        assert_eq!(patch.method, "PATCH");
        assert!(patch.sensitive_request_pointers.is_empty());
        assert!(patch.sensitive_response_pointers.is_empty());
    }

    #[test]
    fn microsoft_enrollment_contract_projects_fences_into_openapi_and_send() {
        let mut catalog = empty_catalog(json!({}));
        catalog.routes = principal_group_admin_routes();
        let openapi = openapi_from_catalog(&catalog, RenderAuthMode::Omit, &[], "aab_session");
        let send = send_schema_from_catalog(&catalog);
        let path = "/v1/admin/principals/{principal}/login-methods/oidc/microsoft/enrollment";
        for (method, body) in [
            ("POST", json!({"email":"ada@example.test"})),
            (
                "PATCH",
                json!({"enrollmentId":"00000000-0000-4000-8000-000000000001","expectedRevision":1,"email":"ada@example.test"}),
            ),
        ] {
            let operation = &openapi["paths"][path][method.to_ascii_lowercase()];
            assert_eq!(operation["requestBody"]["required"], true);
            let schema = &operation["requestBody"]["content"]["application/json"]["schema"];
            let validator = jsonschema::validator_for(schema).unwrap();
            assert!(validator.is_valid(&body));
            assert!(!validator.is_valid(&json!({})));
            let mut unknown = body.clone();
            unknown["tenantId"] = json!("administrator-cannot-select-tenant");
            assert!(!validator.is_valid(&unknown));
            if method != "POST" {
                let mut missing = body.clone();
                missing.as_object_mut().unwrap().remove("enrollmentId");
                assert!(!validator.is_valid(&missing));
                let mut stale_shape = body.clone();
                stale_shape["expectedRevision"] = json!(0);
                assert!(!validator.is_valid(&stale_shape));
            }
            let variant = send["oneOf"]
                .as_array()
                .unwrap()
                .iter()
                .find(|v| {
                    v["properties"]["route"]["const"] == path
                        && v["properties"]["method"]["const"] == method
                })
                .unwrap();
            assert_eq!(variant["properties"]["body"], *schema);
            let send_validator = jsonschema::validator_for(variant).unwrap();
            let mut request = json!({
                "version": SEND_SCHEMA_VERSION,
                "kind": "http",
                "method": method,
                "route": path,
                "pathParams": {"principal": "prepared"},
                "body": body,
            });
            assert!(send_validator.is_valid(&request));
            request.as_object_mut().unwrap().remove("body");
            assert!(!send_validator.is_valid(&request));
        }
        let cancel = &openapi["paths"][path]["delete"];
        assert!(cancel.get("requestBody").is_none());
        for name in ["enrollmentId", "expectedRevision"] {
            let parameter = cancel["parameters"]
                .as_array()
                .unwrap()
                .iter()
                .find(|parameter| parameter["name"] == name)
                .unwrap();
            assert_eq!(parameter["in"], "query");
            assert_eq!(parameter["required"], true);
        }
        let variant = send["oneOf"]
            .as_array()
            .unwrap()
            .iter()
            .find(|variant| {
                variant["properties"]["route"]["const"] == path
                    && variant["properties"]["method"]["const"] == "DELETE"
            })
            .unwrap();
        assert!(variant["properties"].get("body").is_none());
        let validator = jsonschema::validator_for(variant).unwrap();
        let request = json!({
            "version": SEND_SCHEMA_VERSION, "kind":"http", "method":"DELETE", "route":path,
            "pathParams":{"principal":"prepared"},
            "query":{"enrollmentId":"00000000-0000-4000-8000-000000000001","expectedRevision":1}
        });
        assert!(validator.is_valid(&request));
        for name in ["enrollmentId", "expectedRevision"] {
            let mut missing = request.clone();
            missing["query"].as_object_mut().unwrap().remove(name);
            assert!(!validator.is_valid(&missing));
        }
        let mut missing_query = request.clone();
        missing_query.as_object_mut().unwrap().remove("query");
        assert!(!validator.is_valid(&missing_query));
        let mut old_body = request.clone();
        old_body["body"] = old_body["query"].clone();
        assert!(!validator.is_valid(&old_body));
        let create = &openapi["paths"]["/v1/admin/principals"]["post"]["requestBody"]["content"]["application/json"]
            ["schema"];
        let validator = jsonschema::validator_for(create).unwrap();
        assert!(validator.is_valid(&json!({"microsoftEnrollment":{"email":"ada@example.test"}})));
        assert!(!validator.is_valid(&json!({"principalId":"prepared","microsoftEnrollment":null})));
        assert!(
            openapi["paths"][path]["get"]["responses"]["200"]
                .to_string()
                .contains("matchEmail")
        );
    }

    #[test]
    fn principal_creation_id_contract_projects_into_catalog_openapi_and_send() {
        let mut catalog = empty_catalog(json!({}));
        catalog.routes = principal_group_admin_routes();
        let route = catalog
            .routes
            .iter()
            .find(|route| route.operation == "admin.principals.create")
            .unwrap();
        let schema = route.request_body_schema.as_ref().unwrap();
        let openapi = openapi_from_catalog(&catalog, RenderAuthMode::Omit, &[], "aab_session");
        let projected = &openapi["paths"]["/v1/admin/principals"]["post"]["requestBody"]["content"]
            ["application/json"]["schema"];
        assert_eq!(projected, schema);
        let send = send_schema_from_catalog(&catalog);
        let variant = send["oneOf"]
            .as_array()
            .unwrap()
            .iter()
            .find(|variant| {
                variant["properties"]["route"]["const"] == "/v1/admin/principals"
                    && variant["properties"]["method"]["const"] == "POST"
            })
            .unwrap();
        assert_eq!(&variant["properties"]["body"], schema);
        let validator = jsonschema::options()
            .should_validate_formats(true)
            .build(schema)
            .unwrap();
        let send_validator = jsonschema::options()
            .should_validate_formats(true)
            .build(variant)
            .unwrap();
        let id = "00000000-aaaa-4444-8888-123456789abc";
        for (body, valid) in [
            (json!({"microsoftUserObjectId":id}), true),
            (
                json!({"microsoftUserObjectId":id,"kind":"user","role":"auditor"}),
                true,
            ),
            (json!({"microsoftUserObjectId":"invalid"}), false),
            (
                json!({"microsoftUserObjectId":id,"kind":"service_account"}),
                false,
            ),
            (
                json!({"microsoftUserObjectId":id,"principalId":"someone"}),
                false,
            ),
            (
                json!({"microsoftUserObjectId":id,"displayName":null}),
                false,
            ),
            (json!({"microsoftUserObjectId":id,"email":null}), false),
            (
                json!({"microsoftUserObjectId":id,"externalSubject":null}),
                false,
            ),
            (
                json!({"microsoftUserObjectId":id,"microsoftEnrollment":{"email":"ada@example.test"}}),
                false,
            ),
            (
                json!({"microsoftEnrollment":{"email":"ada@example.test"}}),
                true,
            ),
            (
                json!({"kind":"user","microsoftEnrollment":{"email":"ada@example.test"}}),
                true,
            ),
            (json!({"principalId":"local-user"}), true),
            (
                json!({"principalId":"service","kind":"service_account"}),
                true,
            ),
            (json!({"principalId":"system","kind":"system"}), true),
            (
                json!({"principalId":"chosen-id","microsoftEnrollment":{"email":"ada@example.test"}}),
                false,
            ),
            (
                json!({"principalId":null,"microsoftEnrollment":{"email":"ada@example.test"}}),
                false,
            ),
            (
                json!({"kind":"system","microsoftEnrollment":{"email":"ada@example.test"}}),
                false,
            ),
            (
                json!({"kind":"service_account","microsoftEnrollment":{"email":"ada@example.test"}}),
                false,
            ),
            (json!({"microsoftEnrollment":null}), false),
            (json!({"principalId":null}), false),
            (json!({"principalId":""}), false),
            (json!({"kind":"service_account"}), false),
            (json!({"email":"profile@example.test"}), false),
            (json!({}), false),
        ] {
            assert_eq!(validator.is_valid(&body), valid, "{body}");
            let request = json!({
                "version": SEND_SCHEMA_VERSION, "kind":"http", "method":"POST",
                "route":"/v1/admin/principals", "body":body,
            });
            assert_eq!(send_validator.is_valid(&request), valid, "{request}");
        }
    }

    #[test]
    fn route_body_required_is_explicit_and_optional_verification_projects_consistently() {
        let mut catalog = empty_catalog(json!({}));
        catalog.routes = http_route_specs(&crate::tests::test_resource_types());
        let openapi = openapi_from_catalog(&catalog, RenderAuthMode::Omit, &[], "aab_session");
        let send = send_schema_from_catalog(&catalog);
        let optional_operations = ["credentials.verify", "admin.principals.credentials.verify"];
        for route in &catalog.routes {
            assert_eq!(
                route.body_required,
                route.body_allowed && !optional_operations.contains(&route.operation.as_str()),
                "{}",
                route.operation
            );
            let value = serde_json::to_value(route).unwrap();
            assert_eq!(value["bodyRequired"], route.body_required);
            assert!(serde_json::from_value::<HttpRouteSpec>(value.clone()).is_ok());
            let mut missing = value;
            missing.as_object_mut().unwrap().remove("bodyRequired");
            assert!(
                serde_json::from_value::<HttpRouteSpec>(missing).is_err(),
                "missing bodyRequired accepted for {}",
                route.operation
            );
        }
        for operation in optional_operations {
            let route = catalog
                .routes
                .iter()
                .find(|route| route.operation == operation)
                .unwrap();
            assert!(route.body_allowed);
            assert!(!route.body_required);
            let request_body = &openapi["paths"][&route.route]["post"]["requestBody"];
            assert_eq!(request_body["required"], false);
            let body_schema = &request_body["content"]["application/json"]["schema"];
            assert_eq!(body_schema["properties"]["controller"]["type"], "string");
            assert_eq!(body_schema["properties"]["job"]["type"], "string");
            assert_eq!(
                body_schema["dependentRequired"],
                json!({"controller":["job"],"job":["controller"]})
            );
            let body_validator = jsonschema::validator_for(body_schema).unwrap();
            let variant = send["oneOf"]
                .as_array()
                .unwrap()
                .iter()
                .find(|variant| {
                    variant["properties"]["route"]["const"] == route.route
                        && variant["properties"]["method"]["const"] == "POST"
                })
                .unwrap();
            let validator = jsonschema::validator_for(variant).unwrap();
            let path_params = route
                .path_params
                .iter()
                .map(|parameter| (parameter.name.clone(), json!("synthetic")))
                .collect::<serde_json::Map<_, _>>();
            let mut request = json!({"version":SEND_SCHEMA_VERSION,"kind":"http","method":"POST","route":route.route,"pathParams":path_params});
            assert!(
                validator.is_valid(&request),
                "omitted verify body refused: {request}"
            );
            for (body, valid) in [
                (json!({"service":"fake"}), true),
                (json!({"repository":"team/project"}), true),
                (
                    json!({"service":"sonarqube","projectKey":"Payments:API"}),
                    true,
                ),
                (
                    json!({"controller":"team-ci","job":"payments/build-api"}),
                    true,
                ),
                (json!({"controller":"team-ci"}), false),
                (json!({"job":"payments/build-api"}), false),
                (
                    json!({"repository":"team/project","projectKey":"Payments:API"}),
                    false,
                ),
                (
                    json!({"repository":"team/project","controller":"team-ci","job":"payments/build-api"}),
                    false,
                ),
                (
                    json!({"projectKey":"Payments:API","controller":"team-ci","job":"payments/build-api"}),
                    false,
                ),
            ] {
                assert_eq!(
                    body_validator.is_valid(&body),
                    valid,
                    "OpenAPI {operation}: {body}"
                );
                request["body"] = body;
                assert_eq!(
                    validator.is_valid(&request),
                    valid,
                    "send {operation}: {request}"
                );
            }
        }
    }

    #[test]
    fn job_verification_controller_choices_project_into_credential_management_responses() {
        let mut catalog = empty_catalog(json!({}));
        catalog.routes = http_route_specs(&crate::tests::test_resource_types());
        let openapi = openapi_from_catalog(&catalog, RenderAuthMode::Omit, &[], "aab_session");
        for base in [
            "/v1/credentials",
            "/v1/admin/principals/{principal}/credentials",
        ] {
            for (suffix, pointer) in [
                (
                    "",
                    "/properties/connections/items/properties/consumers/items",
                ),
                ("/targets", "/items/properties/consumers/items"),
            ] {
                let path = format!("{base}{suffix}");
                let schema = &openapi["paths"][&path]["get"]["responses"]["200"]["content"]["application/json"]
                    ["schema"]["properties"]["result"];
                let consumer = schema.pointer(pointer).unwrap_or_else(|| panic!("{path}"));
                let controllers = &consumer["properties"]["credentialVerificationControllers"];
                assert_eq!(controllers["type"], "array", "{path}");
                assert_eq!(controllers["items"], service_name_schema(), "{path}");

                let validator = jsonschema::validator_for(consumer).unwrap();
                let mut value = json!({
                    "service":"cloudbees_ci",
                    "displayName":"CloudBees CI",
                    "credentialVerificationInputs":["controller","job"],
                    "credentialVerificationSupported":true
                });
                assert!(validator.is_valid(&value), "{path}");
                value["credentialVerificationControllers"] = json!(["team-ci"]);
                assert!(validator.is_valid(&value), "{path}");
                value["credentialVerificationControllers"] = json!(["https://ci.example.test/"]);
                assert!(!validator.is_valid(&value), "{path}");
            }
        }
    }

    #[test]
    fn group_auto_enrollment_projects_into_openapi_and_send_schema() {
        let mut catalog = empty_catalog(json!({}));
        catalog.routes = principal_group_admin_routes();
        let openapi = openapi_from_catalog(&catalog, RenderAuthMode::Omit, &[], "aab_session");
        let send = send_schema_from_catalog(&catalog);
        for (path, method) in [
            ("/v1/admin/groups", "POST"),
            ("/v1/admin/groups/{group}", "PATCH"),
        ] {
            let operation = &openapi["paths"][path][method.to_ascii_lowercase()];
            let body = &operation["requestBody"]["content"]["application/json"]["schema"];
            assert_eq!(
                body["properties"]["autoEnrollNewMicrosoftUsers"]["type"],
                "boolean"
            );
            assert_eq!(body["additionalProperties"], false);
            assert!(
                operation["responses"]["200"]
                    .to_string()
                    .contains("autoEnrollNewMicrosoftUsers")
            );
            let variant = send["oneOf"]
                .as_array()
                .unwrap()
                .iter()
                .find(|v| {
                    v["properties"]["route"]["const"] == path
                        && v["properties"]["method"]["const"] == method
                })
                .unwrap();
            assert_eq!(
                variant["properties"]["body"]["properties"]["autoEnrollNewMicrosoftUsers"]["type"],
                "boolean"
            );
        }
        let create = &openapi["paths"]["/v1/admin/groups"]["post"]["requestBody"]["content"]["application/json"]
            ["schema"];
        assert_eq!(create["required"], json!(["groupId"]));
        assert_eq!(
            create["properties"]["autoEnrollNewMicrosoftUsers"]["default"],
            false
        );
    }

    #[test]
    fn identity_path_settings_project_into_openapi_and_send_schema() {
        let mut catalog = empty_catalog(json!({}));
        catalog.routes = principal_group_admin_routes();
        let openapi = openapi_from_catalog(&catalog, RenderAuthMode::Omit, &[], "aab_session");
        let token = &openapi["paths"]["/v1/admin/principals/{principal}/identity-token"];
        for method in ["get", "put", "patch", "delete"] {
            assert!(token.get(method).is_some(), "{method}");
        }
        let patch = &token["patch"];
        assert_eq!(
            patch["operationId"],
            "admin.principals.identity_token.patch"
        );
        let body = &patch["requestBody"]["content"]["application/json"]["schema"];
        assert_eq!(body["required"], json!(["expectedRevision"]));
        assert_eq!(
            body["anyOf"],
            json!([{"required":["enabled"]}, {"required":["readOnly"]}])
        );
        let result = &patch["responses"]["200"]["content"]["application/json"]["schema"];
        assert!(result.to_string().contains("readOnly"), "{result}");
        let conflict = patch["responses"]["409"]["description"].as_str().unwrap();
        assert!(conflict.contains("expectedRevision"), "{conflict}");
        assert!(conflict.contains("identity_version_conflict"), "{conflict}");
        assert!(!conflict.contains("binding"), "{conflict}");
        for status in ["400", "401", "403", "404", "503"] {
            assert!(patch["responses"].get(status).is_some(), "{status}");
        }
        // The other inventory routes keep their existing documentation.
        assert!(token["put"]["responses"].get("409").is_none());
        let binding = &openapi["paths"]["/v1/admin/principals/{principal}/identity-bindings/{binding}"]
            ["patch"];
        let body = &binding["requestBody"]["content"]["application/json"]["schema"];
        assert_eq!(body["required"], json!(["expectedVersion"]));
        assert!(body["properties"].get("readOnly").is_some());
        let conflict = binding["responses"]["409"]["description"].as_str().unwrap();
        assert!(conflict.contains("expectedVersion"), "{conflict}");

        let send = send_schema_from_catalog(&catalog);
        let variants = send["oneOf"].as_array().unwrap();
        for (route, fence) in [
            (
                "/v1/admin/principals/{principal}/identity-token",
                "expectedRevision",
            ),
            (
                "/v1/admin/principals/{principal}/identity-bindings/{binding}",
                "expectedVersion",
            ),
        ] {
            let variant = variants
                .iter()
                .find(|variant| {
                    variant["properties"]["route"]["const"] == route
                        && variant["properties"]["method"]["const"] == "PATCH"
                })
                .unwrap_or_else(|| panic!("no PATCH send variant for {route}"));
            let body = &variant["properties"]["body"];
            assert_eq!(body["required"], json!([fence]), "{variant}");
            assert_eq!(body["properties"]["readOnly"]["type"], "boolean");
            assert_eq!(body["properties"]["enabled"]["type"], "boolean");
        }
    }

    #[test]
    fn application_grant_management_projects_into_openapi_and_send_schema() {
        let mut catalog = empty_catalog(json!({}));
        catalog.routes = application_access_route_specs();
        catalog.routes.extend(principal_group_admin_routes());
        let openapi = openapi_from_catalog(&catalog, RenderAuthMode::Include, &[], "aab_session");
        let send = send_schema_from_catalog(&catalog);

        for (path, operation, browser_only) in [
            (
                "/v1/applications/access/{access}/grants/{grant}",
                "applications.grants.remove",
                true,
            ),
            (
                "/v1/admin/principals/{principal}/application-access/{access}/grants/{grant}",
                "admin.principals.application_access.grants.delete",
                false,
            ),
        ] {
            let route = catalog
                .routes
                .iter()
                .find(|route| route.operation == operation)
                .unwrap();
            assert_eq!(route.browser_session_only, browser_only);
            assert_eq!(
                route.result_schema,
                Some(application_access_removed_schema())
            );

            let delete = &openapi["paths"][path]["delete"];
            assert_eq!(delete["operationId"], operation);
            assert!(delete.get("requestBody").is_none());
            assert_eq!(
                delete["security"] == json!([{"browserSession": []}]),
                browser_only
            );
            let parameters = delete["parameters"].as_array().unwrap();
            assert!(parameters.iter().all(|parameter| parameter["in"] == "path"));
            let variant = send["oneOf"]
                .as_array()
                .unwrap()
                .iter()
                .find(|variant| {
                    variant["properties"]["route"]["const"] == path
                        && variant["properties"]["method"]["const"] == "DELETE"
                })
                .unwrap();
            let path_params = &variant["properties"]["pathParams"]["properties"];
            assert_eq!(path_params["access"]["format"], "uuid");
            assert_eq!(path_params["grant"]["format"], "uuid");
            assert_eq!(variant["properties"]["query"]["properties"], json!({}));
        }
        let schema = application_access_schema();
        assert_eq!(
            schema["properties"]["grants"]["items"],
            application_grant_schema()
        );
        assert_eq!(
            schema["properties"]["clientType"]["enum"],
            json!(["public", "confidential", null])
        );
    }
}

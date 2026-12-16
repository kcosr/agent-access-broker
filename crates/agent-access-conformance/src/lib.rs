//! A test-only backend that uses every extension point of the backend
//! contract: a namespace-capable resource type with an action-input
//! projection and configured roots, typed configuration, a
//! managed credential profile, JSON, raw-download, and multipart-upload
//! actions (the upload token-only), an explicitly declared live collection
//! filtered by native search authority, an optional companion read with a
//! host-issued authorization proof, a presenter with required and optional
//! embedded bodies with concrete output selection, and (when `endpoints`
//! is enabled) a resource type whose entries keep a private attribute that a
//! single-attempt action consumes. Its writes
//! report a request the SDK proved unsent with a mutation receipt. Broker
//! acceptance tests register it beside the linked
//! backends; that it needs nothing outside this crate and the registration
//! list is the point.
use agent_access_provider::presentation::{
    ActionPresentation, BodyPathSegment, EmbeddedBody, EmbeddedBodyCodec, OutputContentFormat,
    RenderBudget, RenderError, SelectedContent,
};
use agent_access_provider::{
    ActionDescriptor, ActionResultSchemas, AdmittedRequest, BackendConfig, BackendRegistration,
    BodyAdmission, BodyReadError, BoundedDownload, BrokerBodyPart, BrokerBodyPartSpec,
    BuildContext, ClientProfile, CredentialDescriptor, CredentialProfile, EgressDeclaration,
    EgressProxyConfig, MutationReceipt, NamespaceSelectorDescriptor, NativeSearchEnforcement,
    Provider, ProviderBuildError, ProviderError, ProviderInvocation, ProviderResult,
    ProviderResultStream, ProviderState, ReasonCode, ResourceAttributeDescriptor,
    ResourceAttributes, ResourceScopeCapabilities, ResourceScopes, ResourceSelector, ResourceType,
    ResourceTypeDescriptor, ResultSchemaBundle, ScopeRequest, ScopeResolution, ServiceDescriptor,
    StateDisposition, StaticCredentialKind, UpstreamAuthority, UpstreamAuthorization, UpstreamCall,
    UpstreamClient, UpstreamClientSpec, UpstreamError, ValidationContext, attachment_upload_plan,
    complete_upstream_trace, file_upload_body, parse_backend_config, read_bounded_body,
    take_upstream_trace, validate_egress_proxy_config, validate_upstream_allowlist,
    validate_upstream_base_url,
};
use async_trait::async_trait;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant};
use url::Url;

const SERVICE: &str = "conformance";
const LABEL: &str = "providers.conformance";
const MAX_PING_MESSAGE_BYTES: usize = 1024;
const MAX_LIST_ITEMS: usize = 128;

pub static CONFORMANCE_BACKEND: BackendRegistration = BackendRegistration::new(
    agent_access_provider::module_metadata!(),
    SERVICE,
    parse_backend_config::<ConformanceConfig>,
)
.with_resource_types(&[&CONFORMANCE_ITEM_RESOURCE, &CONFORMANCE_ENDPOINT_RESOURCE])
.development_only();

/// Items on shelves, identified as `shelf/item` with up to two nested
/// shelves. Namespaces cover a shelf and everything below it.
pub static CONFORMANCE_ITEM_RESOURCE: ResourceTypeDescriptor = ResourceTypeDescriptor::new(
    ResourceType::from_static("conformance_item"),
    "Conformance item",
    "Conformance items",
    "shelf-one/item-one",
    |value| is_item_path(value, 2..=4),
    &[],
)
.with_namespace(NamespaceSelectorDescriptor::new(
    |value| is_item_path(value, 1..=3),
    "Items on a shelf",
    "Items",
    "shelf-one",
))
.with_action_inputs(item_inputs);

/// Named endpoints that receive pings. Each managed entry keeps the key the
/// upstream expects as a private attribute: encrypted by the broker, shown
/// only through an audited admin reveal, and handed to the provider only for
/// an authorized invocation that targets exactly that endpoint.
pub static CONFORMANCE_ENDPOINT_RESOURCE: ResourceTypeDescriptor = ResourceTypeDescriptor::new(
    ResourceType::from_static("conformance_endpoint"),
    "Conformance endpoint",
    "Conformance endpoints",
    "alerts",
    is_endpoint_name,
    &CONFORMANCE_ENDPOINT_ATTRIBUTES,
)
.with_supports_exclusions(false);

static CONFORMANCE_ENDPOINT_ATTRIBUTES: [ResourceAttributeDescriptor; 1] =
    [ResourceAttributeDescriptor::required(
        "signingKey",
        "Signing key",
        "Key the conformance upstream requires for pings to this endpoint",
        |value| (16..=256).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_graphic()),
    )];

/// An exact item is addressed by its whole path.
fn item_inputs(selector: &ResourceSelector) -> Option<Map<String, Value>> {
    let ResourceSelector::Exact { value } = selector else {
        return None;
    };
    Some(Map::from_iter([("item".into(), json!(value))]))
}

fn is_endpoint_name(value: &str) -> bool {
    (1..=63).contains(&value.len())
        && value.starts_with(|c: char| c.is_ascii_lowercase())
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn is_item_path(value: &str, segments: std::ops::RangeInclusive<usize>) -> bool {
    let parts = value.split('/').collect::<Vec<_>>();
    segments.contains(&parts.len())
        && parts.iter().all(|part| {
            (1..=63).contains(&part.len())
                && part.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// `[providers.conformance]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConformanceConfig {
    pub base_url: String,
    pub allowed_upstream_hosts: Vec<String>,
    #[serde(default)]
    pub egress_proxy: Option<EgressProxyConfig>,
    /// Largest file `item.upload` accepts.
    #[serde(default = "default_max_upload_bytes")]
    pub max_upload_bytes: u64,
    /// Offers `endpoint.ping`. Its endpoints' keys are private resource
    /// attributes, which need managed policy.
    #[serde(default)]
    pub endpoints: bool,
    /// Top-level shelves. When set, items must be on one of them, and
    /// discovery reports access to every item per reachable shelf.
    #[serde(default)]
    pub shelves: Vec<String>,
}

fn default_max_upload_bytes() -> u64 {
    1024 * 1024
}

impl BackendConfig for ConformanceConfig {
    fn deployment_settings(&self) -> serde_json::Value {
        let Self {
            base_url,
            allowed_upstream_hosts,
            egress_proxy: _,
            max_upload_bytes,
            endpoints,
            shelves,
        } = self;
        serde_json::json!({
            "base_url": base_url,
            "allowed_upstream_hosts": allowed_upstream_hosts,
            "max_upload_bytes": max_upload_bytes,
            "endpoints": endpoints,
            "shelves": shelves,
        })
    }

    fn kind(&self) -> &'static str {
        SERVICE
    }

    fn validate(&self, context: &ValidationContext<'_>, errors: &mut Vec<String>) {
        validate_upstream_base_url(
            &format!("{LABEL}.base_url"),
            &self.base_url,
            context.production(),
            errors,
        );
        validate_upstream_allowlist(
            &format!("{LABEL}.allowed_upstream_hosts"),
            &self.allowed_upstream_hosts,
            context.production(),
            errors,
        );
        validate_egress_proxy_config(
            &format!("{LABEL}.egress_proxy"),
            self.egress_proxy.as_ref(),
            errors,
        );
        if self.max_upload_bytes == 0 || self.max_upload_bytes > context.limits.max_http_body_bytes
        {
            errors.push(format!(
                "{LABEL}.max_upload_bytes must be between 1 and limits.max_http_body_bytes"
            ));
        }
        let mut shelves = std::collections::BTreeSet::new();
        if !self
            .shelves
            .iter()
            .all(|shelf| is_item_path(shelf, 1..=1) && shelves.insert(shelf))
        {
            errors.push(format!(
                "{LABEL}.shelves must be distinct single shelf names"
            ));
        }
    }

    /// The type's own validation checks each value's form; the backend adds
    /// what depends on its configuration.
    fn validate_resource_attributes(
        &self,
        resource_type: &ResourceType,
        _attributes: &ResourceAttributes,
    ) -> Result<(), String> {
        if resource_type != CONFORMANCE_ENDPOINT_RESOURCE.id() {
            return Err("conformance items have no private attributes".into());
        }
        if !self.endpoints {
            return Err(format!(
                "conformance endpoints need {LABEL}.endpoints = true"
            ));
        }
        Ok(())
    }

    fn descriptor(&self) -> ServiceDescriptor {
        conformance_descriptor(self)
    }

    fn egress_proxies(&self) -> Vec<(String, &EgressProxyConfig)> {
        self.egress_proxy
            .iter()
            .map(|proxy| (format!("{LABEL}.egress_proxy"), proxy))
            .collect()
    }

    fn build(&self, host: &BuildContext<'_>) -> Result<Arc<dyn Provider>, ProviderBuildError> {
        ConformanceProvider::build(self, host).map(|provider| Arc::new(provider) as _)
    }
}

/// The conformance service exercises invocation shapes and collection metadata.
pub fn conformance_descriptor(config: &ConformanceConfig) -> ServiceDescriptor {
    let item = || json!({"type": "string", "description": "Item path, such as shelf-one/item-one"});
    let locator = json!({
        "type": "object", "required": ["item"],
        "properties": {"item": item()}, "additionalProperties": false
    });
    let mut view = locator.clone();
    view["properties"]["includeNote"] = json!({"type": "boolean", "default": false});
    let upload = json!({
        "type": "object", "required": ["item", "attachments"],
        "properties": {
            "item": item(),
            "attachments": {
                "type": "array", "minItems": 1, "maxItems": 1,
                "items": {
                    "type": "object",
                    "required": ["field", "filename", "contentType", "size", "sha256"],
                    "properties": {
                        "field": {"type": "string"},
                        "filename": {"type": "string"},
                        "contentType": {"type": "string"},
                        "size": {"type": "integer", "minimum": 1, "maximum": config.max_upload_bytes},
                        "sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"}
                    },
                    "additionalProperties": false
                }
            }
        },
        "additionalProperties": false
    });
    let action = |name: &str, description: &str, schema: &Value| {
        ActionDescriptor::new(name, description, schema.clone())
            .scope("item")
            .credential_modes(["service", "per_user"])
    };
    let mut resource_scopes = BTreeMap::from([(
        "item".into(),
        ResourceScopeCapabilities::new(
            CONFORMANCE_ITEM_RESOURCE.id().clone(),
            vec!["exact".into(), "namespace".into(), "all".into()],
        ),
    )]);
    let mut actions = vec![
        action("item.view", "View an item and optionally its note", &view)
            .read_only()
            .reports_universal_reach()
            .companion_read("item.note.view")
            .presentation(Some(ITEM_PRESENTATION))
            .audit_input("item", "Item")
            .result_schemas(result_schemas("item.view")),
        action("item.download", "Download an item's content", &locator)
            .read_only()
            .raw_download()
            .audit_input("item", "Item")
            .result_schemas(result_schemas("item.download")),
        // A write the upstream accepts only with a token, never with
        // delegated access.
        action(
            "item.upload",
            "Replace an item's content with one file",
            &upload,
        )
        .multipart_upload(attachment_upload_plan(&["item"], Some(1)))
        .token_only()
        .audit_input("item", "Item")
        .result_schemas(result_schemas("item.upload")),
        action(
            "item.list",
            "List live items within effective item grants",
            &json!({"type": "object", "properties": {}, "additionalProperties": false}),
        )
        .read_only()
        .native_search(NativeSearchEnforcement::ResultFiltered)
        .listing_of(CONFORMANCE_ITEM_RESOURCE.id().clone())
        .result_schemas(result_schemas("item.list")),
        action("item.note.view", "Read an item's note", &locator)
            .read_only()
            .presentation(Some(NOTE_PRESENTATION))
            .audit_input("item", "Item")
            .result_schemas(result_schemas("item.note.view")),
    ];
    if config.endpoints {
        resource_scopes.insert(
            "endpoint".into(),
            ResourceScopeCapabilities::new(
                CONFORMANCE_ENDPOINT_RESOURCE.id().clone(),
                vec!["exact".into(), "all".into()],
            ),
        );
        actions.push(
            ActionDescriptor::new(
                "endpoint.ping",
                "Send one ping to a configured endpoint",
                json!({
                    "type": "object", "required": ["endpoint", "message"],
                    "properties": {
                        "endpoint": {"type": "string", "description": "Endpoint name, such as alerts"},
                        "message": {"type": "string", "minLength": 1, "maxLength": MAX_PING_MESSAGE_BYTES}
                    },
                    "additionalProperties": false
                }),
            )
            .scope("endpoint")
            .credential_modes(["service"])
            .resource_attributes()
            // The ping message is content, which audit never records.
            .audit_input("endpoint", "Endpoint")
            .result_schemas(result_schemas("endpoint.ping")),
        );
    }
    let descriptor = ServiceDescriptor::new(SERVICE, "Conformance")
        .with_resource_scopes(resource_scopes)
        .with_actions(actions)
        .with_credentials(
            CredentialDescriptor::default()
                .service_kinds(&["bearer_token"])
                .with_profile(
                    CredentialProfile::new("api_token", "bearer_token").with_label("API token"),
                )
                // A token only this provider may present: configuration keeps
                // it from a Git gateway consumer.
                .with_profile(
                    CredentialProfile::new("routed_token", "bearer_token")
                        .with_label("Routed token")
                        .route_bound(),
                ),
        );
    // The upstream its credentials act on, for credential connections.
    match UpstreamAuthority::from_base_url(&config.base_url) {
        Ok(authority) => descriptor.with_upstream_authority(authority),
        Err(_) => descriptor,
    }
}

/// Each action's provider payload, the way a native provider would bundle
/// them: one definition shared by several actions, inlined on load.
static RESULT_SCHEMAS: ResultSchemaBundle = ResultSchemaBundle::new(&[r##"{
    "definitions": {
        "item": {"type": "string", "description": "Item path."},
        "note": {"type": "object", "properties": {"body": {"type": "string"}}, "required": ["body"]}
    },
    "actions": {
        "item.view": {"success": {"type": "object", "properties": {
            "item": {"type": "object", "properties": {
                "path": {"$ref": "#/definitions/item"},
                "title": {"type": "string"},
                "body": {"type": "string"},
                "relatedTitle": {"type": "string", "description": "Present only with universal reach."}
            }, "required": ["path", "title", "body"]},
            "note": {"$ref": "#/definitions/note", "description": "Present when includeNote is true."}
        }, "required": ["item"]}},
        "item.download": {"success": {"type": "object", "description": "Download metadata.", "properties": {
            "item": {"$ref": "#/definitions/item"},
            "contentType": {"type": "string"},
            "size": {"type": ["integer", "null"], "description": "Null when the upstream sent no Content-Length."}
        }, "required": ["item", "contentType", "size"]}},
        "item.upload": {"success": {"type": "object", "properties": {
            "item": {"$ref": "#/definitions/item"},
            "filename": {"type": "string"},
            "size": {"type": "integer"},
            "sha256": {"type": "string"},
            "revision": {"description": "The upstream's revision value, passed through; null when absent."}
        }, "required": ["item", "filename", "size", "sha256", "revision"]}},
        "item.list": {"success": {"type": "object", "properties": {
            "items": {"type": "array", "items": {"type": "object", "properties": {
                "path": {"$ref": "#/definitions/item"}
            }, "required": ["path"]}}
        }, "required": ["items"]}},
        "item.note.view": {"success": {"type": "object", "properties": {
            "note": {"$ref": "#/definitions/note"}
        }, "required": ["note"]}},
        "endpoint.ping": {"success": {"type": "object", "properties": {
            "endpoint": {"type": "string"},
            "receipt": {"type": "string"}
        }, "required": ["endpoint", "receipt"]}}
    }
}"##]);

fn result_schemas(action: &str) -> ActionResultSchemas {
    RESULT_SCHEMAS.action(action)
}

const BODY_FORMATS: &[OutputContentFormat] =
    &[OutputContentFormat::Markdown, OutputContentFormat::Text];
const ITEM_PRESENTATION: ActionPresentation = ActionPresentation::new(
    &[
        EmbeddedBody::new(&[BodyPathSegment::Field("item")], "body", &PlainBody),
        EmbeddedBody::new(
            &[BodyPathSegment::OptionalField("note")],
            "body",
            &PlainBody,
        ),
    ],
    BODY_FORMATS,
    OutputContentFormat::Text,
);
const NOTE_PRESENTATION: ActionPresentation = ActionPresentation::new(
    &[EmbeddedBody::new(
        &[BodyPathSegment::Field("note")],
        "body",
        &PlainBody,
    )],
    BODY_FORMATS,
    OutputContentFormat::Text,
);

/// An item's body is plain text: Markdown escapes it, text keeps it.
struct PlainBody;
impl EmbeddedBodyCodec for PlainBody {
    fn supported_formats(&self) -> &'static [OutputContentFormat] {
        BODY_FORMATS
    }
    fn select(
        &self,
        source: &Value,
        format: OutputContentFormat,
        max_body_bytes: u64,
        budget: &mut RenderBudget,
    ) -> Result<Option<SelectedContent>, RenderError> {
        let body = source.as_str().ok_or(RenderError)?;
        if body.len() as u64 > max_body_bytes {
            return Err(RenderError);
        }
        budget.charge_node().map_err(|_| RenderError)?;
        budget.charge_work(body.len()).map_err(|_| RenderError)?;
        let selected = match format {
            OutputContentFormat::Text => SelectedContent::text(body),
            OutputContentFormat::Markdown => {
                let mut text = String::new();
                let mut characters = body.chars().peekable();
                while let Some(character) = characters.next() {
                    let character = match character {
                        '\r' => {
                            if characters.peek() == Some(&'\n') {
                                characters.next();
                            }
                            '\n'
                        }
                        '\n' | '\t' => character,
                        value if value.is_control() => ' ',
                        value => value,
                    };
                    if matches!(character, '\\' | '`' | '*' | '_' | '[' | ']' | '<' | '>') {
                        text.push('\\');
                    }
                    text.push(character);
                    if text.len() as u64 > max_body_bytes.saturating_mul(2) {
                        return Err(RenderError);
                    }
                }
                SelectedContent::markdown(text)
            }
            _ => return Err(RenderError),
        };
        Ok(Some(selected))
    }
}

struct ConformanceProvider {
    requests: UpstreamClient,
    downloads: UpstreamClient,
    uploads: UpstreamClient,
    /// A ping is not idempotent, so its client never retries on its own.
    pings: UpstreamClient,
    endpoints: bool,
    shelves: Vec<String>,
    max_response_bytes: u64,
    max_download_bytes: u64,
    idle_timeout: Duration,
    max_upload_bytes: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PingInputs {
    endpoint: String,
    message: String,
}

fn ping_inputs(inputs: &Value) -> Result<PingInputs, ProviderError> {
    let inputs: PingInputs = parse(inputs)?;
    if !is_endpoint_name(&inputs.endpoint) {
        return Err(invalid("conformance endpoint name is invalid"));
    }
    if inputs.message.is_empty() || inputs.message.len() > MAX_PING_MESSAGE_BYTES {
        return Err(invalid("conformance ping message must be 1 to 1024 bytes"));
    }
    Ok(inputs)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ItemInputs {
    item: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ViewInputs {
    item: String,
    #[serde(default)]
    include_note: bool,
}

fn list_inputs(inputs: &Value) -> Result<(), ProviderError> {
    if !inputs.as_object().is_some_and(Map::is_empty) {
        return Err(invalid("conformance listing accepts an empty input object"));
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct UploadInputs {
    item: String,
    attachments: Vec<AttachmentInput>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AttachmentInput {
    field: String,
    filename: String,
    content_type: String,
    size: u64,
    sha256: String,
}

fn invalid(message: &str) -> ProviderError {
    ProviderError::deny(ReasonCode::InputInvalid, message)
}

fn parse<T: serde::de::DeserializeOwned>(inputs: &Value) -> Result<T, ProviderError> {
    serde_json::from_value(inputs.clone()).map_err(|_| invalid("conformance inputs are invalid"))
}

fn checked_item(item: &str) -> Result<&str, ProviderError> {
    CONFORMANCE_ITEM_RESOURCE
        .is_canonical_target(item)
        .then_some(item)
        .ok_or_else(|| invalid("conformance item path is invalid"))
}

fn upload_inputs(inputs: &Value, max_bytes: u64) -> Result<UploadInputs, ProviderError> {
    let inputs: UploadInputs = parse(inputs)?;
    checked_item(&inputs.item)?;
    let [attachment] = inputs.attachments.as_slice() else {
        return Err(invalid("conformance.item.upload takes exactly one file"));
    };
    if attachment.size == 0 || attachment.size > max_bytes {
        return Err(ProviderError::deny(
            ReasonCode::AttachmentSizeDenied,
            "conformance upload exceeds the configured size",
        ));
    }
    Ok(inputs)
}

fn upstream_error(error: UpstreamError) -> ProviderError {
    match error {
        agent_access_provider::UpstreamError::Authorization(failure) => *failure,
        other => ProviderError::error(other.reason_code(), "conformance upstream request failed"),
    }
}

/// The failure of an action's only write: a request the SDK proved never
/// reached the upstream also reports that nothing was applied.
fn write_error(error: UpstreamError) -> ProviderError {
    let unsent = matches!(
        error,
        UpstreamError::NotSent { .. } | UpstreamError::Authorization(_)
    );
    let failure = upstream_error(error);
    if unsent {
        failure.with_mutation_receipt(MutationReceipt::not_applied())
    } else {
        failure
    }
}

fn status_error(status: reqwest::StatusCode) -> ProviderError {
    match status.as_u16() {
        401 => ProviderError::deny(
            ReasonCode::UpstreamUnauthorized,
            "conformance rejected the credential",
        ),
        403 => ProviderError::deny(
            ReasonCode::UpstreamForbidden,
            "conformance denied the request",
        ),
        _ => ProviderError::error(ReasonCode::UpstreamFailed, "conformance request failed"),
    }
}

impl ConformanceProvider {
    fn build(
        config: &ConformanceConfig,
        host: &BuildContext<'_>,
    ) -> Result<Self, ProviderBuildError> {
        let base = Url::parse(&format!("{}/", config.base_url.trim_end_matches('/')))
            .map_err(|_| ProviderBuildError::invalid(format!("{LABEL}.base_url is invalid")))?;
        let client = |profile| {
            UpstreamClient::build(
                UpstreamClientSpec::new(
                    LABEL,
                    SERVICE,
                    &base,
                    EgressDeclaration::Ordinary(config.egress_proxy.as_ref()),
                    &config.allowed_upstream_hosts,
                    profile,
                ),
                host.clients(),
            )
        };
        Ok(Self {
            requests: client(ClientProfile::Request)?,
            downloads: client(ClientProfile::Stream)?,
            uploads: client(ClientProfile::Upload)?,
            pings: client(ClientProfile::SingleAttempt)?,
            endpoints: config.endpoints,
            shelves: config.shelves.clone(),
            max_response_bytes: host.limits().max_upstream_response_bytes,
            max_download_bytes: host.limits().max_download_bytes,
            idle_timeout: Duration::from_millis(host.limits().streaming_idle_timeout_ms),
            max_upload_bytes: config.max_upload_bytes,
        })
    }

    fn url(&self, item: &str, content: bool) -> Url {
        let mut url = self.requests.base().clone();
        {
            let mut segments = url.path_segments_mut().expect("base URLs have a path");
            segments
                .pop_if_empty()
                .push("items")
                .extend(item.split('/'));
            if content {
                segments.push("content");
            }
        }
        url
    }

    /// The selected bearer token, which the SDK presents when the request is
    /// sent. Every other kind, including one this version does not know, is
    /// rejected.
    fn authorization(request: &ProviderInvocation) -> Result<UpstreamAuthorization, ProviderError> {
        match request.execution().static_credential() {
            Some(credential) if credential.kind() == StaticCredentialKind::BearerToken => {
                Ok(credential.authorization())
            }
            _ => Err(ProviderError::deny(
                ReasonCode::CredentialNotProvisioned,
                "conformance needs a bearer token",
            )),
        }
    }

    /// Reads a JSON response within the response limit, each chunk within
    /// the streaming idle timeout, and passes it to `parse`. The request's
    /// trace is recorded once the outcome is known, so a body that fails
    /// after a successful status is traced as the failure it is.
    async fn read_json<T>(
        &self,
        mut response: reqwest::Response,
        parse: impl FnOnce(Value) -> Result<T, ProviderError>,
    ) -> Result<T, ProviderError> {
        let trace = take_upstream_trace(&mut response);
        let outcome = self.read_json_body(response).await.and_then(parse);
        if let Some(trace) = trace {
            trace.complete(outcome.as_ref().err().map(|error| error.reason_code()));
        }
        outcome
    }

    async fn read_json_body(&self, response: reqwest::Response) -> Result<Value, ProviderError> {
        if !response.status().is_success() {
            return Err(status_error(response.status()));
        }
        let protocol = |message| ProviderError::error(ReasonCode::UpstreamProtocolFailed, message);
        let body = read_bounded_body(response, self.max_response_bytes, Some(self.idle_timeout))
            .await
            .map_err(|error| match error {
                BodyReadError::TooLarge => protocol("conformance response exceeds the limit"),
                BodyReadError::IdleTimeout => ProviderError::error(
                    ReasonCode::UpstreamTimeout,
                    "conformance response stalled",
                ),
                _ => ProviderError::error(
                    ReasonCode::UpstreamConnectionFailed,
                    "conformance response failed",
                ),
            })?;
        serde_json::from_slice(&body).map_err(|_| protocol("conformance response is not JSON"))
    }

    fn result(
        action: &str,
        item: &str,
        result: Value,
        status: u16,
        started: Instant,
    ) -> ProviderResult {
        ProviderResult::new(result)
            .with_audit(json!({"provider": SERVICE, "operation": action, "item": item}))
            .with_upstream(Some(status), Some(started.elapsed().as_millis() as u64))
            .with_object_ids(json!({"item": item}))
    }

    /// Sends one ping with the endpoint's private key. The runtime resolved
    /// the key from the authorized endpoint's managed entry; it never enters
    /// the result, audit, or errors.
    async fn ping(&self, request: &ProviderInvocation) -> Result<ProviderResult, ProviderError> {
        let inputs = ping_inputs(request.inputs())?;
        let Some(key) = request.resource_attributes().get("signingKey") else {
            return Err(ProviderError::deny(
                ReasonCode::ScopeUnresolved,
                "conformance endpoint has no signing key configured",
            ));
        };
        let mut url = self.pings.base().clone();
        url.path_segments_mut()
            .expect("base URLs have a path")
            .pop_if_empty()
            .extend(["endpoints", inputs.endpoint.as_str(), "ping"]);
        let authorization = Self::authorization(request)?;
        let started = Instant::now();
        let response = self
            .pings
            .send(
                endpoint_key(self.pings.request(reqwest::Method::POST, url), key)
                    .json(&json!({"message": inputs.message})),
                UpstreamCall::new("endpoint.ping").with_authorization(&authorization),
            )
            .await
            .map_err(write_error)?;
        let status = response.status().as_u16();
        let receipt = self
            .read_json(response, |value| {
                value
                    .get("receipt")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .ok_or_else(|| {
                        ProviderError::error(
                            ReasonCode::UpstreamProtocolFailed,
                            "conformance ping receipt is missing",
                        )
                    })
            })
            .await?;
        Ok(ProviderResult::new(json!({"endpoint": inputs.endpoint, "receipt": receipt})).with_audit(
                json!({"provider": SERVICE, "operation": "endpoint.ping", "endpoint": inputs.endpoint}),
            ).with_upstream(Some(status), Some(started.elapsed().as_millis() as u64)).with_object_ids(json!({"endpoint": inputs.endpoint})))
    }

    /// The test upstream exposes a finite inventory. Validate it before
    /// releasing only canonical paths inside the invocation's authority.
    async fn list(&self, request: &ProviderInvocation) -> Result<ProviderResult, ProviderError> {
        // Native search admission does not run the scope-resolution hook.
        list_inputs(request.inputs())?;
        let authority = request.search_authorization()?;
        if authority.scope_type != "item" || authority.scope.is_empty() {
            return Err(ProviderError::deny(
                ReasonCode::ServiceActionDenied,
                "conformance listing has no item authority",
            ));
        }
        let authorization = Self::authorization(request)?;
        let mut url = self.requests.base().clone();
        url.path_segments_mut()
            .expect("base URLs have a path")
            .pop_if_empty()
            .push("items");
        let started = Instant::now();
        let response = self
            .requests
            .send(
                self.requests.request(reqwest::Method::GET, url),
                UpstreamCall::new("item.list").with_authorization(&authorization),
            )
            .await
            .map_err(upstream_error)?;
        let status = response.status().as_u16();
        let items = self
            .read_json(response, |value| {
                let protocol = || {
                    ProviderError::error(
                        ReasonCode::UpstreamProtocolFailed,
                        "conformance inventory is malformed or exceeds the item limit",
                    )
                };
                let candidates = value
                    .get("items")
                    .and_then(Value::as_array)
                    .ok_or_else(protocol)?;
                if candidates.len() > MAX_LIST_ITEMS {
                    return Err(protocol());
                }
                let mut items = BTreeSet::new();
                for candidate in candidates {
                    let item = candidate
                        .as_str()
                        .filter(|item| is_item_path(item, 2..=4))
                        .ok_or_else(protocol)?;
                    if authority.scope.matches(item) && self.on_configured_shelf(item) {
                        items.insert(item.to_owned());
                    }
                }
                Ok(items
                    .into_iter()
                    .map(|path| json!({"path": path}))
                    .collect::<Vec<_>>())
            })
            .await?;
        Ok(ProviderResult::new(json!({"items": items}))
            .with_audit(json!({"provider": SERVICE, "operation": "item.list"}))
            .with_upstream(Some(status), Some(started.elapsed().as_millis() as u64)))
    }

    async fn view(
        &self,
        request: &ProviderInvocation,
        item: &str,
    ) -> Result<ProviderResult, ProviderError> {
        let include_note = parse::<ViewInputs>(request.inputs())?.include_note;
        if include_note && !request.companion_read_authorized("item.note.view") {
            return Err(ProviderError::deny(
                ReasonCode::ServiceActionDenied,
                "including a note requires item.note.view authority with the same credential mode",
            ));
        }
        let authorization = Self::authorization(request)?;
        let started = Instant::now();
        let response = self
            .requests
            .send(
                self.requests
                    .request(reqwest::Method::GET, self.url(item, false)),
                UpstreamCall::new("item.view").with_authorization(&authorization),
            )
            .await
            .map_err(upstream_error)?;
        let status = response.status().as_u16();
        let (title, body, related_title) = self
            .read_json(response, |value| {
                let text = |name: &str| value.get(name).and_then(Value::as_str).map(str::to_owned);
                // Exercise the host's proof with metadata in this very
                // response. No other item is fetched or added to authority.
                let related_title = if request.universal_reach() {
                    match value.get("relatedTitle") {
                        None => None,
                        Some(Value::String(title)) => Some(title.clone()),
                        Some(_) => {
                            return Err(ProviderError::error(
                                ReasonCode::UpstreamProtocolFailed,
                                "conformance related title is malformed",
                            ));
                        }
                    }
                } else {
                    None
                };
                match (text("title"), text("body")) {
                    (Some(title), Some(body)) => Ok((title, body, related_title)),
                    _ => Err(ProviderError::error(
                        ReasonCode::UpstreamProtocolFailed,
                        "conformance item is malformed",
                    )),
                }
            })
            .await?;
        let mut result = json!({"item": {"path": item, "title": title, "body": body}});
        if let Some(related_title) = related_title {
            result["item"]["relatedTitle"] = json!(related_title);
        }
        if include_note {
            result["note"] = self.note(request, item).await?.result["note"].clone();
        }
        Ok(Self::result("item.view", item, result, status, started))
    }

    async fn note(
        &self,
        request: &ProviderInvocation,
        item: &str,
    ) -> Result<ProviderResult, ProviderError> {
        let authorization = Self::authorization(request)?;
        let started = Instant::now();
        let mut url = self.url(item, false);
        url.path_segments_mut()
            .expect("base URLs have a path")
            .push("note");
        let response = self
            .requests
            .send(
                self.requests.request(reqwest::Method::GET, url),
                UpstreamCall::new("item.note.view").with_authorization(&authorization),
            )
            .await
            .map_err(upstream_error)?;
        let status = response.status().as_u16();
        let body = self
            .read_json(response, |value| {
                value
                    .get("body")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .ok_or_else(|| {
                        ProviderError::error(
                            ReasonCode::UpstreamProtocolFailed,
                            "conformance note is malformed",
                        )
                    })
            })
            .await?;
        Ok(Self::result(
            "item.note.view",
            item,
            json!({"note": {"body": body}}),
            status,
            started,
        ))
    }

    async fn download(
        &self,
        request: &ProviderInvocation,
        item: &str,
    ) -> Result<ProviderResult, ProviderError> {
        let authorization = Self::authorization(request)?;
        let started = Instant::now();
        let mut response = self
            .downloads
            .send_with_deadline(
                self.downloads
                    .request(reqwest::Method::GET, self.url(item, true)),
                self.idle_timeout,
                UpstreamCall::new("item.download").with_authorization(&authorization),
            )
            .await
            .map_err(upstream_error)?;
        if !response.status().is_success() {
            let error = status_error(response.status());
            complete_upstream_trace(&mut response, Some(error.reason_code()));
            return Err(error);
        }
        let size = response.content_length();
        if size.is_some_and(|size| size > self.max_download_bytes) {
            let error = ProviderError::deny(
                ReasonCode::AttachmentSizeDenied,
                "conformance content exceeds the download limit",
            );
            complete_upstream_trace(&mut response, Some(error.reason_code()));
            return Err(error);
        }
        complete_upstream_trace(&mut response, None);
        let status = response.status().as_u16();
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("application/octet-stream")
            .to_owned();
        let mut result = Self::result(
            "item.download",
            item,
            json!({"item": item, "contentType": content_type, "size": size}),
            status,
            started,
        );
        result.stream = Some(ProviderResultStream::from_bounded_response(
            content_type,
            response,
            BoundedDownload::new(
                "conformance download",
                self.max_download_bytes,
                ReasonCode::AttachmentSizeDenied,
                self.idle_timeout,
            )
            .with_expected_size(size),
        ));
        Ok(result)
    }

    async fn upload(
        &self,
        request: &ProviderInvocation,
        item: &str,
    ) -> Result<ProviderResult, ProviderError> {
        let inputs = upload_inputs(request.inputs(), self.max_upload_bytes)?;
        let attachment = &inputs.attachments[0];
        let [part] = request.body_parts() else {
            return Err(ProviderError::deny(
                ReasonCode::BodyMalformed,
                "conformance.item.upload takes one file part",
            ));
        };
        check_part(part, attachment)?;
        let authorization = Self::authorization(request)?;
        let started = Instant::now();
        let builder = self
            .uploads
            .request(reqwest::Method::PUT, self.url(item, true))
            .header(
                reqwest::header::CONTENT_TYPE,
                attachment.content_type.as_str(),
            );
        let (builder, progress) = match part.temp_file_path() {
            Some(path) => {
                let (body, progress) = file_upload_body(path).await.map_err(|_| {
                    ProviderError::error(
                        ReasonCode::BodyMalformed,
                        "conformance upload file is unavailable",
                    )
                })?;
                (builder.body(body), Some(progress))
            }
            None => (builder.body(part.bytes.clone()), None),
        };
        let response = self
            .uploads
            .send_upload(
                builder,
                progress,
                self.idle_timeout,
                UpstreamCall::new("item.upload").with_authorization(&authorization),
            )
            .await
            .map_err(write_error)?;
        let status = response.status().as_u16();
        let revision = self
            .read_json(response, |value| Ok(value.get("revision").cloned()))
            .await?;
        Ok(Self::result(
            "item.upload",
            item,
            json!({
                "item": item,
                "filename": attachment.filename,
                "size": attachment.size,
                "sha256": attachment.sha256,
                "revision": revision,
            }),
            status,
            started,
        ))
    }
}

/// The uploaded part must be the one the admitted metadata described.
fn check_part(part: &BrokerBodyPart, attachment: &AttachmentInput) -> Result<(), ProviderError> {
    let mismatch = |reason, message| Err(ProviderError::deny(reason, message));
    if part.name != attachment.field
        || part.file_name.as_deref() != Some(attachment.filename.as_str())
    {
        return mismatch(
            ReasonCode::BodyMalformed,
            "conformance file part does not match its metadata",
        );
    }
    if part.content_type.as_deref() != Some(attachment.content_type.as_str()) {
        return mismatch(
            ReasonCode::AttachmentMediaTypeDenied,
            "conformance file type does not match its metadata",
        );
    }
    if part.size() != attachment.size || part.sha256_hex() != attachment.sha256 {
        return mismatch(
            ReasonCode::AttachmentIntegrityMismatch,
            "conformance file does not match its metadata",
        );
    }
    Ok(())
}

impl ConformanceProvider {
    fn on_configured_shelf(&self, item: &str) -> bool {
        self.shelves.is_empty()
            || self
                .shelves
                .iter()
                .any(|shelf| item.split('/').next() == Some(shelf.as_str()))
    }

    fn local_scopes(&self, action: &str, inputs: &Value) -> Result<ResourceScopes, ProviderError> {
        if action == "endpoint.ping" && self.endpoints {
            let endpoint = ping_inputs(inputs)?.endpoint;
            return Ok(BTreeMap::from([("endpoint".into(), vec![endpoint])]));
        }
        if action == "item.list" {
            list_inputs(inputs)?;
            return Ok(BTreeMap::from([("item".into(), vec![])]));
        }
        let item = match action {
            "item.view" => parse::<ViewInputs>(inputs)?.item,
            "item.download" | "item.note.view" => parse::<ItemInputs>(inputs)?.item,
            "item.upload" => upload_inputs(inputs, self.max_upload_bytes)?.item,
            _ => {
                return Err(ProviderError::deny(
                    ReasonCode::ServiceActionDenied,
                    "conformance action is not supported",
                ));
            }
        };
        checked_item(&item)?;
        if !self.on_configured_shelf(&item) {
            return Err(invalid("conformance item is not on a configured shelf"));
        }
        Ok(BTreeMap::from([("item".into(), vec![item])]))
    }
}

#[async_trait]
impl Provider for ConformanceProvider {
    async fn resolve_scopes(
        &self,
        request: ScopeRequest<'_>,
    ) -> Result<ScopeResolution, ProviderError> {
        self.local_scopes(request.action(), request.inputs())
            .map(ScopeResolution::resources)
    }

    fn resource_roots(&self, resource_type: &ResourceType) -> Vec<String> {
        if resource_type == CONFORMANCE_ITEM_RESOURCE.id() {
            self.shelves.clone()
        } else {
            Vec::new()
        }
    }

    async fn authorize_body_parts(
        &self,
        request: &AdmittedRequest,
        _state: Option<&ProviderState>,
    ) -> Result<BodyAdmission, ProviderError> {
        if request.action() != "item.upload" {
            return Err(ProviderError::deny(
                ReasonCode::BodyMalformed,
                "conformance action does not accept file parts",
            ));
        }
        let inputs = upload_inputs(request.inputs(), self.max_upload_bytes)?;
        let part_specs = inputs
            .attachments
            .into_iter()
            .map(|attachment| {
                BrokerBodyPartSpec::new(
                    attachment.field,
                    attachment.filename,
                    attachment.content_type,
                    attachment.size,
                    attachment.sha256,
                )
            })
            .collect();
        Ok(BodyAdmission::new(part_specs, StateDisposition::Keep))
    }

    async fn invoke(&self, request: ProviderInvocation) -> Result<ProviderResult, ProviderError> {
        if request.action() == "endpoint.ping" && self.endpoints {
            return self.ping(&request).await;
        }
        if request.action() == "item.list" {
            return self.list(&request).await;
        }
        let item = request
            .resource_scopes()?
            .get("item")
            .and_then(|items| items.first())
            .cloned()
            .ok_or_else(|| invalid("conformance item scope is missing"))?;
        match request.action() {
            "item.view" => self.view(&request, &item).await,
            "item.note.view" => self.note(&request, &item).await,
            "item.download" => self.download(&request, &item).await,
            "item.upload" => self.upload(&request, &item).await,
            _ => Err(ProviderError::deny(
                ReasonCode::ServiceActionDenied,
                "conformance action is not supported",
            )),
        }
    }
}

/// `request` with the endpoint's private key, marked sensitive so the client
/// keeps it on the endpoint's own origin. A key no header value can hold
/// fails the request build, as an unmarked header would.
fn endpoint_key(request: reqwest::RequestBuilder, key: &str) -> reqwest::RequestBuilder {
    match reqwest::header::HeaderValue::from_str(key) {
        Ok(mut value) => {
            value.set_sensitive(true);
            request.header("X-Endpoint-Key", value)
        }
        Err(_) => request.header("X-Endpoint-Key", key),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_access_provider::presentation::{
        ResponseOptions, inject_selected_content_schema, present_result, resolve_response_options,
        response_capabilities,
    };
    use agent_access_provider::test_support::{
        InvocationBuilder, TestHost, assert_result_conforms, bearer_credential,
        check_strict_conformance, install_trace_capture,
    };
    use agent_access_provider::{
        ActionIo, CorrelationContext, ProviderLimits, SearchAuthorization,
        SearchAuthorizationScope, host::with_provider_context,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// Every provider invocation in these tests is checked strictly
    /// against the action's declared result schemas.
    trait CheckedInvoke {
        async fn checked_invoke(
            &self,
            request: ProviderInvocation,
        ) -> Result<ProviderResult, ProviderError>;
    }

    impl CheckedInvoke for ConformanceProvider {
        async fn checked_invoke(
            &self,
            request: ProviderInvocation,
        ) -> Result<ProviderResult, ProviderError> {
            let action = conformance_descriptor(&config("https://conformance.example.test"))
                .action(request.action())
                .cloned()
                .expect("a declared conformance action");
            let outcome = Provider::invoke(self, request).await;
            assert_result_conforms(&action, &outcome);
            outcome
        }
    }

    fn config(base_url: &str) -> ConformanceConfig {
        ConformanceConfig {
            base_url: base_url.into(),
            allowed_upstream_hosts: vec![format!("{base_url}/**")],
            egress_proxy: None,
            max_upload_bytes: default_max_upload_bytes(),
            endpoints: true,
            shelves: Vec::new(),
        }
    }

    fn provider(base_url: &str, limits: ProviderLimits) -> ConformanceProvider {
        ConformanceProvider::build(&config(base_url), &TestHost::with_limits(limits).context())
            .unwrap()
    }

    #[test]
    fn managed_transfer_refusal_keeps_host_origin_and_marks_only_a_write_unsent() {
        use agent_access_provider::host::{HostPort, port_failure};

        let refusal = port_failure(
            HostPort::ManagedTransfer,
            ProviderError::error(
                ReasonCode::ManagedStoreUnavailable,
                "outbound request owner unavailable",
            ),
        );
        let denied = || UpstreamError::Authorization(Box::new(refusal.clone()));
        let read = upstream_error(denied());
        assert_eq!(
            read.reason_code().host_port(),
            Some(HostPort::ManagedTransfer)
        );
        assert_eq!(read, refusal);
        let write = write_error(denied());
        assert_eq!(
            write.reason_code().host_port(),
            Some(HostPort::ManagedTransfer)
        );
        assert_eq!(
            write,
            refusal.with_mutation_receipt(MutationReceipt::not_applied())
        );
    }

    #[test]
    fn only_unsent_writes_report_that_nothing_was_applied() {
        let unsent = || UpstreamError::NotSent {
            timed_out: false,
            detail: "connection refused".into(),
        };
        let write = write_error(unsent());
        assert_eq!(write.reason_code(), ReasonCode::UpstreamConnectionFailed);
        assert_eq!(
            write.result.as_deref(),
            Some(&json!({"mutationStatus": "not_applied", "retrySafe": true}))
        );
        assert!(upstream_error(unsent()).result.is_none());
        assert!(write_error(UpstreamError::Timeout).result.is_none());
    }

    #[test]
    fn build_declares_each_transfer_profile_with_the_configured_proxy() {
        let host = TestHost::default();
        let mut config = config("https://conformance.example.test");
        config.egress_proxy = Some(EgressProxyConfig {
            url: "http://conformance-proxy.example:3128".into(),
            username_ref: None,
            password_ref: None,
        });
        ConformanceProvider::build(&config, &host.context()).unwrap();
        let built = host.built_clients();
        assert_eq!(
            built
                .iter()
                .map(|client| client.profile)
                .collect::<Vec<_>>(),
            [
                ClientProfile::Request,
                ClientProfile::Stream,
                ClientProfile::Upload,
                ClientProfile::SingleAttempt,
            ]
        );
        for client in built {
            assert_eq!(client.label, LABEL);
            assert_eq!(
                client.route.audit_value(),
                json!({"mode": "service", "proxy": "http://conformance-proxy.example:3128"})
            );
        }
    }

    fn invocation(
        action: &str,
        inputs: Value,
        body_parts: Vec<BrokerBodyPart>,
    ) -> ProviderInvocation {
        let resource_scopes = inputs["item"]
            .as_str()
            .map(|item| BTreeMap::from([("item".into(), vec![item.to_owned()])]))
            .unwrap_or_default();
        InvocationBuilder::new(SERVICE, action)
            .inputs(inputs)
            .resources(resource_scopes)
            .credential(bearer_credential("token"))
            .body_parts(body_parts)
            .build()
    }

    const KEY: &str = "endpoint-key-sentinel-0123456789";

    fn ping(key: Option<&str>) -> ProviderInvocation {
        let request = invocation(
            "endpoint.ping",
            json!({"endpoint": "alerts", "message": "hello"}),
            Vec::new(),
        );
        InvocationBuilder::from(request)
            .resources(BTreeMap::from([("endpoint".into(), vec!["alerts".into()])]))
            .resource_attributes(
                key.map(|key| BTreeMap::from([("signingKey".to_string(), key.to_string())]).into())
                    .unwrap_or_default(),
            )
            .build()
    }

    #[tokio::test]
    async fn pings_carry_the_endpoint_key_once_and_keep_it_private() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/endpoints/alerts/ping"))
            .and(wiremock::matchers::header("x-endpoint-key", KEY))
            .and(wiremock::matchers::header("authorization", "Bearer token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"receipt": "r-1"})))
            .expect(1)
            .mount(&server)
            .await;
        let result = provider(&server.uri(), ProviderLimits::default())
            .checked_invoke(ping(Some(KEY)))
            .await
            .unwrap();
        assert_eq!(
            result.result,
            json!({"endpoint": "alerts", "receipt": "r-1"})
        );
        let visible = format!(
            "{} {:?} {:?}",
            result.result, result.audit, result.object_ids
        );
        assert!(!visible.contains(KEY));
    }

    #[tokio::test]
    async fn pings_are_sent_once_and_need_a_configured_key() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/endpoints/alerts/ping"))
            .respond_with(ResponseTemplate::new(503))
            .expect(1)
            .mount(&server)
            .await;
        let provider = provider(&server.uri(), ProviderLimits::default());
        let failed = provider.checked_invoke(ping(Some(KEY))).await.unwrap_err();
        assert_eq!(failed.reason_code(), ReasonCode::UpstreamFailed);
        let unconfigured = provider.checked_invoke(ping(None)).await.unwrap_err();
        assert_eq!(unconfigured.reason_code(), ReasonCode::ScopeUnresolved);
        assert!(!format!("{failed:?}").contains(KEY));
    }

    #[test]
    fn shelves_bound_items_and_are_the_item_roots() {
        let exact = ResourceSelector::Exact {
            value: "shelf-one/item-one".into(),
        };
        assert_eq!(
            CONFORMANCE_ITEM_RESOURCE.action_inputs(&exact),
            Some(Map::from_iter([(
                "item".into(),
                json!("shelf-one/item-one")
            )]))
        );
        for selector in [
            ResourceSelector::Namespace {
                value: "shelf-one".into(),
            },
            ResourceSelector::All,
        ] {
            assert_eq!(CONFORMANCE_ITEM_RESOURCE.action_inputs(&selector), None);
        }
        let mut provider = provider(
            "https://conformance.example.test",
            ProviderLimits::default(),
        );
        assert!(
            provider
                .resource_roots(CONFORMANCE_ITEM_RESOURCE.id())
                .is_empty()
        );
        provider.shelves = vec!["shelf-one".into(), "shelf-two".into()];
        assert_eq!(
            provider.resource_roots(CONFORMANCE_ITEM_RESOURCE.id()),
            ["shelf-one", "shelf-two"]
        );
        assert!(
            provider
                .resource_roots(CONFORMANCE_ENDPOINT_RESOURCE.id())
                .is_empty()
        );
        assert!(
            provider
                .local_scopes("item.view", &json!({"item": "shelf-two/item"}))
                .is_ok()
        );
        let outside = provider
            .local_scopes("item.view", &json!({"item": "shelf-three/item"}))
            .unwrap_err();
        assert_eq!(outside.reason_code(), ReasonCode::InputInvalid);
        let mut config = config("https://conformance.example.test");
        for shelves in [vec!["a/b"], vec!["one", "one"], vec![""]] {
            config.shelves = shelves.into_iter().map(String::from).collect();
            let mut errors = Vec::new();
            config.validate(
                &ValidationContext::new(
                    "development",
                    "toml",
                    &ProviderLimits::default(),
                    Default::default(),
                ),
                &mut errors,
            );
            assert_eq!(
                errors,
                ["providers.conformance.shelves must be distinct single shelf names"]
            );
        }
    }

    #[test]
    fn endpoint_keys_are_validated_by_the_type_and_the_backend() {
        let endpoint = &CONFORMANCE_ENDPOINT_RESOURCE;
        let exact = agent_access_provider::ResourceSelector::Exact {
            value: "alerts".into(),
        };
        let key = |value: &str| -> ResourceAttributes {
            BTreeMap::from([("signingKey".to_string(), value.to_string())]).into()
        };
        endpoint
            .validate_attributes(&exact, &key(KEY), true)
            .unwrap();
        assert!(
            endpoint
                .validate_attributes(&exact, &key("short"), true)
                .is_err()
        );
        assert!(
            endpoint
                .validate_attributes(&exact, &ResourceAttributes::default(), true)
                .is_err()
        );
        assert!(
            endpoint
                .validate_attributes(
                    &agent_access_provider::ResourceSelector::All,
                    &key(KEY),
                    true
                )
                .is_err()
        );
        let mut config = config("https://conformance.example.test");
        config
            .validate_resource_attributes(endpoint.id(), &key(KEY))
            .unwrap();
        assert!(
            config
                .validate_resource_attributes(CONFORMANCE_ITEM_RESOURCE.id(), &key(KEY))
                .is_err()
        );
        config.endpoints = false;
        assert_eq!(
            config
                .validate_resource_attributes(endpoint.id(), &key(KEY))
                .unwrap_err(),
            "conformance endpoints need providers.conformance.endpoints = true"
        );
    }

    async fn view(provider: &ConformanceProvider) -> Result<ProviderResult, ProviderError> {
        with_provider_context(
            CorrelationContext::for_tests(),
            SERVICE.into(),
            "item.view".into(),
            provider.checked_invoke(invocation(
                "item.view",
                json!({"item": "shelf/item"}),
                Vec::new(),
            )),
        )
        .await
    }

    #[tokio::test]
    async fn selected_content_schemas_cover_optional_companion_and_related_metadata() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/items/shelf/item"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "title": "Item", "body": "*item*", "relatedTitle": "Related item"
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/items/shelf/item/note"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"body": "*note*"})))
            .mount(&server)
            .await;
        let provider = provider(&server.uri(), ProviderLimits::default());
        let descriptor = conformance_descriptor(&config(&server.uri()));
        let action = descriptor.action("item.view").unwrap();
        let presentation = action.presentation.as_ref().unwrap();
        let raw_schema = action.result_schemas.as_ref().unwrap().success();
        let mut selected_schema = raw_schema.clone();
        for field in presentation.body_fields() {
            inject_selected_content_schema(
                &mut selected_schema,
                &field,
                presentation.output_content_formats(),
            )
            .unwrap();
        }
        for include_note in [false, true] {
            for universal_reach in [false, true] {
                let mut builder = InvocationBuilder::from(invocation(
                    "item.view",
                    json!({"item": "shelf/item", "includeNote": include_note}),
                    Vec::new(),
                ))
                .universal_reach(universal_reach);
                if include_note {
                    builder = builder.authorize_companion_read("item.note.view");
                }
                let source = provider
                    .checked_invoke(builder.build())
                    .await
                    .unwrap()
                    .result;
                assert_eq!(source.get("note").is_some(), include_note);
                assert_eq!(
                    source["item"].get("relatedTitle").is_some(),
                    universal_reach
                );
                for format in BODY_FORMATS {
                    let options = resolve_response_options(
                        action.presentation,
                        None,
                        ResponseOptions::new(Some(*format), None),
                    )
                    .unwrap();
                    let mut selected = source.clone();
                    present_result(&options, &mut selected, 4096, 65536).unwrap();
                    check_strict_conformance(&selected_schema, &selected).unwrap();
                    assert!(check_strict_conformance(raw_schema, &selected).is_err());
                    selected["item"]["body"]["value"] = json!(17);
                    assert!(check_strict_conformance(&selected_schema, &selected).is_err());
                }
            }
        }
    }

    #[tokio::test]
    async fn live_inventory_enforces_authority_configuration_and_protocol_bounds() {
        for (items, succeeds) in [
            (
                json!([
                    "shelf-one/item",
                    "shelf-one/excluded",
                    "shelf-two/item",
                    "shelf-three/item"
                ]),
                true,
            ),
            (json!(["shelf-one/item", "shelf-one/../invalid"]), false),
            (json!(["shelf-one/item", 7]), false),
            (json!(vec!["shelf-one/item"; MAX_LIST_ITEMS + 1]), false),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/items"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({"items": items})))
                .expect(1)
                .mount(&server)
                .await;
            let mut provider = provider(&server.uri(), ProviderLimits::default());
            provider.shelves = vec!["shelf-one".into(), "shelf-two".into()];
            assert!(provider.local_scopes("item.list", &json!({})).is_ok());
            assert!(
                provider
                    .local_scopes("item.list", &json!({"item": "shelf-one/item"}))
                    .is_err()
            );
            let request = InvocationBuilder::new(SERVICE, "item.list")
                .inputs(json!({}))
                .search(SearchAuthorization::new(
                    "item",
                    SearchAuthorizationScope::from_selectors(
                        vec![
                            agent_access_provider::ScalarResourceSelector::Namespace {
                                value: "shelf-one".into(),
                            },
                            agent_access_provider::ScalarResourceSelector::Namespace {
                                value: "shelf-three".into(),
                            },
                        ],
                        vec![agent_access_provider::ScalarResourceSelector::Exact {
                            value: "shelf-one/excluded".into(),
                        }],
                    ),
                ))
                .credential(bearer_credential("token"))
                .build();
            let result = provider.checked_invoke(request).await;
            if succeeds {
                assert_eq!(
                    result.unwrap().result,
                    json!({"items": [{"path": "shelf-one/item"}]})
                );
            } else {
                assert_eq!(
                    result.unwrap_err().reason_code(),
                    ReasonCode::UpstreamProtocolFailed
                );
            }
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn json_traces_record_how_the_body_turned_out() {
        let limits = ProviderLimits::default().with_max_upstream_response_bytes(64);
        for (body, reason) in [
            (r#"{"title":"T","body":"B"}"#.to_string(), None),
            ("not json".to_string(), Some("upstream_protocol_failed")),
            (
                r#"{"title":"T"}"#.to_string(),
                Some("upstream_protocol_failed"),
            ),
            (
                format!(r#"{{"title":"T","body":"{}"}}"#, "x".repeat(64)),
                Some("upstream_protocol_failed"),
            ),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/items/shelf/item"))
                .respond_with(ResponseTemplate::new(200).set_body_string(body.clone()))
                .mount(&server)
                .await;
            let capture = install_trace_capture().start();
            let outcome = capture
                .run(agent_access_provider::test_support::in_invocation_hook(
                    "conformance",
                    "item.view",
                    view(&provider(&server.uri(), limits.clone())),
                ))
                .await;
            let events = capture.take_upstream_requests();
            assert_eq!(events.len(), 1, "{body}: {events:?}");
            assert_eq!(events[0]["http.statusCode"], 200);
            match reason {
                None => {
                    assert!(outcome.is_ok());
                    assert!(events[0].get("reasonCode").is_none(), "{events:?}");
                }
                Some(reason) => {
                    assert_eq!(outcome.unwrap_err().reason_code().as_str(), reason);
                    assert_eq!(events[0]["reasonCode"], reason, "{body}");
                }
            }
        }
    }

    /// An upload whose response headers arrive and whose body then stalls
    /// fails after the idle timeout instead of holding the invocation.
    #[tokio::test(flavor = "current_thread")]
    async fn stalled_upload_responses_time_out() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut buffer = [0; 1024];
            while !request.ends_with(b"payload") {
                let read = socket.read(&mut buffer).await.unwrap();
                assert!(read > 0);
                request.extend_from_slice(&buffer[..read]);
            }
            socket
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 64\r\n\r\n{")
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_secs(30)).await;
        });
        let provider = provider(
            &base,
            ProviderLimits::default().with_streaming_idle_timeout_ms(200),
        );
        let content = b"payload";
        let part = BrokerBodyPart::in_memory(
            "file",
            Some("notes.txt".into()),
            Some("text/plain".into()),
            content.to_vec(),
        );
        let inputs = json!({"item": "shelf/item", "attachments": [{
            "field": "file", "filename": "notes.txt", "contentType": "text/plain",
            "size": content.len(), "sha256": part.sha256_hex()
        }]});
        let outcome = tokio::time::timeout(
            Duration::from_secs(5),
            provider.checked_invoke(invocation("item.upload", inputs, vec![part])),
        )
        .await
        .expect("the idle timeout bounds the response body");
        assert_eq!(
            outcome.unwrap_err().reason_code(),
            ReasonCode::UpstreamTimeout
        );
        server.abort();
    }

    #[test]
    fn items_and_shelves_have_distinct_grammars() {
        let item = &CONFORMANCE_ITEM_RESOURCE;
        assert!(item.is_canonical_target("shelf-one/item-one"));
        assert!(item.is_canonical_target("a/b/c/d"));
        assert!(!item.is_canonical_target("shelf-one"));
        assert!(!item.is_canonical_target("a/b/c/d/e"));
        assert!(!item.is_canonical_target("Shelf/item"));
        assert!(!item.is_canonical_target("shelf//item"));
        let namespace = item.namespace().unwrap();
        assert!(namespace.is_valid("shelf-one"));
        assert!(!namespace.is_valid("a/b/c/d"));
    }

    #[test]
    fn descriptor_validates_and_covers_every_extension_point() {
        let mut config = config("https://conformance.example.test");
        config.endpoints = false;
        let without_endpoints = conformance_descriptor(&config);
        without_endpoints.validate().unwrap();
        assert!(without_endpoints.action("endpoint.ping").is_none());
        assert!(!without_endpoints.resource_scopes.contains_key("endpoint"));
        config.endpoints = true;
        let descriptor = conformance_descriptor(&config);
        descriptor.validate().unwrap();
        // Every action declares its payload schemas, from a bundle that
        // declares no other action.
        let mut names = descriptor
            .actions
            .iter()
            .inspect(|action| assert!(action.result_schemas.is_some(), "{}", action.action))
            .map(|action| action.action.as_str())
            .collect::<Vec<_>>();
        names.sort_unstable();
        assert_eq!(RESULT_SCHEMAS.actions(), names);
        let ping = descriptor.action("endpoint.ping").unwrap();
        assert!(ping.requires_resource_attributes && !ping.read_only);
        let action = |name: &str| descriptor.action(name).unwrap();
        let listing = action("item.list");
        assert!(listing.read_only);
        assert_eq!(
            listing.listing_of.as_ref(),
            Some(CONFORMANCE_ITEM_RESOURCE.id())
        );
        assert_eq!(
            listing.native_search,
            Some(NativeSearchEnforcement::ResultFiltered)
        );
        assert_eq!(
            descriptor
                .capabilities()
                .actions
                .iter()
                .find(|action| action.action == "item.list")
                .unwrap()
                .listing_of
                .as_ref(),
            Some(CONFORMANCE_ITEM_RESOURCE.id())
        );
        assert!(action("item.view").reports_universal_reach);
        assert_eq!(
            action("item.view").companion_read_actions,
            ["item.note.view"]
        );
        assert!(action("item.note.view").read_only);
        let bodies = action("item.view")
            .presentation
            .as_ref()
            .unwrap()
            .embedded_bodies();
        assert_eq!(bodies[1].body_field().owner_path, "/result/note");
        assert_eq!(
            bodies[1].body_field().optional_owner_prefixes,
            ["/result/note"]
        );
        for name in [
            "item.download",
            "item.upload",
            "item.list",
            "item.note.view",
            "endpoint.ping",
        ] {
            assert!(!action(name).reports_universal_reach);
            assert!(action(name).companion_read_actions.is_empty());
        }
        let view = response_capabilities(action("item.view").presentation.as_ref(), None);
        assert!(view.supports_output_content());
        assert_eq!(
            view.default_output_content_format,
            Some(OutputContentFormat::Markdown)
        );
        assert_eq!(
            view.native_output_content_format,
            Some(OutputContentFormat::Text)
        );
        assert!(matches!(
            action("item.download").io,
            ActionIo::RawDownload { .. }
        ));
        assert!(matches!(
            action("item.upload").io,
            ActionIo::MultipartUpload { .. }
        ));
        assert!(action("item.upload").token_only && !action("item.view").token_only);
        let audited = |name: &str| {
            action(name)
                .audit_inputs
                .iter()
                .map(|input| (input.input(), input.label()))
                .collect::<Vec<_>>()
        };
        for name in [
            "item.view",
            "item.download",
            "item.upload",
            "item.note.view",
        ] {
            assert_eq!(audited(name), [("item", "Item")], "{name}");
        }
        assert!(audited("item.list").is_empty());
        assert_eq!(audited("endpoint.ping"), [("endpoint", "Endpoint")]);
        assert_eq!(
            descriptor.credential_profile_kind("api_token"),
            Some("bearer_token")
        );
        assert_eq!(
            descriptor.upstream_authority.as_ref().unwrap().origin(),
            "https://conformance.example.test"
        );
    }

    /// The endpoint key is a secret: the client keeps it on the endpoint's
    /// origin like any credential, and Debug output hides it.
    #[test]
    fn the_endpoint_key_header_is_sensitive() {
        let request = endpoint_key(
            reqwest::Client::new().post("https://pings.example.test/endpoints/primary/ping"),
            "endpoint-secret",
        )
        .build()
        .unwrap();
        let value = &request.headers()["x-endpoint-key"];
        assert_eq!(value, "endpoint-secret");
        assert!(value.is_sensitive());
        assert!(
            endpoint_key(
                reqwest::Client::new().post("https://pings.example.test/"),
                "bad\nkey"
            )
            .build()
            .is_err()
        );
    }
}

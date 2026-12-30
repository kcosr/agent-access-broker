//! Prepared API projection. The CLI's catalog renderers and the serving
//! runtime use the same operation and variant builders. No prepared value
//! has a reference back to a provider, a runtime, or caller authority.
use super::document::SendVariant;
use super::*;
use agent_access_provider::{ResourceTypeMetadata, ResourceTypeRegistry};
use bytes::Bytes;
use serde_json::value::{RawValue, to_raw_value};

fn encode<T: Serialize + ?Sized>(value: &T) -> Bytes {
    serde_json::to_vec(value)
        .expect("API JSON serializes")
        .into_boxed_slice()
        .into()
}

// The HTTP handlers and publication budget both serialize serde_json::Value.
// Preserve that member order for typed fields, including nested objects.
fn canonical<T: Serialize>(value: &T) -> Bytes {
    encode(&serde_json::to_value(value).expect("API metadata serializes"))
}

#[derive(Clone)]
struct Operation {
    path: Arc<str>,
    key: Bytes,
    body: ActionJson,
}

impl Operation {
    fn new(path: &str, value: &Value) -> Self {
        Self {
            path: path.into(),
            key: encode(path),
            body: ActionJson::whole(to_raw_value(value).expect("encoded operation")),
        }
    }
}

#[derive(Clone)]
pub struct PreparedApiAction {
    catalog: ActionJson,
    operation: Option<Operation>,
    send: Option<PreparedSend>,
}

#[derive(Clone)]
enum PreparedSend {
    Fixed(ActionJson),
    Indexed(SendVariant),
}

impl PreparedApiAction {
    #[cfg(test)]
    pub(crate) fn new(service: &str, action: &ApiActionSpec) -> Self {
        Self::prepare(
            service,
            action,
            &to_raw_value(&action.input_schema).unwrap().into(),
        )
    }

    pub(crate) fn prepare(service: &str, action: &ApiActionSpec, input: &Arc<RawValue>) -> Self {
        let action_json = serde_json::to_value(action).expect("API action serializes");
        let catalog = ActionJson::share(to_raw_value(&action_json).expect("encoded action"), input);
        drop(action_json);
        let operation = openapi_action(service, action).map(|(path, item)| Operation {
            key: encode(&path),
            path: path.into(),
            body: ActionJson::share(
                to_raw_value(&item["post"]).expect("encoded operation"),
                input,
            ),
        });
        let send = supported_action_io(&action.io).then(|| prepare_send(service, action, input));
        Self {
            catalog,
            operation,
            send,
        }
    }

    /// Canonical action bytes for deriving additional prepared metadata.
    pub(crate) fn catalog_json(&self) -> &ActionJson {
        &self.catalog
    }
}

fn prepare_send(service: &str, action: &ApiActionSpec, input: &Arc<RawValue>) -> PreparedSend {
    let mut variant = invoke_send_variant(service, action);
    let references = relocate_variant(&mut variant, 0);
    if references == 0 {
        return PreparedSend::Fixed(ActionJson::share(
            to_raw_value(&variant).expect("encoded send variant"),
            input,
        ));
    }
    let bytes = encode(&variant);
    let mut offsets = Vec::with_capacity(references);
    // Only a reference visited by the schema walker can differ. Literal
    // examples and even strings identical to a relocated pointer survive.
    variant["properties"]["inputs"] = send_inputs_schema_for_action(action);
    assert_eq!(relocate_variant(&mut variant, 1), references);
    let other = encode(&variant);
    assert_eq!(bytes.len(), other.len());
    for (offset, (&zero, &one)) in bytes.iter().zip(other.iter()).enumerate() {
        if zero != one {
            assert_eq!((zero, one), (b'0', b'1'));
            offsets.push(offset);
        }
    }
    assert_eq!(offsets.len(), references);
    PreparedSend::Indexed(SendVariant {
        bytes,
        offsets: offsets.into(),
    })
}

/// Service metadata independent of the authorized action list. A scope can
/// only be included when it was selected on the current descriptor.
pub struct PreparedApiService {
    service: Bytes,
    display_name: Bytes,
    scopes: BTreeMap<String, (Bytes, Bytes)>,
}

impl PreparedApiService {
    pub fn new(descriptor: &ServiceDescriptor) -> Self {
        Self {
            service: encode(&descriptor.service),
            display_name: encode(&descriptor.display_name),
            scopes: descriptor
                .resource_scopes
                .iter()
                .map(|(name, scope)| (name.clone(), (encode(name), canonical(scope))))
                .collect(),
        }
    }
}

pub struct ApiServiceSelection<'a> {
    pub service: &'a PreparedApiService,
    pub actions: Vec<&'a PreparedApiAction>,
    pub scoped_mcp_ready: bool,
    pub resource_scopes: BTreeMap<&'a String, &'a ApiResourceScopeSpec>,
    pub availability: Option<crate::ServiceAvailability>,
}

impl ApiServiceSelection<'_> {
    fn append(&self, document: &mut JsonDocument) -> Option<()> {
        document.literal(r#"{"actions":["#);
        for (i, action) in self.actions.iter().enumerate() {
            comma(document, i);
            action.catalog.append(document);
        }
        document.literal("]");
        if let Some(availability) = &self.availability {
            document.literal(r#","availability":"#);
            document.push(canonical(availability));
        }
        document.literal(r#","displayName":"#);
        document.push(self.service.display_name.clone());
        if !self.resource_scopes.is_empty() {
            document.literal(r#","resourceScopes":{"#);
            for (i, name) in self.resource_scopes.keys().enumerate() {
                let (key, scope) = self.service.scopes.get(*name)?;
                comma(document, i);
                document.push(key.clone());
                document.literal(":");
                document.push(scope.clone());
            }
            document.literal("}");
        }
        document.literal(r#","scopeTypes":["#);
        for (i, name) in self.resource_scopes.keys().enumerate() {
            comma(document, i);
            document.push(self.service.scopes.get(*name)?.0.clone());
        }
        document.literal(r#"],"scopedMcpReady":"#);
        document.literal(if self.scoped_mcp_ready {
            "true"
        } else {
            "false"
        });
        document.literal(r#","service":"#);
        document.push(self.service.service.clone());
        document.literal(r#","surface":"invoke"}"#);
        Some(())
    }
}

fn comma(document: &mut JsonDocument, index: usize) {
    if index != 0 {
        document.literal(",");
    }
}

pub struct PreparedApiRoute {
    pub access: RouteAccess,
    pub browser_session_only: bool,
    pub required_feature: Option<RouteFeature>,
    catalog: Bytes,
    method: String,
    operation: Operation,
    without_auth: Option<ActionJson>,
    send: Option<Bytes>,
}

impl PreparedApiRoute {
    fn new(route: &HttpRouteSpec, type_ids: &[String]) -> Self {
        let mut method = openapi_route(route, type_ids, RenderAuthMode::Include);
        let operation = Operation::new(&route.route, &method);
        let without_auth = browser_route(route).then(|| {
            method
                .as_object_mut()
                .expect("route operation")
                .remove("security");
            ActionJson::whole(to_raw_value(&method).expect("encoded route"))
        });
        Self {
            access: route.access,
            browser_session_only: route.browser_session_only,
            required_feature: route.required_feature,
            catalog: canonical(route),
            method: route.method.to_ascii_lowercase(),
            operation,
            without_auth,
            send: route
                .request_body_kind
                .is_json()
                .then(|| encode(&http_send_variant(route))),
        }
    }
}

// Split a generated outer object at one member, keeping the builder's key
// order and escaping. The selected array or object is emitted between them.
struct Surround {
    before: Bytes,
    after: Bytes,
}

impl Surround {
    fn new(root: &Value, selected: &str) -> Self {
        let mut before = vec![b'{'];
        let mut after = Vec::new();
        let mut seen = false;
        for (index, (name, value)) in root
            .as_object()
            .expect("document object")
            .iter()
            .enumerate()
        {
            let current = if seen { &mut after } else { &mut before };
            if index != 0 {
                current.push(b',');
            }
            serde_json::to_writer(&mut *current, name).expect("member name");
            current.push(b':');
            if name == selected {
                seen = true;
            } else {
                serde_json::to_writer(&mut *current, value).expect("document field");
            }
        }
        after.push(b'}');
        Self {
            before: before.into(),
            after: after.into(),
        }
    }
}

/// Host-specific additions are applied once per configuration. Their entire
/// path items replace any ordinary path of the same name, as in the Value API.
pub struct PreparedOpenApi {
    omit: OpenApiMode,
    include: OpenApiMode,
}

struct OpenApiMode {
    root: Surround,
    browser: Option<Surround>,
    replacements: Vec<Operation>,
}

impl PreparedOpenApi {
    pub fn new(
        headers: &[String],
        browser_cookie: &str,
        mut extend: impl FnMut(&mut Value, RenderAuthMode),
    ) -> Self {
        let mut prepare = |auth| {
            let mut document =
                openapi_root(API_CATALOG_VERSION, auth, headers, browser_cookie, true);
            extend(&mut document, auth);
            let replacements = document["paths"]
                .as_object()
                .expect("path map")
                .iter()
                .map(|(path, item)| Operation::new(path, item))
                .collect();
            let browser = (auth == RenderAuthMode::Include).then(|| {
                let frame = Surround::new(&document, "paths");
                document["components"]["securitySchemes"]
                    .as_object_mut()
                    .expect("security schemes")
                    .remove("browserSession");
                frame
            });
            OpenApiMode {
                root: Surround::new(&document, "paths"),
                browser,
                replacements,
            }
        };
        Self {
            omit: prepare(RenderAuthMode::Omit),
            include: prepare(RenderAuthMode::Include),
        }
    }
}

pub struct PreparedApiRoutes {
    routes: Vec<PreparedApiRoute>,
    metadata: Bytes,
    send: Bytes,
    version: Bytes,
    send_schema: Surround,
    synthetic: PreparedOpenApi,
}

impl PreparedApiRoutes {
    pub fn new(registry: &ResourceTypeRegistry, metadata: &[ResourceTypeMetadata]) -> Self {
        Self::prepare(&http_route_specs(registry), metadata)
    }

    fn prepare(routes: &[HttpRouteSpec], metadata: &[ResourceTypeMetadata]) -> Self {
        let ids = metadata
            .iter()
            .map(|ty| ty.id.as_str().to_owned())
            .collect::<Vec<_>>();
        let catalog = empty_catalog(json!({}));
        Self {
            routes: routes
                .iter()
                .map(|route| PreparedApiRoute::new(route, &ids))
                .collect(),
            metadata: canonical(&metadata),
            send: canonical(&catalog.send),
            version: encode(&catalog.version),
            send_schema: Surround::new(&super::send_schema(Vec::new()), "oneOf"),
            synthetic: PreparedOpenApi::new(&[], "broker_session", |_, _| {}),
        }
    }

    pub fn routes(&self) -> &[PreparedApiRoute] {
        &self.routes
    }

    /// These are the historical publication inputs, independent of a
    /// caller's routes, identity, authentication config, and MCP listener.
    pub fn synthetic_lengths(&self, services: &[ApiServiceSelection<'_>]) -> Option<[usize; 3]> {
        Some([
            self.catalog(services, &[], &json!({}), None)?.len()?,
            self.openapi(services, &[], &self.synthetic, RenderAuthMode::Omit)
                .len()?,
            self.send_schema(services, &[]).len()?,
        ])
    }

    pub fn catalog(
        &self,
        services: &[ApiServiceSelection<'_>],
        routes: &[&PreparedApiRoute],
        identity: &Value,
        execution_context: Option<&ExecutionContext>,
    ) -> Option<JsonDocument> {
        let mut result = JsonDocument::new();
        result.literal("{");
        if let Some(execution) = execution_context {
            result.literal(r#""executionContext":"#);
            result.push(canonical(execution));
            result.literal(",");
        }
        result.literal(r#""identity":"#);
        result.json(identity);
        result.literal(r#","resourceTypes":"#);
        result.push(self.metadata.clone());
        result.literal(r#","routes":["#);
        for (index, route) in routes.iter().enumerate() {
            comma(&mut result, index);
            result.push(route.catalog.clone());
        }
        result.literal(r#"],"send":"#);
        result.push(self.send.clone());
        result.literal(r#","services":["#);
        for (index, service) in services.iter().enumerate() {
            comma(&mut result, index);
            service.append(&mut result)?;
        }
        result.literal(r#"],"version":"#);
        result.push(self.version.clone());
        result.literal("}");
        Some(result)
    }

    pub fn send_schema(
        &self,
        services: &[ApiServiceSelection<'_>],
        routes: &[&PreparedApiRoute],
    ) -> JsonDocument {
        let mut result = JsonDocument::new();
        result.push(self.send_schema.before.clone());
        result.literal("[");
        let mut index = 0;
        for variant in services
            .iter()
            .flat_map(|s| s.actions.iter())
            .filter_map(|a| a.send.as_ref())
        {
            comma(&mut result, index);
            match variant {
                PreparedSend::Fixed(json) => json.append(&mut result),
                PreparedSend::Indexed(variant) => result.variant(variant, index),
            }
            index += 1;
        }
        for variant in routes.iter().filter_map(|r| r.send.as_ref()) {
            comma(&mut result, index);
            result.push(variant.clone());
            index += 1;
        }
        result.literal("]");
        result.push(self.send_schema.after.clone());
        result
    }

    pub fn openapi(
        &self,
        services: &[ApiServiceSelection<'_>],
        routes: &[&PreparedApiRoute],
        config: &PreparedOpenApi,
        auth: RenderAuthMode,
    ) -> JsonDocument {
        let mode = match auth {
            RenderAuthMode::Omit => &config.omit,
            RenderAuthMode::Include => &config.include,
        };
        let browser = routes.iter().any(|route| route.without_auth.is_some());
        let frame = mode
            .browser
            .as_ref()
            .filter(|_| browser)
            .unwrap_or(&mode.root);
        enum Item<'a> {
            Methods(BTreeMap<&'a str, &'a ActionJson>),
            Whole(&'a ActionJson),
        }
        let mut paths = BTreeMap::new();
        for action in services
            .iter()
            .flat_map(|s| s.actions.iter())
            .filter_map(|a| a.operation.as_ref())
        {
            paths.insert(
                action.path.as_ref(),
                (
                    &action.key,
                    Item::Methods(BTreeMap::from([("post", &action.body)])),
                ),
            );
        }
        for route in routes {
            let op = &route.operation;
            let (_, item) = paths
                .entry(op.path.as_ref())
                .or_insert_with(|| (&op.key, Item::Methods(BTreeMap::new())));
            let body = match auth {
                RenderAuthMode::Omit => route.without_auth.as_ref().unwrap_or(&op.body),
                RenderAuthMode::Include => &op.body,
            };
            if let Item::Methods(methods) = item {
                methods.insert(&route.method, body);
            }
        }
        for op in &mode.replacements {
            paths.insert(op.path.as_ref(), (&op.key, Item::Whole(&op.body)));
        }
        let mut result = JsonDocument::new();
        result.push(frame.before.clone());
        result.literal("{");
        for (index, (key, item)) in paths.into_values().enumerate() {
            comma(&mut result, index);
            result.push(key.clone());
            result.literal(":");
            match item {
                Item::Whole(bytes) => bytes.append(&mut result),
                Item::Methods(methods) => {
                    result.literal("{");
                    for (i, (method, bytes)) in methods.into_iter().enumerate() {
                        comma(&mut result, i);
                        if method == "post" {
                            result.literal(r#""post""#);
                        } else {
                            result.json(method);
                        }
                        result.literal(":");
                        bytes.append(&mut result);
                    }
                    result.literal("}");
                }
            }
        }
        result.literal("}");
        result.push(frame.after.clone());
        result
    }
}

#[cfg(test)]
mod tests;

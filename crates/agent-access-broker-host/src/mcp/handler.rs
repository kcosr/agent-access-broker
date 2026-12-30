mod helpers;
mod listing;

use super::{Admitted, Endpoint, output};
use crate::{
    handlers::data::{admit_mcp_invoke, invoke_admitted_json},
    state::AppState,
};
use agent_access_core::{
    BrokerRuntime, DiscoverySelection, InvocationControl, InvokeRequest, PreparedDiscoveredService,
    SelectedService, ServiceDiscovery,
    mcp::{self, McpView, PreparedRegistry, PreparedService, ProjectionMode, ToolTarget},
};
use axum::response::IntoResponse;
use rmcp::{
    ErrorData, RoleServer, ServerHandler,
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, DiscoverResult, Implementation,
        InitializeRequestParams, InitializeResult, ListToolsResult, PaginatedRequestParams,
        ProtocolVersion, ServerCapabilities, ServerConfig,
    },
    service::RequestContext,
};
use serde_json::{Value, json};
use std::{
    borrow::Cow,
    sync::Mutex,
    time::{Duration, Instant},
};
use tracing::Instrument;

/// Appended to the server instructions of a read-only identity path or issued token.
pub(super) const READ_ONLY_INSTRUCTION: &str =
    "This connection is read-only: only actions classified as reads are listed or executable.";

#[derive(Clone)]
pub(super) struct Handler {
    endpoint: Endpoint,
    view: McpView,
}
/// Discovery is prepared at the HTTP edge after queued proof verification, so
/// identity failures retain their canonical outer HTTP status before the SDK.
pub(super) enum PreparedDiscovery {
    List(Result<ListToolsResult, ErrorData>),
    Helper(Mutex<Option<Result<CallToolResult, ErrorData>>>),
    /// Visibility was resolved by the bounded identity worker. The
    /// HTTP edge adds live state asynchronously before the SDK can dispatch it.
    ServiceDetail(Box<PendingDetail>),
}

pub(super) struct PendingDetail {
    pub service: PreparedDiscoveredService,
    pub extra: output::ExtraBytes,
    pub runtime: BrokerRuntime,
}

impl PreparedDiscovery {
    pub(super) fn helper(result: Result<CallToolResult, ErrorData>) -> Self {
        // Admitted is cloned for the SDK. Transfer a potentially large helper
        // result once instead of deep-copying its structured content and text.
        Self::Helper(Mutex::new(Some(result)))
    }
}

struct Projection<'a> {
    registry: PreparedRegistry,
    services: Vec<SelectedService<'a>>,
    discovery: Option<ServiceDiscovery<'a>>,
}
impl Handler {
    pub fn new(endpoint: Endpoint, view: McpView) -> Self {
        Self { endpoint, view }
    }
    fn admitted(&self, context: &RequestContext<RoleServer>) -> Result<Admitted, ErrorData> {
        context
            .extensions
            .get::<axum::http::request::Parts>()
            .and_then(|p| p.extensions.get::<Admitted>())
            .filter(|request| request.view == self.view)
            .cloned()
            .ok_or_else(|| ErrorData::internal_error("Missing Broker request admission", None))
    }
    /// Whether the identity admitted for this request has a read-only path or token ceiling.
    fn read_only_access(&self, context: &RequestContext<RoleServer>) -> Result<bool, ErrorData> {
        Ok(self
            .admitted(context)?
            .identity
            .has_read_only_agent_access())
    }
    fn projection_error(request: &Admitted) -> ErrorData {
        ErrorData::internal_error(
            if request.view.service().is_some() {
                "Service MCP view is unavailable"
            } else {
                "Broker catalog projection failed"
            },
            None,
        )
    }

    fn selection(request: &Admitted) -> Result<DiscoverySelection<'_>, ErrorData> {
        request
            .snapshot
            .runtime
            .discovery_selection()
            .map_err(|_| Self::projection_error(request))
    }

    /// Preserve helper visibility independently from the token-class restriction
    /// on tools. Both use the same policy, registry and local credential checks.
    async fn project<'a>(
        request: &'a Admitted,
        selection: &'a DiscoverySelection<'_>,
        inspect: Option<&str>,
    ) -> Result<Projection<'a>, ErrorData> {
        let runtime = selection.runtime();
        let failed = || Self::projection_error(request);
        let scoped = request.view.service();
        let (services, discovery) = match inspect {
            Some(service) => {
                selection
                    .services_with_discovery(&request.identity, &request.context, scoped, service)
                    .await
            }
            None => (
                selection
                    .services(&request.identity, &request.context, scoped)
                    .await,
                None,
            ),
        };
        let visible = DiscoverySelection::allows_api_services(&request.identity);
        let prepared = services
            .iter()
            .filter(|_| visible)
            .map(|selected| {
                let service = selected.descriptor.service.as_str();
                Some(PreparedService {
                    service,
                    scoped_mcp_ready: runtime.scoped_mcp_ready(service),
                    availability: selected.availability.as_ref().map(|status| status.state),
                    actions: selected
                        .actions
                        .iter()
                        .map(|action| runtime.prepared_mcp_action(service, &action.action))
                        .collect::<Option<Vec<_>>>()?,
                })
            })
            .collect::<Option<Vec<_>>>()
            .ok_or_else(failed)?;
        let registry = PreparedRegistry::select(
            runtime.prepared_mcp_helpers(scoped).ok_or_else(failed)?,
            &request.view,
            prepared.into_iter(),
            ProjectionMode::Http,
            request.output_schemas,
            request.preferred_output_content_format,
            runtime.config().mcp.max_catalog_bytes,
        )
        .map_err(|_| failed())?;
        Ok(Projection {
            registry,
            services,
            discovery,
        })
    }

    async fn native_tool(
        request: &Admitted,
        original: &BrokerRuntime,
        name: &str,
    ) -> Result<mcp::SelectedTool, ErrorData> {
        let selection = Self::selection(request)?;
        let projection = Self::project(request, &selection, None).await?;
        let tool = projection.registry.resolve(name)
            .filter(|tool| match tool.target() {
                ToolTarget::Action { service, action } =>
                    original.selection_current(selection.runtime(), service, action),
                ToolTarget::Helper(_) => true,
            })
            .ok_or_else(|| ErrorData::invalid_params(
                "Unknown or unavailable HTTP MCP tool; refresh your client's tool list and inspect service availability and setup requirements through its available discovery tools",
                None,
            ))?;
        // The HTTP edge selects a permit pool by reserved name. The registry
        // owns dispatch, so disagreement fails closed.
        if mcp::is_helper(name) != matches!(tool.target(), ToolTarget::Helper(_)) {
            return Err(ErrorData::invalid_params(
                "Unknown or unavailable HTTP MCP tool",
                None,
            ));
        }
        Ok(tool.clone())
    }

    pub(super) async fn validate_view(
        request: &Admitted,
        selection: &DiscoverySelection<'_>,
    ) -> Result<(), ErrorData> {
        Self::project(request, selection, None).await.map(|_| ())
    }
    pub(super) async fn prepare_discovery(
        &self,
        request: &Admitted,
        message: &Value,
        selection: &DiscoverySelection<'_>,
    ) -> Option<PreparedDiscovery> {
        match message["method"].as_str()? {
            "tools/list" => {
                let params = serde_json::from_value::<Option<PaginatedRequestParams>>(
                    message.get("params").cloned().unwrap_or(Value::Null),
                );
                Some(PreparedDiscovery::List(match params {
                    Ok(params) => {
                        self.tools(
                            request,
                            selection,
                            params.as_ref().and_then(|p| p.cursor.as_deref()),
                        )
                        .await
                    }
                    Err(_) => Err(ErrorData::invalid_params(
                        "Invalid discovery parameters",
                        None,
                    )),
                }))
            }
            "tools/call"
                if message["params"]["name"]
                    .as_str()
                    .is_some_and(mcp::is_helper) =>
            {
                Some(
                    helpers::prepare(request, message, selection)
                        .await
                        .unwrap_or_else(|error| PreparedDiscovery::helper(Err(error))),
                )
            }
            _ => None,
        }
    }
}
impl ServerHandler for Handler {
    fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
        Cow::Owned(vec![ProtocolVersion::V_2025_11_25])
    }
    fn get_info(&self) -> ServerConfig {
        // The assembly names the aggregate server; a scoped server is named
        // after its service. Both report the assembly's version.
        let assembly = &self.endpoint.0.state.build_status;
        let view_instructions = match self.view.service() {
            Some(service) => format!("This connection is limited to service {service}. Provider wire names retain the service's original names; discovery action IDs remain canonical.\nThis HTTP endpoint executes the listed JSON actions. Local file workflows use agent-access mcp serve --service {service}. The Broker rechecks current grants and credentials on every call."),
            None => "This connection exposes the caller's aggregate Broker catalog.\nThis HTTP endpoint executes the listed JSON actions. Local file workflows require agent-access mcp serve. The Broker rechecks current grants and credentials on every call.".into(),
        };
        let mut info = ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new(
                self.view.service().unwrap_or(assembly.assembly_name()).to_owned(),
                assembly.assembly_version(),
            ))
            .with_instructions(format!(
                "For provider actions, put action fields in inputs and supported options beside it; discovery helpers take their declared top-level arguments.\nUse your client's tool list or search to find its available capabilities and call each by its exact exposed name. Use canonical service/action IDs from discovery for action details.\n{view_instructions}\nRefresh discovery after permissions or setup changes. Cancellation or connection loss does not prove rollback; inspect uncertain mutations before retrying."
            ));
        info.protocol_version = ProtocolVersion::V_2025_11_25;
        info
    }
    /// The pinned SDK's default `initialize` (store the peer info, negotiate
    /// the protocol version), plus the read-only notice for an admitted
    /// read-only identity path or issued token. Changing that setting ends the session, so
    /// the notice holds for the session's lifetime.
    async fn initialize(
        &self,
        request: InitializeRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<InitializeResult, ErrorData> {
        let read_only = self.read_only_access(&context)?;
        context.peer.set_peer_info(request.clone());
        let mut result = self.negotiate_initialize(&request)?;
        with_read_only_notice(&mut result.instructions, read_only);
        Ok(result)
    }
    /// The pinned SDK's default `discover`, which reports the same server
    /// instructions, with the same read-only notice as `initialize`.
    async fn discover(
        &self,
        context: RequestContext<RoleServer>,
    ) -> Result<DiscoverResult, ErrorData> {
        let read_only = self.read_only_access(&context)?;
        let mut result = DiscoverResult::from_server_info(
            self.supported_protocol_versions().into_owned(),
            self.get_info(),
        );
        with_read_only_notice(&mut result.instructions, read_only);
        Ok(result)
    }
    async fn list_tools(
        &self,
        _params: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let request = self.admitted(&context)?;
        *request.delivery_started.lock().unwrap() = Some(Instant::now());
        match request.prepared_discovery.as_deref() {
            Some(PreparedDiscovery::List(result)) => result.clone(),
            _ => Err(ErrorData::internal_error(
                "Missing Broker discovery admission",
                None,
            )),
        }
    }
    async fn call_tool(
        &self,
        params: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let request = self.admitted(&context)?;
        // The SDK does not propagate task locals from the HTTP handler.
        // Re-enter the original registration before catalog work, queue
        // admission or any independently supervised invocation.
        match request.managed.clone() {
            Some(owner) if owner.can_dispatch() => {
                owner.scope(self.call_admitted_tool(params, request)).await
            }
            Some(_) => Err(ErrorData::internal_error(
                "MCP request owner unavailable",
                None,
            )),
            None => self.call_admitted_tool(params, request).await,
        }
    }
}

impl Handler {
    async fn call_admitted_tool(
        &self,
        params: CallToolRequestParams,
        request: Admitted,
    ) -> Result<CallToolResponse, ErrorData> {
        if let Some(PreparedDiscovery::Helper(result)) = request.prepared_discovery.as_deref() {
            *request.delivery_started.lock().unwrap() = Some(Instant::now());
            return result
                .lock()
                .unwrap()
                .take()
                .ok_or_else(|| {
                    ErrorData::internal_error("Missing Broker discovery admission", None)
                })?
                .map(Into::into);
        }
        let args = params.arguments.unwrap_or_default();
        let limit = request.snapshot.runtime.config().mcp.max_response_bytes;
        let mut owned = request.clone();
        let owner = self.endpoint.0.state.clone();
        let name = params.name.clone();
        let (tool, selected) = tokio::time::timeout(
            Duration::from_millis(request.snapshot.runtime.config().mcp.protocol_timeout_ms),
            crate::state::spawn_with_permit(async move {
                // Resolve on current grants, but a tool that was a write
                // at ingress cannot become a read while identity is pending.
                // Keep the original execution contract through the rate wait.
                let original = owned.snapshot.clone();
                owned.snapshot = crate::admission::after_wait(&owner, owned.snapshot, None);
                let tool = Self::native_tool(&owned, &original.runtime, &name).await?;
                Ok::<_, ErrorData>((tool, owned.snapshot))
            }),
        )
        .await
        .map_err(|_| ErrorData::internal_error("MCP discovery deadline exceeded", None))?
        .map_err(|_| ErrorData::internal_error("MCP discovery failed", None))??;
        let ToolTarget::Action { service, action } = tool.target() else {
            return Err(ErrorData::internal_error(
                "Missing Broker discovery admission",
                None,
            ));
        };
        if let Err(error) = tool.check_declared_arguments(&args) {
            let local = ["requestFile", "files", "outputPath", "secretSources"]
                .iter()
                .any(|key| args.contains_key(*key));
            let message = if local {
                format!("{error}; local file and secret-source arguments require stdio MCP")
            } else {
                error.to_string()
            };
            return Ok(output::message(&message, request.include_text_copy).into());
        }
        if !args.get("inputs").is_some_and(Value::is_object) {
            return Ok(output::message(
                "inputs is required and must be a JSON object",
                request.include_text_copy,
            )
            .into());
        }
        if let Some(value) = args.get("outputContentFormat")
            && !value.as_str().is_some_and(|format| {
                tool.output_content_formats()
                    .iter()
                    .any(|allowed| allowed.as_str() == format)
            })
        {
            return Ok(output::message(
                "Unsupported output content format",
                request.include_text_copy,
            )
            .into());
        }
        let mut invoke: InvokeRequest = match serde_json::from_value(Value::Object(args)) {
            Ok(v) => v,
            Err(_) => {
                return Ok(output::message(
                    "Invalid action input wrapper",
                    request.include_text_copy,
                )
                .into());
            }
        };
        invoke.preferred_output_content_format = request.preferred_output_content_format;
        let state = AppState {
            reloadable: self.endpoint.0.state.clone(),
        };
        // Deliberate rate waiting shares the operation's absolute deadline;
        // the smaller protocol deadline only bounds initial identity work.
        let control = InvocationControl::new(Some(Duration::from_millis(
            request.snapshot.runtime.config().mcp.operation_timeout_ms,
        )));
        request.cancellation.attach(control.clone());
        let receiver_gone = tokio_util::sync::CancellationToken::new();
        let receiver_guard = receiver_gone.clone().drop_guard();
        let lifetime = request
            .lifetime
            .with_operation(
                control
                    .deadline()
                    .expect("MCP operation deadline configured"),
                control.cancellation_token(),
            )
            .with_abandonment(receiver_gone.clone())
            .with_initial_admission_deadline(
                tokio::time::Instant::now()
                    + Duration::from_millis(
                        request.snapshot.runtime.config().mcp.protocol_timeout_ms,
                    ),
            );
        let admission_state = state.clone();
        let waiter_lifetime = lifetime.clone();
        let mut admission_request = request.clone();
        admission_request.snapshot = selected;
        let admission_service = service.clone();
        let admission_action = action.clone();
        let Some(registration) = state.reloadable.admission_owners.register() else {
            *request.delivery_started.lock().unwrap() = Some(Instant::now());
            return Ok(output::message(
                "Broker is shutting down before operation admission",
                request.include_text_copy,
            )
            .into());
        };
        let (send, mut receive) = tokio::sync::oneshot::channel();
        let (accepted, acknowledgement) = tokio::sync::oneshot::channel();
        // The admission
        // task owns the response lease until that work actually ends, even if its
        // protocol waiter disappears. Its transport token reaches the tracked
        // admission owner; an abandoned result cannot start provider work.
        crate::state::spawn_with_permit(
            async move {
                let _registration = registration;
                let admitted = lifetime
                    .scope(admission_request.renewal.scope(admit_mcp_invoke(
                        &admission_state,
                        admission_request.snapshot.clone(),
                        admission_request.remote,
                        &admission_request.headers,
                        admission_service,
                        admission_action,
                        &admission_request.identity_pin,
                    )))
                    .await;
                let span = tracing::Span::current();
                if let Err(response) = &admitted {
                    span.record("broker.statusCode", response.status().as_u16());
                }
                span.record("http.statusCode", 200_u16);
                match admitted {
                    Ok(admitted) => {
                        if lifetime.cancellation().reason().is_some() {
                            let response = admitted
                                .snapshot
                                .runtime
                                .governed_operation_error_response(
                                    admitted.context,
                                    crate::admission::undispatched_error(
                                        "MCP request abandoned before invocation handoff",
                                    ),
                                )
                                .await;
                            let _ = send.send(Err(Box::new(
                                crate::handlers::common::envelope_response(response)
                                    .into_response(),
                            )));
                        } else {
                            let proof = admitted.context.clone();
                            let snapshot = admitted.snapshot.clone();
                            let _permits = admitted.permits.clone();
                            // A successful send alone does not prove the SDK
                            // waiter took finalization responsibility.
                            if send.send(Ok(admitted)).is_err() || acknowledgement.await.is_err() {
                                snapshot
                                    .runtime
                                    .governed_operation_error_response(
                                        proof,
                                        crate::admission::undispatched_error(
                                            "MCP request abandoned before invocation handoff",
                                        ),
                                    )
                                    .await;
                            }
                        }
                    }
                    Err(response) => {
                        let _ = send.send(Err(response));
                    }
                }
                drop(admission_request);
            }
            .instrument(request.http_span.clone()),
        );
        // Initial identity work may still be in progress and keeps its leases
        // after the protocol deadline. End this timer at the explicit phase
        // boundary; rate waiting has the owner's operation-deadline outcome.
        let initial_result = if let Some(deadline) = waiter_lifetime.initial_admission_deadline() {
            tokio::select! {
                biased;
                result = &mut receive => Some(result),
                () = waiter_lifetime.initial_admission_complete() => None,
                () = tokio::time::sleep_until(deadline) => {
                    if !waiter_lifetime.initial_admission_is_complete() {
                        receiver_gone.cancel();
                        *request.delivery_started.lock().unwrap() = Some(Instant::now());
                        return Ok(output::message("Broker operation admission deadline exceeded", request.include_text_copy).into());
                    }
                    None
                }
            }
        } else {
            None
        };
        // The admission owner produces the sole terminal outcome for queue
        // cancellation/deadline; no separate execution timer races its audit.
        let admission = match match initial_result {
            Some(result) => result,
            None => receive.await,
        } {
            Ok(Ok(admission)) => {
                let _ = accepted.send(());
                Ok(admission)
            }
            Ok(Err(response)) => Err(response),
            Err(_) => {
                *request.delivery_started.lock().unwrap() = Some(Instant::now());
                return Ok(output::message(
                    "Broker operation admission failed",
                    request.include_text_copy,
                )
                .into());
            }
        };
        drop(receiver_guard);
        let admitted = match admission {
            Ok(a) => a,
            Err(response) => {
                let response = *response;
                let status = response.status();
                let bytes = axum::body::to_bytes(response.into_body(), limit)
                    .await
                    .map_err(|_| ErrorData::internal_error("Broker admission failed", None))?;
                let value=serde_json::from_slice(&bytes).unwrap_or_else(|_|json!({"error":{"message":"Broker admission failed"},"status":status.as_u16()}));
                *request.delivery_started.lock().unwrap() = Some(Instant::now());
                return Ok(
                    output::admission_failure(value, limit, request.include_text_copy)
                        .unwrap_or_else(|_| {
                            output::message("Broker admission failed", request.include_text_copy)
                        })
                        .into(),
                );
            }
        };
        // Explicit cancellation is authenticated and registered at HTTP ingress,
        // independent of SDK session teardown. Keep that hook alive until the
        // supervised operation's final audit, even when the SDK waiter disappears.
        let cancellation = request.cancellation.clone();
        let owner_control = control.clone();
        let owner = crate::state::spawn_with_permit(
            async move {
                let _cancellation = cancellation;
                let response = invoke_admitted_json(&state, admitted, invoke, owner_control).await;
                // Tool failure is carried inside the successful MCP HTTP response.
                // Preserve the canonical outcome separately from its transport.
                let span = tracing::Span::current();
                span.record("broker.statusCode", response.status);
                span.record("http.statusCode", 200_u16);
                response
            }
            .instrument(request.http_span.clone()),
        );
        let response = owner
            .await
            .map_err(|_| ErrorData::internal_error("Broker operation supervisor failed", None))?;
        let result = output::broker(
            response,
            &control,
            limit,
            tool.sensitive_output_pointers(),
            request.include_text_copy,
        );
        *request.delivery_started.lock().unwrap() = Some(Instant::now());
        Ok(result.into())
    }
}

fn with_read_only_notice(instructions: &mut Option<String>, read_only: bool) {
    if read_only && let Some(instructions) = instructions.as_mut() {
        instructions.push(' ');
        instructions.push_str(READ_ONLY_INSTRUCTION);
    }
}

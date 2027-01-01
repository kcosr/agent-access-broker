use crate::handlers::auth::BrowserSession;
use crate::handlers::common::{
    CallerAdmission, acquire_caller_guard, acquire_global_concurrency_guard,
    check_auth_source_rate_guard, discovery_unavailable_envelope, envelope_response,
    not_found_envelope, request_id_from_headers, resolve_request_identity_pending,
};
use crate::handlers::management::common::{
    management_admin_authorized, read_management_authority, restrict_management_authority,
};
use crate::observability;
use crate::state::{AppState, ReloadableState, RequestPermits, RuntimeSnapshot};
use agent_access_core::{
    ApiServiceSelection, BrokerConfig, BrokerResponse, BrokerTokenClass, EXECUTION_CONTEXT_HEADER,
    ErrorBody, ExecutionContext, GovernedOperationContext, IdentityContext, JsonDocument,
    ManagedManagementAuthority, OperationContext, PolicyReadScope, PolicyWriteScope,
    PreparedApiRoute, PreparedOpenApi, PrincipalRole, RenderAuthMode, ResponseEnvelope,
    RouteAccess, RouteFeature, SourceContext, new_broker_request_id,
};
use agent_access_provider::{Decision, ReasonCode, ResourceScopes};
use axum::body::Body;
use axum::extract::{ConnectInfo, RawQuery, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, VARY};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::IntoResponse;
mod query;
use serde_json::Value;
use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;

/// These settings are constant for the entire configured lifecycle, including
/// managed catalog edits. The active caller still selects the permitted view.
pub(crate) struct PreparedSpecConfig {
    ordinary: PreparedOpenApi,
    with_mcp: Option<PreparedOpenApi>,
    vary: Option<HeaderValue>,
}

impl PreparedSpecConfig {
    pub(crate) fn new(config: &BrokerConfig) -> Self {
        let headers = config
            .identity
            .sources
            .iter()
            .map(|source| source.header.clone())
            .collect::<Vec<_>>();
        let cookie = &config.browser_auth.session_cookie_name;
        let ordinary = PreparedOpenApi::new(&headers, cookie, |_, _| {});
        let mcp = &config.mcp;
        let with_mcp = mcp
            .public_url
            .as_deref()
            .filter(|_| mcp.enabled)
            .map(|url| {
                PreparedOpenApi::new(&headers, cookie, |document, auth| {
                    super::mcp_openapi::add(document, url, auth, mcp);
                })
            });
        let mut values = BTreeSet::from([
            "Authorization".to_string(),
            "Cookie".to_string(),
            EXECUTION_CONTEXT_HEADER.to_string(),
        ]);
        values.extend(headers);
        let vary = HeaderValue::from_str(&values.into_iter().collect::<Vec<_>>().join(", ")).ok();
        Self {
            ordinary,
            with_mcp,
            vary,
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct SpecQuery {
    auth: Option<String>,
    visibility: Option<String>,
    stdio: Option<agent_access_core::mcp::StdioRequest>,
}

struct SpecContext {
    snapshot: Arc<RuntimeSnapshot>,
    request_id: String,
    identity: IdentityContext,
    /// The portal session that authenticated the request, if a cookie did.
    browser_session: Option<BrowserSession>,
    source: SourceContext,
    execution_context: Option<ExecutionContext>,
    permits: RequestPermits,
}

impl SpecContext {
    // Keep the latest compatible catalog reached between waits. If a file
    // reload retires this lifecycle during the next wait, its last policy
    // may match this catalog but no longer match the admission catalog.
    fn after_wait(mut self, state: &ReloadableState) -> Self {
        self.snapshot = crate::admission::after_wait(state, self.snapshot, None);
        self
    }
}

struct SpecAccess {
    visibility_all: bool,
    can_agent_invoke: bool,
    can_user_management: bool,
    can_user_token_management: bool,
    can_policy_read: bool,
    can_policy_write: bool,
    can_admin_read: bool,
    can_admin_write: bool,
    role: Option<PrincipalRole>,
}

pub(crate) async fn spec_catalog(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> impl IntoResponse {
    spec_document_response(state, remote_addr, headers, query, "catalog").await
}

pub(crate) async fn spec_openapi(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> impl IntoResponse {
    spec_document_response(state, remote_addr, headers, query, "openapi").await
}

pub(crate) async fn spec_send_schema(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> impl IntoResponse {
    spec_document_response(state, remote_addr, headers, query, "send-schema").await
}

async fn spec_document_response(
    state: AppState,
    remote_addr: SocketAddr,
    headers: HeaderMap,
    raw_query: Option<String>,
    document: &'static str,
) -> axum::response::Response {
    let request_id =
        match request_id_from_headers(&headers, "spec".to_string(), document.to_string()) {
            Ok(request_id) => request_id,
            Err(response) => return envelope_response(*response).into_response(),
        };
    let query = match SpecQuery::parse(raw_query.as_deref(), document) {
        Ok(query) => query,
        Err(message) => {
            return envelope_response(spec_error_envelope(
                request_id,
                new_broker_request_id(),
                document,
                ReasonCode::InputInvalid,
                message,
            ))
            .into_response();
        }
    };
    let auth = match parse_auth_mode(&query, &request_id, document) {
        Ok(auth) => auth,
        Err(response) => return envelope_response(*response).into_response(),
    };
    let mut context = match spec_context(&state, remote_addr, &headers, request_id, document).await
    {
        Ok(context) => context.after_wait(&state.reloadable),
        Err(response) => return *response,
    };
    let (access, mut managed) = match spec_access(&context, &query, document).await {
        Ok(access) => access,
        Err(response) => return envelope_response(*response).into_response(),
    };
    context = context.after_wait(&state.reloadable);
    if should_resolve_execution_context(&access) {
        context.execution_context = match resolve_execution_context_or_response(
            &context.snapshot,
            &headers,
            context.request_id.clone(),
            document,
            &context.source,
        )
        .await
        {
            Ok(execution_context) => Some(execution_context),
            Err(response) => return *response,
        };
        let execution_context = context
            .execution_context
            .as_ref()
            .expect("caller-visible specs resolve an execution context");
        if let Err(error) = context
            .snapshot
            .runtime
            .admit_agent_invoke_execution_context(&context.identity, execution_context)
            .and_then(|()| context.snapshot.runtime.require_policy())
        {
            let broker_request_id = new_broker_request_id();
            observability::record_broker_request_id(&broker_request_id);
            let response = context
                .snapshot
                .runtime
                .context_authorization_error_response(
                    GovernedOperationContext {
                        admission: None,
                        operation: OperationContext {
                            agent_request_id: context.request_id.clone(),
                            broker_request_id,
                            identity: context.identity.clone(),
                            service: "spec".to_string(),
                            action: document.to_string(),
                            source: context.source.clone(),
                        },
                        execution_context: execution_context.clone(),
                    },
                    error,
                )
                .await;
            return envelope_response(response).into_response();
        }
    }
    if visibility_all_requested(&query) && !access.visibility_all {
        return envelope_response(spec_error_envelope(
            context.request_id.clone(),
            new_broker_request_id(),
            document,
            ReasonCode::ManagementDenied,
            "visibility=all requires administrative read access",
        ))
        .into_response();
    }
    if access.visibility_all {
        let token_class = context
            .identity
            .source
            .as_ref()
            .and_then(|source| source.token_class.as_ref());
        tracing::warn!(
            event = "spec_visibility_all",
            principal = context.identity.principal.as_str(),
            tokenClass = ?token_class,
            role = ?access.role,
            requestId = context.request_id.as_str(),
            specDocument = document,
        );
    }
    let failure_request_id = context.request_id.clone();
    let response = crate::state::spawn_with_permit(async move {
        // This is the single discovery decision, after identity and authority
        // waits and before the first credential read. Do not resolve indices
        // against another runtime after it.
        let context = context.after_wait(&state.reloadable);
        let runtime = &context.snapshot.runtime;
        let selected = if should_resolve_execution_context(&access) {
            runtime.discovery_selection()
        } else {
            runtime.ungoverned_discovery_selection()
        }?;
        if let Some(authority) = &mut managed {
            restrict_management_authority(selected.runtime(), authority);
        }
        let rendered = if let Some(request) = query.stdio.as_ref() {
            match selected
                .stdio_document(
                    &context.identity,
                    context.execution_context.as_ref(),
                    request,
                )
                .await
            {
                Ok(doc) => Some(doc),
                Err(agent_access_core::mcp::StdioError::HiddenService(service)) => {
                    return Ok(Some(
                        envelope_response(not_found_envelope(
                            context.request_id,
                            new_broker_request_id(),
                            service,
                        ))
                        .into_response(),
                    ));
                }
                Err(agent_access_core::mcp::StdioError::Projection(error)) => {
                    return Ok(Some(
                        envelope_response(spec_error_envelope(
                            context.request_id,
                            new_broker_request_id(),
                            document,
                            ReasonCode::InputInvalid,
                            error.0,
                        ))
                        .into_response(),
                    ));
                }
            }
        } else {
            let access = access_for_authority(&context, &query, managed.as_ref());
            render_document(&context, &access, &selected, auth, document).await
        };
        let rendered = rendered.and_then(json_body).map(|mut response| {
            let headers = response.headers_mut();
            headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            if let Some(vary) = &context.snapshot.prepared_spec.vary {
                headers.insert(VARY, vary.clone());
            }
            super::data::retain_discovery_permits(response, Arc::new(context.permits))
        });
        Ok::<_, agent_access_provider::ProviderError>(rendered)
    })
    .await;
    match response {
        Ok(Ok(Some(response))) => response,
        Ok(Err(error)) => super::data::discovery_selection_error(
            failure_request_id,
            "spec".into(),
            document.into(),
            error,
        ),
        _ => envelope_response(discovery_unavailable_envelope(failure_request_id)).into_response(),
    }
}

/// A spec request's identity failure: the source's authentication budget is
/// charged, then the identity error is returned.
async fn spec_identity_failure(
    state: &AppState,
    snapshot: &RuntimeSnapshot,
    request_id: &str,
    document: &str,
    source: &SourceContext,
    failure: agent_access_core::IdentityFailure,
) -> Box<axum::response::Response> {
    if let Err(response) = check_auth_source_rate_guard(
        state,
        snapshot,
        request_id,
        "spec".to_string(),
        document.to_string(),
        source,
    )
    .await
    {
        return Box::new(envelope_response(*response).into_response());
    }
    let response = snapshot.runtime.identity_error_response(
        request_id.to_string(),
        new_broker_request_id(),
        failure,
    );
    Box::new(envelope_response(response).into_response())
}

async fn spec_context(
    state: &AppState,
    remote_addr: SocketAddr,
    headers: &HeaderMap,
    request_id: String,
    document: &str,
) -> Result<SpecContext, Box<axum::response::Response>> {
    observability::record_operation(&format!("spec.{document}"));
    let snapshot = state.reloadable.current();
    let source = snapshot
        .source_resolver
        .source_context(remote_addr, headers);
    let global_permit = acquire_global_concurrency_guard(
        state,
        &snapshot,
        &request_id,
        "spec".to_string(),
        document.to_string(),
        &source,
    )
    .await
    .map_err(|response| Box::new(envelope_response(*response).into_response()))?;

    let pending =
        match resolve_request_identity_pending(state, snapshot.clone(), headers.clone()).await {
            Ok(pending) => pending,
            Err(failure) => {
                return Err(spec_identity_failure(
                    state,
                    &snapshot,
                    &request_id,
                    document,
                    &source,
                    failure,
                )
                .await);
            }
        };
    let password_change_required = |request_id: String| {
        Box::new(
            envelope_response(spec_error_envelope(
                request_id,
                new_broker_request_id(),
                document,
                ReasonCode::PasswordChangeRequired,
                "password change is required before reading specs",
            ))
            .into_response(),
        )
    };
    if pending.value().password_change_required {
        return Err(password_change_required(request_id));
    }
    if !pending.value().identity.authenticated {
        return Err(spec_identity_failure(
            state,
            &snapshot,
            &request_id,
            document,
            &source,
            agent_access_core::IdentityFailure::Required,
        )
        .await);
    }
    observability::record_principal(&pending.value().identity.principal);
    // A membership renewal wait holds the caller's capacity.
    let principal_permit = acquire_caller_guard(
        state,
        &snapshot,
        &request_id,
        "spec".to_string(),
        document.to_string(),
        &source,
        CallerAdmission {
            identity: &pending.value().identity,
        },
    )
    .await
    .map_err(|response| Box::new(envelope_response(*response).into_response()))?;
    let resolved = match pending.admit(state, &snapshot, headers).await {
        Ok(resolved) if resolved.password_change_required => {
            return Err(password_change_required(request_id));
        }
        Ok(resolved) => resolved,
        Err(failure) => {
            return Err(spec_identity_failure(
                state,
                &snapshot,
                &request_id,
                document,
                &source,
                failure,
            )
            .await);
        }
    };

    Ok(SpecContext {
        snapshot,
        request_id,
        identity: resolved.identity,
        browser_session: resolved.browser_session,
        source,
        execution_context: None,
        permits: RequestPermits {
            _global: global_permit,
            _principal: principal_permit,
        },
    })
}

async fn spec_access(
    context: &SpecContext,
    query: &SpecQuery,
    document: &str,
) -> Result<(SpecAccess, Option<ManagedManagementAuthority>), Box<BrokerResponse<Value>>> {
    if let Some(visibility) = query.visibility.as_deref()
        && visibility != "caller"
        && visibility != "all"
    {
        return Err(Box::new(spec_error_envelope(
            context.request_id.clone(),
            new_broker_request_id(),
            document,
            ReasonCode::InputInvalid,
            "visibility must be caller or all",
        )));
    }
    // An agent token can never obtain management visibility. This applies
    // even if its principal is also an administrator. Stdio only needs the caller catalog.
    let managed =
        if query.stdio.is_some() || token_class(context) == Some(BrokerTokenClass::AgentInvoke) {
            None
        } else {
            read_management_authority(&context.snapshot, &context.identity)
                .await
                .ok()
        };
    // Role and token class determine the requested view. The raw per-service
    // authority must still be restricted after selecting the current catalog.
    Ok((
        access_for_authority(context, query, managed.as_ref()),
        managed,
    ))
}

fn access_for_authority(
    context: &SpecContext,
    query: &SpecQuery,
    managed: Option<&ManagedManagementAuthority>,
) -> SpecAccess {
    let visibility_all_requested = visibility_all_requested(query);
    let class = token_class(context);
    let enabled = context.snapshot.runtime.config().management.enabled;
    let config = &context.snapshot.runtime.config().management;
    let browser = context.browser_session.is_some();
    let classless_admin = class.is_none()
        && config.allow_classless_admin_identities
        && management_admin_authorized(context.snapshot.runtime.config(), &context.identity);
    let role = managed.map(|authority| authority.principal.role);
    let human = managed.is_some_and(|authority| authority.principal.kind == "user");
    let global_read = human && matches!(role, Some(PrincipalRole::Admin | PrincipalRole::Auditor));
    let global_write = human && role == Some(PrincipalRole::Admin);
    let admin_class = class == Some(BrokerTokenClass::Admin)
        || (class == Some(BrokerTokenClass::UserManage) && browser);
    let can_admin_read = enabled && (classless_admin || (admin_class && global_read));
    let can_admin_write = enabled && (classless_admin || (admin_class && global_write));
    let policy_class = class == Some(BrokerTokenClass::UserManage);
    let can_policy_read = enabled
        && (classless_admin
            || (class == Some(BrokerTokenClass::Admin) && global_read)
            || (policy_class
                && managed.is_some_and(|authority| match &authority.policy_read_scope {
                    PolicyReadScope::Global => true,
                    PolicyReadScope::Services { services } => !services.is_empty(),
                })));
    let can_policy_write = enabled
        && (classless_admin
            || (class == Some(BrokerTokenClass::Admin) && global_write)
            || (policy_class
                && managed.is_some_and(|authority| match &authority.policy_write_scope {
                    PolicyWriteScope::Global => true,
                    PolicyWriteScope::Services { services } => !services.is_empty(),
                })));
    let self_service =
        enabled && managed.is_some_and(|authority| authority.principal.self_service_enabled);
    SpecAccess {
        visibility_all: visibility_all_requested && can_admin_read,
        can_agent_invoke: class
            .as_ref()
            .is_none_or(|class| *class == BrokerTokenClass::AgentInvoke),
        can_user_management: self_service
            && (class == Some(BrokerTokenClass::UserManage)
                || (class.is_none() && config.allow_classless_user_management)),
        can_user_token_management: self_service && class == Some(BrokerTokenClass::UserManage),
        can_policy_read,
        can_policy_write,
        can_admin_read,
        can_admin_write,
        role,
    }
}

async fn render_document(
    context: &SpecContext,
    access: &SpecAccess,
    selected: &agent_access_core::DiscoverySelection<'_>,
    auth: RenderAuthMode,
    document: &str,
) -> Option<JsonDocument> {
    let runtime = selected.runtime();
    let selected_services = if access.visibility_all {
        selected.all_services()
    } else if let Some(execution) = context.execution_context.as_ref() {
        selected
            .api_services(&context.identity, execution, None)
            .await
    } else {
        Vec::new()
    };
    let services = selected_services
        .into_iter()
        .map(|entry| {
            let name = &entry.descriptor.service;
            let service = runtime.prepared_api_service(name)?;
            let actions = entry
                .actions
                .into_iter()
                .map(|action| runtime.prepared_api_action(name, &action.action))
                .collect::<Option<Vec<_>>>()?;
            Some(ApiServiceSelection {
                service,
                actions,
                scoped_mcp_ready: runtime.scoped_mcp_ready(name),
                resource_scopes: entry.resource_scopes,
                availability: entry.availability,
            })
        })
        .collect::<Option<Vec<_>>>()?;
    let prepared = runtime.prepared_api_routes();
    let routes = prepared
        .routes()
        .iter()
        .filter(|route| route_visible(context, access, route))
        .filter(|route| {
            route
                .required_feature
                .is_none_or(|feature| route_feature_available(&context.snapshot, feature))
        })
        .collect::<Vec<_>>();
    match document {
        "catalog" => prepared.catalog(
            &services,
            &routes,
            &serde_json::to_value(context.identity.summary()).ok()?,
            context.execution_context.as_ref(),
        ),
        "openapi" => {
            let config = &context.snapshot.prepared_spec;
            let view = config
                .with_mcp
                .as_ref()
                .filter(|_| access.can_agent_invoke || access.visibility_all)
                .unwrap_or(&config.ordinary);
            Some(prepared.openapi(&services, &routes, view, auth))
        }
        "send-schema" => Some(prepared.send_schema(&services, &routes)),
        _ => unreachable!("unknown spec document"),
    }
}

/// Whether this generation's configuration provides a route's feature. A
/// route whose feature is unavailable is absent from every rendering of the
/// catalog, including `visibility=all`.
pub(crate) fn route_feature_available(snapshot: &RuntimeSnapshot, feature: RouteFeature) -> bool {
    match feature {
        RouteFeature::AuditQuery => {
            snapshot.runtime.config().management.enabled
                && snapshot
                    .runtime
                    .audit_store()
                    .is_some_and(|store| store.supports_queries())
        }
        RouteFeature::Applications => !snapshot.runtime.applications().is_empty(),
        RouteFeature::MicrosoftDirectory => snapshot
            .runtime
            .managed_store()
            .is_some_and(|store| store.microsoft_directory_enabled()),
        RouteFeature::AccessKeys => !snapshot.runtime.access_key_types().is_empty(),
    }
}

fn visibility_all_requested(query: &SpecQuery) -> bool {
    matches!(query.visibility.as_deref(), Some("all"))
}

fn should_resolve_execution_context(access: &SpecAccess) -> bool {
    !access.visibility_all && access.can_agent_invoke
}

fn route_visible(context: &SpecContext, access: &SpecAccess, route: &PreparedApiRoute) -> bool {
    match route.access {
        RouteAccess::Authenticated | RouteAccess::Spec => true,
        RouteAccess::AgentInvoke => access.visibility_all || access.can_agent_invoke,
        RouteAccess::BrowserManagement => {
            !context
                .snapshot
                .runtime
                .config()
                .oauth
                .registrations
                .is_empty()
                && (access.visibility_all
                    || (access.can_user_management && context.browser_session.is_some()))
        }
        RouteAccess::UserManagement => access.visibility_all || access.can_user_management,
        RouteAccess::UserTokenManagement => {
            access.visibility_all || access.can_user_token_management
        }
        // Not gated by self-service. Each route names the feature it needs:
        // a registered application, or a configured access key type. A
        // route that takes a browser session only is offered to one alone.
        RouteAccess::AccountManagement => {
            access.visibility_all
                || (token_class(context) == Some(BrokerTokenClass::UserManage)
                    && (!route.browser_session_only || context.browser_session.is_some()))
        }
        RouteAccess::PolicyRead => access.can_policy_read,
        RouteAccess::PolicyWrite => access.can_policy_write,
        RouteAccess::AdminRead => access.can_admin_read,
        RouteAccess::AdminWrite => access.can_admin_write,
    }
}

fn token_class(context: &SpecContext) -> Option<BrokerTokenClass> {
    context
        .identity
        .source
        .as_ref()
        .and_then(|source| source.token_class.clone())
}

fn parse_auth_mode(
    query: &SpecQuery,
    request_id: &str,
    document: &str,
) -> Result<RenderAuthMode, Box<BrokerResponse<Value>>> {
    match query.auth.as_deref().unwrap_or("include") {
        "include" => Ok(RenderAuthMode::Include),
        "omit" => Ok(RenderAuthMode::Omit),
        _ => Err(Box::new(spec_error_envelope(
            request_id.to_string(),
            new_broker_request_id(),
            document,
            ReasonCode::InputInvalid,
            "auth must be include or omit",
        ))),
    }
}

/// No producer task or accumulating queue. The transport pulls bounded
/// pieces, and dropping the body releases every unconsumed reference.
pub(crate) fn json_body(document: JsonDocument) -> Option<axum::response::Response> {
    let length = document.len()?;
    // Each body item can become a separate HTTP/2 DATA frame. Group adjacent
    // schema pieces, punctuation and reference indices only as the socket
    // asks for them. Detach even a single slice so HTTP buffering cannot
    // pin a large shared schema when the unread document expires.
    let limit = length.min(16 * 1024);
    let mut pieces = document.into_chunks().peekable();
    let frames = std::iter::from_fn(move || {
        let first = pieces.next()?;
        let mut frame = bytes::BytesMut::with_capacity(limit);
        frame.extend_from_slice(&first);
        while let Some(piece) = pieces.next_if(|p| frame.len() + p.len() <= limit) {
            frame.extend_from_slice(&piece);
        }
        Some(frame.freeze())
    });
    let stream = futures_util::stream::iter(frames.map(Ok::<_, std::convert::Infallible>));
    axum::response::Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json")
        .header(CONTENT_LENGTH, length)
        .extension(crate::ingress::body::DiscoveryLength(length))
        .body(Body::from_stream(stream))
        .ok()
}

async fn resolve_execution_context_or_response(
    snapshot: &RuntimeSnapshot,
    headers: &HeaderMap,
    agent_request_id: String,
    document: &str,
    source: &SourceContext,
) -> Result<ExecutionContext, Box<axum::response::Response>> {
    match snapshot.resolve_execution_context(headers) {
        Ok(execution_context) => {
            observability::record_execution_context(&execution_context);
            Ok(execution_context)
        }
        Err(failure) => {
            let broker_request_id = new_broker_request_id();
            observability::record_broker_request_id(&broker_request_id);
            let response = snapshot
                .runtime
                .ingress_error_response_for_operation(
                    OperationContext {
                        agent_request_id,
                        broker_request_id,
                        identity: IdentityContext::anonymous(),
                        service: "spec".to_string(),
                        action: document.to_string(),
                        source: source.clone(),
                    },
                    failure,
                )
                .await;
            Err(Box::new(envelope_response(response).into_response()))
        }
    }
}

fn spec_error_envelope(
    agent_request_id: String,
    broker_request_id: String,
    document: &str,
    reason_code: ReasonCode,
    message: &str,
) -> BrokerResponse<Value> {
    BrokerResponse {
        retry_after_seconds: None,
        status: reason_code.http_status(),
        envelope: ResponseEnvelope {
            agent_request_id,
            broker_request_id,
            decision: Decision::Deny,
            service: "spec".to_string(),
            action: document.to_string(),
            resource_scopes: ResourceScopes::new(),
            reason_code: Some(reason_code.into()),
            reason: Some(message.to_string()),
            result: None,
            error: Some(ErrorBody {
                message: message.to_string(),
            }),
        },
        stream: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::TestBroker;

    async fn spec_broker() -> TestBroker {
        let directory = crate::tests::test_temp_dir();
        let token = directory.join("token");
        crate::test_support::write_private_file(&token, b"fixture-spec-token").unwrap();
        let path = directory.join("spec.toml");
        let config = format!(
            r#"[deployment]
environment = "test"
enable_fake_service = true
[providers.fake]
[identity]
mode = "required"
authority = "toml"
[[identity.sources]]
name = "spec-reader"
type = "static_principals"
header = "Authorization"
scheme = "Bearer"
[[identity.sources.principals]]
principal = "reader"
token_refs = ["file:{}"]
[policy]
authority = "toml"
default_decision = "deny"
[limits]
upload_spool_dir = "{}"
max_concurrent_requests_per_principal = 1
"#,
            token.display(),
            directory.join("spool").display()
        );
        crate::test_support::write_private_file(&path, config.as_bytes()).unwrap();
        TestBroker::start_with(TestBroker::builder_at(path)).await
    }

    #[tokio::test]
    async fn a_held_spec_body_keeps_the_reader_slot_until_drop_or_completion() {
        use axum::http::Request;
        use http_body_util::BodyExt;
        use tower::ServiceExt;

        async fn get(broker: &TestBroker, document: &str) -> axum::response::Response {
            let request = Request::builder()
                .uri(format!("/v1/spec/{document}"))
                .extension(ConnectInfo(
                    "127.0.0.1:41081".parse::<SocketAddr>().unwrap(),
                ))
                .header(agent_access_provider::REQUEST_ID_HEADER, "spec-held")
                .header("Authorization", "Bearer fixture-spec-token")
                .body(Body::empty())
                .unwrap();
            broker.app().oneshot(request).await.unwrap()
        }

        let broker = spec_broker().await;
        for document in [
            "catalog",
            "openapi.json",
            "send-schema.json",
            "catalog?format=stdio-v1&op=list&outputSchemas=off",
        ] {
            let held = get(&broker, document).await;
            assert_eq!(held.status(), StatusCode::OK);
            let body = held.into_body();
            let denied = get(&broker, document).await;
            assert_eq!(denied.status(), StatusCode::TOO_MANY_REQUESTS);
            let bytes = axum::body::to_bytes(denied.into_body(), 32_768)
                .await
                .unwrap();
            assert_eq!(
                serde_json::from_slice::<Value>(&bytes).unwrap()["reasonCode"],
                "concurrency_limited"
            );
            drop(body);
            let next = get(&broker, document).await;
            assert_eq!(next.status(), StatusCode::OK);
            let length = next.headers()[CONTENT_LENGTH]
                .to_str()
                .unwrap()
                .parse::<usize>()
                .unwrap();
            let mut stream = next.into_body();
            let mut received = 0;
            let state = broker.state();
            let guards = &state.shared_ingress;
            while received < length {
                assert_eq!(guards.principal_in_flight_requests("reader"), 1);
                received += stream
                    .frame()
                    .await
                    .unwrap()
                    .unwrap()
                    .into_data()
                    .unwrap()
                    .len();
            }
            assert_eq!(received, length);
            assert_eq!(guards.principal_in_flight_requests("reader"), 0);
            assert_eq!(guards.global_in_flight_requests(), 0);
            assert!(stream.frame().await.is_none());
        }
    }

    #[tokio::test]
    async fn spec_keeps_the_latest_same_lifecycle_snapshot_across_authority_and_reload() {
        let broker = spec_broker().await;
        let state = AppState {
            reloadable: broker.state(),
        };
        let mut headers = HeaderMap::new();
        headers.insert(
            "authorization",
            HeaderValue::from_static("Bearer fixture-spec-token"),
        );
        let mut context = spec_context(
            &state,
            "127.0.0.1:41081".parse().unwrap(),
            &headers,
            "spec-rebind".into(),
            "catalog",
        )
        .await
        .unwrap();
        // Model a request admitted on an older managed snapshot of the
        // same lifecycle. The next publication is a real file reload.
        let published = state.reloadable.current();
        context.snapshot = Arc::new((*published).clone());
        let rebound = context.after_wait(&state.reloadable);
        assert!(Arc::ptr_eq(&rebound.snapshot, &published));
        let running = broker.running();
        let config = std::fs::read_to_string(running.config_path()).unwrap();
        running
            .rewrite_config(config.replace("per_principal = 1", "per_principal = 2"))
            .unwrap();
        assert!(running.reload().await.unwrap().is_success());
        assert!(!published.same_lifecycle(&state.reloadable.current()));
        let retained = rebound.after_wait(&state.reloadable);
        assert!(Arc::ptr_eq(&retained.snapshot, &published));
        assert!(retained.snapshot.runtime.discovery_selection().is_ok());
    }

    #[tokio::test]
    async fn streamed_get_and_head_have_the_exact_json_length() {
        use axum::http::Request;
        use axum::{Router, routing::get};
        use tower::ServiceExt;

        let app = Router::new().route(
            "/",
            get(|| async {
                let mut document = JsonDocument::new();
                document.literal("[");
                document.json(&"π".repeat(20_000));
                document.literal("]");
                json_body(document).unwrap()
            }),
        );
        let expected = serde_json::to_vec(&["π".repeat(20_000)]).unwrap();
        for method in ["GET", "HEAD"] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri("/")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()[CONTENT_TYPE], "application/json");
            assert_eq!(
                response.headers()[CONTENT_LENGTH],
                expected.len().to_string()
            );
            let body = axum::body::to_bytes(response.into_body(), expected.len())
                .await
                .unwrap();
            if method == "GET" {
                assert_eq!(body.as_ref(), expected.as_slice());
            } else {
                assert!(body.is_empty());
            }
        }
        let mut invalid = JsonDocument::new();
        invalid.json(&std::collections::BTreeMap::from([((true, false), false)]));
        assert!(json_body(invalid).is_none());
    }

    #[test]
    fn dropping_a_stream_releases_selected_action_storage() {
        use serde_json::value::RawValue;
        let raw: Arc<RawValue> = RawValue::from_string("{}".into()).unwrap().into();
        let mut document = JsonDocument::new();
        document.raw(raw.clone());
        let response = json_body(document).unwrap();
        assert_eq!(Arc::strong_count(&raw), 2);
        drop(response);
        assert_eq!(Arc::strong_count(&raw), 1);
    }

    #[tokio::test]
    async fn transport_groups_tiny_fragments_without_buffering_the_whole_document() {
        use futures_util::StreamExt;
        let mut document = JsonDocument::new();
        document.literal("[0");
        for _ in 0..20_000 {
            document.literal(",");
            document.literal("1");
        }
        document.literal("]");
        let expected = format!("[0{}]", ",1".repeat(20_000));
        let response = json_body(document).unwrap();
        assert_eq!(
            response.headers()[CONTENT_LENGTH],
            expected.len().to_string()
        );
        let mut stream = response.into_body().into_data_stream();
        for expected in expected.as_bytes().chunks(16 * 1024) {
            assert_eq!(stream.next().await.unwrap().unwrap().as_ref(), expected);
        }
        assert!(stream.next().await.is_none());
    }

    fn access(visibility_all: bool) -> SpecAccess {
        SpecAccess {
            visibility_all,
            can_agent_invoke: !visibility_all,
            can_user_management: false,
            can_user_token_management: false,
            can_policy_read: false,
            can_policy_write: false,
            can_admin_read: visibility_all,
            can_admin_write: visibility_all,
            role: None,
        }
    }

    #[test]
    fn only_authorized_visibility_all_skips_context_resolution() {
        assert!(!should_resolve_execution_context(&access(true)));
        assert!(should_resolve_execution_context(&access(false)));
        let mut management_only = access(false);
        management_only.can_agent_invoke = false;
        management_only.can_policy_read = true;
        assert!(!should_resolve_execution_context(&management_only));
    }

    #[test]
    fn visibility_all_is_recognized_exactly() {
        assert!(visibility_all_requested(&SpecQuery {
            visibility: Some("all".to_string()),
            ..SpecQuery::default()
        }));
        assert!(!visibility_all_requested(&SpecQuery {
            visibility: Some("caller".to_string()),
            ..SpecQuery::default()
        }));
    }
}

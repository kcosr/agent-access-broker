//! The OAuth 2.0 authorization server for applications: metadata
//! (RFC 8414), authorization, tokens, revocation (RFC 7009) and introspection
//! (RFC 7662). The client protocol endpoints answer RFC 6749 JSON errors, never
//! a Broker envelope. Client secrets, codes, verifiers and refresh tokens
//! never reach logs, audit records or error text.
use crate::handlers::auth::auth_request_ids;
use crate::handlers::management::audit_actions::{
    APPLICATIONS_AUTHORIZE_REFUSED, APPLICATIONS_TOKEN_ATTEMPTED, APPLICATIONS_TOKEN_ISSUED,
    APPLICATIONS_TOKEN_REFUSED, APPLICATIONS_TOKEN_REVOKED,
};
use crate::ingress::guards::IngressPermit;
use crate::ingress::source::auth_source_key;
use crate::observability;
use crate::state::{AppState, RuntimeSnapshot};
use agent_access_core::{
    APPLICATION_ACCESS_KEY_BROKER_TOOLS_RESOURCE, APPLICATION_ACCESS_KEY_RESOURCE, AccessKeyTypes,
    ApplicationAuthorizationParameters, ApplicationClientType, ApplicationGrant,
    ApplicationGrantRefusal, ApplicationGrantRefused, ApplicationMint, ApplicationRegistration,
    ApplicationRevocation, ApplicationTokenTarget, AuditRecord, BrokerConfig, ManagedStore,
    ManagedStoreError, RegisteredApplication, RegisteredApplications, SourceContext,
    UNLISTED_APPLICATION_ID, is_valid_application_client_id_url,
    is_valid_application_code_challenge, is_valid_application_state,
};
use agent_access_provider::{Decision, ReasonCode, ResourceScopes, is_service_name};
use axum::body::Bytes;
use axum::extract::{ConnectInfo, RawQuery, Request, State};
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONNECTION, CONTENT_TYPE, LOCATION, RETRY_AFTER, WWW_AUTHENTICATE,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use chrono::Utc;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use tracing::Instrument;
use tracing::instrument::WithSubscriber;
use url::Url;

pub(crate) const METADATA_PATH: &str = "/.well-known/oauth-authorization-server";
pub(crate) const AUTHORIZE_PATH: &str = "/v1/applications/authorize";
pub(crate) const TOKEN_PATH: &str = "/v1/applications/token";
pub(crate) const REVOKE_PATH: &str = "/v1/applications/revoke";
pub(crate) const INTROSPECT_PATH: &str = "/v1/applications/introspect";
/// The portal page a pending request's ID is appended to.
const CONSENT_PATH: &str = "/ui/authorize";

const QUERY_LIMIT_BYTES: usize = 16 * 1024;
const FORM_LIMIT_BYTES: usize = 16 * 1024;
const PARAM_LIMIT_BYTES: usize = 4 * 1024;
const TOKEN_OPERATION: &str = "applications.token";
const REVOKE_OPERATION: &str = "applications.revoke";

/// Marks a response a client protocol handler built, which already
/// follows the protocol's error contract.
#[derive(Clone, Copy)]
struct ProtocolResponse;

fn no_store(headers: &mut HeaderMap) {
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert("pragma", HeaderValue::from_static("no-cache"));
}

fn protocol_json(status: StatusCode, body: Value) -> Response {
    observability::record_status(status.as_u16());
    let mut response = (status, axum::Json(body)).into_response();
    no_store(response.headers_mut());
    response.extensions_mut().insert(ProtocolResponse);
    response
}

fn protocol_error(status: StatusCode, error: &'static str) -> Response {
    observability::record_decision(Decision::Deny.as_str());
    let mut response = protocol_json(status, json!({ "error": error }));
    if status == StatusCode::UNAUTHORIZED {
        response.headers_mut().insert(
            WWW_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"agent-access-broker\""),
        );
    }
    response
}

/// Keeps the client protocol endpoints on the RFC 6749 error contract
/// for refusals made before their handlers run: transport admission, rate
/// limits, body limits and routing.
pub(crate) async fn protocol_error_contract(request: Request, next: Next) -> Response {
    let protocol = matches!(
        request.uri().path(),
        TOKEN_PATH | REVOKE_PATH | INTROSPECT_PATH
    );
    let response = next.run(request).await;
    if !protocol || response.extensions().get::<ProtocolResponse>().is_some() {
        return response;
    }
    let (status, error) = match response.status().as_u16() {
        429 | 503 => (StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable"),
        500..=599 => (StatusCode::INTERNAL_SERVER_ERROR, "server_error"),
        _ => (StatusCode::BAD_REQUEST, "invalid_request"),
    };
    let mut replaced = protocol_error(status, error);
    *replaced.version_mut() = response.version();
    for name in [RETRY_AFTER, CONNECTION] {
        if let Some(value) = response.headers().get(&name) {
            replaced.headers_mut().insert(name, value.clone());
        }
    }
    replaced
}

pub(crate) struct SignInMetadata<'a> {
    pub(crate) issuer: &'a str,
    pub(crate) installed: bool,
    client_addresses: bool,
}

/// The issuer and OAuth capabilities of the active application configuration.
pub(crate) fn sign_in_metadata(config: &BrokerConfig) -> Option<SignInMetadata<'_>> {
    let applications = &config.applications;
    let unlisted = config.unlisted_applications.enabled;
    if (applications.is_empty() && !unlisted) || !config.browser_auth.enabled {
        return None;
    }
    let origin = config.browser_auth.public_origin.as_deref()?;
    Some(SignInMetadata {
        issuer: origin.trim_end_matches('/'),
        installed: unlisted
            || applications
                .values()
                .any(|application| application.client_type == ApplicationClientType::Public),
        client_addresses: unlisted
            || applications
                .values()
                .any(|application| application.client_id_url.is_some()),
    })
}

/// The Broker's public origin while application sign-in is configured.
pub(crate) fn issuer(snapshot: &RuntimeSnapshot) -> Option<String> {
    sign_in_metadata(snapshot.runtime.config()).map(|metadata| metadata.issuer.to_owned())
}

pub(crate) async fn metadata(State(state): State<AppState>) -> Response {
    let snapshot = state.reloadable.current();
    let Some(SignInMetadata {
        issuer,
        installed,
        client_addresses,
    }) = sign_in_metadata(snapshot.runtime.config())
    else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mut client_auth_methods = vec!["client_secret_basic"];
    if installed {
        client_auth_methods.push("none");
    }
    let mut document = json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}{AUTHORIZE_PATH}"),
        "token_endpoint": format!("{issuer}{TOKEN_PATH}"),
        "revocation_endpoint": format!("{issuer}{REVOKE_PATH}"),
        "introspection_endpoint": format!("{issuer}{INTROSPECT_PATH}"),
        "access_key_resource": APPLICATION_ACCESS_KEY_RESOURCE,
        "access_key_broker_tools_resource": APPLICATION_ACCESS_KEY_BROKER_TOOLS_RESOURCE,
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "authorization_response_iss_parameter_supported": true,
        "token_endpoint_auth_methods_supported": client_auth_methods,
        "revocation_endpoint_auth_methods_supported": client_auth_methods,
        "introspection_endpoint_auth_methods_supported": ["client_secret_basic"],
    });
    if client_addresses {
        document["client_id_metadata_document_supported"] = json!(true);
    }
    let mut response = axum::Json(document).into_response();
    no_store(response.headers_mut());
    response
}

/// The named parameters of a query or form. `None` when it is oversized or
/// repeats a parameter.
fn parameters(raw: &[u8], limit: usize) -> Option<BTreeMap<String, String>> {
    if raw.len() > limit {
        return None;
    }
    let mut values = BTreeMap::new();
    for (name, value) in url::form_urlencoded::parse(raw) {
        if value.len() > PARAM_LIMIT_BYTES
            || values
                .insert(name.into_owned(), value.into_owned())
                .is_some()
        {
            return None;
        }
    }
    Some(values)
}

/// A refusal the browser is shown directly: the client or its redirect URI
/// is not registered, so nothing is sent to the supplied address.
fn authorization_error_page(
    status: StatusCode,
    request_id: &str,
    client_address: Option<&str>,
) -> Response {
    observability::record_decision(Decision::Deny.as_str());
    observability::record_status(status.as_u16());
    let address = client_address
        .map(|address| {
            let address = address
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;");
            format!("<p>Client address <code>{address}</code></p>")
        })
        .unwrap_or_default();
    let body = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <title>Authorization request refused</title></head><body>\
         <h1>Authorization request refused</h1>\
         <p>The application that sent you here is not registered with this service, or its \
         request is not valid. Return to the application and try again, or contact your \
         administrator.</p>{address}<p>Request ID: {request_id}</p></body></html>"
    );
    let mut response = (status, body).into_response();
    let headers = response.headers_mut();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(
        "content-security-policy",
        HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"),
    );
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    no_store(headers);
    response
}

fn see_other(location: &str) -> Response {
    observability::record_status(StatusCode::SEE_OTHER.as_u16());
    let mut response = StatusCode::SEE_OTHER.into_response();
    let headers = response.headers_mut();
    match HeaderValue::from_str(location) {
        Ok(location) => headers.insert(LOCATION, location),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    no_store(headers);
    response
}

/// The return address with the outcome, optional state and issuer.
pub(crate) fn application_redirect(
    redirect_uri: &str,
    issuer: &str,
    outcome: (&str, &str),
    state: Option<&str>,
) -> Option<String> {
    let mut url = Url::parse(redirect_uri).ok()?;
    {
        let mut query = url.query_pairs_mut();
        query.append_pair(outcome.0, outcome.1);
        if let Some(state) = state {
            query.append_pair("state", state);
        }
        query.append_pair("iss", issuer);
    }
    Some(url.into())
}

/// The address requested for display, without its query. Compare the
/// literal paths so URL normalization cannot admit a different endpoint.
fn application_resource<'a>(value: &'a str, public_url: Option<&str>) -> Option<&'a str> {
    fn parts(address: &str) -> Option<(&str, &str, &str)> {
        let (scheme, remainder) = address.split_once("://")?;
        let (authority, path) = remainder.split_once('/')?;
        if !(scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("http"))
            || authority.is_empty()
            || authority.contains(['@', '?', '#', '\\'])
            || authority.chars().any(char::is_whitespace)
        {
            return None;
        }
        Some((scheme, authority, path.strip_suffix('/').unwrap_or(path)))
    }

    if value.contains('#') {
        return None;
    }
    let address = value.split_once('?').map_or(value, |(address, _)| address);
    let public_url = Url::parse(public_url?).ok()?;
    let (base_scheme, base_authority, base_path) = parts(public_url.as_str())?;
    let (scheme, authority, path) = parts(address)?;
    if !scheme.eq_ignore_ascii_case(base_scheme)
        || !authority.eq_ignore_ascii_case(base_authority)
        || base_path != "mcp"
    {
        return None;
    }
    (path == base_path || path.strip_prefix("mcp/").is_some_and(is_service_name)).then_some(address)
}

/// A refused authorization request: the fixed reason and, when the request
/// named an application, its ID.
struct AuthorizationRefusal {
    application_id: Option<String>,
    client_id: Option<String>,
    reason: &'static str,
}

pub(crate) async fn authorize(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    RawQuery(raw_query): RawQuery,
) -> Response {
    let operation = "applications.authorize";
    let (request_id, broker_request_id) = match auth_request_ids(&headers, operation) {
        Ok(ids) => ids,
        Err(response) => return *response,
    };
    let snapshot = state.reloadable.current();
    let source = snapshot
        .source_resolver
        .source_context(remote_addr, &headers);
    // The same budgets as the sign-in routes.
    let limits = snapshot.runtime.limits();
    let Ok(_permit) = state
        .reloadable
        .shared_ingress
        .try_global_concurrency(limits.max_concurrent_requests)
    else {
        return authorization_error_page(StatusCode::SERVICE_UNAVAILABLE, &request_id, None);
    };
    if state
        .reloadable
        .shared_ingress
        .check_auth_source_rate(
            &auth_source_key(&source),
            limits.auth_requests_per_source_per_minute,
        )
        .is_err()
    {
        return authorization_error_page(StatusCode::TOO_MANY_REQUESTS, &request_id, None);
    }
    let (response, refusal) =
        authorization_response(&snapshot, &request_id, raw_query.as_deref()).await;
    // Like a failed sign-in start, a refused authorization request is audited.
    if let Some(refusal) = refusal {
        observability::record_decision(Decision::Deny.as_str());
        let mut details = json!({
            "applicationId": refusal.application_id,
            "endpoint": operation,
            "reason": refusal.reason,
        });
        include_client_id(&mut details, refusal.client_id.as_deref());
        let _ = append_audit(
            &snapshot,
            AuditEvent {
                request_id: &request_id,
                broker_request_id: &broker_request_id,
                source: &source,
                action: APPLICATIONS_AUTHORIZE_REFUSED,
                principal: None,
                decision: Decision::Deny,
                reason_code: None,
                details,
            },
        )
        .await;
    }
    response
}

async fn authorization_response(
    snapshot: &RuntimeSnapshot,
    request_id: &str,
    raw_query: Option<&str>,
) -> (Response, Option<AuthorizationRefusal>) {
    let refused = |application_id: Option<&str>, client_id: Option<&str>, reason: &'static str| {
        Some(AuthorizationRefusal {
            application_id: application_id.map(str::to_owned),
            client_id: client_id.map(str::to_owned),
            reason,
        })
    };
    let page = |application_id, client_id, reason, shown_client_id| {
        (
            authorization_error_page(StatusCode::BAD_REQUEST, request_id, shown_client_id),
            refused(application_id, client_id, reason),
        )
    };
    let Some(query) = parameters(raw_query.unwrap_or("").as_bytes(), QUERY_LIMIT_BYTES) else {
        return page(None, None, "query_invalid", None);
    };
    let config = snapshot.runtime.config();
    let client_id = query.get("client_id").map_or("", String::as_str);
    let Some(application) = snapshot.runtime.applications().resolve_client_id(client_id) else {
        let address = is_valid_application_client_id_url(config, client_id).then_some(client_id);
        return page(None, address, "client_unknown", address);
    };
    let recorded_id =
        (application.is_unlisted() || application.client_id_url().is_some()).then_some(client_id);
    let Some(redirect_uri) = query
        .get("redirect_uri")
        .filter(|redirect_uri| application.accepts_redirect_uri(redirect_uri))
    else {
        return page(
            Some(application.id()),
            recorded_id,
            "redirect_uri_unregistered",
            None,
        );
    };
    let Some(issuer) = issuer(snapshot) else {
        return page(
            Some(application.id()),
            recorded_id,
            "server_unavailable",
            None,
        );
    };
    // Every later outcome returns to the accepted redirect URI.
    let client_type = application.client_type();
    let public = client_type == ApplicationClientType::Public;
    let state_parameter = query
        .get("state")
        .map(String::as_str)
        .filter(|value| is_valid_application_state(client_type, value));
    let back = |error: &'static str, reason: &'static str| {
        let response =
            match application_redirect(redirect_uri, &issuer, ("error", error), state_parameter) {
                Some(location) => see_other(&location),
                None => authorization_error_page(StatusCode::BAD_REQUEST, request_id, None),
            };
        (
            response,
            refused(Some(application.id()), recorded_id, reason),
        )
    };
    if !public && query.contains_key("scope") {
        return back("invalid_scope", "scope_not_supported");
    }
    let Some(code_challenge) = query
        .get("code_challenge")
        .filter(|challenge| is_valid_application_code_challenge(challenge))
    else {
        return back("invalid_request", "parameters_invalid");
    };
    if ((!public || query.contains_key("state")) && state_parameter.is_none())
        || query.get("response_type").map(String::as_str) != Some("code")
        || query.get("code_challenge_method").map(String::as_str) != Some("S256")
    {
        return back("invalid_request", "parameters_invalid");
    }
    let resource = if public && let Some(value) = query.get("resource") {
        let Some(address) = application_resource(value, config.mcp.public_url.as_deref()) else {
            return back("invalid_target", "resource_invalid");
        };
        Some(address.to_owned())
    } else {
        None
    };
    let Some(hasher) = snapshot.runtime.broker_token_hasher().cloned() else {
        return back("server_error", "server_unavailable");
    };
    let registration = application.registration_for_client(client_id);
    let parameters = ApplicationAuthorizationParameters {
        redirect_uri: redirect_uri.clone(),
        state: state_parameter.map(str::to_owned),
        code_challenge: code_challenge.clone(),
        resource,
    };
    match snapshot
        .managed_store_call(move |store| async move {
            store
                .create_application_authorization_request(&hasher, &registration, &parameters)
                .await
        })
        .await
    {
        Ok(pending_id) => {
            observability::record_decision(Decision::Allow.as_str());
            (see_other(&format!("{CONSENT_PATH}/{pending_id}")), None)
        }
        Err(_) => back("server_error", "server_unavailable"),
    }
}

/// `client_secret_basic`: the form-urlencoded client ID and secret of RFC
/// 6749 section 2.3.1. `None` for anything else.
fn basic_credentials(headers: &HeaderMap) -> Option<(String, String)> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let raw = values.next()?.to_str().ok()?;
    if values.next().is_some() {
        return None;
    }
    let (scheme, encoded) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("Basic") || encoded.len() > PARAM_LIMIT_BYTES {
        return None;
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded.trim())
        .ok()?;
    let decoded = String::from_utf8(decoded).ok()?;
    let (client_id, client_secret) = decoded.split_once(':')?;
    let decode = |value: &str| {
        let mut pairs = url::form_urlencoded::parse(value.as_bytes());
        let (decoded, rest) = pairs.next()?;
        (rest.is_empty() && pairs.next().is_none() && !value.contains(['&', '=']))
            .then(|| decoded.into_owned())
    };
    Some((decode(client_id)?, decode(client_secret)?))
}

/// A token, revocation or introspection request from an authenticated application.
pub(crate) struct ProtocolRequest {
    snapshot: Arc<RuntimeSnapshot>,
    request_id: String,
    broker_request_id: String,
    source: SourceContext,
    endpoint: &'static str,
    registration: ApplicationRegistration,
    /// `None` when the body is not the form the endpoint accepts.
    form: Option<BTreeMap<String, String>>,
    /// The request's admitted capacity. A mutation owner keeps the request,
    /// and so this permit, until its store work and audit have completed,
    /// whether or not the response waiter is still there.
    _permit: IngressPermit,
    /// The request's place in the shutdown drain, held like the permit: the
    /// owner's audit is written before the audit writers close.
    _lease: crate::owner_drain::OwnerLease,
}

impl ProtocolRequest {
    /// Refuses the request with a fixed, value-free reason, audited with
    /// the application's ID.
    async fn refuse(
        &self,
        status: StatusCode,
        error: &'static str,
        reason: &'static str,
        grant_type: Option<&'static str>,
    ) -> Response {
        let decision = if status.is_server_error() {
            Decision::Error
        } else {
            Decision::Deny
        };
        let mut details = json!({
            "applicationId": self.registration.application_id,
            "endpoint": self.endpoint,
            "grantType": grant_type,
            "reason": reason,
        });
        self.include_unlisted_client_id(&mut details);
        let _ = append_audit(
            &self.snapshot,
            AuditEvent {
                request_id: &self.request_id,
                broker_request_id: &self.broker_request_id,
                source: &self.source,
                action: APPLICATIONS_TOKEN_REFUSED,
                principal: None,
                decision,
                reason_code: None,
                details,
            },
        )
        .await;
        protocol_error(status, error)
    }

    fn include_unlisted_client_id(&self, details: &mut Value) {
        if self.registration.application_id == UNLISTED_APPLICATION_ID {
            include_client_id(details, self.registration.client_id.as_deref());
        }
    }

    fn field(&self, name: &str) -> Option<String> {
        self.form
            .as_ref()?
            .get(name)
            .filter(|value| !value.is_empty())
            .cloned()
    }
}

struct ProtocolClient<'a> {
    application: &'a RegisteredApplication,
    form: Option<BTreeMap<String, String>>,
}

struct ClientIdentificationRefusal<'a> {
    status: StatusCode,
    error: &'static str,
    reason: &'static str,
    application_id: Option<&'a str>,
}

fn protocol_form(headers: &HeaderMap, body: &[u8]) -> Option<BTreeMap<String, String>> {
    let form_content = headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|value| {
            value
                .trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        });
    form_content
        .then(|| parameters(body, FORM_LIMIT_BYTES))
        .flatten()
}

fn valid_form_encoding(body: &[u8]) -> bool {
    if body.len() > FORM_LIMIT_BYTES {
        return false;
    }
    let mut bytes = body.iter();
    while let Some(byte) = bytes.next() {
        if *byte == b'%'
            && !(bytes.next().is_some_and(u8::is_ascii_hexdigit)
                && bytes.next().is_some_and(u8::is_ascii_hexdigit))
        {
            return false;
        }
    }
    percent_encoding::percent_decode(body).decode_utf8().is_ok()
}

fn identify_protocol_client<'a>(
    applications: &'a RegisteredApplications,
    headers: &HeaderMap,
    body: &[u8],
    endpoint: &str,
) -> Result<ProtocolClient<'a>, ClientIdentificationRefusal<'a>> {
    if !matches!(endpoint, TOKEN_OPERATION | REVOKE_OPERATION)
        || headers.contains_key(AUTHORIZATION)
    {
        let credentials = basic_credentials(headers);
        let application = credentials
            .as_ref()
            .and_then(|(client_id, secret)| applications.authenticate(client_id, secret));
        let Some(application) = application else {
            let application_id = credentials
                .as_ref()
                .and_then(|(id, _)| applications.get(id))
                .filter(|application| !application.is_unlisted())
                .map(RegisteredApplication::id);
            return Err(ClientIdentificationRefusal {
                status: StatusCode::UNAUTHORIZED,
                error: "invalid_client",
                reason: "client_authentication_failed",
                application_id,
            });
        };
        let form = protocol_form(headers, body)
            .filter(|form| !form.contains_key("client_secret") && !form.contains_key("client_id"));
        return Ok(ProtocolClient { application, form });
    }

    let Some(form) = valid_form_encoding(body)
        .then(|| protocol_form(headers, body))
        .flatten()
    else {
        return Err(ClientIdentificationRefusal {
            status: StatusCode::BAD_REQUEST,
            error: "invalid_request",
            reason: "installed_client_form_invalid",
            application_id: None,
        });
    };
    if form.contains_key("client_secret") {
        return Err(ClientIdentificationRefusal {
            status: StatusCode::BAD_REQUEST,
            error: "invalid_request",
            reason: "installed_client_secret_present",
            application_id: None,
        });
    }
    let Some(client_id) = form.get("client_id") else {
        return Err(ClientIdentificationRefusal {
            status: StatusCode::UNAUTHORIZED,
            error: "invalid_client",
            reason: "installed_client_id_missing",
            application_id: None,
        });
    };
    let resolved = applications.resolve_client_id(client_id);
    let Some(application) =
        resolved.filter(|app| app.client_type() == ApplicationClientType::Public)
    else {
        return Err(ClientIdentificationRefusal {
            status: StatusCode::BAD_REQUEST,
            error: "invalid_client",
            reason: "installed_client_unknown",
            application_id: resolved.map(RegisteredApplication::id),
        });
    };
    Ok(ProtocolClient {
        application,
        form: Some(form),
    })
}

/// Admits the request and authenticates its client, or answers the refusal.
/// Failed client authentication is audited, like a failed sign-in, with the
/// claimed ID only when it names a registration. Every refusal after this
/// point goes through [`ProtocolRequest::refuse`].
pub(crate) async fn protocol_request(
    state: &AppState,
    remote_addr: SocketAddr,
    headers: &HeaderMap,
    body: &Bytes,
    endpoint: &'static str,
) -> Result<ProtocolRequest, Box<Response>> {
    let (request_id, broker_request_id) = match auth_request_ids(headers, endpoint) {
        Ok(ids) => ids,
        Err(_) => {
            return Err(Box::new(protocol_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
            )));
        }
    };
    let snapshot = state.reloadable.current();
    let source = snapshot
        .source_resolver
        .source_context(remote_addr, headers);
    // The transport's own permit when it admitted this request.
    let Ok(permit) = state
        .reloadable
        .shared_ingress
        .try_global_concurrency(snapshot.runtime.limits().max_concurrent_requests)
    else {
        return Err(Box::new(protocol_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
        )));
    };
    let ProtocolClient { application, form } =
        match identify_protocol_client(snapshot.runtime.applications(), headers, body, endpoint) {
            Ok(client) => client,
            Err(refusal) => {
                let _ = append_audit(
                    &snapshot,
                    AuditEvent {
                        request_id: &request_id,
                        broker_request_id: &broker_request_id,
                        source: &source,
                        action: APPLICATIONS_TOKEN_REFUSED,
                        principal: None,
                        decision: Decision::Deny,
                        reason_code: (refusal.error == "invalid_client")
                            .then_some(ReasonCode::CallerAuthenticationInvalid),
                        details: json!({
                            "applicationId": refusal.application_id,
                            "endpoint": endpoint,
                            "reason": refusal.reason,
                        }),
                    },
                )
                .await;
                return Err(Box::new(protocol_error(refusal.status, refusal.error)));
            }
        };
    let presented_client_id = form
        .as_ref()
        .and_then(|form| form.get("client_id"))
        .map_or_else(|| application.id(), String::as_str);
    let registration = application.registration_for_client(presented_client_id);
    Ok(ProtocolRequest {
        snapshot,
        request_id,
        broker_request_id,
        source,
        endpoint,
        registration,
        form,
        _permit: permit,
        _lease: state.reloadable.application_owners.register(),
    })
}

struct AuditEvent<'a> {
    request_id: &'a str,
    broker_request_id: &'a str,
    source: &'a SourceContext,
    action: &'static str,
    principal: Option<&'a str>,
    decision: Decision,
    reason_code: Option<ReasonCode>,
    details: Value,
}

async fn append_audit(snapshot: &RuntimeSnapshot, event: AuditEvent<'_>) -> Result<(), ()> {
    observability::record_operation(event.action);
    if let Some(principal) = event.principal {
        observability::record_principal(principal);
    }
    let record = AuditRecord {
        required_actions: Vec::new(),
        caller_id: None,
        search_authorization: None,
        timestamp: Utc::now().to_rfc3339(),
        agent_request_id: event.request_id.to_string(),
        broker_request_id: event.broker_request_id.to_string(),
        config_generation: Some(snapshot.generation),
        policy_generation: Some(snapshot.runtime.policy_generation()),
        principal: event.principal.unwrap_or("anonymous").to_string(),
        principal_subject: None,
        groups: Vec::new(),
        service: "broker".to_string(),
        action: event.action.to_string(),
        resource_scopes: ResourceScopes::new(),
        matched_grant: None,
        credential_mode: Some(None),
        credential_connection: None,
        decision: event.decision,
        reason_code: event.reason_code.map(Into::into),
        upstream_status: None,
        upstream_duration_ms: None,
        object_ids: None,
        identity_source: None,
        source: event.source.clone(),
        execution_context: None,
        audit_inputs: Vec::new(),
        provider_audit: Some(json!({ "application": event.details })),
    };
    snapshot
        .runtime
        .append_audit_record(&record)
        .await
        .map_err(|_| ())
}

/// A store failure a later attempt may not meet again, or one it will.
fn store_failure(error: &ManagedStoreError) -> (StatusCode, &'static str) {
    match error {
        ManagedStoreError::Unavailable(_)
        | ManagedStoreError::VersionConflict
        | ManagedStoreError::ReloadInProgress => {
            (StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable")
        }
        _ => (StatusCode::INTERNAL_SERVER_ERROR, "server_error"),
    }
}

pub(crate) async fn token(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let request =
        match protocol_request(&state, remote_addr, &headers, &body, TOKEN_OPERATION).await {
            Ok(request) => request,
            Err(response) => return *response,
        };
    enum Presented {
        Code {
            code: String,
            redirect_uri: Option<String>,
            verifier: String,
        },
        Refresh(String),
        RotatingRefresh {
            refresh_token: String,
            resource_valid: bool,
        },
    }
    let public = request.registration.client_type == ApplicationClientType::Public;
    let Some(form) = &request.form else {
        return request
            .refuse(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "request_malformed",
                None,
            )
            .await;
    };
    let presented = match form.get("grant_type").map(String::as_str) {
        Some("authorization_code") => {
            if let Some(resource) = form.get("resource") {
                if !public {
                    return request
                        .refuse(
                            StatusCode::BAD_REQUEST,
                            "invalid_request",
                            "resource_on_code_exchange",
                            Some("authorization_code"),
                        )
                        .await;
                }
                let config = request.snapshot.runtime.config();
                if application_resource(resource, config.mcp.public_url.as_deref()).is_none() {
                    return request
                        .refuse(
                            StatusCode::BAD_REQUEST,
                            "invalid_target",
                            "resource_invalid",
                            Some("authorization_code"),
                        )
                        .await;
                }
            }
            let redirect_uri = if public {
                form.get("redirect_uri").cloned()
            } else {
                request.field("redirect_uri")
            };
            match (request.field("code"), request.field("code_verifier")) {
                (Some(code), Some(verifier)) if public || redirect_uri.is_some() => {
                    Presented::Code {
                        code,
                        redirect_uri,
                        verifier,
                    }
                }
                _ => {
                    return request
                        .refuse(
                            StatusCode::BAD_REQUEST,
                            "invalid_request",
                            "grant_parameters_missing",
                            Some("authorization_code"),
                        )
                        .await;
                }
            }
        }
        Some("refresh_token") => {
            let refresh_token = if public {
                form.get("refresh_token").cloned()
            } else {
                request.field("refresh_token")
            };
            let Some(refresh_token) = refresh_token else {
                return request
                    .refuse(
                        StatusCode::BAD_REQUEST,
                        "invalid_request",
                        "grant_parameters_missing",
                        Some("refresh_token"),
                    )
                    .await;
            };
            if public {
                let config = request.snapshot.runtime.config();
                // The store classifies the presented token before enforcing the target.
                let resource_valid = form.get("resource").is_none_or(|resource| {
                    application_resource(resource, config.mcp.public_url.as_deref()).is_some()
                });
                Presented::RotatingRefresh {
                    refresh_token,
                    resource_valid,
                }
            } else {
                Presented::Refresh(refresh_token)
            }
        }
        Some(_) => {
            return request
                .refuse(
                    StatusCode::BAD_REQUEST,
                    "unsupported_grant_type",
                    "grant_type_unsupported",
                    None,
                )
                .await;
        }
        None => {
            return request
                .refuse(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "grant_type_missing",
                    None,
                )
                .await;
        }
    };
    let grant_type = match &presented {
        Presented::Code { .. } => "authorization_code",
        Presented::Refresh(_) | Presented::RotatingRefresh { .. } => "refresh_token",
    };
    let target = match form.get("resource").map(String::as_str).filter(|_| !public) {
        None => ApplicationTokenTarget::Broker,
        Some(APPLICATION_ACCESS_KEY_RESOURCE) => ApplicationTokenTarget::AccessKey {
            broker_tools: false,
        },
        Some(APPLICATION_ACCESS_KEY_BROKER_TOOLS_RESOURCE) => {
            ApplicationTokenTarget::AccessKey { broker_tools: true }
        }
        Some(_) => {
            return request
                .refuse(
                    StatusCode::BAD_REQUEST,
                    "invalid_target",
                    "resource_invalid",
                    Some(grant_type),
                )
                .await;
        }
    };
    let Some(hasher) = request.snapshot.runtime.broker_token_hasher().cloned() else {
        return request
            .refuse(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                "server_unavailable",
                Some(grant_type),
            )
            .await;
    };
    let application_id = request.registration.application_id.clone();
    committed_application_mint(
        state,
        request,
        grant_type,
        move |store, registration, access_key_types| async move {
            let grant = match &presented {
                Presented::Code {
                    code,
                    redirect_uri,
                    verifier,
                } => ApplicationGrant::AuthorizationCode {
                    code,
                    redirect_uri: redirect_uri.as_deref(),
                    code_verifier: verifier,
                },
                Presented::Refresh(refresh_token) => ApplicationGrant::RefreshToken {
                    refresh_token,
                    target,
                },
                Presented::RotatingRefresh {
                    refresh_token,
                    resource_valid,
                } => ApplicationGrant::RotatingRefreshToken {
                    refresh_token,
                    resource_valid: *resource_valid,
                },
            };
            store
                .mint_application_token(
                    &hasher,
                    &application_id,
                    registration.as_ref(),
                    &access_key_types,
                    grant,
                )
                .await
        },
    )
    .await
}

fn include_client_id(details: &mut Value, client_id: Option<&str>) {
    if let Some(client_id) = client_id {
        details["clientId"] = json!(client_id);
    }
}

async fn audit_mint_attempt(
    request: &ProtocolRequest,
    application_id: &str,
    grant_type: &'static str,
) -> Result<(), ()> {
    let mut details = json!({
        "applicationId": application_id,
        "endpoint": request.endpoint,
        "grantType": grant_type,
    });
    include_client_id(&mut details, request.registration.client_id.as_deref());
    append_audit(
        &request.snapshot,
        AuditEvent {
            request_id: &request.request_id,
            broker_request_id: &request.broker_request_id,
            source: &request.source,
            action: APPLICATIONS_TOKEN_ATTEMPTED,
            principal: None,
            decision: Decision::Allow,
            reason_code: None,
            details,
        },
    )
    .await
}

/// Owns a mint from its insertion to its completion audit, with the
/// request's admitted capacity, independently of the response waiter. The
/// reload fence keeps the registration `mint` receives the current one.
pub(crate) async fn committed_application_mint<F, Fut>(
    state: AppState,
    request: ProtocolRequest,
    grant_type: &'static str,
    mint: F,
) -> Response
where
    F: FnOnce(ManagedStore, Option<ApplicationRegistration>, AccessKeyTypes) -> Fut
        + Send
        + 'static,
    Fut: Future<Output = Result<Result<ApplicationMint, ApplicationGrantRefused>, ManagedStoreError>>
        + Send
        + 'static,
{
    let owner = crate::state::spawn_with_permit(
        async move {
            let application_id = request.registration.application_id.clone();
            let public = request.registration.client_type == ApplicationClientType::Public;
            if public
                && audit_mint_attempt(&request, &application_id, grant_type)
                    .await
                    .is_err()
            {
                tracing::warn!(
                    event = "application_token_attempt_audit_failed",
                    agentRequestId = request.request_id.as_str(),
                    brokerRequestId = request.broker_request_id.as_str(),
                    applicationId = application_id.as_str(),
                    reasonCode = ReasonCode::AuditUnavailable.as_str(),
                    "application token request could not record the attempt"
                );
                return protocol_error(StatusCode::SERVICE_UNAVAILABLE, "server_error");
            }
            let client_id = request.registration.client_id().to_owned();
            let outcome = state
                .reloadable
                .token_store_call_from_snapshot(request.snapshot.clone(), move |runtime| async move {
                    let store = runtime.managed_store().ok_or_else(|| {
                        ManagedStoreError::Unavailable("managed store is unavailable".into())
                    })?;
                    let registration = runtime
                        .applications()
                        .resolve_client_id(&client_id)
                        .map(|application| application.registration_for_client(&client_id));
                    mint(store.clone(), registration, runtime.access_key_types().clone()).await
                })
                .await;
            match outcome {
                Ok(Ok(minted)) => {
                    let (principal, details, body, eviction) = match minted {
                        ApplicationMint::Broker(minted) => {
                            let mut details = json!({
                                "applicationId": application_id,
                                "grantType": grant_type,
                                "grantId": minted.grant_id,
                                "accessId": minted.access.access_id,
                                "tokenId": minted.record.token_id,
                                "tokenClass": "agent_invoke",
                                "expiresAt": minted.record.expires_at,
                                "boundary": minted.record.scopes,
                                "replacedTokens": minted.replaced_tokens,
                            });
                            include_client_id(&mut details, minted.client_id.as_deref());
                            let mut body = json!({
                                "access_token": minted.token,
                                "token_type": "Bearer",
                                "expires_in": minted.expires_in_seconds,
                                "principal_id": minted.record.principal_id,
                                "principal_name": minted.principal_name,
                                "read_only": minted.read_only,
                            });
                            if let Some(refresh_token) = minted.refresh_token {
                                body["refresh_token"] = json!(refresh_token);
                            }
                            if public {
                                body["scope"] = json!("broker");
                                details["endedOldestBrokerToken"] =
                                    json!(minted.ended_oldest_broker_token);
                                details["refreshRetry"] = json!(minted.refresh_retry);
                            }
                            (
                                minted.record.principal_id,
                                details,
                                body,
                                minted.evicted_grant,
                            )
                        }
                        ApplicationMint::AccessKey(minted) => {
                            let details = json!({
                                "applicationId": application_id,
                                "grantType": grant_type,
                                "grantId": minted.grant_id,
                                "accessId": minted.access.access_id,
                                "keyId": minted.issued.record.key_id,
                                "origin": "application",
                                "expiresAt": minted.issued.record.expires_at,
                            });
                            let body = json!({
                                "access_token": minted.issued.key,
                                "token_type": "Bearer",
                                "expires_in": minted.expires_in_seconds,
                            });
                            (minted.issued.record.principal_id, details, body, None)
                        }
                    };
                    let eviction_audited = if let Some(evicted) = eviction {
                        let mut details = json!({
                            "applicationId": application_id,
                            "grantId": evicted.grant_id,
                            "reason": "grant_limit_eviction",
                            "revokedTokens": evicted.revoked_tokens,
                        });
                        include_client_id(&mut details, evicted.client_id.as_deref());
                        append_audit(
                            &request.snapshot,
                            AuditEvent {
                                request_id: &request.request_id,
                                broker_request_id: &request.broker_request_id,
                                source: &request.source,
                                action: APPLICATIONS_TOKEN_REVOKED,
                                principal: Some(&principal),
                                decision: Decision::Allow,
                                reason_code: None,
                                details,
                            },
                        )
                        .await
                        .is_ok()
                    } else {
                        true
                    };
                    let issued_audited = append_audit(
                        &request.snapshot,
                        AuditEvent {
                            request_id: &request.request_id,
                            broker_request_id: &request.broker_request_id,
                            source: &request.source,
                            action: APPLICATIONS_TOKEN_ISSUED,
                            principal: Some(&principal),
                            decision: Decision::Allow,
                            reason_code: None,
                            details,
                        },
                    )
                    .await
                    .is_ok();
                    if !(eviction_audited && issued_audited) {
                        // The committed token stays; its secret is withheld.
                        tracing::error!(
                            event = "application_token_audit_append_failed",
                            agentRequestId = request.request_id.as_str(),
                            brokerRequestId = request.broker_request_id.as_str(),
                            applicationId = application_id.as_str(),
                            reasonCode = ReasonCode::AuditUnavailable.as_str(),
                            "an application token was committed but its audit record is unavailable"
                        );
                        return protocol_error(StatusCode::SERVICE_UNAVAILABLE, "server_error");
                    }
                    observability::record_decision(Decision::Allow.as_str());
                    protocol_json(StatusCode::OK, body)
                }
                Ok(Err(refused)) => {
                    let mut details = json!({
                        "applicationId": application_id,
                        "endpoint": request.endpoint,
                        "grantType": grant_type,
                        "accessId": refused.access_id,
                        "reason": refused.refusal,
                    });
                    request.include_unlisted_client_id(&mut details);
                    if let Some(ended) = &refused.ended_grant {
                        details["grantId"] = json!(ended.grant_id);
                        details["revokedTokens"] = json!(ended.revoked_tokens);
                        include_client_id(&mut details, ended.client_id.as_deref());
                    }
                    if append_audit(
                        &request.snapshot,
                        AuditEvent {
                            request_id: &request.request_id,
                            broker_request_id: &request.broker_request_id,
                            source: &request.source,
                            action: APPLICATIONS_TOKEN_REFUSED,
                            principal: refused.principal_id.as_deref(),
                            decision: Decision::Deny,
                            reason_code: None,
                            details,
                        },
                    )
                    .await
                    .is_err()
                        && let Some(ended) = refused.ended_grant
                    {
                        tracing::error!(
                            event = "application_refresh_reuse_audit_append_failed",
                            agentRequestId = request.request_id.as_str(),
                            brokerRequestId = request.broker_request_id.as_str(),
                            applicationId = application_id.as_str(),
                            grantId = ended.grant_id.as_str(),
                            reasonCode = ReasonCode::AuditUnavailable.as_str(),
                            "refresh token reuse ended an application grant but its audit record is unavailable"
                        );
                    }
                    let (status, error) = match refused.refusal {
                        ApplicationGrantRefusal::TokenLimit => {
                            (StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable")
                        }
                        ApplicationGrantRefusal::AccessKeyLimit => {
                            (StatusCode::TOO_MANY_REQUESTS, "token_limit")
                        }
                        ApplicationGrantRefusal::AccessKeyTypesMissing
                        | ApplicationGrantRefusal::ResourceInvalid => {
                            (StatusCode::BAD_REQUEST, "invalid_target")
                        }
                        ApplicationGrantRefusal::AccessKeyStanding
                        | ApplicationGrantRefusal::AccessKeyNotEligible => {
                            (StatusCode::BAD_REQUEST, "access_denied")
                        }
                        _ => (StatusCode::BAD_REQUEST, "invalid_grant"),
                    };
                    protocol_error(status, error)
                }
                Err(error) => {
                    tracing::warn!(
                        event = "application_token_store_failed",
                        agentRequestId = request.request_id.as_str(),
                        brokerRequestId = request.broker_request_id.as_str(),
                        applicationId = application_id.as_str(),
                        reasonCode = error.reason_code().as_str(),
                        "application token request failed"
                    );
                    let (status, code) = store_failure(&error);
                    request
                        .refuse(status, code, "store_unavailable", Some(grant_type))
                        .await
                }
            }
        }
        .in_current_span()
        .with_current_subscriber(),
    );
    owner
        .await
        .unwrap_or_else(|_| protocol_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error"))
}

pub(crate) async fn revoke(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let request =
        match protocol_request(&state, remote_addr, &headers, &body, REVOKE_OPERATION).await {
            Ok(request) => request,
            Err(response) => return *response,
        };
    let public = request.registration.client_type == ApplicationClientType::Public;
    let token = request
        .form
        .as_ref()
        .and_then(|form| form.get("token"))
        .filter(|token| public || !token.is_empty())
        .cloned();
    let Some(token) = token else {
        let reason = if request.form.is_some() {
            "token_missing"
        } else {
            "request_malformed"
        };
        return request
            .refuse(StatusCode::BAD_REQUEST, "invalid_request", reason, None)
            .await;
    };
    let Some(hasher) = request.snapshot.runtime.broker_token_hasher().cloned() else {
        return request
            .refuse(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                "server_unavailable",
                None,
            )
            .await;
    };
    let application_id = request.registration.application_id.clone();
    if public {
        let snapshot = request.snapshot.clone();
        let client_id = request.registration.client_id().to_owned();
        return run_application_revocation(request, async move {
            state
                .reloadable
                .token_store_call_from_snapshot(snapshot, move |runtime| async move {
                    let Some(application) = runtime
                        .applications()
                        .resolve_client_id(&client_id)
                        .filter(|application| {
                            application.id() == application_id
                                && application.client_type() == ApplicationClientType::Public
                        })
                    else {
                        return Ok(ApplicationRevocation::Unknown);
                    };
                    let store = runtime.managed_store().ok_or_else(|| {
                        ManagedStoreError::Unavailable("managed store is unavailable".into())
                    })?;
                    store
                        .revoke_installed_application_token(
                            &hasher,
                            &application.registration_for_client(&client_id),
                            &token,
                        )
                        .await
                })
                .await
        })
        .await;
    }
    committed_application_revocation(request, move |store| async move {
        store
            .revoke_application_token(&hasher, &application_id, &token)
            .await
    })
    .await
}

pub(crate) async fn introspect(
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let request = match protocol_request(
        &state,
        remote_addr,
        &headers,
        &body,
        "applications.introspect",
    )
    .await
    {
        Ok(request) => request,
        Err(response) => return *response,
    };
    let Some(token) = request.field("token") else {
        let reason = if request.form.is_some() {
            "token_missing"
        } else {
            "request_malformed"
        };
        return request
            .refuse(StatusCode::BAD_REQUEST, "invalid_request", reason, None)
            .await;
    };
    let Some(hasher) = request.snapshot.runtime.broker_token_hasher().cloned() else {
        return request
            .refuse(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                "server_unavailable",
                None,
            )
            .await;
    };
    let owner = crate::state::spawn_with_permit(
        async move {
            let application_id = request.registration.application_id.clone();
            let outcome = state
                .reloadable
                .token_store_call_from_snapshot(
                    request.snapshot.clone(),
                    move |runtime| async move {
                        let store = runtime.managed_store().ok_or_else(|| {
                            ManagedStoreError::Unavailable("managed store is unavailable".into())
                        })?;
                        store
                            .introspect_application_token(
                                &hasher,
                                &application_id,
                                runtime
                                    .applications()
                                    .registration(&application_id)
                                    .as_ref(),
                                runtime.access_key_types(),
                                &token,
                            )
                            .await
                    },
                )
                .await;
            match outcome {
                Ok(status) => protocol_json(StatusCode::OK, json!(status)),
                Err(_) => {
                    request
                        .refuse(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "temporarily_unavailable",
                            "store_unavailable",
                            None,
                        )
                        .await
                }
            }
        }
        .in_current_span()
        .with_current_subscriber(),
    );
    owner.await.unwrap_or_else(|_| {
        protocol_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable")
    })
}

/// Owns a revocation from its commit to its audit, with the request's
/// admitted capacity, independently of the response waiter.
pub(crate) async fn committed_application_revocation<F, Fut>(
    request: ProtocolRequest,
    revoke: F,
) -> Response
where
    F: FnOnce(ManagedStore) -> Fut + Send + 'static,
    Fut: Future<Output = Result<ApplicationRevocation, ManagedStoreError>> + Send + 'static,
{
    let snapshot = request.snapshot.clone();
    run_application_revocation(
        request,
        async move { snapshot.managed_store_call(revoke).await },
    )
    .await
}

async fn run_application_revocation(
    request: ProtocolRequest,
    revoke: impl Future<Output = Result<ApplicationRevocation, ManagedStoreError>> + Send + 'static,
) -> Response {
    let owner = crate::state::spawn_with_permit(
        async move {
            let application_id = request.registration.application_id.clone();
            let outcome = revoke.await;
            let (principal, details) = match outcome {
                Ok(ApplicationRevocation::Unknown) => (None, None),
                Ok(ApplicationRevocation::AccessToken {
                    principal_id,
                    access_id,
                    token_id,
                }) => (
                    Some(principal_id),
                    Some(json!({
                        "applicationId": application_id,
                        "revoked": "access_token",
                        "accessId": access_id,
                        "tokenId": token_id,
                    })),
                ),
                Ok(ApplicationRevocation::AccessKey {
                    principal_id,
                    access_id,
                    key_id,
                }) => (
                    Some(principal_id),
                    Some(json!({
                        "applicationId": application_id,
                        "revoked": "access_key",
                        "accessId": access_id,
                        "keyId": key_id,
                    })),
                ),
                Ok(ApplicationRevocation::Access {
                    access,
                    grant_id,
                    revoked_tokens,
                    row_removed,
                }) => (
                    Some(access.principal_id),
                    Some(json!({
                        "applicationId": application_id,
                        "revoked": "refresh_token",
                        "accessId": access.access_id,
                        "grantId": grant_id,
                        "revokedTokens": revoked_tokens,
                        "accessRemoved": row_removed,
                    })),
                ),
                Ok(ApplicationRevocation::InstalledGrant {
                    principal_id,
                    access_id,
                    grant_id,
                    revoked_tokens,
                }) => (
                    Some(principal_id),
                    Some(json!({
                        "applicationId": application_id,
                        "revoked": "refresh_token",
                        "accessId": access_id,
                        "grantId": grant_id,
                        "revokedTokens": revoked_tokens,
                    })),
                ),
                Err(error) => {
                    let (status, code) = store_failure(&error);
                    return request
                        .refuse(status, code, "store_unavailable", None)
                        .await;
                }
            };
            // The revocation is committed; a missing audit record is logged.
            if let Some(mut details) = details {
                include_client_id(&mut details, request.registration.client_id.as_deref());
                if append_audit(
                    &request.snapshot,
                    AuditEvent {
                        request_id: &request.request_id,
                        broker_request_id: &request.broker_request_id,
                        source: &request.source,
                        action: APPLICATIONS_TOKEN_REVOKED,
                        principal: principal.as_deref(),
                        decision: Decision::Allow,
                        reason_code: None,
                        details,
                    },
                )
                .await
                .is_err()
                {
                    tracing::error!(
                        event = "application_revocation_audit_append_failed",
                        agentRequestId = request.request_id.as_str(),
                        brokerRequestId = request.broker_request_id.as_str(),
                        applicationId = application_id.as_str(),
                        reasonCode = ReasonCode::AuditUnavailable.as_str(),
                        "an application revocation was committed but its audit record is unavailable"
                    );
                }
            }
            observability::record_decision(Decision::Allow.as_str());
            protocol_json(StatusCode::OK, json!({}))
        }
        .in_current_span()
        .with_current_subscriber(),
    );
    owner
        .await
        .unwrap_or_else(|_| protocol_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn basic(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(value)
            ))
            .unwrap(),
        );
        headers
    }

    #[test]
    fn basic_credentials_are_form_urlencoded_and_strict() {
        assert_eq!(
            basic_credentials(&basic("example-runner:secret%2Bvalue%3A1+2")),
            Some(("example-runner".into(), "secret+value:1 2".into()))
        );
        for refused in ["example-runner", "a=b:secret", "example-runner:a&b"] {
            assert_eq!(basic_credentials(&basic(refused)), None, "{refused}");
        }
        let mut bearer = HeaderMap::new();
        bearer.insert(AUTHORIZATION, HeaderValue::from_static("Bearer token"));
        assert_eq!(basic_credentials(&bearer), None);
        assert_eq!(basic_credentials(&HeaderMap::new()), None);
    }

    #[test]
    fn redirects_append_to_an_existing_query_and_encode_values() {
        assert_eq!(
            application_redirect(
                "https://runner.example.test/callback?tenant=a",
                "https://broker.example.test",
                ("error", "access_denied"),
                Some("a b&c")
            )
            .as_deref(),
            Some(
                "https://runner.example.test/callback?tenant=a&error=access_denied&state=a+b%26c&iss=https%3A%2F%2Fbroker.example.test"
            )
        );
        assert!(parameters(b"a=1&a=2", 64).is_none());
        assert!(parameters(b"a=1&b=2", 4).is_none());
    }

    #[test]
    fn installed_forms_reject_invalid_percent_escapes_and_non_utf8() {
        for body in [
            b"client_id=example%2".as_slice(),
            b"client_id=%xz",
            b"client_id=%FF",
            b"a=\xff",
        ] {
            assert!(!valid_form_encoding(body));
        }
        assert!(valid_form_encoding(
            b"client_id=example-editor&scope=a%2Bb+demo"
        ));
    }

    #[test]
    fn resources_compare_literal_addresses_and_drop_only_the_query() {
        let base = Some("https://broker.example.test/mcp");
        for (request, address) in [
            (
                "https://broker.example.test/mcp",
                "https://broker.example.test/mcp",
            ),
            (
                "HTTPS://BROKER.EXAMPLE.TEST/mcp/example/?outputSchemas=on",
                "HTTPS://BROKER.EXAMPLE.TEST/mcp/example/",
            ),
        ] {
            assert_eq!(application_resource(request, base), Some(address));
        }
        for request in [
            "https://broker.example.test:443/mcp",
            "https://broker.example.test/mcp//",
            "https://broker.example.test/mcp/a/b",
            "https://broker.example.test/mcp/EXAMPLE",
            "https://broker.example.test/mcp/../mcp",
            "https://broker.example.test/mcp#",
            "http://broker.example.test/mcp",
        ] {
            assert_eq!(application_resource(request, base), None, "{request}");
        }
        assert_eq!(
            application_resource(
                "https://broker.example.test/mcp/example",
                Some("https://broker.example.test/removed/../mcp")
            ),
            Some("https://broker.example.test/mcp/example")
        );
    }
}

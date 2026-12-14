//! `POST /v1/access-keys/resolve`: a trusted caller resolves an access key or
//! identity-token fingerprint. The route has its own admission: the caller's credential is
//! checked before any of the body is read, every request runs in a pool of
//! this route's own, and the requests no stored key answers for are counted
//! in rates of this route's own, so it neither spends the sign-in budgets
//! nor takes shared, anonymous-body or per-principal capacity, and it never
//! waits for a membership renewal.
//!
//! No payer (a caller entry, or a peer address that presents no configured
//! caller's credential) holds more of the pool at once than
//! `limits.max_concurrent_access_key_resolutions_per_caller`, so one caller
//! that stalls cannot keep the others out.
//!
//! A lookup for a stored credential, whatever its state, is bounded by the
//! pool alone: no rate ever refuses it. The rate of a caller counts what
//! the Broker cannot tie to a stored credential: an unknown key or fingerprint,
//! a malformed request (including one abandoned while its body was being read),
//! and a lookup that failed. Beyond the rate the answer is 429.
//! The resolving service logs its own decisions.
//! This route writes no audit records, including on refusal or failure.
mod snapshot;

use crate::handlers::auth::valid_request_id;
use crate::handlers::common::{emit_request_limited, envelope_response};
use crate::ingress::guards::{IngressGuards, IngressLimitError, IngressPermit};
use crate::ingress::source::auth_source_key;
use crate::state::{AppState, RuntimeSnapshot};
use agent_access_core::{
    ACCESS_KEY_RESOLUTION_MAX_ANSWER_BYTES, AccessKeyResolution, BrokerResponse, BrokerRuntime,
    IdentityContext, IdentityFailure, IdentityTokenResolution, LimitsConfig, ManagedStoreError,
    OperationContext, ResolutionCaller, ResolutionKind, ResolutionStamp, SourceContext,
    is_access_key, is_identity_token_fingerprint, new_broker_request_id,
};
use agent_access_provider::{ProviderError, REQUEST_ID_HEADER, ReasonCode};
use axum::extract::{ConnectInfo, Request, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use http_body_util::{BodyExt, Limited};
use serde::Deserialize;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

const ACCESS_KEY_RESOLVE: &str = "access_keys.resolve";

pub(crate) const RESOLVE_PATH: &str = "/v1/access-keys/resolve";
pub(crate) const SNAPSHOT_PATH: &str = "/v1/access-keys/resolution-snapshot";

pub(crate) fn is_resolution_path(path: &str) -> bool {
    matches!(path, RESOLVE_PATH | SNAPSHOT_PATH)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Route {
    Point,
    Snapshot,
}

impl Route {
    fn action(self) -> &'static str {
        match self {
            Self::Point => ACCESS_KEY_RESOLVE,
            Self::Snapshot => "access_keys.resolution_snapshot",
        }
    }

    fn authorize(self, caller: &ResolutionCaller) -> Result<(), IdentityFailure> {
        match self {
            Self::Point if caller.has_any_capability() => Ok(()),
            Self::Point => Err(IdentityFailure::CallerAccessKeyResolutionDenied),
            Self::Snapshot => caller.snapshot_types().map(|_| ()),
        }
    }
}

/// The largest request body.
const REQUEST_BODY_CAP: usize = 4 * 1024;
/// The longest a request has from the start of its body, unless
/// `limits.request_body_timeout_ms` is shorter: the whole body must arrive
/// by then.
const REQUEST_DEADLINE: Duration = Duration::from_secs(5);

/// The request body: exactly one credential member in a JSON object. Only an
/// object is one; an array of the same values is not.
enum ResolveRequest {
    AccessKey(String),
    IdentityToken(String),
}

impl ResolveRequest {
    fn kind(&self) -> ResolutionKind {
        match self {
            Self::AccessKey(_) => ResolutionKind::AccessKey,
            Self::IdentityToken(_) => ResolutionKind::IdentityToken,
        }
    }

    fn valid(&self) -> bool {
        match self {
            Self::AccessKey(key) => is_access_key(key),
            Self::IdentityToken(fingerprint) => is_identity_token_fingerprint(fingerprint),
        }
    }
}

#[derive(serde::Serialize)]
#[serde(untagged)]
enum ResolvedCredential {
    AccessKey(AccessKeyResolution),
    IdentityToken(IdentityTokenResolution),
}

impl ResolvedCredential {
    fn is_unknown(&self) -> bool {
        match self {
            Self::AccessKey(answer) => answer.is_unknown(),
            Self::IdentityToken(answer) => matches!(answer, IdentityTokenResolution::Unknown),
        }
    }
}

impl<'de> Deserialize<'de> for ResolveRequest {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Object;

        impl<'de> serde::de::Visitor<'de> for Object {
            type Value = ResolveRequest;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("an object with exactly one of key or identityTokenFingerprint")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                use serde::de::Error;
                let mut selected = None;
                while let Some(member) = map.next_key::<String>()? {
                    if selected.is_some() {
                        return Err(A::Error::custom(
                            "exactly one credential member is required",
                        ));
                    }
                    selected = Some(match member.as_str() {
                        "key" => ResolveRequest::AccessKey(map.next_value::<String>()?),
                        "identityTokenFingerprint" => {
                            ResolveRequest::IdentityToken(map.next_value::<String>()?)
                        }
                        _ => {
                            return Err(A::Error::unknown_field(
                                &member,
                                &["key", "identityTokenFingerprint"],
                            ));
                        }
                    });
                }
                selected.ok_or_else(|| A::Error::custom("a credential member is required"))
            }
        }

        deserializer.deserialize_map(Object)
    }
}

/// Whose rate counts a request that no stored key answers for.
#[derive(Clone)]
enum Payer {
    /// A caller with the capability: its entry's window, at the rate of
    /// `limits.access_key_resolutions_per_caller_per_minute`.
    Resolver(String),
    /// A configured caller that lacks the capability: its entry's window,
    /// at the small number an unauthenticated source has.
    WithoutCapability(String),
    /// No configured caller's credential: the window of the peer address,
    /// which belongs to this route, at
    /// `limits.auth_requests_per_source_per_minute`.
    Unauthenticated(String),
}

/// What one payer is held to: the count of its requests that no stored key
/// answers for, which the request or the lookup it started can make, and
/// its places in the pool.
#[derive(Clone)]
struct Charge {
    guards: Arc<IngressGuards>,
    payer: Payer,
    per_caller: u32,
    unauthenticated: u32,
    /// The most of the pool the payer may hold at once.
    share: u32,
}

impl Charge {
    fn new(state: &AppState, limits: &LimitsConfig, payer: Payer, route: Route) -> Self {
        let (guards, per_caller, share) = match route {
            Route::Point => (
                &state.reloadable.access_key_resolution_ingress,
                limits.access_key_resolutions_per_caller_per_minute,
                limits.max_concurrent_access_key_resolutions_per_caller,
            ),
            Route::Snapshot => (
                &state.reloadable.access_key_snapshot_ingress,
                limits.access_key_snapshots.per_caller_per_minute,
                limits.access_key_snapshots.max_concurrent_per_caller,
            ),
        };
        Self {
            guards: guards.clone(),
            payer,
            per_caller,
            unauthenticated: limits.auth_requests_per_source_per_minute,
            share,
        }
    }

    /// One of the payer's places in the pool; `Err` when it holds its share.
    fn place(&self) -> Result<IngressPermit, IngressLimitError> {
        match &self.payer {
            Payer::Resolver(caller) | Payer::WithoutCapability(caller) => self
                .guards
                .try_access_key_resolution_caller_share(caller, self.share),
            Payer::Unauthenticated(source) => self
                .guards
                .try_access_key_resolution_source_share(source, self.share),
        }
    }

    /// Counts one request; `Err` when the payer's window is spent, and the
    /// request is then answered 429 and not audited. Nothing here is shared
    /// with any other route.
    fn apply(&self) -> Result<(), IngressLimitError> {
        match &self.payer {
            Payer::Resolver(caller) => self
                .guards
                .check_auth_principal_rate(caller, self.per_caller),
            Payer::WithoutCapability(caller) => self
                .guards
                .check_auth_principal_rate(caller, self.unauthenticated),
            Payer::Unauthenticated(source) => self
                .guards
                .check_own_source_rate(source, self.unauthenticated),
        }
    }
}

/// A request's capacity: one of its payer's places and a slot of the pool.
/// Whatever must outlive the request holds a clone.
#[derive(Clone)]
struct Slot {
    _place: IngressPermit,
    _pool: IngressPermit,
}

/// Counts a request that goes away while its body is being read. Nobody is
/// left to answer, and the request is still one that no stored
/// key answers for: without the count, a caller could hold slots with
/// bodies it never sends, leave before the deadline and spend no rate.
struct ChargeIfAbandoned(Option<Charge>);

impl ChargeIfAbandoned {
    /// The body has been read, or has failed or run out of time: what
    /// follows answers the request and counts it where it must be.
    fn body_read(mut self) {
        self.0 = None;
    }
}

impl Drop for ChargeIfAbandoned {
    fn drop(&mut self) {
        if let Some(charge) = self.0.take() {
            // Beyond the rate there is nothing more to refuse.
            let _ = charge.apply();
        }
    }
}

/// One request to the route.
struct Resolution {
    route: Route,
    snapshot: Arc<RuntimeSnapshot>,
    request_id: String,
    broker_request_id: String,
    source: SourceContext,
    /// The configured caller whose credential the request presented. `None`
    /// when it presented none, or one that is no configured caller's.
    caller: Option<String>,
    charge: Charge,
}

impl Resolution {
    fn operation(&self) -> OperationContext {
        OperationContext {
            agent_request_id: self.request_id.clone(),
            broker_request_id: self.broker_request_id.clone(),
            identity: IdentityContext {
                caller_id: self.caller.clone(),
                ..IdentityContext::anonymous()
            },
            service: "broker".to_string(),
            action: self.route.action().into(),
            source: self.source.clone(),
        }
    }

    /// A slot of this route's pool, which every request to the route runs
    /// in and which alone bounds a lookup for a stored key, taken within
    /// the payer's share of that pool. Nothing is awaited to take it.
    fn slot(&self) -> Result<Slot, IngressLimitError> {
        let place = self.charge.place()?;
        let limits = self.snapshot.runtime.limits();
        let pool = self
            .charge
            .guards
            .try_global_concurrency(match self.route {
                Route::Point => limits.max_concurrent_access_key_resolutions,
                Route::Snapshot => limits.access_key_snapshots.max_concurrent,
            })?;
        Ok(Slot {
            _place: place,
            _pool: pool,
        })
    }

    /// A refusal of a request that names no stored key. Count it against
    /// its payer's rate first, then return the reason's status or 429.
    fn refuse(&self, reason: ReasonCode, message: &str) -> Response {
        if self.route == Route::Snapshot {
            // All authenticated exports were charged before reading the body.
            return self.failed(ProviderError::deny(reason, message));
        }
        match self.charge.apply() {
            Ok(()) => self.failed(ProviderError::deny(reason, message)),
            Err(error) => self.limited(error),
        }
    }

    fn caller_failure(&self, failure: IdentityFailure) -> Response {
        crate::router::admission_response_headers(failure_response(
            BrokerRuntime::access_key_resolution_caller_error_response(self.operation(), failure),
        ))
    }

    fn error(&self, reason: ReasonCode, message: &str) -> Response {
        self.failed(ProviderError::error(reason, message))
    }

    fn failed(&self, error: ProviderError) -> Response {
        failure_response(BrokerRuntime::access_key_resolution_error_response(
            self.operation(),
            error,
        ))
    }

    /// The answer to a request the pool or a rate turned away: 429, logged,
    /// and never audited, so that no flood of refusals reaches the audit
    /// trail.
    fn limited(&self, error: IngressLimitError) -> Response {
        let operation = self.operation();
        emit_request_limited(
            &error,
            &operation.agent_request_id,
            &operation.broker_request_id,
            &operation.service,
            &operation.action,
            Some(&operation.source),
            None,
        );
        let response = BrokerRuntime::access_key_resolution_limit_response(
            operation,
            error.into_provider_error(),
        );
        no_store(envelope_response(response).into_response())
    }
}

/// The request ID a caller supplied: `Ok(None)` when it supplied none, and
/// `Err` when what it supplied is not one ID of the accepted form: two
/// headers, bytes that are not text, or a value outside the grammar.
fn supplied_request_id(headers: &HeaderMap) -> Result<Option<String>, ()> {
    let mut values = headers.get_all(REQUEST_ID_HEADER).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    match first.to_str() {
        Ok(value) if values.next().is_none() && valid_request_id(value) => {
            Ok(Some(value.to_string()))
        }
        _ => Err(()),
    }
}

fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// The answer to any method but POST on the route's path: the same bare 405
/// for every such request.
pub(crate) fn method_not_allowed() -> Response {
    no_store(
        (
            StatusCode::METHOD_NOT_ALLOWED,
            [(axum::http::header::ALLOW, HeaderValue::from_static("POST"))],
        )
            .into_response(),
    )
}

fn answer(body: impl Into<axum::body::Bytes>) -> Response {
    no_store(
        (
            StatusCode::OK,
            [(CONTENT_TYPE, HeaderValue::from_static("application/json"))],
            body.into(),
        )
            .into_response(),
    )
}

/// Negotiation is a singleton end-to-end header. A hop or trailer cannot
/// nominate it, even if no value survived to this request.
fn ordered_request(headers: &HeaderMap) -> Result<bool, ()> {
    for header in ["connection", "trailer"] {
        for value in headers.get_all(header) {
            if value
                .to_str()
                .map_err(|_| ())?
                .split(',')
                .any(|name| name.trim().eq_ignore_ascii_case("resolution-ordering"))
            {
                return Err(());
            }
        }
    }
    let mut values = headers.get_all("resolution-ordering").iter();
    match (values.next(), values.next()) {
        (None, None) => Ok(false),
        (Some(value), None) if value.as_bytes() == b"1" => Ok(true),
        _ => Err(()),
    }
}

fn reauthenticate(
    current: &RuntimeSnapshot,
    headers: &HeaderMap,
    admitted_caller: &str,
) -> Result<ResolutionCaller, IdentityFailure> {
    let caller = current.runtime.authenticate_resolution_caller(headers)?;
    if caller.name() != admitted_caller {
        // The same secret was reassigned while this caller occupied its share.
        return Err(IdentityFailure::CallerAuthenticationInvalid);
    }
    if current
        .runtime
        .access_key_resolution_forbidden_header(headers)
        .is_some()
    {
        return Err(IdentityFailure::AssertionInvalid);
    }
    Ok(caller)
}

fn ordered_answer(body: Vec<u8>, stamp: Option<ResolutionStamp>) -> Response {
    let mut response = answer(body);
    if let Some(stamp) = stamp {
        response.headers_mut().insert(
            "resolution-stream",
            HeaderValue::from_str(&stamp.stream_id).expect("validated stream identifier"),
        );
        response
            .headers_mut()
            .insert("resolution-generation", stamp.generation.into());
    }
    response
}

/// Keep ordinary failure telemetry without coupling a lookup to the audit store.
fn failure_response(response: BrokerResponse<serde_json::Value>) -> Response {
    macro_rules! log_failure {
        ($level:expr) => {
            tracing::event!(
                $level,
                event = "access_key_resolution_failed",
                agentRequestId = response.envelope.agent_request_id.as_str(),
                brokerRequestId = response.envelope.broker_request_id.as_str(),
                action = response.envelope.action.as_str(),
                reasonCode = response
                    .envelope
                    .reason_code
                    .as_ref()
                    .map(agent_access_provider::ReasonCodeId::as_str),
                "http.statusCode" = response.status,
            );
        };
    }
    if response.envelope.decision == agent_access_provider::Decision::Error {
        log_failure!(tracing::Level::ERROR);
    } else {
        log_failure!(tracing::Level::INFO);
    }
    no_store(envelope_response(response).into_response())
}

pub(crate) async fn resolve(
    State(state): State<AppState>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    request: Request,
) -> Response {
    let (parts, body) = request.into_parts();
    let route = if parts.uri.path() == SNAPSHOT_PATH {
        Route::Snapshot
    } else {
        Route::Point
    };
    let headers = parts.headers;
    let snapshot = state.reloadable.current();
    let limits = snapshot.runtime.limits().clone();
    // The caller's credential, before any of the body is read.
    let caller = match snapshot.runtime.authenticate_resolution_caller(&headers) {
        Ok(caller) if route.authorize(&caller).is_ok() => caller,
        result => {
            let (failure, caller_name) = match result {
                Ok(caller) => (
                    route
                        .authorize(&caller)
                        .expect_err("caller has no resolution capability"),
                    Some(caller.name().to_owned()),
                ),
                Err(failure) => (failure, None),
            };
            // A refused caller is refused by this route, within this route's
            // capacity: it takes nothing from the shared pool and spends none
            // of its source's sign-in budget. It is counted in a window of
            // this route at the small number an unauthenticated source has:
            // a caller that lacks only the capability as that caller, and
            // any other request as its peer address. Beyond that number
            // nothing is audited.
            crate::observability::record_execution_context_failure(failure.reason_code().as_str());
            let (request_id, source) =
                crate::router::admission_failure_correlation(&headers, Some(remote));
            let payer = caller_name.as_ref().map_or_else(
                || Payer::Unauthenticated(auth_source_key(&source)),
                |name| Payer::WithoutCapability(name.clone()),
            );
            let refused = Resolution {
                route,
                charge: Charge::new(&state, &limits, payer, route),
                snapshot,
                request_id,
                broker_request_id: new_broker_request_id(),
                source,
                caller: caller_name,
            };
            let _permit = match refused.slot() {
                Ok(permit) => permit,
                Err(error) => return refused.limited(error),
            };
            if let Err(error) = refused.charge.apply() {
                return refused.limited(error);
            }
            return crate::router::admission_response_headers(failure_response(
                BrokerRuntime::access_key_resolution_caller_error_response(
                    refused.operation(),
                    failure,
                ),
            ));
        }
    };
    crate::observability::record_operation(route.action());
    let broker_request_id = new_broker_request_id();
    crate::observability::record_broker_request_id(&broker_request_id);
    // A request need carry no ID. One that carries an invalid one is
    // refused below, inside the route's admission, under a generated ID.
    let supplied = supplied_request_id(&headers);
    let request_id = match &supplied {
        Ok(Some(supplied)) => supplied.clone(),
        Ok(None) | Err(()) => new_broker_request_id(),
    };
    crate::observability::record_agent_request_id(&request_id);
    let mut source = snapshot.source_resolver.source_context(remote, &headers);
    source.agent_request_id_generated = Some(!matches!(supplied, Ok(Some(_))));
    let payer = Payer::Resolver(caller.name().to_string());
    let mut resolution = Resolution {
        route,
        charge: Charge::new(&state, &limits, payer, route),
        source,
        snapshot,
        request_id,
        broker_request_id,
        caller: Some(caller.name().to_string()),
    };
    // The route's pool, before anything is awaited: every answer below
    // is given within it.
    let permit = match resolution.slot() {
        Ok(permit) => permit,
        Err(error) => return resolution.limited(error),
    };
    if route == Route::Snapshot
        && let Err(error) = resolution.charge.apply()
    {
        return resolution.limited(error);
    }
    let ordered = match ordered_request(&headers) {
        Ok(ordered) if !ordered || route == Route::Point => ordered,
        _ => {
            return resolution.refuse(
                ReasonCode::InputInvalid,
                "invalid Resolution-Ordering header",
            );
        }
    };
    if supplied.is_err() {
        return resolution.refuse(ReasonCode::RequestIdInvalid, "request id is invalid");
    }
    // The caller speaks for itself only: no header under which this
    // configuration accepts or asserts an identity belongs on the request.
    if let Some(header) = resolution
        .snapshot
        .runtime
        .access_key_resolution_forbidden_header(&headers)
    {
        return resolution.refuse(
            ReasonCode::InputInvalid,
            &format!("the {header} header is not accepted on access key resolution"),
        );
    }
    // The request's body must arrive by its deadline.
    let deadline = tokio::time::Instant::now()
        + REQUEST_DEADLINE.min(Duration::from_millis(limits.request_body_timeout_ms.max(1)));
    // A request that goes away during the read is counted as it goes.
    let abandoned = ChargeIfAbandoned((route == Route::Point).then(|| resolution.charge.clone()));
    let body_cap = if route == Route::Snapshot {
        snapshot::REQUEST_BODY_CAP
    } else {
        REQUEST_BODY_CAP
    };
    let read = tokio::time::timeout_at(deadline, Limited::new(body, body_cap).collect()).await;
    abandoned.body_read();
    let body = match read {
        Ok(Ok(body))
            if body.trailers().is_some_and(|trailers| {
                trailers.contains_key("resolution-ordering")
                    || ((ordered || route == Route::Snapshot)
                        && (trailers.contains_key(agent_access_core::CALLER_AUTHORIZATION_HEADER)
                            || resolution
                                .snapshot
                                .runtime
                                .access_key_resolution_forbidden_header(trailers)
                                .is_some()))
            }) =>
        {
            return resolution.refuse(
                ReasonCode::InputInvalid,
                "a protected header is forbidden in trailers",
            );
        }
        Ok(Ok(body)) => body.to_bytes(),
        Ok(Err(_)) => {
            return resolution.refuse(
                ReasonCode::BodyMalformed,
                &format!("request body is unreadable or larger than {body_cap} bytes"),
            );
        }
        Err(_) => {
            return resolution.refuse(
                ReasonCode::BodyMalformed,
                "request body receive deadline exceeded",
            );
        }
    };
    if route == Route::Snapshot {
        return snapshot::export(&state, &resolution, caller, headers, &body, permit).await;
    }
    let credential = match serde_json::from_slice::<ResolveRequest>(&body) {
        Ok(request) => request,
        Err(_) => {
            return resolution.refuse(
                ReasonCode::BodyMalformed,
                "request body must be a JSON object with exactly one of key or identityTokenFingerprint",
            );
        }
    };
    if ordered && credential.kind() != ResolutionKind::AccessKey {
        return resolution.refuse(
            ReasonCode::InputInvalid,
            "Resolution-Ordering requires a raw access-key lookup",
        );
    }
    if let Err(failure) = caller.authorize(credential.kind()) {
        crate::observability::record_execution_context_failure(failure.reason_code().as_str());
        resolution.charge.payer = Payer::WithoutCapability(caller.name().to_string());
        if let Err(error) = resolution.charge.apply() {
            return resolution.limited(error);
        }
        return crate::router::admission_response_headers(failure_response(
            BrokerRuntime::access_key_resolution_caller_error_response(
                resolution.operation(),
                failure,
            ),
        ));
    }
    if !credential.valid() {
        return resolution.refuse(ReasonCode::InputInvalid, "credential value is malformed");
    }
    let runtime = resolution.snapshot.runtime.clone();
    // The lookup owner can outlive a cancelled request,
    // so it holds the route's capacity itself until it returns.
    let lookup_permit = permit.clone();
    let charge = resolution.charge.clone();
    #[cfg(test)]
    let barrier = state
        .reloadable
        .access_key_resolution_store_barrier
        .lock()
        .unwrap()
        .clone();
    let reloadable = state.reloadable.clone();
    let looked_up = resolution
        .snapshot
        .managed_store_call(move |_| async move {
            #[cfg(test)]
            if let Some(barrier) = &barrier {
                barrier.wait_async().await;
            }
            // Access keys use their keyed hash; identity tokens arrive as
            // fingerprints. An indexed read locates either credential,
            // and resolution does not write any identity-token state.
            let observed = match credential {
                ResolveRequest::AccessKey(token) if ordered => {
                    reloadable
                        .with_current_caller_security(move |current| async move {
                            reauthenticate(&current, &headers, caller.name())?
                                .authorize(ResolutionKind::AccessKey)?;
                            Ok(current
                                .runtime
                                .resolve_access_key_ordered(&token)
                                .await
                                .map(|(stamp, answer)| {
                                    (ResolvedCredential::AccessKey(answer), Some(stamp))
                                }))
                        })
                        .await
                }
                ResolveRequest::AccessKey(token) => Ok(runtime
                    .resolve_access_key(&token)
                    .await
                    .map(|answer| (ResolvedCredential::AccessKey(answer), None))),
                ResolveRequest::IdentityToken(fingerprint) => Ok(runtime
                    .resolve_identity_token_fingerprint(&fingerprint)
                    .await
                    .map(|answer| (ResolvedCredential::IdentityToken(answer), None))),
            };
            // A key no store holds, and a lookup that failed, is a request
            // no stored key answers for. The lookup counts it itself,
            // inside the pool, so that the count does not depend on the
            // request still being there. A stored key is never counted.
            let charged = match &observed {
                Ok(Ok((answer, _))) if answer.is_unknown() => charge.apply(),
                Err(_) | Ok(Err(_)) => charge.apply(),
                Ok(_) => Ok(()),
            };
            drop(lookup_permit);
            #[cfg(test)]
            if let Some(barrier) = &barrier {
                barrier.completed.notify_one();
            }
            Ok((observed, charged))
        })
        .await;
    let (resolved, charged) = match looked_up {
        Ok(outcome) => outcome,
        // The lookup did not run, so it counted nothing.
        Err(error) => (Ok(Err(error)), resolution.charge.apply()),
    };
    if let Err(error) = charged {
        return resolution.limited(error);
    }
    let resolved = match resolved {
        Ok(resolved) => resolved,
        Err(failure) => return resolution.caller_failure(failure),
    };
    let (resolved, stamp) = match resolved {
        Ok(resolved) => resolved,
        Err(
            ManagedStoreError::EncryptionKeyMissing(_) | ManagedStoreError::EncryptionKeyInvalid(_),
        ) => {
            return resolution.error(
                ReasonCode::EncryptionKeyMissing,
                "broker token hash key is unavailable",
            );
        }
        Err(error) => {
            tracing::error!(
                event = "access_key_resolution_store_failed",
                agentRequestId = resolution.request_id.as_str(),
                brokerRequestId = resolution.broker_request_id.as_str(),
                error = %error,
                "access key resolution store lookup failed"
            );
            return resolution.error(
                ReasonCode::ManagedStoreUnavailable,
                "managed store is unavailable",
            );
        }
    };
    let answer_cap = ACCESS_KEY_RESOLUTION_MAX_ANSWER_BYTES;
    #[cfg(test)]
    let answer_cap = state
        .reloadable
        .access_key_resolution_answer_cap
        .lock()
        .unwrap()
        .unwrap_or(answer_cap);
    match crate::bounded_json::serialize(&resolved, answer_cap) {
        Ok(body) => ordered_answer(body, stamp),
        // No part of an answer that does not fit is given. The largest
        // supported active or inactive answer fits within this bound.
        Err(_) => resolution.error(
            ReasonCode::BrokerAccessKeyAnswerTooLarge,
            "the resolution answer exceeds its size limit",
        ),
    }
}

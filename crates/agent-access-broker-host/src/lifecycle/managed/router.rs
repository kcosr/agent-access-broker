//! Route each new request, including requests on a pre-existing connection.
//! Only the service shell and a TLS identity belong to the connection.

use std::{
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use agent_access_core::postgresql::ownership::{Permit, Transfer};
use anyhow::Result;
use axum::{
    Json, Router,
    body::{Body, Bytes, HttpBody},
    extract::{ConnectInfo, Request},
    http::{HeaderValue, Method, StatusCode, Version, header},
    response::{IntoResponse, Response},
};
use futures_util::future::BoxFuture;
use hyper::body::{Frame, SizeHint};
use serde_json::json;
use tower::ServiceExt;

use super::{Servers, Service, ShutdownCoordinator};
use crate::ingress::body::{DiscoveryDelivery, ManagedDelivery};
use crate::owner_drain::OwnerLease;

#[cfg(test)]
mod tests;

impl Service {
    pub(super) fn listen(
        self: &Arc<Self>,
        servers: &mut Servers,
        shutdown: &ShutdownCoordinator,
        listener: tokio::net::TcpListener,
        gateway: bool,
    ) -> Result<()> {
        let tls = self.tls(gateway).map(|initial| {
            let site = self.clone();
            Arc::new(move || site.tls(gateway).unwrap_or_else(|| initial.clone()))
                as crate::http_server::TlsConfigProvider
        });
        let name = if gateway { "gateway" } else { "public" };
        tracing::info!(event = "broker_listening", nodeId = %self.staged.load().node_id, listener = name,
            address = %listener.local_addr()?, scheme = if tls.is_some() { "https" } else { "http" });
        servers.serve(listener, self.router(gateway), shutdown.clone(), tls, name);
        Ok(())
    }

    fn tls(&self, gateway: bool) -> Option<Arc<rustls::ServerConfig>> {
        let identities = match self.active.load_full() {
            Some(owner) => owner.state.current().listener_tls.clone(),
            None => self.staged.load().listener_tls.clone(),
        };
        if gateway {
            identities.gateway
        } else {
            identities.public
        }
    }

    pub(super) fn router(self: &Arc<Self>, gateway: bool) -> Router {
        let site = self.clone();
        let router = Router::new().fallback(move |request: Request| {
            let site = site.clone();
            async move { site.request(request, gateway).await }
        });
        if gateway {
            router
        } else {
            router.layer(axum::middleware::from_fn(
                crate::handlers::applications::protocol_error_contract,
            ))
        }
    }

    async fn request(&self, mut request: Request, gateway: bool) -> Response {
        let monitor = !gateway && matches!(*request.method(), Method::GET | Method::HEAD);
        if monitor && request.uri().path() == "/v1/healthz" {
            return Json(json!({"status": "ok"})).into_response();
        }
        let readiness = monitor && request.uri().path() == "/v1/readyz";
        let format = if readiness {
            FailureFormat::Readiness
        } else if gateway {
            FailureFormat::Gateway
        } else if request.uri().path() == "/mcp" || request.uri().path().starts_with("/mcp/") {
            FailureFormat::Mcp
        } else {
            FailureFormat::Json
        };
        if readiness
            && request.method() == Method::GET
            && let Some(route) = &self.route
            && let Some(peer) = request.extensions().get::<ConnectInfo<SocketAddr>>()
            && let Some(config) = &self.staged.load().config.deployment.route_check
            && config.accepts(peer.0.ip(), request.headers())
        {
            route.confirmed();
        }
        request.headers_mut().remove("x-broker-route-check");

        let Some(active) = self.active.load_full() else {
            return format.refused(&request);
        };
        let Some(request_lease) = active.requests.try_register() else {
            return format.refused(&request);
        };
        let Ok(permit) = active.term.admit() else {
            return format.refused(&request);
        };
        if readiness {
            // A probe neither initiates nor waits for a full integrity scan.
            return if permit.scope(active.ready()).await
                && permit.can_dispatch()
                && self
                    .active
                    .load_full()
                    .is_some_and(|now| Arc::ptr_eq(&now, &active))
            {
                Json(json!({"status": "ready"})).into_response()
            } else {
                format.refused(&request)
            };
        }
        let app = if gateway {
            let Some(router) = active.gateway.as_ref() else {
                return format.refused(&request);
            };
            router
        } else {
            &active.public
        };
        // The HTTP response is independent of any outbound provider effect.
        // Retain the exact term and cancellation handle even if the handler
        // itself is still awaiting the result when a suspension occurs.
        let Ok(transfer) = permit.start_transfer() else {
            return format.refused(&request);
        };
        if monitor {
            request.extensions_mut().insert(ManagedDelivery);
        }
        let mut response = permit
            .scope(app.clone().oneshot(request))
            .await
            .unwrap_or_else(|never| match never {});
        let completed = completed_invocation(&mut response);
        let transfer = match response.extensions_mut().remove::<Transfer>() {
            Some(upstream) if upstream.belongs_to(&permit) => upstream,
            Some(_) => {
                permit.sync_scope(|| drop(response));
                return format.unavailable(Dispatch::Interrupted);
            }
            None => transfer,
        };
        if !completed && !transfer.can_continue() {
            permit.sync_scope(|| drop(response));
            return format.unavailable(Dispatch::Interrupted);
        }
        let discovery = response.extensions_mut().remove::<DiscoveryDelivery>();
        response.map(|body| {
            ServingBody::new(body, permit, transfer, request_lease, completed).into_body(discovery)
        })
    }
}

struct ActiveResponse {
    permit: Permit,
    transfer: Transfer,
    cancelled: Option<BoxFuture<'static, ()>>,
    _request: OwnerLease,
    completed: bool,
}

struct ServingBody {
    body: Body,
    owner: Option<ActiveResponse>,
}

impl ServingBody {
    fn new(
        body: Body,
        permit: Permit,
        transfer: Transfer,
        request: OwnerLease,
        completed: bool,
    ) -> Self {
        let listener = transfer.clone();
        Self {
            body,
            owner: Some(ActiveResponse {
                permit,
                transfer,
                cancelled: Some(Box::pin(async move { listener.cancelled().await })),
                _request: request,
                completed,
            }),
        }
    }

    fn into_body(mut self, discovery: Option<DiscoveryDelivery>) -> Body {
        let Some(discovery) = discovery else {
            return Body::new(self);
        };
        // The watcher must release the whole ServingBody even if HTTP never
        // polls. It observes the same transfer cancellation during drain.
        let cancelled = self.owner.as_mut().and_then(|owner| owner.cancelled.take());
        discovery.watch(Body::new(self), cancelled)
    }

    fn finish(&mut self) {
        if let Some(owner) = self.owner.take() {
            // A terminal audit initiated on drop must inherit this admission.
            owner
                .permit
                .sync_scope(|| drop(std::mem::take(&mut self.body)));
        }
    }
}

impl Drop for ServingBody {
    fn drop(&mut self) {
        self.finish();
    }
}

impl HttpBody for ServingBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        let Some(owner) = this.owner.as_mut() else {
            return Poll::Ready(None);
        };
        if owner.completed
            || (owner
                .cancelled
                .as_mut()
                .is_none_or(|cancelled| cancelled.as_mut().poll(cx).is_pending())
                && owner.transfer.can_continue())
        {
            let frame = owner
                .permit
                .sync_scope(|| Pin::new(&mut this.body).poll_frame(cx));
            if owner.transfer.can_continue()
                || (owner.completed && frame.is_ready() && this.body.is_end_stream())
            {
                if matches!(frame, Poll::Ready(None | Some(Err(_)))) {
                    this.finish();
                }
                return frame;
            }
        }
        this.finish();
        Poll::Ready(Some(Err(axum::Error::new(std::io::Error::new(
            std::io::ErrorKind::Interrupted,
            "managed response interrupted",
        )))))
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

fn completed_invocation(response: &mut Response) -> bool {
    response
        .extensions_mut()
        .remove::<crate::handlers::data::CompletedInvocation>()
        .is_some()
        && response.extensions().get::<Transfer>().is_none()
        && !response.headers().contains_key("set-cookie")
        && !response.headers().contains_key("location")
}

#[derive(Clone, Copy)]
enum FailureFormat {
    Readiness,
    Gateway,
    Mcp,
    Json,
}

#[derive(Clone, Copy)]
enum Dispatch {
    // This Broker has not handed this attempt to a handler. No statement
    // about an earlier attempt, a proxy retry or a different owner is implied.
    BeforeRouting,
    Interrupted,
}

impl FailureFormat {
    fn refused(self, request: &Request) -> Response {
        let mut response = self.unavailable(Dispatch::BeforeRouting);
        // The gate never waits for an upload. Hyper can close HTTP/1 if the
        // rest of its body hasn't arrived yet. Give clients the same explicit
        // reconnect signal regardless of how the upload was packetized.
        if matches!(request.version(), Version::HTTP_10 | Version::HTTP_11)
            && !request.body().is_end_stream()
        {
            // On a 1.0 keep-alive request Hyper rewrites close to keep-alive
            // if it has to downgrade a default 1.1 response itself.
            *response.version_mut() = request.version();
            response
                .headers_mut()
                .insert(header::CONNECTION, HeaderValue::from_static("close"));
        }
        response
    }

    fn unavailable(self, dispatch: Dispatch) -> Response {
        let status = StatusCode::SERVICE_UNAVAILABLE;
        let (execution, retry_safe, message) = match dispatch {
            Dispatch::BeforeRouting => {
                ("not_dispatched", true, "Broker is not accepting new work.")
            }
            Dispatch::Interrupted => (
                "unknown",
                false,
                "Broker operation interrupted. Check the outcome before retrying.",
            ),
        };
        let response = match self {
            Self::Readiness => (
                status,
                Json(json!({
                    "status": "not_ready", "reason": "active runtime is not ready"
                })),
            )
                .into_response(),
            Self::Gateway => {
                (status, format!("{message} (executionState={execution})\n")).into_response()
            }
            Self::Mcp => (
                status,
                Json(json!({
                    "error": message, "executionState": execution, "retrySafe": retry_safe,
                })),
            )
                .into_response(),
            Self::Json => (
                status,
                Json(json!({
                    "decision": "error", "reasonCode": "managed_store_unavailable",
                    "error": {"message": message},
                    "result": {"executionState": execution, "retrySafe": retry_safe}
                })),
            )
                .into_response(),
        };
        let mut response = ([("cache-control", "no-store")], response).into_response();
        if retry_safe && !matches!(self, Self::Readiness) {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
        }
        response
    }
}

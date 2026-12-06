//! OAuth discovery for the HTTP MCP address and its service views.
use super::{original_uri, query_options, view_for_path};
use crate::{
    handlers::applications::sign_in_metadata,
    state::{AppState, RuntimeSnapshot},
};
use agent_access_core::{BrokerConfig, agent_token_mcp_url, mcp::McpView};
use axum::{
    Json,
    body::Body,
    extract::{OriginalUri, State},
    http::{
        HeaderValue, Request, StatusCode, Uri,
        header::{CACHE_CONTROL, WWW_AUTHENTICATE},
    },
    response::{IntoResponse, Response},
};
use serde_json::json;

pub(crate) const RESOURCE_PATH: &str = "/.well-known/oauth-protected-resource/mcp";
pub(crate) const SERVICE_RESOURCE_PATH: &str =
    "/.well-known/oauth-protected-resource/mcp/{service}";

struct Discovery<'a> {
    mcp_url: String,
    issuer: &'a str,
}

fn available(config: &BrokerConfig) -> Option<Discovery<'_>> {
    let metadata = sign_in_metadata(config)?;
    if !metadata.installed {
        return None;
    }
    Some(Discovery {
        mcp_url: agent_token_mcp_url(config)?,
        issuer: metadata.issuer,
    })
}

fn view_url(mut base: String, view: &McpView, query: Option<&str>) -> String {
    if let Some(service) = view.service() {
        base.push('/');
        base.push_str(service);
    }
    if let Some(query) = query {
        base.push('?');
        base.push_str(query);
    }
    base
}

/// The raw request target, saved before ingress can return a 401 or dispatch
/// to the protocol handler. Authority comes from the active configuration.
pub(crate) struct ChallengeTarget {
    uri: Uri,
    original_query: bool,
}

impl ChallengeTarget {
    pub(crate) fn from_request(request: &Request<Body>) -> Option<Self> {
        let uri = original_uri(request);
        (uri.path() == request.uri().path()).then(|| Self {
            uri: uri.clone(),
            original_query: uri.query() == request.uri().query(),
        })
    }

    pub(crate) fn set_header(self, snapshot: &RuntimeSnapshot, response: &mut Response) {
        if response.status() != StatusCode::UNAUTHORIZED {
            return;
        }
        let Some(discovery) = available(snapshot.runtime.config()) else {
            return;
        };
        let Some(view) = view_for_path(self.uri.path(), "/mcp") else {
            return;
        };
        let Some(origin) = discovery.mcp_url.strip_suffix("/mcp") else {
            return;
        };
        let query = self
            .uri
            .query()
            .filter(|query| self.original_query && query_options(Some(query)).is_ok());
        let url = view_url(format!("{origin}{RESOURCE_PATH}"), &view, query);
        if let Ok(challenge) = HeaderValue::from_str(&format!(
            "Bearer realm=\"agent-access-broker\", resource_metadata=\"{url}\""
        )) {
            response.headers_mut().insert(WWW_AUTHENTICATE, challenge);
        }
    }
}

pub(crate) async fn metadata(
    State(state): State<AppState>,
    OriginalUri(uri): OriginalUri,
) -> Response {
    let snapshot = state.reloadable.current();
    let Some(discovery) = available(snapshot.runtime.config()) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(view) = view_for_path(uri.path(), RESOURCE_PATH) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if query_options(uri.query()).is_err() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    (
        [(CACHE_CONTROL, "max-age=300")],
        Json(json!({
            "resource": view_url(discovery.mcp_url, &view, uri.query()),
            "authorization_servers": [discovery.issuer],
            "bearer_methods_supported": ["header"],
            "scopes_supported": ["broker"],
        })),
    )
        .into_response()
}

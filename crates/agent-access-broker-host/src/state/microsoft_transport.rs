//! Every token exchange, metadata refresh, Graph page and retry goes through
//! this boundary. None holds a PostgreSQL connection during network I/O.
use super::{
    ManagedStore, MicrosoftOidcTransport, MicrosoftOidcTransportError, TokenEndpointResponse,
};
use axum::http::{Method, header};
use openidconnect::{AsyncHttpClient, HttpRequest, HttpResponse};
use std::{future::Future, pin::Pin, sync::Arc};

#[derive(Clone)]
pub(super) enum Authority {
    Serving(ManagedStore),
    /// Startup can fetch public provider metadata before it admits requests.
    Discovery,
    #[cfg(test)]
    AdapterOnly,
}

impl Authority {
    async fn send<T, F: Future<Output = T>>(
        &self,
        request: HttpRequest,
        send: impl FnOnce(HttpRequest) -> F,
    ) -> Result<T, MicrosoftOidcTransportError> {
        let store = match self {
            Self::Serving(store) => store,
            Self::Discovery => {
                if request.method() != Method::GET
                    || !request.body().is_empty()
                    || [
                        header::AUTHORIZATION,
                        header::PROXY_AUTHORIZATION,
                        header::COOKIE,
                    ]
                    .iter()
                    .any(|key| request.headers().contains_key(key))
                {
                    return Err(MicrosoftOidcTransportError);
                }
                return Ok(send(request).await);
            }
            #[cfg(test)]
            Self::AdapterOnly => return Ok(send(request).await),
        };
        let transfer = store
            .start_transfer()
            .await
            .map_err(|_| MicrosoftOidcTransportError)?;
        // The transport reads the bounded response body inside the future.
        // A stopped transfer may neither deliver bytes nor start another call.
        tokio::select! {
            biased;
            () = transfer.cancelled() => Err(MicrosoftOidcTransportError),
            result = async {
                if !transfer.can_dispatch() {
                    return Err(MicrosoftOidcTransportError);
                }
                let response = send(request).await;
                transfer.can_continue().then_some(response).ok_or(MicrosoftOidcTransportError)
            } => result,
        }
    }
}

#[derive(Clone)]
pub(crate) struct DynamicMicrosoftOidcTransport {
    pub(super) backend: Arc<dyn MicrosoftOidcTransport>,
    pub(super) authority: Authority,
}

impl DynamicMicrosoftOidcTransport {
    pub(crate) async fn graph_request(&self, request: HttpRequest) -> TokenEndpointResponse {
        self.authority
            .send(request, |request| self.backend.graph_request(request))
            .await
            .unwrap_or_else(|_| TokenEndpointResponse::no_response())
    }

    pub(crate) async fn token_request(&self, request: HttpRequest) -> TokenEndpointResponse {
        self.authority
            .send(request, |request| self.backend.token_request(request))
            .await
            .unwrap_or_else(|_| TokenEndpointResponse::no_response())
    }
}

impl<'a> AsyncHttpClient<'a> for DynamicMicrosoftOidcTransport {
    type Error = MicrosoftOidcTransportError;
    type Future = Pin<Box<dyn Future<Output = Result<HttpResponse, Self::Error>> + Send + 'a>>;

    fn call(&'a self, request: HttpRequest) -> Self::Future {
        Box::pin(async move {
            self.authority
                .send(request, |request| self.backend.call(request))
                .await?
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_access_core::postgresql::test_support::ManagedFixture;
    use axum::http::Request;

    #[tokio::test]
    async fn metadata_preflight_cannot_forward_credentials() {
        let allowed = Request::get("https://example.test/discovery")
            .body(Vec::new())
            .unwrap();
        Authority::Discovery
            .send(allowed, |_| async {})
            .await
            .unwrap();
        for request in [
            Request::get("https://example.test/graph").header(header::AUTHORIZATION, "Bearer test"),
            Request::post("https://example.test/token"),
            Request::get("https://example.test/").header(header::COOKIE, "test"),
        ] {
            assert!(
                Authority::Discovery
                    .send(request.body(Vec::new()).unwrap(), |_| async {
                        panic!("private request reached metadata preflight")
                    })
                    .await
                    .is_err()
            );
        }
    }

    #[tokio::test]
    async fn new_graph_steps_recheck_database_authority_and_hold_the_admission_during_io() {
        let store = ManagedFixture::new().await.store();
        let guarded = Authority::Serving(store.clone());
        let page = || {
            Request::get("https://example.test/graph")
                .body(Vec::new())
                .unwrap()
        };
        guarded
            .send(page(), |_| async {
                assert!(store.term().outstanding() > 0);
                tokio::task::yield_now().await;
                assert!(store.term().outstanding() > 0);
            })
            .await
            .unwrap();
        assert_eq!(store.term().outstanding(), 0);
        store.pg_client().await.batch_execute(
            "UPDATE main.broker_ownership SET lease_until=clock_timestamp()-interval '1 second'"
        ).await.unwrap();
        assert!(store.term().serving());
        assert!(
            guarded
                .send(page(), |_| async {
                    panic!("a later Graph page escaped after expiry")
                })
                .await
                .is_err()
        );
        assert_eq!(store.term().outstanding(), 0);
    }
}

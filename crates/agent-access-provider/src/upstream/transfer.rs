//! The host authorizes each send separately. Holding the same transfer through
//! the request body, response headers and response body keeps streaming work
//! visible to drain, including when reqwest moves a body to its connection task.
use super::{UpstreamCall, UpstreamClient, UpstreamError};
use bytes::Bytes;
use futures_util::{
    FutureExt,
    future::{BoxFuture, Shared},
};
use http_body::{Body, Frame, SizeHint};
use reqwest::{Client, Request, Response, ResponseBuilderExt};
use std::{
    pin::Pin,
    task::{Context, Poll},
};

#[derive(Clone)]
struct Interruption {
    transfer: std::sync::Arc<dyn crate::host::OutboundTransfer>,
    wake: Shared<BoxFuture<'static, ()>>,
}

pub(super) type Outcome = Result<reqwest::Result<Response>, UpstreamError>;

pub(super) struct Dispatch(Option<Interruption>);

impl UpstreamClient {
    pub(super) async fn authorize_dispatch(
        &self,
        call: UpstreamCall<'_>,
    ) -> Result<Dispatch, UpstreamError> {
        let interrupted = if let Some(authority) = &self.authority {
            let refused = |error| UpstreamError::Authorization(Box::new(error));
            let mut versions = call
                .authorizations
                .iter()
                .filter_map(|a| a.delegated_version.as_deref());
            let presented = versions.next();
            if versions.any(|version| Some(version) != presented) {
                return Err(UpstreamError::NotSent {
                    timed_out: false,
                    detail: "inconsistent delegated access versions".into(),
                });
            }
            let transfer = authority.start(presented).await.map_err(refused)?;
            transfer.check_dispatch().map_err(refused)?;
            let during_io = transfer.clone();
            let wake = async move { during_io.interrupted().await }
                .boxed()
                .shared();
            Some(Interruption { transfer, wake })
        } else {
            None
        };
        self.debit_request_budget(call)?;
        Ok(Dispatch(interrupted))
    }
}

impl Dispatch {
    pub(super) async fn send(self, client: &Client, mut request: Request) -> Outcome {
        let Some(interrupted) = self.0 else {
            return Ok(client.execute(request).await);
        };
        if let Some(body) = request.body_mut().take() {
            *request.body_mut() = Some(guard(body, interrupted.clone()));
        }
        // A completed response can give a known outcome. Once execution has
        // begun, a lost transfer must never be classified as "not sent".
        let response = tokio::select! {
            biased;
            result = client.execute(request) => result,
            () = interrupted.wake.clone() => return Err(UpstreamError::Transport(
                "outbound transfer interrupted".to_owned(),
            )),
        };
        Ok(response.map(|response| {
            // Conversion through http::Response preserves headers, protocol,
            // extensions and frames. Reqwest stores the URL separately.
            let mut url = http::Response::builder().url(response.url().clone());
            let mut response = http::Response::<reqwest::Body>::from(response);
            if let Some(extensions) = url.extensions_mut() {
                response.extensions_mut().extend(std::mem::take(extensions));
            }
            response.map(|body| guard(body, interrupted)).into()
        }))
    }
}

fn guard(body: reqwest::Body, interrupted: Interruption) -> reqwest::Body {
    reqwest::Body::wrap(GuardedBody {
        body: Some(body),
        interrupted,
    })
}

struct GuardedBody {
    body: Option<reqwest::Body>,
    interrupted: Interruption,
}

impl Body for GuardedBody {
    type Data = Bytes;
    type Error = Box<dyn std::error::Error + Send + Sync>;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        if self.body.is_none() {
            return Poll::Ready(None);
        }
        if !self.interrupted.transfer.can_continue()
            || Pin::new(&mut self.interrupted.wake).poll(cx).is_ready()
        {
            self.body = None;
            return Poll::Ready(Some(Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "outbound transfer interrupted",
            )
            .into())));
        }
        Pin::new(self.body.as_mut().expect("checked above"))
            .poll_frame(cx)
            .map(|frame| frame.map(|result| result.map_err(Into::into)))
    }

    fn size_hint(&self) -> SizeHint {
        self.body
            .as_ref()
            .map_or_else(|| SizeHint::with_exact(0), Body::size_hint)
    }

    fn is_end_stream(&self) -> bool {
        self.body.as_ref().is_none_or(Body::is_end_stream)
    }
}

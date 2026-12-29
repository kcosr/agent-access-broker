//! Downstream idle time for prepared discovery documents only.
//!
//! HTTP flow control can stop polling the response body entirely. An idle
//! check inside poll_frame alone could therefore never free a stalled stream.
//! The body owns one timer while admitted. The timer holds a weak reference
//! across sleeps, and successful frames simply move the shared deadline.
use crate::ingress::guards::IngressPermit;
use axum::body::{Body, Bytes, HttpBody};
use hyper::body::Frame;
use std::{
    pin::Pin,
    sync::{Arc, Mutex, Weak},
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::time::{Instant, sleep_until};
use tokio_util::task::AbortOnDropHandle;

/// Carries the verified document length through response mapping. Empty
/// responses and HEAD have no delivery to monitor.
#[derive(Clone, Copy)]
pub(crate) struct DiscoveryLength(pub(crate) usize);

struct Delivery {
    // The handler's body owns both request permits and the remaining pieces.
    // The outer admission layer holds a second reference to the global lease.
    body: Body,
    _transport: IngressPermit,
    deadline: Instant,
    waiting: Option<Waker>,
}

struct DiscoveryBody {
    active: Arc<Mutex<Option<Delivery>>>,
    timer: Option<AbortOnDropHandle<()>>,
    idle: Duration,
    remaining: usize,
}

pub(super) fn watch(body: Body, transport: IngressPermit, length: usize, idle: Duration) -> Body {
    if length == 0 || body.is_end_stream() {
        return Body::empty();
    }
    Body::new(start(body, transport, length, idle))
}

fn start(body: Body, transport: IngressPermit, length: usize, idle: Duration) -> DiscoveryBody {
    let deadline = Instant::now() + idle;
    let active = Arc::new(Mutex::new(Some(Delivery {
        body,
        _transport: transport,
        deadline,
        waiting: None,
    })));
    let timer = tokio::spawn(expire(Arc::downgrade(&active), deadline));
    DiscoveryBody {
        active,
        timer: Some(AbortOnDropHandle::new(timer)),
        idle,
        remaining: length,
    }
}

async fn expire(active: Weak<Mutex<Option<Delivery>>>, mut deadline: Instant) {
    loop {
        sleep_until(deadline).await;
        let Some(owner) = active.upgrade() else {
            return;
        };
        let mut guard = owner.lock().unwrap();
        let Some(delivery) = guard.as_ref() else {
            return;
        };
        // A successful poll may have extended the deadline during the sleep.
        deadline = delivery.deadline;
        if Instant::now() >= deadline {
            let expired = guard.take();
            drop(guard);
            if let Some(waiter) = expired.and_then(|delivery| delivery.waiting) {
                waiter.wake();
            }
            return;
        }
    }
}

impl HttpBody for DiscoveryBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        let this = self.get_mut();
        if this.timer.is_none() {
            return Poll::Ready(None);
        }
        let mut active = this.active.lock().unwrap();
        // A late reader cannot beat the watchdog by polling first.
        let next = match active.as_mut() {
            Some(delivery) if Instant::now() < delivery.deadline => {
                match Pin::new(&mut delivery.body).poll_frame(cx) {
                    Poll::Pending => {
                        delivery.waiting = Some(cx.waker().clone());
                        return Poll::Pending;
                    }
                    Poll::Ready(Some(Ok(frame))) => {
                        delivery.waiting = None;
                        if let Some(bytes) = frame.data_ref()
                            && !bytes.is_empty()
                        {
                            this.remaining = this.remaining.saturating_sub(bytes.len());
                            if this.remaining > 0 {
                                delivery.deadline = Instant::now() + this.idle;
                            }
                        }
                        if this.remaining > 0 {
                            return Poll::Ready(Some(Ok(frame)));
                        }
                        // Only verified, trailer-free documents use this body.
                        // HTTP may never poll again after Content-Length.
                        Some(Ok(frame))
                    }
                    Poll::Ready(end) => end,
                }
            }
            _ => Some(Err(axum::Error::new(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "discovery response stalled",
            )))),
        };
        active.take();
        this.timer.take();
        Poll::Ready(next)
    }

    fn is_end_stream(&self) -> bool {
        self.timer.is_none()
    }
}

#[cfg(test)]
mod tests;

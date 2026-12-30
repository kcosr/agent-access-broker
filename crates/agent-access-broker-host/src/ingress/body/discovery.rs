//! Downstream idle time for prepared discovery documents only.
//!
//! HTTP flow control can stop polling the response body entirely. An idle
//! check inside poll_frame alone could therefore never free a stalled stream.
//! The body owns one timer while admitted. The timer holds a weak reference
//! across sleeps, and successful frames simply move the shared deadline.
use crate::ingress::guards::IngressPermit;
use axum::body::{Body, Bytes, HttpBody};
use futures_util::future::BoxFuture;
use hyper::body::Frame;
use std::{
    future::poll_fn,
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

/// The managed router wraps the response in an ownership scope. Install
/// discovery expiry outside that scope so a stalled reader cannot block drain.
#[derive(Clone, Copy)]
pub(crate) struct ManagedDelivery;

#[derive(Clone)]
pub(crate) struct DiscoveryDelivery {
    pub(crate) transport: IngressPermit,
    pub(crate) length: usize,
    pub(crate) idle: Duration,
}

enum State {
    Active(Delivery),
    Stalled,
    Interrupted,
    Finished,
}

struct Delivery {
    // The handler's body owns both request permits and the remaining pieces.
    // The outer admission layer holds a second reference to the global lease.
    body: Body,
    _transport: IngressPermit,
    deadline: Instant,
    waiting: Option<Waker>,
    // The managed transfer listener owns a registration. It must be dropped
    // with the delivery, never left in a sleeping or aborting task.
    cancelled: Option<BoxFuture<'static, ()>>,
}

struct DiscoveryBody {
    active: Arc<Mutex<State>>,
    timer: Option<AbortOnDropHandle<()>>,
    idle: Duration,
    remaining: usize,
}

impl DiscoveryDelivery {
    pub(crate) fn watch(self, body: Body, cancelled: Option<BoxFuture<'static, ()>>) -> Body {
        if self.length == 0 || body.is_end_stream() {
            return Body::empty();
        }
        Body::new(self.start(body, cancelled))
    }

    fn start(self, body: Body, cancelled: Option<BoxFuture<'static, ()>>) -> DiscoveryBody {
        let deadline = Instant::now() + self.idle;
        let active = Arc::new(Mutex::new(State::Active(Delivery {
            body,
            _transport: self.transport,
            deadline,
            waiting: None,
            cancelled,
        })));
        let timer = tokio::spawn(expire(Arc::downgrade(&active), deadline));
        DiscoveryBody {
            active,
            timer: Some(AbortOnDropHandle::new(timer)),
            idle: self.idle,
            remaining: self.length,
        }
    }
}

async fn expire(active: Weak<Mutex<State>>, deadline: Instant) {
    let alarm = sleep_until(deadline);
    tokio::pin!(alarm);
    // Poll the transfer listener under the same short lock as frame delivery.
    // A cut-off can precede the idle deadline during an ownership handoff.
    let waiting = poll_fn(|cx| {
        let Some(owner) = active.upgrade() else {
            return Poll::Ready(None);
        };
        let mut guard = owner.lock().unwrap();
        let State::Active(delivery) = &mut *guard else {
            return Poll::Ready(None);
        };
        let end = if delivery
            .cancelled
            .as_mut()
            .is_some_and(|cancelled| cancelled.as_mut().poll(cx).is_ready())
        {
            State::Interrupted
        } else {
            // A successful poll may have extended the deadline during sleep.
            if alarm.deadline() != delivery.deadline {
                alarm.as_mut().reset(delivery.deadline);
            }
            if alarm.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            State::Stalled
        };
        let expired = std::mem::replace(&mut *guard, end);
        drop(guard);
        Poll::Ready(match expired {
            State::Active(delivery) => delivery.waiting,
            _ => None,
        })
    })
    .await;
    if let Some(waiter) = waiting {
        waiter.wake();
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
        let next = match &mut *active {
            State::Active(delivery) if Instant::now() < delivery.deadline => {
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
            State::Interrupted => Some(Err(axum::Error::new(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "managed response interrupted",
            )))),
            _ => Some(Err(axum::Error::new(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "discovery response stalled",
            )))),
        };
        *active = State::Finished;
        this.timer.take();
        Poll::Ready(next)
    }

    fn is_end_stream(&self) -> bool {
        self.timer.is_none()
    }
}

#[cfg(test)]
mod tests;

//! Lingering close for an admitted request answered while its body is still
//! unread: an invocation, typically an upload refused after its metadata
//! part, or a Git pack POST, typically a push refused after its command
//! prefix or one whose upstream request failed or answered before the whole
//! pack was forwarded.
//!
//! When a handler drops an unfinished HTTP/1 request body, Hyper discards only
//! the bytes it has already buffered and then closes the connection. The
//! client is usually still sending, so the kernel answers with a reset, which
//! can fail the client's write or destroy the response before the client reads
//! it. Instead, the Broker keeps discarding the remaining body while the
//! response is delivered, up to [`LINGER_MAX_BYTES`] and for at most
//! [`LINGER_TIMEOUT`], and never past the request's own deadline or the
//! ingress body cap, which keep applying to the body read here. A body that
//! ends within those bounds leaves the connection reusable; otherwise Hyper
//! closes it as before. A body that already failed, for example past the
//! ingress cap or receive deadline, is not read again.
//!
//! The body can still be held when the response is ready, for example by an
//! upstream request that answered early or failed and has not yet let go of
//! the pack it was sending. After an unsuccessful response, the connection
//! then waits, within the same deadline, for the body to be handed over when
//! that holder drops it unfinished, and discards the rest in the time left. A
//! body that ends while held releases the wait at once. At the deadline, a
//! body still held is stopped: the request's own body is dropped there,
//! whatever its holder is doing, even an upstream request blocked writing to
//! an upstream that stopped reading, so the client's connection closes as
//! before. The holder's next read fails, at once if it is waiting for a frame
//! the client may never send, so it reads and forwards nothing more. A successful response leaves a held body
//! to its holder, as for an upstream that answers before it has read the whole
//! pack. Gateway uploads retain their own lease until body completion or
//! bounded disposal, independently of a response that has already completed.
//!
//! The waiting and discarding task holds the admitted request's concurrency
//! permits, so a lingering connection still counts against the global and
//! per-principal limits until it is done. A gateway writer blocked on bytes
//! already handed to reqwest may outlive this task. The gateway caps those
//! detached writers and retains capacity for any excess until they drop.
//! Lingering runs among the server's connection tasks. Graceful shutdown
//! waits for it and forced shutdown cancels it.
//!
//! The remainder is only read and dropped, never parsed or forwarded.
//! Refusals before admission, including authentication, rate and queue
//! limits, never reach this: their bodies stay unread.
use super::request_lifetime::RequestLifetime;
use crate::http_server::ConnectionTasks;
use axum::body::{Body, Bytes, HttpBody};
use axum::extract::Request;
use axum::http::{Version, header::EXPECT};
use axum::response::Response;
use futures_util::task::AtomicWaker;
use http_body_util::BodyExt;
use hyper::body::{Frame, SizeHint};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::oneshot;
use tokio::time::Instant;

/// The request-body allowance discarded after the response. Enough for the
/// remainder of a typical refused upload; larger remainders still close.
/// Discarding stops once the allowance is used up. A received frame is read
/// whole, so the frame that crosses the allowance is the last one read and the
/// total exceeds it by less than that frame.
pub(crate) const LINGER_MAX_BYTES: u64 = 8 * 1024 * 1024;
/// The longest the connection keeps waiting for and discarding the body after
/// the response.
pub(crate) const LINGER_TIMEOUT: Duration = Duration::from_secs(5);

/// The connection's handle on a request body its handler may leave unread.
pub(crate) struct UnreadBody {
    shared: Arc<Shared>,
    tasks: Option<ConnectionTasks>,
    http1: bool,
    expects_continue: bool,
}

/// What a tracked body and its handle share.
struct Shared {
    /// The request's own body, which its holder reads through here until it
    /// ends, fails or is handed over, or lingering for it expires. No lock on
    /// it is held across an await: only for one poll, a hint or a take.
    body: Mutex<Option<Body>>,
    slot: Mutex<Slot>,
    /// Lingering for a held body ended: its next read fails.
    expired: AtomicBool,
    /// The task of a holder waiting for the body's next frame.
    reader: AtomicWaker,
}

impl Shared {
    fn body(&self) -> std::sync::MutexGuard<'_, Option<Body>> {
        self.body
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Stops a body still held at the deadline: the body is dropped here,
    /// whatever its holder is doing, which ends the client's request and its
    /// connection; the holder's read fails, and a body handed over from now
    /// on is dropped unread. A holder waiting for a frame is woken to read the
    /// failure, so it gives the body up at once.
    fn expire(&self) {
        self.expired.store(true, Ordering::Release);
        *self.slot.lock().unwrap() = Slot::Done;
        let body = self.body().take();
        drop(body);
        self.reader.wake();
    }
}

/// The error a held body's next read returns once lingering for its
/// unsuccessful response has ended.
#[derive(Debug)]
struct LingerExpired;

impl std::fmt::Display for LingerExpired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("request body abandoned after an unsuccessful response")
    }
}

impl std::error::Error for LingerExpired {}

/// Where a tracked body stands, shared by the body and its handle.
enum Slot {
    /// Owned by the handler, or by whatever it passed the body to, such as an
    /// upstream request still sending it.
    Held,
    /// Dropped unfinished before the response was ready.
    Left(LeftBody),
    /// Held when the response was ready: dropping it unfinished hands it to
    /// the connection task waiting on the receiver.
    Awaited(oneshot::Sender<LeftBody>),
    /// Ended, failed or handed over: nothing is left for the handle.
    Done,
}

struct LeftBody {
    body: Body,
    polled: bool,
}

impl LeftBody {
    /// A client that asked to continue and whose body was never read has not
    /// sent it, so there is nothing to discard.
    fn sent(&self, expects_continue: bool) -> bool {
        self.polled || !expects_continue
    }
}

/// Wraps `request`'s body so that a handler that drops it unfinished leaves it
/// to the returned handle. Only an HTTP/1 connection's server lingers: an
/// HTTP/2 stream refuses its remaining body with a stream reset of its own.
pub(crate) fn track(request: Request) -> (Request, UnreadBody) {
    let tasks = request.extensions().get::<ConnectionTasks>().cloned();
    let http1 = tasks.is_some()
        && matches!(
            request.version(),
            Version::HTTP_09 | Version::HTTP_10 | Version::HTTP_11
        );
    let expects_continue = request
        .headers()
        .get(EXPECT)
        .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"100-continue"));
    let (parts, body) = request.into_parts();
    let shared = Arc::new(Shared {
        body: Mutex::new(Some(body)),
        slot: Mutex::new(Slot::Held),
        expired: AtomicBool::new(false),
        reader: AtomicWaker::new(),
    });
    let body = Body::new(TrackedBody {
        polled: false,
        ended: false,
        shared: shared.clone(),
    });
    (
        Request::from_parts(parts, body),
        UnreadBody {
            shared,
            tasks,
            http1,
            expects_continue,
        },
    )
}

impl UnreadBody {
    /// Returns `response` unchanged. If the handler left the body unfinished,
    /// the connection discards the rest, within the bounds above, while the
    /// response is sent, and `permits`, the admitted request's concurrency
    /// permits, are released only once that ends. If the body is still held
    /// and `response` is unsuccessful, the connection waits for it, within the
    /// same deadline, and the permits are released once the body ends, is
    /// discarded or is stopped at the deadline. Otherwise they are released
    /// now. A client that asked to continue and was answered before any body
    /// was read has not sent the body, so nothing is discarded for it.
    pub(crate) fn linger<P: Send + 'static>(self, response: Response, permits: P) -> Response {
        self.linger_response(response, permits, false)
    }

    /// Gateway response framing may finish before its upstream request body.
    /// Keep that upload's lease independently, then discard a handed-over body
    /// within the normal lingering bounds and original request deadline.
    pub(crate) fn linger_gateway<P: Send + 'static>(
        self,
        response: Response,
        permits: P,
    ) -> Response {
        self.linger_response(response, permits, true)
    }

    /// The upstream body can retain replay frames after the ingress body
    /// ends, and reqwest can stop polling it completely. Wait for the upload
    /// itself on every protocol. Only HTTP/1 discards an unread remainder.
    /// The caller's guard expires a live upload on timeout or task destruction,
    /// including cancellation before the first poll.
    pub(crate) fn linger_upload<P: Send + 'static>(
        self,
        response: Response,
        guards: P,
        stopped: impl Future<Output = ()> + Send + 'static,
        interrupted: impl Future<Output = ()> + Send + 'static,
    ) -> Response {
        let request_deadline = RequestLifetime::current().deadline().map(|d| d.at);
        let successful = response.status().is_success() || response.status().is_redirection();
        let deadline = if successful {
            request_deadline
        } else {
            Some(linger_deadline(Instant::now(), request_deadline))
        };
        let disposal = async move {
            if let Some(at) = deadline {
                if tokio::time::timeout_at(at, stopped).await.is_err() {
                    return;
                }
            } else {
                stopped.await;
            }
            // The upload drops its frame stream before signalling completion.
            // A body it handed back is now in Left, with no concurrent holder.
            let slot = std::mem::replace(&mut *self.shared.slot.lock().unwrap(), Slot::Done);
            if self.http1
                && let Slot::Left(left) = slot
                && left.sent(self.expects_continue)
            {
                let until = if successful {
                    linger_deadline(Instant::now(), request_deadline)
                } else {
                    deadline.expect("unsuccessful responses have a deadline")
                };
                discard(left.body, until).await;
            }
        };
        let task = async move {
            tokio::select! {
                biased;
                () = interrupted => {}
                () = disposal => {}
            }
            drop(guards);
        };
        if let Some(tasks) = self.tasks {
            tasks.spawn(task);
        } else {
            tokio::spawn(task);
        }
        response
    }

    fn linger_response<P: Send + 'static>(
        self,
        response: Response,
        permits: P,
        hold_successful_body: bool,
    ) -> Response {
        let unsuccessful = !(response.status().is_success() || response.status().is_redirection());
        let mut slot = self.shared.slot.lock().unwrap();
        let state = std::mem::replace(&mut *slot, Slot::Done);
        let Some(tasks) = self.tasks.filter(|_| self.http1) else {
            return response;
        };
        let request_deadline = RequestLifetime::current()
            .deadline()
            .map(|deadline| deadline.at);
        let deadline = || linger_deadline(Instant::now(), request_deadline);
        let expects_continue = self.expects_continue;
        match state {
            Slot::Left(left) if left.sent(expects_continue) => {
                drop(slot);
                let deadline = deadline();
                tasks.spawn(async move {
                    discard(left.body, deadline).await;
                    drop(permits);
                });
            }
            Slot::Held if unsuccessful || hold_successful_body => {
                let (sender, handed_over) = oneshot::channel();
                *slot = Slot::Awaited(sender);
                drop(slot);
                let deadline = if unsuccessful {
                    deadline()
                } else {
                    // A healthy upload keeps its original budget; successful
                    // response headers must not shorten it to the linger cap.
                    request_deadline.unwrap_or_else(deadline)
                };
                let shared = self.shared.clone();
                tasks.spawn(async move {
                    // The holder drops the sender without a body when the
                    // body ends; one it still holds at the deadline is
                    // stopped before the permits are released.
                    match tokio::time::timeout_at(deadline, handed_over).await {
                        Ok(Ok(left)) if left.sent(expects_continue) => {
                            let discard_deadline = if unsuccessful {
                                deadline
                            } else {
                                linger_deadline(Instant::now(), request_deadline)
                            };
                            discard(left.body, discard_deadline).await;
                        }
                        Ok(_) => {}
                        Err(_) => shared.expire(),
                    }
                    drop(permits);
                });
            }
            // Ordinary successful invocations retain their existing operation
            // owners. Gateway uploads use the independent wait above.
            Slot::Held | Slot::Left(_) | Slot::Awaited(_) | Slot::Done => {}
        }
        response
    }
}

/// The lingering period never outlives the request's own deadline.
fn linger_deadline(now: Instant, request_deadline: Option<Instant>) -> Instant {
    let linger = now + LINGER_TIMEOUT;
    request_deadline.map_or(linger, |deadline| deadline.min(linger))
}

/// Reads and drops `body` until it ends or fails, the [`LINGER_MAX_BYTES`]
/// allowance is used up, or `deadline` passes. No frame is polled once the
/// allowance is used up.
async fn discard(mut body: Body, deadline: Instant) {
    let mut allowance = LINGER_MAX_BYTES;
    let _ = tokio::time::timeout_at(deadline, async {
        while allowance > 0 {
            let Some(Ok(frame)) = body.frame().await else {
                break;
            };
            let read = frame.data_ref().map_or(0, |data| data.len() as u64);
            allowance = allowance.saturating_sub(read);
        }
    })
    .await;
}

/// A request body that hands itself back to its [`UnreadBody`] when dropped
/// before it ended or failed, and fails once lingering for it has expired.
/// It reads the request's own body through the shared state, so that an
/// expiry can drop that body without its holder.
struct TrackedBody {
    polled: bool,
    /// It returned its end or a failure: nothing more is read.
    ended: bool,
    shared: Arc<Shared>,
}

impl TrackedBody {
    /// Lingering for this held body expired: the body, if the expiry has not
    /// dropped it already, is dropped unread and the holder reads the failure.
    fn fail_expired(&mut self) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        self.ended = true;
        let body = self.shared.body().take();
        drop(body);
        self.finish();
        Poll::Ready(Some(Err(axum::Error::new(LingerExpired))))
    }

    /// Nothing is left to read: a waiting connection task is released.
    fn finish(&self) {
        *self.shared.slot.lock().unwrap() = Slot::Done;
    }

    /// The body was dropped unfinished: it goes to the connection task waiting
    /// for it, or stays for the handle. A task that stopped waiting drops it.
    fn hand_over(&self, left: LeftBody) {
        let mut slot = self.shared.slot.lock().unwrap();
        match std::mem::replace(&mut *slot, Slot::Done) {
            Slot::Held => *slot = Slot::Left(left),
            Slot::Awaited(sender) => {
                drop(slot);
                let _ = sender.send(left);
            }
            Slot::Left(_) | Slot::Done => {}
        }
    }
}

impl HttpBody for TrackedBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = &mut *self;
        if this.ended {
            return Poll::Ready(None);
        }
        if this.shared.expired.load(Ordering::Acquire) {
            return this.fail_expired();
        }
        this.polled = true;
        let frame = {
            let mut body = this.shared.body();
            let Some(body) = body.as_mut() else {
                // Only an expiry takes the body from a holder still reading it.
                drop(body);
                return this.fail_expired();
            };
            Pin::new(body).poll_frame(cx)
        };
        match frame {
            Poll::Pending => {
                // Expiry wakes the task registered here; an expiry before the
                // registration is seen by the check that follows it.
                this.shared.reader.register(cx.waker());
                if this.shared.expired.load(Ordering::Acquire) {
                    return this.fail_expired();
                }
            }
            Poll::Ready(None | Some(Err(_))) => {
                this.ended = true;
                let body = this.shared.body().take();
                drop(body);
                this.finish();
            }
            Poll::Ready(Some(Ok(_))) => {}
        }
        frame
    }

    fn is_end_stream(&self) -> bool {
        if self.ended {
            return true;
        }
        match self.shared.body().as_ref() {
            Some(body) => body.is_end_stream(),
            // Taken by an expiry: the failure is still to be read.
            None => false,
        }
    }

    fn size_hint(&self) -> SizeHint {
        if self.ended {
            return SizeHint::with_exact(0);
        }
        self.shared
            .body()
            .as_ref()
            .map_or_else(SizeHint::default, HttpBody::size_hint)
    }
}

impl Drop for TrackedBody {
    fn drop(&mut self) {
        let body = self.shared.body().take();
        match body {
            Some(body) if !body.is_end_stream() => self.hand_over(LeftBody {
                body,
                polled: self.polled,
            }),
            _ => self.finish(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Method;
    use futures_util::stream;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use tokio_util::task::TaskTracker;

    /// An endless body of `frame`-byte frames counting the bytes it yields.
    fn endless_body(frame: usize) -> (Body, Arc<AtomicU64>) {
        let yielded = Arc::new(AtomicU64::new(0));
        let counter = yielded.clone();
        let body = Body::from_stream(stream::repeat_with(move || {
            counter.fetch_add(frame as u64, Ordering::SeqCst);
            Ok::<_, std::io::Error>(Bytes::from(vec![0_u8; frame]))
        }));
        (body, yielded)
    }

    /// A body of `frames` one-byte frames counting the polls it receives.
    fn counted_body(frames: usize) -> (Body, Arc<AtomicUsize>) {
        let polls = Arc::new(AtomicUsize::new(0));
        let counter = polls.clone();
        let mut left = frames;
        let body = Body::from_stream(stream::poll_fn(move |_| {
            counter.fetch_add(1, Ordering::SeqCst);
            Poll::Ready((left > 0).then(|| {
                left -= 1;
                Ok::<_, std::io::Error>(Bytes::from_static(b"x"))
            }))
        }));
        (body, polls)
    }

    fn builder(tasks: &ConnectionTasks) -> axum::http::request::Builder {
        Request::builder()
            .method(Method::POST)
            .uri("/v1/invoke/fake/echo")
            .extension(tasks.clone())
    }

    async fn settle(tracker: &TaskTracker) {
        tracker.close();
        tokio::time::timeout(LINGER_TIMEOUT * 2, tracker.wait())
            .await
            .expect("lingering is bounded");
        tracker.reopen();
    }

    /// Reads the first frame of `request`'s body and drops it unfinished, as a
    /// handler refusing an upload after its metadata part does.
    async fn refuse_after_first_frame(request: Request) {
        let mut body = request.into_body();
        body.frame().await.unwrap().unwrap();
    }

    /// Stands in for the admitted request's permits: held while it has clones.
    fn permits() -> Arc<()> {
        Arc::new(())
    }

    fn held(permits: &Arc<()>) -> bool {
        Arc::strong_count(permits) > 1
    }

    #[tokio::test]
    async fn an_unfinished_body_is_discarded_after_the_response_holding_the_permits() {
        let tracker = TaskTracker::new();
        let tasks = ConnectionTasks::tracked_by(tracker.clone());
        // The first frame, then whatever the client sends later.
        let (sender, receiver) = tokio::sync::mpsc::unbounded_channel::<Bytes>();
        sender.send(Bytes::from_static(b"metadata")).unwrap();
        let read = Arc::new(AtomicUsize::new(0));
        let counter = read.clone();
        let body = Body::from_stream(stream::unfold(receiver, move |mut receiver| {
            let counter = counter.clone();
            async move {
                let frame = receiver.recv().await;
                counter.fetch_add(1, Ordering::SeqCst);
                frame.map(|frame| (Ok::<_, std::io::Error>(frame), receiver))
            }
        }));
        let (request, unread) = track(builder(&tasks).body(body).unwrap());
        refuse_after_first_frame(request).await;
        let permits = permits();
        let response = unread.linger(Response::new(Body::from("refused")), permits.clone());
        assert_eq!(
            axum::body::to_bytes(response.into_body(), 64)
                .await
                .unwrap(),
            "refused"
        );
        // The rest has not arrived: the connection still waits for it.
        tokio::task::yield_now().await;
        assert!(held(&permits));
        for _ in 0..100 {
            sender.send(Bytes::from_static(b"x")).unwrap();
        }
        drop(sender);
        settle(&tracker).await;
        // The first frame, every remaining frame and the end of the body.
        assert_eq!(read.load(Ordering::SeqCst), 102);
        assert!(!held(&permits));
    }

    /// A body whose frames the test sends through the returned sender,
    /// counting its reads, the end of the body included.
    fn channel_body() -> (
        Body,
        tokio::sync::mpsc::UnboundedSender<Bytes>,
        Arc<AtomicUsize>,
    ) {
        let (sender, receiver) = tokio::sync::mpsc::unbounded_channel::<Bytes>();
        let read = Arc::new(AtomicUsize::new(0));
        let counter = read.clone();
        let body = Body::from_stream(stream::unfold(receiver, move |mut receiver| {
            let counter = counter.clone();
            async move {
                let frame = receiver.recv().await;
                counter.fetch_add(1, Ordering::SeqCst);
                frame.map(|frame| (Ok::<_, std::io::Error>(frame), receiver))
            }
        }));
        (body, sender, read)
    }

    /// An unsuccessful response, such as an upstream's early refusal.
    fn refusal(body: &'static str) -> Response {
        let mut response = Response::new(Body::from(body));
        *response.status_mut() = axum::http::StatusCode::PAYLOAD_TOO_LARGE;
        response
    }

    /// Tracks a request whose body has sent its first frame and is still held,
    /// as by an upstream request that answered early.
    async fn held_body(
        tasks: &ConnectionTasks,
    ) -> (
        Body,
        UnreadBody,
        tokio::sync::mpsc::UnboundedSender<Bytes>,
        Arc<AtomicUsize>,
    ) {
        let (body, sender, read) = channel_body();
        sender.send(Bytes::from_static(b"prefix")).unwrap();
        let (request, unread) = track(builder(tasks).body(body).unwrap());
        let mut holder = request.into_body();
        holder.frame().await.unwrap().unwrap();
        (holder, unread, sender, read)
    }

    #[tokio::test]
    async fn a_body_held_at_the_response_is_discarded_once_handed_over() {
        let tracker = TaskTracker::new();
        let tasks = ConnectionTasks::tracked_by(tracker.clone());
        let (holder, unread, sender, read) = held_body(&tasks).await;
        let permits = permits();
        let response = unread.linger(refusal("early"), permits.clone());
        assert_eq!(
            axum::body::to_bytes(response.into_body(), 64)
                .await
                .unwrap(),
            "early"
        );
        // The holder still has the body: the connection waits for it.
        tokio::task::yield_now().await;
        assert!(held(&permits));
        assert_eq!(read.load(Ordering::SeqCst), 1);

        for _ in 0..100 {
            sender.send(Bytes::from_static(b"x")).unwrap();
        }
        drop(sender);
        // The holder lets go of it unfinished; the rest is discarded.
        drop(holder);
        settle(&tracker).await;
        // The first frame, every remaining frame and the end of the body.
        assert_eq!(read.load(Ordering::SeqCst), 102);
        assert!(!held(&permits));
    }

    #[tokio::test(start_paused = true)]
    async fn a_body_held_past_the_deadline_is_stopped_before_the_permits_are_released() {
        let tracker = TaskTracker::new();
        let tasks = ConnectionTasks::tracked_by(tracker.clone());
        let (mut holder, unread, sender, read) = held_body(&tasks).await;
        let permits = permits();
        let started = Instant::now();
        unread.linger(refusal(""), permits.clone());
        // The permits never outlive the lingering deadline.
        settle(&tracker).await;
        assert_between(started.elapsed(), LINGER_TIMEOUT);
        assert!(!held(&permits));

        // The body was dropped at the deadline, so the client's later frames
        // go nowhere; the holder's next read fails and reads nothing more.
        assert!(sender.is_closed());
        assert!(holder.frame().await.unwrap().is_err());
        assert!(holder.frame().await.is_none());
        drop(holder);
        assert_eq!(read.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn expiry_wakes_a_holder_waiting_for_a_frame_the_client_never_sends() {
        let tracker = TaskTracker::new();
        let tasks = ConnectionTasks::tracked_by(tracker.clone());
        let (mut holder, unread, sender, read) = held_body(&tasks).await;
        // The holder waits for the next frame; the client sends nothing more
        // but keeps its connection, and with it the body, open.
        let waiting = tokio::spawn(async move { holder.frame().await.map(|frame| frame.is_err()) });
        tokio::task::yield_now().await;
        assert!(!waiting.is_finished());
        let permits = permits();
        let started = Instant::now();
        unread.linger(refusal(""), permits.clone());
        settle(&tracker).await;
        assert_between(started.elapsed(), LINGER_TIMEOUT);
        assert!(!held(&permits));

        // Woken by the expiry, its read fails at once and nothing more is read.
        let failed = tokio::time::timeout(Duration::from_millis(1), waiting)
            .await
            .expect("expiry wakes the waiting holder")
            .unwrap();
        assert_eq!(failed, Some(true));
        assert_eq!(read.load(Ordering::SeqCst), 1);
        drop(sender);
    }

    #[tokio::test(start_paused = true)]
    async fn expiry_drops_the_body_of_a_holder_that_is_not_reading_it() {
        let tracker = TaskTracker::new();
        let tasks = ConnectionTasks::tracked_by(tracker.clone());
        // The holder is busy elsewhere, as an upstream request blocked writing
        // to an upstream that stopped reading: it neither polls the body nor
        // waits for its next frame.
        let (holder, unread, sender, read) = held_body(&tasks).await;
        let permits = permits();
        let started = Instant::now();
        unread.linger(refusal(""), permits.clone());
        tokio::task::yield_now().await;
        assert!(!sender.is_closed());

        // At the deadline the request's own body is dropped, which ends the
        // client's request, and only then are the permits released.
        settle(&tracker).await;
        assert_between(started.elapsed(), LINGER_TIMEOUT);
        assert!(sender.is_closed());
        assert!(!held(&permits));
        assert_eq!(read.load(Ordering::SeqCst), 1);

        // The holder's next read fails.
        let mut holder = holder;
        assert!(holder.frame().await.unwrap().is_err());
        assert!(holder.frame().await.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn a_body_handed_over_after_the_deadline_is_dropped_unread() {
        let tracker = TaskTracker::new();
        let tasks = ConnectionTasks::tracked_by(tracker.clone());
        let (holder, unread, sender, read) = held_body(&tasks).await;
        let permits = permits();
        unread.linger(refusal(""), permits.clone());
        settle(&tracker).await;
        assert!(!held(&permits));

        // Handed over too late, the body is dropped without another read; the
        // expiry has dropped it already.
        for _ in 0..10 {
            let _ = sender.send(Bytes::from_static(b"x"));
        }
        drop(holder);
        assert!(sender.is_closed());
        tokio::task::yield_now().await;
        assert_eq!(read.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_body_held_after_a_successful_response_stays_with_its_holder() {
        let tracker = TaskTracker::new();
        let tasks = ConnectionTasks::tracked_by(tracker.clone());
        for status in [axum::http::StatusCode::OK, axum::http::StatusCode::FOUND] {
            let (mut holder, unread, sender, read) = held_body(&tasks).await;
            let permits = permits();
            let mut response = Response::new(Body::empty());
            *response.status_mut() = status;
            // Nothing waits: the response keeps its own permits.
            unread.linger(response, permits.clone());
            assert!(!held(&permits), "{status}");

            // Past the lingering deadline the holder still reads the whole body.
            tokio::time::sleep(LINGER_TIMEOUT * 2).await;
            for _ in 0..10 {
                sender.send(Bytes::from_static(b"x")).unwrap();
            }
            drop(sender);
            for _ in 0..10 {
                holder.frame().await.unwrap().unwrap();
            }
            assert!(holder.frame().await.is_none());
            assert_eq!(read.load(Ordering::SeqCst), 12, "{status}");
            settle(&tracker).await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_held_body_that_ends_releases_the_permits_at_once() {
        let tracker = TaskTracker::new();
        let tasks = ConnectionTasks::tracked_by(tracker.clone());

        // The holder reads the rest of the body to its end.
        let (mut holder, unread, sender, read) = held_body(&tasks).await;
        let read_to_its_end = permits();
        let started = Instant::now();
        unread.linger(refusal(""), read_to_its_end.clone());
        tokio::task::yield_now().await;
        assert!(held(&read_to_its_end));
        sender.send(Bytes::from_static(b"rest")).unwrap();
        drop(sender);
        holder.frame().await.unwrap().unwrap();
        assert!(holder.frame().await.is_none());
        settle(&tracker).await;
        assert!(!held(&read_to_its_end));
        assert!(started.elapsed() < LINGER_TIMEOUT);
        // The first frame, the rest and the end: nothing more was read.
        assert_eq!(read.load(Ordering::SeqCst), 3);
        drop(holder);

        // The holder drops a body known to have ended after its last frame.
        let (request, unread) = track(builder(&tasks).body(Body::from("whole")).unwrap());
        let mut holder = request.into_body();
        holder.frame().await.unwrap().unwrap();
        let ended = permits();
        let started = Instant::now();
        unread.linger(refusal(""), ended.clone());
        tokio::task::yield_now().await;
        assert!(held(&ended));
        drop(holder);
        settle(&tracker).await;
        assert!(!held(&ended));
        assert!(started.elapsed() < LINGER_TIMEOUT);
    }

    #[tokio::test]
    async fn finished_failed_unpolled_continue_and_http2_bodies_do_not_linger() {
        let tracker = TaskTracker::new();
        let tasks = ConnectionTasks::tracked_by(tracker.clone());
        let permits = permits();

        // A body read to its end leaves nothing behind.
        let (body, polls) = counted_body(2);
        let (request, unread) = track(builder(&tasks).body(body).unwrap());
        axum::body::to_bytes(request.into_body(), 64).await.unwrap();
        unread.linger(Response::new(Body::empty()), permits.clone());
        assert!(!held(&permits));
        settle(&tracker).await;
        assert_eq!(polls.load(Ordering::SeqCst), 3);

        // A failed body, such as one over the ingress cap or past its receive
        // deadline, is not read again.
        let polled = Arc::new(AtomicUsize::new(0));
        let counter = polled.clone();
        let failing = Body::from_stream(stream::poll_fn(move |_| {
            counter.fetch_add(1, Ordering::SeqCst);
            Poll::Ready(Some(Err::<Bytes, _>(std::io::Error::other("over the cap"))))
        }));
        let (request, unread) = track(builder(&tasks).body(failing).unwrap());
        assert!(request.into_body().frame().await.unwrap().is_err());
        unread.linger(Response::new(Body::empty()), permits.clone());
        assert!(!held(&permits));
        settle(&tracker).await;
        assert_eq!(polled.load(Ordering::SeqCst), 1);

        // A client that expects 100 Continue and was answered before any body
        // was read has not sent it.
        let (body, polls) = counted_body(2);
        let (request, unread) = track(
            builder(&tasks)
                .header(EXPECT, "100-Continue")
                .body(body)
                .unwrap(),
        );
        drop(request);
        unread.linger(Response::new(Body::empty()), permits.clone());
        assert!(!held(&permits));
        settle(&tracker).await;
        assert_eq!(polls.load(Ordering::SeqCst), 0);

        // Once its body was read, it is sending, and its remainder is discarded.
        let (body, polls) = counted_body(2);
        let (request, unread) = track(
            builder(&tasks)
                .header(EXPECT, "100-continue")
                .body(body)
                .unwrap(),
        );
        refuse_after_first_frame(request).await;
        unread.linger(Response::new(Body::empty()), permits.clone());
        settle(&tracker).await;
        assert_eq!(polls.load(Ordering::SeqCst), 3);
        assert!(!held(&permits));

        // HTTP/2 refuses a stream's remaining body itself.
        let (body, polls) = counted_body(2);
        let (request, unread) = track(builder(&tasks).version(Version::HTTP_2).body(body).unwrap());
        refuse_after_first_frame(request).await;
        unread.linger(Response::new(Body::empty()), permits.clone());
        assert!(!held(&permits));
        settle(&tracker).await;
        assert_eq!(polls.load(Ordering::SeqCst), 1);

        // Without a connection, as for a router driven in process, there is
        // nothing to keep open.
        let (body, polls) = counted_body(2);
        let (request, unread) = track(Request::builder().body(body).unwrap());
        refuse_after_first_frame(request).await;
        unread.linger(Response::new(Body::empty()), permits.clone());
        assert!(!held(&permits));
        tokio::task::yield_now().await;
        assert_eq!(polls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn discarding_stops_once_the_allowance_is_used_up() {
        // Frames that divide the allowance: no frame is read past it.
        let (body, yielded) = endless_body(64 * 1024);
        tokio::time::timeout(
            LINGER_TIMEOUT,
            discard(body, Instant::now() + LINGER_TIMEOUT),
        )
        .await
        .expect("an endless body stops at the allowance, not the deadline");
        assert_eq!(yielded.load(Ordering::SeqCst), LINGER_MAX_BYTES);
    }

    #[tokio::test]
    async fn the_frame_crossing_the_allowance_is_the_last_one_read() {
        // Three-MiB frames: the third crosses 8 MiB, is read whole, and ends it.
        let frame = 3 * 1024 * 1024;
        let (body, yielded) = endless_body(frame);
        tokio::time::timeout(
            LINGER_TIMEOUT,
            discard(body, Instant::now() + LINGER_TIMEOUT),
        )
        .await
        .expect("an endless body stops at the allowance, not the deadline");
        let read = yielded.load(Ordering::SeqCst);
        assert_eq!(read, 3 * frame as u64);
        assert!(read > LINGER_MAX_BYTES && read < LINGER_MAX_BYTES + frame as u64);
    }

    #[tokio::test(start_paused = true)]
    async fn discarding_stops_at_the_linger_timeout_or_the_earlier_request_deadline() {
        let started = Instant::now();
        let stalled = || Body::from_stream(stream::pending::<Result<Bytes, std::io::Error>>());
        discard(stalled(), linger_deadline(started, None)).await;
        assert_between(started.elapsed(), LINGER_TIMEOUT);

        let started = Instant::now();
        let request_deadline = started + Duration::from_secs(1);
        assert_eq!(
            linger_deadline(started, Some(request_deadline)),
            request_deadline
        );
        assert_eq!(
            linger_deadline(started, Some(started + LINGER_TIMEOUT * 2)),
            started + LINGER_TIMEOUT
        );
        discard(stalled(), linger_deadline(started, Some(request_deadline))).await;
        assert_between(started.elapsed(), Duration::from_secs(1));
    }

    /// The paused clock advances to the timer's millisecond tick.
    fn assert_between(elapsed: Duration, expected: Duration) {
        assert!(
            elapsed >= expected && elapsed < expected + Duration::from_millis(2),
            "{elapsed:?}"
        );
    }
}

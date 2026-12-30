use super::*;
use crate::handlers::spec::json_body;
use crate::ingress::guards::IngressGuards;
use agent_access_core::JsonDocument;
use http_body_util::BodyExt;
use serde_json::value::RawValue;
use tokio::time::sleep;

const IDLE: Duration = Duration::from_secs(2);
const FRAME: usize = 16 * 1024;

fn document(guards: &Arc<IngressGuards>) -> (Body, Weak<RawValue>) {
    let raw: Arc<RawValue> = RawValue::from_string(format!("\"{}\"", "a".repeat(FRAME * 4)))
        .unwrap()
        .into();
    let tracked = Arc::downgrade(&raw);
    let mut doc = JsonDocument::new();
    doc.raw(raw);
    let response = json_body(doc).unwrap();
    let length = response.extensions().get::<DiscoveryLength>().unwrap().0;
    let permit = guards.try_global_concurrency(1).unwrap();
    (watch(response.into_body(), permit, length, IDLE), tracked)
}

#[tokio::test(start_paused = true)]
async fn no_poll_or_partial_delivery_releases_even_with_a_transport_frame_held() {
    let guards = Arc::new(IngressGuards::new());
    for read_first in [false, true] {
        let (mut body, raw) = document(&guards);
        let held = if read_first {
            Some(body.frame().await.unwrap().unwrap().into_data().unwrap())
        } else {
            None
        };
        sleep(IDLE / 2).await;
        assert!(raw.upgrade().is_some());
        assert_eq!(guards.global_in_flight_requests(), 1);

        // No body poll, cancellation or socket close drives expiration.
        sleep(IDLE).await;
        assert!(raw.upgrade().is_none());
        assert_eq!(guards.global_in_flight_requests(), 0);
        if let Some(frame) = held {
            assert_eq!(frame.len(), FRAME);
            assert_eq!(frame[0], b'"');
        }
        let error = body.frame().await.unwrap().unwrap_err();
        assert!(error.to_string().contains("discovery response stalled"));
        assert!(body.frame().await.is_none());
    }
}

#[tokio::test(start_paused = true)]
async fn progress_survives_multiple_deadlines_and_late_eof_is_clean() {
    let guards = Arc::new(IngressGuards::new());
    let (mut body, _) = document(&guards);
    let mut received = Vec::new();
    for _ in 0..5 {
        sleep(IDLE * 3 / 4).await;
        assert_eq!(guards.global_in_flight_requests(), 1);
        let frame = body.frame().await.unwrap().unwrap().into_data().unwrap();
        received.extend_from_slice(&frame);
    }
    assert_eq!(
        received,
        format!("\"{}\"", "a".repeat(FRAME * 4)).as_bytes()
    );
    assert!(body.is_end_stream());
    assert_eq!(guards.global_in_flight_requests(), 0);
    sleep(IDLE * 2).await;
    assert!(body.frame().await.is_none());
}

#[tokio::test(start_paused = true)]
async fn final_frame_releases_the_slot_and_cancels_the_timer_before_eof() {
    let guards = Arc::new(IngressGuards::new());
    let permit = guards.try_global_concurrency(1).unwrap();
    let mut body = start(Body::from("[]"), permit, 2, IDLE);
    let timer = body.timer.as_ref().unwrap().abort_handle();
    let frame = body.frame().await.unwrap().unwrap().into_data().unwrap();
    assert!(body.is_end_stream());
    assert!(body.active.lock().unwrap().is_none());
    assert_eq!(guards.global_in_flight_requests(), 0);
    // Let cancellation run, well before the timer would expire on its own.
    sleep(Duration::from_millis(1)).await;
    assert!(timer.is_finished());
    assert_eq!(frame.as_ref(), b"[]");
    assert!(body.frame().await.is_none());
}

#[tokio::test(start_paused = true)]
async fn drop_eof_and_empty_bodies_release_immediately() {
    let guards = Arc::new(IngressGuards::new());
    let (body, raw) = document(&guards);
    drop(body);
    assert!(raw.upgrade().is_none());
    assert_eq!(guards.global_in_flight_requests(), 0);
    let (mut body, raw) = document(&guards);
    while let Some(frame) = body.frame().await {
        frame.unwrap();
    }
    assert!(raw.upgrade().is_none());
    assert_eq!(guards.global_in_flight_requests(), 0);
    let empty = watch(
        Body::empty(),
        guards.try_global_concurrency(1).unwrap(),
        0,
        IDLE,
    );
    assert!(empty.is_end_stream());
    assert_eq!(guards.global_in_flight_requests(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_pending_frame_is_woken_on_expiry() {
    let guards = Arc::new(IngressGuards::new());
    let stream = futures_util::stream::pending::<std::io::Result<Bytes>>();
    let mut body = watch(
        Body::from_stream(stream),
        guards.try_global_concurrency(1).unwrap(),
        10,
        IDLE,
    );
    let frame = tokio::time::timeout(IDLE * 2, body.frame())
        .await
        .expect("the idle timer should wake the pending reader");
    assert!(frame.unwrap().is_err());
    assert_eq!(guards.global_in_flight_requests(), 0);
}

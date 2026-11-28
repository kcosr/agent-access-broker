//! Local account budgets are separate from HTTP authentication and resolution.
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const CONNECTIONS_PER_UID: usize = 4;
const REQUESTS_PER_WINDOW: usize = 10;
const WINDOW: Duration = Duration::from_secs(60);
const MAX_UID_WINDOWS: usize = 1024;

#[derive(Default)]
pub(super) struct UidConnections(Mutex<HashMap<Option<u32>, Entry>>);

#[derive(Default)]
struct Entry {
    connections: usize,
    window: Option<Instant>,
    requests: usize,
    reported: bool,
}

impl Entry {
    fn reset_expired(&mut self, now: Instant) {
        if self
            .window
            .is_some_and(|start| now.duration_since(start) >= WINDOW)
        {
            self.window = None;
            self.requests = 0;
            self.reported = false;
        }
    }
}

impl UidConnections {
    pub(super) fn try_acquire(self: &Arc<Self>, uid: Option<u32>) -> Option<UidPermit> {
        self.try_acquire_at(uid, Instant::now())
    }

    fn try_acquire_at(self: &Arc<Self>, uid: Option<u32>, now: Instant) -> Option<UidPermit> {
        let mut entries = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        entries.retain(|_, entry| {
            entry.reset_expired(now);
            entry.connections > 0 || entry.window.is_some()
        });
        if entries.len() == MAX_UID_WINDOWS && !entries.contains_key(&uid) {
            return None;
        }
        let entry = entries.entry(uid).or_default();
        if entry.connections == CONNECTIONS_PER_UID {
            return None;
        }
        entry.connections += 1;
        Some(UidPermit {
            limits: Arc::clone(self),
            uid,
        })
    }
}

/// Held until the connection and any completed operation's audit owner end.
pub(super) struct UidPermit {
    limits: Arc<UidConnections>,
    uid: Option<u32>,
}

impl UidPermit {
    pub(super) fn allow_request(&self) -> bool {
        self.allow_request_at(Instant::now())
    }

    fn allow_request_at(&self, now: Instant) -> bool {
        let mut entries = self
            .limits
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = entries
            .get_mut(&self.uid)
            .expect("connection owns UID entry");
        entry.reset_expired(now);
        entry.window.get_or_insert(now);
        if entry.requests == REQUESTS_PER_WINDOW {
            if !entry.reported {
                entry.reported = true;
                tracing::warn!(
                    event = "local_socket_uid_rate_limited",
                    uid = self.uid,
                    "local identity-token request rate exceeded; further requests in this window are not audited"
                );
            }
            return false;
        }
        entry.requests += 1;
        true
    }
}

impl Drop for UidPermit {
    fn drop(&mut self) {
        let mut entries = self
            .limits
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = entries
            .get_mut(&self.uid)
            .expect("connection owns UID entry");
        entry.connections -= 1;
        if entry.connections == 0 && entry.window.is_none() {
            entries.remove(&self.uid);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_connections_are_bounded_per_uid_and_other_uids_keep_their_share() {
        let limits = Arc::new(UidConnections::default());
        let mut first = (0..CONNECTIONS_PER_UID)
            .map(|_| limits.try_acquire(Some(1)).unwrap())
            .collect::<Vec<_>>();
        assert!(limits.try_acquire(Some(1)).is_none());
        let other = limits.try_acquire(Some(2)).unwrap();
        drop(first.pop());
        assert!(limits.try_acquire(Some(1)).is_some());
        drop(first);
        drop(other);
        assert!(
            limits.0.lock().unwrap().is_empty(),
            "idle disconnects retain no windows"
        );
    }

    #[test]
    fn completed_requests_share_one_uid_window_with_bounded_tracking_and_expiry() {
        let limits = Arc::new(UidConnections::default());
        let now = Instant::now();
        for uid in 0..MAX_UID_WINDOWS as u32 {
            let permit = limits.try_acquire_at(Some(uid), now).unwrap();
            assert!(permit.allow_request_at(now));
        }
        assert!(
            limits
                .try_acquire_at(Some(MAX_UID_WINDOWS as u32), now)
                .is_none()
        );
        let permit = limits.try_acquire_at(Some(0), now).unwrap();
        for _ in 1..REQUESTS_PER_WINDOW {
            assert!(permit.allow_request_at(now));
        }
        assert!(!permit.allow_request_at(now));
        assert!(!permit.allow_request_at(now + WINDOW - Duration::from_nanos(1)));
        assert!(permit.allow_request_at(now + WINDOW));
        let other = limits
            .try_acquire_at(Some(MAX_UID_WINDOWS as u32), now + WINDOW)
            .unwrap();
        assert_eq!(limits.0.lock().unwrap().len(), 2);
        assert!(other.allow_request_at(now + WINDOW));
    }
}

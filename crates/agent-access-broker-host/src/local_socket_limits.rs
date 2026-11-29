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

#[derive(Debug, PartialEq, Eq)]
pub(super) enum ConnectionRefusal {
    UidFull,
    TableFull,
}

/// Fixed-size warning state; rejected connections never allocate log buckets.
#[derive(Default)]
pub(super) struct WarningWindow(Option<Instant>);

impl WarningWindow {
    pub(super) fn should_warn(&mut self) -> bool {
        self.should_warn_at(Instant::now())
    }

    fn should_warn_at(&mut self, now: Instant) -> bool {
        if self.0.is_some_and(|last| now.duration_since(last) < WINDOW) {
            return false;
        }
        self.0 = Some(now);
        true
    }
}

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
    pub(super) fn try_acquire(
        self: &Arc<Self>,
        uid: Option<u32>,
    ) -> Result<UidPermit, ConnectionRefusal> {
        self.try_acquire_at(uid, Instant::now())
    }

    fn try_acquire_at(
        self: &Arc<Self>,
        uid: Option<u32>,
        now: Instant,
    ) -> Result<UidPermit, ConnectionRefusal> {
        let mut entries = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        entries.retain(|_, entry| {
            entry.reset_expired(now);
            entry.connections > 0 || entry.window.is_some()
        });
        if entries.len() == MAX_UID_WINDOWS && !entries.contains_key(&uid) {
            return Err(ConnectionRefusal::TableFull);
        }
        let entry = entries.entry(uid).or_default();
        if entry.connections == CONNECTIONS_PER_UID {
            return Err(ConnectionRefusal::UidFull);
        }
        entry.connections += 1;
        Ok(UidPermit {
            limits: Arc::clone(self),
            uid,
        })
    }

    #[cfg(test)]
    pub(super) fn fill_windows_except(self: &Arc<Self>, excluded_uid: u32) {
        for uid in (0..=MAX_UID_WINDOWS as u32)
            .filter(|uid| *uid != excluded_uid)
            .take(MAX_UID_WINDOWS)
        {
            assert!(self.try_acquire(Some(uid)).unwrap().allow_request());
        }
        assert_eq!(self.0.lock().unwrap().len(), MAX_UID_WINDOWS);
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
        assert!(matches!(
            limits.try_acquire(Some(1)),
            Err(ConnectionRefusal::UidFull)
        ));
        let other = limits.try_acquire(Some(2)).unwrap();
        drop(first.pop());
        assert!(limits.try_acquire(Some(1)).is_ok());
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
        assert!(matches!(
            limits.try_acquire_at(Some(MAX_UID_WINDOWS as u32), now),
            Err(ConnectionRefusal::TableFull)
        ));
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

    #[test]
    fn overload_warnings_have_independent_bounded_one_minute_windows() {
        let now = Instant::now();
        let mut connections = WarningWindow::default();
        let mut table = WarningWindow::default();
        assert!(connections.should_warn_at(now));
        assert!(table.should_warn_at(now + Duration::from_secs(1)));
        for _ in 0..100 {
            assert!(!connections.should_warn_at(now + WINDOW - Duration::from_nanos(1)));
            assert!(!table.should_warn_at(now + WINDOW));
        }
        assert!(connections.should_warn_at(now + WINDOW));
        assert!(!connections.should_warn_at(now + WINDOW));
        assert!(table.should_warn_at(now + WINDOW + Duration::from_secs(1)));
        assert!(!table.should_warn_at(now + WINDOW + Duration::from_secs(1)));
    }
}

//! Detached owners whose store work must not commit after the audit writers
//! close: the application token mint and revocation owners, a reload's token
//! reconciliation, a successful sign-in, an access key mint, personal
//! token transitions and retained credential deletion, local
//! peer-credential reads through audit submission, and the
//! management mutations that run through `committed_identity_mutation`
//! (usernames, access key revocation, identity access and bindings,
//! application access). Each holds a lease from before it can
//! outlive its waiter until its store work and audit are done, and shutdown
//! drains the leases before the audit writers close.
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;

#[derive(Default)]
pub(crate) struct OwnerDrain {
    owners: Mutex<Owners>,
    changed: Notify,
    shutting_down: AtomicBool,
}

#[derive(Default)]
struct Owners {
    active: usize,
    sealed: bool,
}

/// One owner's place in the drain, released when the owner has finished.
pub(crate) struct OwnerLease(Arc<OwnerDrain>);

impl Drop for OwnerLease {
    fn drop(&mut self) {
        self.0.owners.lock().unwrap().active -= 1;
        self.0.changed.notify_waiters();
    }
}

impl OwnerDrain {
    /// Stops background owners from starting another batch. Already admitted
    /// mutations may still register and finish their store work and audit.
    pub(crate) fn begin_shutdown(&self) {
        self.shutting_down.store(true, Ordering::Release);
    }

    pub(crate) fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(crate) fn count(&self) -> usize {
        self.owners.lock().unwrap().active
    }

    /// The caller is already tracked by its request, worker or parent
    /// owner. Its registration must precede release of that parent.
    pub(crate) fn register(self: &Arc<Self>) -> OwnerLease {
        self.try_register()
            .expect("an admitted parent must still own its drain slot")
    }

    pub(crate) fn try_register(self: &Arc<Self>) -> Option<OwnerLease> {
        let mut owners = self.owners.lock().unwrap();
        if owners.sealed {
            return None;
        }
        owners.active += 1;
        Some(OwnerLease(self.clone()))
    }

    fn seal_if_drained(&self) -> usize {
        let mut owners = self.owners.lock().unwrap();
        if owners.active == 0 && self.is_shutting_down() {
            owners.sealed = true;
        }
        owners.active
    }

    /// Waits up to `budget` for every owner to finish and returns how many
    /// have not: those may commit their store work without its audit record.
    pub(crate) async fn drain(&self, budget: Duration) -> usize {
        let empty = async {
            loop {
                let changed = self.changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                if self.seal_if_drained() == 0 {
                    return;
                }
                changed.await;
            }
        };
        let _ = tokio::time::timeout(budget, empty).await;
        let unfinished = self.seal_if_drained();
        if unfinished != 0 {
            tracing::error!(
                event = "application_owner_shutdown_unfinalized",
                count = unfinished,
                "detached mutation owners did not finish within the shutdown budget; their store work may commit without its audit record"
            );
        }
        unfinished
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn drain_waits_for_leases_and_reports_those_left_at_the_deadline() {
        let drain = Arc::new(OwnerDrain::default());
        assert_eq!(drain.drain(Duration::from_millis(10)).await, 0);
        let first = drain.register();
        let second = drain.register();
        // The deadline passes with both owners unfinished.
        assert_eq!(drain.drain(Duration::from_millis(20)).await, 2);
        drop(first);
        assert_eq!(drain.drain(Duration::from_millis(20)).await, 1);
        // A drain in progress ends as soon as the last owner finishes.
        let waiting = drain.clone();
        let drained = tokio::spawn(async move { waiting.drain(Duration::from_secs(30)).await });
        tokio::task::yield_now().await;
        assert!(!drained.is_finished());
        drop(second);
        assert_eq!(drained.await.unwrap(), 0);
        // Waiting for owners alone does not stop future background batches.
        assert!(!drain.is_shutting_down());
        drain.begin_shutdown();
        assert!(drain.is_shutting_down());
        // An admitted mutation that starts during shutdown is counted again.
        let late = drain.register();
        assert_eq!(drain.drain(Duration::from_millis(10)).await, 1);
        drop(late);
        assert_eq!(drain.drain(Duration::from_millis(10)).await, 0);
        assert!(drain.try_register().is_none());
    }
}

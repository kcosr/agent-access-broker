//! Admission is independent of disk/network progress. The byte permits live
//! through the final commit or abandonment, including in-flight retries.
use super::*;
use std::sync::atomic::AtomicU64;

const MIB: usize = 1024 * 1024;
pub(super) const REVEAL_WAIT: Duration = Duration::from_secs(1);
pub(super) const REVEAL_SLOTS: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Lane {
    Normal,
    Completion,
    Refusal,
    Privileged,
    Reveal,
}

impl Lane {
    pub(super) fn deferred(record: &AuditRecord) -> Self {
        if record.decision == Decision::Deny
            || record
                .reason_code
                .as_ref()
                .is_some_and(|code| matches!(code.as_str(), "rate_limited" | "concurrency_limited"))
        {
            Self::Refusal
        } else {
            Self::Normal
        }
    }
}

// Per process across overlapping reloads. Each class can progress even
// when the other queues are full, including during a flood of refusals.
pub(super) struct Budget {
    bytes: [Arc<Semaphore>; 5],
}
impl Default for Budget {
    fn default() -> Self {
        Self {
            bytes: [24, 16, 4, 16, 4].map(|mib| Arc::new(Semaphore::new(mib * MIB))),
        }
    }
}

#[derive(Default)]
struct Size(usize);
impl Write for Size {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        if self.0 > 16 * MIB {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[derive(Default)]
struct Pending {
    entries: BTreeMap<u64, Instant>,
    bytes: usize,
    last_success_at: Option<String>,
}

// Even a blocked stderr must not tie up a request or the writer. One bounded
// channel per process carries only correlation data, never the event body.
type Diagnostic = Box<dyn FnOnce() + Send>;

fn reporter() -> &'static std::sync::mpsc::SyncSender<Diagnostic> {
    static REPORTER: OnceLock<std::sync::mpsc::SyncSender<Diagnostic>> = OnceLock::new();
    REPORTER.get_or_init(|| {
        let (sender, receiver) = std::sync::mpsc::sync_channel::<Diagnostic>(16);
        // If a diagnostic thread cannot be created, the disconnected channel
        // drops notices. Delivery counters and recovery summaries still work.
        let _ = thread::Builder::new()
            .name("audit-diagnostics".into())
            .spawn(move || {
                for emit in receiver {
                    emit();
                }
            });
        sender
    })
}

pub(super) fn report(emit: impl FnOnce() + Send + 'static) {
    let dispatch = tracing::dispatcher::get_default(Clone::clone);
    let _ = reporter().try_send(Box::new(move || {
        tracing::dispatcher::with_default(&dispatch, emit)
    }));
}

#[cfg(test)]
pub(super) fn flush_diagnostics() {
    let (send, done) = std::sync::mpsc::channel();
    reporter()
        .send(Box::new(move || send.send(()).unwrap()))
        .unwrap();
    done.recv_timeout(Duration::from_secs(5))
        .expect("diagnostic barrier");
}

#[derive(Default)]
pub(super) struct Delivery {
    notice_at: Mutex<[Option<Instant>; 5]>,
    pending: Mutex<Pending>,
    sequence: AtomicU64,
    retries: AtomicU64,
    dropped: AtomicU64,
    uncertain: AtomicU64,
    privileged: AtomicU64,
    refusals: AtomicU64,
    completions: AtomicU64,
    overload: AtomicU64,
    oversize: AtomicU64,
}

pub(super) struct Ticket {
    owner: Arc<Delivery>,
    id: u64,
    _slot: OwnedSemaphorePermit,
    bytes: OwnedSemaphorePermit,
    pub(super) lane: Lane,
}

impl Drop for Ticket {
    fn drop(&mut self) {
        let mut pending = self.owner.pending.lock().unwrap();
        pending.entries.remove(&self.id);
        pending.bytes -= self.bytes.num_permits();
    }
}

impl Delivery {
    pub(super) fn start() -> Self {
        let _ = reporter();
        Self::default()
    }

    fn notify_loss(&self, lane: Lane, uncertain: bool, event: &StampedAuditRecord) {
        let Ok(mut timestamps) = self.notice_at.try_lock() else {
            return;
        };
        let last = &mut timestamps[lane as usize];
        if last.is_some_and(|at| at.elapsed() < Duration::from_secs(1)) {
            return;
        }
        *last = Some(Instant::now());
        drop(timestamps);
        let record = &event.record;
        let privileged = matches!(lane, Lane::Privileged | Lane::Reveal);
        let node: String = event.node_id.chars().take(128).collect();
        let request: String = record.broker_request_id.chars().take(128).collect();
        let audit_id = event.audit_id.clone();
        let operation: String = if privileged {
            record.action.chars().take(128).collect()
        } else {
            "request".into()
        };
        report(move || {
            tracing::error!(
                event = "audit_event_lost",
                nodeId = node,
                auditId = audit_id,
                brokerRequestId = request,
                operation,
                privileged,
                uncertain,
            );
        });
    }

    pub(super) fn admit(
        self: &Arc<Self>,
        budget: &Budget,
        slots: &Arc<Semaphore>,
        lane: Lane,
        record: &StampedAuditRecord,
    ) -> Option<Ticket> {
        let Ok(slot) = Arc::clone(slots).try_acquire_owned() else {
            self.overloaded(lane, record);
            return None;
        };
        // Count without allocating a second serialized copy of the record.
        let mut size = Size::default();
        if serde_json::to_writer(&mut size, record).is_err() {
            self.oversize.fetch_add(1, Ordering::Relaxed);
            self.lost(lane, false, record);
            return None;
        }
        let charge = size.0.max(std::mem::size_of::<StampedAuditRecord>());
        let Ok(bytes) =
            Arc::clone(&budget.bytes[lane as usize]).try_acquire_many_owned(charge as u32)
        else {
            self.overloaded(lane, record);
            return None;
        };
        let mut pending = self.pending.lock().unwrap();
        let id = self.sequence.fetch_add(1, Ordering::Relaxed);
        pending.entries.insert(id, Instant::now());
        pending.bytes += charge;
        Some(Ticket {
            owner: self.clone(),
            id,
            _slot: slot,
            bytes,
            lane,
        })
    }

    fn overloaded(&self, lane: Lane, record: &StampedAuditRecord) {
        self.overload.fetch_add(1, Ordering::Relaxed);
        self.lost(lane, false, record);
    }

    pub(super) fn lost(&self, lane: Lane, uncertain: bool, record: &StampedAuditRecord) {
        self.notify_loss(lane, uncertain, record);
        if uncertain {
            self.uncertain.fetch_add(1, Ordering::Relaxed);
            return;
        }
        match lane {
            Lane::Privileged | Lane::Reveal => &self.privileged,
            Lane::Completion => &self.completions,
            Lane::Refusal => &self.refusals,
            Lane::Normal => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                return;
            }
        }
        .fetch_add(1, Ordering::Relaxed);
        self.dropped.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn retry(&self, n: usize) {
        self.retries.fetch_add(n as u64, Ordering::Relaxed);
    }
    pub(super) fn success(&self) {
        self.pending.lock().unwrap().last_success_at = Some(Utc::now().to_rfc3339());
    }
    pub(super) fn losses(&self) -> (u64, u64) {
        (
            self.dropped.load(Ordering::Relaxed),
            self.uncertain.load(Ordering::Relaxed),
        )
    }
    pub(super) fn pending_totals(&self) -> (usize, usize) {
        let pending = self.pending.lock().unwrap();
        (pending.entries.len(), pending.bytes)
    }

    pub(super) fn status(&self, healthy: bool) -> Value {
        let pending = self.pending.lock().unwrap();
        let age = pending
            .entries
            .first_key_value()
            .map(|(_, at)| at.elapsed().as_millis() as u64);
        json!({
            "healthy": healthy,
            "pending": pending.entries.len(), "pendingBytes": pending.bytes,
            "oldestPendingMs": age, "lastSuccessAt": pending.last_success_at,
            "retries": self.retries.load(Ordering::Relaxed), "dropped": self.dropped.load(Ordering::Relaxed),
            "uncertain": self.uncertain.load(Ordering::Relaxed),
            "droppedPrivileged": self.privileged.load(Ordering::Relaxed),
            "droppedRefusals": self.refusals.load(Ordering::Relaxed),
            "droppedCompletions": self.completions.load(Ordering::Relaxed),
            "droppedOverload": self.overload.load(Ordering::Relaxed), "droppedOversize": self.oversize.load(Ordering::Relaxed)
        })
    }
}

pub(super) fn gap(node_id: &str, dropped: u64, uncertain: u64) -> StampedAuditRecord {
    let id = new_broker_request_id();
    StampedAuditRecord::new(
        AuditRecord {
            required_actions: vec![],
            search_authorization: None,
            timestamp: Utc::now().to_rfc3339(),
            agent_request_id: id.clone(),
            broker_request_id: id,
            config_generation: None,
            policy_generation: None,
            principal: "broker".into(),
            principal_subject: None,
            groups: vec![],
            service: "broker".into(),
            action: "audit.gap".into(),
            resource_scopes: Default::default(),
            matched_grant: None,
            credential_mode: None,
            credential_connection: None,
            decision: Decision::Error,
            reason_code: None,
            upstream_status: None,
            upstream_duration_ms: None,
            object_ids: None,
            identity_source: None,
            caller_id: None,
            source: SourceContext::unknown(),
            execution_context: None,
            audit_inputs: vec![],
            provider_audit: Some(json!({"dropped": dropped, "uncertain": uncertain})),
        },
        node_id,
    )
}

impl BrokerRuntime {
    /// Bind local audit exclusivity to the storage lifetime on this process.
    pub fn retain_audit_lock(&self, locks: &crate::StateLockSet) {
        if let Some(lock) = self
            .audit
            .writer
            .as_ref()
            .and_then(|writer| writer.state_lock.upgrade())
        {
            lock.get_or_init(|| self.audit_registry.retain_writer_lock(locks));
        }
    }

    /// Independent audit delivery state for administrative status responses.
    pub fn audit_delivery_status(&self) -> Value {
        let Some(writer) = self.audit.writer.as_ref() else {
            return Value::Null;
        };
        writer
            .delivery
            .status(writer.health.recorded().is_empty() && !writer.sender.is_closed())
    }

    pub fn shares_audit_writer(&self, other: &Self) -> bool {
        matches!((&self.audit.writer, &other.audit.writer), (Some(a),Some(b)) if Arc::ptr_eq(a,b))
    }

    #[cfg(any(test, feature = "test-support"))]
    pub async fn flush_audit_for_tests(&self) {
        if let Some(writer) = self.audit.writer.clone() {
            tokio::task::spawn_blocking(move || writer.flush_for_tests())
                .await
                .unwrap();
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone)]
struct TestWriter {
    handle: Weak<AuditWriterHandle>,
    exit: tokio::sync::watch::Receiver<()>,
}

#[cfg(any(test, feature = "test-support"))]
fn writers() -> &'static Mutex<BTreeMap<PathBuf, Vec<TestWriter>>> {
    static WRITERS: OnceLock<Mutex<BTreeMap<PathBuf, Vec<TestWriter>>>> = OnceLock::new();
    WRITERS.get_or_init(Default::default)
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn register(writer: &Arc<AuditWriterHandle>) {
    let path = PathBuf::from(&writer.config.path_label);
    let mut map = writers().lock().unwrap();
    map.retain(|_, v| {
        v.retain(|w| w.exit.has_changed().is_ok());
        !v.is_empty()
    });
    map.entry(path).or_default().push(TestWriter {
        handle: Arc::downgrade(writer),
        exit: writer.exit.clone(),
    });
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn flush_for_tests(path: &Path) {
    let registered = writers()
        .lock()
        .unwrap()
        .get(path)
        .cloned()
        .unwrap_or_default();
    let deadline = Instant::now() + Duration::from_secs(10);
    for writer in registered {
        if let Some(handle) = writer.handle.upgrade() {
            handle.flush_for_tests();
            continue;
        }
        // Reload and failed startup can drop the last sender before the final
        // append. Only the writer thread closing its exit channel proves it
        // has closed storage and released the file lock.
        while writer.exit.has_changed().is_ok() {
            assert!(
                Instant::now() < deadline,
                "retired audit writer did not exit"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

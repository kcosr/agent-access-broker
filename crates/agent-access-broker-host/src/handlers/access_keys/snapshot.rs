//! Trusted bulk export. Only the scope and aggregate counts enter telemetry.
use super::{
    AppState, HeaderMap, IdentityFailure, ReasonCode, Resolution, ResolutionCaller, Response, Slot,
    answer, reauthenticate,
};
use agent_access_core::{
    AccessKeySnapshotError, AccessKeySnapshotLimits, deserialize_object_only,
    is_valid_execution_context_value,
};
use serde::Deserialize;
use std::time::{Duration, Instant};

pub(super) const REQUEST_BODY_CAP: usize = 8192;
const MAX_REQUEST_TYPES: usize = 64;

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
struct Request {
    version: u32,
    scope: Scope,
}
deserialize_object_only!(Request);

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
struct Scope {
    types: Vec<String>,
    origins: Vec<String>,
}
deserialize_object_only!(Scope);

impl Request {
    fn types(mut self) -> Option<Vec<String>> {
        self.scope.types.sort_unstable();
        self.scope.origins.sort_unstable();
        (self.version == 1
            && self.scope.origins == ["administrator", "portal"]
            && (1..=MAX_REQUEST_TYPES).contains(&self.scope.types.len())
            && self
                .scope
                .types
                .iter()
                .all(|name| is_valid_execution_context_value(name))
            && self.scope.types.windows(2).all(|pair| pair[0] != pair[1]))
        .then_some(self.scope.types)
    }
}

/// Keep the bulk pool slot for as long as the transport owns these bytes.
struct ExportBody {
    bytes: Vec<u8>,
    _permit: Slot,
}

impl AsRef<[u8]> for ExportBody {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

enum ExportFailure {
    Caller(IdentityFailure),
    Snapshot(AccessKeySnapshotError),
}

pub(super) async fn export(
    state: &AppState,
    resolution: &Resolution,
    admitted_caller: ResolutionCaller,
    headers: HeaderMap,
    body: &[u8],
    permit: Slot,
) -> Response {
    let Some(types) = serde_json::from_slice::<Request>(body)
        .ok()
        .and_then(Request::types)
    else {
        return resolution.refuse(
            ReasonCode::InputInvalid,
            "invalid access key snapshot request or scope",
        );
    };
    let started = Instant::now();
    let timeout = Duration::from_millis(
        resolution
            .snapshot
            .runtime
            .limits()
            .access_key_snapshots
            .timeout_ms
            .into(),
    );
    let deadline = started + timeout;
    let reloadable = state.reloadable.clone();
    let work = crate::state::spawn_with_permit(async move {
        // Pin the policy, credential grant, evaluation time and database view
        // under the configuration publication gate. Scanning takes no such gate.
        let requested_types = &types;
        let prepared = reloadable
            .with_current_caller_security(move |current| async move {
                let caller = reauthenticate(&current, &headers, admitted_caller.name())?;
                let allowed = caller.snapshot_types()?;
                let covered: Vec<_> = requested_types
                    .iter()
                    .filter(|name| allowed.contains(name))
                    .cloned()
                    .collect();
                if covered.is_empty() {
                    return Err(IdentityFailure::CallerAccessKeySnapshotDenied);
                }
                let budgets = &current.runtime.limits().access_key_snapshots;
                let limits = AccessKeySnapshotLimits {
                    max_bytes: budgets.max_bytes as usize,
                    max_entries: budgets.max_entries as usize,
                    max_candidates: budgets.max_candidates as usize,
                    deadline: deadline
                        .min(started + Duration::from_millis(budgets.timeout_ms.into())),
                };
                if Instant::now() >= limits.deadline {
                    return Ok(Err(AccessKeySnapshotError::DeadlineExceeded));
                }
                let cut = current.runtime.begin_access_key_resolution_snapshot().await;
                if Instant::now() >= limits.deadline {
                    return Ok(Err(AccessKeySnapshotError::DeadlineExceeded));
                }
                Ok(cut
                    .map(|cut| {
                        (
                            cut,
                            covered,
                            limits,
                            current.state_locks.clone(),
                            caller.name().to_owned(),
                        )
                    })
                    .map_err(AccessKeySnapshotError::Store))
            })
            .await;
        let (cut, covered, limits, _state_locks, caller) = prepared
            .map_err(ExportFailure::Caller)?
            .map_err(ExportFailure::Snapshot)?;
        let (body, entries) = cut
            .export(&types, &covered, limits)
            .await
            .map_err(ExportFailure::Snapshot)?;
        tracing::info!(
            event = "access_key_snapshot_exported",
            caller,
            covered_types = ?covered,
            entry_count = entries,
            elapsed_ms = started.elapsed().as_millis() as u64,
        );
        Ok(axum::body::Bytes::from_owner(ExportBody {
            bytes: body,
            _permit: permit,
        }))
    });
    let result = match tokio::time::timeout_at(deadline.into(), work).await {
        Ok(Ok(result)) => result,
        Ok(Err(_)) => {
            return resolution.error(
                ReasonCode::ManagedStoreUnavailable,
                "access key snapshot worker is unavailable",
            );
        }
        Err(_) => Err(ExportFailure::Snapshot(
            AccessKeySnapshotError::DeadlineExceeded,
        )),
    };
    match result {
        Ok(body) => answer(body),
        Err(ExportFailure::Caller(failure)) => resolution.caller_failure(failure),
        Err(ExportFailure::Snapshot(AccessKeySnapshotError::Incomplete)) => resolution.error(
            ReasonCode::SnapshotIncomplete,
            "an eligible access key lacks a cache fingerprint",
        ),
        Err(ExportFailure::Snapshot(AccessKeySnapshotError::CapacityExceeded)) => resolution.error(
            ReasonCode::SnapshotCapacityExceeded,
            "the complete access key snapshot exceeds its configured capacity",
        ),
        Err(ExportFailure::Snapshot(AccessKeySnapshotError::DeadlineExceeded)) => resolution.error(
            ReasonCode::SnapshotTimeout,
            "access key snapshot exceeded its execution deadline",
        ),
        Err(ExportFailure::Snapshot(AccessKeySnapshotError::Store(_))) => resolution.error(
            ReasonCode::ManagedStoreUnavailable,
            "access key snapshot store is unavailable",
        ),
    }
}

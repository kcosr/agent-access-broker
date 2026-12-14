//! Ordered membership writes, with a receipt for the batch as a whole.
use super::*;
use std::future::Future;
use tokio::time::{Instant as Deadline, sleep_until};

const RESERVE: Duration = Duration::from_millis(250);
const STAGE: &str = "watcher_update";

enum Stop {
    Check(WatcherCheckError),
    Write(JiraBackendError),
    Reserve,
}

impl Stop {
    fn row(&self) -> (&'static str, &'static str) {
        use JiraBackendError as E;
        match self {
            Self::Reserve => ("not_attempted", "deadline_reserve"),
            Self::Check(WatcherCheckError::Changed) => ("not_attempted", "issue_changed"),
            Self::Check(WatcherCheckError::Backend(error)) => (
                "not_attempted",
                match error {
                    E::Credential(error) if agent_access_atlassian::is_transfer_refusal(error) => {
                        "owner_unavailable"
                    }
                    E::Unauthorized | E::Credential(_) | E::Unroutable(_) => "credential_failed",
                    E::RateLimited(_) => "rate_limited",
                    _ => "issue_check_failed",
                },
            ),
            Self::Write(error) => match error {
                E::Credential(error) if agent_access_atlassian::is_transfer_refusal(error) => {
                    ("not_sent", "owner_unavailable")
                }
                E::Unauthorized | E::Credential(_) | E::Unroutable(_) => {
                    ("not_applied", "credential_failed")
                }
                E::Forbidden => ("not_applied", "permission_denied"),
                E::NotFound => ("not_applied", "issue_or_account_unavailable"),
                E::RateLimited(_) => ("not_applied", "rate_limited"),
                E::HttpStatus(400 | 422) => ("not_applied", "input_rejected"),
                E::HttpStatus(400..=499) => ("not_applied", "upstream_rejected"),
                // change_watcher returns bare Protocol only for local URL construction
                // or allowlist refusal. A redirect and an invalid acknowledgement have
                // distinct errors (Redirected and AcceptedUnreadable).
                E::Protocol(_) => ("not_applied", "request_blocked"),
                E::NotSent { timed_out: false } => ("not_sent", "connect_failed"),
                E::NotSent { timed_out: true } => ("not_sent", "upstream_timeout"),
                E::Timeout | E::NoResponse { timed_out: true } => ("unknown", "upstream_timeout"),
                E::AcceptedUnreadable(_) => ("applied_unverified", "invalid_success"),
                _ => ("unknown", "upstream_uncertain"),
            },
        }
    }

    fn stage(&self) -> &'static str {
        match self {
            Self::Reserve => "deadline_reserve",
            Self::Check(_) => "issue_check",
            Self::Write(_) => "watcher_write",
        }
    }

    fn first_error(self) -> ProviderError {
        match self {
            Self::Reserve => ProviderError::error(
                ReasonCode::OperationFailed,
                "Insufficient time remains for a watcher request",
            ),
            Self::Check(check) => check.into_provider_error(),
            Self::Write(JiraBackendError::NotFound) => ProviderError::error(
                ReasonCode::UpstreamFailed,
                "Jira could not resolve the issue or watcher account",
            ),
            Self::Write(JiraBackendError::HttpStatus(status @ (400 | 422))) => ProviderError::deny(
                ReasonCode::InputInvalid,
                "Jira rejected the watcher request",
            )
            .with_upstream(Some(status), None),
            Self::Write(error) => jira_backend_error(error),
        }
    }

    fn into_error(self, accepted: usize, mut result: Value, locators: &Value) -> ProviderError {
        let (status, _) = self.row();
        if status == "applied_unverified" {
            return ProviderError::error(
                ReasonCode::MutationVerificationFailed,
                "Jira returned an invalid watcher acknowledgement",
            )
            .with_result(result)
            .with_mutation_receipt(MutationReceipt::applied_unverified(STAGE, locators.clone()));
        }
        let error = self.first_error();
        if accepted > 0 {
            if agent_access_atlassian::is_transfer_refusal(&error) {
                return error
                    .with_result(result)
                    .with_mutation_receipt(MutationReceipt::unknown());
            }
            let partial = ProviderError::error(
                ReasonCode::UpstreamFailed,
                "The watcher batch stopped before completion",
            )
            .with_result(result);
            if error.reason_code() == ReasonCode::UpstreamRateLimited {
                return partial.partially_applied_before_throttling(
                    "jira",
                    STAGE,
                    locators.clone(),
                );
            }
            return partial.with_mutation_receipt(MutationReceipt::unknown());
        }

        // Preserve bounded SDK throttle/cooldown details (including OAuth
        // refresh failures), without passing arbitrary upstream results on.
        if let Some(details) = error.result.as_deref() {
            for field in ["limitScope", "service", "retryAfterSeconds", "retryAt"] {
                if let Some(value) = details.get(field) {
                    result[field] = value.clone();
                }
            }
        }
        let error = error.with_result(result);
        match status {
            "unknown" => error.with_mutation_receipt(MutationReceipt::unknown()),
            "not_sent" => error.with_mutation_receipt(MutationReceipt::not_applied()),
            _ => error,
        }
    }
}

fn batch_result(
    operation: &str,
    issue: &Value,
    accounts: &[String],
    stop: Option<(usize, (&str, &str))>,
) -> Value {
    let items = accounts
        .iter()
        .enumerate()
        .map(|(index, id)| match stop {
            Some((failed, (status, reason))) if failed == index => {
                json!({"accountId":id, "status":status, "reason":reason})
            }
            Some((failed, _)) if index > failed => {
                json!({"accountId":id, "status":"not_attempted"})
            }
            _ => json!({"accountId":id, "status":"accepted"}),
        })
        .collect::<Vec<_>>();
    let status = match stop {
        None => "complete",
        Some((0, _)) => "failed",
        Some(_) => "partial",
    };
    json!({"operation":operation,"issue":issue,"status":status,"items":items})
}

fn check_result_budget(
    operation: &str,
    issue: &Value,
    accounts: &[String],
    locators: &Value,
    limit: u64,
) -> Result<(), ProviderError> {
    // A stop at the first item maximizes the suffix of "not_attempted"
    // rows. Additional "accepted" rows shorten even the "partial" result.
    // The two largest result shapes are mutually exclusive: a receipt with
    // issue locators, and SDK throttling with the maximum wait.
    let mut unverified = batch_result(
        operation,
        issue,
        accounts,
        Some((0, ("applied_unverified", "invalid_success"))),
    );
    MutationReceipt::applied_unverified(STAGE, locators.clone()).write_into(&mut unverified);
    enforce_result_size(&unverified, limit)?;
    let throttled = batch_result(
        operation,
        issue,
        accounts,
        Some((0, ("not_applied", "credential_failed"))),
    );
    let error = ProviderError::error(ReasonCode::UpstreamRateLimited, "Watcher budget check")
        .with_result(throttled)
        .with_upstream_rate_limit(
            "jira",
            Some(UpstreamRetryAfter::after_seconds(
                UPSTREAM_RETRY_AFTER_MAX_SECONDS,
            )),
        );
    enforce_result_size(
        error
            .result
            .as_deref()
            .expect("SDK supplies a throttle result"),
        limit,
    )
}

#[derive(Clone, Copy)]
struct BatchTime {
    cutoff: Option<Deadline>,
    request_timeout: Duration,
}

enum Expiry {
    BeforeRequest,
    Reserve,
    RequestTimeout,
}

impl BatchTime {
    fn new(deadline: Option<Deadline>, request_timeout: Duration) -> Self {
        Self {
            cutoff: deadline.map(|d| d.checked_sub(RESERVE).unwrap_or_else(Deadline::now)),
            request_timeout,
        }
    }

    // Polling the request can dispatch after credential presentation or a 401
    // recovery. At simultaneous readiness prefer the deadline and treat an
    // in-flight write conservatively.
    async fn run<T>(&self, request: impl Future<Output = T>) -> Result<T, Expiry> {
        let now = Deadline::now();
        if self.cutoff.is_some_and(|cutoff| cutoff <= now) {
            return Err(Expiry::BeforeRequest);
        }
        let end = now + self.request_timeout;
        let (deadline, expiry) = match self.cutoff {
            Some(cutoff) if cutoff <= end => (cutoff, Expiry::Reserve),
            _ => (end, Expiry::RequestTimeout),
        };
        tokio::select! {
            biased;
            _ = sleep_until(deadline) => Err(expiry),
            value = request => Ok(value),
        }
    }

    async fn check<C>(
        &self,
        check: impl Future<Output = Result<C, WatcherCheckError>>,
    ) -> Result<C, Stop> {
        self.run(check)
            .await
            .map_err(|expiry| match expiry {
                Expiry::BeforeRequest | Expiry::Reserve => Stop::Reserve,
                Expiry::RequestTimeout => {
                    Stop::Check(WatcherCheckError::Backend(JiraBackendError::Timeout))
                }
            })?
            .map_err(Stop::Check)
    }

    async fn write<W>(
        &self,
        write: impl Future<Output = Result<W, JiraBackendError>>,
    ) -> Result<W, Stop> {
        self.run(write)
            .await
            .map_err(|expiry| match expiry {
                Expiry::BeforeRequest => Stop::Reserve,
                Expiry::Reserve | Expiry::RequestTimeout => {
                    Stop::Write(JiraBackendError::NoResponse { timed_out: true })
                }
            })?
            .map_err(Stop::Write)
    }
}

pub(super) async fn execute(
    provider: &JiraProvider,
    request: &ProviderInvocation,
    issue: &JiraIssueMetadata,
    credential: &AtlassianCredential,
    accounts: &[String],
    key_check_ms: u64,
) -> Result<ProviderResult, ProviderError> {
    let started = Instant::now();
    let duration = || Some(key_check_ms.saturating_add(elapsed_ms(started)));
    let with_duration = |error: ProviderError| {
        let status = error.upstream_status;
        error.with_upstream(status, duration())
    };
    let time = BatchTime::new(
        current_provider_finalization().and_then(|ctx| ctx.deadline()),
        Duration::from_millis(provider.limits.request_timeout_ms),
    );
    let confirm = || confirm_execution_issue(provider, &issue.id, issue, credential);
    // The lookup credential may see a canonical issue the execution credential
    // cannot see. Admit its metadata into batch results only after this check.
    let confirmed = time
        .check(confirm())
        .await
        .map_err(Stop::first_error)
        .map_err(with_duration)?;
    require_expected_id(&confirmed.value, request.inputs()).map_err(with_duration)?;
    let issue_value = issue_metadata_result(issue, &provider.config);
    let locators = json!({"issueId":issue.id, "issueKey":issue.key});
    let action = request.action();
    check_result_budget(
        action,
        &issue_value,
        accounts,
        &locators,
        provider.limits.max_upstream_response_bytes,
    )
    .map_err(with_duration)?;
    let mut stopped = None;
    for (index, account) in accounts.iter().enumerate() {
        let change = async {
            if index > 0 {
                time.check(confirm()).await?;
            }
            time.write(provider.backend.change_watcher(
                &issue.id,
                account,
                action == ADD,
                credential,
            ))
            .await
        };
        if let Err(error) = change.await {
            stopped = Some((index, error));
            break;
        }
    }
    let result = batch_result(
        action,
        &issue_value,
        accounts,
        stopped.as_ref().map(|(index, stop)| (*index, stop.row())),
    );
    let mut counts = BTreeMap::<&str, usize>::new();
    for item in result["items"].as_array().expect("batch items") {
        *counts
            .entry(item["status"].as_str().expect("item status"))
            .or_default() += 1;
    }
    let audit = json!({"provider":"jira", "operation":action, "issueKey":issue.key,
        "project":issue.project, "status":result["status"], "counts":counts,
        "failureStage":stopped.as_ref().map(|(_,stop)|stop.stage()),
        "credentialMode":request.credential_mode(),
        "egressProxy":provider.backend.egress_proxy_audit(credential)});
    if let Some((accepted, stop)) = stopped {
        let error = stop.into_error(accepted, result, &locators);
        return Err(with_duration(error)
            .with_audit(audit)
            .with_object_ids(locators));
    }
    Ok(ProviderResult::new(result)
        .with_presentation_recovery_receipt(MutationReceipt::applied())
        .with_audit(audit)
        .with_upstream(Some(204), duration())
        .with_object_ids(locators))
}

#[cfg(test)]
mod tests;

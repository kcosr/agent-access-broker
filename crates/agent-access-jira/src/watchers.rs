//! Watcher operations pin the immutable issue ID and its authorized project
//! during scope resolution. The lookup and execution credentials may differ.
use super::*;

pub(super) mod descriptor;
#[cfg(test)]
mod identity_tests;
mod read;
mod write;

pub(super) const SEARCH: &str = "issue.watcher.candidate.search";
pub(super) const LIST: &str = "issue.watcher.list";
pub(super) const ADD: &str = "issue.watcher.add";
pub(super) const REMOVE: &str = "issue.watcher.remove";

pub(super) fn is_watcher_action(action: &str) -> bool {
    matches!(action, SEARCH | LIST | ADD | REMOVE)
}

pub(super) struct Inputs {
    locator: IssueLocator,
    operation: Operation,
}

enum Operation {
    Read {
        query: Option<String>,
        start_at: u32,
        max_results: u32,
    },
    Write(Vec<String>),
}

fn invalid(message: &'static str) -> ProviderError {
    ProviderError::deny(ReasonCode::InputInvalid, message)
}

pub(super) fn parse(action: &str, value: &Value) -> Result<Inputs, ProviderError> {
    let inputs = value
        .as_object()
        .ok_or_else(|| invalid("Jira watcher inputs must be an object"))?;
    let extra: &[&str] = match action {
        SEARCH => &["query", "startAt", "maxResults"],
        LIST => &["startAt", "maxResults"],
        ADD | REMOVE => &["accountIds"],
        _ => return Err(invalid("Unknown Jira watcher action")),
    };
    if inputs.keys().any(|key| {
        !matches!(key.as_str(), "issue" | "expectedIssueId") && !extra.contains(&key.as_str())
    }) {
        return Err(invalid("Jira watcher inputs contain an unknown field"));
    }
    let locator = issue_locator_from_key(
        value["issue"]
            .as_str()
            .ok_or_else(|| invalid("Jira watcher inputs require an issue key"))?,
    )?;
    if inputs
        .get("expectedIssueId")
        .is_some_and(|id| !id.as_str().is_some_and(valid_bounded_numeric_id))
    {
        return Err(invalid(
            "Jira expectedIssueId must be a positive decimal issue ID",
        ));
    }
    let operation = if matches!(action, ADD | REMOVE) {
        Operation::Write(parse_accounts(value)?)
    } else {
        parse_read(action, value)?
    };
    Ok(Inputs { locator, operation })
}

fn parse_accounts(value: &Value) -> Result<Vec<String>, ProviderError> {
    let accounts = value["accountIds"]
        .as_array()
        .filter(|ids| (1..=10).contains(&ids.len()))
        .ok_or_else(|| invalid("Jira watcher changes require 1 to 10 account IDs"))?;
    let mut ids = Vec::with_capacity(accounts.len());
    for value in accounts {
        let id = value
            .as_str()
            .filter(|id| valid_account_id(id))
            .ok_or_else(|| invalid("Jira watcher account ID is invalid"))?;
        if ids.iter().any(|prior| prior == id) {
            return Err(invalid("Jira watcher account IDs must be distinct"));
        }
        ids.push(id.to_owned());
    }
    Ok(ids)
}

fn parse_read(action: &str, value: &Value) -> Result<Operation, ProviderError> {
    let number = |field: &str, default| match value.get(field) {
        None => Ok(default),
        Some(n) => n
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| invalid("Jira watcher paging requires nonnegative integers")),
    };
    let start_at = number("startAt", 0)?;
    let max_results = number("maxResults", 25)?;
    if !(1..=50).contains(&max_results) || (action == SEARCH && start_at >= 1000) {
        return Err(invalid(
            "Jira watcher paging is outside the supported range",
        ));
    }
    let query = if action == SEARCH {
        let query = value["query"]
            .as_str()
            .filter(|query| !query.chars().any(char::is_control))
            .map(str::trim)
            .filter(|query| query.len() <= 128 && query.chars().nth(1).is_some())
            .ok_or_else(|| {
                invalid("Jira watcher search requires at least 2 characters, at most 128 bytes, and no control characters")
            })?;
        Some(query.to_owned())
    } else {
        None
    };
    Ok(Operation::Read {
        query,
        start_at,
        max_results,
    })
}

pub(super) async fn resolve(
    provider: &JiraProvider,
    request: &ScopeRequest<'_>,
    credential: Option<&AtlassianCredential>,
) -> Result<ScopeResolution, ProviderError> {
    let inputs = parse(request.action(), request.inputs())?;
    let credential = credential.ok_or_else(|| {
        ProviderError::deny(
            ReasonCode::CredentialNotProvisioned,
            "lookup credential is not provisioned",
        )
    })?;
    let metadata = provider
        .backend
        .issue_metadata(&inputs.locator.issue_key, credential)
        .await
        .map_err(jira_backend_error)?
        .value;
    let scopes = issue_scopes_from_metadata(&metadata)?;
    if !valid_bounded_numeric_id(&metadata.id) {
        return Err(ProviderError::error(
            ReasonCode::UpstreamProtocolFailed,
            "Jira issue response did not include a valid issue ID",
        ));
    }
    Ok(ScopeResolution::resources(scopes).with_state(ProviderState::new(metadata)))
}

pub(super) enum WatcherCheckError {
    Changed,
    Backend(JiraBackendError),
}

impl WatcherCheckError {
    pub(super) fn into_provider_error(self) -> ProviderError {
        match self {
            Self::Changed => ProviderError::deny(
                ReasonCode::ScopeUnresolved,
                "Jira issue identity or project changed",
            ),
            Self::Backend(error) => jira_backend_error(error),
        }
    }
}

/// Reads only metadata with the selected credential. Nothing from a newly
/// discovered issue or project is returned on a mismatch.
pub(super) async fn confirm_execution_issue(
    provider: &JiraProvider,
    lookup: &str,
    pinned: &JiraIssueMetadata,
    credential: &AtlassianCredential,
) -> Result<JiraBackendResponse<JiraIssueMetadata>, WatcherCheckError> {
    let response = provider
        .backend
        .issue_metadata(lookup, credential)
        .await
        .map_err(WatcherCheckError::Backend)?;
    if &response.value != pinned {
        let current = &response.value;
        if !valid_bounded_numeric_id(&current.id)
            || !is_issue_key(&current.key)
            || issue_key_project(&current.key) != current.project
        {
            return Err(WatcherCheckError::Backend(JiraBackendError::Protocol(
                "Invalid Jira issue identity".into(),
            )));
        }
        return Err(WatcherCheckError::Changed);
    }
    Ok(response)
}

/// Compare the caller's expectation only after the execution credential
/// confirms the issue, so an invisible issue cannot confirm an ID guess.
fn require_expected_id(issue: &JiraIssueMetadata, inputs: &Value) -> Result<(), ProviderError> {
    if inputs["expectedIssueId"]
        .as_str()
        .is_some_and(|expected| expected != issue.id)
    {
        return Err(WatcherCheckError::Changed.into_provider_error());
    }
    Ok(())
}

pub(super) async fn invoke(
    provider: &JiraProvider,
    request: ProviderInvocation,
) -> Result<ProviderResult, ProviderError> {
    let pinned = ProviderState::require::<JiraIssueMetadata>(request.state())?;
    let inputs = parse(request.action(), request.inputs())?;
    ensure_authorized_issue_metadata(pinned, request.resource_scopes()?)?;
    let lookup = provider.lookup_credential(request.admitted())?;
    let key_check = confirm_execution_issue(provider, &inputs.locator.issue_key, pinned, &lookup)
        .await
        .map_err(WatcherCheckError::into_provider_error)?;
    let credential = provider.execution_credential(request.admitted())?;
    match inputs.operation {
        Operation::Read {
            query,
            start_at,
            max_results,
        } => {
            let mut issue = confirm_execution_issue(provider, &pinned.id, pinned, &credential)
                .await
                .map_err(WatcherCheckError::into_provider_error)?;
            require_expected_id(&issue.value, request.inputs())?;
            issue.duration_ms = issue.duration_ms.saturating_add(key_check.duration_ms);
            read::invoke(
                provider,
                request,
                issue,
                credential,
                query.as_deref(),
                start_at,
                max_results,
            )
            .await
        }
        Operation::Write(ids) => {
            write::execute(
                provider,
                &request,
                pinned,
                &credential,
                &ids,
                key_check.duration_ms,
            )
            .await
        }
    }
}

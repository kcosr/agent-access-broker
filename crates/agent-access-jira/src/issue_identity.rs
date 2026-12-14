//! Pin and confirm an authorized Jira issue across lookup and execution credentials.
use super::*;

pub(super) async fn resolve(
    provider: &JiraProvider,
    locator: &IssueLocator,
    credential: Option<&AtlassianCredential>,
) -> Result<ScopeResolution, ProviderError> {
    resolve_with_id_check(provider, locator, credential, worklogs::valid_id).await
}

pub(super) async fn resolve_with_id_check(
    provider: &JiraProvider,
    locator: &IssueLocator,
    credential: Option<&AtlassianCredential>,
    valid_id: fn(&str) -> bool,
) -> Result<ScopeResolution, ProviderError> {
    let credential = credential.ok_or_else(|| {
        ProviderError::deny(
            ReasonCode::CredentialNotProvisioned,
            "lookup credential is not provisioned",
        )
    })?;
    let metadata = provider
        .backend
        .issue_metadata(&locator.issue_key, credential)
        .await
        .map_err(jira_backend_error)?
        .value;
    let scopes = issue_scopes_from_metadata(&metadata)?;
    if !valid_id(&metadata.id) {
        return Err(ProviderError::error(
            ReasonCode::UpstreamProtocolFailed,
            "Jira issue response did not include a valid issue ID",
        ));
    }
    Ok(ScopeResolution::resources(scopes).with_state(ProviderState::new(metadata)))
}

pub(super) enum IssueCheckError {
    Changed,
    Backend(JiraBackendError),
}

impl IssueCheckError {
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
) -> Result<JiraBackendResponse<JiraIssueMetadata>, IssueCheckError> {
    confirm_with_id_check(provider, lookup, pinned, credential, worklogs::valid_id).await
}

pub(super) async fn confirm_with_id_check(
    provider: &JiraProvider,
    lookup: &str,
    pinned: &JiraIssueMetadata,
    credential: &AtlassianCredential,
    valid_id: fn(&str) -> bool,
) -> Result<JiraBackendResponse<JiraIssueMetadata>, IssueCheckError> {
    let response = provider
        .backend
        .issue_metadata(lookup, credential)
        .await
        .map_err(IssueCheckError::Backend)?;
    if &response.value != pinned {
        let current = &response.value;
        if !valid_id(&current.id)
            || !is_issue_key(&current.key)
            || issue_key_project(&current.key) != current.project
        {
            return Err(IssueCheckError::Backend(JiraBackendError::Protocol(
                "Invalid Jira issue identity".into(),
            )));
        }
        return Err(IssueCheckError::Changed);
    }
    Ok(response)
}

/// Compare the caller's expectation only after the execution credential
/// confirms the issue, so an invisible issue cannot confirm an ID guess.
pub(super) fn require_expected_id(
    issue: &JiraIssueMetadata,
    inputs: &Value,
) -> Result<(), ProviderError> {
    if inputs["expectedIssueId"]
        .as_str()
        .is_some_and(|expected| expected != issue.id)
    {
        return Err(IssueCheckError::Changed.into_provider_error());
    }
    Ok(())
}

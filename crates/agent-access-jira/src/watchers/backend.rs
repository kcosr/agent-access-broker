//! Jira Cloud watcher and issue-scoped candidate endpoints.
use super::*;

pub(super) async fn search(
    backend: &HttpJiraBackend,
    issue_key: &str,
    query: &str,
    start_at: u32,
    max_results: u32,
    credential: &AtlassianCredential,
) -> Result<JiraBackendResponse<Value>, JiraBackendError> {
    let mut url = backend
        .api_base(credential)?
        .join("user/viewissue/search")
        .map_err(|error| JiraBackendError::Protocol(error.to_string()))?;
    url.query_pairs_mut()
        .append_pair("issueKey", issue_key)
        .append_pair("query", query)
        .append_pair("startAt", &start_at.to_string())
        .append_pair("maxResults", &max_results.to_string());
    read(backend, url, credential, "issue.watcher.candidate.search").await
}

pub(super) async fn list(
    backend: &HttpJiraBackend,
    issue_id: &str,
    credential: &AtlassianCredential,
) -> Result<JiraBackendResponse<Value>, JiraBackendError> {
    let url = watcher_url(backend, issue_id, credential)?;
    read(backend, url, credential, "issue.watcher.list").await
}

fn watcher_url(
    backend: &HttpJiraBackend,
    issue_id: &str,
    credential: &AtlassianCredential,
) -> Result<Url, JiraBackendError> {
    backend
        .api_base(credential)?
        .join(&format!("issue/{issue_id}/watchers"))
        .map_err(|error| JiraBackendError::Protocol(error.to_string()))
}

async fn read(
    backend: &HttpJiraBackend,
    url: Url,
    credential: &AtlassianCredential,
    operation: &'static str,
) -> Result<JiraBackendResponse<Value>, JiraBackendError> {
    let started = Instant::now();
    let client = backend.request_client(credential)?;
    let mut response = send_jira_request(
        client,
        credential,
        client
            .request(Method::GET, url)
            .header("Accept", "application/json"),
        UpstreamCall::new(operation),
    )
    .await?;
    let status = response.status().as_u16();
    let trace = take_upstream_trace(&mut response);
    let value = if response.status().is_success() && status != 200 {
        Err(JiraBackendError::Protocol(
            "Unexpected Jira watcher read status".into(),
        ))
    } else {
        read_jira_response_value(
            response,
            backend.limits.max_upstream_response_bytes,
            trace.as_ref(),
        )
        .await
    };
    if let Some(trace) = trace {
        trace.complete(
            value
                .as_ref()
                .err()
                .map(|e| jira_backend_reason_code(e).into()),
        );
    }
    Ok(JiraBackendResponse {
        value: value?,
        status,
        duration_ms: elapsed_ms(started),
    })
}

pub(super) async fn change(
    backend: &HttpJiraBackend,
    issue_id: &str,
    account_id: &str,
    add: bool,
    credential: &AtlassianCredential,
) -> Result<JiraBackendResponse<()>, JiraBackendError> {
    let mut url = watcher_url(backend, issue_id, credential)?;
    let client = &backend.client_for(credential)?.single_attempt_client;
    let (operation, request) = if add {
        (
            "issue.watcher.add",
            client.request(Method::POST, url).json(account_id),
        )
    } else {
        url.query_pairs_mut().append_pair("accountId", account_id);
        ("issue.watcher.remove", client.request(Method::DELETE, url))
    };
    let started = Instant::now();
    let response = send_jira_request(
        client,
        credential,
        request.header("Accept", "application/json"),
        UpstreamCall::new(operation),
    )
    .await?;
    let status = response.status().as_u16();
    verify_change_response(response, backend.limits.max_upstream_response_bytes).await?;
    Ok(JiraBackendResponse {
        value: (),
        status,
        duration_ms: elapsed_ms(started),
    })
}

async fn verify_change_response(
    mut response: reqwest::Response,
    cap: u64,
) -> Result<(), JiraBackendError> {
    let status = response.status().as_u16();
    let trace = take_upstream_trace(&mut response);
    // Some HTTP stacks suppress body bytes on 204, but expose the invalid length.
    let declares_body = response
        .headers()
        .get(reqwest::header::CONTENT_LENGTH)
        .is_some_and(|value| value.to_str().ok().and_then(|s| s.parse::<u64>().ok()) != Some(0));
    let invalid = || {
        JiraBackendError::Protocol(
            "Jira watcher write requires an empty 204 acknowledgement".into(),
        )
    };
    let result = if response.status().is_success() && (status != 204 || declares_body) {
        Err(invalid())
    } else {
        jira_response_bytes_untraced(response, cap, None)
            .await
            .and_then(|bytes| {
                if bytes.is_empty() {
                    Ok(())
                } else {
                    Err(invalid())
                }
            })
    }
    .map_err(accepted_if_success(status));
    if let Some(trace) = trace {
        trace.complete(
            result
                .as_ref()
                .err()
                .map(|e| jira_backend_reason_code(e).into()),
        );
    }
    result
}

#[cfg(test)]
#[path = "backend_tests.rs"]
mod tests;

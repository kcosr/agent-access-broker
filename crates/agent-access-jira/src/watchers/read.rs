//! Bounded, issue-scoped watcher discovery. Candidate windows are server-side;
//! Jira returns the entire visible watcher roster in one response.
use crate::*;

pub(super) async fn invoke(
    provider: &JiraProvider,
    request: ProviderInvocation,
    confirmed: JiraBackendResponse<JiraIssueMetadata>,
    credential: AtlassianCredential,
    query: Option<&str>,
    start_at: u32,
    max_results: u32,
) -> Result<ProviderResult, ProviderError> {
    let issue = confirmed.value;
    let (page, confirm_at, response_status, duration) = if let Some(query) = query {
        let width = max_results.min(1000 - start_at);
        let response = provider
            .backend
            .watcher_candidates(&issue.key, query, start_at, width, &credential)
            .await
            .map_err(jira_backend_error)?;
        (
            candidate_page(&response.value, start_at, width)?,
            &issue.key,
            response.status,
            response.duration_ms,
        )
    } else {
        let response = provider
            .backend
            .issue_watchers(&issue.id, &credential)
            .await
            .map_err(jira_backend_error)?;
        (
            watcher_page(&response.value, start_at, max_results)?,
            &issue.id,
            response.status,
            response.duration_ms,
        )
    };
    // Jira's search only accepts a key and does not echo the issue. Recheck
    // that exact key. Roster reads instead recheck their immutable target.
    let rechecked = super::confirm_execution_issue(provider, confirm_at, &issue, &credential)
        .await
        .map_err(super::WatcherCheckError::into_provider_error)?;
    let duration = confirmed
        .duration_ms
        .saturating_add(duration)
        .saturating_add(rechecked.duration_ms);
    let mut result = page;
    result["operation"] = json!(request.action());
    result["issue"] = issue_metadata_result(&issue, &provider.config);
    enforce_result_size(&result, provider.limits.max_upstream_response_bytes)?;
    let audit = json!({
        "provider": "jira", "operation": request.action(), "issueKey": issue.key,
        "project": issue.project, "credentialMode": request.credential_mode(),
        "returnedCount": result["items"].as_array().map(Vec::len),
        "egressProxy": provider.backend.egress_proxy_audit(&credential),
    });
    Ok(ProviderResult::new(result)
        .with_audit(audit)
        .with_upstream(Some(response_status), Some(duration))
        .with_object_ids(json!({"issueId": issue.id, "issueKey": issue.key})))
}

fn protocol() -> ProviderError {
    ProviderError::error(
        ReasonCode::UpstreamProtocolFailed,
        "Jira returned invalid watcher discovery data",
    )
}

// Omit unusable identities. Explicit projection keeps private Jira profile
// attributes (email, avatars, profile links) out of all Broker results.
fn visible_people(users: &[Value]) -> Result<Vec<(&str, Option<&str>)>, ProviderError> {
    let mut people = Vec::new();
    for row in users {
        let user = row.as_object().ok_or_else(protocol)?;
        if let Some(id) = user
            .get("accountId")
            .and_then(Value::as_str)
            .filter(|id| valid_account_id(id))
        {
            people.push((id, user.get("displayName").and_then(Value::as_str)));
        }
    }
    Ok(people)
}

fn item((id, name): (&str, Option<&str>)) -> Value {
    json!({"accountId": id, "displayName": name})
}

fn candidate_page(raw: &Value, start_at: u32, width: u32) -> Result<Value, ProviderError> {
    let users = raw
        .as_array()
        .filter(|a| a.len() <= width as usize)
        .ok_or_else(protocol)?;
    let items: Vec<_> = visible_people(users)?.into_iter().map(item).collect();
    // Jira filters each source window *after* selecting it. Even an empty
    // window may be followed by visible matches, up to the 1000-user limit.
    let end = start_at + width;
    Ok(json!({"items": items, "nextStartAt": (end < 1000).then_some(end)}))
}

fn watcher_page(raw: &Value, start_at: u32, max_results: u32) -> Result<Value, ProviderError> {
    let object = raw.as_object().ok_or_else(protocol)?;
    let users = match object.get("watchers") {
        None => &[][..],
        Some(value) => value.as_array().ok_or_else(protocol)?.as_slice(),
    };
    let mut visible = visible_people(users)?;
    visible.sort_by_key(|(id, _)| *id);
    visible.dedup_by_key(|(id, _)| *id);
    let start = start_at as usize;
    let end = start.saturating_add(max_results as usize);
    let items: Vec<_> = visible
        .iter()
        .skip(start)
        .take(max_results as usize)
        .copied()
        .map(item)
        .collect();
    let mut page = json!({"items": items, "nextStartAt": (end < visible.len()).then_some(end)});
    if let Some(count) = object.get("watchCount") {
        page["watchCount"] = json!(count.as_u64().ok_or_else(protocol)?);
    }
    if let Some(status) = object.get("isWatching") {
        page["isWatching"] = json!(status.as_bool().ok_or_else(protocol)?);
    }
    Ok(page)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_rejects_non_object_rows_and_omits_unusable_identities() {
        let rows = json!([{}, {"accountId":null}, {"accountId":"bad id"}, {"accountId":"a"}]);
        let expected = json!([{"accountId":"a", "displayName":null}]);
        assert_eq!(candidate_page(&rows, 0, 10).unwrap()["items"], expected);
        assert_eq!(
            watcher_page(&json!({"watchers":rows}), 0, 10).unwrap()["items"],
            expected
        );

        for malformed in [
            Value::Null,
            json!(1),
            json!(true),
            json!("private"),
            json!([]),
        ] {
            let rows = json!([{"accountId":"a"}, malformed]);
            for error in [
                candidate_page(&rows, 0, 10).unwrap_err(),
                watcher_page(&json!({"watchers":rows}), 0, 1).unwrap_err(),
            ] {
                assert_eq!(error.reason_code(), ReasonCode::UpstreamProtocolFailed);
            }
        }
    }

    #[test]
    fn candidate_windows_advance_after_filtering_and_stop_at_the_source_limit() {
        assert_eq!(
            candidate_page(&json!([]), 975, 10).unwrap()["nextStartAt"],
            985
        );
        let data = json!([{"accountId":"a-1","emailAddress":"private"}, {"displayName":"hidden"}]);
        assert_eq!(
            candidate_page(&data, 998, 2).unwrap(),
            json!({"items":[{"accountId":"a-1","displayName":null}],"nextStartAt":null})
        );
        assert!(candidate_page(&data, 999, 1).is_err());
    }

    #[test]
    fn roster_pages_use_visible_ids_independent_of_reported_count() {
        let data = json!({"watchCount":19, "isWatching":false, "watchers":[
            {"accountId":"z-1","displayName":"Z", "emailAddress":"private"},
            {"accountId":"a:2","active":false}, {"displayName":"hidden"},
            {"accountId":"a:2","avatarUrls":{}}, {"accountId":"invalid id"}
        ]});
        assert_eq!(
            watcher_page(&data, 0, 1).unwrap(),
            json!({
            "items":[{"accountId":"a:2","displayName":null}], "watchCount":19,
            "isWatching":false, "nextStartAt":1})
        );
        assert_eq!(
            watcher_page(&data, 1, 1).unwrap(),
            json!({
            "items":[{"accountId":"z-1","displayName":"Z"}], "watchCount":19,
            "isWatching":false, "nextStartAt":null})
        );
        assert_eq!(
            watcher_page(&json!({"watchCount":4}), 0, 10).unwrap(),
            json!({"items":[],"watchCount":4,"nextStartAt":null})
        );
        assert!(watcher_page(&json!({"watchers":"private"}), 0, 25).is_err());
    }
}

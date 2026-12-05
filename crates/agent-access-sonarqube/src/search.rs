//! Single-project issue search with confidential, reauthorized continuations.
use crate::actions::{ProjectRef, SearchInputs};
use crate::issue::{IssuePage, IssueRecord, invalid_page};
use crate::project::verify_project;
use crate::upstream::{ReadStage, SonarOperation, protocol_failure};
use crate::{BEARER_TOKEN, SERVICE};
use agent_access_provider::{
    AdmittedContext, ContinuationBinding, ContinuationError, ContinuationFailures,
    ContinuationFamily, ContinuationLifetime, ContinuationSigner, OpenedContinuation,
    ProviderError, ProviderResult, ReasonCode,
};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::time::Duration;

const UPSTREAM_WINDOW: u32 = 10_000;
pub(crate) const SEARCH_CURSOR: ContinuationFamily = ContinuationFamily::new(
    SERVICE,
    "issue-search",
    1,
    ContinuationLifetime::Generation,
    4,
)
.confidential()
.fixed_payload_length()
.expires_after(Duration::from_secs(15 * 60));

pub(crate) async fn search_issues(
    operation: &SonarOperation<'_>,
    signer: &ContinuationSigner,
    context: &AdmittedContext,
    inputs: SearchInputs<'_>,
) -> Result<ProviderResult, ProviderError> {
    let requested_ref = inputs.target.reference.query_pair();
    let binding = SEARCH_CURSOR
        .bind(context, operation.base().as_str())
        .text("projectKey", inputs.target.project_key)
        .text("staticKind", BEARER_TOKEN)
        .optional_text("refKind", requested_ref.map(|(name, _)| name))
        .optional_text("refKey", requested_ref.map(|(_, value)| value))
        .texts("issueStatuses", inputs.issue_statuses.iter().copied())
        .flag("newCodeOnly", inputs.new_code_only)
        .optional_text("createdFrom", inputs.created_from)
        .optional_text("createdBefore", inputs.created_before)
        .number("pageSize", u64::from(inputs.page_size));
    let (page, cursor_state) = CursorState::open(signer, &binding, inputs.cursor)?;
    let end = page_end(page, inputs.page_size).ok_or_else(invalid_cursor)?;
    let proof = verify_project(
        operation,
        inputs.target.project_key,
        inputs.target.reference,
    )
    .await?;

    let page_parameter = page.to_string();
    let size_parameter = inputs.page_size.to_string();
    let statuses = inputs.issue_statuses.join(",");
    let created_after = inputs.created_from.map(upstream_utc);
    let created_before = inputs.created_before.map(upstream_utc);
    let mut query = vec![
        ("components", inputs.target.project_key),
        ("s", "CREATION_DATE"),
        ("asc", "true"),
        ("p", &page_parameter),
        ("ps", &size_parameter),
    ];
    if let Some(pair) = requested_ref {
        query.push(pair);
    }
    if !statuses.is_empty() {
        query.push(("issueStatuses", &statuses));
    }
    if inputs.new_code_only {
        query.push(("inNewCodePeriod", "true"));
    }
    if let Some(date) = created_after.as_deref() {
        query.push(("createdAfter", date));
    }
    if let Some(date) = created_before.as_deref() {
        query.push(("createdBefore", date));
    }

    operation
        .get(
            ReadStage::IssueSearch {
                has_created_from: inputs.created_from.is_some(),
            },
            &query,
            |body| {
                let upstream_page = IssuePage::parse(body, page, inputs.page_size)?;
                let offset = u64::from(end - inputs.page_size);
                if (upstream_page.rows.len() as u64) > upstream_page.total.saturating_sub(offset) {
                    return Err(invalid_page());
                }
                let resolved_ref = proof.resolved_ref();
                let issues =
                    checked_rows(upstream_page.rows, inputs.target.project_key, resolved_ref)?;
                let continuation = following_page(page, end, upstream_page.total);
                let mut result = json!({
                    "projectKey": inputs.target.project_key,
                    "issues": issues,
                    "windowLimited": continuation == FollowingPage::WindowLimit,
                });
                if let FollowingPage::Next(next) = continuation {
                    result["nextCursor"] = json!(cursor_state.seal(signer, &binding, next)?);
                }
                resolved_ref
                    .insert_into(result.as_object_mut().expect("search result is an object"));
                Ok(ProviderResult::new(result)
                    .with_object_ids(json!({"projectKey": inputs.target.project_key}))
                    .with_audit(json!({
                        "provider": SERVICE,
                        "operation": "issue.search",
                        "egressProxy": operation.egress_route().audit_value(),
                    })))
            },
        )
        .await
        .map(|response| response.into_result(std::convert::identity))
}

fn upstream_utc(utc: &str) -> String {
    format!("{}+0000", utc.trim_end_matches('Z'))
}

fn page_end(page: u32, size: u32) -> Option<u32> {
    let end = page.checked_mul(size)?;
    (end > 0 && end <= UPSTREAM_WINDOW).then_some(end)
}

#[derive(Debug, PartialEq, Eq)]
enum FollowingPage {
    Next(u32),
    Complete,
    WindowLimit,
}

fn following_page(page: u32, end: u32, total: u64) -> FollowingPage {
    let window = u64::from(UPSTREAM_WINDOW);
    if u64::from(end) < total.min(window) {
        FollowingPage::Next(page + 1)
    } else if total > window {
        FollowingPage::WindowLimit
    } else {
        FollowingPage::Complete
    }
}

fn checked_rows(
    rows: &[Value],
    project_key: &str,
    reference: ProjectRef<'_>,
) -> Result<Vec<Value>, ProviderError> {
    let mut seen = HashSet::new();
    rows.iter()
        .map(|row| {
            let issue = IssueRecord::verify(row, project_key, None, Some(reference))?;
            if !seen.insert(issue.key) {
                return Err(protocol_failure(
                    "SonarQube returned a duplicate issue key in this page",
                ));
            }
            issue.projected(project_key)
        })
        .collect()
}

enum CursorState {
    Initial { deadline: u64 },
    Resumed(OpenedContinuation),
}

impl CursorState {
    fn open(
        signer: &ContinuationSigner,
        binding: &ContinuationBinding,
        cursor: Option<&str>,
    ) -> Result<(u32, Self), ProviderError> {
        let Some(cursor) = cursor else {
            let deadline = signer.deadline(binding).map_err(cursor_failure)?;
            return Ok((1, Self::Initial { deadline }));
        };
        let opened = signer
            .open_confidential(binding, cursor)
            .map_err(cursor_failure)?;
        let page = u32::from_be_bytes(opened.payload().try_into().map_err(|_| invalid_cursor())?);
        if page < 2 {
            return Err(invalid_cursor());
        }
        Ok((page, Self::Resumed(opened)))
    }

    fn seal(
        &self,
        signer: &ContinuationSigner,
        binding: &ContinuationBinding,
        page: u32,
    ) -> Result<String, ProviderError> {
        let payload = page.to_be_bytes();
        match self {
            Self::Initial { deadline } => signer.seal_until(binding, &payload, *deadline),
            Self::Resumed(opened) => signer.seal_resumed(binding, &payload, opened),
        }
        .map_err(cursor_failure)
    }
}

fn invalid_cursor() -> ProviderError {
    ProviderError::deny(
        ReasonCode::InputInvalid,
        "SonarQube search cursor is invalid or expired",
    )
}

fn cursor_failure(error: ContinuationError) -> ProviderError {
    ContinuationFailures::new(
        invalid_cursor(),
        |_| protocol_failure("SonarQube search cursor exceeded its payload limit"),
        ProviderError::error(
            ReasonCode::CursorSigningUnavailable,
            "SonarQube search cursor signing is unavailable",
        ),
    )
    .report(error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_access_provider::test_support::InvocationBuilder;
    use std::time::SystemTime;

    #[test]
    fn search_window_distinguishes_exhaustion_from_truncation() {
        assert_eq!(following_page(1, 100, 0), FollowingPage::Complete);
        assert_eq!(following_page(1, 100, 101), FollowingPage::Next(2));
        assert_eq!(following_page(99, 9900, 11000), FollowingPage::Next(100));
        assert_eq!(following_page(100, 10000, 10000), FollowingPage::Complete);
        assert_eq!(
            following_page(100, 10000, 10001),
            FollowingPage::WindowLimit
        );
        for size in [1, 10, 25, 50, 100] {
            let final_page = UPSTREAM_WINDOW / size;
            assert_eq!(page_end(final_page, size), Some(UPSTREAM_WINDOW));
            assert_eq!(page_end(final_page + 1, size), None);
            assert_eq!(page_end(u32::MAX, size), None);
        }
        assert_eq!(page_end(0, 25), None);
    }

    #[test]
    fn a_page_with_any_wrong_owner_ref_or_duplicate_fails_as_a_unit() {
        let issue = |project, pull_request| {
            json!({
                "key":"issue-one",
                "project":project,
                "pullRequest":pull_request,
                "rule":"java:S1",
                "component":"P:Example.java",
                "message":"Synthetic finding",
            })
        };
        let own = issue("P", "42");
        let reference = ProjectRef::PullRequest("42");
        assert_eq!(
            checked_rows(std::slice::from_ref(&own), "P", reference)
                .unwrap()
                .len(),
            1
        );
        for other in [issue("Other", "42"), issue("P", "43")] {
            assert_eq!(
                checked_rows(&[own.clone(), other], "P", reference)
                    .unwrap_err()
                    .reason_code(),
                ReasonCode::ScopeUnresolved,
            );
        }
        assert_eq!(
            checked_rows(&[own.clone(), own], "P", reference)
                .unwrap_err()
                .reason_code(),
            ReasonCode::UpstreamProtocolFailed,
        );
    }

    #[test]
    fn a_resumed_cursor_preserves_its_expiry_and_refuses_expired_tokens() {
        let request = InvocationBuilder::new(SERVICE, "issue.search").build();
        let binding = SEARCH_CURSOR.bind(request.context(), "https://sonar.example.test");
        let signer = ContinuationSigner::new(None);
        let issued = SystemTime::now() - Duration::from_secs(60);
        let deadline = signer.deadline_at(&binding, issued).unwrap();
        let first = signer
            .seal_until_at(&binding, &2u32.to_be_bytes(), deadline, issued)
            .unwrap();
        let (page, opened) = CursorState::open(&signer, &binding, Some(&first)).unwrap();
        assert_eq!(page, 2);
        let next = opened.seal(&signer, &binding, 3).unwrap();
        let resumed = signer.open_confidential(&binding, &next).unwrap();
        assert_eq!(resumed.payload(), &3u32.to_be_bytes());
        assert_eq!(resumed.expiry(), deadline);

        let past = issued - Duration::from_secs(15 * 60);
        let expired = signer.deadline_at(&binding, past).unwrap();
        let expired_token = signer
            .seal_until_at(&binding, &2u32.to_be_bytes(), expired, past)
            .unwrap();
        let error = CursorState::open(&signer, &binding, Some(&expired_token))
            .err()
            .unwrap();
        assert_eq!(error.reason_code(), ReasonCode::InputInvalid);
    }
}

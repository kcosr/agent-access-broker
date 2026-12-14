//! Personal Jira worklog mutations. Internal reads validate identity, version
//! and visibility without conveying the content of the existing entry.
use super::*;
use chrono::{DateTime, Utc};
use issue_identity::{confirm_execution_issue, require_expected_id};
use tokio::time::Instant as Deadline;

mod descriptor;
mod inputs;
#[cfg(test)]
mod tests;

pub(crate) use inputs::parse;

const ADD: &str = "worklog.add";
const UPDATE: &str = "worklog.update";
const DELETE: &str = "worklog.delete";

pub(crate) fn is_write(action: &str) -> bool {
    matches!(action, ADD | UPDATE | DELETE)
}

pub(crate) fn descriptors() -> [ActionDescriptor; 3] {
    descriptor::descriptors()
}

pub(crate) async fn resolve(
    provider: &JiraProvider,
    request: &ScopeRequest<'_>,
    credential: Option<&AtlassianCredential>,
) -> Result<ScopeResolution, ProviderError> {
    let inputs = parse(request.action(), request.inputs(), &provider.config)?;
    issue_identity::resolve(provider, &inputs.locator, credential).await
}

struct WriteWindow {
    cutoff: Option<Deadline>,
    timeout: Duration,
}

impl WriteWindow {
    fn new(provider: &JiraProvider) -> Self {
        let deadline = current_provider_finalization().and_then(|ctx| ctx.deadline());
        Self {
            cutoff: deadline.map(|t| {
                t.checked_sub(Duration::from_millis(250))
                    .unwrap_or_else(Deadline::now)
            }),
            timeout: Duration::from_millis(provider.limits.request_timeout_ms),
        }
    }

    fn deadline(&self) -> Result<Deadline, ProviderError> {
        let now = Deadline::now();
        let end = now + self.timeout;
        match self.cutoff {
            Some(cutoff) if cutoff <= now => Err(Self::expired()),
            Some(cutoff) => Ok(cutoff.min(end)),
            None => Ok(end),
        }
    }

    fn expired() -> ProviderError {
        ProviderError::error(
            ReasonCode::OperationFailed,
            "Worklog write deadline reached before dispatch",
        )
    }

    async fn check<T>(&self, work: impl Future<Output = T>) -> Result<T, ProviderError> {
        let deadline = self.deadline()?;
        before_deadline(Some(deadline), work).await.ok_or_else(|| {
            if Some(deadline) == self.cutoff {
                Self::expired()
            } else {
                jira_backend_error(JiraBackendError::Timeout)
            }
        })
    }
}

fn require_updated(item: &Value, expected: DateTime<Utc>) -> Result<(), ProviderError> {
    let observed = match &item["updated"] {
        Value::Null => None,
        Value::String(raw) => Some(worklogs::wire_time(raw)?),
        _ => return Err(acknowledgement_error()),
    };
    if observed != Some(expected) {
        return Err(ProviderError::deny(
            ReasonCode::VersionConflict,
            "Jira worklog modification time is missing or has changed. Read the entry again",
        ));
    }
    Ok(())
}

fn acknowledgement_error() -> ProviderError {
    ProviderError::error(
        ReasonCode::UpstreamProtocolFailed,
        "Invalid Jira worklog response",
    )
}

pub(crate) async fn invoke(
    provider: &JiraProvider,
    request: ProviderInvocation,
) -> Result<ProviderResult, ProviderError> {
    if request.credential_mode() != CredentialMode::PerUser {
        return Err(ProviderError::deny(
            ReasonCode::ServiceActionDenied,
            "Jira worklog changes require a personal credential",
        ));
    }
    let window = WriteWindow::new(provider);
    let pinned = ProviderState::require::<JiraIssueMetadata>(request.state())?;
    let mut inputs = parse(request.action(), request.inputs(), &provider.config)?;
    ensure_authorized_issue_metadata(pinned, request.resource_scopes()?)?;
    let started = Instant::now();
    let lookup = provider.lookup_credential(request.admitted())?;
    window
        .check(confirm_execution_issue(
            provider,
            &inputs.locator.issue_key,
            pinned,
            &lookup,
        ))
        .await?
        .map_err(|error| error.into_provider_error())?;
    let credential = &provider.execution_credential(request.admitted())?;
    let confirm = || confirm_execution_issue(provider, &pinned.id, pinned, credential);
    window
        .check(confirm())
        .await?
        .map_err(|error| error.into_provider_error())?;
    require_expected_id(pinned, request.inputs())?;

    let action = request.action();
    let mut locators = json!({"issueId":pinned.id,"issueKey":pinned.key});
    if let Some((id, _)) = inputs.existing {
        locators["worklogId"] = json!(id);
    }
    let mut audit = json!({
        "provider":"jira","operation":action,"project":pinned.project,"issueKey":pinned.key,
        "credentialMode":request.credential_mode(),
        "egressProxy":provider.backend.egress_proxy_audit(credential),
    });
    let mut stage = "preflight";
    let execute = async {
        let body = &mut inputs.fields;
        if let Some((mut note, mut content)) = inputs.note {
            let attribution = provider.apply_adf_attribution(action, &mut note, &request)?;
            finalize_jira_content(
                &note,
                &mut content,
                provider.config.content.max_body_bytes,
                attribution_audit_applied(attribution.as_ref()),
            )?;
            merge_attribution_audit(&mut audit, attribution);
            merge_content_write_audit(&mut audit, Some(&content));
            body["comment"] = note;
        } else if provider.attribution.capability(action).is_some() {
            merge_attribution_audit(&mut audit, Some(attribution_skip_target_absent_audit()));
        }

        let issue = issue_metadata_result(pinned, &provider.config);
        let result = |id: &str| json!({"operation":action,"issue":issue,"worklogId":id,"adjustEstimate":inputs.estimate});
        enforce_result_size(
            &result(&"9".repeat(worklogs::ID_BYTES)),
            provider.limits.max_upstream_response_bytes,
        )?;
        if let Some((id, expected)) = inputs.existing {
            let current = window
                .check(provider.backend.worklog(&pinned.id, id, credential))
                .await?
                .map_err(jira_backend_error)?
                .value;
            worklogs::validate_identity(&current, &pinned.id, Some(id))?;
            require_updated(&current, expected)?;
            if action == UPDATE
                && let Some(restriction) = worklogs::visibility(&current)?
            {
                body["visibility"] = restriction;
            }
        }
        if action != DELETE && serialized_body_size(body)? > provider.config.content.max_body_bytes
        {
            return Err(ProviderError::deny(
                ReasonCode::BodySizeDenied,
                "Jira worklog request exceeded the configured byte cap",
            ));
        }
        let change = match inputs.existing {
            None => JiraWorklogChange::Add(body),
            Some((id, _)) => {
                window
                    .check(confirm())
                    .await?
                    .map_err(|error| error.into_provider_error())?;
                if action == UPDATE {
                    JiraWorklogChange::Update(id, body)
                } else {
                    JiraWorklogChange::Delete(id)
                }
            }
        };
        let write = JiraWrite::new(locators.clone());
        let deadline = window.deadline()?;
        stage = "mutation";
        let response = provider
            .backend
            .change_worklog(&pinned.id, change, inputs.estimate, credential, deadline)
            .await
            .map_err(|error| {
                if matches!(error, JiraBackendError::AcceptedUnreadable(_)) {
                    stage = "mutation_response";
                }
                write.failed(error)
            })?;
        stage = "mutation_response";
        after_accepted_write(stage, write.locators(), async {
            let expected_id = inputs.existing.map(|(id, _)| id);
            let id = if action == DELETE {
                expected_id.expect("delete target").to_owned()
            } else {
                let id = worklogs::validate_identity(&response.value, &pinned.id, expected_id)?;
                if action == UPDATE
                    && worklogs::visibility(&response.value)?.as_ref() != body.get("visibility")
                {
                    return Err(acknowledgement_error());
                }
                id
            };
            Ok((response.status, id.clone(), result(&id)))
        })
        .await
    };
    match execute.await {
        Ok((status, id, result)) => {
            locators["worklogId"] = json!(id);
            audit["count"] = json!(1);
            Ok(ProviderResult::new(result)
                .with_presentation_recovery_receipt(MutationReceipt::applied())
                .with_upstream(Some(status), Some(elapsed_ms(started)))
                .with_object_ids(locators)
                .with_audit(audit))
        }
        Err(error) => {
            audit["failureStage"] = json!(stage);
            let status = error.upstream_status;
            Err(error
                .with_upstream(status, Some(elapsed_ms(started)))
                .with_object_ids(locators)
                .with_audit(audit))
        }
    }
}

//! Issue triage after a fresh project and issue ownership check.

use crate::SERVICE;
use crate::actions::{IssueLocator, IssueTransition};
use crate::issue::{IssueRecord, lookup_issue};
use crate::upstream::{
    MUTATION_RESPONSE_STAGE, SonarOperation, WriteStage, protocol_failure, scope_unresolved,
    transition_unavailable,
};
use agent_access_provider::{MutationReceipt, ProviderError, ProviderResult, ReasonCode};
use serde_json::{Value, json};

pub(crate) enum IssueWrite<'a> {
    Comment(&'a str),
    Transition(IssueTransition),
}

pub(crate) async fn write_issue(
    operation: &SonarOperation<'_>,
    locator: IssueLocator<'_>,
    write: IssueWrite<'_>,
) -> Result<ProviderResult, ProviderError> {
    let (stage, action, parameter, transition) = match write {
        IssueWrite::Comment(text) => (
            WriteStage::Comment,
            "issue.comment.add",
            ("text", text),
            None,
        ),
        IssueWrite::Transition(transition) => (
            WriteStage::Transition,
            "issue.transition.apply",
            ("transition", transition.key()),
            Some(transition),
        ),
    };
    let reference = lookup_issue(operation, &locator, transition.is_some(), |issue| {
        if let Some(transition) = transition
            && !issue.supported_transitions()?.contains(&transition.key())
        {
            return Err(transition_unavailable());
        }
        Ok(issue
            .reference
            .query_pair()
            .map(|(kind, value)| (kind, value.to_owned())))
    })
    .await?
    .into_value();
    let expected_ref = reference
        .as_ref()
        .map(|(kind, name)| (*kind, name.as_str()));
    let locators = json!({"projectKey": locator.project_key, "issueKey": locator.issue_key});
    let response = operation
        .post(
            stage,
            &[("issue", locator.issue_key), parameter],
            &locators,
            |body| verify_mutation_response(body, &locator, expected_ref, transition),
        )
        .await?;

    let mut result = locators.clone();
    let receipt = if let Some(transition) = transition {
        result["status"] = json!(transition.destination());
        MutationReceipt::applied()
    } else {
        // An issue echo acknowledges the write without identifying the created comment.
        MutationReceipt::applied_unverified(MUTATION_RESPONSE_STAGE, locators.clone())
    };
    receipt.write_into(&mut result);
    Ok(response.into_result(|()| {
        ProviderResult::new(result)
            .with_presentation_recovery_receipt(receipt)
            .with_object_ids(locators)
            .with_audit(json!({
                "provider": SERVICE,
                "operation": action,
                "egressProxy": operation.egress_route().audit_value(),
            }))
    }))
}

fn verify_mutation_response(
    response: &Value,
    locator: &IssueLocator<'_>,
    expected_ref: Option<(&str, &str)>,
    transition: Option<IssueTransition>,
) -> Result<(), ProviderError> {
    let row = response
        .get("issue")
        .ok_or_else(|| protocol_failure("SonarQube returned an invalid issue mutation response"))?;
    let issue = IssueRecord::verify(row, locator.project_key, Some(locator.issue_key), None)?;
    if issue.reference.query_pair() != expected_ref {
        return Err(scope_unresolved());
    }
    if let Some(transition) = transition
        && issue.status()? != Some(transition.destination())
    {
        return Err(ProviderError::error(
            ReasonCode::MutationVerificationFailed,
            "SonarQube did not confirm the expected issue status",
        ));
    }
    Ok(())
}

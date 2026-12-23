//! Identity of the selected personal Jira credential. Project grants and
//! lookup credentials play no part in resolving the connected account.
use super::*;

pub(super) const VIEW: &str = "account.view";

pub(super) fn descriptor() -> ActionDescriptor {
    ActionDescriptor::new(
        VIEW,
        "Get my Jira account ID using the selected personal credential",
        json!({
            "type": "object",
            "properties": {},
            "required": [],
            "additionalProperties": false
        }),
    )
    .read_only()
    .credential_modes(["per_user"])
    .sensitive_output("/result/accountId")
    .sensitive_output("/result/displayName")
}

pub(super) fn parse_inputs(value: &Value) -> Result<(), ProviderError> {
    if !matches!(value, Value::Object(fields) if fields.is_empty()) {
        return Err(ProviderError::deny(
            ReasonCode::InputInvalid,
            "jira.account.view requires an empty input object",
        ));
    }
    Ok(())
}

pub(super) async fn invoke(
    provider: &JiraProvider,
    request: ProviderInvocation,
) -> Result<ProviderResult, ProviderError> {
    if request.credential_mode() != CredentialMode::PerUser {
        return Err(ProviderError::deny(
            ReasonCode::ServiceActionDenied,
            "jira.account.view requires a personal credential",
        ));
    }
    parse_inputs(request.inputs())?;
    if !request.body_parts().is_empty() {
        return Err(ProviderError::deny(
            ReasonCode::BodyMalformed,
            "jira.account.view does not accept body parts",
        ));
    }
    let credential = provider.execution_credential(request.admitted())?;
    let mut audit = json!({
        "provider": "jira",
        "operation": VIEW,
        "credentialMode": request.credential_mode(),
    });
    let outcome =
        match credential.delegated_account().await? {
            Some(account) => ProviderResult::new(account),
            None => {
                audit["egressProxy"] = provider.backend.egress_proxy_audit(&credential);
                let response = provider.backend.current_user(&credential).await.map_err(
                    |error| match error {
                        JiraBackendError::NotFound => {
                            jira_backend_error(JiraBackendError::HttpStatus(404))
                                .with_upstream(Some(404), None)
                                .with_audit(audit.clone())
                        }
                        other => jira_backend_error(other),
                    },
                )?;
                let account =
                    agent_access_atlassian::account_result(&response.value).map_err(|error| {
                        error
                            .with_audit(audit.clone())
                            .with_upstream(Some(response.status), Some(response.duration_ms))
                    })?;
                ProviderResult::new(account)
                    .with_upstream(Some(response.status), Some(response.duration_ms))
            }
        };
    enforce_result_size(&outcome.result, provider.limits.max_upstream_response_bytes)?;
    Ok(outcome.with_audit(audit))
}

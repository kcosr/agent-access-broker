//! The identity behind the caller's selected personal Confluence credential.
use super::*;

pub(super) fn descriptor() -> ActionDescriptor {
    confluence_read_action(
        "account.view",
        "Get the Atlassian account ID of the current personal Confluence connection",
        json!({"type":"object", "properties":{}, "required":[], "additionalProperties":false}),
    )
    .sensitive_output("/result/accountId")
    .sensitive_output("/result/displayName")
}

pub(super) fn validate_inputs(inputs: &Value) -> Result<(), ProviderError> {
    if !matches!(inputs, Value::Object(fields) if fields.is_empty()) {
        return Err(ProviderError::deny(
            ReasonCode::InputInvalid,
            "confluence.account.view requires an empty input object",
        ));
    }
    Ok(())
}

impl ConfluenceProvider {
    pub(super) async fn invoke_account_view(
        &self,
        request: ProviderInvocation,
    ) -> Result<ProviderResult, ProviderError> {
        validate_inputs(request.inputs())?;
        if !request.body_parts().is_empty() {
            return Err(ProviderError::deny(
                ReasonCode::BodyMalformed,
                "confluence.account.view does not accept file parts",
            ));
        }
        if request.credential_mode() != CredentialMode::PerUser {
            return Err(ProviderError::deny(
                ReasonCode::ServiceActionDenied,
                "confluence.account.view requires per_user credentials",
            ));
        }
        let credential = self.execution_credential(request.admitted())?;
        let mut audit = json!({
            "provider": "confluence",
            "operation": "account.view",
            "credentialMode": request.credential_mode(),
        });
        let outcome = match credential.delegated_account().await? {
            Some(account) => ProviderResult::new(account),
            None => {
                audit["egressProxy"] = self.backend.egress_proxy_audit(&credential);
                let response = self
                    .backend
                    .current_user(&credential)
                    .await
                    .map_err(|error| match error {
                        ConfluenceBackendError::NotFound => {
                            confluence_backend_error(ConfluenceBackendError::HttpStatus(404))
                                .with_upstream(Some(404), None)
                                .with_audit(audit.clone())
                        }
                        ConfluenceBackendError::Conflict => {
                            confluence_backend_error(ConfluenceBackendError::HttpStatus(409))
                                .with_upstream(Some(409), None)
                                .with_audit(audit.clone())
                        }
                        other => confluence_backend_error(other),
                    })?;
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
        enforce_result_size(&outcome.result, self.limits.max_upstream_response_bytes)?;
        Ok(outcome.with_audit(audit))
    }
}

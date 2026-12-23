//! Live identity of the GitLab account selected for personal execution.
use super::*;

pub(super) const ACTION: &str = "account.view";
const MAX_NAME_BYTES: usize = 1024;

pub(super) fn descriptor() -> ActionDescriptor {
    ActionDescriptor::new(
        ACTION,
        "Read my GitLab user ID and username from my connected account",
        json!({"type":"object","properties":{},"required":[],"additionalProperties":false}),
    )
    .read_only()
    .credential_modes(["per_user"])
    .sensitive_output("/result/id")
    .sensitive_output("/result/username")
    .sensitive_output("/result/name")
}

pub(super) fn parse_inputs(inputs: &Value) -> Result<(), ProviderError> {
    const MESSAGE: &str = "gitlab account.view requires an empty object";
    reject_unknown_keys(input_object(inputs, MESSAGE)?, &[], MESSAGE)
}

impl GitlabProvider {
    pub(super) async fn invoke_account_view(
        &self,
        request: ProviderInvocation,
    ) -> Result<ProviderResult, ProviderError> {
        parse_inputs(request.inputs())?;
        if !request.body_parts().is_empty() {
            return Err(ProviderError::deny(
                ReasonCode::BodyMalformed,
                "gitlab.account.view does not accept body parts",
            ));
        }
        if request.credential_mode() != CredentialMode::PerUser {
            return Err(ProviderError::deny(
                ReasonCode::ServiceActionDenied,
                "GitLab account.view requires a personal credential",
            ));
        }
        let credential = &self.execution_credential(&request)?;
        let audit = json!({"gitlab": {
            "operation": ACTION,
            "egressProxy": self.backend.egress_proxy_audit(credential),
        }});
        let response = self
            .backend
            .account(credential)
            .await
            .map_err(|error| match error {
                GitlabBackendError::NotFound => {
                    gitlab_backend_error(GitlabBackendError::HttpStatus(404))
                        .with_upstream(Some(404), None)
                        .with_audit(audit.clone())
                }
                other => gitlab_backend_error(other),
            })?;
        let result = project_account(&response.value).map_err(|error| {
            error
                .with_audit(audit.clone())
                .with_upstream(Some(response.status), Some(response.duration_ms))
        })?;
        Ok(ProviderResult::new(result)
            .with_audit(audit)
            .with_upstream(Some(response.status), Some(response.duration_ms)))
    }
}

fn project_account(user: &Value) -> Result<Value, ProviderError> {
    // Account IDs can feed subsequent writes. Require a positive integer on
    // the wire independently of the credential probe and review parsers.
    let id = user["id"].as_u64().filter(|id| *id > 0).ok_or_else(|| {
        ProviderError::error(
            ReasonCode::UpstreamProtocolFailed,
            "GitLab account has an invalid ID",
        )
    })?;
    let username = user["username"]
        .as_str()
        .filter(|username| {
            !username.is_empty()
                && username.len() <= MAX_USERNAME_BYTES
                && !username.contains(['@', ',', '/', '\\'])
                && !username.contains(char::is_whitespace)
                && !username.contains(char::is_control)
        })
        .ok_or_else(|| {
            ProviderError::error(
                ReasonCode::UpstreamProtocolFailed,
                "GitLab account has an invalid username",
            )
        })?;
    let mut result = json!({"id": id, "username": username});
    if let Some(name) = user["name"].as_str()
        && !name.trim().is_empty()
        && name.len() <= MAX_NAME_BYTES
        && !name.contains('@')
        && !name.contains(char::is_control)
    {
        result["name"] = Value::from(name);
    }
    Ok(result)
}

#[test]
fn optional_name_cannot_hide_a_usable_account() {
    for name in [
        json!({"private":"value"}),
        json!("x".repeat(1025)),
        json!("private\nline"),
        json!("private@example.com"),
        json!(" "),
        Value::Null,
    ] {
        let user = json!({"id":42, "username":"person", "name":name});
        assert_eq!(
            project_account(&user).unwrap(),
            json!({"id":42, "username":"person"})
        );
    }
}

use crate::SERVICE;
use crate::upstream::{SonarUpstream, protocol_failure, scope_unresolved};
use agent_access_provider::{
    ProviderError, ProviderResult, UpstreamAuthorization, UpstreamRequestBudget,
};
use serde_json::{Value, json};

pub(crate) async fn view_project(
    upstream: &SonarUpstream,
    authorization: &UpstreamAuthorization,
    project_key: &str,
) -> Result<ProviderResult, ProviderError> {
    let budget = UpstreamRequestBudget::new(1);
    upstream
        .get_project(project_key, authorization, &budget, |body| {
            project_result(body, project_key).map(|result| {
                result.with_audit(json!({
                    "provider": SERVICE,
                    "operation": "project.view",
                    "egressProxy": upstream.egress_route().audit_value(),
                }))
            })
        })
        .await
}

fn project_result(body: &Value, project_key: &str) -> Result<ProviderResult, ProviderError> {
    let protocol = || protocol_failure("SonarQube returned an invalid project response");
    let response = body.as_object().ok_or_else(protocol)?;
    let component = response
        .get("component")
        .and_then(Value::as_object)
        .ok_or_else(scope_unresolved)?;
    if component.get("key").and_then(Value::as_str) != Some(project_key)
        || component.get("qualifier").and_then(Value::as_str) != Some("TRK")
        || response
            .get("ancestors")
            .is_some_and(|ancestors| !ancestors.as_array().is_some_and(Vec::is_empty))
        || component.contains_key("branch")
        || component.contains_key("pullRequest")
    {
        return Err(scope_unresolved());
    }

    let name = component
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(protocol)?;
    let mut result = json!({"projectKey": project_key, "name": name});
    if let Some(date) = component.get("analysisDate") {
        result["lastAnalysisAt"] = json!(date.as_str().ok_or_else(protocol)?);
    }
    Ok(ProviderResult::new(result).with_object_ids(json!({"projectKey": project_key})))
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_access_provider::ReasonCode;

    #[test]
    fn projects_only_the_authorized_main_project_fields() {
        let body = json!({"component": {
            "key": "Payments:API",
            "qualifier": "TRK",
            "name": "Payments",
            "analysisDate": "2026-12-04T14:52:00+0000",
            "description": "private text",
        }, "ancestors": []});
        assert_eq!(
            project_result(&body, "Payments:API").unwrap().result,
            json!({
                "projectKey": "Payments:API",
                "name": "Payments",
                "lastAnalysisAt": "2026-12-04T14:52:00+0000",
            }),
        );
        let body =
            json!({"component": {"key": "Payments:API", "qualifier": "TRK", "name": "Payments"}});
        assert_eq!(
            project_result(&body, "Payments:API").unwrap().result,
            json!({"projectKey": "Payments:API", "name": "Payments"}),
        );
    }

    #[test]
    fn refuses_unproven_project_identity_with_a_uniform_outcome() {
        for body in [
            json!({}),
            json!({"component": {"key": "payments:api", "qualifier": "TRK"}}),
            json!({"component": {"key": "Payments:API", "qualifier": "FIL"}}),
            json!({"component": {"key": "Payments:API", "qualifier": "APP"}}),
            json!({"component": {"key": "Payments:API", "qualifier": "TRK"}, "ancestors": null}),
            json!({"component": {"key": "Payments:API", "qualifier": "TRK"}, "ancestors": [{}]}),
            json!({"component": {"key": "Payments:API", "qualifier": "TRK", "branch": "feature"}}),
            json!({"component": {"key": "Payments:API", "qualifier": "TRK", "pullRequest": null}}),
        ] {
            assert_eq!(
                project_result(&body, "Payments:API").unwrap_err(),
                scope_unresolved(),
            );
        }
    }

    #[test]
    fn rejects_malformed_result_fields_in_a_proven_project() {
        for body in [
            json!([]),
            json!({"component": {"key": "p", "qualifier": "TRK"}}),
            json!({"component": {"key": "p", "qualifier": "TRK", "name": "P", "analysisDate": null}}),
        ] {
            assert_eq!(
                project_result(&body, "p").unwrap_err().reason_code(),
                ReasonCode::UpstreamProtocolFailed,
            );
        }
    }
}

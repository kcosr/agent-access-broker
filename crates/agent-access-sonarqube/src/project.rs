use crate::SERVICE;
use crate::actions::{ProjectRef, is_branch_name, is_pull_request_key};
use crate::upstream::{ReadStage, SonarOperation, protocol_failure, scope_unresolved};
use agent_access_provider::{
    ProviderCredentialVerification, ProviderError, ProviderResult, ReasonCode,
};
use chrono::DateTime;
use serde_json::{Map, Value, json};

// ComponentValidator limits names in Java UTF-16 code units.
const PROJECT_NAME_MAX: usize = 500;
const ANALYSIS_DATE_FORMAT: &str = "%Y-%m-%dT%H:%M:%S%z";
const ANALYSIS_DATE_BYTES: usize = 24;

impl<'a> ProjectRef<'a> {
    pub(crate) fn query_pair(self) -> Option<(&'static str, &'a str)> {
        match self {
            Self::Main => None,
            Self::Branch(branch) => Some(("branch", branch)),
            Self::PullRequest(pull_request) => Some(("pullRequest", pull_request)),
        }
    }

    pub(crate) fn from_response(object: &'a Map<String, Value>) -> Result<Self, ProviderError> {
        match (object.get("branch"), object.get("pullRequest")) {
            (None, None) => Ok(Self::Main),
            (Some(Value::String(branch)), None) if is_branch_name(branch) => {
                Ok(Self::Branch(branch))
            }
            (None, Some(Value::String(pull_request))) if is_pull_request_key(pull_request) => {
                Ok(Self::PullRequest(pull_request))
            }
            _ => Err(scope_unresolved()),
        }
    }

    pub(crate) fn insert_into(self, result: &mut Map<String, Value>) {
        if let Some((field, value)) = self.query_pair() {
            result.insert(field.to_owned(), Value::String(value.to_owned()));
        }
    }
}

/// The admitted project and ref proven by a fresh components/show response.
#[derive(Clone, Copy)]
pub(crate) struct ProjectProof<'a> {
    project_key: &'a str,
    requested: ProjectRef<'a>,
    resolved: ProjectRef<'a>,
}

impl<'a> ProjectProof<'a> {
    pub(crate) fn project_key(self) -> &'a str {
        self.project_key
    }

    pub(crate) fn requested_ref(self) -> ProjectRef<'a> {
        self.requested
    }

    pub(crate) fn resolved_ref(self) -> ProjectRef<'a> {
        self.resolved
    }
}

pub(crate) async fn verify_project<'a>(
    operation: &SonarOperation<'_>,
    project_key: &'a str,
    requested: ProjectRef<'a>,
) -> Result<ProjectProof<'a>, ProviderError> {
    let mut query = vec![("component", project_key)];
    query.extend(requested.query_pair());
    operation
        .get(ReadStage::ProjectProof, &query, |body| {
            classify_project(body, project_key, requested).map(|(proof, _)| proof)
        })
        .await
        .map(|response| response.into_value())
}

pub(crate) async fn verify_credential_access(
    operation: &SonarOperation<'_>,
    project_key: &str,
) -> Result<ProviderCredentialVerification, ProviderError> {
    let response = operation
        .get(
            ReadStage::CredentialProjectProof,
            &[("component", project_key)],
            |body| require_private_project(body, project_key),
        )
        .await?;
    Ok(response.into_credential_verification(json!({
        "projectKey": project_key,
        "egressProxy": operation.egress_route().audit_value(),
    })))
}

pub(crate) async fn view_project(
    operation: &SonarOperation<'_>,
    project_key: &str,
) -> Result<ProviderResult, ProviderError> {
    let response = operation
        .get(
            ReadStage::ProjectProof,
            &[("component", project_key)],
            |body| project_result(body, project_key),
        )
        .await?;
    Ok(response.into_result(|result| {
        result.with_audit(json!({
            "provider": SERVICE,
            "operation": "project.view",
            "egressProxy": operation.egress_route().audit_value(),
        }))
    }))
}

pub(crate) fn matching_component<'a>(
    response: &'a Map<String, Value>,
    project_key: &str,
) -> Result<&'a Map<String, Value>, ProviderError> {
    let component = response
        .get("component")
        .and_then(Value::as_object)
        .ok_or_else(scope_unresolved)?;
    if component.get("key").and_then(Value::as_str) != Some(project_key)
        || component.get("qualifier").and_then(Value::as_str) != Some("TRK")
    {
        return Err(scope_unresolved());
    }
    Ok(component)
}

fn classify_project<'input, 'body>(
    body: &'body Value,
    project_key: &'input str,
    requested: ProjectRef<'input>,
) -> Result<(ProjectProof<'input>, &'body Map<String, Value>), ProviderError> {
    let response = body
        .as_object()
        .ok_or_else(|| protocol_failure("SonarQube returned an invalid project response"))?;
    let component = matching_component(response, project_key)?;
    if response
        .get("ancestors")
        .is_some_and(|ancestors| !ancestors.as_array().is_some_and(Vec::is_empty))
    {
        return Err(scope_unresolved());
    }
    let actual = ProjectRef::from_response(component)?;
    let resolved = match (requested, actual) {
        // The exact component lookup omits both ref markers for the main
        // branch even when it was explicitly named.
        (ProjectRef::Branch(_), ProjectRef::Main) => ProjectRef::Main,
        (requested, actual) if requested == actual => requested,
        _ => return Err(scope_unresolved()),
    };
    Ok((
        ProjectProof {
            project_key,
            requested,
            resolved,
        },
        component,
    ))
}

fn require_private_project(body: &Value, project_key: &str) -> Result<(), ProviderError> {
    let (_, component) = classify_project(body, project_key, ProjectRef::Main)?;
    match component.get("visibility").and_then(Value::as_str) {
        Some("private") => Ok(()),
        Some("public") => Err(ProviderError::deny(
            ReasonCode::InputInvalid,
            "Choose a private SonarQube project to verify access",
        )),
        _ => Err(protocol_failure(
            "SonarQube returned invalid project visibility",
        )),
    }
}

fn project_result(body: &Value, project_key: &str) -> Result<ProviderResult, ProviderError> {
    let (_, component) = classify_project(body, project_key, ProjectRef::Main)?;
    let protocol = || protocol_failure("SonarQube returned an invalid project response");
    let name = component
        .get("name")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty() && name.encode_utf16().count() <= PROJECT_NAME_MAX)
        .ok_or_else(protocol)?;
    let mut result = json!({"projectKey": project_key, "name": name});
    if let Some(date) = component.get("analysisDate") {
        let date = date
            .as_str()
            .filter(|date| is_sonar_datetime(date))
            .ok_or_else(protocol)?;
        result["lastAnalysisAt"] = json!(date);
    }
    Ok(ProviderResult::new(result).with_object_ids(json!({"projectKey": project_key})))
}

pub(crate) fn is_sonar_datetime(date: &str) -> bool {
    date.len() == ANALYSIS_DATE_BYTES
        && DateTime::parse_from_str(date, ANALYSIS_DATE_FORMAT)
            .is_ok_and(|parsed| parsed.format(ANALYSIS_DATE_FORMAT).to_string() == date)
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_access_provider::Decision;

    #[test]
    fn projects_only_the_authorized_main_project_fields() {
        let body = json!({"component": {
            "key": "Payments:API",
            "qualifier": "TRK",
            "name": "Payments",
            "analysisDate": "2026-12-04T14:52:00+0000",
            "visibility": "public",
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
    fn credential_verification_requires_a_private_main_project() {
        let mut body = json!({"component": {"key": "p", "qualifier": "TRK"}});
        let error = require_private_project(&body, "p").unwrap_err();
        assert_eq!(error.reason_code(), ReasonCode::UpstreamProtocolFailed);
        assert_eq!(error.decision(), Decision::Error);

        for visibility in [json!("unknown"), Value::Null, json!(true)] {
            body["component"]["visibility"] = visibility;
            let error = require_private_project(&body, "p").unwrap_err();
            assert_eq!(error.reason_code(), ReasonCode::UpstreamProtocolFailed);
            assert_eq!(error.decision(), Decision::Error);
        }

        body["component"]["visibility"] = json!("public");
        let error = require_private_project(&body, "p").unwrap_err();
        assert_eq!(error.reason_code(), ReasonCode::InputInvalid);
        assert_eq!(error.decision(), Decision::Deny);
        assert_eq!(
            require_private_project(&body, "other"),
            Err(scope_unresolved())
        );

        body["component"]["visibility"] = json!("private");
        assert_eq!(require_private_project(&body, "p"), Ok(()));
        body["ancestors"] = json!([]);
        assert_eq!(require_private_project(&body, "p"), Ok(()));
        body["component"]["pullRequest"] = json!("1");
        assert_eq!(require_private_project(&body, "p"), Err(scope_unresolved()));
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

    #[test]
    fn component_proof_preserves_requested_ref_and_normalizes_named_main() {
        let named_main = ProjectRef::Branch("main");
        let body = json!({"component": {"key": "p", "qualifier": "TRK"}});
        let (proof, _) = classify_project(&body, "p", named_main).unwrap();
        assert_eq!(proof.requested_ref().query_pair(), Some(("branch", "main")));
        assert_eq!(proof.resolved_ref(), ProjectRef::Main);

        let pull_request = ProjectRef::PullRequest("42");
        let body = json!({"component": {"key": "p", "qualifier": "TRK", "pullRequest": "42"}});
        let (proof, _) = classify_project(&body, "p", pull_request).unwrap();
        assert_eq!(proof.resolved_ref(), pull_request);
    }

    #[test]
    fn component_proof_denies_unknown_wrong_or_ambiguous_ref_identity() {
        for body in [
            json!({"component": {"key": "p", "qualifier": "TRK"}}),
            json!({"component": {"key": "p", "qualifier": "TRK", "branch": "42"}}),
            json!({"component": {"key": "p", "qualifier": "TRK", "pullRequest": "43"}}),
            json!({"component": {"key": "p", "qualifier": "TRK", "branch": "main", "pullRequest": "42"}}),
        ] {
            let result = classify_project(&body, "p", ProjectRef::PullRequest("42"));
            assert_eq!(result.err().unwrap(), scope_unresolved());
        }
    }

    #[test]
    fn accepts_the_sonarqube_name_and_analysis_date_bounds() {
        let name = "📦".repeat(PROJECT_NAME_MAX / 2);
        let valid = json!({"component": {
            "key": "p", "qualifier": "TRK", "name": name,
            "analysisDate": "2026-07-23T11:22:33+0530",
        }});
        assert_eq!(project_result(&valid, "p").unwrap().result["name"], name);

        let mut too_long = valid.clone();
        too_long["component"]["name"] = json!(format!("{name}x"));
        assert_eq!(
            project_result(&too_long, "p").unwrap_err().reason_code(),
            ReasonCode::UpstreamProtocolFailed,
        );

        for date in [
            "2026-02-30T11:22:33+0000",
            "2026-07-23T11:22:33+9999",
            "2026-07-23T11:22:33+05:30",
            "2026-07-23T11:22:33\n0000",
        ] {
            let mut malformed = valid.clone();
            malformed["component"]["analysisDate"] = json!(date);
            assert_eq!(
                project_result(&malformed, "p").unwrap_err().reason_code(),
                ReasonCode::UpstreamProtocolFailed,
                "{date:?}",
            );
        }
    }
}

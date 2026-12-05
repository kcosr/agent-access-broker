//! Scoped issue lookup and projection shared by issue reads and triage.
use crate::SERVICE;
use crate::actions::{IssueLocator, IssueTransition, ProjectRef, is_issue_key};
use crate::project::{is_sonar_datetime, verify_project};
use crate::upstream::{
    ReadStage, SonarOperation, SonarResponse, protocol_failure, scope_unresolved,
};
use agent_access_provider::{ProviderError, ProviderResult};
use serde_json::{Map, Value, json};

const MESSAGE_BYTES: usize = 2048;
const CLASSIFICATION_BYTES: usize = 64;
const IMPACTS_MAX: usize = 3;
// Size of COMPONENTS.KEE and the two RULES key columns plus the ':' separator.
const COMPONENT_KEY_MAX: usize = 1000;
const RULE_KEY_MAX: usize = 456;

pub(crate) async fn view_issue(
    operation: &SonarOperation<'_>,
    locator: IssueLocator<'_>,
) -> Result<ProviderResult, ProviderError> {
    lookup_issue(operation, &locator, true, |issue| {
        Ok(ProviderResult::new(json!({
            "issue": issue.projected(locator.project_key)?,
            "upstreamTransitions": issue.supported_transitions()?,
        }))
        .with_object_ids(json!({"projectKey": locator.project_key, "issueKey": locator.issue_key}))
        .with_audit(json!({
            "provider": SERVICE,
            "operation": "issue.view",
            "egressProxy": operation.egress_route().audit_value(),
        })))
    })
    .await
    .map(|response| response.into_result(std::convert::identity))
}

pub(crate) async fn lookup_issue<T>(
    operation: &SonarOperation<'_>,
    locator: &IssueLocator<'_>,
    include_transitions: bool,
    project_result: impl FnOnce(IssueRecord<'_>) -> Result<T, ProviderError>,
) -> Result<SonarResponse<T>, ProviderError> {
    verify_project(operation, locator.project_key, ProjectRef::Main).await?;
    let mut query = vec![
        ("components", locator.project_key),
        ("issues", locator.issue_key),
        ("p", "1"),
        ("ps", "2"),
    ];
    if include_transitions {
        query.push(("additionalFields", "transitions"));
    }
    operation
        .get(ReadStage::IssueLookup, &query, |body| {
            let page = IssuePage::parse(body, 1, 2)?;
            let [row] = page.rows else {
                return Err(scope_unresolved());
            };
            if page.total != 1 {
                return Err(scope_unresolved());
            }
            project_result(IssueRecord::verify(
                row,
                locator.project_key,
                Some(locator.issue_key),
                None,
            )?)
        })
        .await
}

pub(crate) struct IssuePage<'a> {
    pub(crate) total: u64,
    pub(crate) rows: &'a [Value],
}

impl<'a> IssuePage<'a> {
    pub(crate) fn parse(body: &'a Value, page: u32, size: u32) -> Result<Self, ProviderError> {
        let paging = body
            .get("paging")
            .and_then(Value::as_object)
            .ok_or_else(invalid_page)?;
        if paging.get("pageIndex").and_then(Value::as_u64) != Some(u64::from(page))
            || paging.get("pageSize").and_then(Value::as_u64) != Some(u64::from(size))
        {
            return Err(invalid_page());
        }
        let total = paging
            .get("total")
            .and_then(Value::as_u64)
            .ok_or_else(invalid_page)?;
        let rows = body
            .get("issues")
            .and_then(Value::as_array)
            .filter(|rows| rows.len() <= size as usize)
            .ok_or_else(invalid_page)?;
        Ok(Self { total, rows })
    }
}

pub(crate) fn invalid_page() -> ProviderError {
    protocol_failure("SonarQube returned invalid issue paging")
}

pub(crate) struct IssueRecord<'a> {
    fields: &'a Map<String, Value>,
    pub(crate) key: &'a str,
    pub(crate) reference: ProjectRef<'a>,
}

impl<'a> IssueRecord<'a> {
    pub(crate) fn verify(
        row: &'a Value,
        project_key: &str,
        issue_key: Option<&str>,
        reference: Option<ProjectRef<'_>>,
    ) -> Result<Self, ProviderError> {
        let fields = row.as_object().ok_or_else(invalid_issue)?;
        let key = fields
            .get("key")
            .and_then(Value::as_str)
            .filter(|key| is_issue_key(key))
            .ok_or_else(scope_unresolved)?;
        let resolved = ProjectRef::from_response(fields)?;
        if fields.get("project").and_then(Value::as_str) != Some(project_key)
            || issue_key.is_some_and(|expected| key != expected)
            || reference.is_some_and(|expected| resolved != expected)
            || fields.get("type").and_then(Value::as_str) == Some("SECURITY_HOTSPOT")
        {
            return Err(scope_unresolved());
        }
        Ok(Self {
            fields,
            key,
            reference: resolved,
        })
    }

    pub(crate) fn projected(&self, project_key: &str) -> Result<Value, ProviderError> {
        let message = self.required_text("message")?;
        let end = message.floor_char_boundary(MESSAGE_BYTES);
        let mut result = Map::from_iter([
            ("issueKey".into(), json!(self.key)),
            ("projectKey".into(), json!(project_key)),
            (
                "componentKey".into(),
                json!(self.bounded_key("component", COMPONENT_KEY_MAX)?),
            ),
            (
                "ruleKey".into(),
                json!(self.bounded_key("rule", RULE_KEY_MAX)?),
            ),
            ("message".into(), json!(&message[..end])),
        ]);
        if end < message.len() {
            result.insert("messageTruncated".into(), json!(true));
        }
        if let Some(status) = self.status()? {
            result.insert("status".into(), json!(status));
        }
        for (upstream, output) in [("creationDate", "createdAt"), ("updateDate", "updatedAt")] {
            if let Some(value) = self.fields.get(upstream) {
                let date = value
                    .as_str()
                    .filter(|date| is_sonar_datetime(date))
                    .ok_or_else(invalid_issue)?;
                result.insert(output.into(), json!(date));
            }
        }
        for field in ["severity", "type"] {
            if let Some(value) = self.fields.get(field) {
                result.insert(field.into(), json!(classification(value)?));
            }
        }
        if let Some(value) = self.fields.get("line") {
            result.insert(
                "line".into(),
                json!(value.as_i64().ok_or_else(invalid_issue)?),
            );
        }
        if let Some(impacts) = self.fields.get("impacts") {
            let impacts = impacts
                .as_array()
                .filter(|impacts| impacts.len() <= IMPACTS_MAX)
                .ok_or_else(invalid_issue)?;
            let projected = impacts
                .iter()
                .map(|impact| {
                    Ok(json!({
                        "softwareQuality": classification(impact.get("softwareQuality").ok_or_else(invalid_issue)?)?,
                        "severity": classification(impact.get("severity").ok_or_else(invalid_issue)?)?,
                    }))
                })
                .collect::<Result<Vec<_>, ProviderError>>()?;
            result.insert("impacts".into(), json!(projected));
        }
        self.reference.insert_into(&mut result);
        Ok(result.into())
    }

    pub(crate) fn status(&self) -> Result<Option<&str>, ProviderError> {
        self.fields
            .get("issueStatus")
            .map(classification)
            .transpose()
    }

    pub(crate) fn supported_transitions(&self) -> Result<Vec<&'static str>, ProviderError> {
        let Some(transitions) = self.fields.get("transitions") else {
            return Ok(Vec::new());
        };
        let transitions = transitions.as_array().ok_or_else(invalid_issue)?;
        if transitions.iter().any(|transition| !transition.is_string()) {
            return Err(invalid_issue());
        }
        Ok(IssueTransition::SUPPORTED
            .into_iter()
            .map(IssueTransition::key)
            .filter(|key| transitions.iter().any(|value| value.as_str() == Some(*key)))
            .collect())
    }

    fn required_text(&self, member: &str) -> Result<&str, ProviderError> {
        self.fields
            .get(member)
            .and_then(Value::as_str)
            .ok_or_else(invalid_issue)
    }

    fn bounded_key(&self, member: &str, limit: usize) -> Result<&str, ProviderError> {
        let key = self.required_text(member)?;
        if key.is_empty() || key.chars().count() > limit {
            return Err(invalid_issue());
        }
        Ok(key)
    }
}

fn classification(value: &Value) -> Result<&str, ProviderError> {
    value
        .as_str()
        .filter(|classification| classification.len() <= CLASSIFICATION_BYTES)
        .ok_or_else(invalid_issue)
}

fn invalid_issue() -> ProviderError {
    protocol_failure("SonarQube returned an invalid issue")
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_access_provider::ReasonCode;

    #[test]
    fn projects_mqr_impacts_and_truncates_only_message_text() {
        let text = format!("{}é", "x".repeat(MESSAGE_BYTES - 1));
        let row = json!({
            "key": "I-1",
            "project": "P",
            "pullRequest": "42",
            "component": "P:src/File.java",
            "rule": "java:S1",
            "message": text,
            "issueStatus": "OPEN",
            "severity": "MAJOR",
            "type": "CODE_SMELL",
            "impacts": [
                {"softwareQuality":"SECURITY","severity":"HIGH","internalRank":1},
                {"softwareQuality":"MAINTAINABILITY","severity":"LOW"},
            ],
            "comments": [{"markdown":"PRIVATE COMMENT"}],
            "transitions": ["accept", "wontfix", "reopen"],
        });
        let issue = IssueRecord::verify(&row, "P", Some("I-1"), None).unwrap();
        let result = issue.projected("P").unwrap();
        assert_eq!(result["message"].as_str().unwrap().len(), MESSAGE_BYTES - 1);
        assert_eq!(result["messageTruncated"], true);
        assert_eq!(result["status"], "OPEN");
        assert_eq!(
            result["impacts"][0],
            json!({"softwareQuality":"SECURITY","severity":"HIGH"})
        );
        assert_eq!(result["impacts"].as_array().unwrap().len(), 2);
        assert!(result.get("comments").is_none());
        assert_eq!(result["pullRequest"], "42");
        assert_eq!(issue.supported_transitions().unwrap(), ["accept", "reopen"]);
    }

    #[test]
    fn refuses_a_hotspot_in_the_same_project() {
        let row = json!({"key":"I-1","project":"P","type":"SECURITY_HOTSPOT"});
        let error = IssueRecord::verify(&row, "P", Some("I-1"), None)
            .err()
            .unwrap();
        assert_eq!(error.reason_code(), ReasonCode::ScopeUnresolved);
    }

    #[test]
    fn rejects_out_of_contract_issue_metadata() {
        let valid = json!({
            "key":"I-1","project":"P","component":"P:Example.java","rule":"java:S1",
            "message":"finding","creationDate":"2026-07-23T11:22:33-0500",
        });
        assert!(
            IssueRecord::verify(&valid, "P", None, None)
                .unwrap()
                .projected("P")
                .is_ok()
        );
        for (field, value) in [
            ("component", json!("x".repeat(COMPONENT_KEY_MAX + 1))),
            ("rule", json!("x".repeat(RULE_KEY_MAX + 1))),
            ("issueStatus", json!("x".repeat(CLASSIFICATION_BYTES + 1))),
            ("creationDate", json!("not a timestamp")),
        ] {
            let mut row = valid.clone();
            row[field] = value;
            let error = IssueRecord::verify(&row, "P", None, None)
                .unwrap()
                .projected("P")
                .unwrap_err();
            assert_eq!(error.reason_code(), ReasonCode::UpstreamProtocolFailed);
        }
    }
}

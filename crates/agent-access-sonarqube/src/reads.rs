use crate::SERVICE;
use crate::actions::ProjectRef;
use crate::project::{ProjectProof, matching_component, verify_project};
use crate::upstream::{ReadStage, SonarOperation, protocol_failure, scope_unresolved};
use agent_access_provider::{ProviderError, ProviderResult};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

const METRIC_KEY_LIMIT: usize = 64;
const GATE_CODE_LIMIT: usize = 16;
const MEASURE_TEXT_LIMIT: usize = 64;

pub(crate) async fn view_quality_gate(
    operation: &SonarOperation<'_>,
    project_key: &str,
    requested: ProjectRef<'_>,
) -> Result<ProviderResult, ProviderError> {
    let proof = verify_project(operation, project_key, requested).await?;
    let mut query = vec![("projectKey", proof.project_key())];
    query.extend(proof.requested_ref().query_pair());
    let response = operation
        .get(ReadStage::QualityGate, &query, quality_gate_fields)
        .await?;
    Ok(
        response
            .into_result(|fields| project_result(operation, proof, "quality_gate.view", fields)),
    )
}

pub(crate) async fn list_measures(
    operation: &SonarOperation<'_>,
    project_key: &str,
    requested: ProjectRef<'_>,
    metric_keys: &[&str],
) -> Result<ProviderResult, ProviderError> {
    let proof = verify_project(operation, project_key, requested).await?;
    let requested_metrics = metric_keys.join(",");
    let mut query = vec![
        ("component", proof.project_key()),
        ("metricKeys", requested_metrics.as_str()),
    ];
    query.extend(proof.requested_ref().query_pair());
    let response = operation
        .get(ReadStage::Measures, &query, |body| {
            project_measures(body, proof.project_key(), proof.resolved_ref(), metric_keys)
        })
        .await?;
    Ok(response.into_result(|measures| {
        project_result(
            operation,
            proof,
            "measure.list",
            Map::from_iter([("measures".into(), Value::Array(measures))]),
        )
    }))
}

fn project_result(
    operation: &SonarOperation<'_>,
    proof: ProjectProof<'_>,
    action: &'static str,
    mut fields: Map<String, Value>,
) -> ProviderResult {
    fields.insert("projectKey".into(), proof.project_key().into());
    proof.resolved_ref().insert_into(&mut fields);
    ProviderResult::new(Value::Object(fields))
        .with_object_ids(json!({"projectKey": proof.project_key()}))
        .with_audit(json!({
            "provider": SERVICE,
            "operation": action,
            "egressProxy": operation.egress_route().audit_value(),
        }))
}

fn quality_gate_fields(body: &Value) -> Result<Map<String, Value>, ProviderError> {
    let gate = body
        .get("projectStatus")
        .and_then(Value::as_object)
        .ok_or_else(invalid_read)?;
    let status = required_string(gate, "status", GATE_CODE_LIMIT)?;
    let conditions = array_or_empty(gate, "conditions")?
        .iter()
        .map(quality_gate_condition)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Map::from_iter([
        ("status".into(), status.into()),
        ("conditions".into(), Value::Array(conditions)),
    ]))
}

fn quality_gate_condition(condition: &Value) -> Result<Value, ProviderError> {
    let condition = condition.as_object().ok_or_else(invalid_read)?;
    let mut projected = Map::from_iter([
        (
            "metricKey".into(),
            required_string(condition, "metricKey", METRIC_KEY_LIMIT)?.into(),
        ),
        (
            "status".into(),
            required_string(condition, "status", GATE_CODE_LIMIT)?.into(),
        ),
    ]);
    for (field, limit) in [
        ("comparator", GATE_CODE_LIMIT),
        ("errorThreshold", MEASURE_TEXT_LIMIT),
        ("actualValue", MEASURE_TEXT_LIMIT),
    ] {
        if let Some(value) = optional_string(condition, field, limit)? {
            projected.insert(field.into(), value.into());
        }
    }
    Ok(Value::Object(projected))
}

fn project_measures(
    body: &Value,
    project_key: &str,
    expected_ref: ProjectRef<'_>,
    metric_keys: &[&str],
) -> Result<Vec<Value>, ProviderError> {
    let response = body.as_object().ok_or_else(invalid_read)?;
    let component = matching_component(response, project_key)?;
    let reported_ref = ProjectRef::from_response(component)?;
    if reported_ref != ProjectRef::Main && reported_ref != expected_ref {
        return Err(scope_unresolved());
    }
    let mut measures = BTreeMap::new();
    for entry in array_or_empty(component, "measures")? {
        let entry = entry.as_object().ok_or_else(invalid_read)?;
        let key = required_string(entry, "metric", METRIC_KEY_LIMIT)?;
        if metric_keys.contains(&key) && measures.insert(key, entry).is_some() {
            return Err(invalid_read());
        }
    }
    let mut projected = Vec::new();
    for &key in metric_keys {
        if let Some(measure) = measures.get(key)
            && let Some(measure) = project_measure(key, measure)?
        {
            projected.push(measure);
        }
    }
    Ok(projected)
}

fn project_measure(
    key: &str,
    measure: &Map<String, Value>,
) -> Result<Option<Value>, ProviderError> {
    let value = optional_string(measure, "value", MEASURE_TEXT_LIMIT)?;
    let new_code_value = match measure.get("period") {
        None => None,
        Some(Value::Object(period)) => optional_string(period, "value", MEASURE_TEXT_LIMIT)?,
        Some(_) => return Err(invalid_read()),
    };
    if value.is_none() && new_code_value.is_none() {
        return Ok(None);
    }
    let mut projected = Map::from_iter([("metricKey".into(), key.into())]);
    if let Some(value) = value {
        projected.insert("value".into(), value.into());
    }
    if let Some(value) = new_code_value {
        projected.insert("newCodeValue".into(), value.into());
    }
    Ok(Some(Value::Object(projected)))
}

fn required_string<'a>(
    object: &'a Map<String, Value>,
    field: &str,
    max_length: usize,
) -> Result<&'a str, ProviderError> {
    optional_string(object, field, max_length)?.ok_or_else(invalid_read)
}

fn optional_string<'a>(
    object: &'a Map<String, Value>,
    field: &str,
    max_length: usize,
) -> Result<Option<&'a str>, ProviderError> {
    object
        .get(field)
        .map(|value| {
            value
                .as_str()
                .filter(|value| value.chars().count() <= max_length)
                .ok_or_else(invalid_read)
        })
        .transpose()
}

fn array_or_empty<'a>(
    object: &'a Map<String, Value>,
    field: &str,
) -> Result<&'a [Value], ProviderError> {
    match object.get(field) {
        None => Ok(&[]),
        Some(Value::Array(values)) => Ok(values),
        Some(_) => Err(invalid_read()),
    }
}

fn invalid_read() -> ProviderError {
    protocol_failure("SonarQube returned an invalid project data response")
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_access_provider::ReasonCode;

    #[test]
    fn projects_gate_conditions_and_accepts_none() {
        let body = json!({"projectStatus": {
            "status": "ERROR",
            "conditions": [{
                "status": "ERROR",
                "metricKey": "new_software_quality_security_rating",
                "comparator": "GT",
                "errorThreshold": "1",
                "actualValue": "2",
                "warningThreshold": "1",
            }, {"status": "NONE", "metricKey": "new_coverage"}],
            "ignoredConditions": false,
        }});
        assert_eq!(
            Value::Object(quality_gate_fields(&body).unwrap()),
            json!({
                "status": "ERROR",
                "conditions": [{
                    "status": "ERROR",
                    "metricKey": "new_software_quality_security_rating",
                    "comparator": "GT",
                    "errorThreshold": "1",
                    "actualValue": "2",
                }, {"status": "NONE", "metricKey": "new_coverage"}]
            }),
        );
        assert_eq!(
            Value::Object(
                quality_gate_fields(&json!({"projectStatus": {"status": "NONE"}})).unwrap()
            ),
            json!({"status": "NONE", "conditions": []}),
        );
        assert_eq!(
            quality_gate_fields(&json!({"projectStatus": {"status": "NONE", "conditions": null}}))
                .unwrap_err()
                .reason_code(),
            ReasonCode::UpstreamProtocolFailed,
        );
    }

    #[test]
    fn projects_only_available_measures_in_requested_order() {
        let body = json!({"component": {
            "key": "P",
            "qualifier": "TRK",
            "pullRequest": "5",
            "measures": [
                {"metric": "new_coverage", "period": {"value": "94.5", "bestValue": true}},
                {"metric": "violations", "value": "42"},
                {"metric": "coverage", "value": "76.2", "bestValue": false},
                {"metric": "ncloc"},
            ],
        }, "metrics": [{"key": "coverage", "name": "Coverage"}]});
        assert_eq!(
            project_measures(
                &body,
                "P",
                ProjectRef::PullRequest("5"),
                &[
                    "coverage",
                    "ncloc",
                    "new_coverage",
                    "duplicated_lines_density"
                ],
            )
            .unwrap(),
            vec![
                json!({"metricKey": "coverage", "value": "76.2"}),
                json!({"metricKey": "new_coverage", "newCodeValue": "94.5"}),
            ],
        );
    }

    #[test]
    fn rejects_wrong_measure_owner_and_ref() {
        for body in [
            json!({"component": {"key": "Q", "qualifier": "TRK"}}),
            json!({"component": {"key": "P", "qualifier": "FIL"}}),
            json!({"component": {"key": "P", "qualifier": "TRK", "pullRequest": "6"}}),
            json!({"component": {"key": "P", "qualifier": "TRK", "pullRequest": 5}}),
            json!({"component": {"key": "P", "qualifier": "TRK", "branch": "other"}}),
        ] {
            assert_eq!(
                project_measures(&body, "P", ProjectRef::PullRequest("5"), &["coverage"])
                    .unwrap_err(),
                scope_unresolved(),
            );
        }
    }

    #[test]
    fn rejects_oversized_gate_and_measure_fields() {
        let gate = json!({"projectStatus": {
            "status": "OK",
            "conditions": [{"status": "OK", "metricKey": "coverage"}],
        }});
        let mut invalid = gate.clone();
        invalid["projectStatus"]["status"] = json!("x".repeat(GATE_CODE_LIMIT + 1));
        assert_eq!(
            quality_gate_fields(&invalid).unwrap_err().reason_code(),
            ReasonCode::UpstreamProtocolFailed,
        );
        for (field, limit) in [
            ("metricKey", METRIC_KEY_LIMIT),
            ("status", GATE_CODE_LIMIT),
            ("comparator", GATE_CODE_LIMIT),
            ("errorThreshold", MEASURE_TEXT_LIMIT),
            ("actualValue", MEASURE_TEXT_LIMIT),
        ] {
            let mut invalid = gate.clone();
            invalid["projectStatus"]["conditions"][0][field] = json!("x".repeat(limit + 1));
            assert_eq!(
                quality_gate_fields(&invalid).unwrap_err().reason_code(),
                ReasonCode::UpstreamProtocolFailed,
            );
        }

        for measure in [
            json!({"metric": "coverage", "value": "1".repeat(MEASURE_TEXT_LIMIT + 1)}),
            json!({"metric": "coverage", "period": {"value": "1".repeat(MEASURE_TEXT_LIMIT + 1)}}),
        ] {
            let body =
                json!({"component": {"key": "P", "qualifier": "TRK", "measures": [measure]}});
            assert_eq!(
                project_measures(&body, "P", ProjectRef::Main, &["coverage"])
                    .unwrap_err()
                    .reason_code(),
                ReasonCode::UpstreamProtocolFailed,
            );
        }
    }
}

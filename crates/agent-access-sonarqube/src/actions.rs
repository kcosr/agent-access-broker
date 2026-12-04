use crate::{PROJECT_SCOPE, documentation};
use agent_access_provider::{ActionDescriptor, ProviderError, ReasonCode, ResultSchemaBundle};
use serde_json::{Value, json};

const PROJECT_VIEW: &str = "project.view";
const PROJECT_KEY_MAX_BYTES: usize = 400;
const PROJECT_KEY_PATTERN: &str = "^[A-Za-z0-9._:-]*[A-Za-z._:-][A-Za-z0-9._:-]*$";

static RESULT_SCHEMAS: ResultSchemaBundle =
    ResultSchemaBundle::new(&[include_str!("result-schemas.json")]);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Action {
    ProjectView,
}

impl Action {
    pub(crate) fn parse(action: &str) -> Result<Self, ProviderError> {
        match action {
            PROJECT_VIEW => Ok(Self::ProjectView),
            _ => Err(ProviderError::deny(
                ReasonCode::ServiceActionDenied,
                "SonarQube action is unavailable",
            )),
        }
    }

    pub(crate) fn project_key(self, inputs: &Value) -> Result<&str, ProviderError> {
        match self {
            Self::ProjectView => {
                let object = inputs.as_object().ok_or_else(|| {
                    input_invalid("SonarQube project.view inputs must be an object")
                })?;
                if object.keys().any(|key| key != "projectKey") {
                    return Err(input_invalid(
                        "SonarQube project.view accepts only projectKey",
                    ));
                }
                object
                    .get("projectKey")
                    .and_then(Value::as_str)
                    .filter(|key| is_project_key(key))
                    .ok_or_else(|| {
                        input_invalid(
                            "SonarQube projectKey must contain 1–400 ASCII letters, digits, '.', '-', '_' or ':', including at least one non-digit",
                        )
                    })
            }
        }
    }
}

fn input_invalid(message: &'static str) -> ProviderError {
    ProviderError::deny(ReasonCode::InputInvalid, message)
}

pub(crate) fn is_project_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= PROJECT_KEY_MAX_BYTES
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b':'))
        && key.bytes().any(|byte| !byte.is_ascii_digit())
}

pub(crate) fn descriptors() -> Vec<ActionDescriptor> {
    vec![
        ActionDescriptor::new(
            PROJECT_VIEW,
            "Read a SonarQube project's name and last analysis time",
            json!({
                "type": "object",
                "required": ["projectKey"],
                "additionalProperties": false,
                "properties": {
                    "projectKey": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": PROJECT_KEY_MAX_BYTES,
                        "pattern": PROJECT_KEY_PATTERN,
                        "description": "Exact, case-sensitive SonarQube project key"
                    }
                }
            }),
        )
        .scope(PROJECT_SCOPE)
        .credential_modes(["service"])
        .read_only()
        .audit_input("projectKey", "Project key")
        .documentation(documentation::for_action(PROJECT_VIEW))
        .result_schemas(RESULT_SCHEMAS.action(PROJECT_VIEW)),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn project_keys_are_exact_and_limited_to_sonarqube_project_key_grammar() {
        let maximum = "A".repeat(PROJECT_KEY_MAX_BYTES);
        let overlong = format!("{maximum}A");
        for key in ["A", "_", "org:Payment_API-2.0", maximum.as_str()] {
            assert!(is_project_key(key), "{key}");
            let input = json!({"projectKey": key});
            assert_eq!(Action::ProjectView.project_key(&input).unwrap(), key);
        }
        for key in ["", "123", " A", "A\n", "x/y", "x,y", "café", &overlong] {
            assert!(!is_project_key(key), "{key:?}");
        }
    }

    #[test]
    fn project_view_rejects_other_inputs_without_echoing_them() {
        for input in [
            Value::Null,
            json!({}),
            json!({"project": "sample"}),
            json!({"projectKey": null}),
            json!({"projectKey": ["sample"]}),
            json!({"projectKey": "sample", "branch": "private"}),
        ] {
            let error = Action::ProjectView
                .project_key(&input)
                .expect_err("invalid project.view inputs");
            assert_eq!(error.reason_code(), ReasonCode::InputInvalid);
            assert!(!error.message.contains("private"));
        }
    }

    #[test]
    fn documented_examples_pass_the_same_parser_as_invocations() {
        let actions = descriptors();
        let action_ids: Vec<_> = actions
            .iter()
            .map(|action| action.action.as_str())
            .collect();
        assert_eq!(action_ids, RESULT_SCHEMAS.actions());

        for action in &actions {
            let examples = action.documentation.as_ref().unwrap()["inputExamples"]
                .as_array()
                .unwrap();
            assert!(!examples.is_empty());
            for example in examples {
                assert!(!example["label"].as_str().unwrap().is_empty());
                Action::parse(&action.action)
                    .unwrap()
                    .project_key(&example["inputs"])
                    .unwrap();
            }
        }
    }
}

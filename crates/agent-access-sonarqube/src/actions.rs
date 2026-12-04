use crate::{PROJECT_SCOPE, documentation, search::SEARCH_CURSOR};
use agent_access_provider::{ActionDescriptor, ProviderError, ReasonCode, ResultSchemaBundle};
use chrono::NaiveDateTime;
use serde_json::{Map, Value, json};

const PROJECT_KEY_MAX_BYTES: usize = 400;
const PROJECT_KEY_PATTERN: &str = "^[A-Za-z0-9._:-]*[A-Za-z._:-][A-Za-z0-9._:-]*$";
const ISSUE_KEY_MAX_BYTES: usize = 128;
const COMMENT_TEXT_MAX_BYTES: usize = 8 * 1024;
const BRANCH_MAX_BYTES: usize = 255;
const PULL_REQUEST_MAX_BYTES: usize = 128;
const UTC_SECONDS_FORMAT: &str = "%Y-%m-%dT%H:%M:%SZ";
const UTC_SECONDS_PATTERN: &str = "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$";

const DEFAULT_METRICS: [&str; 3] = ["ncloc", "coverage", "duplicated_lines_density"];
const METRICS: [&str; 5] = [
    "ncloc",
    "coverage",
    "duplicated_lines_density",
    "new_coverage",
    "new_duplicated_lines_density",
];
const ISSUE_STATUSES: [&str; 6] = [
    "OPEN",
    "CONFIRMED",
    "ACCEPTED",
    "FALSE_POSITIVE",
    "FIXED",
    "IN_SANDBOX",
];
const DEFAULT_PAGE_SIZE: u32 = 25;
const PAGE_SIZES: [u32; 5] = [1, 10, 25, 50, 100];

static RESULT_SCHEMAS: ResultSchemaBundle =
    ResultSchemaBundle::new(&[include_str!("result-schemas.json")]);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Action {
    ProjectView,
    QualityGateView,
    MeasureList,
    IssueView,
    IssueSearch,
    IssueCommentAdd,
    IssueTransitionApply,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ProjectRef<'a> {
    Main,
    Branch(&'a str),
    PullRequest(&'a str),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum IssueTransition {
    Accept,
    FalsePositive,
    Reopen,
}

impl IssueTransition {
    pub(crate) const SUPPORTED: [Self; 3] = [Self::Accept, Self::FalsePositive, Self::Reopen];

    pub(crate) fn parse(key: &str) -> Option<Self> {
        Self::SUPPORTED
            .into_iter()
            .find(|transition| transition.key() == key)
    }

    pub(crate) const fn key(self) -> &'static str {
        match self {
            Self::Accept => "accept",
            Self::FalsePositive => "falsepositive",
            Self::Reopen => "reopen",
        }
    }

    pub(crate) const fn destination(self) -> &'static str {
        match self {
            Self::Accept => "ACCEPTED",
            Self::FalsePositive => "FALSE_POSITIVE",
            Self::Reopen => "OPEN",
        }
    }
}

pub(crate) struct Target<'a> {
    pub(crate) project_key: &'a str,
    pub(crate) reference: ProjectRef<'a>,
}

pub(crate) struct IssueLocator<'a> {
    pub(crate) project_key: &'a str,
    pub(crate) issue_key: &'a str,
}

pub(crate) struct SearchInputs<'a> {
    pub(crate) target: Target<'a>,
    pub(crate) issue_statuses: Vec<&'a str>,
    pub(crate) new_code_only: bool,
    pub(crate) created_from: Option<&'a str>,
    pub(crate) created_before: Option<&'a str>,
    pub(crate) page_size: u32,
    pub(crate) cursor: Option<&'a str>,
}

pub(crate) enum Inputs<'a> {
    ProjectView {
        project_key: &'a str,
    },
    QualityGateView(Target<'a>),
    MeasureList {
        target: Target<'a>,
        metric_keys: Vec<&'a str>,
    },
    IssueView(IssueLocator<'a>),
    IssueSearch(SearchInputs<'a>),
    IssueCommentAdd {
        locator: IssueLocator<'a>,
        text: &'a str,
    },
    IssueTransitionApply {
        locator: IssueLocator<'a>,
        transition: IssueTransition,
    },
}

impl<'a> Inputs<'a> {
    pub(crate) fn project_key(&self) -> &'a str {
        match self {
            Self::ProjectView { project_key } => project_key,
            Self::QualityGateView(target) | Self::MeasureList { target, .. } => target.project_key,
            Self::IssueView(locator)
            | Self::IssueCommentAdd { locator, .. }
            | Self::IssueTransitionApply { locator, .. } => locator.project_key,
            Self::IssueSearch(search) => search.target.project_key,
        }
    }
}

impl Action {
    const ALL: [Self; 7] = [
        Self::ProjectView,
        Self::QualityGateView,
        Self::MeasureList,
        Self::IssueView,
        Self::IssueSearch,
        Self::IssueCommentAdd,
        Self::IssueTransitionApply,
    ];

    fn id(self) -> &'static str {
        match self {
            Self::ProjectView => "project.view",
            Self::QualityGateView => "quality_gate.view",
            Self::MeasureList => "measure.list",
            Self::IssueView => "issue.view",
            Self::IssueSearch => "issue.search",
            Self::IssueCommentAdd => "issue.comment.add",
            Self::IssueTransitionApply => "issue.transition.apply",
        }
    }

    pub(crate) fn parse(action: &str) -> Result<Self, ProviderError> {
        Self::ALL
            .into_iter()
            .find(|candidate| candidate.id() == action)
            .ok_or_else(|| {
                ProviderError::deny(
                    ReasonCode::ServiceActionDenied,
                    "SonarQube action is unavailable",
                )
            })
    }

    pub(crate) fn parse_inputs(self, inputs: &Value) -> Result<Inputs<'_>, ProviderError> {
        let object = inputs
            .as_object()
            .ok_or_else(|| input_invalid("SonarQube action inputs must be an object"))?;
        let supplemental: &[&str] = match self {
            Self::ProjectView => &[],
            Self::QualityGateView => &["branch", "pullRequest"],
            Self::MeasureList => &["branch", "pullRequest", "metricKeys"],
            Self::IssueView => &["issueKey"],
            Self::IssueSearch => &[
                "branch",
                "pullRequest",
                "issueStatuses",
                "newCodeOnly",
                "createdFrom",
                "createdBefore",
                "pageSize",
                "cursor",
            ],
            Self::IssueCommentAdd => &["issueKey", "text"],
            Self::IssueTransitionApply => &["issueKey", "transition"],
        };
        if object
            .keys()
            .any(|key| key != "projectKey" && !supplemental.contains(&key.as_str()))
        {
            return Err(input_invalid(format!(
                "SonarQube {} received an unsupported input field",
                self.id()
            )));
        }
        let project_key = project_key(object)?;
        match self {
            Self::ProjectView => Ok(Inputs::ProjectView { project_key }),
            Self::QualityGateView => Ok(Inputs::QualityGateView(target(object, project_key)?)),
            Self::MeasureList => Ok(Inputs::MeasureList {
                target: target(object, project_key)?,
                metric_keys: string_list(object, "metricKeys", &METRICS)?
                    .unwrap_or_else(|| DEFAULT_METRICS.to_vec()),
            }),
            Self::IssueView => Ok(Inputs::IssueView(issue_locator(object, project_key)?)),
            Self::IssueSearch => Ok(Inputs::IssueSearch(search_inputs(object, project_key)?)),
            Self::IssueCommentAdd => Ok(Inputs::IssueCommentAdd {
                locator: issue_locator(object, project_key)?,
                text: comment_text(object)?,
            }),
            Self::IssueTransitionApply => Ok(Inputs::IssueTransitionApply {
                locator: issue_locator(object, project_key)?,
                transition: object
                    .get("transition")
                    .and_then(Value::as_str)
                    .and_then(IssueTransition::parse)
                    .ok_or_else(|| {
                        input_invalid(
                            "SonarQube transition must be accept, falsepositive, or reopen",
                        )
                    })?,
            }),
        }
    }

    fn has_issue_locator(self) -> bool {
        matches!(
            self,
            Self::IssueView | Self::IssueCommentAdd | Self::IssueTransitionApply
        )
    }

    fn descriptor(self) -> ActionDescriptor {
        let description = match self {
            Self::ProjectView => "Read a SonarQube project's name and last analysis time",
            Self::QualityGateView => {
                "Read a SonarQube project's quality gate status and conditions"
            }
            Self::MeasureList => "Read code size, coverage, and duplication measures",
            Self::IssueView => "Read one SonarQube issue and its upstream workflow options",
            Self::IssueSearch => "Search a SonarQube project's issues with scoped pagination",
            Self::IssueCommentAdd => "Add a comment to a SonarQube issue",
            Self::IssueTransitionApply => {
                "Accept, mark false positive, or reopen a SonarQube issue"
            }
        };
        let id = self.id();
        let mut descriptor = ActionDescriptor::new(id, description, self.input_schema())
            .scope(PROJECT_SCOPE)
            .credential_modes(["service", "per_user"])
            .audit_input("projectKey", "Project key")
            .documentation(documentation::for_action(id))
            .result_schemas(RESULT_SCHEMAS.action(id));
        if !matches!(self, Self::IssueCommentAdd | Self::IssueTransitionApply) {
            descriptor = descriptor.read_only();
        }
        if self.has_issue_locator() {
            descriptor = descriptor.audit_input("issueKey", "Issue key");
        }
        if self == Self::IssueTransitionApply {
            descriptor = descriptor.audit_input("transition", "Transition");
        }
        descriptor
    }

    fn input_schema(self) -> Value {
        let mut required = vec!["projectKey"];
        let mut properties = json!({
            "projectKey": {
                "type": "string",
                "minLength": 1,
                "maxLength": PROJECT_KEY_MAX_BYTES,
                "pattern": PROJECT_KEY_PATTERN,
                "description": "Exact, case-sensitive SonarQube project key"
            }
        });
        if matches!(
            self,
            Self::QualityGateView | Self::MeasureList | Self::IssueSearch
        ) {
            properties["branch"] = json!({
                "type": "string",
                "minLength": 1,
                "maxLength": BRANCH_MAX_BYTES,
                "description": "Exact branch name. Provide branch or pullRequest. Omit both for main."
            });
            properties["pullRequest"] = json!({
                "type": "string",
                "minLength": 1,
                "maxLength": PULL_REQUEST_MAX_BYTES,
                "pattern": "^[!-~]+$",
                "description": "Exact pull request key. Provide branch or pullRequest. Omit both for main."
            });
        }
        if self.has_issue_locator() {
            required.push("issueKey");
            properties["issueKey"] = json!({
                "type": "string",
                "minLength": 1,
                "maxLength": ISSUE_KEY_MAX_BYTES,
                "pattern": "^[A-Za-z0-9_-]+$",
                "description": "Exact issue key returned by issue.search"
            });
        }
        match self {
            Self::ProjectView | Self::QualityGateView | Self::IssueView => {}
            Self::MeasureList => {
                properties["metricKeys"] = json!({
                    "type": "array",
                    "minItems": 1,
                    "maxItems": METRICS.len(),
                    "uniqueItems": true,
                    "default": DEFAULT_METRICS,
                    "items": {"type": "string", "enum": METRICS}
                });
            }
            Self::IssueSearch => {
                properties["issueStatuses"] = json!({
                    "type": "array",
                    "minItems": 1,
                    "maxItems": ISSUE_STATUSES.len(),
                    "uniqueItems": true,
                    "items": {"type": "string", "enum": ISSUE_STATUSES}
                });
                properties["newCodeOnly"] = json!({
                    "type": "boolean",
                    "default": false,
                    "description": "Limit a main or branch search to new code. Leave creation bounds omitted when true."
                });
                properties["createdFrom"] = json!({
                    "type": "string",
                    "pattern": UTC_SECONDS_PATTERN,
                    "description": "Inclusive creation time in UTC. Must precede createdBefore when both are supplied."
                });
                properties["createdBefore"] = json!({
                    "type": "string",
                    "pattern": UTC_SECONDS_PATTERN,
                    "description": "Exclusive creation time in UTC"
                });
                properties["pageSize"] = json!({
                    "type": "integer",
                    "enum": PAGE_SIZES,
                    "default": DEFAULT_PAGE_SIZE
                });
                properties["cursor"] = json!({
                    "type": "string",
                    "minLength": 1,
                    "maxLength": SEARCH_CURSOR.max_token_bytes(),
                    "description": "nextCursor from a prior search with the same project, ref, filters, and page size"
                });
            }
            Self::IssueCommentAdd => {
                required.push("text");
                properties["text"] = json!({
                    "type": "string",
                    "minLength": 1,
                    "maxLength": COMMENT_TEXT_MAX_BYTES,
                    "description": "Nonblank comment text up to 8192 UTF-8 bytes. Newline, carriage return, and tab are the permitted control characters."
                });
            }
            Self::IssueTransitionApply => {
                required.push("transition");
                properties["transition"] = json!({
                    "type": "string",
                    "enum": IssueTransition::SUPPORTED.map(IssueTransition::key),
                    "description": "Workflow transition currently available to the selected SonarQube account on this issue"
                });
            }
        }
        json!({
            "type": "object",
            "required": required,
            "additionalProperties": false,
            "properties": properties
        })
    }
}

pub(crate) fn descriptors() -> Vec<ActionDescriptor> {
    Action::ALL.into_iter().map(Action::descriptor).collect()
}

fn input_invalid(message: impl Into<String>) -> ProviderError {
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

pub(crate) fn is_issue_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= ISSUE_KEY_MAX_BYTES
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

pub(crate) fn is_branch_name(branch: &str) -> bool {
    !branch.is_empty()
        && branch.len() <= BRANCH_MAX_BYTES
        && branch.trim() == branch
        && !branch.chars().any(char::is_control)
}

pub(crate) fn is_pull_request_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= PULL_REQUEST_MAX_BYTES
        && key.bytes().all(|byte| byte.is_ascii_graphic())
}

fn project_key(object: &Map<String, Value>) -> Result<&str, ProviderError> {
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

fn issue_locator<'a>(
    object: &'a Map<String, Value>,
    project_key: &'a str,
) -> Result<IssueLocator<'a>, ProviderError> {
    let issue_key = object
        .get("issueKey")
        .and_then(Value::as_str)
        .filter(|key| is_issue_key(key))
        .ok_or_else(|| {
            input_invalid("SonarQube issueKey must contain 1–128 ASCII letters, digits, '_' or '-'")
        })?;
    Ok(IssueLocator {
        project_key,
        issue_key,
    })
}

fn comment_text(object: &Map<String, Value>) -> Result<&str, ProviderError> {
    object
        .get("text")
        .and_then(Value::as_str)
        .filter(|text| {
            text.len() <= COMMENT_TEXT_MAX_BYTES
                && !text.trim().is_empty()
                && !text
                    .chars()
                    .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\r' | '\t'))
        })
        .ok_or_else(|| {
            input_invalid(
                "SonarQube text must be nonblank and at most 8192 UTF-8 bytes with only newline, carriage return, or tab as control characters",
            )
        })
}

fn optional_string<'a>(
    object: &'a Map<String, Value>,
    field: &'static str,
) -> Result<Option<&'a str>, ProviderError> {
    object
        .get(field)
        .map(|value| {
            value
                .as_str()
                .ok_or_else(|| input_invalid(format!("SonarQube {field} must be a string")))
        })
        .transpose()
}

fn target<'a>(
    object: &'a Map<String, Value>,
    project_key: &'a str,
) -> Result<Target<'a>, ProviderError> {
    let branch = optional_string(object, "branch")?;
    let pull_request = optional_string(object, "pullRequest")?;
    let reference = match (branch, pull_request) {
        (None, None) => ProjectRef::Main,
        (Some(branch), None) if is_branch_name(branch) => ProjectRef::Branch(branch),
        (None, Some(pull_request)) if is_pull_request_key(pull_request) => {
            ProjectRef::PullRequest(pull_request)
        }
        (Some(_), Some(_)) => {
            return Err(input_invalid(
                "Specify either SonarQube branch or pullRequest",
            ));
        }
        (Some(_), None) => {
            return Err(input_invalid(
                "SonarQube branch must contain 1–255 UTF-8 bytes without control characters or surrounding whitespace",
            ));
        }
        (None, Some(_)) => {
            return Err(input_invalid(
                "SonarQube pullRequest must contain 1–128 visible ASCII characters",
            ));
        }
    };
    Ok(Target {
        project_key,
        reference,
    })
}

fn string_list<'a>(
    object: &'a Map<String, Value>,
    field: &'static str,
    allowed: &[&str],
) -> Result<Option<Vec<&'a str>>, ProviderError> {
    let Some(value) = object.get(field) else {
        return Ok(None);
    };
    let invalid = || {
        input_invalid(format!(
            "SonarQube {field} must be a nonempty list of unique supported values"
        ))
    };
    let items = value
        .as_array()
        .filter(|items| !items.is_empty() && items.len() <= allowed.len())
        .ok_or_else(invalid)?;
    let mut values = Vec::with_capacity(items.len());
    for item in items {
        let value = item
            .as_str()
            .filter(|value| allowed.contains(value))
            .ok_or_else(invalid)?;
        if values.contains(&value) {
            return Err(invalid());
        }
        values.push(value);
    }
    Ok(Some(values))
}

fn creation_bound<'a>(
    object: &'a Map<String, Value>,
    field: &'static str,
) -> Result<Option<&'a str>, ProviderError> {
    let Some(value) = optional_string(object, field)? else {
        return Ok(None);
    };
    if value.len() == 20
        && let Ok(date) = NaiveDateTime::parse_from_str(value, UTC_SECONDS_FORMAT)
        && date.and_utc().timestamp_subsec_nanos() == 0
        && date.format(UTC_SECONDS_FORMAT).to_string() == value
    {
        return Ok(Some(value));
    }
    Err(input_invalid(format!(
        "SonarQube {field} must be a valid UTC date in YYYY-MM-DDTHH:MM:SSZ form"
    )))
}

fn search_inputs<'a>(
    object: &'a Map<String, Value>,
    project_key: &'a str,
) -> Result<SearchInputs<'a>, ProviderError> {
    let target = target(object, project_key)?;
    let mut issue_statuses =
        string_list(object, "issueStatuses", &ISSUE_STATUSES)?.unwrap_or_default();
    issue_statuses.sort_unstable();
    let new_code_only = match object.get("newCodeOnly") {
        None => false,
        Some(value) => value
            .as_bool()
            .ok_or_else(|| input_invalid("SonarQube newCodeOnly must be a boolean"))?,
    };
    let created_from = creation_bound(object, "createdFrom")?;
    let created_before = creation_bound(object, "createdBefore")?;
    if new_code_only
        && (matches!(target.reference, ProjectRef::PullRequest(_))
            || created_from.is_some()
            || created_before.is_some())
    {
        return Err(input_invalid(
            "SonarQube newCodeOnly requires a main or branch search without creation bounds",
        ));
    }
    // Both dates are validated canonical UTC strings, so lexical order is chronological.
    if created_from
        .zip(created_before)
        .is_some_and(|(from, before)| from >= before)
    {
        return Err(input_invalid(
            "SonarQube createdFrom must precede createdBefore",
        ));
    }
    let page_size = match object.get("pageSize") {
        None => DEFAULT_PAGE_SIZE,
        Some(value) => value
            .as_u64()
            .and_then(|number| u32::try_from(number).ok())
            .filter(|number| PAGE_SIZES.contains(number))
            .ok_or_else(|| input_invalid("SonarQube pageSize must be 1, 10, 25, 50, or 100"))?,
    };
    let cursor = optional_string(object, "cursor")?;
    if cursor
        .is_some_and(|cursor| cursor.is_empty() || cursor.len() > SEARCH_CURSOR.max_token_bytes())
    {
        return Err(input_invalid(
            "SonarQube cursor must be the nextCursor value from a prior search",
        ));
    }
    Ok(SearchInputs {
        target,
        issue_statuses,
        new_code_only,
        created_from,
        created_before,
        page_size,
        cursor,
    })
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
            assert_eq!(
                Action::ProjectView
                    .parse_inputs(&input)
                    .unwrap()
                    .project_key(),
                key
            );
        }
        for key in ["", "123", " A", "A\n", "x/y", "x,y", "café", &overlong] {
            assert!(!is_project_key(key), "{key:?}");
        }
        for key in ["opaque-issue_1", "a", "_"] {
            assert!(is_issue_key(key));
        }
        for key in [
            "",
            "issue:123",
            "issue.123",
            "issue\n",
            "issué",
            &"x".repeat(129),
        ] {
            assert!(!is_issue_key(key));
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
            assert_invalid(Action::ProjectView, &input);
        }
    }

    #[test]
    fn ref_inputs_preserve_exact_branches_and_pull_request_keys() {
        for (field, value, expected) in [
            (
                "branch",
                "feature/Sub gén",
                ProjectRef::Branch("feature/Sub gén"),
            ),
            ("pullRequest", "0031", ProjectRef::PullRequest("0031")),
            (
                "pullRequest",
                "MR/#41+@",
                ProjectRef::PullRequest("MR/#41+@"),
            ),
        ] {
            let input = json!({"projectKey": "Payments", (field): value});
            let Inputs::QualityGateView(target) =
                Action::QualityGateView.parse_inputs(&input).unwrap()
            else {
                panic!("quality gate view")
            };
            assert_eq!(target.reference, expected);
        }
        for input in [
            json!({"projectKey":"Payments","branch":"","pullRequest":"private"}),
            json!({"projectKey":"Payments","pullRequest":" 31"}),
            json!({"projectKey":"Payments","pullRequest":31}),
            json!({"projectKey":"Payments","branch":"x".repeat(256)}),
            json!({"projectKey":"Payments","branch":"é".repeat(128)}),
            json!({"projectKey":"Payments","branch":"x\tb"}),
            json!({"projectKey":"Payments","branch":" x"}),
            json!({"projectKey":"Payments","branch":null}),
        ] {
            assert_invalid(Action::MeasureList, &input);
        }
        assert_invalid(
            Action::IssueView,
            &json!({"projectKey": "Payments", "issueKey": "A", "pullRequest": "31"}),
        );
    }

    #[test]
    fn measures_preserve_requested_order_and_supply_defaults() {
        for (input, expected) in [
            (json!({"projectKey": "test"}), DEFAULT_METRICS.to_vec()),
            (
                json!({"projectKey": "test", "metricKeys": ["new_coverage", "ncloc"]}),
                vec!["new_coverage", "ncloc"],
            ),
        ] {
            let Inputs::MeasureList {
                target,
                metric_keys,
            } = Action::MeasureList.parse_inputs(&input).unwrap()
            else {
                panic!("measure list")
            };
            assert_eq!(target.reference, ProjectRef::Main);
            assert_eq!(metric_keys, expected);
        }
        for values in [
            json!([]),
            json!(null),
            json!(["ncloc", "ncloc"]),
            json!(["ncloc", "unknown"]),
        ] {
            assert_invalid(
                Action::MeasureList,
                &json!({"projectKey":"test","metricKeys":values}),
            );
        }
    }

    #[test]
    fn search_inputs_normalize_defaults_and_status_order() {
        let input = json!({
            "projectKey":"Payments:API",
            "pullRequest":"42",
            "issueStatuses":["OPEN","FALSE_POSITIVE","IN_SANDBOX"],
            "createdFrom":"2024-02-29T12:03:00Z",
            "createdBefore":"2024-03-01T00:00:00Z"
        });
        let Inputs::IssueSearch(search) = Action::IssueSearch.parse_inputs(&input).unwrap() else {
            panic!("issue search")
        };
        assert_eq!(search.target.project_key, "Payments:API");
        assert_eq!(search.target.reference, ProjectRef::PullRequest("42"));
        assert_eq!(
            search.issue_statuses,
            ["FALSE_POSITIVE", "IN_SANDBOX", "OPEN"]
        );
        assert_eq!(search.created_from, Some("2024-02-29T12:03:00Z"));
        assert_eq!(search.created_before, Some("2024-03-01T00:00:00Z"));
        assert_eq!(search.page_size, DEFAULT_PAGE_SIZE);
        assert!(!search.new_code_only);
        assert!(search.cursor.is_none());
    }

    #[test]
    fn search_rejects_invalid_dates_statuses_and_filter_combinations() {
        for date in [
            "2025-02-29T00:00:00Z",
            "2024-02-29 00:00:00Z",
            "2024-2-29T00:00:00Z",
            "2024-02-29T00:00:60Z",
            "2024-02-29T24:00:00Z",
            "2024-02-29T00:00:00.0Z",
            "2024-02-29T00:00:00+00:00",
        ] {
            assert_invalid(
                Action::IssueSearch,
                &json!({"projectKey":"test","createdFrom":date}),
            );
        }
        for input in [
            json!({"projectKey":"test","issueStatuses":[]}),
            json!({"projectKey":"test","issueStatuses":["OPEN","OPEN"]}),
            json!({"projectKey":"test","issueStatuses":["private"]}),
            json!({"projectKey":"test","issueStatuses":null}),
            json!({"projectKey":"test","pageSize":2}),
            json!({"projectKey":"test","cursor":null}),
            json!({"projectKey":"test","cursor":""}),
            json!({"projectKey":"test","cursor":"x".repeat(SEARCH_CURSOR.max_token_bytes()+1)}),
            json!({"projectKey":"test","newCodeOnly":true,"createdBefore":"2024-03-01T00:00:00Z"}),
            json!({"projectKey":"test","newCodeOnly":true,"pullRequest":"41"}),
            json!({"projectKey":"test","createdFrom":"2024-03-01T00:00:00Z","createdBefore":"2024-03-01T00:00:00Z"}),
            json!({"projectKey":"test","createdFrom":"2024-03-02T00:00:00Z","createdBefore":"2024-03-01T00:00:00Z"}),
            json!({"projectKey":"test","impactSeverities":["HIGH"]}),
        ] {
            assert_invalid(Action::IssueSearch, &input);
        }
    }

    #[test]
    fn comment_text_keeps_whitespace_and_enforces_the_utf8_byte_budget() {
        let boundary = "é".repeat(COMMENT_TEXT_MAX_BYTES / 2);
        for text in ["  première\tligne\r\n  deuxième ligne  ", boundary.as_str()] {
            let input = json!({"projectKey": "Payments", "issueKey": "issue_1", "text": text});
            let Inputs::IssueCommentAdd {
                locator,
                text: parsed,
            } = Action::IssueCommentAdd.parse_inputs(&input).unwrap()
            else {
                panic!("issue comment");
            };
            assert_eq!(locator.project_key, "Payments");
            assert_eq!(locator.issue_key, "issue_1");
            assert_eq!(parsed, text);
        }
        let oversized = format!("{boundary}é");
        for text in [
            json!(""),
            json!(" \t\r\n\u{2003}"),
            json!(null),
            json!("private\u{0000}text"),
            json!("private\u{007f}text"),
            json!("private\u{009f}text"),
            json!(oversized),
        ] {
            assert_invalid(
                Action::IssueCommentAdd,
                &json!({"projectKey": "Payments", "issueKey": "issue_1", "text": text}),
            );
        }
    }

    #[test]
    fn transitions_require_exact_supported_keys_for_the_authorized_issue() {
        for (key, expected) in [
            ("accept", "ACCEPTED"),
            ("falsepositive", "FALSE_POSITIVE"),
            ("reopen", "OPEN"),
        ] {
            let input = json!({"projectKey": "Payments", "issueKey": "issue_1", "transition": key});
            let Inputs::IssueTransitionApply {
                locator,
                transition,
            } = Action::IssueTransitionApply.parse_inputs(&input).unwrap()
            else {
                panic!("issue transition");
            };
            assert_eq!(locator.project_key, "Payments");
            assert_eq!(locator.issue_key, "issue_1");
            assert_eq!(transition.key(), key);
            assert_eq!(transition.destination(), expected);
        }
        for transition in [
            json!("ACCEPT"),
            json!("false_positive"),
            json!("resolve"),
            json!(null),
        ] {
            assert_invalid(
                Action::IssueTransitionApply,
                &json!({"projectKey": "Payments", "issueKey": "issue_1", "transition": transition}),
            );
        }
        assert_invalid(
            Action::IssueTransitionApply,
            &json!({"projectKey": "Payments", "issueKey": "issue_1", "transition": "accept", "branch": "main"}),
        );
    }

    #[test]
    fn every_action_uses_project_scope_with_both_grant_credential_modes() {
        for descriptor in descriptors() {
            assert_eq!(descriptor.resource_scope.as_deref(), Some(PROJECT_SCOPE));
            assert_eq!(descriptor.credential_modes, ["service", "per_user"]);
            assert!(!descriptor.lookup.credential_required());
        }
    }

    #[test]
    fn write_descriptors_audit_only_locators_and_transition() {
        for (action, audit_inputs) in [
            (Action::IssueCommentAdd, &["projectKey", "issueKey"][..]),
            (
                Action::IssueTransitionApply,
                &["projectKey", "issueKey", "transition"][..],
            ),
        ] {
            let descriptor = action.descriptor();
            assert!(!descriptor.read_only);
            assert!(descriptor.attribution.is_none());
            let declared: Vec<_> = descriptor
                .audit_inputs
                .iter()
                .map(|input| input.input())
                .collect();
            assert_eq!(declared, audit_inputs);
        }
    }

    #[test]
    fn write_success_schemas_require_the_expected_issue_receipts() {
        use agent_access_provider::{
            MutationReceipt, ProviderResult,
            test_support::{assert_result_conforms, check_result_conforms},
        };

        let comment = Action::IssueCommentAdd.descriptor();
        let mut commented = json!({"projectKey": "Payments", "issueKey": "issue_1"});
        MutationReceipt::applied_unverified("mutation_response", commented.clone())
            .write_into(&mut commented);
        assert_result_conforms(&comment, &Ok(ProviderResult::new(commented.clone())));
        commented["safeLocators"]["commentId"] = json!("undeclared");
        assert!(check_result_conforms(&comment, &Ok(ProviderResult::new(commented))).is_err());

        let transition = Action::IssueTransitionApply.descriptor();
        let mut transitioned = json!({
            "projectKey": "Payments",
            "issueKey": "issue_1",
            "status": "ACCEPTED"
        });
        MutationReceipt::applied().write_into(&mut transitioned);
        assert_result_conforms(&transition, &Ok(ProviderResult::new(transitioned.clone())));
        transitioned["status"] = json!("FIXED");
        assert!(
            check_result_conforms(&transition, &Ok(ProviderResult::new(transitioned))).is_err()
        );
    }

    fn assert_invalid(action: Action, input: &Value) {
        let error = action
            .parse_inputs(input)
            .err()
            .expect("invalid SonarQube inputs");
        assert_eq!(error.reason_code(), ReasonCode::InputInvalid);
        assert!(!error.message.contains("private"));
    }

    #[test]
    fn documented_examples_pass_the_same_parser_as_invocations() {
        let actions = descriptors();
        let mut action_ids: Vec<_> = actions
            .iter()
            .map(|action| action.action.as_str())
            .collect();
        action_ids.sort_unstable();
        assert_eq!(action_ids, RESULT_SCHEMAS.actions());

        for action in &actions {
            let examples = action.documentation.as_ref().unwrap()["inputExamples"]
                .as_array()
                .unwrap();
            assert!(!examples.is_empty());
            for example in examples {
                assert!(!example["label"].as_str().unwrap().is_empty());
                let input = Action::parse(&action.action)
                    .unwrap()
                    .parse_inputs(&example["inputs"])
                    .unwrap();
                assert_eq!(
                    input.project_key(),
                    example["inputs"]["projectKey"].as_str().unwrap()
                );
            }
        }
    }
}

use super::*;
use chrono::{DateTime, Datelike, Utc};

pub(crate) struct Inputs<'a> {
    pub(super) locator: IssueLocator,
    pub(super) existing: Option<(&'a str, DateTime<Utc>)>,
    pub(super) estimate: &'static str,
    pub(super) fields: Value,
    pub(super) note: Option<(Value, ContentWriteAudit)>,
}

fn invalid(reason: &'static str) -> ProviderError {
    ProviderError::deny(ReasonCode::InputInvalid, reason)
}

fn instant(value: &Value, reason: &'static str) -> Result<DateTime<Utc>, ProviderError> {
    // Chrono accepts a space separator, leap seconds and finer precision.
    // An edit guard must never silently lose precision.
    static FORMAT: OnceLock<Regex> = OnceLock::new();
    let pattern = FORMAT.get_or_init(|| {
        Regex::new(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,3})?(?:[Zz]|[+-][0-9]{2}:[0-9]{2})$").unwrap()
    });
    value
        .as_str()
        .filter(|raw| pattern.is_match(raw))
        .and_then(|raw| DateTime::parse_from_rfc3339(raw).ok())
        .map(|time| time.to_utc())
        .filter(|time| {
            time.timestamp_subsec_nanos() < 1_000_000_000 && (0..=9999).contains(&time.year())
        })
        .ok_or_else(|| invalid(reason))
}

// Only visit the content of already validated ADF. Formatting, structural
// wrappers and an attribution footer cannot turn an empty note into a change.
fn contains_note(node: &Value) -> bool {
    match node["type"].as_str() {
        Some("text") => node["text"]
            .as_str()
            .is_some_and(|text| !text.trim().is_empty()),
        Some("date" | "emoji" | "inlineCard" | "media" | "mention" | "rule" | "status") => true,
        _ => node["content"]
            .as_array()
            .is_some_and(|nodes| nodes.iter().any(contains_note)),
    }
}

pub(crate) fn parse<'a>(
    action: &str,
    inputs: &'a Value,
    config: &JiraProviderConfig,
) -> Result<Inputs<'a>, ProviderError> {
    let object = inputs
        .as_object()
        .ok_or_else(|| invalid("Worklog inputs must be an object"))?;
    if !is_write(action)
        || object.keys().any(|name| match name.as_str() {
            "issue" | "url" | "expectedIssueId" | "adjustEstimate" => false,
            "worklogId" | "expectedUpdated" => action == ADD,
            "started" | "timeSpentSeconds" | "contentFormat" | "content" => action == DELETE,
            _ => true,
        })
    {
        return Err(invalid("Unsupported input for this worklog action"));
    }
    let locator = worklogs::locator(inputs, config)?;
    let existing = if action == ADD {
        None
    } else {
        Some((
            worklogs::worklog_id(inputs)?,
            instant(
                &inputs["expectedUpdated"],
                "expectedUpdated must be an RFC 3339 timestamp with at most millisecond precision",
            )?,
        ))
    };
    let estimate = match inputs.get("adjustEstimate") {
        None => "leave",
        Some(v) if v == "leave" => "leave",
        Some(v) if v == "auto" => "auto",
        _ => return Err(invalid("adjustEstimate must be leave or auto")),
    };
    let mut fields = json!({});
    if action == ADD || object.contains_key("started") {
        let started = instant(
            &inputs["started"],
            "started must be an RFC 3339 timestamp with at most millisecond precision",
        )?;
        fields["started"] = json!(started.format("%Y-%m-%dT%H:%M:%S%.3f%z").to_string());
    }
    if action == ADD || object.contains_key("timeSpentSeconds") {
        let seconds = inputs["timeSpentSeconds"]
            .as_i64()
            .filter(|n| (1..=i64::from(i32::MAX)).contains(n))
            .ok_or_else(|| {
                invalid("timeSpentSeconds must be an integer from 1 through 2147483647")
            })?;
        fields["timeSpentSeconds"] = json!(seconds);
    }
    let note = prepare_optional_jira_content(object, action, config.content.max_body_bytes)?;
    if let Some((adf, _)) = &note {
        if !contains_note(adf) {
            return Err(invalid("A worklog note must not be empty"));
        }
    } else if action == UPDATE && fields.as_object().is_some_and(serde_json::Map::is_empty) {
        return Err(invalid(
            "Change started, timeSpentSeconds or the worklog note",
        ));
    }
    Ok(Inputs {
        locator,
        existing,
        estimate,
        fields,
        note,
    })
}

//! Issue-bound Jira worklog reads. No worklog content passes through the lookup credential.
use super::*;
use chrono::{DateTime, Datelike, SecondsFormat, Timelike, Utc};
use issue_identity::{IssueCheckError, confirm_execution_issue, require_expected_id};

mod projection;
#[cfg(test)]
mod tests;

fn protocol() -> ProviderError {
    ProviderError::error(
        ReasonCode::UpstreamProtocolFailed,
        "Jira returned invalid worklog data",
    )
}

pub(super) const LIST: &str = "worklog.list";
pub(super) const VIEW: &str = "worklog.view";
pub(crate) const ID_BYTES: usize = 32;
const MAX_OFFSET: u32 = i32::MAX as u32;
const MAX_MILLIS: u64 = 253_402_300_799_999; // End of UTC year 9999.

pub(super) fn id_schema() -> Value {
    json!({"type":"string","pattern":"^[1-9][0-9]*$","maxLength":ID_BYTES})
}

pub(super) fn locator_properties() -> Value {
    json!({
        "issue":{"type":"string","pattern":JIRA_ISSUE_KEY_PATTERN,"description":"Issue key. Give exactly one of issue or url."},
        "url":{"type":"string","description":"Issue web URL on the configured tenant. Give exactly one of issue or url."},
        "expectedIssueId":id_schema(),
    })
}

pub(super) fn descriptors() -> [ActionDescriptor; 2] {
    let mut list = locator_properties();
    list["includeBodies"] = json!({"type":"boolean","default":false,"description":"Include notes. Requires worklog.view in the same credential mode."});
    list["startAt"] = json!({"type":"integer","minimum":0,"maximum":MAX_OFFSET,"default":0});
    list["maxResults"] = json!({"type":"integer","minimum":1,"maximum":50,"description":"Defaults to 50, or 20 with notes."});
    for field in ["startedAfter", "startedBefore"] {
        list[field] = json!({"type":"integer","minimum":0,"maximum":MAX_MILLIS,"description":"Jira logged-start filter in Unix milliseconds. Supply increasing bounds."});
    }
    let mut view = locator_properties();
    view["worklogId"] = id_schema();
    [
        jira_read_action(
            LIST,
            "List one page of visible Jira worklogs in creation order",
            json!({"type":"object","additionalProperties":false,"properties":list}),
        )
        .companion_read(VIEW)
        .audit_input("includeBodies", "Include bodies")
        .sensitive_output("/result/worklogs"),
        jira_read_action(
            VIEW,
            "Read a single Jira worklog and its note",
            json!({"type":"object","additionalProperties":false,"properties":view,"required":["worklogId"]}),
        )
        .audit_input("worklogId", "Worklog ID")
        .sensitive_output("/result/worklog"),
    ]
    .map(|action| {
        action
            .lookup(LookupRequirement::ScopeResolution)
            .audit_input("issue", "Issue")
            .audit_input("url", "URL")
            .audit_input("expectedIssueId", "Expected issue ID")
    })
}

pub(super) struct Inputs {
    pub(super) locator: IssueLocator,
    operation: Operation,
}

enum Operation {
    List(JiraWorklogPageRequest),
    View(String),
}

fn invalid(message: &'static str) -> ProviderError {
    ProviderError::deny(ReasonCode::InputInvalid, message)
}

pub(super) fn valid_id(id: &str) -> bool {
    id.len() <= ID_BYTES && valid_bounded_numeric_id(id)
}

pub(super) fn locator(
    inputs: &Value,
    config: &JiraProviderConfig,
) -> Result<IssueLocator, ProviderError> {
    if !inputs.is_object()
        || inputs
            .as_object()
            .is_some_and(|o| o.values().any(Value::is_null))
    {
        return Err(invalid(
            "Jira worklog inputs must be an object without null fields",
        ));
    }
    if inputs
        .get("expectedIssueId")
        .is_some_and(|v| !v.as_str().is_some_and(valid_id))
    {
        return Err(invalid(
            "Jira expectedIssueId must be a positive decimal ID of up to 32 digits",
        ));
    }
    match (inputs.get("issue"), inputs.get("url")) {
        (Some(Value::String(key)), None) => issue_locator_from_key(key),
        (None, Some(Value::String(url))) => issue_locator_from_url(url, config),
        _ => Err(invalid(
            "Jira worklogs require exactly one issue key or issue URL",
        )),
    }
}

pub(super) fn worklog_id(inputs: &Value) -> Result<&str, ProviderError> {
    inputs["worklogId"]
        .as_str()
        .filter(|id| valid_id(id))
        .ok_or_else(|| invalid("Jira worklogId must be a positive decimal ID of up to 32 digits"))
}

impl JiraWorklogPageRequest {
    pub(crate) fn first_with_bodies() -> Self {
        Self {
            start_at: 0,
            max_results: 20,
            include_bodies: true,
            started_after: None,
            started_before: None,
        }
    }

    fn parse(inputs: &Value) -> Result<Self, ProviderError> {
        let include_bodies = match inputs.get("includeBodies") {
            None => false,
            Some(flag) => flag
                .as_bool()
                .ok_or_else(|| invalid("Jira includeBodies must be a boolean"))?,
        };
        let number = |field: &str, cap: u64| {
            inputs.get(field).map(|value| {
                value.as_u64().filter(|n| *n <= cap).ok_or_else(|| {
                    invalid("Jira worklog paging and dates require nonnegative integers within range")
                })
            }).transpose()
        };
        let started_after = number("startedAfter", MAX_MILLIS)?;
        let started_before = number("startedBefore", MAX_MILLIS)?;
        if matches!((started_after, started_before), (Some(after), Some(before)) if after >= before)
        {
            return Err(invalid("Jira startedAfter must be less than startedBefore"));
        }
        let defaults = Self::first_with_bodies();
        let default_width = if include_bodies {
            defaults.max_results
        } else {
            50
        };
        let max_results = number("maxResults", 50)?.map_or(default_width, |n| n as u32);
        if max_results == 0 {
            return Err(invalid("Jira worklog maxResults must be between 1 and 50"));
        }
        Ok(Self {
            start_at: number("startAt", u64::from(MAX_OFFSET))?
                .map_or(defaults.start_at, |n| n as u32),
            max_results,
            include_bodies,
            started_after,
            started_before,
        })
    }
}

pub(super) fn parse(
    action: &str,
    inputs: &Value,
    config: &JiraProviderConfig,
) -> Result<Inputs, ProviderError> {
    let extra: &[&str] = match action {
        LIST => &[
            "includeBodies",
            "startAt",
            "maxResults",
            "startedAfter",
            "startedBefore",
        ],
        VIEW => &["worklogId"],
        _ => return Err(invalid("Unknown Jira worklog read")),
    };
    let locator = locator(inputs, config)?;
    if inputs.as_object().is_some_and(|o| {
        o.keys().any(|key| {
            !matches!(key.as_str(), "issue" | "url" | "expectedIssueId")
                && !extra.contains(&key.as_str())
        })
    }) {
        return Err(invalid("Jira worklog inputs contain an unknown field"));
    }
    let operation = if action == LIST {
        Operation::List(JiraWorklogPageRequest::parse(inputs)?)
    } else {
        Operation::View(worklog_id(inputs)?.to_owned())
    };
    Ok(Inputs { locator, operation })
}

async fn recheck(
    provider: &JiraProvider,
    pinned: &JiraIssueMetadata,
    credential: &AtlassianCredential,
    response: &mut JiraBackendResponse<Value>,
) -> Result<(), ProviderError> {
    if response.status != 200 {
        return Err(protocol());
    }
    let check = confirm_execution_issue(provider, &pinned.id, pinned, credential)
        .await
        .map_err(IssueCheckError::into_provider_error)?;
    response.duration_ms = response.duration_ms.saturating_add(check.duration_ms);
    Ok(())
}

pub(super) async fn page(
    provider: &JiraProvider,
    pinned: &JiraIssueMetadata,
    credential: &AtlassianCredential,
    options: &JiraWorklogPageRequest,
    budget: &mut RenderBudget,
) -> Result<JiraBackendResponse<Value>, ProviderError> {
    let mut response = provider
        .backend
        .worklogs(&pinned.id, options, credential)
        .await
        .map_err(jira_backend_error)?;
    recheck(provider, pinned, credential, &mut response).await?;
    response.value = projection::page(
        &response.value,
        &pinned.id,
        options,
        provider.config.content.max_body_bytes,
        budget,
    )?;
    Ok(response)
}

pub(super) async fn invoke(
    provider: &JiraProvider,
    request: ProviderInvocation,
) -> Result<ProviderResult, ProviderError> {
    let pinned = ProviderState::require::<JiraIssueMetadata>(request.state())?;
    let inputs = parse(request.action(), request.inputs(), &provider.config)?;
    ensure_authorized_issue_metadata(pinned, request.resource_scopes()?)?;
    if matches!(&inputs.operation, Operation::List(options) if options.include_bodies)
        && !request.companion_read_authorized(VIEW)
    {
        return Err(ProviderError::deny(
            ReasonCode::ServiceActionDenied,
            "Including Jira worklog notes requires worklog.view in the same credential mode",
        ));
    }

    let lookup = provider.lookup_credential(request.admitted())?;
    let key_check = confirm_execution_issue(provider, &inputs.locator.issue_key, pinned, &lookup)
        .await
        .map_err(IssueCheckError::into_provider_error)?;
    let credential = provider.execution_credential(request.admitted())?;
    let issue = confirm_execution_issue(provider, &pinned.id, pinned, &credential)
        .await
        .map_err(IssueCheckError::into_provider_error)?;
    require_expected_id(pinned, request.inputs())?;

    let mut budget = RenderBudget::default();
    let response = match inputs.operation {
        Operation::List(options) => {
            page(provider, pinned, &credential, &options, &mut budget).await?
        }
        Operation::View(id) => {
            let mut response = provider
                .backend
                .worklog(&pinned.id, &id, &credential)
                .await
                .map_err(jira_backend_error)?;
            recheck(provider, pinned, &credential, &mut response).await?;
            let worklog = projection::view(
                &response.value,
                &pinned.id,
                &id,
                provider.config.content.max_body_bytes,
                &mut budget,
            )?;
            response.value = json!({"worklog":worklog});
            response
        }
    };
    let duration = key_check
        .duration_ms
        .saturating_add(issue.duration_ms)
        .saturating_add(response.duration_ms);
    let mut result = response.value;
    result["operation"] = json!(request.action());
    result["issue"] = issue_metadata_result(pinned, &provider.config);
    enforce_result_size(&result, provider.limits.max_upstream_response_bytes)?;
    let audit = json!({
        "provider":"jira","operation":request.action(),"issueKey":pinned.key,"project":pinned.project,
        "credentialMode":request.credential_mode(),"returnedCount":result["count"].as_u64().unwrap_or(1),
        "egressProxy":provider.backend.egress_proxy_audit(&credential),
    });
    Ok(ProviderResult::new(result)
        .with_audit(audit)
        .with_upstream(Some(response.status), Some(duration))
        .with_object_ids(json!({"issueId":pinned.id,"issueKey":pinned.key})))
}

pub(super) fn validate_identity(
    item: &Value,
    issue_id: &str,
    expected_id: Option<&str>,
) -> Result<String, ProviderError> {
    let id = item["id"]
        .as_str()
        .filter(|id| valid_id(id))
        .ok_or_else(protocol)?;
    if !valid_id(issue_id)
        || item["issueId"].as_str() != Some(issue_id)
        || expected_id.is_some_and(|expected| expected != id)
    {
        return Err(protocol());
    }
    Ok(id.to_owned())
}

pub(super) fn wire_time(raw: &str) -> Result<DateTime<Utc>, ProviderError> {
    // Check the lexical shape too. Chrono accepts shorter components and
    // represents leap seconds with a nanosecond count of at least 1 billion.
    const WIRE_FORMAT: &str = "%Y-%m-%dT%H:%M:%S%.3f%z";
    let date = DateTime::parse_from_str(raw, WIRE_FORMAT).map_err(|_| protocol())?;
    let utc = date.with_timezone(&Utc);
    if date.nanosecond() >= 1_000_000_000
        || !(0..=9999).contains(&utc.year())
        || raw.len() != 28
        || date.format(WIRE_FORMAT).to_string() != raw
    {
        return Err(protocol());
    }
    Ok(utc)
}

pub(super) fn visibility(item: &Value) -> Result<Option<Value>, ProviderError> {
    let restriction = &item["visibility"];
    if restriction.is_null() {
        return Ok(None);
    }
    let kind = restriction["type"]
        .as_str()
        .filter(|t| matches!(*t, "group" | "role"))
        .ok_or_else(protocol)?;
    let identifier = restriction["identifier"]
        .as_str()
        .filter(|id| !id.trim().is_empty() && !id.chars().any(char::is_control))
        .ok_or_else(protocol)?;
    if let Some(name) = restriction.get("value") {
        let name = name
            .as_str()
            .filter(|v| !v.trim().is_empty())
            .ok_or_else(protocol)?;
        if kind == "role" && name != identifier {
            return Err(protocol());
        }
    }
    Ok(Some(json!({"type":kind,"identifier":identifier})))
}

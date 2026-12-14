//! Explicit projection. Jira can include notes even in a metadata request.
use super::*;

fn user(raw: &Value) -> Result<Value, ProviderError> {
    if raw.is_null() {
        return Ok(Value::Null);
    }
    if !raw.is_object()
        || ["accountId", "displayName"]
            .iter()
            .any(|field| !raw[*field].is_null() && !raw[*field].is_string())
    {
        return Err(protocol());
    }
    Ok(json!({"accountId":raw["accountId"],"displayName":raw["displayName"]}))
}

fn time(raw: &Value) -> Result<String, ProviderError> {
    Ok(wire_time(raw.as_str().ok_or_else(protocol)?)?.to_rfc3339_opts(SecondsFormat::Millis, true))
}

fn optional_time(raw: &Value) -> Result<Option<String>, ProviderError> {
    (!raw.is_null()).then(|| time(raw)).transpose()
}

fn metadata(row: &Value, id: &str) -> Result<Value, ProviderError> {
    Ok(json!({
        "id":id,
        "author":user(&row["author"])?,
        "updateAuthor":user(&row["updateAuthor"])?,
        "started":time(&row["started"])?,
        "created":optional_time(&row["created"])?,
        "updated":optional_time(&row["updated"])?,
        "timeSpentSeconds":row["timeSpentSeconds"].as_i64().filter(|seconds|*seconds>=0).ok_or_else(protocol)?,
        "visibility":visibility(row)?,
    }))
}

// Check every note including those after a cut. Charge the shared native
// complexity budget only for notes that will actually be delivered.
fn note_length(note: &Value, cap: u64) -> Result<u64, ProviderError> {
    if note.is_null() {
        return Ok(0);
    }
    validate_adf_document(note, AdfPolicy::CommentResponse).map_err(|_| protocol())?;
    let bytes = serde_json::to_vec(note).map_err(|_| protocol())?.len() as u64;
    if bytes > cap {
        return Err(protocol());
    }
    Ok(bytes)
}

fn check_budget(note: &Value, cap: u64, budget: &mut RenderBudget) -> Result<(), ProviderError> {
    if !note.is_null() {
        validate_adf_bounded_with_budget(note, cap, budget).map_err(|_| protocol())?;
    }
    Ok(())
}

pub(super) fn view(
    row: &Value,
    issue_id: &str,
    id: &str,
    cap: u64,
    budget: &mut RenderBudget,
) -> Result<Value, ProviderError> {
    validate_identity(row, issue_id, Some(id))?;
    let mut worklog = metadata(row, id)?;
    let note = &row["comment"];
    note_length(note, cap)?;
    check_budget(note, cap, budget)?;
    worklog["comment"] = note.clone();
    Ok(worklog)
}

fn paging_number(value: &Value) -> Result<u32, ProviderError> {
    value
        .as_u64()
        .filter(|n| *n <= u64::from(MAX_OFFSET))
        .map(|n| n as u32)
        .ok_or_else(protocol)
}

pub(super) fn page(
    raw: &Value,
    issue_id: &str,
    options: &JiraWorklogPageRequest,
    cap: u64,
    budget: &mut RenderBudget,
) -> Result<Value, ProviderError> {
    let start = raw
        .get("startAt")
        .map(paging_number)
        .transpose()?
        .unwrap_or(0);
    let width = raw
        .get("maxResults")
        .map(paging_number)
        .transpose()?
        .unwrap_or(options.max_results);
    let total = raw
        .get("total")
        .filter(|v| !v.is_null())
        .map(paging_number)
        .transpose()?;
    let rows = raw["worklogs"].as_array().ok_or_else(protocol)?;
    if start != options.start_at || rows.len() > options.max_results.min(width) as usize {
        return Err(protocol());
    }
    let fetched_end = start
        .checked_add(rows.len() as u32)
        .filter(|n| *n <= MAX_OFFSET)
        .ok_or_else(protocol)?;
    if total.is_some_and(|n| {
        if rows.is_empty() {
            start < n
        } else {
            fetched_end > n
        }
    }) {
        return Err(protocol());
    }

    let mut worklogs = Vec::with_capacity(rows.len());
    let mut seen = BTreeSet::new();
    let mut bytes = 0_u64;
    let mut limited = false;
    for row in rows {
        let id = validate_identity(row, issue_id, None)?;
        let mut worklog = metadata(row, &id)?;
        if !seen.insert(id) {
            return Err(protocol());
        }
        if options.include_bodies {
            let note = &row["comment"];
            bytes = bytes
                .checked_add(note_length(note, cap)?)
                .ok_or_else(protocol)?;
            if bytes > cap {
                limited = true;
                check_budget(note, cap, &mut RenderBudget::default())?;
                continue;
            }
            check_budget(note, cap, budget)?;
            worklog["comment"] = note.clone();
        }
        worklogs.push(worklog);
    }
    let count = worklogs.len() as u32;
    if limited && count == 0 {
        return Err(protocol());
    }
    let end = start + count; // Bounded by the checked fetched end.
    let last = total.map(|n| end >= n);
    let next = (count > 0 && last != Some(true)).then_some(end);
    let mut result = json!({
        "worklogs":worklogs,"startAt":start,"maxResults":width,"count":count,
        "total":total,"isLast":last,"nextStartAt":next,"includeBodies":options.include_bodies,
    });
    if limited {
        result["limitedBy"] = json!("body_bytes");
    }
    Ok(result)
}

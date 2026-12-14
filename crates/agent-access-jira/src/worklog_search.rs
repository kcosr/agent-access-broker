//! Candidate issue discovery is a separate search grant. It returns references
//! only, and never uses the ordinary search audit fields for caller operands.
use super::*;

pub(super) const ACTION: &str = "worklog.search";
const QUERY_AST_VERSION: u32 = 6;

pub(super) fn descriptor() -> ActionDescriptor {
    let kind = JiraSearchKind::WorklogCandidates;
    jira_read_action(
        ACTION,
        "Find candidate Jira issues by worklog date, author or comment. Returns issue references only. Use separately authorized worklog.list to verify individual entries.",
        json!({
            "type": "object",
            "required": ["query"],
            "properties": {
                "query": {
                    "type": "object",
                    "required": ["type", "value"],
                    "properties": {
                        "type": {"type": "string", "enum": ["jql"]},
                        "value": {"type": "string", "minLength": 1, "description": "Use worklogDate, worklogAuthor or worklogComment with grouped AND/OR. Use a filter such as worklogDate >= startOfWeek(). Sorting is unsupported."}
                    },
                    "additionalProperties": false
                },
                "projects": {
                    "type": "array", "items": {"type": "string"}, "minItems": 1,
                    "description": "Optional authorized uppercase project keys. Omit to search effective access."
                },
                "maxResults": {"type": "integer", "minimum": 1, "description": "Requested page size, capped by broker configuration."},
                "nextPageToken": {"type": "string", "minLength": 1, "description": "Opaque continuation. Reuse the same query, projects and maxResults."}
            },
            "additionalProperties": false
        }),
    )
    .native_search(NativeSearchEnforcement::UpstreamConstrained)
    .documentation(json!({
        "jql": {
            "fields": kind.field_documentation(),
            "functions": kind.function_documentation(),
            "grouping": "Group mixed AND and OR with parentheses. No prefix NOT, ORDER BY, aliases or custom fields. Without a finite project set, each OR branch needs a positive bound. Only worklogDate != is negative.",
            "values": "Quote account IDs, including in IN lists. Use 1–128 ASCII letters, digits, hyphens or colons beginning with a letter or digit. Only worklogAuthor = currentUser() accepts a function for author, with per_user credentials. Quote comment text for Jira text search. Use ASCII single or double quotes and escape only the matching quote or backslash. Dates accept YYYY-MM-DD or quoted YYYY/MM/DD, optionally with HH:mm in a quoted string, or signed relative offsets such as -7d.",
            "limits": {"rawQueryBytes": MAX_JIRA_RAW_QUERY_BYTES, "tokens": MAX_JIRA_QUERY_TOKENS, "depth": MAX_JIRA_QUERY_DEPTH, "inListValues": MAX_JIRA_IN_LIST_VALUES, "stringLiteralBytes": MAX_JIRA_STRING_LITERAL_BYTES}
        }
    }))
    .audit_input("projects", "Projects")
    .sensitive_output("/result/issues")
}

pub(super) fn parse_inputs(value: &Value) -> Result<SearchInputs, ProviderError> {
    let object = value
        .as_object()
        .ok_or_else(|| jql_input_invalid("Worklog search requires an input object"))?;
    if object.values().any(Value::is_null) {
        return Err(jql_input_invalid(
            "Omit unused worklog search options instead of supplying null",
        ));
    }
    if !value["query"].is_object() {
        return Err(jql_input_invalid("Worklog search requires a query object"));
    }
    let inputs: SearchInputs = serde_json::from_value(value.clone())
        .map_err(|_| jql_input_invalid("jira.worklog.search inputs are invalid"))?;
    if !matches!(inputs.query, JiraSearchQueryInput::Jql { .. }) {
        return Err(jql_input_invalid("Worklog search requires JQL"));
    }
    if inputs.projects.as_ref().is_some_and(Vec::is_empty) {
        return Err(jql_input_invalid(
            "Worklog search projects must not be empty",
        ));
    }
    if inputs.max_results == Some(0) {
        return Err(jql_input_invalid(
            "Worklog search maxResults must be positive",
        ));
    }
    if inputs
        .next_page_token
        .as_ref()
        .is_some_and(String::is_empty)
    {
        return Err(search_page_token_invalid(ACTION));
    }
    Ok(inputs)
}

/// Allowlist the same value-free facts for success and rejected result pages.
pub(super) fn audit(
    query: &BuiltJiraSearchQuery,
    scope: &EffectiveSearchScope,
    mode: CredentialMode,
    max_results: u32,
    result_count: usize,
) -> Value {
    json!({
        "provider": "jira",
        "operation": ACTION,
        "credentialMode": mode,
        "effectiveSearchScope": scope.audit_value("project"),
        "injectedScopePredicate": query.injected_scope_predicate,
        "queryAstVersion": QUERY_AST_VERSION,
        "queryShape": query.query_shape,
        "maxResults": max_results,
        "resultCount": result_count,
    })
}

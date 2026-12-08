use super::{ADD, LIST, REMOVE, SEARCH};
use crate::{
    ACCOUNT_ID_BYTES, ACCOUNT_ID_PATTERN, JIRA_ISSUE_KEY_PATTERN, NUMERIC_ID_BYTES, jira_action,
    jira_read_action,
};
use agent_access_provider::{ActionDescriptor, LookupRequirement};
use serde_json::json;

pub(crate) fn descriptors() -> [ActionDescriptor; 4] {
    let issue = json!({"type":"string", "pattern":JIRA_ISSUE_KEY_PATTERN});
    let expected = json!({
        "type":"string", "pattern":"^[1-9][0-9]*$", "maxLength":NUMERIC_ID_BYTES,
        "description":"Confirm the immutable issue ID returned by discovery."
    });
    let page = json!({
        "type":"object", "additionalProperties":false, "required":["issue"],
        "properties":{
            "issue":issue, "expectedIssueId":expected,
            "startAt":{"type":"integer", "minimum":0, "maximum":u32::MAX, "default":0},
            "maxResults":{"type":"integer", "minimum":1, "maximum":50, "default":25}
        }
    });
    let mut search = page.clone();
    search["required"] = json!(["issue", "query"]);
    search["properties"]["startAt"]["maximum"] = json!(999);
    search["properties"]["query"] = json!({
        "type":"string", "minLength":2,
        "description":"Search text, 2 or more characters and at most 128 UTF-8 bytes after trimming."
    });
    let write = json!({
        "type":"object", "additionalProperties":false, "required":["issue","accountIds"],
        "properties":{
            "issue":issue, "expectedIssueId":expected,
            "accountIds":{
                "type":"array", "minItems":1, "maxItems":10, "uniqueItems":true,
                "items":{"type":"string", "maxLength":ACCOUNT_ID_BYTES, "pattern":ACCOUNT_ID_PATTERN}
            }
        }
    });
    [
        jira_read_action(SEARCH, "Find Jira users who can view an issue", search),
        jira_read_action(LIST, "List visible watchers of a Jira issue", page),
        jira_action(
            ADD,
            "Add selected accounts as watchers of a Jira issue",
            write.clone(),
        ),
        jira_action(REMOVE, "Remove selected watchers from a Jira issue", write),
    ]
    .map(|action| {
        action
            .lookup(LookupRequirement::ScopeResolution)
            .audit_input("issue", "Issue")
            .audit_input("expectedIssueId", "Expected issue ID")
            .sensitive_output("/result/items")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watcher_descriptors_scope_grants_and_protect_account_details() {
        for action in descriptors() {
            assert_eq!(
                action.read_only,
                matches!(action.action.as_str(), SEARCH | LIST)
            );
            assert_eq!(action.lookup, LookupRequirement::ScopeResolution);
            assert_eq!(action.required_scope_types(), ["project"]);
            assert_eq!(action.credential_modes, ["service", "per_user"]);
            assert_eq!(action.sensitive_output_pointers, ["/result/items"]);
            let audit_inputs: Vec<_> = action
                .audit_inputs
                .iter()
                .map(|field| field.input())
                .collect();
            assert_eq!(audit_inputs, ["issue", "expectedIssueId"]);
        }
    }
}

use super::*;

pub(super) fn descriptors() -> [ActionDescriptor; 3] {
    [
        (ADD, "Log time as yourself with Jira's default issue-visible audience"),
        (UPDATE, "Change start time, duration or note while preserving the observed restriction"),
        (DELETE, "Delete a Jira worklog after checking its modification time"),
    ].map(|(action, summary)| {
        let mut fields = worklogs::locator_properties();
        fields["adjustEstimate"] = json!({
            "type":"string", "enum":["leave","auto"], "default":"leave",
            "description":"Leave the remaining estimate unchanged or let Jira adjust it."
        });
        let required = if action == ADD {
            json!(["started","timeSpentSeconds"])
        } else {
            fields["worklogId"] = worklogs::id_schema();
            fields["expectedUpdated"] = json!({
                "type":"string","format":"date-time",
                "description":"Copy updated from a fresh worklog read. This check is not atomic."
            });
            json!(["worklogId","expectedUpdated"])
        };
        if action != DELETE {
            fields["started"] = json!({
                "type":"string", "format":"date-time",
                "description":"RFC 3339 with offset or Z and at most millisecond precision."
            });
            fields["timeSpentSeconds"] = json!({"type":"integer","minimum":1,"maximum":i32::MAX});
            fields["contentFormat"] = json!({
                "type":"string", "enum":["plain_text","markdown","adf"], "description":"Required with content."
            });
            fields["content"] = json!({
                "type":["string","object"], "description":"Nonempty note as text or ADF, paired with contentFormat. On update, omit both to keep the current note."
            });
        }
        let mut descriptor = jira_action(action, summary, json!({
            "type":"object","additionalProperties":false,"properties":fields,"required":required
        }))
        .credential_modes(["per_user"])
        .lookup(LookupRequirement::ScopeResolution)
        .audit_input("issue", "Issue")
        .audit_input("url", "URL")
        .audit_input("expectedIssueId", "Expected issue ID")
        .audit_input("adjustEstimate", "Estimate mode");
        if action != ADD {
            descriptor = descriptor.audit_input("worklogId", "Worklog ID");
        }
        if action != DELETE {
            descriptor = descriptor.attribution(AttributionCapability::optional(
                if action == ADD { AttributionVerb::Add } else { AttributionVerb::Update },
                "comment",
                AttributionRepresentation::Adf,
            ));
        }
        descriptor
    })
}

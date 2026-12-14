use super::*;

fn row(id: &str) -> Value {
    json!({
        "issueId":"12345","id":id,"started":"2026-12-14T09:30:00.004-0500",
        "timeSpentSeconds":0,
        "comment":{"type":"doc","version":1,"content":[{"type":"paragraph","content":[{"type":"text","text":"private note"}]}]}
    })
}

fn page(
    raw: Value,
    start: u32,
    width: u32,
    bodies: bool,
    cap: u64,
) -> Result<Value, ProviderError> {
    projection::page(
        &raw,
        "12345",
        &JiraWorklogPageRequest {
            start_at: start,
            max_results: width,
            include_bodies: bodies,
            ..JiraWorklogPageRequest::first_with_bodies()
        },
        cap,
        &mut RenderBudget::default(),
    )
}

fn bad(result: Result<Value, ProviderError>) {
    let error = result.unwrap_err();
    assert_eq!(error.reason_code(), ReasonCode::UpstreamProtocolFailed);
    assert!(error.result.is_none());
    assert!(!error.message.contains("private"));
}

#[test]
fn strict_bounded_inputs_and_filters() {
    let config = crate::tests::jira_config();
    for fields in [
        json!({"startedAfter":0,"startedBefore":MAX_MILLIS,"startAt":MAX_OFFSET,"maxResults":50}),
        json!({"expectedIssueId":"9".repeat(ID_BYTES),"maxResults":1}),
    ] {
        let mut value = fields;
        value["issue"] = json!("PROJ-1");
        assert!(parse(LIST, &value, &config).is_ok());
    }
    for fields in [
        json!({"includeBodies":1}),
        json!({"includeBodies":null}),
        json!({"extra":"private"}),
        json!({"expectedIssueId":"1".repeat(ID_BYTES+1)}),
        json!({"expectedIssueId":"01"}),
        json!({"startAt":-1}),
        json!({"startAt":MAX_OFFSET+1}),
        json!({"maxResults":0}),
        json!({"maxResults":51}),
        json!({"maxResults":1.5}),
        json!({"url":null}),
        json!({"startedAfter":-1}),
        json!({"startedBefore":MAX_MILLIS+1}),
        json!({"startedBefore":100,"startedAfter":101}),
        json!({"startedAfter":0,"startedBefore":0}),
        json!({"url":"https://example.atlassian.net/browse/PROJ-1"}),
        json!({"worklogId":"1"}),
    ] {
        let mut value = fields;
        value["issue"] = json!("PROJ-1");
        let error = parse(LIST, &value, &config).err().unwrap();
        assert_eq!(error.reason_code(), ReasonCode::InputInvalid, "{value}");
        assert!(!error.message.contains("private"));
    }
    for id in [
        json!("0"),
        json!("../1"),
        json!("01"),
        json!("1".repeat(ID_BYTES + 1)),
        json!(2),
        Value::Null,
    ] {
        assert!(parse(VIEW, &json!({"issue":"PROJ-1","worklogId":id}), &config).is_err());
    }
    assert!(parse(VIEW, &json!({"issue":"PROJ-1"}), &config).is_err());
    assert!(
        parse(
            VIEW,
            &json!({"issue":"PROJ-1","worklogId":"1","includeBodies":false}),
            &config
        )
        .is_err()
    );
    assert!(
        parse(
            LIST,
            &json!({"url":"https://foreign.example/browse/PROJ-1"}),
            &config
        )
        .is_err()
    );
}

#[test]
fn timestamps_use_strict_millisecond_offsets_and_preserve_nullable_fields() {
    let mut entry = row("1");
    entry["created"] = json!("2025-10-02T00:00:00.000+0530");
    let result =
        projection::view(&entry, "12345", "1", 4096, &mut RenderBudget::default()).unwrap();
    assert_eq!(result["started"], "2026-12-14T14:30:00.004Z");
    assert_eq!(result["created"], "2025-10-01T18:30:00.000Z");
    assert!(result["updated"].is_null());
    assert_eq!(result["timeSpentSeconds"], 0);
    for bad_time in [
        "2026-02-29T00:00:00.123+0000",
        "2026-02-28T00:00:00.1234+0000",
        "2026-02-28T00:00:00+0000",
        "2026-12-31T23:59:60.000+0000",
        "2026-02-28T00:00:00.123Z",
        "2026-02-28T00:00:00.123+01:00",
        "9999-12-31T23:59:59.999-0100",
    ] {
        assert!(wire_time(bad_time).is_err(), "{bad_time}");
    }
}

#[test]
fn visibility_retains_only_recognized_restrictions() {
    for (kind, id, name) in [
        ("group", "abc", "Developers"),
        ("role", "Testers", "Testers"),
    ] {
        let result = visibility(
            &json!({"visibility":{"type":kind,"identifier":id,"value":name,"self":"private"}}),
        )
        .unwrap();
        assert_eq!(result, Some(json!({"type":kind,"identifier":id})));
    }
    for shape in [
        json!({"type":"group","value":"name"}),
        json!({"type":"role","identifier":"x","value":"y"}),
        json!({"type":"roles","identifier":"x"}),
        json!({"type":"group","identifier":" "}),
        json!(false),
    ] {
        assert!(visibility(&json!({"visibility":shape})).is_err());
    }
}

#[test]
fn terminal_unknown_short_and_zero_pages_are_distinct() {
    for (raw, start, last, next, width) in [
        (
            json!({"worklogs":[],"total":0,"maxResults":0}),
            0,
            json!(true),
            Value::Null,
            0,
        ),
        (
            json!({"worklogs":[],"total":2,"startAt":4}),
            4,
            json!(true),
            Value::Null,
            20,
        ),
        (
            json!({"worklogs":[],"total":null}),
            0,
            Value::Null,
            Value::Null,
            20,
        ),
        (
            json!({"worklogs":[row("1")],"startAt":3}),
            3,
            Value::Null,
            json!(4),
            20,
        ),
        (
            json!({"worklogs":[row("1")],"total":3,"maxResults":5}),
            0,
            json!(false),
            json!(1),
            5,
        ),
    ] {
        let result = page(raw, start, 20, false, 1).unwrap();
        assert_eq!(result["maxResults"], width);
        assert_eq!(result["nextStartAt"], next);
        assert_eq!(result["isLast"], last);
        assert!(result["worklogs"][0].get("comment").is_none());
    }
}

#[test]
fn reject_mismatched_pages_and_overflows() {
    for (raw, start) in [
        (json!({"worklogs":[row("1")],"total":0}), 0),
        (json!({"worklogs":[],"total":1}), 0),
        (json!({"worklogs":[row("1")],"maxResults":0}), 0),
        (json!({"worklogs":[row("1"),row("2")],"maxResults":5}), 0),
        (
            json!({"worklogs":[row("1")],"startAt":MAX_OFFSET}),
            MAX_OFFSET,
        ),
        (json!({"worklogs":[]}), 1),
        (json!({"worklogs":[],"startAt":1}), 0),
        (json!({"worklogs":null}), 0),
        (json!({"worklogs":[],"maxResults":null}), 0),
        (json!({"worklogs":[],"startAt":null}), 0),
        (json!({"worklogs":[],"total":-1}), 0),
        (json!({"worklogs":[],"maxResults":MAX_OFFSET+1}), 0),
    ] {
        bad(page(raw, start, 1, false, 4096));
    }
}

#[test]
fn byte_cut_preserves_prefix_and_still_checks_entire_fetched_page() {
    let mut last = row("3");
    last["comment"] = Value::Null;
    let mut raw = json!({"worklogs":[row("1"),row("2"),last],"total":3});
    let cap = serde_json::to_vec(&raw["worklogs"][0]["comment"])
        .unwrap()
        .len() as u64;
    let result = page(raw.clone(), 0, 20, true, cap).unwrap();
    assert_eq!(result["count"], 1);
    assert_eq!(result["worklogs"][0]["id"], "1");
    assert_eq!(result["limitedBy"], "body_bytes");
    assert_eq!(result["nextStartAt"], 1);
    assert_eq!(result["isLast"], false);
    bad(page(raw.clone(), 0, 20, true, cap - 1));
    for (field, value) in [
        ("issueId", json!("54321")),
        ("id", json!("2")),
        ("id", Value::Null),
        ("id", json!("../3")),
        ("started", Value::Null),
        ("updated", json!("private")),
        ("author", json!({"accountId":false})),
        ("timeSpentSeconds", json!(-1)),
        ("timeSpentSeconds", json!(1.1)),
        (
            "comment",
            json!({"type":"doc","version":1,"content":[{"type":"text","text":2}]}),
        ),
    ] {
        let mut malformed = raw.clone();
        malformed["worklogs"][2][field] = value;
        bad(page(malformed, 0, 20, true, cap));
    }
    raw["worklogs"][2]["comment"] = json!("private");
    assert_eq!(page(raw, 0, 20, false, 1).unwrap()["count"], 3);
    bad(projection::view(
        &row("3"),
        "12345",
        "1",
        4096,
        &mut RenderBudget::default(),
    ));
}

#[test]
fn worklog_urls_reject_invalid_segments_before_dispatch() {
    let base = Url::parse("https://example.atlassian.net/rest/api/3/").unwrap();
    for invalid in ["../1", "1?x", "01", &"1".repeat(33)] {
        assert!(backend::worklog_url(base.clone(), invalid, None).is_err());
        assert!(backend::worklog_url(base.clone(), "1", Some(invalid)).is_err());
    }
}

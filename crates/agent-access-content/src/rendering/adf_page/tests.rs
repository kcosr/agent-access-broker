use super::*;
use serde_json::json;

const LIMIT: u64 = 2 * 1024 * 1024;
const MD: OutputContentFormat = OutputContentFormat::Markdown;
const TEXT: OutputContentFormat = OutputContentFormat::Text;
const ADF: OutputContentFormat = OutputContentFormat::Adf;

fn doc(nodes: Vec<Value>) -> Value {
    json!({"type":"doc","version":1,"content":nodes})
}

fn legacy(nested: Value) -> Value {
    json!({"type":"extension","attrs":{"extensionType":MIGRATION,"extensionKey":"legacy-content",
        "parameters":{"nestedContent":nested, "cxhtml":"unreadable backup"}}})
}

fn details(params: Value, children: Vec<Value>) -> Value {
    json!({"type":"bodiedExtension","attrs":{"extensionType":CORE,"extensionKey":"details",
        "parameters":{"macroParams":params,"macroMetadata":{"macroId":"other"}}},"content":children})
}

fn text(s: &str) -> Value {
    json!({"type":"text","text":s})
}
fn mention(id: &str) -> Value {
    json!({"type":"mention","attrs":{"id":id}})
}
fn para(content: Vec<Value>) -> Value {
    json!({"type":"paragraph","content":content})
}
fn data(content: Vec<Value>) -> Value {
    json!({"type":"tableCell","content":[para(content)]})
}
fn header(s: &str) -> Value {
    json!({"type":"tableHeader","content":[para(vec![text(s)])]})
}
fn row(cells: Vec<Value>) -> Value {
    json!({"type":"tableRow","content":cells})
}
fn pair(key: &str, value: Vec<Value>) -> Value {
    row(vec![header(key), data(value)])
}
fn table(rows: Vec<Value>) -> Value {
    json!({"type":"table","content":rows})
}
fn contacts(id: &str, value: Vec<Value>) -> Value {
    details(
        json!({"id":{"value":id}}),
        vec![table(vec![pair("Owner", value)])],
    )
}

fn inspect(doc: &Value) -> ConfluencePageInspection {
    inspect_confluence_page_adf(&doc.to_string(), LIMIT, |id| {
        !matches!(id, "" | "invalid" | "unknown" | "anonymous")
    })
    .unwrap()
}
fn properties(doc: &Value) -> Vec<Value> {
    inspect(doc).property_blocks(&BTreeMap::new()).unwrap()
}
fn select(
    doc: &Value,
    format: OutputContentFormat,
    names: &BTreeMap<String, String>,
) -> Result<Value, ContentRenderError> {
    select_confluence_page_adf_bounded_with_budget(
        &doc.to_string(),
        format,
        LIMIT,
        LIMIT,
        &mut RenderBudget::default(),
        names,
    )
    .map(|body| body.value().clone())
}
fn body(doc: &Value, format: OutputContentFormat) -> String {
    select(doc, format, &BTreeMap::new())
        .unwrap()
        .as_str()
        .unwrap()
        .to_owned()
}

#[test]
fn legacy_documents_are_transparent_in_both_directions_on_current_pages_only() {
    let named = json!({"type":"mention","attrs":{"id":"person", "text":"@Alex Example"}});
    let table = table(vec![
        pair("Owner", vec![named]),
        pair("Backup", vec![mention("backup")]),
    ]);
    let params = json!({"id":{"value":" contacts "}});
    let layout =
        json!({"type":"layoutSection","content":[{"type":"layoutColumn","content":[table]}]});
    let direct = details(params.clone(), vec![layout.clone()]);
    let outer = legacy(doc(vec![direct.clone()]));
    let mut inner = legacy(doc(vec![layout]));
    inner["content"] = json!([]);
    let mut both = legacy(doc(vec![mention("ignored")]));
    both["content"] = json!([direct.clone()]);
    for macro_node in [direct, outer.clone(), details(params, vec![inner]), both] {
        let source = doc(vec![macro_node]);
        assert_eq!(
            body(&source, TEXT),
            "Owner | @Alex Example\nBackup | [user]"
        );
        assert_eq!(
            body(&source, MD),
            "| Property | Value |\n| --- | --- |\n| Owner | @Alex Example |\n| Backup | [user] |"
        );
        assert_eq!(select(&source, ADF, &BTreeMap::new()).unwrap(), source);
        let page = inspect(&source);
        assert_eq!(page.candidates, ["backup"]);
        assert_eq!(page.status, "complete");
        assert_eq!(
            properties(&source),
            [json!({"id":"contacts","orientation":"vertical","rows":[
            {"key":"Owner","value":"@Alex Example","mentions":[{"accountId":"person","label":"@Alex Example","displayName":null}]},
            {"key":"Backup","value":"[user]","mentions":[{"accountId":"backup","label":null,"displayName":null}]}]})]
        );
    }
    let source = doc(vec![outer]);
    for body in [
        select_confluence_adf_bounded_with_budget(
            &source.to_string(),
            TEXT,
            LIMIT,
            LIMIT,
            &mut RenderBudget::default(),
        )
        .unwrap(),
        select_adf_bounded_with_budget(&source, TEXT, LIMIT, LIMIT, &mut RenderBudget::default())
            .unwrap(),
    ] {
        assert_eq!(body.value(), "[unsupported content]");
    }
}

#[test]
fn hidden_uncertain_and_duplicate_visibility_never_contribute_rows_or_ids() {
    let private = table(vec![pair("private", vec![mention("secret")])]);
    let hidden = details(json!({"hidden":{"value":" TrUe "}}), vec![private.clone()]);
    let outer = doc(vec![details(
        json!({"hidden":{"value":"TRUE"}}),
        vec![hidden, private.clone()],
    )]);
    let page = inspect(&outer);
    assert_eq!(page.status, "complete");
    assert_eq!(page.hidden_count, 1);
    assert!(page.candidates.is_empty());
    assert!(properties(&outer).is_empty());
    assert_eq!(body(&outer, MD), "[hidden page properties]");
    assert_eq!(select(&outer, ADF, &BTreeMap::new()).unwrap(), outer);
    for hidden in [
        json!({}),
        json!({"value":""}),
        json!({"value":" \t "}),
        json!({"value":" FalSE "}),
    ] {
        let source = doc(vec![details(
            json!({"hidden":hidden}),
            vec![private.clone()],
        )]);
        assert_eq!(body(&source, TEXT), "private | [user]");
        assert_eq!(inspect(&source).candidates, ["secret"]);
    }
    for hidden in [
        json!(true),
        json!({"value":null,"other":"false"}),
        json!({"value":true}),
        json!({"value":["true","false"]}),
        json!({"value":{"value":"false"}}),
        json!({"value":"maybe"}),
        json!({"foo":"false"}),
        json!([{"value":"false"}]),
    ] {
        let source = doc(vec![details(
            json!({"hidden":hidden}),
            vec![private.clone()],
        )]);
        assert_eq!(body(&source, TEXT), "[unsupported page properties]");
        assert!(inspect(&source).candidates.is_empty());
        assert_eq!(inspect(&source).status, "partial");
    }
    let source = doc(vec![
        details(json!({"hidden":{"value":"false"}}), vec![private]),
        mention("safe"),
    ])
    .to_string();
    for source in [
        source.replace(r#""hidden":{"#, r#""hidden":{"value":"true"},"hidden":{"#),
        source.replace(r#""value":"false""#, r#""value":"true","value":"false""#),
        source.replace(r#""macroParams":{"#, r#""macroParams":{},"macroParams":{"#),
    ] {
        let page = inspect_confluence_page_adf(&source, LIMIT, |_| true).unwrap();
        assert_eq!(page.candidates, ["safe"]);
        assert_eq!(page.status, "partial");
        let body = select_confluence_page_adf_bounded_with_budget(
            &source,
            TEXT,
            LIMIT,
            LIMIT,
            &mut RenderBudget::default(),
            &BTreeMap::new(),
        )
        .unwrap();
        assert_eq!(body.value(), "[unsupported page properties]\n\n[user]");
    }
}

#[test]
fn a_bad_embedded_branch_rolls_back_cells_macros_hints_and_hidden_counts() {
    let inner = legacy(doc(vec![
        contacts("bad", vec![mention("discard")]),
        details(json!({"hidden":{"value":"true"}}), vec![]),
        json!({"type":"text"}),
    ]));
    let source = doc(vec![
        mention("before"),
        inner,
        contacts("after", vec![mention("after")]),
    ]);
    let page = inspect(&source);
    assert_eq!(page.status, "partial");
    assert_eq!(page.candidates, ["before", "after"]);
    assert_eq!(page.hidden_count, 0);
    let rows = properties(&source);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["id"], "after");
    assert_eq!(
        body(&source, TEXT),
        "[user]\n\n[unsupported legacy content]\n\nOwner | [user]"
    );
    assert_eq!(
        select(
            &source,
            TEXT,
            &BTreeMap::from([("discard".into(), "Unused".into())])
        )
        .unwrap_err(),
        ContentRenderError::MalformedDocument
    );
    let bad = legacy(doc(vec![mention("discard"), json!({"type":"text"})]));
    let source = doc(vec![contacts(
        "cell",
        vec![text("a"), bad, text("b"), mention("ok")],
    )]);
    assert_eq!(
        properties(&source)[0]["rows"][0]["value"],
        "a[unsupported content]b[user]"
    );
    assert_eq!(inspect(&source).candidates, ["ok"]);
    let bad = legacy(doc(vec![
        table(vec![pair("bad", vec![mention("discard")])]),
        json!(null),
    ]));
    let source = doc(vec![details(
        json!({}),
        vec![bad, table(vec![pair("ok", vec![])])],
    )]);
    assert_eq!(properties(&source)[0]["rows"][0]["key"], "ok");
    assert!(inspect(&source).candidates.is_empty());
}

#[test]
fn unknown_attributes_fallbacks_code_and_reports_are_inert() {
    for embedded in [
        json!(null),
        json!("text"),
        doc(vec![]),
        json!({"type":"doc","version":"1","content":[mention("secret")]}),
        json!({"type":"doc","version":2,"content":[mention("secret")]}),
        json!({"type":"doc","version":1,"content":"oops"}),
    ] {
        let source = doc(vec![legacy(embedded)]);
        assert_eq!(body(&source, TEXT), "[unsupported legacy content]");
        assert!(inspect(&source).candidates.is_empty());
        assert_eq!(inspect(&source).status, "partial");
    }
    let mut bad = legacy(doc(vec![mention("secret")]));
    bad["content"] = json!([{"type":"text"}]);
    assert_eq!(
        select(&doc(vec![bad]), TEXT, &BTreeMap::new()).unwrap_err(),
        ContentRenderError::MalformedDocument
    );
    let mut other = legacy(doc(vec![mention("secret")]));
    other["attrs"]["extensionType"] = json!("other");
    other["content"] = json!([]);
    let mut report = details(json!({}), vec![mention("secret")]);
    report["attrs"]["extensionKey"] = json!("detailssummary");
    let code = json!({"type":"codeBlock","content":[text("literal"),contacts("private",vec![text("secret")])]});
    let mut ordinary = other.clone();
    ordinary["content"] = json!([para(vec![text("visible"), mention("ordinary")])]);
    let source = doc(vec![
        other,
        report,
        code,
        ordinary,
        table(vec![pair("ordinary", vec![text("table")])]),
    ]);
    assert_eq!(
        body(&source, TEXT),
        "[unsupported content]\n\n[unsupported content]\n\nliteral\n\nvisible[user]\n\nordinary | table"
    );
    assert_eq!(inspect(&source).status, "complete");
    assert_eq!(inspect(&source).candidates, ["ordinary"]);
    assert!(properties(&source).is_empty());
}

#[test]
fn local_and_directory_names_preserve_occurrences_and_literal_placeholders() {
    let source = doc(vec![contacts(
        "",
        vec![
            text("literal [user] "),
            json!({"type":"mention","attrs":{"id":"x","text":"@Written","displayName":"Ignore"}}),
            text(", "),
            json!({"type":"mention","attrs":{"id":"x","text":" @ ","displayName":" @@Zoë "}}),
            text(", "),
            json!({"type":"mention","attrs":{"id":"x","text":"\t","displayName":" @ "}}),
            text(" + "),
            mention("y"),
            text(" + "),
            mention("x"),
        ],
    )]);
    let page = inspect(&source);
    assert_eq!(page.candidates, ["x", "y"]);
    let names = BTreeMap::from([("x".into(), "Example | 蕾".into())]);
    let local = properties(&source);
    assert_eq!(local[0]["id"], Value::Null);
    assert_eq!(
        local[0]["rows"][0]["value"],
        "literal [user] @Written, @Zoë, [user] + [user] + [user]"
    );
    let rows = page.property_blocks(&names).unwrap();
    assert_eq!(
        rows[0]["rows"][0]["value"],
        "literal [user] @Written, @Zoë, @Example | 蕾 + [user] + @Example | 蕾"
    );
    let occurrences = rows[0]["rows"][0]["mentions"].as_array().unwrap();
    assert_eq!(occurrences.len(), 5);
    assert_eq!(
        occurrences[0],
        json!({"accountId":"x","label":"@Written","displayName":"Example | 蕾"})
    );
    assert_eq!(
        occurrences[2],
        json!({"accountId":"x","label":null,"displayName":"Example | 蕾"})
    );
    assert_eq!(
        occurrences[3],
        json!({"accountId":"y","label":null,"displayName":null})
    );
    assert!(
        select(&source, MD, &names)
            .unwrap()
            .as_str()
            .unwrap()
            .contains(r"@Example \| 蕾")
    );
    assert_eq!(
        select(&source, ADF, &names).unwrap_err(),
        ContentRenderError::MalformedDocument
    );
    assert_eq!(local, page.property_blocks(&BTreeMap::new()).unwrap());
}

#[test]
fn ineligible_and_collection_mentions_keep_labels_without_account_ids() {
    let mut values = vec![
        mention("invalid"),
        mention("anonymous"),
        mention("unknown"),
        mention("all"),
        mention("everyone"),
        mention("here"),
        mention("team:public"),
        mention("group:public"),
    ];
    for kind in [
        json!("SPECIAL"),
        json!("APP"),
        json!("new-kind"),
        Value::Null,
    ] {
        values.push(json!({"type":"mention","attrs":{"id":"no","userType":kind,"text":"@Keep"}}));
    }
    values.push(json!({"type":"mention","attrs":{"id":"yes","userType":"DEFAULT"}}));
    let source = doc(vec![contacts("", values)]);
    assert_eq!(inspect(&source).candidates, ["yes"]);
    let rows = properties(&source);
    let mentions = rows[0]["rows"][0]["mentions"].as_array().unwrap();
    assert!(
        mentions[..mentions.len() - 1]
            .iter()
            .all(|m| m["accountId"].is_null())
    );
    assert_eq!(mentions.last().unwrap()["accountId"], "yes");
    assert_eq!(body(&source, TEXT).matches("@Keep").count(), 4);
    assert!(
        select(
            &source,
            TEXT,
            &BTreeMap::from([("no".into(), "Bad".into())])
        )
        .is_err()
    );
}

#[test]
fn axes_headers_and_data_rows_follow_only_the_owned_table() {
    let first = row(vec![header("Role"), header("Value")]);
    let data_row = row(vec![data(vec![text("Owner")]), data(vec![text("A")])]);
    let with = |rows| doc(vec![details(json!({}), vec![table(rows)])]);
    let horizontal = with(vec![first.clone(), data_row.clone()]);
    let blocks = properties(&horizontal);
    assert_eq!(blocks[0]["orientation"], "horizontal");
    assert_eq!(blocks[0]["rows"][0]["key"], "Role");
    assert_eq!(blocks[0]["rows"][0]["value"], "Owner");
    assert_eq!(
        body(&horizontal, MD),
        "| Role | Value |\n| --- | --- |\n| Owner | A |"
    );
    let single = with(vec![
        row(vec![header("Role")]),
        row(vec![data(vec![text("Owner")])]),
    ]);
    assert_eq!(properties(&single)[0]["orientation"], "horizontal");
    for rows in [vec![data_row.clone()], vec![pair("Owner", vec![text("A")])]] {
        let plain = with(rows.clone());
        assert_eq!(inspect(&plain).status, "complete");
        assert_eq!(properties(&plain)[0]["orientation"], "vertical");
        assert_eq!(
            body(&plain, MD),
            "| Property | Value |\n| --- | --- |\n| Owner | A |"
        );
        let mut titled = vec![first.clone()];
        if rows[0] == data_row {
            titled.push(data_row.clone());
        }
        titled.extend(rows);
        let titled = with(titled);
        assert_eq!(inspect(&titled).status, "partial");
        assert_eq!(properties(&titled)[0]["orientation"], "vertical");
        assert_eq!(properties(&titled)[0]["rows"][0]["key"], "Owner");
        assert!(body(&titled, MD).starts_with("| Role | Value |\n| --- | --- |"));
    }
    let mut spanned = data_row.clone();
    spanned["content"][0]["attrs"] = json!({"rowspan":2});
    let nested = row(vec![
        header("nest"),
        json!({"type":"tableCell","content":[table(vec![data_row.clone()])]}),
    ]);
    let various = vec![
        with(vec![first.clone()]),
        with(vec![spanned]),
        with(vec![nested]),
        with(vec![data_row.clone(), pair("other", vec![])]),
        with(vec![data_row.clone(), row(vec![header("short")])]),
        doc(vec![details(
            json!({}),
            vec![table(vec![data_row.clone()]), table(vec![data_row.clone()])],
        )]),
        doc(vec![details(json!({}), vec![para(vec![text("no table")])])]),
        doc(vec![details(
            json!({}),
            vec![json!({"type":"panel","content":[table(vec![data_row])]})],
        )]),
    ];
    for source in various {
        assert_eq!(inspect(&source).status, "partial");
        assert!(properties(&source).is_empty());
        assert!(body(&source, MD).contains("[unsupported page properties]"));
    }
    assert!(body(&with(vec![first]), MD).starts_with("| Column 1 | Column 2 |"));
}

#[test]
fn nested_scopes_and_invalid_keys_preserve_other_rows_in_source_order() {
    let styled = json!({"type":"text","text":" Key ", "marks":[{"type":"strong"}]});
    let key = |content| {
        row(vec![
            json!({"type":"tableHeader","content":[para(content)]}),
            data(vec![text("value")]),
        ])
    };
    let inner = contacts("inner", vec![mention("first")]);
    let outer = details(
        json!({"id":{"value":"outer"}}),
        vec![
            inner,
            para(vec![text("surrounding prose")]),
            table(vec![
                key(vec![styled]),
                key(vec![mention("second")]),
                key(vec![text(" ")]),
                key(vec![text("A"), json!({"type":"extension"})]),
                pair("Key", vec![]),
            ]),
        ],
    );
    let source = doc(vec![outer, contacts("inner", vec![mention("third")])]);
    assert_eq!(inspect(&source).status, "partial");
    assert_eq!(inspect(&source).candidates, ["first", "second", "third"]);
    let blocks = properties(&source);
    assert_eq!(
        blocks
            .iter()
            .map(|b| b["id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["outer", "inner", "inner"]
    );
    assert_eq!(
        blocks[0]["rows"],
        json!([{"key":"Key","value":"value","mentions":[]},{"key":"Key","value":"","mentions":[]}])
    );
    assert!(body(&source, MD).contains("surrounding prose"));
}

#[test]
fn a_widget_in_a_value_keeps_other_fragments_people_and_line_breaks() {
    let link = json!({"type":"text","text":"Link | <a>","marks":[{"type":"link","attrs":{"href":"https://example.invalid/(safe)"}}]});
    let value = json!({"type":"tableCell","attrs":{"rowspan":1,"colspan":1},"content":[
        para(vec![link,json!({"type":"hardBreak"}),mention("one")]),
        para(vec![json!({"type":"status","attrs":{"text":"Ready"}}),text(" "),json!({"type":"date","attrs":{"timestamp":"12345"}})]),
        para(vec![json!({"type":"widget","content":[],"attrs":{"string":"secret"}}),mention("two")])
    ]});
    let source = doc(vec![details(
        json!({}),
        vec![table(vec![row(vec![header("Field"), value])])],
    )]);
    let page = inspect(&source);
    assert_eq!(page.status, "partial");
    assert_eq!(page.candidates, ["one", "two"]);
    let rows = properties(&source);
    assert_eq!(
        rows[0]["rows"][0]["value"],
        "Link | <a>\n[user]\nReady 12345\n[unsupported content][user]"
    );
    let markdown = body(&source, MD);
    assert!(markdown.contains(r"[Link \| \<a\>](https://example.invalid/%28safe%29)"));
    assert!(!markdown.contains("secret"));
}

#[test]
fn legacy_uses_the_same_depth_node_work_and_output_limits_even_when_rolling_back() {
    let nested = doc(vec![legacy(doc(vec![para(vec![text("enough")])]))]);
    let render = |limits, max_output_bytes, budget: &mut RenderBudget| {
        render_adf_document(
            &nested,
            TEXT,
            LIMIT,
            max_output_bytes,
            limits,
            budget,
            Some(PageState::inspect(|_| true)),
        )
        .map(|r| r.0)
    };
    let mut budget = RenderBudget::default();
    assert_eq!(
        render(DEFAULT_RENDER_LIMITS, 6, &mut budget).unwrap(),
        "enough"
    );
    let work = RenderBudget::default().remaining_work_units() - budget.remaining_work_units();
    assert_eq!(
        RenderBudget::default().remaining_nodes() - budget.remaining_nodes(),
        5
    );
    assert_eq!(
        render(DEFAULT_RENDER_LIMITS, 5, &mut RenderBudget::default()).unwrap_err(),
        ContentRenderError::OutputTooLarge { max_bytes: 5 }
    );
    assert_eq!(
        render(
            RenderLimits {
                max_depth: 3,
                ..DEFAULT_RENDER_LIMITS
            },
            LIMIT,
            &mut RenderBudget::default()
        )
        .unwrap_err(),
        ContentRenderError::NestingLimitExceeded
    );
    assert_eq!(
        render(
            RenderLimits {
                max_nodes: 4,
                ..DEFAULT_RENDER_LIMITS
            },
            LIMIT,
            &mut RenderBudget::default()
        )
        .unwrap_err(),
        ContentRenderError::NodeLimitExceeded
    );
    assert_eq!(
        render(
            RenderLimits {
                max_work_units: work - 1,
                ..DEFAULT_RENDER_LIMITS
            },
            LIMIT,
            &mut RenderBudget::default()
        )
        .unwrap_err(),
        ContentRenderError::WorkLimitExceeded
    );
    assert_eq!(
        render(
            DEFAULT_RENDER_LIMITS,
            LIMIT,
            &mut RenderBudget::with_limits(5, work - 1)
        )
        .unwrap_err(),
        ContentRenderError::WorkLimitExceeded
    );
    let bad = doc(vec![
        legacy(doc(vec![mention("rolled-back"), json!(null)])),
        mention("after"),
    ])
    .to_string();
    let mut budget = RenderBudget::with_limits(5, 100);
    let result = select_confluence_page_adf_bounded_with_budget(
        &bad,
        TEXT,
        LIMIT,
        LIMIT,
        &mut budget,
        &BTreeMap::new(),
    );
    assert_eq!(result.unwrap_err(), ContentRenderError::NodeLimitExceeded);
    assert_eq!(budget.remaining_nodes(), 0);
    assert_eq!(
        inspect_confluence_page_adf(&bad, bad.len() as u64 - 1, |_| true).err(),
        Some(ContentRenderError::SourceTooLarge {
            max_bytes: bad.len() as u64 - 1
        })
    );
}

#[test]
fn candidate_cap_deduplicates_without_losing_order_or_case() {
    let mut people: Vec<_> = (0..98).map(|n| mention(&n.to_string())).collect();
    people.extend([mention("one"), mention("One"), mention("one")]);
    let page = inspect(&doc(people.clone()));
    assert_eq!(page.candidates.len(), 100);
    assert_eq!(&page.candidates[98..], ["one", "One"]);
    assert!(!page.candidates_limited);
    people.push(mention("extra"));
    let limited = inspect(&doc(people));
    assert!(limited.candidates_limited);
    assert_eq!(limited.candidates, page.candidates);
    assert_eq!(limited.status, "complete");
}

#[test]
fn count_and_utf8_caps_keep_only_preceding_whole_macros_but_continue_lookup() {
    let single = contacts("id", vec![text("keep")]);
    let oversized = |extra: usize| {
        [
            vec![single.clone(); 32 + extra],
            vec![
                single.clone(),
                details(
                    json!({}),
                    vec![table(vec![pair("pair", vec![]); 255 + extra])],
                ),
            ],
            vec![
                single.clone(),
                contacts("second", vec![mention("many"); 512 + extra]),
            ],
            vec![
                single.clone(),
                contacts(&format!("{}{}", "é".repeat(128), "x".repeat(extra)), vec![]),
            ],
            vec![
                single.clone(),
                details(
                    json!({}),
                    vec![table(vec![pair(
                        &format!("{}{}", "é".repeat(256), "x".repeat(extra)),
                        vec![],
                    )])],
                ),
            ],
            vec![
                single.clone(),
                contacts(
                    "second",
                    vec![text(&format!("{}{}", "é".repeat(8192), "x".repeat(extra)))],
                ),
            ],
        ]
    };
    for nodes in oversized(0) {
        let len = nodes.len();
        let source = doc(nodes);
        assert_eq!(inspect(&source).status, "complete");
        assert_eq!(properties(&source).len(), len);
    }
    for mut nodes in oversized(1) {
        let retained = nodes.len() - 1;
        nodes.extend([
            legacy(Value::Null),
            contacts("still-visible", vec![mention("last")]),
        ]);
        let source = doc(nodes);
        let page = inspect(&source);
        assert_eq!(page.status, "limited");
        assert_eq!(properties(&source).len(), retained);
        assert_eq!(page.candidates.last().unwrap(), "last");
    }
}

#[test]
fn compact_json_and_repeated_directory_expansion_are_bounded_independently() {
    const MAX: usize = 128 * 1024;
    let mut nodes = vec![contacts("id", vec![text(&"a".repeat(16 * 1024))]); 7];
    let mut base = nodes.clone();
    base.push(contacts("id", vec![]));
    let remaining = MAX - serde_json::to_vec(&properties(&doc(base))).unwrap().len();
    let last = |n| {
        contacts(
            "id",
            vec![
                text(&"\"".repeat(remaining / 2)),
                text(&"a".repeat(remaining % 2 + n)),
            ],
        )
    };
    nodes.push(last(0));
    let source = doc(nodes.clone());
    assert_eq!(inspect(&source).status, "complete");
    assert_eq!(serde_json::to_vec(&properties(&source)).unwrap().len(), MAX);
    *nodes.last_mut().unwrap() = last(1);
    let source = doc(nodes);
    assert_eq!(inspect(&source).status, "limited");
    assert_eq!(properties(&source).len(), 7);
    let many = doc(vec![contacts("long", vec![mention("person"); 32])]);
    let page = inspect(&many);
    let names = BTreeMap::from([("person".into(), "n".repeat(512))]);
    assert!(page.property_blocks(&names).is_none());
    assert_eq!(
        page.property_blocks(&BTreeMap::new()).unwrap(),
        properties(&many)
    );
}

#[test]
fn legacy_document_shares_production_node_ceiling_with_its_ancestors() {
    let shell = doc(vec![legacy(doc(vec![]))]).to_string();
    // The document, wrapper and embedded document consume three nodes.
    let rules = r#"{"type":"rule"},"#.repeat(MAX_ADF_RENDER_NODES - 4);
    let exact = shell.replacen("[]", &format!(r#"[{rules}{{"type":"rule"}}]"#), 1);
    let over = exact.replacen("[{", r#"[{"type":"rule"},{"#, 1);
    let page = inspect_confluence_page_adf(&exact, LIMIT, |_| true).unwrap();
    assert_eq!(page.status, "complete");
    assert_eq!(
        inspect_confluence_page_adf(&over, LIMIT, |_| true).err(),
        Some(ContentRenderError::NodeLimitExceeded)
    );
}

#[test]
fn legacy_rolls_back_an_overflowing_candidate_list_without_refunding_any_work() {
    let mut nodes: Vec<_> = (0..101).map(|i| mention(&format!("id-{i}"))).collect();
    nodes.push(json!({"type":"text"}));
    let source = doc(vec![mention("keep"), legacy(doc(nodes)), mention("after")]);
    let page = inspect(&source);
    assert_eq!(page.candidates, ["keep", "after"]);
    assert!(!page.candidates_limited);
    let names = BTreeMap::from([("keep".into(), "A".into()), ("after".into(), "B".into())]);
    assert_eq!(
        select(&source, TEXT, &names).unwrap(),
        "@A\n\n[unsupported legacy content]\n\n@B"
    );
}

#[test]
fn null_parameters_are_unset_and_preserve_visible_property_mentions() {
    for params in [
        Value::Null,
        json!({"macroParams":null}),
        json!({"macroParams":{"hidden":null}}),
        json!({"macroParams":{"hidden":{"value":null}}}),
    ] {
        let mut node = contacts("", vec![mention("visible")]);
        node["attrs"]["parameters"] = params;
        let source = doc(vec![node]);
        let page = inspect(&source);
        assert_eq!(page.status, "complete");
        assert_eq!(page.hidden_count, 0);
        assert_eq!(page.candidates, ["visible"]);
        assert_eq!(
            properties(&source)[0]["rows"][0]["mentions"][0]["accountId"],
            "visible"
        );
        assert_eq!(body(&source, TEXT), "Owner | [user]");
        assert_eq!(select(&source, ADF, &BTreeMap::new()).unwrap(), source);
    }
}

#[test]
fn duplicate_property_ids_or_visibility_members_never_become_unset() {
    let mut node = contacts("contacts", vec![mention("inside")]);
    node["attrs"]["parameters"] = json!({"macroParams":{"id":{"value":"contacts"}}});
    let source = doc(vec![legacy(doc(vec![node])), mention("outside")]).to_string();
    for duplicate in [
        source.replace(
            r#""id":{"value":"contacts"}"#,
            r#""id":{"value":"contacts"},"id":{"value":"again"}"#,
        ),
        source.replace(
            r#""value":"contacts""#,
            r#""value":"contacts","value":null"#,
        ),
        source.replace(
            r#""macroParams":{"#,
            r#""macroParams":{"hidden":null,"hidden":null,"#,
        ),
        source.replace(
            r#""macroParams":{"#,
            r#""macroParams":{"hidden":{"value":"true","value":null},"#,
        ),
        source.replace(
            r#""macroParams":{"#,
            r#""macroParams":{"hidden":{"type":"a","type":"b","value":"true"},"#,
        ),
        source.replace(
            r#""macroParams":{"#,
            r#""macroParams":null,"macroParams":{"#,
        ),
        source.replace(
            r#""parameters":{"macroParams""#,
            r#""parameters":null,"parameters":{"macroParams""#,
        ),
    ] {
        assert_ne!(source, duplicate);
        let source = duplicate;
        let page = inspect_confluence_page_adf(&source, LIMIT, |_| true).unwrap();
        assert_eq!(page.status, "partial");
        assert_eq!(page.hidden_count, 0);
        assert_eq!(page.candidates, ["outside"]);
        assert!(page.property_blocks(&BTreeMap::new()).unwrap().is_empty());
        for format in [MD, TEXT] {
            let selected = select_confluence_page_adf_bounded_with_budget(
                &source,
                format,
                LIMIT,
                LIMIT,
                &mut RenderBudget::default(),
                &BTreeMap::new(),
            )
            .unwrap();
            assert_eq!(selected.value(), "[unsupported page properties]\n\n[user]");
        }
    }
}

#[test]
fn valid_empty_output_in_a_nonempty_legacy_document_is_format_independent() {
    let source = doc(vec![legacy(doc(vec![
        json!({"type":"codeBlock","content":[]}),
    ]))]);
    assert_eq!(body(&source, MD), "```\n\n```");
    assert_eq!(body(&source, TEXT), "");
    let page = inspect(&source);
    assert_eq!(page.status, "complete");
    assert!(page.candidates.is_empty());
}

#[test]
fn property_labels_normalize_line_endings_before_recording_missing_label_offsets() {
    let source = doc(vec![contacts(
        "",
        vec![
            json!({"type":"mention","attrs":{"id":"one","text":"@A\r\nB\rC"}}),
            text(" / "),
            json!({"type":"mention","attrs":{"id":"two","displayName":"D\rE\r\nF"}}),
            text(" / "),
            mention("missing"),
        ],
    )]);
    let page = inspect(&source);
    let names = BTreeMap::from([("missing".into(), "Resolved".into())]);
    let blocks = page.property_blocks(&names).unwrap();
    let row = &blocks[0]["rows"][0];
    assert_eq!(row["mentions"][0]["label"], "@A\nB\nC");
    assert_eq!(row["mentions"][1]["label"], "@D\nE\nF");
    assert_eq!(row["value"], "@A\nB\nC / @D\nE\nF / @Resolved");
    assert_eq!(page.candidates, ["missing"]);
    assert_eq!(select(&source, ADF, &BTreeMap::new()).unwrap(), source);
}

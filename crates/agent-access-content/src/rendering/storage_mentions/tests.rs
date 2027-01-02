use super::*;
use OutputContentFormat::{Markdown, Storage, Text};

const CAP: u64 = 1_000_000;
const USER: &str = r#"<ri:user ri:account-id="u"/>"#;

fn inspect(source: &str, format: OutputContentFormat) -> ConfluenceStorageMentions {
    inspect_confluence_storage_mentions(
        source,
        format,
        CAP,
        &mut RenderBudget::default(),
        |id| id != "invalid",
        &[],
    )
    .unwrap()
}

fn select(
    source: &str,
    format: OutputContentFormat,
    hints: &[(&str, &str)],
) -> Result<String, ContentRenderError> {
    let names = hints
        .iter()
        .map(|(id, name)| (id.to_string(), name.to_string()))
        .collect();
    select_confluence_storage_with_mentions_bounded_with_budget(
        source,
        format,
        CAP,
        CAP,
        &mut RenderBudget::default(),
        &names,
    )
    .map(|body| body.value().as_str().unwrap().to_owned())
}

#[test]
fn only_unlabeled_occurrences_change_even_for_a_repeated_id() {
    let source = format!(
        r#"<p>Contact {USER}, <ri:user ri:account-id="u" ri:display-name="Pat"/>, <ac:link>{USER}<ac:link-body><em>Owner</em></ac:link-body></ac:link>, <ac:link>{USER}</ac:link>, [user].</p>"#
    );
    for format in [Text, Markdown, Storage] {
        let result = inspect(&source, format);
        assert_eq!(result.candidates, ["u"]);
        assert!(!result.candidates_limited);
    }
    let hints = &[("u", "Sam [A]")];
    assert_eq!(
        select(&source, Text, hints).unwrap(),
        "Contact [user: Sam [A]], [user: Pat], Owner, [user: Sam [A]], [user]."
    );
    assert_eq!(
        select(&source, Markdown, hints).unwrap(),
        r#"Contact [user: Sam \[A\]], [user: Pat], _Owner_, [user: Sam \[A\]], \[user\]\."#
    );
    assert_eq!(select(&source, Storage, &[]).unwrap(), source);
    assert_eq!(
        select(&source, Storage, hints),
        Err(ContentRenderError::MalformedDocument)
    );
    assert_eq!(
        select(&source, Text, &[("u", "Sam"), ("other", "Jo")]),
        Err(ContentRenderError::MalformedDocument)
    );
}

#[test]
fn blank_direct_link_bodies_can_resolve_without_changing_the_fallback() {
    for label in [
        "<ac:link-body/>",
        "<ac:link-body>   </ac:link-body>",
        "<ac:link-body> @ </ac:link-body>",
        "<ac:plain-text-link-body><![CDATA[ @ ]]></ac:plain-text-link-body>",
    ] {
        let source = format!("<p>Before<ac:link>{label}\n{USER}</ac:link>After</p>");
        for format in [Text, Markdown] {
            assert_eq!(inspect(&source, format).candidates, ["u"]);
            let ordinary = select_confluence_storage_bounded_with_budget(
                &source,
                format,
                CAP,
                CAP,
                &mut RenderBudget::default(),
            )
            .unwrap();
            assert_eq!(
                select(&source, format, &[]).unwrap(),
                ordinary.value().as_str().unwrap()
            );
            assert_eq!(
                select(&source, format, &[("u", "Sam")]).unwrap(),
                "Before[user: Sam]After"
            );
        }
    }
}

#[test]
fn mixed_targets_opaque_labels_and_nested_links_never_consume_a_hint() {
    for content in [
        format!("{USER}{USER}"),
        format!("{USER}<ri:page ri:content-title=\"Guide\"/>"),
        format!("{USER}<ac:link-body/><ac:plain-text-link-body/>"),
        format!("extra {USER}"),
        format!("{USER}<ac:link-body>Local</ac:link-body>"),
        format!("{USER}<ac:link-body><b/></ac:link-body>"),
        format!("{USER}<ac:link-body><ac:parameter>hidden</ac:parameter></ac:link-body>"),
        format!("{USER}<ac:link-body hidden=\"true\"/>"),
        format!("{USER}<ac:link-body>{USER}</ac:link-body>"),
        format!("<ac:link>{USER}</ac:link>"),
        format!("<ac:parameter>{USER}</ac:parameter>"),
        r#"<ri:user ri:account-id="u" ri:display-name="Given"/><ac:link-body/>"#.into(),
    ] {
        let source = format!("<ac:link>{content}</ac:link>");
        assert!(inspect(&source, Text).candidates.is_empty(), "{source}");
        assert_eq!(
            select(&source, Text, &[("u", "Sam")]),
            Err(ContentRenderError::MalformedDocument),
            "{source}"
        );
    }
}

#[test]
fn known_prose_lists_tables_and_markers_share_the_ordinary_formatter() {
    let source = r#"<h2>Heading <ri:user ri:account-id="first"/></h2>
      <blockquote><p><b><ac:inline-comment-marker ac:ref="1"><ri:user ri:account-id="u"/></ac:inline-comment-marker></b></p></blockquote>
      <ul><li><p><span><ri:user ri:account-id="second"/></span></p></li></ul>
      <table><tbody><tr><th>Who</th><td><p><ac:link><ri:user ri:account-id="third"/></ac:link></p></td></tr></tbody></table>
      <pre><code class="language-rust">sample</code></pre>"#;
    for format in [Text, Markdown] {
        assert_eq!(
            inspect(source, format).candidates,
            ["first", "u", "second", "third"]
        );
        let selected = select(source, format, &[("u", "Sam"), ("third", "Kai")]).unwrap();
        assert!(selected.contains("[user: Kai]"));
        assert_eq!(selected.matches("[user]").count(), 2);
        if format == Markdown {
            assert!(selected.contains("> **[user: Sam]**"));
            assert!(selected.contains("| Who | [user: Kai] |"));
            assert!(selected.contains("```rust\nsample\n```"));
        }
    }
}

#[test]
fn column_metadata_preserves_table_mentions_in_every_storage_format() {
    for columns in [
        r#"<col /><col style="width: 100px;"/>"#,
        r#"<col><COL style="width: 100px;">"#,
        r#"<col></col><col style="width: 100px;"></col>"#,
    ] {
        let source = format!(
            r#"<table><colgroup>{columns}</colgroup><tbody><tr><td><ri:user ri:account-id="person-a"/></td><td>Note</td></tr></tbody></table>"#
        );
        for format in [Text, Markdown, Storage] {
            assert_eq!(inspect(&source, format).candidates, ["person-a"]);
        }
        let names = &[("person-a", "Sam")];
        assert_eq!(select(&source, Text, names).unwrap(), "[user: Sam] | Note");
        assert_eq!(
            select(&source, Markdown, names).unwrap(),
            "| [user: Sam] | Note |\n| --- | --- |"
        );
        assert_eq!(select(&source, Storage, &[]).unwrap(), source);
    }
}

#[test]
fn explicit_column_close_does_not_end_the_enclosing_layout_or_cancel_inspection() {
    let source = format!(
        "<ac:layout-cell><table><colgroup><col></col></colgroup><tr><td>Note</td></tr></table></ac:layout-cell><p>{USER}</p>"
    );
    for format in [Text, Markdown, Storage] {
        assert_eq!(inspect(&source, format).candidates, ["u"]);
    }
}

#[test]
fn opaque_macro_bodies_and_literals_never_observe_or_consume_ids() {
    for template in [
        r#"<ac:structured-macro ac:name="details"><ac:parameter ac:name="hidden">true</ac:parameter><ac:rich-text-body><p>X</p></ac:rich-text-body></ac:structured-macro>"#,
        r#"<ac:macro ac:name="detailssummary"><ac:rich-text-body>X</ac:rich-text-body></ac:macro>"#,
        r#"<ac:structured-macro ac:name="other"><ac:rich-text-body><b>X</b></ac:rich-text-body></ac:structured-macro>"#,
        "<ac:plain-text-body>X</ac:plain-text-body>",
        "<ac:adf-extension><ac:adf-fallback>X</ac:adf-fallback></ac:adf-extension>",
        "<ac:parameter>X</ac:parameter>",
        "<ac:image>X</ac:image>",
        "<a>X</a>",
        "<code>X</code>",
        "<pre>X</pre>",
        "<script>X</script>",
        "<unknown>X</unknown>",
        "<span hidden>X</span>",
        "<div aria-hidden=\"true\">X</div>",
        "<table><tbody hidden><tr><td>X</td></tr></tbody></table>",
        "<table><tr aria-hidden=\"true\"><td>X</td></tr></table>",
        "<table><tr><td hidden>X</td></tr></table>",
        "<ri:user ri:account-id=\"outer\">X</ri:user>",
    ] {
        let restricted = template.replace('X', USER);
        for format in [Text, Markdown] {
            assert!(
                inspect(&restricted, format).candidates.is_empty(),
                "{template}"
            );
            let source = format!("{restricted}<p>{USER}</p>");
            assert_eq!(inspect(&source, format).candidates, ["u"], "{template}");
            let rendered = select(&source, format, &[("u", "Sam")]).unwrap();
            assert_eq!(rendered.matches("[user: Sam]").count(), 1, "{template}");
            assert_eq!(
                rendered.replace("[user: Sam]", "[user]"),
                select(&source, format, &[]).unwrap(),
                "{template}"
            );
        }
    }
}

#[test]
fn storage_account_selection_excludes_special_and_unvalidated_ids() {
    let source = r#"<p>
        <ri:user ri:account-id="a" ri:account-type="app"/>
        <ri:user ri:account-id="b" ri:user-type="APP"/>
        <ri:user ri:account-id="group:123"/>
        <ri:user ri:account-id="TEAM:456"/>
        <ri:user ri:account-id="Everyone"/>
        <ri:user ri:account-id="invalid"/>
        <ri:user ri:account-id="valid" ri:account-type="atlassian" ri:display-name=" @ "/>
        <ri:user ri:username="legacy"/></p>"#;
    assert_eq!(inspect(source, Text).candidates, ["valid"]);
    assert_eq!(
        inspect_confluence_page_storage(source, CAP, |id| id != "invalid")
            .unwrap()
            .candidates,
        ["valid"]
    );
}

#[test]
fn tokenizer_errors_or_different_repaired_html_reject_the_whole_scan() {
    for source in [
        r#"<ri:user ri:account-id="u" ri:account-id="other"/>"#,
        r#"<ri:user ri:account-id="u" RI:ACCOUNT-ID = "u"/>"#,
        r#"<ri:user ri:account-id="u" ri:display-name="" ri:display-name="Pat"/>"#,
        r#"<table><ri:user ri:account-id="u"/><tr><td>Visible</td></tr></table>"#,
        r#"<ac:macro><p>oops</ac:macro><ri:user ri:account-id="u"/>"#,
    ] {
        for format in [Text, Markdown, Storage] {
            let source = format!("<p>{USER}</p>{source}");
            assert!(
                matches!(
                    inspect_confluence_storage_mentions(
                        &source,
                        format,
                        CAP,
                        &mut RenderBudget::default(),
                        |_| true,
                        &[]
                    ),
                    Err(ContentRenderError::MalformedDocument)
                ),
                "{source}"
            );
            assert!(select(&source, format, &[]).is_ok(), "{source}");
        }
    }
}

#[test]
fn a_full_response_batch_still_finds_late_duplicates() {
    let entries = (0..=100)
        .map(|i| format!(r#"<ri:user ri:account-id="account-{i}"/>"#))
        .collect::<String>();
    let first = inspect(&entries, Storage);
    assert_eq!(first.candidates.len(), 100);
    assert_eq!(first.candidates[99], "account-99");
    assert!(first.candidates_limited);
    let second = format!("{entries}{USER}{USER}");
    let previous = vec!["u".into()];
    let result = inspect_confluence_storage_mentions(
        &second,
        Text,
        CAP,
        &mut RenderBudget::default(),
        |_| true,
        &previous,
    )
    .unwrap();
    assert_eq!(result.candidates.len(), 100);
    assert_eq!(result.candidates[98], "account-98");
    assert_eq!(result.candidates[99], "u");
    assert!(result.candidates_limited);
    assert_eq!(
        select(&second, Text, &[("u", "Sam")])
            .unwrap()
            .matches("[user: Sam]")
            .count(),
        2
    );
    let only_known = inspect_confluence_storage_mentions(
        r#"<ri:user ri:account-id="account-99"/>"#,
        Text,
        CAP,
        &mut RenderBudget::default(),
        |_| true,
        &first.candidates,
    )
    .unwrap();
    assert!(!only_known.candidates_limited);
    assert_eq!(only_known.candidates, ["account-99"]);
}

#[test]
fn inspection_charges_both_passes_and_all_bodies_to_one_budget() {
    let scan = |budget: &mut RenderBudget| {
        inspect_confluence_storage_mentions(USER, Text, CAP, budget, |_| true, &[])
    };
    let mut measured = RenderBudget::default();
    let start = measured.remaining_nodes();
    scan(&mut measured).unwrap();
    let one_body = start - measured.remaining_nodes();
    let mut ordinary = RenderBudget::with_limits(one_body - 1, 100);
    assert!(
        select_confluence_storage_bounded_with_budget(USER, Text, CAP, CAP, &mut ordinary).is_ok()
    );
    let mut shared = RenderBudget::with_limits(2 * one_body - 1, 1_000);
    assert_eq!(scan(&mut shared).unwrap().candidates, ["u"]);
    assert!(matches!(
        scan(&mut shared),
        Err(ContentRenderError::NodeLimitExceeded)
    ));
    assert!(matches!(
        scan(&mut RenderBudget::with_limits(100, 0)),
        Err(ContentRenderError::WorkLimitExceeded)
    ));
    assert!(matches!(
        select_confluence_storage_with_mentions_bounded_with_budget(
            USER,
            Text,
            CAP,
            8,
            &mut RenderBudget::default(),
            &BTreeMap::from([("u".into(), "Sam".into())])
        ),
        Err(ContentRenderError::OutputTooLarge { max_bytes: 8 })
    ));
}

use super::*;
use serde_json::json;

const LIMIT: u64 = 1_000_000;

fn inspect(source: &str) -> ConfluencePageInspection {
    inspect_confluence_page_storage(source, LIMIT, |id| id.starts_with("account-")).unwrap()
}

fn properties(source: &str) -> Vec<Value> {
    inspect(source).property_blocks(&BTreeMap::new()).unwrap()
}

fn select(
    source: &str,
    format: OutputContentFormat,
    names: &BTreeMap<String, String>,
) -> Result<String, ContentRenderError> {
    select_confluence_page_storage_bounded_with_budget(
        source,
        format,
        LIMIT,
        LIMIT,
        &mut RenderBudget::default(),
        names,
    )
    .map(|body| body.value().as_str().unwrap().to_owned())
}

fn markdown(source: &str) -> String {
    select(source, OutputContentFormat::Markdown, &BTreeMap::new()).unwrap()
}

fn text(source: &str) -> String {
    select(source, OutputContentFormat::Text, &BTreeMap::new()).unwrap()
}

fn details(parameters: &str, body: &str) -> String {
    format!(
        r#"<ac:structured-macro ac:name="details" ac:local-id="local">
            {parameters}<ac:rich-text-body>{body}</ac:rich-text-body>
        </ac:structured-macro>"#
    )
}

fn single(value: &str) -> String {
    format!(r#"<table><tr><th>Owner</th><td>{value}</td></tr></table>"#)
}

const PRIVATE_USER: &str = r#"<ri:user ri:account-id="account-private"/>"#;

#[test]
fn hidden_and_uncertain_visibility_stop_at_the_macro_boundary() {
    let hidden = r#"<ac:parameter ac:name="hidden"> TrUE </ac:parameter>"#;
    let secret = details(hidden, &single(PRIVATE_USER));
    let nested = details(
        hidden,
        &format!("<p>hidden text</p>{secret}{}", single(PRIVATE_USER)),
    );
    for source in [nested.clone(), format!("<p>{nested}</p>")] {
        let page = inspect(&source);
        assert_eq!(text(&source), "[hidden page properties]");
        assert_eq!(markdown(&source), "[hidden page properties]");
        assert_eq!(page.hidden_count, 1);
        assert_eq!(page.status, "complete");
        assert!(page.candidates.is_empty());
        assert!(properties(&source).is_empty());
    }
    for params in [
        r#"<ac:parameter ac:name="hidden">maybe</ac:parameter>"#,
        r#"<ac:parameter ac:name="hidden"><b>false</b></ac:parameter>"#,
        r#"<ac:parameter ac:name="hidden"/><ac:parameter ac:name="hidden">false</ac:parameter>"#,
        r#"<ac:parameter ac:name="hidden">true</ac:parameter><ac:parameter ac:name="hidden">false</ac:parameter>"#,
        r#"<ac:rich-text-body><p>duplicate body</p></ac:rich-text-body>"#,
    ] {
        let source = details(params, &format!("{secret}{}", single(PRIVATE_USER)));
        let page = inspect(&source);
        assert_eq!(markdown(&source), "[unsupported page properties]");
        assert_eq!(page.hidden_count, 0);
        assert_eq!(page.status, "partial");
        assert!(page.candidates.is_empty());
        assert!(properties(&source).is_empty());
    }
    for params in [
        "",
        r#"<ac:parameter ac:name="hidden"/>"#,
        r#"<ac:parameter ac:name="hidden">  </ac:parameter>"#,
        r#"<ac:parameter ac:name="hidden"> fALSe </ac:parameter>"#,
    ] {
        let source = details(params, &single(PRIVATE_USER));
        assert_eq!(text(&source), "Owner | [user]");
        assert_eq!(inspect(&source).candidates, ["account-private"]);
    }
}

#[test]
fn page_properties_are_scoped_to_direct_bodies_and_layouts() {
    let table = concat!(
        "<ac:layout><ac:layout-section><ac:layout-cell>",
        "<p>Contacts</p><table><tbody>",
        "<tr><th><strong>On call</strong></th><td>Zoë | 李</td></tr>",
        "<tr><th>Backup</th><td></td></tr>",
        "</tbody></table></ac:layout-cell></ac:layout-section></ac:layout>"
    );
    let source = details(
        r#"<ac:parameter ac:name="id"> roster </ac:parameter>
           <ac:parameter ac:name="other">
              <ac:parameter ac:name="hidden">true</ac:parameter>
              <ac:rich-text-body><ri:user ri:account-id="account-wrong"/></ac:rich-text-body>
           </ac:parameter>"#,
        table,
    );
    let page = inspect(&source);
    assert_eq!(page.status, "complete");
    assert!(page.candidates.is_empty());
    assert_eq!(
        properties(&source),
        [json!({
            "id":"roster","orientation":"vertical",
            "rows":[
                {"key":"On call","value":"Zoë | 李","mentions":[]},
                {"key":"Backup","value":"","mentions":[]}
            ]
        })]
    );
    assert_eq!(
        markdown(&source),
        "Contacts\n\n| Property | Value |\n| --- | --- |\n| **On call** | Zoë \\| 李 |\n| Backup |  |"
    );
    assert_eq!(text(&source), "Contacts\n\nOn call | Zoë | 李\nBackup |");
    assert!(properties(table).is_empty());
    assert!(!markdown(table).contains("Property | Value"));
    let other = r#"<ac:macro ac:name="details"><ac:parameter ac:name="id">   </ac:parameter>
        <ac:rich-text-body><table><tr><td>Name</td><td>Example</td></tr></table></ac:rich-text-body></ac:macro>"#;
    assert_eq!(properties(other)[0]["id"], Value::Null);
    assert!(markdown(other).starts_with("| Property | Value |"));
}

#[test]
fn visible_mentions_retain_source_labels_and_resolve_only_missing_occurrences() {
    let source = details(
        "",
        &single(concat!(
            r#"<p><ri:user ri:account-id="account-A" ri:display-name="@@Zoë"/>, "#,
            r#"<ac:link><ri:user ri:account-id="account-A" ri:display-name="Ignored"/>"#,
            r#"<ac:link-body><strong>Authored</strong> | Ω</ac:link-body></ac:link></p>"#,
            r#"<p><ac:link><ri:user ri:account-id="account-A"/>"#,
            r#"<ac:plain-text-link-body><![CDATA[ @ ]]></ac:plain-text-link-body></ac:link>, "#,
            r#"<ri:user ri:account-id="account-A"/> [user] "#,
            r#"<ri:user ri:account-id="account-B" ri:display-name=" @ "/></p>"#,
            r#"<p><ri:user ri:account-id="bad-id"/> "#,
            r#"<ri:user ri:local-id="account-local" ri:userkey="account-key" ri:username="account-name"/></p>"#,
        )),
    );
    let page = inspect(&source);
    assert_eq!(page.status, "complete");
    assert_eq!(page.candidates, ["account-A", "account-B"]);
    let local = &page.property_blocks(&BTreeMap::new()).unwrap()[0]["rows"][0];
    assert_eq!(
        local["value"],
        "@Zoë, Authored | Ω\n[user], [user] [user] [user]\n[user] [user]"
    );
    assert_eq!(local["mentions"].as_array().unwrap().len(), 7);
    let names = BTreeMap::from([("account-A".into(), "A [Name] | Lee".into())]);
    let row = &page.property_blocks(&names).unwrap()[0]["rows"][0];
    assert_eq!(
        row["value"],
        "@Zoë, Authored | Ω\n@A [Name] | Lee, @A [Name] | Lee [user] [user]\n[user] [user]"
    );
    assert_eq!(
        row["mentions"],
        json!([
            {"accountId":"account-A", "label":"@Zoë", "displayName":"A [Name] | Lee"},
            {"accountId":"account-A", "label":"Authored | Ω", "displayName":"A [Name] | Lee"},
            {"accountId":"account-A", "label":null, "displayName":"A [Name] | Lee"},
            {"accountId":"account-A", "label":null, "displayName":"A [Name] | Lee"},
            {"accountId":"account-B", "label":null, "displayName":null},
            {"accountId":null, "label":null, "displayName":null},
            {"accountId":null, "label":null, "displayName":null}
        ])
    );
    let readable = select(&source, OutputContentFormat::Markdown, &names).unwrap();
    assert!(
        readable.contains(r#"[user: Zoë], Authored \| Ω [user: A \[Name\] \| Lee]"#),
        "{readable}"
    );
    assert_eq!(readable.matches("[user: A").count(), 2);
    assert!(!readable.contains("account-"));
    let text = select(&source, OutputContentFormat::Text, &names).unwrap();
    assert!(text.contains("[user: Zoë], Authored | Ω [user: A [Name] | Lee]"));
}

#[test]
fn link_ownership_and_visibility_exclude_indirect_or_ambiguous_users() {
    let source = concat!(
        r#"<p><ac:link><ri:user ri:account-id="account-A"/><ri:user ri:account-id="account-B"/></ac:link> "#,
        r#"<ac:link><ri:user ri:account-id="account-C"/><ri:page ri:content-title="Other"/>"#,
        r#"<ac:plain-text-link-body><![CDATA[Label <tag>]]></ac:plain-text-link-body></ac:link> "#,
        r#"<ac:link><ac:parameter><ri:user ri:account-id="account-D"/></ac:parameter></ac:link> "#,
        r#"<ac:link><ri:user ri:account-id="account-E" ri:display-name="Given"/>"#,
        r#"<ac:link-body><ac:adf-fallback>secret</ac:adf-fallback> </ac:link-body></ac:link> "#,
        r#"<ac:link><ri:user ri:account-id="account-F"/>"#,
        r#"<ac:link-body>Shown<ac:parameter>secret</ac:parameter><ri:user ri:account-id="account-G"/></ac:link-body></ac:link> "#,
        r#"<ac:link><ri:user ri:account-id="account-H"/><ac:link-body> </ac:link-body></ac:link></p>"#,
    );
    assert_eq!(inspect(source).candidates, ["account-H"]);
    assert_eq!(
        text(source),
        "[link] Label <tag> [link] [user: Given] Shown [user]"
    );
    assert_eq!(
        markdown(source),
        r#"[link] Label \<tag\> [link] [user: Given] Shown [user]"#
    );
    let names = BTreeMap::from([("account-E".into(), "Unwanted".into())]);
    for format in [
        OutputContentFormat::Storage,
        OutputContentFormat::Text,
        OutputContentFormat::Markdown,
    ] {
        assert_eq!(
            select(source, format, &names),
            Err(ContentRenderError::MalformedDocument)
        );
    }
}

#[test]
fn extension_branches_metadata_code_and_reports_stay_inert() {
    let source = format!(
        r#"
        <ac:adf-extension>
            <ac:adf-node><ac:adf-content>
                <p>Primary <ri:user ri:account-id="account-active"/></p>
                <ac:adf-fallback>secret {PRIVATE_USER}</ac:adf-fallback>
            </ac:adf-content></ac:adf-node>
            <ac:adf-fallback>secret {PRIVATE_USER}</ac:adf-fallback>
        </ac:adf-extension>
        <ac:adf-extension>
            <ac:adf-content/>
            <ac:adf-fallback>secret {PRIVATE_USER}</ac:adf-fallback>
        </ac:adf-extension>
        <ac:adf-extension>
            <ac:adf-attribute><ac:adf-content>secret {PRIVATE_USER}</ac:adf-content></ac:adf-attribute>
            <ac:adf-fallback><p>Fallback <ri:user ri:account-id="account-fallback"/></p></ac:adf-fallback>
        </ac:adf-extension>
        <pre><code>Literal<ac:parameter>secret {PRIVATE_USER}</ac:parameter></code></pre>
        <ac:macro ac:name="code"><ac:plain-text-body><![CDATA[<ri:user ri:account-id="account-literal"/>]]></ac:plain-text-body></ac:macro>
        <ac:macro ac:name="detailssummary"><ac:rich-text-body>secret {PRIVATE_USER}</ac:rich-text-body></ac:macro>
        <ac:macro ac:name="future"><ac:parameter><ac:rich-text-body>secret {PRIVATE_USER}</ac:rich-text-body></ac:parameter></ac:macro>
        <ac:macro ac:name="widget"><ac:rich-text-body>secret {PRIVATE_USER}</ac:rich-text-body></ac:macro>
        <ac:image><ac:parameter><ri:attachment ri:filename="secret"/></ac:parameter></ac:image>
        <script>secret</script><form>secret {PRIVATE_USER}</form><object>secret {PRIVATE_USER}</object>
        <svg>secret {PRIVATE_USER}</svg><ac:default-parameter>secret {PRIVATE_USER}</ac:default-parameter>
        <table><ac:parameter><tr><td>secret {PRIVATE_USER}</td></tr></ac:parameter></table>
        <table><tr><ac:parameter><td>secret {PRIVATE_USER}</td></ac:parameter></tr></table>
        <x-ri:user ri:account-id="account-spoofed"/>
    "#
    );
    let page = inspect(&source);
    assert_eq!(page.status, "complete");
    assert_eq!(page.candidates, ["account-active", "account-fallback"]);
    for value in [markdown(&source), text(&source)] {
        assert!(value.contains("Primary [user]"));
        assert!(value.contains("Fallback [user]"));
        assert!(value.contains("Literal"));
        assert!(value.contains(r#"<ri:user ri:account-id="account-literal"/>"#));
        assert!(!value.contains("secret"), "{value}");
        assert_eq!(value.matches("[user]").count(), 2);
    }
}

#[test]
fn safe_cell_fragments_and_dates_survive_unsupported_neighbors() {
    let source = details(
        "",
        &single(
            r#"
        <p><ac:structured-macro ac:name="status"><ac:parameter ac:name="title">OK | [label]</ac:parameter>
            <ac:parameter ac:name="color">secret</ac:parameter>
        </ac:structured-macro> <time datetime="2024-02-29"/></p>
        <p><a href="https://example.test/doc">Guide</a><br/>then <ri:user ri:account-id="account-A"/></p>
        <p><ac:macro ac:name="widget"/> next <ri:user ri:display-name="Local"/></p>
    "#,
        ),
    );
    let page = inspect(&source);
    assert_eq!(page.status, "partial");
    assert_eq!(page.candidates, ["account-A"]);
    let row = &properties(&source)[0]["rows"][0];
    assert_eq!(
        row["value"],
        "OK | [label] 2024-02-29\nGuide\nthen [user]\n[unsupported content] next @Local"
    );
    assert_eq!(row["mentions"].as_array().unwrap().len(), 2);
    let value = markdown(&source);
    assert!(value.contains(r#"OK \| \[label\] 2024-02-29"#));
    assert!(value.contains("[Guide](https://example.test/doc)"));
    assert!(!value.contains("secret"));
    for invalid in [
        r#"<time datetime="2023-02-29"/>"#,
        r#"<time datetime="2024-04-31"/>"#,
        r#"<time datetime="2024-02-20T00:00:00Z"/>"#,
        r#"<time datetime="2024-02-20"><ri:user ri:account-id="account-hidden"/></time>"#,
        r#"<ac:macro ac:name="status"><ac:parameter ac:name="title"> </ac:parameter></ac:macro>"#,
        r#"<ac:macro ac:name="status"><ac:parameter ac:name="title">a</ac:parameter><ac:parameter ac:name="title">b</ac:parameter></ac:macro>"#,
        r#"<ac:macro ac:name="status"><ac:parameter ac:name="title"><b>a</b></ac:parameter></ac:macro>"#,
        r#"<ac:macro ac:name="status"><ac:rich-text-body><ac:parameter ac:name="title">a</ac:parameter></ac:rich-text-body></ac:macro>"#,
        "<future/>",
    ] {
        let source = details("", &single(invalid));
        let page = inspect(&source);
        assert_eq!(page.status, "partial", "{invalid}");
        assert!(page.candidates.is_empty());
        assert_eq!(
            properties(&source)[0]["rows"][0]["value"],
            "[unsupported content]",
            "{invalid}"
        );
    }
}

#[test]
fn header_axes_and_ambiguous_tables_are_distinguished_without_losing_text() {
    let columns = details(
        "",
        concat!(
            "<table><thead><tr><th>Primary</th><th>Backup</th></tr></thead>",
            "<tbody><tr><td>Sam</td><td>Jo</td></tr></tbody></table>"
        ),
    );
    assert_eq!(properties(&columns)[0]["orientation"], "horizontal");
    assert_eq!(properties(&columns)[0]["rows"][1]["value"], "Jo");
    assert_eq!(
        markdown(&columns),
        "| Primary | Backup |\n| --- | --- |\n| Sam | Jo |"
    );
    let titled = details(
        "",
        "<table><tr><th>Field</th><th>Name</th></tr><tr><th>Contact</th><td>Sam</td></tr></table>",
    );
    assert_eq!(inspect(&titled).status, "partial");
    assert_eq!(properties(&titled)[0]["orientation"], "vertical");
    assert_eq!(properties(&titled)[0]["rows"][0]["key"], "Contact");
    assert!(markdown(&titled).starts_with("| Field | Name |"));
    let bad_key = details(
        "",
        r#"<table>
        <tr><th><ri:user ri:display-name="Person"/></th><td>Wrong</td></tr>
        <tr><th>   </th><td>Skipped</td></tr>
        <tr><th rowspan="1">Kept</th><td colspan="1">Right</td></tr>
    </table>"#,
    );
    assert_eq!(inspect(&bad_key).status, "partial");
    assert_eq!(
        properties(&bad_key)[0]["rows"],
        json!([{"key":"Kept","value":"Right","mentions":[]}])
    );
    for body in [
        "<p>Prose</p>",
        "<table><tr><th>Prose</th></tr></table>",
        "<table><tr><th>Prose</th><td>X</td></tr><tr><td>Y</td></tr></table>",
        r#"<table><tr><th rowspan="2">Prose</th><td>X</td></tr></table>"#,
        r#"<table><tr><th>Prose</th><td colspan="0">X</td></tr></table>"#,
        "<table><tr><td>Prose</td><th>X</th></tr></table>",
        "<table><tr><td>Prose</td><td><table><tr><td>Y</td></tr></table></td></tr></table>",
        "<table><tr><td>Prose</td><td>X</td></tr></table><table><tr><td>Y</td><td>Z</td></tr></table>",
        "<ac:macro ac:name=\"other\"><ac:rich-text-body><table><tr><td>Prose</td><td>X</td></tr></table></ac:rich-text-body></ac:macro>",
    ] {
        let source = details("", body);
        assert_eq!(inspect(&source).status, "partial");
        assert!(properties(&source).is_empty());
        for value in [markdown(&source), text(&source)] {
            assert!(value.contains("Prose"), "{value}");
            assert!(value.contains("[unsupported page properties]"), "{value}");
        }
    }
}

#[test]
fn nested_macro_ownership_is_independent_and_keeps_source_order() {
    let nested = details(
        r#"<ac:parameter ac:name="id">duplicate</ac:parameter>"#,
        &single("First"),
    );
    let source = details(
        r#"<ac:parameter ac:name="id">duplicate</ac:parameter>"#,
        &format!("{nested}{}", single("Last")),
    );
    let blocks = properties(&source);
    assert_eq!(inspect(&source).status, "complete");
    assert_eq!(blocks.len(), 2);
    assert_eq!(blocks[0]["rows"][0]["value"], "Last");
    assert_eq!(blocks[1]["rows"][0]["value"], "First");
    assert_eq!(blocks[0]["id"], blocks[1]["id"]);
}

#[test]
fn storage_page_budgets_are_independent_and_native_and_generic_remain_unchanged() {
    let source = details(
        r#"<ac:parameter ac:name="hidden">true</ac:parameter>"#,
        &single("Secret"),
    );
    assert_eq!(
        select(&source, OutputContentFormat::Storage, &BTreeMap::new()).unwrap(),
        source
    );
    let generic = select_confluence_storage_bounded_with_budget(
        &source,
        OutputContentFormat::Text,
        LIMIT,
        LIMIT,
        &mut RenderBudget::default(),
    )
    .unwrap();
    assert_eq!(generic.value(), "Owner | Secret");
    assert_eq!(text(&source), "[hidden page properties]");
    assert_eq!(
        inspect_confluence_page_storage(&source, 2, |_| true).err(),
        Some(ContentRenderError::SourceTooLarge { max_bytes: 2 })
    );
    for invalid in ["<ac:macro>", "<ac:macro></ac:rich-text-body>"] {
        assert_eq!(
            inspect_confluence_page_storage(invalid, LIMIT, |_| true).err(),
            Some(ContentRenderError::MalformedDocument)
        );
    }
    let visible = details("", &single("<ri:user ri:account-id=\"account-A\"/>"));
    let names = BTreeMap::from([("account-A".into(), "Märta | [Name]".into())]);
    let size = select(&visible, OutputContentFormat::Markdown, &names)
        .unwrap()
        .len() as u64;
    let trial = |max, budget: &mut RenderBudget| {
        select_confluence_page_storage_bounded_with_budget(
            &visible,
            OutputContentFormat::Markdown,
            LIMIT,
            max,
            budget,
            &names,
        )
    };
    assert!(trial(size, &mut RenderBudget::default()).is_ok());
    assert_eq!(
        trial(size - 1, &mut RenderBudget::default()).err(),
        Some(ContentRenderError::OutputTooLarge {
            max_bytes: size - 1
        })
    );
    assert_eq!(
        trial(size, &mut RenderBudget::with_limits(1, 1024)).err(),
        Some(ContentRenderError::NodeLimitExceeded)
    );
    assert_eq!(
        trial(size, &mut RenderBudget::with_limits(1024, 1)).err(),
        Some(ContentRenderError::WorkLimitExceeded)
    );
    let many = "<p>x</p>".repeat(20_000);
    assert!(inspect(&many).candidates.is_empty());
    let mut budget = RenderBudget::default();
    let convert = |budget: &mut RenderBudget| {
        select_confluence_page_storage_bounded_with_budget(
            &many,
            OutputContentFormat::Text,
            LIMIT,
            LIMIT,
            budget,
            &BTreeMap::new(),
        )
    };
    assert!(convert(&mut budget).is_ok());
    assert_eq!(
        convert(&mut budget).err(),
        Some(ContentRenderError::NodeLimitExceeded)
    );
}

#[test]
fn storage_visibility_boundaries_cannot_be_crossed_by_html_repairs() {
    let source = format!(
        r#"<div><ac:macro ac:name="details"><ac:parameter ac:name="hidden">true</ac:parameter>
             <ac:rich-text-body></div>{PRIVATE_USER}</ac:rich-text-body></ac:macro>"#
    );
    assert_eq!(
        inspect_confluence_page_storage(&source, LIMIT, |_| true).err(),
        Some(ContentRenderError::MalformedDocument)
    );
    let primary = format!(
        r#"<ac:adf-extension><div><ac:layout-cell>
        <ac:adf-content><p>Visible</p></ac:adf-content></ac:layout-cell></div>
        <ac:adf-fallback>{PRIVATE_USER}</ac:adf-fallback></ac:adf-extension>"#
    );
    assert_eq!(text(&primary), "Visible");
    assert!(inspect(&primary).candidates.is_empty());
    let deep = format!("{}x{}", "<div>".repeat(129), "</div>".repeat(129));
    assert_eq!(
        inspect_confluence_page_storage(&deep, LIMIT, |_| true).err(),
        Some(ContentRenderError::NestingLimitExceeded)
    );
}

#[test]
fn inline_comment_markers_are_transparent_in_code_and_prose() {
    let marker = r#"<ac:inline-comment-marker ac:ref="x">foo</ac:inline-comment-marker>"#;
    let source = format!("<code>{marker}</code><pre>{marker}</pre><p>A{marker}B</p>");
    assert_eq!(text(&source), "foo\n\nfoo\n\nAfooB");
    assert_eq!(markdown(&source), "`foo`\n\n```\nfoo\n```\n\nAfooB");
    let nested = format!(
        r#"<code><ac:inline-comment-marker ac:ref="secret">foo<ac:parameter>secret</ac:parameter><ac:adf-fallback>secret</ac:adf-fallback>{PRIVATE_USER}<ac:macro ac:name="details"><ac:rich-text-body>secret</ac:rich-text-body></ac:macro></ac:inline-comment-marker></code>"#
    );
    assert_eq!(text(&nested), "foo");
    assert!(inspect(&nested).candidates.is_empty());
}

fn page_link(label: &str) -> String {
    format!(
        r#"<ac:link><ri:page ri:content-title="X"/><ac:link-body>{label}</ac:link-body></ac:link>"#
    )
}

#[test]
fn inline_comment_labels_suppress_directory_resolution() {
    let source = details(
        "",
        &single(
            r#"<ac:link><ri:user ri:account-id="account-local"/><ac:link-body><ac:inline-comment-marker ac:ref="x">Label</ac:inline-comment-marker></ac:link-body></ac:link>"#,
        ),
    );
    assert!(inspect(&source).candidates.is_empty());
    assert_eq!(text(&source), "Owner | Label");
    assert_eq!(
        properties(&source)[0]["rows"][0],
        json!({
            "key":"Owner", "value":"Label", "mentions":[{"accountId":"account-local","label":"Label","displayName":null}]
        })
    );
    let hints = BTreeMap::from([("account-local".into(), "Override".into())]);
    assert_eq!(
        select(&source, OutputContentFormat::Text, &hints),
        Err(ContentRenderError::MalformedDocument)
    );
}

#[test]
fn rich_link_labels_keep_safe_inline_formatting_and_ignore_inert_namespaces() {
    let marker = r#"<ac:inline-comment-marker ac:ref="x">Label</ac:inline-comment-marker>"#;
    assert_eq!(text(&page_link(marker)), "Label");
    let label = format!(
        r#"<strong>{marker}</strong> <em>value</em><br/><code>abc</code><span><ri:attachment ri:filename="secret"/>{PRIVATE_USER}<ac:parameter>secret</ac:parameter><ac:adf-fallback>secret</ac:adf-fallback><ac:structured-macro ac:name="details"><ac:rich-text-body>secret {PRIVATE_USER}</ac:rich-text-body></ac:structured-macro><ac:link>{PRIVATE_USER}<ac:link-body>secret</ac:link-body></ac:link><script>secret</script><object>secret</object></span>"#
    );
    let source = page_link(&label);
    assert_eq!(markdown(&source), "**Label** _value_\n`abc`");
    assert_eq!(text(&source), "Label value\nabc");
    let wrapped = details("", &single(&source));
    assert!(inspect(&wrapped).candidates.is_empty());
    assert_eq!(
        properties(&wrapped)[0]["rows"][0],
        json!({"key":"Owner","value":"Label value\nabc","mentions":[]})
    );
}

#[test]
fn image_link_labels_keep_only_the_direct_readable_image() {
    let source = page_link(r#"<ac:image><ri:attachment ri:filename="a.png"/></ac:image>"#);
    assert_eq!(text(&source), "[image: a.png]");
    assert_eq!(markdown(&source), r#"[image: a\.png]"#);
    assert_eq!(
        properties(&details("", &single(&source)))[0]["rows"][0]["value"],
        "[image: a.png]"
    );
    let source = page_link(
        r#"<ac:image ac:alt="visible"><ac:parameter><ri:attachment ri:filename="secret"/></ac:parameter><ac:adf-fallback><ri:attachment ri:filename="secret"/></ac:adf-fallback></ac:image>"#,
    );
    assert_eq!(text(&source), "[image: visible]");
}

#[test]
fn blank_labels_fall_through_to_the_target_without_recording_whitespace() {
    for label in [
        "",
        "  ",
        "<em> </em>",
        "<code> </code>",
        "<ac:parameter>secret</ac:parameter>",
        "<ac:adf-fallback>secret</ac:adf-fallback>",
    ] {
        let source = page_link(label);
        assert_eq!(text(&source), "[link: X]");
        assert_eq!(markdown(&source), "[link: X]");
        assert_eq!(
            properties(&details("", &single(&format!("a{source}b"))))[0]["rows"][0]["value"],
            "a[link: X]b"
        );
    }
    let source = r#"<ac:link><ri:attachment ri:filename="a.png"/><ac:plain-text-link-body><![CDATA[  ]]></ac:plain-text-link-body></ac:link>"#;
    assert_eq!(text(source), "[attachment: a.png]");
}

#[test]
fn many_empty_paragraphs_fit_page_work_limits() {
    let mut source = "<p></p>".repeat(65_535);
    assert_eq!(text(&source), "");
    source.push_str("<p></p>");
    assert_eq!(
        select(&source, OutputContentFormat::Text, &BTreeMap::new()),
        Err(ContentRenderError::NodeLimitExceeded)
    );
}

#[test]
fn parser_prefix_does_not_create_or_strip_html_control_tags() {
    for reserved in [
        "script",
        "style",
        "iframe",
        "frame",
        "frameset",
        "object",
        "embed",
        "template",
        "noscript",
        "form",
        "input",
        "button",
        "select",
        "option",
        "textarea",
        "title",
        "xmp",
        "noembed",
        "noframes",
        "plaintext",
        "svg",
        "math",
        "area",
        "base",
        "br",
        "col",
        "hr",
        "img",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    ] {
        assert_eq!(storage_tag_name(reserved, true), reserved);
        let suffix = &reserved[1..];
        let prefixed = format!("{}{suffix}", storage_tag_prefix(suffix, true));
        assert_ne!(prefixed, reserved);
        assert_eq!(storage_tag_name(&prefixed, true), suffix);
    }
    let original = r#"<zstrong>plain</zstrong><zri:user ri:account-id="account-unknown"/><x-ri:user ri:account-id="account-unknown"/>"#;
    assert!(!markdown(original).contains("**"));
    assert!(inspect(original).candidates.is_empty());
}

#[test]
fn inline_cell_rule_separates_its_neighboring_blocks() {
    let source = details("", &single("A<hr/>B"));
    assert_eq!(properties(&source)[0]["rows"][0]["value"], "A\n—\nB");
}

#[test]
fn storage_mention_display_names_use_normalized_line_endings() {
    let source = details(
        "",
        &single(
            r#"<ri:user ri:account-id="account-local" ri:display-name="One&#13;&#10;Two&#13;Three"/>"#,
        ),
    );
    let row = &properties(&source)[0]["rows"][0];
    assert_eq!(row["value"], "@One\nTwo\nThree");
    assert_eq!(row["mentions"][0]["label"], row["value"]);
}

#[test]
fn code_preserves_direct_link_text_without_interpreting_the_target() {
    for (tag, expected) in [("code", "`foo`"), ("pre", "```\nfoo\n```")] {
        for body in ["ac:link-body", "ac:plain-text-link-body"] {
            let link = format!(
                r#"<ac:link><ri:page ri:content-title="X"/><{body}>foo</{body}></ac:link>"#
            );
            let source = format!("<{tag}>{link}</{tag}>");
            assert_eq!(text(&source), "foo");
            assert_eq!(markdown(&source), expected);
            let nested = format!(
                r#"<{tag}><span><ac:link>{PRIVATE_USER}<ac:parameter>secret</ac:parameter><{body}>foo{PRIVATE_USER}<ac:adf-fallback>secret</ac:adf-fallback>{link}</{body}></ac:link></span></{tag}>"#
            );
            assert_eq!(text(&nested), "foo");
            assert_eq!(markdown(&nested), expected);
            let page = details("", &single(&nested));
            assert!(inspect(&page).candidates.is_empty());
            assert_eq!(properties(&page)[0]["rows"][0]["value"], "foo");
        }
    }
}

#[test]
fn explicit_column_close_in_page_layout_preserves_the_table() {
    let source = r#"<ac:layout-cell><table><colgroup><col></col></colgroup><tr><td>Note</td></tr></table></ac:layout-cell>"#;
    assert_eq!(text(source), "Note");
    assert!(markdown(source).contains("| Note |"));
    assert_eq!(inspect(source).status, "complete");
}

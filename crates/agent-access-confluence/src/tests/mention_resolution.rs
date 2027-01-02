//! Exercise the permission on admitted reads, including the raw result and
//! the actual host presentation, with a recording directory backend.
use super::*;
use agent_access_provider::presentation::{
    OutputContentFormat::{self, Markdown, Storage, Text},
    ResponseOptions, present_result, resolve_response_options,
};
use output_content::{assert_selected_conforms, backend_for_action};

const UNLABELED: &str = r#"<ri:user ri:account-id="person-a"/>"#;
const LABELED: &str = r#"<ri:user ri:account-id="person-a" ri:display-name="Authored"/>"#;
const LIST: &str = "page.footer_comment.list";

fn reads() -> BTreeSet<String> {
    let mut reads = BTreeSet::new();
    for owner in ["page", "blog"] {
        reads.insert(format!("{owner}.view"));
        for family in ["footer_comment", "inline_comment"] {
            for operation in ["view", "list", "reply.list"] {
                reads.insert(format!("{owner}.{family}.{operation}"));
            }
        }
    }
    reads
}

#[test]
fn permission_and_sensitive_results_cover_only_current_reads() {
    let reads = reads();
    let catalog = confluence_descriptor(&confluence_config());
    assert!(catalog.action("page.mentions.view").is_none());
    assert!(catalog.action("mentions.resolve").is_none());
    let permission = catalog.supplemental_permission("mentions.resolve").unwrap();
    assert_eq!(permission.actions.len(), 14);
    assert_eq!(
        permission.actions.iter().cloned().collect::<BTreeSet<_>>(),
        reads
    );
    let bindings = &catalog.supplemental_permission_capabilities()[0].bindings;
    assert_eq!(bindings.len(), 2);
    for binding in bindings {
        let owner = binding.resource_scope.strip_suffix("_location").unwrap();
        assert_eq!(binding.actions.len(), 7);
        assert!(
            binding
                .actions
                .iter()
                .all(|action| action.starts_with(owner))
        );
        assert_eq!(binding.credential_modes, ["per_user", "service"]);
    }
    for action in &catalog.actions {
        let name = &action.action;
        let eligible = reads.contains(name);
        let schema = action.result_schemas.as_ref().unwrap().success();
        assert_eq!(
            schema["properties"].get("mentionResolution").is_some(),
            eligible,
            "{name}"
        );
        assert_eq!(
            schema.to_string().contains("resolvedUsers"),
            eligible,
            "{name}"
        );
        assert!(
            action.input_schema["properties"]
                .get("resolveMentions")
                .is_none()
        );
        if eligible {
            let pointers = &action.sensitive_output_pointers;
            assert!(pointers.iter().any(|p| p == "/result/mentionResolution"));
            let paths: &[&str] = if name.ends_with(".list") {
                &["/result/comments"]
            } else if name.contains("_comment.") {
                &["/result/comment/author", "/result/comment/body"]
            } else {
                &["/result/body", "/result/createdBy", "/result/updatedBy"]
            };
            for path in paths {
                assert!(pointers.iter().any(|p| p == path), "{name} {path}");
            }
        }
    }
}

fn request(action: &str, allowed: bool, format: Option<OutputContentFormat>) -> ProviderInvocation {
    let inputs = if action.ends_with(".reply.list") {
        json!({"commentId":if action.contains(".inline_") {"6001"} else {"5001"}})
    } else if action.ends_with("_comment.view") {
        // A reply reached through a direct comment view.
        json!({"commentId":if action.contains(".inline_") {"6002"} else {"5002"}})
    } else if action.starts_with("blog.") {
        json!({"blogId":"222222"})
    } else {
        json!({"pageId":"123456"})
    };
    let mut builder = InvocationBuilder::from(invocation(action, inputs));
    if allowed {
        builder = builder.authorize_supplemental_permission(mentions::PERMISSION);
    }
    if let Some(format) = format {
        builder = builder.output_content_format(format);
    }
    builder.build()
}

fn fixture(action: &str) -> CommentStubConfluenceBackend {
    let mut backend = backend_for_action(action);
    backend.directory_names = BTreeMap::from([
        ("person-a".to_owned(), "Alex".to_owned()),
        ("person-b".to_owned(), "Sam".to_owned()),
    ]);
    let source = format!("<p>{UNLABELED} {LABELED}</p>");
    for page in backend.pages.values_mut() {
        page.bodies.insert("storage".into(), source.clone());
    }
    for blog in backend.blogs.values_mut() {
        blog.bodies.insert("storage".into(), source.clone());
    }
    for comment in backend.comments.values_mut() {
        comment.bodies.insert("storage".into(), source.clone());
    }
    backend
}

fn reader(backend: Arc<CommentStubConfluenceBackend>) -> ConfluenceProvider {
    let mut config = confluence_config();
    config.content.page_formats = vec!["storage".into()];
    config.content.blog_formats.clear();
    ConfluenceProvider::with_backend(config, ProviderLimits::default(), backend)
}

fn select(
    provider: &ConfluenceProvider,
    action: &str,
    format: OutputContentFormat,
    mut result: Value,
) -> Value {
    let descriptor = confluence_descriptor(&provider.config);
    let declared = descriptor.action(action).unwrap();
    let resolved = resolve_response_options(
        declared.presentation,
        None,
        ResponseOptions::new(Some(format), None),
    )
    .unwrap();
    present_result(
        &resolved,
        &mut result,
        provider.config.content.max_body_bytes,
        provider.limits.max_upstream_response_bytes,
    )
    .unwrap();
    assert_selected_conforms(declared, format, &result);
    assert!(!result.to_string().contains("resolvedUsers"));
    result
}

#[tokio::test]
async fn each_primary_uses_only_its_own_proof_preserving_local_labels_and_native_storage() {
    for name in reads() {
        let action = name.as_str();
        let backend = Arc::new(fixture(action));
        let provider = reader(backend.clone());
        let pointer = if action.ends_with(".list") {
            "/comments/0/body/value"
        } else if action.contains("_comment.") {
            "/comment/body/value"
        } else {
            "/body/value"
        };
        for format in [Text, Markdown, Storage] {
            for allowed in [false, true] {
                let output = provider
                    .invoke_fixture(request(action, allowed, Some(format)))
                    .await
                    .unwrap_or_else(|error| panic!("{action}: {error:?}"));
                let audit = output.audit.unwrap();
                assert_eq!(
                    audit["mentionResolution"],
                    if allowed { "complete" } else { "unproved" }
                );
                for secret in ["Alex", "Authored", "person-a"] {
                    assert!(!audit.to_string().contains(secret));
                }
                let result = select(&provider, action, format, output.result);
                let body = result.pointer(pointer).unwrap().as_str().unwrap();
                if allowed {
                    assert_eq!(
                        result["mentionResolution"],
                        json!({"status":"complete","users":[{"accountId":"person-a","displayName":"Alex"}]})
                    );
                } else {
                    assert!(result.get("mentionResolution").is_none());
                }
                if format == Storage {
                    assert_eq!(body, format!("<p>{UNLABELED} {LABELED}</p>"));
                } else {
                    assert!(body.contains("Authored"), "{action}: {body}");
                    assert_eq!(body.contains("Alex"), allowed, "{action}: {body}");
                }
            }
        }
        let calls = backend.directory_batches.lock().unwrap();
        assert_eq!(calls.len(), 3);
        assert!(calls.iter().all(|ids| ids == &["person-a"]));
    }
}

fn pair(first: &str, second: &str) -> CommentStubConfluenceBackend {
    let mut backend = fixture(LIST);
    backend.comments.clear();
    for (id, source) in [("5001", first), ("5002", second)] {
        backend.comments.insert(
            id.into(),
            comment(
                id,
                ConfluenceCommentKind::Footer,
                Some("123456"),
                None,
                None,
                source,
            ),
        );
    }
    backend
}

#[tokio::test]
async fn lists_use_one_ordered_batch_and_only_body_local_hints() {
    let b = r#"<ri:user ri:account-id="person-b"/>"#;
    let missing = r#"<ri:user ri:account-id="unknown-5"/>"#;
    let backend = Arc::new(pair(
        &format!("{b}{LABELED}"),
        &format!("{UNLABELED}{missing}{b}"),
    ));
    let provider = reader(backend.clone());
    let raw = provider
        .invoke_fixture(request(LIST, true, Some(Text)))
        .await
        .unwrap()
        .result;
    let a_row = json!({"accountId":"person-a","displayName":"Alex"});
    let b_row = json!({"accountId":"person-b","displayName":"Sam"});
    assert_eq!(
        raw["mentionResolution"],
        json!({"status":"partial","reason":"unresolved","users":[b_row,a_row]})
    );
    assert_eq!(raw["comments"][0]["body"]["resolvedUsers"], json!([b_row]));
    assert_eq!(
        raw["comments"][1]["body"]["resolvedUsers"],
        json!([a_row, b_row])
    );
    let rendered = select(&provider, LIST, Text, raw);
    assert_eq!(
        rendered["comments"][0]["body"]["value"],
        "[user: Sam]\n\n[user: Authored]"
    );
    assert_eq!(
        rendered["comments"][1]["body"]["value"],
        "[user: Alex]\n\n[user]\n\n[user: Sam]"
    );
    let calls = backend.directory_batches.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0], ["person-b", "person-a", "unknown-5"]);
}

#[tokio::test]
async fn disabled_comment_sources_take_precedence_over_empty_lists_and_absent_blog_storage_is_optional()
 {
    let mut backend = fixture("blog.view");
    backend.comments.clear();
    backend.blogs.get_mut("222222").unwrap().bodies.clear();
    let backend = Arc::new(backend);
    let mut provider = reader(backend.clone());
    let action = "blog.inline_comment.list";
    let enabled = provider
        .invoke_fixture(request(action, true, None))
        .await
        .unwrap()
        .result;
    assert_eq!(enabled["comments"], json!([]));
    assert_eq!(
        enabled["mentionResolution"],
        json!({"status":"not_needed","users":[]})
    );
    provider.config.content.comment_formats.clear();
    for action in [action, "blog.view"] {
        let raw = provider
            .invoke_fixture(request(action, true, None))
            .await
            .unwrap()
            .result;
        assert_eq!(
            raw["mentionResolution"],
            json!({"status":"unavailable","reason":"no_body","users":[]})
        );
        if action == "blog.view" {
            assert_eq!(raw["body"], json!({}));
            assert!(select(&provider, action, Text, raw).get("body").is_none());
        }
    }
    assert!(backend.directory_batches.lock().unwrap().is_empty());
}

#[tokio::test]
async fn oversized_source_is_terminal_before_directory_work_even_with_blog_writes_disabled() {
    for action in reads() {
        let backend = Arc::new(fixture(&action));
        let mut provider = reader(backend.clone());
        provider.config.content.max_body_bytes = 8;
        for allowed in [true, false] {
            let error = provider
                .invoke_fixture(request(&action, allowed, Some(Storage)))
                .await
                .unwrap_err();
            assert_eq!(
                error.reason_code(),
                ReasonCode::UpstreamProtocolFailed,
                "{action}"
            );
        }
        assert!(backend.directory_batches.lock().unwrap().is_empty());
    }
}

fn len(v: &Value) -> u64 {
    serde_json::to_vec(v).unwrap().len() as u64
}

#[tokio::test]
async fn whole_list_reverts_at_raw_and_selected_byte_boundaries() {
    for large_output in [false, true] {
        let mut backend = pair(UNLABELED, &UNLABELED.repeat(6));
        if large_output {
            backend
                .directory_names
                .insert("person-a".into(), "Team".repeat(100));
        }
        let mut provider = reader(Arc::new(backend));
        provider.config.content.max_body_bytes = 4096;
        let ordinary = provider
            .invoke_fixture(request(LIST, false, Some(Text)))
            .await
            .unwrap()
            .result;
        let full = provider
            .invoke_fixture(request(LIST, true, Some(Text)))
            .await
            .unwrap()
            .result;
        assert_eq!(full["mentionResolution"]["status"], "complete");
        let rendered = select(&provider, LIST, Text, full.clone());
        assert_eq!(len(&rendered) > len(&full), large_output);
        let bound = len(&full).max(len(&rendered));
        provider.limits.max_upstream_response_bytes = bound;
        assert_eq!(
            provider
                .invoke_fixture(request(LIST, true, Some(Text)))
                .await
                .unwrap()
                .result,
            full
        );
        provider.limits.max_upstream_response_bytes -= 1;
        let mut limited = provider
            .invoke_fixture(request(LIST, true, Some(Text)))
            .await
            .unwrap()
            .result;
        assert_eq!(
            limited
                .as_object_mut()
                .unwrap()
                .remove("mentionResolution")
                .unwrap(),
            json!({"status":"unavailable","reason":"limited","users":[]})
        );
        assert_eq!(limited, ordinary);

        // Neither the first body's success nor a native mapping may escape
        // after a second body overflows its individual presentation limit.
        if large_output {
            provider.limits.max_upstream_response_bytes = 65536;
            provider.config.content.max_body_bytes = 1024;
            let limited = provider
                .invoke_fixture(request(LIST, true, Some(Text)))
                .await
                .unwrap()
                .result;
            assert_eq!(limited["mentionResolution"]["reason"], "limited");
            assert_eq!(limited["comments"], ordinary["comments"]);
        }
    }
}

#[tokio::test]
async fn inspection_failure_or_hidden_macros_never_disclose_an_earlier_candidate() {
    let macro_body = format!(r#"<ac:structured-macro ac:name="details"><ac:rich-text-body><p>{UNLABELED}</p></ac:rich-text-body></ac:structured-macro>"#).repeat(5);
    let malformed =
        r#"<table><ri:user ri:account-id="person-b"/><tr><td>Visible</td></tr></table>"#;
    for (first, second, status) in [
        (UNLABELED, malformed, "unavailable"),
        (macro_body.as_str(), macro_body.as_str(), "not_needed"),
    ] {
        let backend = Arc::new(pair(first, second));
        let mut provider = reader(backend.clone());
        provider.config.content.max_body_bytes = 8192;
        for format in [Markdown, Text, Storage] {
            let baseline = provider
                .invoke_fixture(request(LIST, false, Some(format)))
                .await
                .unwrap()
                .result;
            let enriched = provider
                .invoke_fixture(request(LIST, true, Some(format)))
                .await
                .unwrap()
                .result;
            assert_eq!(enriched["mentionResolution"]["status"], status);
            if status == "unavailable" {
                assert_eq!(enriched["mentionResolution"]["reason"], "unresolved");
            }
            assert_eq!(enriched["comments"], baseline["comments"]);
        }
        assert!(backend.directory_batches.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn batch_cap_applies_across_comments_without_losing_a_late_duplicate() {
    let source = (0..99)
        .map(|i| format!(r#"<ri:user ri:account-id="other-{i}"/>"#))
        .collect::<String>();
    let overflow = format!(r#"{UNLABELED}<ri:user ri:account-id="person-b"/>{UNLABELED}"#);
    let backend = Arc::new(pair(&source, &overflow));
    let mut provider = reader(backend.clone());
    provider.config.content.max_body_bytes = 8192;
    let raw = provider
        .invoke_fixture(request(LIST, true, Some(Text)))
        .await
        .unwrap()
        .result;
    assert_eq!(
        raw["mentionResolution"],
        json!({"status":"partial","reason":"limited","users":[{"accountId":"person-a","displayName":"Alex"}]})
    );
    assert!(raw["comments"][0]["body"].get("resolvedUsers").is_none());
    let selected = select(&provider, LIST, Text, raw);
    assert_eq!(
        selected["comments"][1]["body"]["value"],
        "[user: Alex]\n\n[user]\n\n[user: Alex]"
    );
    let calls = backend.directory_batches.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].len(), 100);
    assert_eq!(calls[0][99], "person-a");
}

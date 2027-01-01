use super::*;
use crate::mcp::PreparedHelpers;

fn request() -> StdioRequest {
    StdioRequest {
        view: McpView::Aggregate,
        schemas: OutputSchemas::Off,
        preference: None,
        operation: StdioOperation::List { cursor: None },
    }
}

fn helpers() -> Vec<SelectedTool> {
    let view = McpView::Aggregate;
    PreparedRegistry::select(
        &PreparedHelpers::new(&view, false),
        &view,
        std::iter::empty(),
        ProjectionMode::Stdio,
        OutputSchemas::Off,
        None,
        STDIO_MAX_CATALOG_BYTES,
    )
    .unwrap()
    .tools()
    .to_vec()
}

fn read_page(doc: JsonDocument) -> (Vec<Value>, Option<String>) {
    let len = doc.len().unwrap();
    let bytes: Vec<_> = doc.into_chunks().flatten().collect();
    assert_eq!(len, bytes.len());
    let reply: StdioReply<Value> = serde_json::from_slice(&bytes).unwrap();
    let StdioResult::List { tools, next_cursor } = reply.result else {
        panic!()
    };
    (tools, next_cursor)
}

#[test]
fn stdio_count_and_byte_cuts_include_the_envelope_and_use_the_actual_offset() {
    let identity = IdentityContext::anonymous();
    let key = DiscoveryCursorKey::new();
    let request = request();
    let all: Vec<_> = helpers().into_iter().cycle().take(101).collect();
    let page = |tools: &[SelectedTool], cursor: Option<&str>, limit| {
        list(&key, &identity, None, &request, tools, cursor, limit)
    };
    let (items, cursor) = read_page(page(&all, None, usize::MAX).unwrap());
    assert_eq!(items.len(), 100);
    let cursor = cursor.unwrap();
    let last = page(&all, Some(&cursor), usize::MAX).unwrap();
    // The page size need not be a multiple of the number of helpers.
    let (expected, end) = read_page(page(&all[100..], None, usize::MAX).unwrap());
    assert!(end.is_none());
    assert_eq!(expected.len(), 1);
    assert_eq!(read_page(last), (expected, None));
    let one = page(&all[..1], None, usize::MAX).unwrap().len().unwrap();
    assert_eq!(read_page(page(&all[..1], None, one).unwrap()).0.len(), 1);
    assert_eq!(page(&all[..1], None, one - 1).err().unwrap().0, TOO_LARGE.0);
    let single = envelope(
        &request.view,
        StdioResult::List {
            tools: vec![],
            next_cursor: Some(cursor),
        },
    )
    .unwrap()
    .len()
        + all[0].encoded_len();
    assert_eq!(page(&all, None, single - 1).err().unwrap().0, TOO_LARGE.0);
    let (first, continuation) = read_page(page(&all, None, single).unwrap());
    assert_eq!(first, items[..1]);
    let (rest, end) = read_page(page(&all, continuation.as_deref(), usize::MAX).unwrap());
    assert!(end.is_none());
    assert_eq!(rest.len(), 100);
    assert_eq!(rest[..99], items[1..]);
    assert_eq!(read_page(page(&[], None, single).unwrap()), (vec![], None));
}

#[test]
fn stdio_cursor_binds_key_caller_caveats_context_presentation_and_order() {
    let mut identity = IdentityContext::anonymous();
    identity.source = Some(IdentitySourceAudit {
        application_id: None,
        key_id: None,
        read_only_access: None,
        namespace: None,
        binding_id: Some("test".into()),
        name: "test".into(),
        kind: "broker_tokens".into(),
        token_header: "Authorization".into(),
        token_scheme: "Bearer".into(),
        token_class: Some(BrokerTokenClass::AgentInvoke),
        token_id: Some("one".into()),
        token_scopes: Some(json!({"readOnly":false})),
    });
    let key = DiscoveryCursorKey::new();
    let ctx = ExecutionContext::new("default").unwrap();
    let q = request();
    let all: Vec<_> = helpers().into_iter().cycle().take(102).collect();
    let (_, cursor) =
        read_page(list(&key, &identity, Some(&ctx), &q, &all, None, usize::MAX).unwrap());
    let cursor = cursor.unwrap();
    fn rejected(
        k: &DiscoveryCursorKey,
        i: &IdentityContext,
        c: &ExecutionContext,
        req: &StdioRequest,
        tools: &[SelectedTool],
        token: &str,
    ) {
        let error = list(k, i, Some(c), req, tools, Some(token), usize::MAX)
            .err()
            .unwrap();
        assert_eq!(error.0, CURSOR.0);
    }
    let mut altered = URL_SAFE_NO_PAD.decode(&cursor).unwrap();
    altered[7] ^= 1;
    rejected(
        &key,
        &identity,
        &ctx,
        &q,
        &all,
        &URL_SAFE_NO_PAD.encode(altered),
    );
    rejected(
        &DiscoveryCursorKey::new(),
        &identity,
        &ctx,
        &q,
        &all,
        &cursor,
    );
    rejected(
        &key,
        &identity,
        &ExecutionContext::new("other").unwrap(),
        &q,
        &all,
        &cursor,
    );
    let mut changed = identity.clone();
    changed.principal = "different".into();
    rejected(&key, &changed, &ctx, &q, &all, &cursor);
    let mut limited = identity.clone();
    limited.source.as_mut().unwrap().token_scopes = Some(json!({"readOnly":true}));
    rejected(&key, &limited, &ctx, &q, &all, &cursor);
    for req in [
        StdioRequest {
            schemas: OutputSchemas::On,
            ..request()
        },
        StdioRequest {
            view: McpView::Service("fake".into()),
            ..request()
        },
        StdioRequest {
            preference: Some(OutputContentFormat::Text),
            ..request()
        },
    ] {
        rejected(&key, &identity, &ctx, &req, &all, &cursor);
    }
    let mut reordered = all.clone();
    reordered.swap(0, 1);
    rejected(&key, &identity, &ctx, &q, &reordered, &cursor);
    rejected(&key, &identity, &ctx, &q, &all[..100], &cursor);
}

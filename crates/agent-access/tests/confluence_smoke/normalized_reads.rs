use super::*;

struct NormalizedReadBackend {
    page: ConfluencePage,
    comments: BTreeMap<String, ConfluenceComment>,
    calls: Mutex<Vec<&'static str>>,
}

impl NormalizedReadBackend {
    fn take_calls(&self) -> Vec<&'static str> {
        std::mem::take(&mut *self.calls.lock().unwrap())
    }
}

#[async_trait]
impl ConfluenceBackend for NormalizedReadBackend {
    async fn hierarchy_node(
        &self,
        kind: ConfluenceNodeKind,
        id: &str,
        status: ConfluenceContentStatus,
        _require_parent: bool,
        credential: &agent_access_confluence::AtlassianCredential,
        budget: &ConfluenceMetadataBudget,
    ) -> Result<ConfluenceBackendResponse<ConfluenceNode>, ConfluenceBackendError> {
        budget.charge_request()?;
        if kind != ConfluenceNodeKind::Page || status != ConfluenceContentStatus::Current {
            return Err(ConfluenceBackendError::NotFound);
        }
        let page = self.page_metadata(id, None, credential).await?;
        Ok(ConfluenceBackendResponse {
            value: read_fixture_node(&page.value),
            status: page.status,
            duration_ms: page.duration_ms,
        })
    }

    async fn space_location_metadata(
        &self,
        id: &str,
        _credential: &agent_access_confluence::AtlassianCredential,
        budget: &ConfluenceMetadataBudget,
    ) -> Result<ConfluenceBackendResponse<ConfluenceSpace>, ConfluenceBackendError> {
        budget.charge_request()?;
        self.calls.lock().unwrap().push("space_location_metadata");
        read_fixture_space(id, &self.page)
    }

    async fn space_list(
        &self,
        _request: agent_access_confluence::ConfluenceSpaceListRequest,
        _credential: &agent_access_confluence::AtlassianCredential,
    ) -> Result<
        agent_access_confluence::ConfluenceBackendResponse<
            agent_access_confluence::ConfluenceSpaceListPage,
        >,
        agent_access_confluence::ConfluenceBackendError,
    > {
        panic!("space listing not exercised by this fixture")
    }

    async fn search(
        &self,
        _request: ConfluenceSearchRequest,
        _credential: &agent_access_confluence::AtlassianCredential,
    ) -> Result<ConfluenceBackendResponse<ConfluenceSearchPage>, ConfluenceBackendError> {
        Err(ConfluenceBackendError::Protocol(
            "search is not used by normalized read tests".to_string(),
        ))
    }

    async fn create_page(
        &self,
        _request: ConfluencePageCreateRequest,
        _credential: &agent_access_confluence::AtlassianCredential,
    ) -> Result<ConfluenceBackendResponse<ConfluencePage>, ConfluenceBackendError> {
        Err(ConfluenceBackendError::Protocol(
            "page creation is not used by normalized read tests".to_string(),
        ))
    }

    async fn update_page(
        &self,
        _request: ConfluencePageUpdateRequest,
        _credential: &agent_access_confluence::AtlassianCredential,
    ) -> Result<ConfluenceBackendResponse<ConfluencePage>, ConfluenceBackendError> {
        Err(ConfluenceBackendError::Protocol(
            "page updates are not used by normalized read tests".to_string(),
        ))
    }

    async fn add_attachment(
        &self,
        _page_id: &str,
        _attachment: ConfluenceAttachmentUpload,
        _credential: &agent_access_confluence::AtlassianCredential,
    ) -> Result<ConfluenceBackendResponse<ConfluenceAttachment>, ConfluenceBackendError> {
        Err(ConfluenceBackendError::Protocol(
            "attachment upload is not used by normalized read tests".to_string(),
        ))
    }

    async fn page_attachments(
        &self,
        _page_id: &str,
        _credential: &agent_access_confluence::AtlassianCredential,
    ) -> Result<ConfluenceBackendResponse<Vec<ConfluenceAttachment>>, ConfluenceBackendError> {
        Err(ConfluenceBackendError::Protocol(
            "attachment listing is not used by normalized read tests".to_string(),
        ))
    }

    async fn attachment_content(
        &self,
        _page_id: &str,
        _attachment_id: &str,
        _credential: &agent_access_confluence::AtlassianCredential,
    ) -> Result<ConfluenceBackendResponse<ConfluenceAttachmentContent>, ConfluenceBackendError>
    {
        Err(ConfluenceBackendError::Protocol(
            "attachment download is not used by normalized read tests".to_string(),
        ))
    }

    async fn page_metadata(
        &self,
        page_id: &str,
        _space: Option<&ConfluenceSpace>,
        _credential: &agent_access_confluence::AtlassianCredential,
    ) -> Result<ConfluenceBackendResponse<ConfluencePage>, ConfluenceBackendError> {
        self.calls.lock().unwrap().push("page_metadata");
        if page_id != self.page.id {
            return Err(ConfluenceBackendError::NotFound);
        }
        Ok(ConfluenceBackendResponse {
            value: read_fixture_page(&self.page, None),
            status: 200,
            duration_ms: 1,
        })
    }

    async fn page(
        &self,
        page_id: &str,
        body_format: Option<&str>,
        space: &ConfluenceSpace,
        _credential: &agent_access_confluence::AtlassianCredential,
    ) -> Result<ConfluenceBackendResponse<ConfluencePage>, ConfluenceBackendError> {
        self.calls.lock().unwrap().push("page");
        if page_id != self.page.id {
            return Err(ConfluenceBackendError::NotFound);
        }
        assert_eq!(space.key, self.page.space);
        Ok(ConfluenceBackendResponse {
            value: read_fixture_page(&self.page, body_format),
            status: 200,
            duration_ms: 1,
        })
    }

    async fn comment(
        &self,
        kind: ConfluenceCommentKind,
        comment_id: &str,
        _body_format: Option<&str>,
        _credential: &agent_access_confluence::AtlassianCredential,
    ) -> Result<ConfluenceBackendResponse<ConfluenceComment>, ConfluenceBackendError> {
        self.calls.lock().unwrap().push("comment");
        let comment = self
            .comments
            .get(comment_id)
            .filter(|comment| comment.kind == kind)
            .cloned()
            .ok_or(ConfluenceBackendError::NotFound)?;
        Ok(ConfluenceBackendResponse {
            value: comment,
            status: 200,
            duration_ms: 1,
        })
    }

    async fn comments_page(
        &self,
        request: ConfluenceCommentListRequest,
        _credential: &agent_access_confluence::AtlassianCredential,
    ) -> Result<ConfluenceBackendResponse<ConfluenceCommentListPage>, ConfluenceBackendError> {
        self.calls.lock().unwrap().push("comments_page");
        let comments = self
            .comments
            .values()
            .filter(|comment| {
                comment.kind == request.kind
                    && comment.parent_comment_id.is_none()
                    && match request.container_type {
                        ConfluenceCommentContainerType::Page => {
                            comment.page_id.as_deref() == Some(request.container_id.as_str())
                        }
                        ConfluenceCommentContainerType::Blog => {
                            comment.blog_id.as_deref() == Some(request.container_id.as_str())
                        }
                    }
            })
            .take(request.max_results as usize)
            .cloned()
            .collect();
        Ok(ConfluenceBackendResponse {
            value: ConfluenceCommentListPage {
                comments,
                next_cursor: None,
            },
            status: 200,
            duration_ms: 1,
        })
    }

    async fn comment_replies_page(
        &self,
        kind: ConfluenceCommentKind,
        comment_id: &str,
        _body_format: Option<&str>,
        max_results: u32,
        _cursor: Option<&str>,
        _credential: &agent_access_confluence::AtlassianCredential,
    ) -> Result<ConfluenceBackendResponse<ConfluenceCommentListPage>, ConfluenceBackendError> {
        self.calls.lock().unwrap().push("comment_replies_page");
        let comments = self
            .comments
            .values()
            .filter(|comment| {
                comment.kind == kind && comment.parent_comment_id.as_deref() == Some(comment_id)
            })
            .take(max_results as usize)
            .cloned()
            .collect();
        Ok(ConfluenceBackendResponse {
            value: ConfluenceCommentListPage {
                comments,
                next_cursor: None,
            },
            status: 200,
            duration_ms: 1,
        })
    }
}

fn normalized_page(bodies: BTreeMap<String, String>) -> ConfluencePage {
    ConfluencePage {
        id: "123456".to_string(),
        title: "Normalized read page".to_string(),
        space: "ENG".to_string(),
        web_url: None,
        space_web_url: None,
        space_alias: None,
        status: Some("current".to_string()),
        version: 7,
        created_at: Some("2026-08-29T10:00:00Z".to_string()),
        updated_at: Some("2026-08-29T11:00:00Z".to_string()),
        created_by: None,
        updated_by: None,
        bodies,
    }
}

fn normalized_comment(id: &str, parent_comment_id: Option<&str>, body: &str) -> ConfluenceComment {
    ConfluenceComment {
        id: id.to_string(),
        kind: ConfluenceCommentKind::Footer,
        page_id: parent_comment_id.is_none().then(|| "123456".to_string()),
        blog_id: None,
        parent_comment_id: parent_comment_id.map(ToString::to_string),
        status: Some("current".to_string()),
        resolution_status: None,
        version: Some(1),
        author: Some(ConfluenceCommentAuthor {
            account_id: Some("author-1".to_string()),
            display_name: Some("Author One".to_string()),
        }),
        created_at: Some("2026-08-29T10:00:00Z".to_string()),
        updated_at: None,
        bodies: BTreeMap::from([("storage".to_string(), body.to_string())]),
    }
}

async fn invoke(
    base_url: &str,
    action: &str,
    request_id: &str,
    body: serde_json::Value,
) -> (reqwest::StatusCode, serde_json::Value) {
    let response = reqwest::Client::new()
        .post(format!("{base_url}/v1/invoke/confluence/{action}"))
        .header("X-Agent-Access-Request-Id", request_id)
        .json(&body)
        .send()
        .await
        .unwrap();
    let status = response.status();
    let body = response.json().await.unwrap();
    (status, body)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn page_output_formats_replace_sources_and_do_not_refetch() {
    const STORAGE: &str = "<p>storage source sentinel</p>";
    const ADF_TEXT: &str = "atlas source sentinel";
    let adf = serde_json::json!({
        "type":"doc","version":1,"content":[
            {"type":"paragraph","content":[{"type":"text","text":ADF_TEXT}]}
        ]
    });
    let backend = Arc::new(NormalizedReadBackend {
        page: normalized_page(BTreeMap::from([
            ("storage".into(), STORAGE.into()),
            ("atlas_doc_format".into(), adf.to_string()),
        ])),
        comments: BTreeMap::new(),
        calls: Mutex::new(Vec::new()),
    });
    let broker = start_broker(CONFLUENCE_ACTIONS, backend.clone()).await;
    let base_url = broker.public_url();
    let expected_calls = vec![
        "page_metadata",
        "space_location_metadata",
        "page",
        "page_metadata",
        "space_location_metadata",
    ];
    for (name, control, expected) in [
        (
            "default",
            serde_json::json!({}),
            serde_json::json!({"format":"markdown","value":ADF_TEXT}),
        ),
        (
            "markdown",
            serde_json::json!({"outputContentFormat":"markdown"}),
            serde_json::json!({"format":"markdown","value":ADF_TEXT}),
        ),
        (
            "text",
            serde_json::json!({"outputContentFormat":"text"}),
            serde_json::json!({"format":"text","value":ADF_TEXT}),
        ),
        (
            "adf",
            serde_json::json!({"outputContentFormat":"adf"}),
            serde_json::json!({"format":"adf","value":adf}),
        ),
        (
            "storage",
            serde_json::json!({"outputContentFormat":"storage"}),
            serde_json::json!({"format":"storage","value":STORAGE}),
        ),
        (
            "preferred",
            serde_json::json!({"preferredOutputContentFormat":"adf"}),
            serde_json::json!({"format":"adf","value":adf}),
        ),
    ] {
        let mut request = control;
        request["inputs"] = serde_json::json!({"pageId":"123456"});
        let (status, response) = invoke(
            &base_url,
            "page.view",
            &format!("confluence-{name}"),
            request,
        )
        .await;
        assert_eq!(status, reqwest::StatusCode::OK, "{response}");
        assert_eq!(response["result"]["body"], expected, "{name}");
        assert_eq!(response["result"]["title"], "Normalized read page");
        assert_eq!(response["result"]["version"], 7);
        assert!(response["result"].get("renderedBody").is_none());
        assert_eq!(backend.take_calls(), expected_calls, "{name}");
    }
    for exact in [None, Some("adf")] {
        let mut command = confluence_cli();
        command.args(["--url", &base_url, "confluence", "page", "view", "123456"]);
        if let Some(format) = exact {
            command.args(["--output-content-format", format]);
        }
        let output = command.output().unwrap();
        assert!(
            output.status.success(),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            response["result"]["body"]["format"],
            exact.unwrap_or("markdown")
        );
        assert_eq!(backend.take_calls(), expected_calls);
    }
    stop(broker).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_preferred_adf_fails_without_storage_fallback() {
    const STORAGE: &str = "<p>must not become a fallback</p>";
    let backend = Arc::new(NormalizedReadBackend {
        page: normalized_page(BTreeMap::from([
            ("storage".to_string(), STORAGE.to_string()),
            ("atlas_doc_format".to_string(), "{not-json".to_string()),
        ])),
        comments: BTreeMap::new(),
        calls: Mutex::new(Vec::new()),
    });
    let broker = start_broker(CONFLUENCE_ACTIONS, backend.clone()).await;
    let base_url = broker.public_url();

    let (status, body) = invoke(
        &base_url,
        "page.view",
        "confluence-malformed-adf",
        serde_json::json!({
            "inputs":{"pageId":"123456"},
            "outputContentFormat":"markdown"
        }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::BAD_GATEWAY, "{body}");
    assert_eq!(body["reasonCode"], "upstream_protocol_failed");
    assert!(!body.to_string().contains(STORAGE));
    assert_eq!(
        backend.take_calls(),
        vec![
            "page_metadata",
            "space_location_metadata",
            "page",
            "page_metadata",
            "space_location_metadata"
        ]
    );

    stop(broker).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn comment_owner_and_collection_paths_render_without_extra_provider_calls() {
    const ROOT_BODY: &str = "<p>root comment <strong>sentinel</strong></p>";
    const REPLY_BODY: &str = "<p>reply comment sentinel</p>";
    let backend = Arc::new(NormalizedReadBackend {
        page: normalized_page(BTreeMap::new()),
        comments: BTreeMap::from([
            (
                "5001".to_string(),
                normalized_comment("5001", None, ROOT_BODY),
            ),
            (
                "5002".to_string(),
                normalized_comment("5002", Some("5001"), REPLY_BODY),
            ),
        ]),
        calls: Mutex::new(Vec::new()),
    });
    let broker = start_broker(CONFLUENCE_ACTIONS, backend.clone()).await;
    let base_url = broker.public_url();

    let list_inputs = serde_json::json!({
        "pageId":"123456",
        "bodyFormat":"storage",
        "maxResults":2
    });
    let (native_status, native) = invoke(
        &base_url,
        "page.footer_comment.list",
        "confluence-native-comment-list",
        serde_json::json!({"inputs":list_inputs.clone(),"outputContentFormat":"storage"}),
    )
    .await;
    assert_eq!(native_status, reqwest::StatusCode::OK, "{native}");
    assert_eq!(native["result"]["comments"][0]["body"]["value"], ROOT_BODY);
    assert!(
        native["result"]["comments"][0]
            .get("renderedBody")
            .is_none()
    );
    let native_list_calls = backend.take_calls();

    let (embedded_status, embedded) = invoke(
        &base_url,
        "page.footer_comment.list",
        "confluence-embedded-comment-list",
        serde_json::json!({
            "inputs":list_inputs.clone(),
            "outputContentFormat":"markdown"
        }),
    )
    .await;
    assert_eq!(embedded_status, reqwest::StatusCode::OK, "{embedded}");
    assert_eq!(
        embedded["result"]["comments"][0]["body"],
        serde_json::json!({"format":"markdown", "value":"root comment **sentinel**"})
    );
    assert_eq!(backend.take_calls(), native_list_calls);

    let (default_status, default_output) = invoke(
        &base_url,
        "page.footer_comment.list",
        "confluence-default-comment-list",
        serde_json::json!({"inputs":list_inputs}),
    )
    .await;
    assert_eq!(default_status, reqwest::StatusCode::OK, "{default_output}");
    assert_eq!(
        default_output["result"]["comments"][0]["body"],
        serde_json::json!({"format":"markdown","value":"root comment **sentinel**"})
    );
    assert_eq!(backend.take_calls(), native_list_calls);

    let view_inputs = serde_json::json!({"commentId":"5001", "bodyFormat":"storage"});
    let (native_view_status, native_view) = invoke(
        &base_url,
        "page.footer_comment.view",
        "confluence-native-comment-view",
        serde_json::json!({"inputs":view_inputs.clone(),"outputContentFormat":"storage"}),
    )
    .await;
    assert_eq!(native_view_status, reqwest::StatusCode::OK, "{native_view}");
    let native_view_calls = backend.take_calls();

    let (view_status, view) = invoke(
        &base_url,
        "page.footer_comment.view",
        "confluence-embedded-comment-view",
        serde_json::json!({
            "inputs":view_inputs,
            "outputContentFormat":"text"
        }),
    )
    .await;
    assert_eq!(view_status, reqwest::StatusCode::OK, "{view}");
    assert_eq!(
        view["result"]["comment"]["body"],
        serde_json::json!({"format":"text", "value":"root comment sentinel"})
    );
    assert_eq!(backend.take_calls(), native_view_calls);

    let reply_inputs =
        serde_json::json!({"commentId":"5001", "bodyFormat":"storage", "maxResults":2});
    let (native_reply_status, native_replies) = invoke(
        &base_url,
        "page.footer_comment.reply.list",
        "confluence-native-reply-list",
        serde_json::json!({"inputs":reply_inputs.clone(),"outputContentFormat":"storage"}),
    )
    .await;
    assert_eq!(
        native_reply_status,
        reqwest::StatusCode::OK,
        "{native_replies}"
    );
    let native_reply_calls = backend.take_calls();

    let (reply_status, replies) = invoke(
        &base_url,
        "page.footer_comment.reply.list",
        "confluence-embedded-reply-list",
        serde_json::json!({
            "inputs":reply_inputs,
            "outputContentFormat":"markdown"
        }),
    )
    .await;
    assert_eq!(reply_status, reqwest::StatusCode::OK, "{replies}");
    assert_eq!(
        replies["result"]["comments"][0]["body"],
        serde_json::json!({"format":"markdown", "value":"reply comment sentinel"})
    );
    assert_eq!(backend.take_calls(), native_reply_calls);

    stop(broker).await;
}

//! Confluence continuation families: bindings, lifetimes, bounds, draft
//! handle ownership at scope resolution and after admission.
use super::*;
use agent_access_provider::test_support::{
    InvocationBuilder, ScopeRequestFixture, basic_credential, bearer_credential, test_signing_key,
};
use std::time::SystemTime;

fn config() -> ConfluenceProviderConfig {
    ConfluenceProviderConfig {
        content_access: Default::default(),
        content_search: Default::default(),
        listing: Default::default(),
        tenant_host: "example.atlassian.net".to_string(),
        cloud_id: Some("00000000-0000-0000-0000-000000000000".to_string()),
        egress_proxy: None,
        allowed_upstream_hosts: vec!["https://example.atlassian.net/wiki/rest/api/**".to_string()],
        attachments: Default::default(),
        content: ConfluenceContentConfig::default(),
        search: SearchLimitsConfig { max_results: 2 },
    }
}

fn signers(stable: Option<Arc<dyn StableSigningKey>>) -> ConfluenceContinuations {
    ConfluenceContinuations::new(&config(), &ProviderLimits::default(), stable)
}

fn credential() -> ExecutionCredential {
    basic_credential("agent@example.com", "token")
}

/// The static execution material [`invocation`] carries.
fn access() -> ExecutionAccess {
    ExecutionAccess::Static(credential())
}

/// A scoped API token for the same account: Basic, like [`access`], but on
/// the gateway route.
fn scoped_access() -> ExecutionAccess {
    ExecutionAccess::Static(
        agent_access_provider::test_support::credential_with_profile(
            credential(),
            "atlassian-scoped-api-token",
        ),
    )
}

fn identity(principal: &str) -> InvocationIdentity {
    InvocationIdentity::new(principal.to_string(), true)
}

fn invocation(action: &str) -> ProviderInvocation {
    InvocationBuilder::new("confluence", action)
        .identity(identity("agent-one"))
        .credential(credential())
        .build()
}

fn page() -> ConfluencePage {
    ConfluencePage {
        id: "123456".to_string(),
        title: "Runbook".to_string(),
        space: "ENG".to_string(),
        web_url: None,
        space_web_url: None,
        space_alias: None,
        status: Some("current".to_string()),
        version: 7,
        created_at: None,
        updated_at: None,
        created_by: None,
        updated_by: None,
        bodies: BTreeMap::new(),
    }
}

fn blog() -> ConfluenceBlog {
    ConfluenceBlog {
        id: "222222".to_string(),
        title: "Weekly".to_string(),
        space: "ENG".to_string(),
        space_id: "98765".to_string(),
        space_alias: None,
        web_url: None,
        space_web_url: None,
        status: Some("current".to_string()),
        version: 3,
        created_at: None,
        updated_at: None,
        created_by: None,
        updated_by: None,
        bodies: BTreeMap::new(),
    }
}

fn comment_list() -> ConfluenceCommentListBinding {
    ConfluenceCommentListBinding {
        kind: ConfluenceCommentKind::Footer,
        container_type: ConfluenceCommentContainerType::Page,
        container_id: "123456".to_string(),
        comment_id: None,
        space: "ENG".to_string(),
        body_format: Some("storage".to_string()),
        resolution_status: None,
        sort: None,
        max_results: 2,
    }
}

fn draft_handle(content_type: ConfluenceDraftContentType) -> ConfluenceDraftHandle {
    let id = match content_type {
        ConfluenceDraftContentType::Page => "123456",
        ConfluenceDraftContentType::Blog => "7777",
    };
    ConfluenceDraftHandle {
        content_type,
        content_id: id.to_string(),
        space: "ENG".to_string(),
        space_id: "98765".to_string(),
        origin: ConfluenceDraftOrigin::New,
        parent: (content_type == ConfluenceDraftContentType::Page).then(|| ConfluenceParent {
            kind: ConfluenceNodeKind::Page,
            id: "55555".into(),
        }),
        base_version: None,
    }
}

/// The four list families, sealed and opened through the provider's
/// methods for one fixed resource each.
#[derive(Debug, Clone, Copy)]
enum List {
    Attachment,
    BlogAttachment,
    Comment,
    DraftAttachment,
}

const LISTS: [List; 4] = [
    List::Attachment,
    List::BlogAttachment,
    List::Comment,
    List::DraftAttachment,
];

impl List {
    fn action(self) -> &'static str {
        match self {
            Self::Attachment => "attachment.list",
            Self::BlogAttachment => "blog.attachment.list",
            Self::Comment => "page.footer_comment.list",
            Self::DraftAttachment => "page.draft.attachment.list",
        }
    }

    fn position(self) -> &'static str {
        "cursor-2"
    }

    fn seal(
        self,
        continuations: &ConfluenceContinuations,
        request: &ProviderInvocation,
        access: &ExecutionAccess,
    ) -> Result<String, ProviderError> {
        let context = request.context();
        match self {
            Self::Attachment => continuations.seal_attachment_page(
                context,
                access,
                &page(),
                "98765",
                PAGE_SIZE,
                self.position(),
            ),
            Self::BlogAttachment => continuations.seal_blog_attachment_page(
                context,
                access,
                &blog(),
                PAGE_SIZE,
                self.position(),
            ),
            Self::Comment => {
                continuations.seal_comment_page(context, access, &comment_list(), self.position())
            }
            Self::DraftAttachment => continuations.seal_draft_attachment_page(
                context,
                access,
                &draft_handle(ConfluenceDraftContentType::Page),
                PAGE_SIZE,
                self.position(),
            ),
        }
    }

    fn open(
        self,
        continuations: &ConfluenceContinuations,
        request: &ProviderInvocation,
        access: &ExecutionAccess,
        token: &str,
    ) -> Result<String, ProviderError> {
        self.open_with_page_size(continuations, request, access, PAGE_SIZE, token)
    }

    /// Opens with another effective `maxResults`; comment lists take theirs
    /// from [`comment_list`].
    fn open_with_page_size(
        self,
        continuations: &ConfluenceContinuations,
        request: &ProviderInvocation,
        access: &ExecutionAccess,
        max_results: u32,
        token: &str,
    ) -> Result<String, ProviderError> {
        let context = request.context();
        match self {
            Self::Attachment => continuations.open_attachment_page(
                context,
                access,
                &page(),
                "98765",
                max_results,
                token,
            ),
            Self::BlogAttachment => continuations.open_blog_attachment_page(
                context,
                access,
                &blog(),
                max_results,
                token,
            ),
            Self::Comment => {
                let mut list = comment_list();
                list.max_results = max_results;
                continuations.open_comment_page(context, access, &list, token)
            }
            Self::DraftAttachment => continuations.open_draft_attachment_page(
                context,
                access,
                &draft_handle(ConfluenceDraftContentType::Page),
                max_results,
                token,
            ),
        }
    }
}

/// The effective `maxResults` the list tests seal under; [`comment_list`]
/// uses the same.
const PAGE_SIZE: u32 = 2;

fn assert_list_rejection(result: Result<String, ProviderError>, list: List) {
    let error = result.unwrap_err();
    assert_eq!(error.reason_code(), ReasonCode::InputInvalid, "{list:?}");
    assert_eq!(error.decision(), Decision::Deny, "{list:?}");
}

#[test]
fn list_tokens_round_trip_and_reject_changed_context_tenant_caller_and_route() {
    let continuations = signers(None);
    let access = access();
    for list in LISTS {
        let request = invocation(list.action());
        let token = list.seal(&continuations, &request, &access).unwrap();
        assert!(!token.contains(list.position()), "{list:?}");
        assert_eq!(
            list.open(&continuations, &request, &access, &token)
                .unwrap(),
            list.position(),
            "{list:?}"
        );

        let mut changed_requests = vec![
            InvocationBuilder::from(request.clone())
                .execution_context("external")
                .build(),
            InvocationBuilder::from(request.clone())
                .credential_mode(CredentialMode::PerUser)
                .build(),
            InvocationBuilder::from(request.clone())
                .action("page.inline_comment.list")
                .build(),
        ];
        if !matches!(list, List::DraftAttachment) {
            // Service-mode draft attachment listings are shared like their
            // handle; every other list belongs to its caller.
            changed_requests.push(
                InvocationBuilder::from(request.clone())
                    .identity(identity("agent-two"))
                    .build(),
            );
            changed_requests.push(
                InvocationBuilder::from(request.clone())
                    .identity(InvocationIdentity::new("agent-one".to_string(), false))
                    .build(),
            );
        }
        for changed in changed_requests {
            assert_list_rejection(list.open(&continuations, &changed, &access, &token), list);
        }
        // The token type selects the tenant or gateway route: a bearer or
        // scoped API token never opens a classic token's continuation.
        for other in [
            ExecutionAccess::Static(bearer_credential("token")),
            scoped_access(),
        ] {
            assert_list_rejection(list.open(&continuations, &request, &other, &token), list);
        }
        // Another tenant or gateway cloud ID.
        let mut tenants = Vec::new();
        let mut other = config();
        other.tenant_host = "other.atlassian.net".to_string();
        tenants.push(other);
        let mut other = config();
        other.cloud_id = Some("11111111-1111-1111-1111-111111111111".to_string());
        tenants.push(other);
        for tenant in tenants {
            let other = ConfluenceContinuations {
                route: tenant.site().route_fingerprint(),
                ..continuations.clone()
            };
            assert_list_rejection(list.open(&other, &request, &access, &token), list);
        }
        // The allowlist no longer selects a route.
        let mut gateway_allowed = config();
        gateway_allowed
            .allowed_upstream_hosts
            .push("https://api.atlassian.com/ex/confluence/**".to_string());
        let reconfigured = ConfluenceContinuations {
            route: gateway_allowed.site().route_fingerprint(),
            ..continuations.clone()
        };
        assert_eq!(
            list.open(&reconfigured, &request, &access, &token).unwrap(),
            list.position(),
            "{list:?}"
        );
        // No list family opens another's tokens.
        for other_list in LISTS {
            if !matches!(
                (list, other_list),
                (List::Attachment, List::Attachment)
                    | (List::BlogAttachment, List::BlogAttachment)
                    | (List::Comment, List::Comment)
                    | (List::DraftAttachment, List::DraftAttachment)
            ) {
                assert_list_rejection(
                    other_list.open(&continuations, &request, &access, &token),
                    other_list,
                );
            }
        }
    }
}

#[test]
fn draft_attachment_listings_are_shared_in_service_mode_and_owned_per_user() {
    let continuations = signers(Some(test_signing_key(5)));
    let access = access();
    let list = List::DraftAttachment;
    let request = invocation(list.action());
    let token = list.seal(&continuations, &request, &access).unwrap();
    let other_service = InvocationBuilder::from(request.clone())
        .identity(identity("agent-two"))
        .build();
    assert_eq!(
        list.open(&continuations, &other_service, &access, &token)
            .unwrap(),
        list.position()
    );
    let per_user = InvocationBuilder::from(request.clone())
        .credential_mode(CredentialMode::PerUser)
        .build();
    let owned = list.seal(&continuations, &per_user, &access).unwrap();
    assert_eq!(
        list.open(&continuations, &per_user, &access, &owned)
            .unwrap(),
        list.position()
    );
    for other in [
        InvocationBuilder::from(per_user.clone())
            .identity(identity("agent-two"))
            .build(),
        request,
    ] {
        assert_list_rejection(list.open(&continuations, &other, &access, &owned), list);
    }
}

#[test]
fn list_tokens_bind_the_effective_page_size() {
    let continuations = signers(None);
    let access = access();
    for list in LISTS {
        let request = invocation(list.action());
        let token = list.seal(&continuations, &request, &access).unwrap();
        assert_eq!(
            list.open_with_page_size(&continuations, &request, &access, PAGE_SIZE, &token)
                .unwrap(),
            list.position()
        );
        for other in [1, 3] {
            assert_list_rejection(
                list.open_with_page_size(&continuations, &request, &access, other, &token),
                list,
            );
        }
    }
}

#[test]
fn list_tokens_reject_obsolete_versions_and_formats() {
    let key = test_signing_key(5);
    let continuations = signers(Some(key.clone()));
    let mut previous = signers(Some(key));
    let obsolete = |name, version| {
        within_response_limit(
            ContinuationFamily::new(
                "confluence",
                name,
                version,
                ContinuationLifetime::StableWhenConfigured,
                0,
            )
            .expires_after(PAGE_TOKEN_TTL)
            .clock_skew(PAGE_TOKEN_CLOCK_SKEW),
            &ProviderLimits::default(),
        )
    };
    // A process restart with the same signing key must still invalidate
    // attachment query positions from all three old token families.
    previous.attachment_pages = obsolete("attachment-list-page", 3);
    previous.blog_attachment_pages = obsolete("blog-attachment-list-page", 3);
    previous.draft_attachment_pages =
        obsolete("draft-attachment-list-page", 5).owner(ContinuationOwner::PerUserCaller);
    for list in [
        List::Attachment,
        List::BlogAttachment,
        List::DraftAttachment,
    ] {
        let request = invocation(list.action());
        let context = request.context();
        let binding = match list {
            List::Attachment => previous
                .route_binding(&previous.attachment_pages, context, &access())
                .unwrap()
                .text("pageId", "123456")
                .text("space", "ENG")
                .number("maxResults", u64::from(PAGE_SIZE)),
            List::BlogAttachment => previous
                .blog_attachment_binding(context, &access(), &blog(), PAGE_SIZE)
                .unwrap(),
            List::DraftAttachment => previous
                .draft_attachment_binding(
                    context,
                    &access(),
                    &draft_handle(ConfluenceDraftContentType::Page),
                    PAGE_SIZE,
                )
                .unwrap(),
            List::Comment => unreachable!(),
        };
        for position in ["start=1", "cursor=next"] {
            let token = previous
                .signer
                .seal_relayed(&binding, None, position)
                .unwrap();
            assert_list_rejection(list.open(&continuations, &request, &access(), &token), list);
        }
    }
    let request = invocation("attachment.list");
    let list = List::Attachment;
    // The previous `base64url(json).hmac` format never decodes.
    let previous = format!(
        "{}.{}",
        "eyJ2IjoxLCJzZXJ2aWNlIjoiY29uZmx1ZW5jZSJ9", "c2lnbmF0dXJl"
    );
    assert_list_rejection(
        list.open(&continuations, &request, &access(), &previous),
        list,
    );
}

#[test]
fn list_tokens_expire_after_fifteen_minutes_with_a_minute_of_skew() {
    let continuations = signers(Some(test_signing_key(5)));
    let request = invocation("attachment.list");
    let list = List::Attachment;
    let binding = continuations
        .attachment_binding(request.context(), &access(), &page(), "98765", PAGE_SIZE)
        .unwrap();
    let now = SystemTime::now();
    let seal_at = |at: SystemTime| {
        continuations
            .signer
            .seal_relayed_at(&binding, None, "opaque-cursor", at)
            .unwrap()
    };
    let open = |token: &str| list.open(&continuations, &request, &access(), token);
    assert_eq!(
        open(&seal_at(now - Duration::from_secs(14 * 60))).unwrap(),
        "opaque-cursor"
    );
    let error = open(&seal_at(now - Duration::from_secs(15 * 60 + 1))).unwrap_err();
    assert_eq!(error.reason_code(), ReasonCode::InputInvalid);
    assert_eq!(
        error.message,
        "Confluence attachment pagination token is expired"
    );
    // A token from an instance whose clock runs up to a minute ahead.
    assert_eq!(
        open(&seal_at(now + Duration::from_secs(50))).unwrap(),
        "opaque-cursor"
    );
    assert_list_rejection(open(&seal_at(now + Duration::from_secs(120))), list);
}

#[test]
fn list_tokens_follow_the_stable_key() {
    let key = test_signing_key(5);
    let first = signers(Some(key.clone()));
    let second = signers(Some(key));
    let access = access();
    for list in LISTS {
        let request = invocation(list.action());
        let token = list.seal(&first, &request, &access).unwrap();
        assert_eq!(
            list.open(&second, &request, &access, &token).unwrap(),
            list.position(),
            "{list:?}"
        );
        let local = signers(None);
        let token = list.seal(&local, &request, &access).unwrap();
        assert_list_rejection(list.open(&signers(None), &request, &access, &token), list);
    }
}

#[test]
fn relayed_cursors_are_bounded_by_the_response_limit_and_never_truncated() {
    // The default response limit admits cursors far beyond any former cap.
    let generous = signers(None);
    let access = access();
    let request = invocation("attachment.list");
    let long = "c".repeat(100 * 1024);
    let token = generous
        .seal_attachment_page(
            request.context(),
            &access,
            &page(),
            "98765",
            PAGE_SIZE,
            &long,
        )
        .unwrap();
    assert_eq!(
        generous
            .open_attachment_page(
                request.context(),
                &access,
                &page(),
                "98765",
                PAGE_SIZE,
                &token
            )
            .unwrap(),
        long
    );

    let limits = ProviderLimits::default().with_max_upstream_response_bytes(512);
    let bounded = ConfluenceContinuations::new(&config(), &limits, None);
    assert!(bounded.attachment_pages.max_token_bytes() <= 512);
    let fits = "c".repeat(bounded.attachment_pages.max_payload_bytes());
    let token = bounded
        .seal_attachment_page(
            request.context(),
            &access,
            &page(),
            "98765",
            PAGE_SIZE,
            &fits,
        )
        .unwrap();
    assert_eq!(token.len(), bounded.attachment_pages.max_token_bytes());
    let error = bounded
        .seal_attachment_page(
            request.context(),
            &access,
            &page(),
            "98765",
            PAGE_SIZE,
            &format!("{fits}c"),
        )
        .unwrap_err();
    assert_eq!(error.reason_code(), ReasonCode::UpstreamProtocolFailed);
    assert_eq!(error.decision(), Decision::Error);
    assert!(!error.message.contains("ccc"), "{}", error.message);
    let error = bounded
        .open_attachment_page(
            request.context(),
            &access,
            &page(),
            "98765",
            PAGE_SIZE,
            &format!("{token}A"),
        )
        .unwrap_err();
    assert_eq!(error.reason_code(), ReasonCode::InputInvalid);
}

fn scope_fixture(
    action: &str,
    principal: &str,
    context: &str,
    inputs: Value,
) -> ScopeRequestFixture {
    ScopeRequestFixture::new("confluence", action, inputs)
        .execution_context(context)
        .identity(identity(principal))
}

fn assert_invalid_handle<T: std::fmt::Debug>(result: Result<T, ProviderError>) {
    let error = result.unwrap_err();
    assert_eq!(error.reason_code(), ReasonCode::InvalidDraftHandle);
    assert_eq!(error.decision(), Decision::Deny);
}

#[test]
fn draft_handles_resolve_scope_only_for_possible_owners() {
    let continuations = signers(Some(test_signing_key(7)));
    let handle = draft_handle(ConfluenceDraftContentType::Page);
    let service = invocation("page.draft.create");
    let per_user = InvocationBuilder::from(service.clone())
        .credential_mode(CredentialMode::PerUser)
        .build();
    let service_token = continuations
        .seal_draft_handle(service.context(), service.execution(), &handle)
        .unwrap();
    let per_user_token = continuations
        .seal_draft_handle(per_user.context(), per_user.execution(), &handle)
        .unwrap();
    let open = |continuations: &ConfluenceContinuations,
                principal: &str,
                context: &str,
                content_id: &str,
                token: &str| {
        let fixture = scope_fixture("page.draft.view", principal, context, json!({}));
        continuations.open_draft_handle_for_local_scope(
            &fixture.local_request(),
            ConfluenceDraftContentType::Page,
            content_id,
            token,
        )
    };
    // Service-mode handles resolve for any principal; per-user handles only
    // for their owner.
    for principal in ["agent-one", "agent-two"] {
        assert_eq!(
            open(
                &continuations,
                principal,
                "internal",
                "123456",
                &service_token
            )
            .unwrap(),
            handle
        );
    }
    assert_eq!(
        open(
            &continuations,
            "agent-one",
            "internal",
            "123456",
            &per_user_token
        )
        .unwrap(),
        handle
    );
    assert_invalid_handle(open(
        &continuations,
        "agent-two",
        "internal",
        "123456",
        &per_user_token,
    ));
    // Another execution context, content or tenant.
    assert_invalid_handle(open(
        &continuations,
        "agent-one",
        "external",
        "123456",
        &service_token,
    ));
    assert_invalid_handle(open(
        &continuations,
        "agent-one",
        "internal",
        "654321",
        &service_token,
    ));
    let mut other_tenant = config();
    other_tenant.tenant_host = "other.atlassian.net".to_string();
    let other_tenant = ConfluenceContinuations::new(
        &other_tenant,
        &ProviderLimits::default(),
        Some(test_signing_key(7)),
    );
    assert_invalid_handle(open(
        &other_tenant,
        "agent-one",
        "internal",
        "123456",
        &service_token,
    ));
    // A gateway route change keeps the tenant, so durable handles survive it.
    let mut gateway = config();
    gateway
        .allowed_upstream_hosts
        .push("https://api.atlassian.com/ex/confluence/**".to_string());
    let gateway = ConfluenceContinuations::new(
        &gateway,
        &ProviderLimits::default(),
        Some(test_signing_key(7)),
    );
    assert_eq!(
        open(&gateway, "agent-one", "internal", "123456", &service_token).unwrap(),
        handle
    );
    // Without the durable key, scope resolution fails explicitly.
    let error = open(
        &signers(None),
        "agent-one",
        "internal",
        "123456",
        &service_token,
    )
    .unwrap_err();
    assert_eq!(error.reason_code(), ReasonCode::UpstreamProtocolFailed);
    assert_eq!(error.decision(), Decision::Error);
    assert_eq!(
        error.message,
        "Confluence draft actions require broker_tokens.hash_key_ref"
    );
}

#[test]
fn draft_handles_bind_content_type_and_validate_their_facts() {
    let continuations = signers(Some(test_signing_key(7)));
    let request = invocation("blog.draft.create");
    let blog = draft_handle(ConfluenceDraftContentType::Blog);
    let token = continuations
        .seal_draft_handle(request.context(), request.execution(), &blog)
        .unwrap();
    assert_eq!(
        continuations
            .open_draft_handle(
                request.context(),
                request.execution(),
                ConfluenceDraftContentType::Blog,
                "7777",
                &token
            )
            .unwrap(),
        blog
    );
    assert_invalid_handle(continuations.open_draft_handle(
        request.context(),
        request.execution(),
        ConfluenceDraftContentType::Page,
        "7777",
        &token,
    ));
    // Facts that a broker never mints are rejected even when authentic.
    let mut staged_without_version = draft_handle(ConfluenceDraftContentType::Page);
    staged_without_version.origin = ConfluenceDraftOrigin::Staged;
    let mut blog_with_parent = blog.clone();
    blog_with_parent.parent = Some(ConfluenceParent {
        kind: ConfluenceNodeKind::Page,
        id: "55555".into(),
    });
    let mut new_with_version = draft_handle(ConfluenceDraftContentType::Page);
    new_with_version.base_version = Some(3);
    for invalid in [staged_without_version, blog_with_parent, new_with_version] {
        assert_invalid_handle(continuations.seal_draft_handle(
            request.context(),
            request.execution(),
            &invalid,
        ));
    }
    let mut staged = draft_handle(ConfluenceDraftContentType::Page);
    staged.origin = ConfluenceDraftOrigin::Staged;
    staged.base_version = Some(4);
    let token = continuations
        .seal_draft_handle(request.context(), request.execution(), &staged)
        .unwrap();
    assert_eq!(
        continuations
            .open_draft_handle(
                request.context(),
                request.execution(),
                ConfluenceDraftContentType::Page,
                "123456",
                &token
            )
            .unwrap(),
        staged
    );
}

#[tokio::test]
async fn provider_resolves_draft_scopes_from_handles_for_possible_owners() {
    let provider = ConfluenceProvider::with_backend_and_signing_key(
        config(),
        ProviderLimits::default(),
        Arc::new(LocalScopeBackend),
        test_signing_key(7),
    );
    let handle = draft_handle(ConfluenceDraftContentType::Page);
    let per_user = InvocationBuilder::from(invocation("page.draft.create"))
        .credential_mode(CredentialMode::PerUser)
        .build();
    let token = provider
        .continuations
        .seal_draft_handle(per_user.context(), per_user.execution(), &handle)
        .unwrap();
    let inputs = json!({ "pageId": "123456", "draftHandle": token, "bodyFormat": "storage" });
    let owner = scope_fixture("page.draft.view", "agent-one", "internal", inputs.clone());
    let state = provider
        .validate_scope_locator(owner.local_request())
        .unwrap();
    assert_eq!(
        ProviderState::require::<ConfluenceDraftHandle>(state.as_ref())
            .unwrap()
            .space,
        "ENG"
    );
    let other = scope_fixture("page.draft.view", "agent-two", "internal", inputs);
    assert_invalid_handle(provider.validate_scope_locator(other.local_request()));
}

/// A local draft-handle check must not request upstream search data.
struct LocalScopeBackend;

#[async_trait]
impl ConfluenceBackend for LocalScopeBackend {
    async fn space_list(
        &self,
        _request: crate::ConfluenceSpaceListRequest,
        _credential: &crate::AtlassianCredential,
    ) -> Result<
        crate::ConfluenceBackendResponse<crate::ConfluenceSpaceListPage>,
        crate::ConfluenceBackendError,
    > {
        panic!("space listing not exercised by this fixture")
    }

    async fn page_metadata(
        &self,
        _page_id: &str,
        _space: Option<&ConfluenceSpace>,
        _credential: &AtlassianCredential,
    ) -> Result<ConfluenceBackendResponse<ConfluencePage>, ConfluenceBackendError> {
        Err(ConfluenceBackendError::NotFound)
    }

    async fn page(
        &self,
        _page_id: &str,
        _body_format: Option<&str>,
        _space: &ConfluenceSpace,
        _credential: &AtlassianCredential,
    ) -> Result<ConfluenceBackendResponse<ConfluencePage>, ConfluenceBackendError> {
        Err(ConfluenceBackendError::NotFound)
    }

    async fn search(
        &self,
        _request: ConfluenceSearchRequest,
        _credential: &AtlassianCredential,
    ) -> Result<ConfluenceBackendResponse<ConfluenceSearchPage>, ConfluenceBackendError> {
        panic!("local draft-handle validation must not search upstream")
    }

    async fn create_page(
        &self,
        _request: ConfluencePageCreateRequest,
        _credential: &AtlassianCredential,
    ) -> Result<ConfluenceBackendResponse<ConfluencePage>, ConfluenceBackendError> {
        Err(ConfluenceBackendError::NotFound)
    }

    async fn update_page(
        &self,
        _request: ConfluencePageUpdateRequest,
        _credential: &AtlassianCredential,
    ) -> Result<ConfluenceBackendResponse<ConfluencePage>, ConfluenceBackendError> {
        Err(ConfluenceBackendError::NotFound)
    }

    async fn add_attachment(
        &self,
        _page_id: &str,
        _attachment: ConfluenceAttachmentUpload,
        _credential: &AtlassianCredential,
    ) -> Result<ConfluenceBackendResponse<ConfluenceAttachment>, ConfluenceBackendError> {
        Err(ConfluenceBackendError::NotFound)
    }

    async fn page_attachments(
        &self,
        _page_id: &str,
        _credential: &AtlassianCredential,
    ) -> Result<ConfluenceBackendResponse<Vec<ConfluenceAttachment>>, ConfluenceBackendError> {
        Err(ConfluenceBackendError::NotFound)
    }

    async fn attachment_content(
        &self,
        _page_id: &str,
        _attachment_id: &str,
        _credential: &AtlassianCredential,
    ) -> Result<ConfluenceBackendResponse<ConfluenceAttachmentContent>, ConfluenceBackendError>
    {
        Err(ConfluenceBackendError::NotFound)
    }
}

const CONTINUATION_ERRORS: [ContinuationError; 8] = [
    ContinuationError::Invalid,
    ContinuationError::UnsupportedVersion,
    ContinuationError::Expired,
    ContinuationError::UpstreamQueryChanged,
    ContinuationError::TokenTooLarge { limit: 1 },
    ContinuationError::PayloadTooLarge { limit: 1 },
    ContinuationError::SigningUnavailable,
    ContinuationError::DurableKeyUnavailable,
];

fn hook(action: &str, phase: HookPhase) -> agent_access_provider::host::HookContext {
    agent_access_provider::host::hook_context(
        "confluence",
        action,
        phase,
        crate::CONFLUENCE_BACKEND.domain_reasons(),
    )
}

/// Every continuation failure stays within the provider-reportable subset of
/// the hooks that report it: draft handles open during scope resolution and
/// at invocation, and list tokens at invocation.
#[test]
fn continuation_failures_pass_the_hook_contracts() {
    for phase in [HookPhase::ScopeResolution, HookPhase::Invocation] {
        let hook = hook("page.draft.publish", phase);
        for error in CONTINUATION_ERRORS {
            let failure = draft_handle_failure(error);
            assert_eq!(
                hook.check_failure(&failure),
                Ok(()),
                "{phase:?} {error:?}: {failure:?}"
            );
        }
        assert_eq!(hook.check_failure(&invalid_draft_handle_error()), Ok(()));
    }
    for (action, pages) in [
        ("page.attachment.list", ListPages::Attachment),
        ("blog.attachment.list", ListPages::BlogAttachment),
        ("page.footer_comment.list", ListPages::Comment),
        ("page.draft.attachment.list", ListPages::DraftAttachment),
    ] {
        let hook = hook(action, HookPhase::Invocation);
        for error in CONTINUATION_ERRORS {
            let failure = list_token_failure(pages, error);
            assert_eq!(
                hook.check_failure(&failure),
                Ok(()),
                "{action} {error:?}: {failure:?}"
            );
        }
    }
    assert_eq!(
        hook("page.attachment.list", HookPhase::Invocation)
            .check_failure(&pagination_signing_unavailable()),
        Ok(())
    );
}

/// The configured gateway site of [`config`].
const CLOUD_ID: &str = "00000000-0000-0000-0000-000000000000";

/// A lease on the OAuth connection `binding` (the connection and its
/// generation) holding access `version` for [`CLOUD_ID`].
struct Lease {
    binding: &'static str,
    version: &'static str,
}

#[async_trait]
impl DelegatedLease for Lease {
    fn access(&self) -> DelegatedAccess {
        DelegatedAccess::new(
            format!("token-{}", self.version),
            CLOUD_ID,
            "api.atlassian.com",
            self.version,
            i64::MAX,
        )
    }
    fn binding_identity(&self) -> DelegatedBindingId {
        agent_access_provider::test_support::delegated_binding_id(self.binding)
    }
    async fn revalidate(&self) -> Result<(), ProviderError> {
        Ok(())
    }
    async fn mark_rejected(&self, _: &str) -> Result<(), ProviderError> {
        Ok(())
    }
    async fn recover_after_unauthorized(&self) -> Result<DelegatedAccess, ProviderError> {
        Err(ProviderError::deny(
            ReasonCode::CredentialInvalid,
            "not recoverable",
        ))
    }
}

fn delegated(binding: &'static str, version: &'static str) -> ExecutionAccess {
    ExecutionAccess::Delegated(agent_access_provider::host::delegated_credential(Arc::new(
        Lease { binding, version },
    )))
}

fn bearer() -> ExecutionAccess {
    ExecutionAccess::Static(bearer_credential("token"))
}

/// `action` in per-user mode for `principal`, executing with `access`.
fn per_user(action: &str, principal: &str, access: ExecutionAccess) -> ProviderInvocation {
    InvocationBuilder::from(invocation(action))
        .credential_mode(CredentialMode::PerUser)
        .identity(identity(principal))
        .execution(access)
        .build()
}

/// The provider for [`config`] on another gateway site, signing with `key`.
fn other_site(key: Arc<dyn StableSigningKey>) -> ConfluenceContinuations {
    let mut other = config();
    other.cloud_id = Some("11111111-1111-1111-1111-111111111111".to_string());
    ConfluenceContinuations::new(&other, &ProviderLimits::default(), Some(key))
}

/// List continuations bind the credential method and, for
/// OAuth, the connection binding: cross-account, reconnected, other-principal,
/// other-method and other-site replays are rejected, while a routine refresh
/// keeps them, and list tokens survive a restart with the stable key.
/// Confluence does not yet execute with delegated access, so the bindings are
/// checked directly.
#[test]
fn list_tokens_bind_the_credential_method_and_oauth_connection() {
    let key = test_signing_key(5);
    let continuations = signers(Some(key.clone()));
    let restarted = signers(Some(key.clone()));
    let other_site = other_site(key);
    for list in LISTS {
        let action = list.action();
        let issued = per_user(action, "agent-one", delegated("agent-one-oauth-1", "v1"));
        let token = list
            .seal(&continuations, &issued, issued.execution())
            .unwrap();
        let refreshed = delegated("agent-one-oauth-1", "v2");
        for signer in [&continuations, &restarted] {
            assert_eq!(
                list.open(signer, &issued, &refreshed, &token).unwrap(),
                list.position(),
                "{list:?}"
            );
        }
        for (signer, request, access) in [
            // Disconnect and reconnect (a new generation), or another
            // upstream account.
            (
                &continuations,
                issued.clone(),
                delegated("agent-one-oauth-2", "v1"),
            ),
            (
                &continuations,
                issued.clone(),
                delegated("mallory-oauth-1", "v1"),
            ),
            // Another principal, with its own connection or replaying this one.
            (
                &continuations,
                per_user(action, "agent-two", delegated("agent-two-oauth-1", "v1")),
                delegated("agent-two-oauth-1", "v1"),
            ),
            (
                &continuations,
                per_user(action, "agent-two", delegated("agent-one-oauth-1", "v1")),
                delegated("agent-one-oauth-1", "v1"),
            ),
            // A switch to a stored token of either kind.
            (&continuations, issued.clone(), access()),
            (&continuations, issued.clone(), bearer()),
            // Another gateway site.
            (&other_site, issued.clone(), refreshed.clone()),
        ] {
            assert_list_rejection(list.open(signer, &request, &access, &token), list);
        }
        // A stored token's continuation does not open under OAuth either.
        let stored = per_user(action, "agent-one", bearer());
        let token = list.seal(&continuations, &stored, &bearer()).unwrap();
        assert_list_rejection(list.open(&continuations, &stored, &refreshed, &token), list);
    }
}

/// A draft handle commits to the execution material it was minted with.
/// Scope resolution reads its space for a possible owner before that
/// material is selected; after admission the handle opens only under the
/// same method, OAuth connection and gateway site, across refreshes and
/// restarts.
#[test]
fn draft_handles_commit_to_the_execution_material_they_were_minted_with() {
    let key = test_signing_key(7);
    let continuations = signers(Some(key.clone()));
    let restarted = signers(Some(key.clone()));
    let other_site = other_site(key);
    let handle = draft_handle(ConfluenceDraftContentType::Page);
    let open = |signer: &ConfluenceContinuations,
                request: &ProviderInvocation,
                access: &ExecutionAccess,
                token: &str| {
        signer.open_draft_handle(
            request.context(),
            access,
            ConfluenceDraftContentType::Page,
            "123456",
            token,
        )
    };

    let minted = per_user(
        "page.draft.create",
        "agent-one",
        delegated("agent-one-oauth-1", "v1"),
    );
    let token = continuations
        .seal_draft_handle(minted.context(), minted.execution(), &handle)
        .unwrap();
    assert!(token.starts_with("aab_confluence_draft_v5_"));
    let owner = scope_fixture("page.draft.view", "agent-one", "internal", json!({}));
    assert_eq!(
        continuations
            .open_draft_handle_for_local_scope(
                &owner.local_request(),
                ConfluenceDraftContentType::Page,
                "123456",
                &token
            )
            .unwrap(),
        handle
    );
    let viewing = per_user(
        "page.draft.view",
        "agent-one",
        delegated("agent-one-oauth-1", "v2"),
    );
    for signer in [&continuations, &restarted] {
        assert_eq!(
            open(signer, &viewing, viewing.execution(), &token).unwrap(),
            handle
        );
    }
    let other_principal = per_user(
        "page.draft.view",
        "agent-two",
        delegated("agent-one-oauth-1", "v1"),
    );
    for (signer, request, access) in [
        (
            &continuations,
            &viewing,
            delegated("agent-one-oauth-2", "v1"),
        ),
        (&continuations, &viewing, delegated("mallory-oauth-1", "v1")),
        (
            &continuations,
            &other_principal,
            delegated("agent-one-oauth-1", "v1"),
        ),
        (&continuations, &viewing, access()),
        (&continuations, &viewing, bearer()),
        (&other_site, &viewing, delegated("agent-one-oauth-1", "v1")),
    ] {
        assert_invalid_handle(open(signer, request, &access, &token));
    }

    // A handle minted with a stored token keeps working after the token's
    // value is replaced (the principal owns the token), and survives a site
    // configuration change on the tenant route; another kind or OAuth
    // rejects it.
    let service = invocation("page.draft.create");
    let token = continuations
        .seal_draft_handle(service.context(), service.execution(), &handle)
        .unwrap();
    let rotated = ExecutionAccess::Static(basic_credential("agent@example.com", "rotated"));
    for signer in [&continuations, &restarted] {
        assert_eq!(open(signer, &service, &rotated, &token).unwrap(), handle);
    }
    assert_invalid_handle(open(&other_site, &service, &rotated, &token));
    for access in [bearer(), delegated("agent-one-oauth-1", "v1")] {
        assert_invalid_handle(open(&continuations, &service, &access, &token));
    }
    // A bearer token reaches the tenant through the gateway, so its handle
    // belongs to the configured gateway site.
    let token = continuations
        .seal_draft_handle(service.context(), &bearer(), &handle)
        .unwrap();
    assert_eq!(
        open(&restarted, &service, &bearer(), &token).unwrap(),
        handle
    );
    assert_invalid_handle(open(&other_site, &service, &bearer(), &token));
    assert_invalid_handle(open(&continuations, &service, &access(), &token));

    // Execution material Confluence does not accept fails closed.
    let error = open(&continuations, &service, &ExecutionAccess::None, &token).unwrap_err();
    assert_eq!(error.reason_code(), ReasonCode::CredentialNotProvisioned);
}

/// Draft handles for page `123456` ([`draft_handle`]) owned per user by
/// `agent-one` and sealed with [`test_signing_key`]`(7)`, frozen from the
/// earlier releases for the cloud ID [`CLOUD_ID`], configured in canonical
/// form or braced. A classic token's handle binds no cloud ID, so every
/// release and spelling minted the same one; `a5381e4` bound a gateway
/// handle's cloud ID canonically, which 0.2.0 matched only for a canonical
/// configuration.
mod frozen_draft_handles {
    /// Classic (Basic, site route), minted by 0.2.0 and `a5381e4` under
    /// either spelling.
    pub(super) const CLASSIC: &str = "aab_confluence_draft_v4_BG5rUFXL6LMN0EypUysJ1GuBxvYTM6BuEYmdZVLOF1_d-wcP3Xx1qWUYSArEsnEpn4Vl8ARiAmJppyH99jBlsWp7InNwYWNlIjoiRU5HIiwic3BhY2VJZCI6Ijk4NzY1Iiwib3JpZ2luIjoibmV3IiwicGFyZW50UGFnZUlkIjoiNTU1NTUifcUBql63_oF9DQr6oXQUtoIAqzIgftbE_iKXVg3ZqWkj";
    /// A bearer token on the gateway, minted by `a5381e4` under either
    /// spelling and by 0.2.0 under the canonical one.
    pub(super) const BEARER: &str = "aab_confluence_draft_v4_BG5rUFXL6LMN0EypUysJ1GuBxvYTM6BuEYmdZVLOF1_d98NDKbKNUN3zremS1WHpddQ7D8C7sN3ckEfnoVmuCqR7InNwYWNlIjoiRU5HIiwic3BhY2VJZCI6Ijk4NzY1Iiwib3JpZ2luIjoibmV3IiwicGFyZW50UGFnZUlkIjoiNTU1NTUifUkA6vUkBBB2QrwpNT3TFSj8MiIFFk81TopTgM1EmTac";
    /// OAuth on the gateway (connection `agent-one-oauth-1`), minted by
    /// `a5381e4` under either spelling and by 0.2.0 under the canonical
    /// one.
    pub(super) const OAUTH: &str = "aab_confluence_draft_v4_BG5rUFXL6LMN0EypUysJ1GuBxvYTM6BuEYmdZVLOF1_d6MWGkwd-Ya8EaUBfqsmsyqySLkX4Z7SPGLSgPez4bat7InNwYWNlIjoiRU5HIiwic3BhY2VJZCI6Ijk4NzY1Iiwib3JpZ2luIjoibmV3IiwicGFyZW50UGFnZUlkIjoiNTU1NTUifXmC8rMjhUeVOTFWBGoUjUY3mWjBF-FG5XBd1QXC6HvL";
    /// A bearer token on the gateway, minted by 0.2.0 under the braced
    /// spelling, which it bound as written.
    pub(super) const BEARER_0_2_0_BRACED: &str = "aab_confluence_draft_v4_BG5rUFXL6LMN0EypUysJ1GuBxvYTM6BuEYmdZVLOF1_dOdvin-f6sVCbvucb-97ir8IBMzmV2DbJTktoB0PLuON7InNwYWNlIjoiRU5HIiwic3BhY2VJZCI6Ijk4NzY1Iiwib3JpZ2luIjoibmV3IiwicGFyZW50UGFnZUlkIjoiNTU1NTUifVH0-PznM714ZzT_3fURB0lWO-ImVcju0nwXOS7RK0BB";
    /// OAuth on the gateway, minted by 0.2.0 under the braced spelling.
    pub(super) const OAUTH_0_2_0_BRACED: &str = "aab_confluence_draft_v4_BG5rUFXL6LMN0EypUysJ1GuBxvYTM6BuEYmdZVLOF1_dc8uuqevQby56ym_RR73wdLSniX8uQX6TlFwUxRHZo897InNwYWNlIjoiRU5HIiwic3BhY2VJZCI6Ijk4NzY1Iiwib3JpZ2luIjoibmV3IiwicGFyZW50UGFnZUlkIjoiNTU1NTUifVnbv4tJUL5KpzOk-OIN8cpl-hIBV6UHonaX02DuGSZp";
}

/// Stateless v4 handles retain their original fixture bytes, but the canonical
/// v5 typed-parent contract deliberately refuses them for every route/method.
#[test]
fn earlier_draft_handles_are_rejected_without_a_compatibility_parser() {
    use frozen_draft_handles::*;
    for cloud_id in [CLOUD_ID.to_owned(), format!("{{{CLOUD_ID}}}")] {
        let mut settings = config();
        settings.cloud_id = Some(cloud_id);
        let signer = ConfluenceContinuations::new(
            &settings,
            &ProviderLimits::default(),
            Some(test_signing_key(7)),
        );
        let owner = scope_fixture("page.draft.view", "agent-one", "internal", json!({}));
        for token in [
            CLASSIC,
            BEARER,
            OAUTH,
            BEARER_0_2_0_BRACED,
            OAUTH_0_2_0_BRACED,
        ] {
            assert!(token.starts_with("aab_confluence_draft_v4_"));
            assert_invalid_handle(signer.open_draft_handle_for_local_scope(
                &owner.local_request(),
                ConfluenceDraftContentType::Page,
                "123456",
                token,
            ));
            for access in [
                access(),
                bearer(),
                scoped_access(),
                delegated("agent-one-oauth-1", "v1"),
            ] {
                let request = per_user("page.draft.view", "agent-one", access.clone());
                assert_invalid_handle(signer.open_draft_handle(
                    request.context(),
                    &access,
                    ConfluenceDraftContentType::Page,
                    "123456",
                    token,
                ));
            }
        }
        let request = per_user("page.draft.create", "agent-one", scoped_access());
        let handle = draft_handle(ConfluenceDraftContentType::Page);
        let token = signer
            .seal_draft_handle(request.context(), request.execution(), &handle)
            .unwrap();
        assert!(token.starts_with("aab_confluence_draft_v5_"));
        assert_eq!(
            signer
                .open_draft_handle(
                    request.context(),
                    request.execution(),
                    ConfluenceDraftContentType::Page,
                    "123456",
                    &token
                )
                .unwrap(),
            handle
        );
    }
}

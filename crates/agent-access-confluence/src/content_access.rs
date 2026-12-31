//! Current content-location evidence and operation-local dispatch/release fences.
//! The host owns grants and precedence; this module supplies authenticated facts.
use super::*;

const MAX_LINEAGE_NODES: usize = 64;
const POINT_PASS_READS: u32 = 65;
const MOVE_PASS_READS: u32 = 256;
const MAX_MOVE_ROOTS: usize = 64;
const MAX_ROOT_ENTRIES: usize = 256;
const MAX_OPERATION_NODES: usize = 256;
const MOVE_RELATION_DIAGNOSTIC: &str = "confluence_move_relation_unresolved";

#[derive(Clone, Debug)]
pub(crate) struct CreationParentLocator {
    pub(crate) parent: ConfluenceParent,
    pub(crate) url_space: Option<String>,
}

#[derive(Clone)]
enum ContentPlan {
    Page {
        id: String,
        url_space: Option<String>,
        regular: bool,
    },
    Blog {
        id: String,
        url_space: Option<String>,
    },
    Create {
        space: String,
        parent: Option<CreationParentLocator>,
    },
    Move(PageMoveInputs),
    Comment {
        action: ConfluenceCommentAction,
        owner_id: Option<String>,
        comment_id: Option<String>,
    },
    Draft(ConfluenceDraftHandle),
}

#[derive(Clone, PartialEq, Eq)]
struct NodeFact {
    id: String,
    kind: ConfluenceNodeKind,
    space_id: String,
    parent: Option<ConfluenceParent>,
    status: ConfluenceContentStatus,
}

impl NodeFact {
    fn of(node: &ConfluenceNode, level: ContainmentEvidenceLevel) -> Self {
        Self {
            id: node.id.clone(),
            kind: node.kind,
            space_id: node.space_id.clone(),
            parent: if level == ContainmentEvidenceLevel::CompleteLineage {
                node.parent.clone()
            } else {
                None
            },
            status: node.status,
        }
    }
}

#[derive(Clone)]
pub(crate) struct ContentProof {
    pub(crate) evidence: ContainmentEvidence,
    pub(crate) space: ConfluenceSpace,
    pub(crate) destination: Option<ConfluenceParent>,
    pub(crate) regular_page: Option<ConfluenceRegularPage>,
    graph: Vec<NodeFact>,
    blogs: Vec<(String, String, ConfluenceContentStatus)>,
    comment_chain: Vec<String>,
}

/// Kept unchanged through body spooling. Its shared counters never reset at a
/// file boundary or a final check, and the host never serializes its graph.
#[derive(Clone)]
pub(crate) struct ContentOperationState {
    plan: ContentPlan,
    initial: ContentProof,
    pub(crate) location_elapsed: Duration,
    roots: Vec<TypedResourceSelector>,
    level: ContainmentEvidenceLevel,
    route: [u8; 32],
    pub(crate) budget: ConfluenceMetadataBudget,
    final_check: Arc<std::sync::atomic::AtomicU8>,
}

pub(crate) fn location_unresolved() -> ProviderError {
    ProviderError::deny(
        ReasonCode::ScopeUnresolved,
        "Confluence content location could not be confirmed",
    )
}

fn location_backend_error(error: ConfluenceBackendError) -> ProviderError {
    match error {
        ConfluenceBackendError::Forbidden
        | ConfluenceBackendError::NotFound
        | ConfluenceBackendError::ScopeUnresolved => location_unresolved(),
        other => confluence_backend_error(other),
    }
}

fn location_provider_error(error: ProviderError) -> ProviderError {
    if matches!(
        error.reason_code().standard(),
        Some(ReasonCode::UpstreamForbidden | ReasonCode::ScopeUnresolved)
    ) {
        location_unresolved()
    } else {
        error
    }
}

/// Only the protected audit identifies failure to resolve a policy root. The
/// caller keeps the original value-free location denial or upstream failure.
fn move_relation_failure(
    mut error: ProviderError,
    ordinal: Option<usize>,
    category: &'static str,
) -> ProviderError {
    let mut proof = json!({
        "finalCheck":"unresolved", "diagnostic":MOVE_RELATION_DIAGNOSTIC, "category":category,
    });
    if let Some(ordinal) = ordinal {
        proof["rootOrdinal"] = json!(ordinal);
    }
    error.audit.get_or_insert_with(|| Box::new(json!({})))["locationProof"] = proof;
    error
}

fn malformed_location() -> ProviderError {
    ProviderError::error(
        ReasonCode::UpstreamProtocolFailed,
        "Confluence returned invalid content-location metadata",
    )
}

fn content_identity(site: &str, kind: &str, id: &str) -> ContainmentIdentity {
    ContainmentIdentity::new(
        CONFLUENCE_CONTENT_RESOURCE.id().clone(),
        kind,
        format!("{site}/wiki/content/{kind}/{id}"),
    )
}

struct LocationPass<'a> {
    provider: &'a ConfluenceProvider,
    credential: &'a AtlassianCredential,
    budget: &'a ConfluenceMetadataBudget,
    level: ContainmentEvidenceLevel,
    site: String,
    logical_reads: u32,
    max_reads: u32,
    current_nodes: BTreeMap<(ConfluenceNodeKind, String), (ConfluenceNode, bool)>,
    observed_nodes: BTreeSet<(ConfluenceNodeKind, String)>,
    failure_category: &'static str,
    spaces: BTreeMap<String, ConfluenceSpace>,
    graph: Vec<NodeFact>,
    blogs: Vec<(String, String, ConfluenceContentStatus)>,
    regular_page: Option<ConfluenceRegularPage>,
}

impl<'a> LocationPass<'a> {
    fn new(
        provider: &'a ConfluenceProvider,
        credential: &'a AtlassianCredential,
        budget: &'a ConfluenceMetadataBudget,
        level: ContainmentEvidenceLevel,
        is_move: bool,
    ) -> Self {
        Self {
            provider,
            credential,
            budget,
            level,
            site: format!("https://{}", provider.config.tenant_host),
            logical_reads: 0,
            max_reads: if is_move {
                MOVE_PASS_READS
            } else {
                POINT_PASS_READS
            },
            current_nodes: BTreeMap::new(),
            observed_nodes: BTreeSet::new(),
            failure_category: "unconfirmed",
            spaces: BTreeMap::new(),
            graph: Vec::new(),
            blogs: Vec::new(),
            regular_page: None,
        }
    }

    fn charge(&mut self) -> Result<(), ProviderError> {
        if self.logical_reads >= self.max_reads {
            self.failure_category = "root_budget_exhausted";
            return Err(location_unresolved());
        }
        self.logical_reads += 1;
        Ok(())
    }

    fn backend_error(&mut self, error: ConfluenceBackendError) -> ProviderError {
        self.failure_category = if self.budget.exhausted() {
            "root_budget_exhausted"
        } else if matches!(
            error,
            ConfluenceBackendError::Forbidden | ConfluenceBackendError::NotFound
        ) {
            "not_visible_or_absent"
        } else {
            "unconfirmed"
        };
        location_backend_error(error)
    }

    fn observe_node(&mut self, kind: ConfluenceNodeKind, id: &str) -> Result<(), ProviderError> {
        if !self.observed_nodes.contains(&(kind, id.to_owned())) {
            if self.observed_nodes.len() >= MAX_OPERATION_NODES {
                self.failure_category = "root_budget_exhausted";
                return Err(location_unresolved());
            }
            self.observed_nodes.insert((kind, id.to_owned()));
        }
        Ok(())
    }

    async fn space(&mut self, id: &str) -> Result<ConfluenceSpace, ProviderError> {
        if let Some(space) = self.spaces.get(id) {
            return Ok(space.clone());
        }
        self.charge()?;
        let space = self
            .provider
            .backend
            .space_location_metadata(id, self.credential, self.budget)
            .await
            .map_err(|error| self.backend_error(error))?
            .value;
        if space.id != id || !locations::is_canonical_content_id(id) || !is_space_key(&space.key) {
            return Err(malformed_location());
        }
        if !matches!(space.status.as_deref(), Some("current" | "archived")) {
            return Err(location_unresolved());
        }
        self.spaces.insert(id.to_owned(), space.clone());
        Ok(space)
    }

    async fn node(
        &mut self,
        kind: ConfluenceNodeKind,
        id: &str,
        status: ConfluenceContentStatus,
        regular: bool,
    ) -> Result<ConfluenceNode, ProviderError> {
        self.node_at_level(kind, id, status, regular, self.level)
            .await
    }

    async fn node_at_level(
        &mut self,
        kind: ConfluenceNodeKind,
        id: &str,
        status: ConfluenceContentStatus,
        regular: bool,
        level: ContainmentEvidenceLevel,
    ) -> Result<ConfluenceNode, ProviderError> {
        let require_parent = level == ContainmentEvidenceLevel::CompleteLineage
            || status == ConfluenceContentStatus::Draft;
        if !regular
            && status == ConfluenceContentStatus::Current
            && let Some((node, strict)) = self.current_nodes.get(&(kind, id.to_owned()))
            && (!require_parent || *strict)
        {
            return Ok(node.clone());
        }
        self.observe_node(kind, id)?;
        self.charge()?;
        let node = if regular {
            let page = self
                .provider
                .backend
                .regular_page_metadata(id, require_parent, self.credential, self.budget)
                .await
                .map_err(|error| self.backend_error(error))?
                .value;
            let node = page.node.clone();
            self.regular_page = Some(page);
            node
        } else {
            self.provider
                .backend
                .hierarchy_node(
                    kind,
                    id,
                    status,
                    require_parent,
                    self.credential,
                    self.budget,
                )
                .await
                .map_err(|error| self.backend_error(error))?
                .value
        };
        if node.status != status {
            return Err(location_unresolved());
        }
        if node.id != id
            || node.kind != kind
            || !locations::is_canonical_content_id(id)
            || !locations::is_canonical_content_id(&node.space_id)
            || node.parent.as_ref().is_some_and(|parent| {
                !locations::is_canonical_content_id(&parent.id) || parent.id == id
            })
        {
            return Err(malformed_location());
        }
        if status == ConfluenceContentStatus::Current {
            if let Some((previous, strict)) = self.current_nodes.get(&(kind, id.to_owned()))
                && (previous.space_id != node.space_id
                    || previous.status != node.status
                    || (*strict && require_parent && previous.parent != node.parent))
            {
                return Err(location_unresolved());
            }
            self.current_nodes
                .insert((kind, id.to_owned()), (node.clone(), require_parent));
        }
        Ok(node)
    }

    async fn location(
        &mut self,
        first: ConfluenceNode,
        provenance: ContainmentProvenance,
    ) -> Result<(ContentLocation, ConfluenceSpace), ProviderError> {
        self.location_at_level(first, provenance, self.level).await
    }

    async fn location_at_level(
        &mut self,
        first: ConfluenceNode,
        provenance: ContainmentProvenance,
        level: ContainmentEvidenceLevel,
    ) -> Result<(ContentLocation, ConfluenceSpace), ProviderError> {
        self.observe_node(first.kind, &first.id)?;
        let space = self.space(&first.space_id).await?;
        let target = content_identity(&self.site, first.kind.as_str(), &first.id);
        let mut location = ContentLocation::new(
            target,
            vec![ResourceContainer::new(
                CONFLUENCE_SPACE_RESOURCE.id().clone(),
                &space.key,
            )],
            level,
        )
        .with_provenance(provenance);
        self.graph.push(NodeFact::of(&first, level));
        if level == ContainmentEvidenceLevel::CompleteLineage {
            let mut visited = BTreeSet::from([first.id.clone()]);
            let mut parent = first.parent;
            while let Some(reference) = parent {
                if visited.len() >= MAX_LINEAGE_NODES {
                    self.failure_category = "root_budget_exhausted";
                    return Err(location_unresolved());
                }
                if !visited.insert(reference.id.clone()) {
                    return Err(location_unresolved());
                }
                let node = self
                    .node_at_level(
                        reference.kind,
                        &reference.id,
                        ConfluenceContentStatus::Current,
                        false,
                        level,
                    )
                    .await?;
                if node.space_id != space.id {
                    return Err(location_unresolved());
                }
                if matches!(
                    node.kind,
                    ConfluenceNodeKind::Page | ConfluenceNodeKind::Folder
                ) {
                    location.ancestors.push(ContainmentAncestor::new(
                        content_identity(&self.site, node.kind.as_str(), &node.id),
                        location.containers.clone(),
                    ));
                }
                self.graph.push(NodeFact::of(&node, level));
                parent = node.parent;
            }
        }
        Ok((location, space))
    }

    async fn page(
        &mut self,
        id: &str,
        regular: bool,
    ) -> Result<(ContentLocation, ConfluenceSpace), ProviderError> {
        let node = self
            .node(
                ConfluenceNodeKind::Page,
                id,
                ConfluenceContentStatus::Current,
                regular,
            )
            .await?;
        self.location(node, ContainmentProvenance::Observed).await
    }

    async fn blog(
        &mut self,
        id: &str,
        status: ConfluenceContentStatus,
    ) -> Result<(ContentLocation, ConfluenceSpace), ProviderError> {
        self.charge()?;
        let blog = self
            .provider
            .backend
            .blog_location_metadata(id, status, self.credential, self.budget)
            .await
            .map_err(|error| self.backend_error(error))?
            .value;
        if blog.status != status {
            return Err(location_unresolved());
        }
        if blog.id != id
            || !locations::is_canonical_content_id(id)
            || !locations::is_canonical_content_id(&blog.space_id)
        {
            return Err(malformed_location());
        }
        let space = self.space(&blog.space_id).await?;
        self.blogs
            .push((blog.id.clone(), blog.space_id.clone(), blog.status));
        Ok((
            ContentLocation::new(
                content_identity(&self.site, "blog", id),
                vec![ResourceContainer::new(
                    CONFLUENCE_SPACE_RESOURCE.id().clone(),
                    &space.key,
                )],
                self.level,
            ),
            space,
        ))
    }
}

impl ConfluenceProvider {
    pub(crate) fn validate_content_locator(
        &self,
        request: LocalScopeRequest<'_>,
    ) -> Result<Option<ProviderState>, ProviderError> {
        let Some((kind, id, token)) = draft_handle_reference(request.action(), request.inputs())?
        else {
            return Ok(None);
        };
        let handle = self
            .continuations
            .open_draft_handle_for_local_scope(&request, kind, &id, &token)?;
        Ok(Some(ProviderState::new(handle)))
    }

    pub(crate) async fn resolve_content_scopes(
        &self,
        request: &ScopeRequest<'_>,
    ) -> Result<ScopeResolution, ProviderError> {
        let credential = self
            .optional_lookup_credential(request.lookup_access())?
            .ok_or_else(location_unresolved)?;
        let level = request.containment_evidence_level();
        let handle = if consumes_draft_handle(request.action()) {
            Some(ProviderState::require::<ConfluenceDraftHandle>(request.locator_state())?.clone())
        } else {
            None
        };
        let plan = self.content_plan(request.action(), request.inputs(), handle)?;
        let roots = request.containment_roots().to_vec();
        let budget = ConfluenceMetadataBudget::new(&self.config.content_access);
        let started = tokio::time::Instant::now();
        let initial = self
            .prove_content_plan(&plan, &roots, level, &credential, &budget, false)
            .await?;
        let evidence = initial.evidence.clone();
        Ok(
            ScopeResolution::containment(evidence).with_state(ProviderState::new(
                ContentOperationState {
                    plan,
                    initial,
                    location_elapsed: started.elapsed(),
                    roots,
                    level,
                    route: self.config.site().route_fingerprint(),
                    budget,
                    final_check: Arc::new(std::sync::atomic::AtomicU8::new(0)),
                },
            )),
        )
    }

    fn content_plan(
        &self,
        action: &str,
        inputs: &Value,
        handle: Option<ConfluenceDraftHandle>,
    ) -> Result<ContentPlan, ProviderError> {
        if let Some(handle) = handle {
            return Ok(ContentPlan::Draft(handle));
        }
        if let Some(comment_action) = confluence_comment_action(action) {
            let (owner_id, comment_id) = match comment_action.operation {
                ConfluenceCommentOperation::List => (
                    Some(parse_comment_list_inputs(comment_action, inputs)?.container_id),
                    None,
                ),
                ConfluenceCommentOperation::Add => (
                    Some(parse_comment_add_inputs(comment_action, inputs)?.container_id),
                    None,
                ),
                ConfluenceCommentOperation::View => {
                    (None, Some(parse_comment_id_inputs(inputs)?.comment_id))
                }
                ConfluenceCommentOperation::Update => {
                    (None, Some(parse_comment_update_inputs(inputs)?.comment_id))
                }
                ConfluenceCommentOperation::Delete => {
                    (None, Some(parse_comment_delete_inputs(inputs)?.comment_id))
                }
                ConfluenceCommentOperation::ReplyList => (
                    None,
                    Some(parse_comment_reply_list_inputs(inputs)?.comment_id),
                ),
                ConfluenceCommentOperation::ReplyAdd => (
                    None,
                    Some(parse_comment_reply_add_inputs(inputs)?.comment_id),
                ),
            };
            return Ok(ContentPlan::Comment {
                action: comment_action,
                owner_id,
                comment_id,
            });
        }
        let page = |id, url_space, regular| ContentPlan::Page {
            id,
            url_space,
            regular,
        };
        let blog = |id, url_space| ContentPlan::Blog { id, url_space };
        Ok(match action {
            "page.view" | "page.mentions.view" => {
                let value = page_read::parse(action, inputs, &self.config)?.locator;
                page(value.page_id, value.url_space, false)
            }
            "page.update" => page(parse_page_update_inputs(inputs)?.page_id, None, true),
            "page.draft.stage" => page(parse_page_draft_stage_inputs(inputs)?.page_id, None, false),
            "attachment.add" => page(parse_attachment_add_inputs(inputs)?.page_id, None, false),
            "attachment.download" => page(
                parse_attachment_download_inputs(inputs)?.page_id,
                None,
                false,
            ),
            "attachment.list" => {
                let value = parse_attachment_list_inputs(inputs, &self.config)?.locator;
                page(value.page_id, value.url_space, false)
            }
            "verify" => page(parse_verify_inputs(inputs)?.page_id, None, false),
            "blog.view" => {
                let value = parse_blog_view_inputs(inputs, &self.config)?.locator;
                blog(value.blog_id, value.url_space)
            }
            "blog.update" => blog(parse_blog_update_inputs(inputs)?.blog_id, None),
            "blog.draft.stage" => blog(parse_blog_draft_stage_inputs(inputs)?.blog_id, None),
            "blog.attachment.add" => blog(parse_blog_attachment_add_inputs(inputs)?.blog_id, None),
            "blog.attachment.download" => {
                blog(parse_blog_attachment_download_inputs(inputs)?.blog_id, None)
            }
            "blog.attachment.list" => {
                let value = parse_blog_attachment_list_inputs(inputs, &self.config)?.locator;
                blog(value.blog_id, value.url_space)
            }
            "blog.verify" => blog(parse_blog_verify_inputs(inputs)?.blog_id, None),
            "page.create" => {
                let value = parse_page_create_inputs(inputs, &self.config)?;
                ContentPlan::Create {
                    space: value.space,
                    parent: value.parent,
                }
            }
            "page.draft.create" => {
                let value = parse_page_draft_create_inputs(inputs, &self.config)?;
                ContentPlan::Create {
                    space: value.space,
                    parent: value.parent,
                }
            }
            "page.move" => ContentPlan::Move(parse_page_move_inputs(inputs, &self.config)?),
            _ => return Err(ProviderStateError::TypeMismatch.into()),
        })
    }

    async fn prove_content_plan(
        &self,
        plan: &ContentPlan,
        roots: &[TypedResourceSelector],
        level: ContainmentEvidenceLevel,
        credential: &AtlassianCredential,
        budget: &ConfluenceMetadataBudget,
        execution: bool,
    ) -> Result<ContentProof, ProviderError> {
        let is_move = matches!(plan, ContentPlan::Move(_));
        if is_move && level != ContainmentEvidenceLevel::CompleteLineage {
            return Err(ProviderStateError::TypeMismatch.into());
        }
        let mut pass = LocationPass::new(self, credential, budget, level, is_move);
        let mut destination = None;
        let mut comment_chain = Vec::new();
        let (domain, obligations, space) = match plan {
            ContentPlan::Page {
                id,
                url_space,
                regular,
            } => {
                let (location, space) = pass.page(id, *regular).await?;
                validate_input_space(url_space.as_deref(), &space, &self.config)?;
                (
                    "page",
                    vec![ContainmentObligation::Content(location)],
                    space,
                )
            }
            ContentPlan::Blog { id, url_space } => {
                let (location, space) = pass.blog(id, ConfluenceContentStatus::Current).await?;
                validate_input_space(url_space.as_deref(), &space, &self.config)?;
                (
                    "blog",
                    vec![ContainmentObligation::Content(location)],
                    space,
                )
            }
            ContentPlan::Create {
                space: requested_space,
                parent,
            } => {
                pass.charge()?;
                let space = budget
                    .scope(self.backend.space_by_key(requested_space, credential))
                    .await
                    .map_err(location_backend_error)?
                    .value;
                if space.key != *requested_space
                    || space.status.as_deref() != Some("current")
                    || !locations::is_canonical_content_id(&space.id)
                {
                    return Err(location_unresolved());
                }
                pass.spaces.insert(space.id.clone(), space.clone());
                let selected = match parent {
                    Some(parent) => parent.parent.clone(),
                    None => ConfluenceParent {
                        kind: ConfluenceNodeKind::Page,
                        id: space
                            .homepage_id
                            .clone()
                            .filter(|id| locations::is_canonical_content_id(id))
                            .ok_or_else(location_unresolved)?,
                    },
                };
                let node = pass
                    .node(
                        selected.kind,
                        &selected.id,
                        ConfluenceContentStatus::Current,
                        false,
                    )
                    .await?;
                if !matches!(
                    node.kind,
                    ConfluenceNodeKind::Page | ConfluenceNodeKind::Folder
                ) || node.space_id != space.id
                {
                    return Err(location_unresolved());
                }
                if let Some(parent) = parent {
                    validate_input_space(parent.url_space.as_deref(), &space, &self.config)?;
                }
                let (location, _) = pass.location(node, ContainmentProvenance::Observed).await?;
                destination = Some(selected);
                (
                    "page_destination",
                    vec![ContainmentObligation::ChildPlacement(location)],
                    space,
                )
            }
            ContentPlan::Comment {
                action,
                owner_id,
                comment_id,
            } => {
                let owner = if let Some(comment_id) = comment_id {
                    let evidence = budget
                        .scope(self.comment_container_evidence(
                            *action, comment_id, None, None, credential,
                        ))
                        .await
                        .map_err(location_provider_error)?;
                    comment_chain = evidence.chain;
                    evidence.container.id().to_owned()
                } else {
                    owner_id.clone().ok_or(ProviderStateError::Missing)?
                };
                let (domain, location, space) = match action.container_type {
                    ConfluenceCommentContainerType::Page => {
                        let (location, space) = pass.page(&owner, false).await?;
                        ("page", location, space)
                    }
                    ConfluenceCommentContainerType::Blog => {
                        let (location, space) =
                            pass.blog(&owner, ConfluenceContentStatus::Current).await?;
                        ("blog", location, space)
                    }
                };
                (
                    domain,
                    vec![ContainmentObligation::Content(location)],
                    space,
                )
            }
            ContentPlan::Draft(handle) => {
                let space = pass.space(&handle.space_id).await?;
                if space.key != handle.space {
                    return Err(location_unresolved());
                }
                let location = if handle.content_type == ConfluenceDraftContentType::Blog {
                    if execution {
                        pass.blog(&handle.content_id, ConfluenceContentStatus::Draft)
                            .await?
                            .0
                    } else {
                        pass.blogs.push((
                            handle.content_id.clone(),
                            handle.space_id.clone(),
                            ConfluenceContentStatus::Draft,
                        ));
                        ContentLocation::new(
                            content_identity(&pass.site, "blog", &handle.content_id),
                            vec![ResourceContainer::new(
                                CONFLUENCE_SPACE_RESOURCE.id().clone(),
                                &space.key,
                            )],
                            level,
                        )
                        .with_provenance(ContainmentProvenance::SignedLocator)
                    }
                } else {
                    let node = if execution {
                        let node = pass
                            .node(
                                ConfluenceNodeKind::Page,
                                &handle.content_id,
                                ConfluenceContentStatus::Draft,
                                false,
                            )
                            .await?;
                        if node.space_id != handle.space_id || node.parent != handle.parent {
                            return Err(location_unresolved());
                        }
                        node
                    } else {
                        ConfluenceNode {
                            id: handle.content_id.clone(),
                            kind: ConfluenceNodeKind::Page,
                            space_id: handle.space_id.clone(),
                            parent: handle.parent.clone(),
                            status: ConfluenceContentStatus::Draft,
                            version: None,
                        }
                    };
                    pass.location(
                        node,
                        if execution {
                            ContainmentProvenance::Observed
                        } else {
                            ContainmentProvenance::SignedLocator
                        },
                    )
                    .await?
                    .0
                };
                (
                    handle.content_type.as_str(),
                    vec![ContainmentObligation::Content(location)],
                    space,
                )
            }
            ContentPlan::Move(inputs) => {
                let source = pass
                    .node(
                        ConfluenceNodeKind::Page,
                        &inputs.page.page_id,
                        ConfluenceContentStatus::Current,
                        false,
                    )
                    .await?;
                let (current, space) = pass
                    .location(source.clone(), ContainmentProvenance::Observed)
                    .await?;
                validate_input_space(inputs.page.url_space.as_deref(), &space, &self.config)?;
                let target_node = pass
                    .node(
                        ConfluenceNodeKind::Page,
                        &inputs.target.page_id,
                        ConfluenceContentStatus::Current,
                        false,
                    )
                    .await?;
                if source.id == target_node.id || target_node.space_id != space.id {
                    return Err(location_unresolved());
                }
                validate_input_space(inputs.target.url_space.as_deref(), &space, &self.config)?;
                let selected = match inputs.position {
                    ConfluencePageMovePosition::Append => ConfluenceParent {
                        kind: ConfluenceNodeKind::Page,
                        id: target_node.id.clone(),
                    },
                    ConfluencePageMovePosition::Before | ConfluencePageMovePosition::After => {
                        target_node
                            .parent
                            .clone()
                            .filter(|parent| parent.kind == ConfluenceNodeKind::Page)
                            .ok_or_else(location_unresolved)?
                    }
                };
                let (anchor, _) = pass
                    .location(target_node, ContainmentProvenance::Observed)
                    .await?;
                let destination_node = pass
                    .node(
                        selected.kind,
                        &selected.id,
                        ConfluenceContentStatus::Current,
                        false,
                    )
                    .await?;
                let (placement, _) = pass
                    .location(destination_node, ContainmentProvenance::Observed)
                    .await?;
                if placement.target == current.target
                    || placement
                        .ancestors
                        .iter()
                        .any(|ancestor| ancestor.identity == current.target)
                {
                    return Err(location_unresolved());
                }
                let mut proposed = current.clone();
                proposed.ancestors = std::iter::once(ContainmentAncestor::new(
                    placement.target.clone(),
                    placement.containers.clone(),
                ))
                .chain(placement.ancestors.iter().cloned())
                .collect();
                proposed.provenance = ContainmentProvenance::Proposed;
                destination = Some(selected);
                (
                    "page_move",
                    vec![
                        ContainmentObligation::SubtreeImpact { current, proposed },
                        ContainmentObligation::ChildPlacement(placement),
                        ContainmentObligation::Content(anchor),
                    ],
                    space,
                )
            }
        };
        let mut related = Vec::new();
        if is_move {
            if roots.len() > MAX_ROOT_ENTRIES {
                return Err(move_relation_failure(
                    location_unresolved(),
                    None,
                    "root_budget_exhausted",
                ));
            }
            let mut seen = BTreeSet::new();
            let mut overlapping = 0;
            for (ordinal, selector) in roots.iter().enumerate() {
                if selector.resource_type() != CONFLUENCE_CONTENT_RESOURCE.id() {
                    continue;
                }
                let value = match selector.selector() {
                    ResourceSelector::Exact { value } | ResourceSelector::Subtree { value } => {
                        value
                    }
                    _ => continue,
                };
                let root = locations::parse_canonical_content_location(value)
                    .map_err(|_| ProviderStateError::TypeMismatch)?;
                if root.site_origin != pass.site
                    || root.kind == locations::ContentLocationKind::Blog
                {
                    continue;
                }
                // Dedup after recording the original issued-slice ordinal. Exact
                // and subtree selectors share one stable identity and witness.
                if !seen.insert(value.clone()) {
                    continue;
                }
                let kind = match root.kind {
                    locations::ContentLocationKind::Page => ConfluenceNodeKind::Page,
                    locations::ContentLocationKind::Folder => ConfluenceNodeKind::Folder,
                    _ => return Err(ProviderStateError::TypeMismatch.into()),
                };
                let id = root.id.as_deref().ok_or(ProviderStateError::Missing)?;
                pass.failure_category = "unconfirmed";
                let witness = async {
                    let first = pass
                        .node_at_level(
                            kind,
                            id,
                            ConfluenceContentStatus::Current,
                            false,
                            ContainmentEvidenceLevel::ContainerOnly,
                        )
                        .await?;
                    let root_space = pass.space(&first.space_id).await?;
                    // All move regions have the operation's observed space. Both
                    // immutable numeric ID and current key must prove separation.
                    let disjoint = root_space.id != space.id && root_space.key != space.key;
                    let witness_level = if disjoint {
                        ContainmentEvidenceLevel::ContainerOnly
                    } else {
                        ContainmentEvidenceLevel::CompleteLineage
                    };
                    if !disjoint {
                        overlapping += 1;
                        if overlapping > MAX_MOVE_ROOTS {
                            pass.failure_category = "root_budget_exhausted";
                            return Err(location_unresolved());
                        }
                    }
                    let node = if disjoint {
                        first
                    } else {
                        pass.node_at_level(
                            kind,
                            id,
                            ConfluenceContentStatus::Current,
                            false,
                            witness_level,
                        )
                        .await?
                    };
                    pass.location_at_level(node, ContainmentProvenance::Observed, witness_level)
                        .await
                        .map(|(location, _)| location)
                }
                .await
                .map_err(|error| {
                    move_relation_failure(error, Some(ordinal), pass.failure_category)
                })?;
                related.push(witness);
            }
        }
        Ok(ContentProof {
            evidence: ContainmentEvidence::new(domain, pass.site, obligations)
                .with_related_roots(related),
            space,
            destination,
            regular_page: pass.regular_page,
            graph: pass.graph,
            blogs: pass.blogs,
            comment_chain,
        })
    }

    /// A staged draft belongs to an existing current object. Observe that
    /// object's bound base version under execution access after initial location
    /// verification, then recheck the draft location immediately before publish.
    pub(crate) async fn check_staged_publish_version(
        &self,
        request: &ProviderInvocation,
        handle: &ConfluenceDraftHandle,
    ) -> Result<(), ProviderError> {
        if handle.origin != ConfluenceDraftOrigin::Staged {
            return Ok(());
        }
        let expected = handle.base_version.ok_or_else(invalid_draft_handle_error)?;
        let credential = self.execution_credential(request.admitted())?;
        let state = ProviderState::require::<ContentOperationState>(request.state())?;
        state
            .final_check
            .store(3, std::sync::atomic::Ordering::Relaxed);
        let (version, status, duration_ms) = match handle.content_type {
            ConfluenceDraftContentType::Page => {
                let response = self
                    .backend
                    .hierarchy_node(
                        ConfluenceNodeKind::Page,
                        &handle.content_id,
                        ConfluenceContentStatus::Current,
                        true,
                        &credential,
                        &state.budget,
                    )
                    .await
                    .map_err(location_backend_error)?;
                let current = response.value;
                if current.id != handle.content_id
                    || current.kind != ConfluenceNodeKind::Page
                    || current.space_id != handle.space_id
                    || current.parent != handle.parent
                    || current.status != ConfluenceContentStatus::Current
                {
                    return Err(location_unresolved());
                }
                (
                    current
                        .version
                        .filter(|version| *version > 0)
                        .ok_or_else(location_unresolved)?,
                    response.status,
                    response.duration_ms,
                )
            }
            ConfluenceDraftContentType::Blog => {
                let response = self
                    .backend
                    .blog_location_metadata(
                        &handle.content_id,
                        ConfluenceContentStatus::Current,
                        &credential,
                        &state.budget,
                    )
                    .await
                    .map_err(location_backend_error)?;
                let current = response.value;
                if current.id != handle.content_id
                    || current.space_id != handle.space_id
                    || current.status != ConfluenceContentStatus::Current
                    || current.version == 0
                {
                    return Err(location_unresolved());
                }
                (current.version, response.status, response.duration_ms)
            }
        };
        if version != expected {
            let mut facts = json!({"space":handle.space,"spaceId":handle.space_id,
                "expectedBaseVersion":expected,"currentVersion":version});
            facts[handle.content_type.id_field()] = json!(handle.content_id);
            let mut audit = facts.clone();
            audit["provider"] = json!("confluence");
            audit["operation"] = json!(request.action());
            audit["credentialMode"] = json!(request.credential_mode());
            audit["egressProxy"] = self.backend.egress_proxy_audit(&credential);
            let mut ids = json!({});
            ids[handle.content_type.id_field()] = json!(handle.content_id);
            return Err(ProviderError::error(
                ReasonCode::VersionConflict,
                "Confluence published version changed after the draft was staged",
            )
            .with_result(facts)
            .with_audit(audit)
            .with_upstream(Some(status), Some(duration_ms))
            .with_object_ids(ids));
        }
        self.recheck_content_location(request).await?;
        Ok(())
    }

    pub(crate) async fn recheck_content_location(
        &self,
        request: &ProviderInvocation,
    ) -> Result<ContentProof, ProviderError> {
        self.recheck_admitted_content(request.admitted(), request.state())
            .await
    }

    pub(crate) async fn recheck_admitted_content(
        &self,
        request: &AdmittedRequest,
        state: Option<&ProviderState>,
    ) -> Result<ContentProof, ProviderError> {
        let state = ProviderState::require::<ContentOperationState>(state)?;
        if state.route != self.config.site().route_fingerprint() {
            return Err(ProviderStateError::TypeMismatch.into());
        }
        let credential = self.execution_credential(request)?;
        if let ContentPlan::Draft(expected) = &state.plan {
            let (kind, id, token) = draft_handle_reference(request.action(), request.inputs())?
                .ok_or(ProviderStateError::Missing)?;
            let actual = self.continuations.open_draft_handle(
                request.context(),
                request.execution(),
                kind,
                &id,
                &token,
            )?;
            if &actual != expected {
                return Err(invalid_draft_handle_error());
            }
        }
        state
            .final_check
            .store(3, std::sync::atomic::Ordering::Relaxed);
        let fresh = self
            .prove_content_plan(
                &state.plan,
                &state.roots,
                state.level,
                &credential,
                &state.budget,
                true,
            )
            .await
            .map_err(|error| state.with_failure_audit(error))?;
        if request
            .containment_authorization()?
            .check_same_location(&fresh.evidence)
            .is_err()
            || fresh.space.id != state.initial.space.id
            || fresh.space.key != state.initial.space.key
            || fresh.graph != state.initial.graph
            || fresh.blogs != state.initial.blogs
            || fresh.comment_chain != state.initial.comment_chain
        {
            state
                .final_check
                .store(2, std::sync::atomic::Ordering::Relaxed);
            return Err(state.with_failure_audit(location_unresolved()));
        }
        state
            .final_check
            .store(1, std::sync::atomic::Ordering::Relaxed);
        Ok(fresh)
    }
}

fn validate_input_space(
    claim: Option<&str>,
    space: &ConfluenceSpace,
    config: &ConfluenceProviderConfig,
) -> Result<(), ProviderError> {
    let names = ConfluenceSpaceUrlNames::new(
        &space.key,
        space.alias.as_deref(),
        space.web_url.as_deref(),
        config,
    );
    if claim.is_some_and(|claim| !names.names(claim)) {
        return Err(location_unresolved());
    }
    Ok(())
}

/// Reads the admitted container coordinate without manufacturing a scalar scope
/// alias. Only the two independent-blog create actions retain scalar space scope.
pub(crate) fn admitted_space(request: &AdmittedRequest) -> Result<&str, ProviderError> {
    if matches!(request.action(), "blog.create" | "blog.draft.create") {
        return authorized_single_scope(request.resource_scopes()?, "space");
    }
    let evidence = request.containment_authorization()?.evidence();
    let location = match evidence
        .obligations()
        .first()
        .ok_or(ProviderStateError::Missing)?
    {
        ContainmentObligation::Content(location)
        | ContainmentObligation::ChildPlacement(location) => location,
        ContainmentObligation::SubtreeImpact { current, .. } => current,
        _ => return Err(ProviderStateError::TypeMismatch.into()),
    };
    location
        .containers
        .iter()
        .find(|container| container.resource_type == *CONFLUENCE_SPACE_RESOURCE.id())
        .map(|container| container.value.as_str())
        .ok_or_else(|| ProviderStateError::Missing.into())
}

impl ContentOperationState {
    pub(crate) fn admitted_space_for(
        request: &ProviderInvocation,
    ) -> Result<&ConfluenceSpace, ProviderError> {
        let state = ProviderState::require::<Self>(request.state())?;
        Ok(&state.initial.space)
    }

    pub(crate) fn matches_admitted_space(&self, id: &str, key: &str) -> bool {
        self.initial.space.id == id && self.initial.space.key == key
    }

    fn with_failure_audit(&self, mut error: ProviderError) -> ProviderError {
        self.record_failure_audit(&mut error);
        error
    }

    pub(crate) fn record_failure_audit(&self, error: &mut ProviderError) {
        let mut proof = self.audit();
        let previous = error
            .audit
            .as_deref()
            .and_then(|audit| audit.get("locationProof"));
        if previous
            .and_then(|proof| proof.get("diagnostic"))
            .and_then(Value::as_str)
            == Some(MOVE_RELATION_DIAGNOSTIC)
            && let Some(
                category @ ("not_visible_or_absent" | "unconfirmed" | "root_budget_exhausted"),
            ) = previous
                .and_then(|proof| proof.get("category"))
                .and_then(Value::as_str)
        {
            proof["diagnostic"] = json!(MOVE_RELATION_DIAGNOSTIC);
            proof["category"] = json!(category);
            proof["finalCheck"] = json!("unresolved");
            if let Some(ordinal) = previous
                .and_then(|proof| proof.get("rootOrdinal"))
                .and_then(Value::as_u64)
            {
                proof["rootOrdinal"] = json!(ordinal);
            }
        }
        error.audit.get_or_insert_with(|| Box::new(json!({})))["locationProof"] = proof;
    }
    pub(crate) fn audit(&self) -> Value {
        let (requests, bytes) = self.budget.usage().unwrap_or_default();
        let state = match self.final_check.load(std::sync::atomic::Ordering::Relaxed) {
            1 => "matched",
            2 => "changed",
            3 => "unresolved",
            _ => "not_run",
        };
        json!({"finalCheck":state,"space":self.initial.space.key,"spaceId":self.initial.space.id,
            "metadataRequests":requests,"metadataBytes":bytes,
            "publicNodeCount":self.initial.graph.iter().filter(|node| matches!(node.kind, ConfluenceNodeKind::Page | ConfluenceNodeKind::Folder)).count() + self.initial.blogs.len()})
    }
}

#[derive(Clone)]
pub(crate) struct SearchLocationProof {
    pub(crate) location: ContentLocation,
    pub(crate) space: ConfluenceSpace,
    graph: Vec<NodeFact>,
    blogs: Vec<(String, String, ConfluenceContentStatus)>,
}
impl SearchLocationProof {
    pub(crate) fn same_location(&self, other: &Self) -> bool {
        self.location == other.location
            && self.space.id == other.space.id
            && self.space.key == other.space.key
            && self.graph == other.graph
            && self.blogs == other.blogs
    }
}
impl ConfluenceProvider {
    pub(crate) async fn search_location_proof(
        &self,
        kind: ConfluenceSearchContentKind,
        id: &str,
        level: ContainmentEvidenceLevel,
        credential: &AtlassianCredential,
        budget: &ConfluenceMetadataBudget,
    ) -> Result<SearchLocationProof, ProviderError> {
        let mut pass = LocationPass::new(self, credential, budget, level, false);
        let (location, space) = match kind {
            ConfluenceSearchContentKind::Page => pass.page(id, false).await?,
            ConfluenceSearchContentKind::BlogPost => {
                pass.blog(id, ConfluenceContentStatus::Current).await?
            }
        };
        Ok(SearchLocationProof {
            location,
            space,
            graph: pass.graph,
            blogs: pass.blogs,
        })
    }

    pub(crate) async fn content_metadata<F: std::future::Future>(
        &self,
        request: &ProviderInvocation,
        future: F,
    ) -> F::Output {
        match ProviderState::optional::<ContentOperationState>(request.state()) {
            Ok(Some(state)) => state.budget.scope(future).await,
            _ => future.await,
        }
    }
}

#[cfg(test)]
impl ConfluenceProvider {
    /// Tests of locator normalization project only their confirmed space. The
    /// production resolver returns the full containment evidence and state.
    pub(crate) async fn fixture_space_lookup(
        &self,
        action: &str,
        inputs: &Value,
        credential: Option<&AtlassianCredential>,
    ) -> Result<ResourceScopes, ProviderError> {
        if !uses_content_scopes(action) || matches!(action, "search" | "blog.search") {
            return self.local_scopes(action, inputs);
        }
        let plan = self.content_plan(action, inputs, None)?;
        let budget = ConfluenceMetadataBudget::new(&self.config.content_access);
        let proof = self
            .prove_content_plan(
                &plan,
                &[],
                if action == "page.move" {
                    ContainmentEvidenceLevel::CompleteLineage
                } else {
                    ContainmentEvidenceLevel::ContainerOnly
                },
                credential.ok_or_else(location_unresolved)?,
                &budget,
                false,
            )
            .await?;
        Ok(BTreeMap::from([("space".into(), vec![proof.space.key])]))
    }
}

#[cfg(test)]
mod tests;

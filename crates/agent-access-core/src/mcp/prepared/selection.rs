//! A request retains only already-authorized tool handles, never a copy of
//! the runtime or a new registry of expanded schemas.
use super::*;

/// Caller-filtered invoke service. A setup-only view retains its availability
/// even when it has no actions with currently usable credentials.
pub struct PreparedService<'a> {
    pub service: &'a str,
    pub scoped_mcp_ready: bool,
    pub availability: Option<crate::AvailabilityState>,
    pub actions: Vec<&'a PreparedAction>,
}

/// The one visible mapping for a request. Raw charges include eligible tools
/// that cannot be emitted due to naming, even when resolving a single call.
#[derive(Debug)]
pub struct PreparedRegistry {
    tools: Vec<SelectedTool>,
    unavailable: BTreeMap<(String, String), AggregateMcpNameIssue>,
    schemas: OutputSchemas,
}

/// A single tool's metadata and shared, pre-encoded inputs and outputs.
#[derive(Debug, Clone)]
pub struct SelectedTool {
    pub(super) body: Arc<Body>,
    pub(super) name: Arc<str>,
    pub(super) description: Arc<Text>,
    pub(super) preference: Option<OutputContentFormat>,
    pub(super) schemas: OutputSchemas,
}

impl SelectedTool {
    pub(super) fn helper(definition: Value, output: Arc<Payload>, mode: ProjectionMode) -> Self {
        let (body, name, description) = Body::helper(definition, output, mode);
        Self {
            body,
            name,
            description,
            preference: None,
            schemas: OutputSchemas::On,
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn target(&self) -> &ToolTarget {
        &self.body.target
    }
    /// Metadata needed by the local adapter. Helpers and HTTP tools have none.
    pub fn stdio_action(&self) -> Option<&StdioAction> {
        self.body.stdio.as_deref()
    }
    pub fn output_content_formats(&self) -> &[OutputContentFormat] {
        &self.body.formats
    }
    pub fn sensitive_output_pointers(&self) -> &[String] {
        &self.body.sensitive
    }

    pub fn check_declared_arguments(
        &self,
        arguments: &Map<String, Value>,
    ) -> Result<(), ArgumentError> {
        check_argument_keys(arguments, self.body.arguments.iter().map(String::as_str))
    }

    pub fn validate_helper_arguments(
        &self,
        arguments: &Map<String, Value>,
        view: &McpView,
    ) -> Result<(), ArgumentError> {
        if !matches!(self.target(), ToolTarget::Helper(_)) {
            return Err(ProjectionError("unknown discovery helper").into());
        }
        self.check_declared_arguments(arguments)?;
        validate_helper_values(arguments, self.body.required.iter().map(String::as_str))?;
        validate_helper_view(arguments, view)
    }
}

impl PreparedRegistry {
    /// Build one visibility index after fresh caller and credential checks.
    /// Both transports, including helper calls, use these same name rules.
    pub fn select<'a>(
        helpers: &PreparedHelpers,
        view: &McpView,
        services: impl Iterator<Item = PreparedService<'a>>,
        mode: ProjectionMode,
        output_schemas: OutputSchemas,
        preference: Option<OutputContentFormat>,
        max_bytes: usize,
    ) -> Result<Self, ProjectionError> {
        if *view != helpers.0.view {
            return Err(VIEW_ERROR);
        }
        let helper_tools = match mode {
            ProjectionMode::Http => helpers.0.http.as_ref().ok_or(VIEW_ERROR)?,
            ProjectionMode::Stdio => &helpers.0.stdio,
        };
        let services = services
            .filter(|s| view.service().is_none_or(|name| name == s.service))
            .collect::<Vec<_>>();
        if let Some(selected) = view.service() {
            let [service] = services.as_slice() else {
                return Err(VIEW_ERROR);
            };
            if !agent_access_provider::is_service_name(selected)
                || !service.scoped_mcp_ready
                || service.actions.is_empty()
                    && !matches!(
                        service.availability,
                        Some(
                            crate::AvailabilityState::Unavailable
                                | crate::AvailabilityState::Unknown
                        )
                    )
            {
                return Err(VIEW_ERROR);
            }
            let mut names = BTreeSet::new();
            let mut identities = BTreeSet::new();
            for action in &service.actions {
                if !identities.insert(&action.data.action) {
                    return Err(ProjectionError(
                        "runtime catalog has duplicate action identities",
                    ));
                }
                let name = action.name(view)?;
                if scoped_name_issue(Some(name)).is_some() || !names.insert(name) {
                    return Err(VIEW_ERROR);
                }
            }
        }

        // Action eligibility is transport-relative, name ambiguity is not.
        let mut unavailable = if *view == McpView::Aggregate {
            classify_names(services.iter().flat_map(|service| {
                service.actions.iter().map(|action| {
                    (
                        action.data.aggregate.as_ref(),
                        service.service,
                        action.data.action.as_str(),
                    )
                })
            }))?
        } else {
            BTreeMap::new()
        };
        let mut budget = ProjectionBudget::new(max_bytes)?;
        let mut tools = helper_tools.clone();
        for helper in &mut tools {
            helper.schemas = output_schemas;
            budget.charge(helper.raw_bytes())?;
        }
        for service in services {
            for action in service.actions {
                let data = &action.data;
                if data.service != service.service {
                    return Err(VIEW_ERROR);
                }
                action.validate()?;
                let body = match mode {
                    ProjectionMode::Http if data.http_bytes.is_some() => {
                        Some(data.http.as_ref().ok_or(VIEW_ERROR)?)
                    }
                    ProjectionMode::Http => None,
                    ProjectionMode::Stdio => data.stdio.as_ref(),
                };
                let Some(body) = body else {
                    // An ineligible action participates in the collision but
                    // never advertises a naming diagnostic on this transport.
                    if !unavailable.is_empty() {
                        unavailable.remove(&(data.service.clone(), data.action.clone()));
                    }
                    continue;
                };
                let name = action.name(view)?;
                budget.charge(
                    body.raw_bytes(output_schemas, preference)
                        + name.len()
                        + action.description.charge,
                )?;
                if !unavailable.is_empty()
                    && unavailable.contains_key(&(data.service.clone(), data.action.clone()))
                {
                    continue;
                }
                tools.push(SelectedTool {
                    body: body.clone(),
                    name: name.clone(),
                    description: action.description.clone(),
                    preference,
                    schemas: output_schemas,
                });
            }
        }
        tools.sort_unstable_by(|a, b| a.name().cmp(b.name()));
        if tools
            .windows(2)
            .any(|pair| pair[0].name() == pair[1].name())
        {
            return Err(ProjectionError("runtime catalog has duplicate tool names"));
        }
        Ok(Self {
            tools,
            unavailable,
            schemas: output_schemas,
        })
    }

    /// Sorted by the exact exposed wire name, ready for cursor and page checks.
    pub fn tools(&self) -> &[SelectedTool] {
        &self.tools
    }
    pub fn resolve(&self, name: &str) -> Option<&SelectedTool> {
        self.tools
            .binary_search_by(|tool| tool.name().cmp(name))
            .ok()
            .map(|index| &self.tools[index])
    }
    pub fn action_detail(&self, service: &str, action: &str) -> Option<&SelectedTool> {
        self.tools.iter().find(|tool| {
            matches!(tool.target(),
            ToolTarget::Action{service:s,action:a} if s==service && a==action)
        })
    }
    pub fn action_unavailable(
        &self,
        service: &str,
        action: &str,
    ) -> Option<&AggregateMcpNameIssue> {
        self.unavailable
            .get(&(service.to_owned(), action.to_owned()))
    }

    /// Attach the prepared MCP fields to this action's caller-visible detail.
    /// The host checks the complete size before materializing that detail.
    pub fn describe_action(&self, service: &str, action: &str, detail: Value) -> Value {
        let tool = self
            .action_detail(service, action)
            .map(SelectedTool::detail);
        let issue = self.action_unavailable(service, action);
        super::super::registry::describe(service, detail, self.schemas, tool, issue)
    }
}

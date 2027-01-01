//! Immutable pieces for MCP discovery. Both transports are charged on
//! publication. Stdio is available independently of the HTTP MCP listener.
use super::registry::{
    ProjectionBudget, action_definition, check_scoped_names, classify_names, description_suffix,
};
use super::*;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, LazyLock},
};

mod wire;
use wire::{Body, Payload, Text};
mod selection;
pub use selection::{PreparedRegistry, PreparedService, SelectedTool};

/// One action's transport costs and prepared schemas. The
/// declaration and its label have separate lifetimes across metadata edits.
#[derive(Clone, Debug)]
pub struct PreparedAction {
    data: Arc<ActionData>,
    description: Arc<Text>,
    label_bytes: usize,
}

#[derive(Debug)]
struct ActionData {
    service: String,
    action: String,
    aggregate: Arc<str>,
    scoped: Option<Arc<str>>,
    validation_error: Option<&'static str>,
    // Lengths with empty name and description, including both string delimiters.
    http_bytes: Option<usize>,
    http: Option<Arc<Body>>,
    stdio: Option<Arc<Body>>,
}

impl PreparedAction {
    #[cfg(test)]
    pub(crate) fn encoded_inputs(&self) -> Option<&Arc<serde_json::value::RawValue>> {
        self.data.http.as_deref()?.encoded_inputs()
    }

    /// Build from the canonical spec with its service-resolved content default.
    pub fn new(
        service: &str,
        display_name: &str,
        action: &ApiActionSpec,
        http_enabled: bool,
    ) -> Self {
        let original = serde_json::value::to_raw_value(&action.input_schema)
            .expect("serializable input schema");
        Self::prepare(
            service,
            display_name,
            action,
            http_enabled,
            &original.into(),
        )
    }

    pub(crate) fn prepare(
        service: &str,
        display_name: &str,
        action: &ApiActionSpec,
        http_enabled: bool,
        original: &Arc<serde_json::value::RawValue>,
    ) -> Self {
        let suffix = description_suffix(service, action);
        let description = Arc::new(Text::new(format!("{display_name}{suffix}")));
        let validation_error = validate_catalog_action(service, action).err().map(|e| e.0);
        let definition = |mode| {
            (validation_error.is_none() && action_eligible(action, mode))
                .then(|| action_definition(service, action, "", "", mode, OutputSchemas::On))
        };
        // Even with the HTTP listener disabled, retain its exact admission charge.
        let mut http = None;
        let http_bytes = definition(ProjectionMode::Http).map(|definition| {
            if !http_enabled {
                return wire::encoded_size(&definition);
            }
            let body = Body::action(definition, service, action, ProjectionMode::Http, original);
            let size = body.raw_bytes(OutputSchemas::On, None);
            http = Some(Arc::new(body));
            size
        });
        let stdio = definition(ProjectionMode::Stdio).map(|definition| {
            // Both modes relocate local references to the same path.
            let shared = http
                .as_deref()
                .and_then(Body::encoded_inputs)
                .unwrap_or(original);
            Arc::new(Body::action(
                definition,
                service,
                action,
                ProjectionMode::Stdio,
                shared,
            ))
        });
        Self {
            description,
            label_bytes: display_name.len(),
            data: Arc::new(ActionData {
                service: service.to_owned(),
                action: action.action.clone(),
                aggregate: tool_name(service, &action.action).into(),
                scoped: action.scoped_mcp_name.as_deref().map(Arc::from),
                validation_error,
                http_bytes,
                http,
                stdio,
            }),
        }
    }

    /// A rename changes only the escaped descriptions, charges and cursors.
    pub fn relabel(&self, display_name: &str) -> Self {
        let (old, suffix) = self.description.value.split_at(self.label_bytes);
        if display_name == old {
            return self.clone();
        }
        Self {
            data: self.data.clone(),
            description: Arc::new(Text::new(format!("{display_name}{suffix}"))),
            label_bytes: display_name.len(),
        }
    }

    fn name(&self, view: &McpView) -> Result<&Arc<str>, ProjectionError> {
        match view {
            McpView::Aggregate => Ok(&self.data.aggregate),
            McpView::Service(service) if service == &self.data.service => {
                self.data.scoped.as_ref().ok_or(VIEW_ERROR)
            }
            _ => Err(VIEW_ERROR),
        }
    }

    fn validate(&self) -> Result<(), ProjectionError> {
        if let Some(error) = self.data.validation_error {
            return Err(ProjectionError(error));
        }
        Ok(())
    }
}

const VIEW_ERROR: ProjectionError = ProjectionError(super::STDIO_VIEW_ERROR);

/// Helper metadata specific to one view. The constant output contracts
/// are independent of service names and do not retain any runtime state.
#[derive(Clone, Debug)]
pub struct PreparedHelpers(Arc<HelperSet>);

#[derive(Debug)]
struct HelperSet {
    view: McpView,
    http_bytes: Vec<usize>,
    http: Option<Vec<SelectedTool>>,
    stdio: Vec<SelectedTool>,
}

type HelperOutputs = [Arc<Payload>; NAMES.len()];

fn helper_outputs(mode: ProjectionMode) -> HelperOutputs {
    NAMES.map(|name| {
        let kind = HelperKind::from_name(name).expect("static helper name");
        Arc::new(Payload::new(&crate::output_schema::helper_output_schema(
            kind, mode,
        )))
    })
}

impl PreparedHelpers {
    /// Share each transport's helper outputs across all service views.
    pub fn new(view: &McpView, http_enabled: bool) -> Self {
        static HTTP: LazyLock<HelperOutputs> =
            LazyLock::new(|| helper_outputs(ProjectionMode::Http));
        static STDIO: LazyLock<HelperOutputs> =
            LazyLock::new(|| helper_outputs(ProjectionMode::Stdio));
        let prepare = |mode, outputs: &HelperOutputs| {
            helper_definitions_for_view(mode, view, OutputSchemas::Off)
                .into_iter()
                .map(|definition| {
                    let name = definition["name"].as_str().expect("helper name");
                    let index = NAMES.iter().position(|n| *n == name).expect("known helper");
                    SelectedTool::helper(definition, outputs[index].clone(), mode)
                })
                .collect::<Vec<_>>()
        };
        let http = http_enabled.then(|| prepare(ProjectionMode::Http, &HTTP));
        let http_bytes = match &http {
            Some(tools) => tools.iter().map(SelectedTool::raw_bytes).collect(),
            None => {
                // Count the HTTP helpers but retain no HTTP payloads.
                static OUTPUT_LENGTHS: LazyLock<[usize; NAMES.len()]> = LazyLock::new(|| {
                    NAMES.map(|name| {
                        let kind = HelperKind::from_name(name).expect("static helper");
                        wire::encoded_size(&crate::output_schema::helper_output_schema(
                            kind,
                            ProjectionMode::Http,
                        ))
                    })
                });
                helper_definitions_for_view(ProjectionMode::Http, view, OutputSchemas::Off)
                    .iter()
                    .map(|definition| {
                        let name = definition["name"].as_str().expect("helper name");
                        let index = NAMES.iter().position(|n| *n == name).expect("known helper");
                        wire::encoded_size(definition)
                            + wire::OUTPUT_FIELD.len()
                            + OUTPUT_LENGTHS[index]
                    })
                    .collect()
            }
        };
        Self(Arc::new(HelperSet {
            view: view.clone(),
            http_bytes,
            http,
            stdio: prepare(ProjectionMode::Stdio, &STDIO),
        }))
    }

    fn check(&self, actions: &[&PreparedAction], max_bytes: usize) -> Result<(), ProjectionError> {
        let scoped = self.0.view.service().is_some();
        let mut seen = BTreeSet::new();
        for action in actions {
            if !seen.insert((&action.data.service, &action.data.action)) {
                return Err(ProjectionError(
                    "runtime catalog has duplicate action identities",
                ));
            }
        }
        for mode in [ProjectionMode::Http, ProjectionMode::Stdio] {
            let mut budget = ProjectionBudget::new(max_bytes)?;
            match mode {
                ProjectionMode::Http => {
                    for &cost in &self.0.http_bytes {
                        budget.charge(cost)?;
                    }
                }
                ProjectionMode::Stdio => {
                    for tool in &self.0.stdio {
                        budget.charge(tool.raw_bytes())?;
                    }
                }
            }
            for action in actions {
                action.validate()?;
                let cost = match mode {
                    ProjectionMode::Http => action.data.http_bytes,
                    ProjectionMode::Stdio => action
                        .data
                        .stdio
                        .as_ref()
                        .map(|b| b.raw_bytes(OutputSchemas::On, None)),
                };
                if let Some(cost) = cost {
                    let name = action.name(&self.0.view)?;
                    // Aggregate exclusions still count, even if a different
                    // caller could remove the collision by hiding an action.
                    if scoped && scoped_name_issue(Some(name)).is_some() {
                        return Err(VIEW_ERROR);
                    }
                    // Both aggregate and valid scoped names need no JSON escapes.
                    budget.charge(cost + name.len() + action.description.charge)?;
                }
            }
        }
        Ok(())
    }
}

/// Validate the complete invoke catalog, including HTTP-ineligible actions
/// on stdio, in the same refusal order as the two full projections.
pub fn check_prepared_catalog<'a>(
    helpers: &PreparedHelpers,
    actions: impl Iterator<Item = &'a PreparedAction>,
    max_bytes: usize,
) -> Result<(), ProjectionError> {
    if helpers.0.view != McpView::Aggregate {
        return Err(VIEW_ERROR);
    }
    helpers.check(&actions.collect::<Vec<_>>(), max_bytes)
}

/// Preserve raw-name diagnostics for active actions. Disabled and uncompiled
/// actions still exist on the descriptor but are not part of the MCP view.
pub fn prepared_readiness<'a>(
    descriptor: &agent_access_provider::ServiceDescriptor,
    helpers: &PreparedHelpers,
    actions: impl Iterator<Item = &'a PreparedAction>,
    max_bytes: usize,
) -> ScopedMcpReadiness {
    let actions = actions.collect::<Vec<_>>();
    if descriptor.surface != agent_access_provider::ServiceSurface::Invoke
        || helpers.0.view.service() != Some(descriptor.service.as_str())
        || actions.is_empty()
    {
        return ScopedMcpReadiness::unavailable();
    }
    let active = actions
        .iter()
        .map(|action| action.data.action.as_str())
        .collect::<BTreeSet<_>>();
    let mut result = check_scoped_names(
        descriptor
            .actions
            .iter()
            .filter(|a| active.contains(a.action.as_str())),
    );
    if result.ready && helpers.check(&actions, max_bytes).is_err() {
        result.issue(ScopedMcpIssueCode::ProjectionBudget, &[]);
    }
    result
}

#[cfg(test)]
mod tests;

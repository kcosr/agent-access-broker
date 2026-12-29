//! Both MCP transports use the same caller-visible action and collision
//! index. Stdio needs no HTTP MCP session, including for continuation pages.
use super::*;
use crate::JsonDocument;
use crate::mcp::{
    McpView, OutputSchemas, PreparedRegistry, PreparedService, ProjectionError, ProjectionMode,
    STDIO_CURSOR_ERROR, STDIO_MAX_CATALOG_BYTES, STDIO_MAX_RESPONSE_BYTES, STDIO_PAGE_SIZE,
    STDIO_VIEW_ERROR, SelectedTool, StdioError, StdioFormat, StdioOperation, StdioReply,
    StdioRequest, StdioResult, StdioTarget, ToolTarget,
};

const UNAVAILABLE: ProjectionError = ProjectionError("action is not visible or does not exist");
const MISMATCH: ProjectionError =
    ProjectionError("discovery data changed between requests; retry discovery");
const TOO_LARGE: ProjectionError = ProjectionError("stdio response exceeds the 16 MiB limit");
const CURSOR: ProjectionError = ProjectionError(STDIO_CURSOR_ERROR);
const PURPOSE: &[u8] = b"agent-access-stdio-v1\0";

impl DiscoverySelection<'_> {
    /// Helper visibility can be broader than action visibility. Only agents
    /// eligible for the caller catalog can resolve provider tools.
    pub fn mcp_registry(
        &self,
        identity: &IdentityContext,
        services: &[SelectedService<'_>],
        view: &McpView,
        mode: ProjectionMode,
        schemas: OutputSchemas,
        preference: Option<OutputContentFormat>,
    ) -> Result<PreparedRegistry, ProjectionError> {
        let runtime = self.runtime();
        let visible = Self::allows_api_services(identity);
        let prepared = services
            .iter()
            .filter(|_| visible)
            .map(|selected| {
                let service = selected.descriptor.service.as_str();
                Some(PreparedService {
                    service,
                    scoped_mcp_ready: runtime.scoped_mcp_ready(service),
                    availability: selected.availability.as_ref().map(|status| status.state),
                    actions: selected
                        .actions
                        .iter()
                        .map(|action| runtime.prepared_mcp_action(service, &action.action))
                        .collect::<Option<Vec<_>>>()?,
                })
            })
            .collect::<Option<Vec<_>>>()
            .ok_or(MISMATCH)?;
        PreparedRegistry::select(
            runtime
                .prepared_mcp_helpers(view.service())
                .ok_or(ProjectionError(STDIO_VIEW_ERROR))?,
            view,
            prepared.into_iter(),
            mode,
            schemas,
            preference,
            match mode {
                ProjectionMode::Http => runtime.config().mcp.max_catalog_bytes,
                ProjectionMode::Stdio => STDIO_MAX_CATALOG_BYTES,
            },
        )
    }

    /// Select once after admission. Neither a successful resolve nor a
    /// continuation cursor grants authority for a future invocation.
    pub async fn stdio_document(
        &self,
        identity: &IdentityContext,
        context: Option<&ExecutionContext>,
        request: &StdioRequest,
    ) -> Result<JsonDocument, StdioError> {
        let services = match context {
            Some(context) => {
                self.services(identity, context, request.view.service())
                    .await
            }
            None => Vec::new(),
        };
        if let StdioOperation::Describe { service, action } = &request.operation {
            if !Self::allows_api_services(identity) {
                return Err(ProjectionError(
                    "action detail is unavailable in the caller-visible catalog; request service capabilities or refresh discovery",
                ).into());
            }
            let Some(entry) = services.iter().find(|s| s.descriptor.service == *service) else {
                return Err(StdioError::HiddenService(service.clone()));
            };
            if !entry.actions.iter().any(|a| a.action == *action) {
                return Err(UNAVAILABLE.into());
            }
        }
        let registry = self.mcp_registry(
            identity,
            &services,
            &request.view,
            ProjectionMode::Stdio,
            request.schemas,
            request.preference,
        )?;
        let result = match &request.operation {
            StdioOperation::List { cursor } => {
                return list(
                    &self.runtime().resource_cursor_key,
                    identity,
                    context,
                    request,
                    registry.tools(),
                    cursor.as_deref(),
                    STDIO_MAX_RESPONSE_BYTES,
                )
                .map_err(Into::into);
            }
            StdioOperation::Resolve { name } => {
                let target = match registry.resolve(name) {
                    None => StdioTarget::Unavailable,
                    Some(tool) => match tool.target() {
                        ToolTarget::Helper(kind) => StdioTarget::Helper(kind.as_str().to_owned()),
                        ToolTarget::Action { .. } => StdioTarget::Action(Box::new(
                            tool.stdio_action().ok_or(MISMATCH)?.clone(),
                        )),
                    },
                };
                StdioResult::Resolve {
                    name: name.clone(),
                    target,
                }
            }
            StdioOperation::Describe { service, action } => {
                let tool = registry.action_detail(service, action);
                let detail = self
                    .runtime()
                    .prepared_action_detail(
                        service,
                        action,
                        request.schemas == OutputSchemas::On && tool.is_none(),
                        request.preference,
                    )
                    .ok_or(UNAVAILABLE)?;
                if !detail.capability_matches() {
                    return Err(MISMATCH.into());
                }

                // Count the complete response with placeholders before
                // materializing either the single action or its tool schema.
                let mut extra = detail.len().checked_sub(1).ok_or(MISMATCH)?;
                let mut skeleton = json!({"service":service});
                if let Some(tool) = tool {
                    skeleton["mcpTool"] = Value::Null;
                    extra = extra
                        .saturating_add(tool.detail_lengths().0.checked_sub(4).ok_or(MISMATCH)?);
                } else if let Some(issue) = registry.action_unavailable(service, action) {
                    skeleton["mcpToolUnavailable"] = json!(issue.code.as_str());
                } else {
                    return Err(UNAVAILABLE.into());
                }
                let describe = |detail| StdioResult::<()>::Describe {
                    target_service: service.clone(),
                    action: action.clone(),
                    detail,
                };
                let base = envelope(&request.view, describe(skeleton))?.len();
                if base.saturating_add(extra) > STDIO_MAX_RESPONSE_BYTES {
                    return Err(TOO_LARGE.into());
                }
                describe(registry.describe_action(service, action, detail.into_value()))
            }
        };
        let bytes = envelope(&request.view, result)?;
        if bytes.len() > STDIO_MAX_RESPONSE_BYTES {
            return Err(TOO_LARGE.into());
        }
        let mut doc = JsonDocument::new();
        doc.push(bytes.into());
        Ok(doc)
    }
}

fn envelope(view: &McpView, result: StdioResult<()>) -> Result<Vec<u8>, ProjectionError> {
    serde_json::to_vec(&StdioReply {
        format: StdioFormat::V1,
        service: view.service().map(str::to_owned),
        result,
    })
    .map_err(|_| MISMATCH)
}

/// The fixed-width cursor only contains an authenticated offset. No identity
/// fields, credential restrictions or catalog fingerprint travel in the URL.
struct Binding<'a> {
    key: &'a DiscoveryCursorKey,
    data: Vec<u8>,
}

impl Binding<'_> {
    fn encode(&self, position: usize) -> String {
        let mut bytes = (position as u64).to_be_bytes().to_vec();
        bytes.extend_from_slice(
            &self
                .key
                .authenticate(PURPOSE, &self.data, position)
                .finalize()
                .into_bytes(),
        );
        URL_SAFE_NO_PAD.encode(bytes)
    }

    fn decode(&self, cursor: &str, total: usize) -> Result<usize, ProjectionError> {
        if cursor.len() > 64 {
            return Err(CURSOR);
        }
        let bytes = URL_SAFE_NO_PAD.decode(cursor).map_err(|_| CURSOR)?;
        let (index, mac) = bytes.split_first_chunk::<8>().ok_or(CURSOR)?;
        let offset = usize::try_from(u64::from_be_bytes(*index)).map_err(|_| CURSOR)?;
        if offset == 0 || offset >= total {
            return Err(CURSOR);
        }
        self.key
            .authenticate(PURPOSE, &self.data, offset)
            .verify_slice(mac)
            .map_err(|_| CURSOR)?;
        Ok(offset)
    }
}

fn list(
    key: &DiscoveryCursorKey,
    identity: &IdentityContext,
    context: Option<&ExecutionContext>,
    request: &StdioRequest,
    tools: &[SelectedTool],
    cursor: Option<&str>,
    limit: usize,
) -> Result<JsonDocument, ProjectionError> {
    // Fingerprint only when a continuation is needed. Every digest was
    // prepared without user state and includes the selected presentation.
    let binding = std::cell::LazyCell::new(|| {
        let mut hash = Sha256::new();
        for tool in tools {
            hash.update((tool.encoded_len() as u64).to_be_bytes());
            hash.update(tool.fingerprint());
        }
        // token_scopes is skipped by IdentitySourceAudit serialization.
        let data = serde_json::to_vec(&(
            identity,
            identity
                .source
                .as_ref()
                .and_then(|s| s.token_scopes.as_ref()),
            context,
            &request.view,
            request.schemas,
            request.preference,
            hash.finalize().as_slice(),
        ))
        .expect("serializable discovery selection");
        Binding { key, data }
    });
    let start = match cursor {
        Some(token) => binding.decode(token, tools.len())?,
        None => 0,
    };

    let frame = |next_cursor| {
        envelope(
            &request.view,
            StdioResult::List {
                tools: Vec::new(),
                next_cursor,
            },
        )
    };
    let mut wrapper = frame(None)?;
    let mut room = limit.checked_sub(wrapper.len()).ok_or(TOO_LARGE)?;
    let mut end = start;
    for tool in tools[start..].iter().take(STDIO_PAGE_SIZE) {
        let size = tool.encoded_len().saturating_add(usize::from(end != start));
        let Some(left) = room.checked_sub(size) else {
            break;
        };
        room = left;
        end += 1;
    }
    if end < tools.len() {
        // A cursor can force the page to end earlier. All cursor values
        // have the same JSON length, even across offset digit boundaries.
        let tentative = end;
        let with_cursor = frame(Some(binding.encode(end)))?;
        let overhead = with_cursor.len() - wrapper.len();
        while room < overhead && end > start {
            end -= 1;
            room += tools[end].encoded_len() + usize::from(end != start);
        }
        if end == start {
            return Err(TOO_LARGE);
        }
        wrapper = if tentative == end {
            with_cursor
        } else {
            frame(Some(binding.encode(end)))?
        };
    }

    // Only the empty tools array can contain [] in this typed envelope.
    // Service IDs and base64url cursors cannot contain either character.
    let at = wrapper
        .windows(2)
        .position(|w| w == b"[]")
        .ok_or(MISMATCH)?
        + 1;
    let mut doc = JsonDocument::new();
    doc.push(wrapper[..at].to_vec().into());
    for (i, tool) in tools[start..end].iter().enumerate() {
        if i != 0 {
            doc.literal(",");
        }
        doc.push(tool.encode().into());
    }
    doc.push(wrapper[at..].to_vec().into());
    if doc.len().is_none_or(|n| n > limit) {
        return Err(TOO_LARGE);
    }
    Ok(doc)
}

#[cfg(test)]
mod tests;

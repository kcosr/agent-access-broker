use super::*;
use agent_access_core::{
    ResourceAccessQuery,
    mcp::{HelperKind, OutputSchemas},
};
use serde_json::Map;

fn mcp_resource_type(
    args: &Map<String, Value>,
) -> Result<Option<agent_access_provider::ResourceType>, &'static str> {
    args.get("resourceType")
        .and_then(Value::as_str)
        .map(|value| {
            agent_access_provider::ResourceType::new(value).map_err(|_| "resourceType is invalid")
        })
        .transpose()
}

pub(super) async fn prepare(
    request: &Admitted,
    message: &Value,
    selection: &DiscoverySelection<'_>,
) -> Result<PreparedDiscovery, ErrorData> {
    let params = serde_json::from_value::<CallToolRequestParams>(message["params"].clone())
        .map_err(|_| ErrorData::invalid_params("Invalid discovery parameters", None))?;
    let args = params.arguments.unwrap_or_default();
    if params.name == "broker_whoami" && !request.identity.authenticated {
        return Err(ErrorData::invalid_params(
            "Broker authentication required",
            None,
        ));
    }
    // This hint retains clauses for a single target. The registry and the
    // helper's validated scope still determine whether it can be used.
    let inspect = match HelperKind::from_name(&params.name) {
        Some(HelperKind::ResourceAccessDescribe | HelperKind::ActionsList) => {
            args.get("service").and_then(Value::as_str)
        }
        _ => None,
    };
    let projection = Handler::project(request, selection, inspect).await?;
    let invalid = || ErrorData::invalid_params("Unknown or unavailable HTTP MCP tool", None);
    let tool = projection
        .registry
        .resolve(&params.name)
        .ok_or_else(invalid)?;
    let ToolTarget::Helper(helper) = tool.target() else {
        return Err(invalid());
    };
    let text = request.include_text_copy;
    if let Err(error) = tool.validate_helper_arguments(&args, &request.view) {
        return Ok(PreparedDiscovery::helper(Ok(output::message(
            &error.to_string(),
            text,
        ))));
    }
    Ok(
        match run(request, selection, &projection, *helper, args).await {
            Ok(reply) => reply,
            Err("resource_access_too_complex") if *helper == HelperKind::ResourceAccessDescribe => {
                PreparedDiscovery::helper(Ok(output::resource_access_too_complex(text)))
            }
            Err(message) => PreparedDiscovery::helper(Ok(output::message(message, text))),
        },
    )
}

const MISSING_SERVICE: &str = "Service is not visible or does not exist";

async fn run(
    request: &Admitted,
    selection: &DiscoverySelection<'_>,
    projection: &Projection<'_>,
    helper: HelperKind,
    args: Map<String, Value>,
) -> Result<PreparedDiscovery, &'static str> {
    let limit = selection.runtime().config().mcp.max_response_bytes;
    let text = request.include_text_copy;
    let prefix = args.get("prefix").and_then(Value::as_str);
    let service = || {
        args.get("service")
            .and_then(Value::as_str)
            .ok_or("Service is required")
    };
    let selected = || {
        let name = service()?;
        projection
            .services
            .iter()
            .find(|s| s.descriptor.service == name)
            .ok_or(MISSING_SERVICE)
    };
    let value = match helper {
        HelperKind::BrokerWhoami => {
            // Use this request's already authorized selection, including
            // unavailable services, without a second catalog or identity pass.
            const UNAVAILABLE: &str = "Broker access summary is unavailable";
            let service = request.view.service();
            let access = crate::handlers::data::caller_access(
                selection.runtime(),
                &request.identity,
                &request.context,
                service,
                &projection.services,
            )
            .await
            .map_err(|_| UNAVAILABLE)?;
            mcp::validate_caller_access(&access, &request.identity.principal, service)
                .map_err(|_| UNAVAILABLE)?;
            serde_json::to_value(access).map_err(|_| UNAVAILABLE)?
        }
        HelperKind::ServicesList => {
            let mut services = projection
                .services
                .iter()
                .filter(|s| prefix.is_none_or(|p| s.descriptor.service.starts_with(p)))
                .collect::<Vec<_>>();
            services.sort_unstable_by_key(|s| s.descriptor.service.as_str());
            json!({"services":services.into_iter().map(SelectedService::summary).collect::<Vec<_>>()})
        }
        HelperKind::ServicesDescribe => {
            let selected = selected()?;
            let service = selected.prepared().ok_or(MISSING_SERVICE)?;
            if service.actions.len() != selected.actions.len() {
                return Err(MISSING_SERVICE);
            }
            let mut extra = output::ExtraBytes::default();
            for (action, bytes) in selected.actions.iter().zip(&service.actions) {
                let escaped = selection
                    .runtime()
                    .prepared_capability_escaped_len(&service.service, &action.action)
                    .ok_or(MISSING_SERVICE)?;
                extra.add(bytes.encoded_len(), escaped)?;
            }
            let commas = service.actions.len().saturating_sub(1);
            extra.add(commas, commas)?;
            return Ok(PreparedDiscovery::ServiceDetail(Box::new(PendingDetail {
                service,
                extra,
                runtime: selection.runtime().clone(),
            })));
        }
        HelperKind::ActionsDescribe => {
            let selected = selected()?;
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .ok_or("Action is required")?;
            if !selected.actions.iter().any(|a| a.action == action) {
                return Err("Action is not visible or does not exist");
            }
            return Ok(PreparedDiscovery::helper(Ok(action_detail(
                request,
                selection,
                &projection.registry,
                &selected.descriptor.service,
                action,
            )?)));
        }
        HelperKind::ResourceAccessDescribe => {
            service()?;
            let discovery = projection.discovery.as_ref().ok_or(MISSING_SERVICE)?;
            let page = discovery.resource_access(&ResourceAccessQuery {
                action: args
                    .get("action")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                resource_type: mcp_resource_type(&args)?,
                prefix: prefix.map(str::to_owned),
                limit: args
                    .get("limit")
                    .and_then(Value::as_u64)
                    .map(|v| v as usize),
                cursor: args
                    .get("cursor")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            })?;
            let bytes = crate::bounded_json::serialize(
                &page,
                agent_access_core::RESOURCE_ACCESS_MAX_RESPONSE_BYTES,
            )
            .map_err(|error| match error {
                crate::bounded_json::Error::TooLarge => "resource_access_too_complex",
                crate::bounded_json::Error::Serialization => {
                    "Cannot encode resource access discovery"
                }
            })?;
            serde_json::from_slice(&bytes).map_err(|_| "Cannot encode resource access discovery")?
        }
        HelperKind::ActionsList => {
            selected()?; // Ordinary action listings exclude gateways.
            let discovery = projection.discovery.as_ref().ok_or(MISSING_SERVICE)?;
            serde_json::to_value(discovery.actions(
                args.get("resource").and_then(Value::as_str),
                mcp_resource_type(&args)?.as_ref(),
                prefix,
            )?)
            .map_err(|_| "Cannot encode action discovery")?
        }
    };
    let result = if helper == HelperKind::ResourceAccessDescribe {
        output::resource_access_result(value, limit, text)
    } else {
        output::result(value, false, limit, text).map_err(|_| output::DISCOVERY_TOO_LARGE)?
    };
    Ok(PreparedDiscovery::helper(Ok(result)))
}

fn action_detail(
    request: &Admitted,
    selection: &DiscoverySelection<'_>,
    registry: &PreparedRegistry,
    service: &str,
    action: &str,
) -> Result<CallToolResult, &'static str> {
    const UNAVAILABLE: &str = "Action detail is unavailable in caller catalog; retry discovery";
    if !DiscoverySelection::allows_api_services(&request.identity) {
        return Err(UNAVAILABLE);
    }
    let runtime = selection.runtime();
    let tool = registry.action_detail(service, action);
    let detail = runtime
        .prepared_action_detail(
            service,
            action,
            request.output_schemas == OutputSchemas::On && tool.is_none(),
            request.preferred_output_content_format,
        )
        .ok_or(UNAVAILABLE)?;
    if !detail.capability_matches() {
        return Err("Discovery changed; retry discovery");
    }
    // Merge the nonempty prepared JSON object with these dynamic members.
    // One comma replaces their adjoining braces. The tool replaces the four
    // literal bytes of null in the small skeleton before delivery.
    let mut skeleton = json!({"service":service});
    let mut extra = output::ExtraBytes {
        raw: detail.len().checked_sub(1).ok_or(UNAVAILABLE)?,
        escaped: detail.escaped_len().checked_sub(1).ok_or(UNAVAILABLE)?,
    };
    if let Some(tool) = tool {
        skeleton["mcpTool"] = Value::Null;
        let (raw, escapes) = tool.detail_lengths();
        let added = raw.checked_sub(4).ok_or(UNAVAILABLE)?;
        extra.add(
            added,
            added
                .checked_add(escapes)
                .ok_or(output::DISCOVERY_TOO_LARGE)?,
        )?;
    } else if let Some(issue) = registry.action_unavailable(service, action) {
        skeleton["mcpToolUnavailable"] = json!(issue.code.as_str());
    }
    Ok(output::detail(
        skeleton,
        extra,
        runtime.config().mcp.max_response_bytes,
        request.include_text_copy,
        |_| Some(registry.describe_action(service, action, detail.into_value())),
    ))
}

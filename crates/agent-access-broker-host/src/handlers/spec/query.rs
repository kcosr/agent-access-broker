//! Parse the raw query exactly once. An operation with a misspelled or
//! repeated field must never fall through to the ordinary catalog.
use super::SpecQuery;
use crate::handlers::data::projection_fields;
use agent_access_core::mcp::{McpView, OutputSchemas, STDIO_FORMAT, StdioOperation, StdioRequest};
use agent_access_provider::{
    is_action_name, is_service_name, presentation::OUTPUT_CONTENT_FORMATS,
};

impl SpecQuery {
    pub(super) fn parse(raw: Option<&str>, document: &str) -> Result<Self, &'static str> {
        let mut fields = projection_fields(
            raw,
            &["format", "auth", "visibility"],
            &[
                "op",
                "service",
                "outputSchemas",
                "preferredOutputContentFormat",
                "name",
                "cursor",
                "targetService",
                "action",
            ],
        )?;
        let format = fields.remove("format");
        let mut query = SpecQuery {
            auth: fields.remove("auth"),
            visibility: fields.remove("visibility"),
            stdio: None,
        };
        match format.as_deref().unwrap_or("json") {
            "json" if fields.is_empty() => return Ok(query),
            "json" => return Err("unexpected JSON specification option"),
            STDIO_FORMAT if document == "catalog" => {}
            _ => return Err("unsupported specification format"),
        }
        if query.auth.is_some() || query.visibility.as_deref().is_some_and(|v| v != "caller") {
            return Err("stdio-v1 requires the caller view without auth options");
        }
        let view = match fields.remove("service") {
            None => McpView::Aggregate,
            Some(service) if is_service_name(&service) => McpView::Service(service),
            _ => return Err("invalid service"),
        };
        let schemas = fields
            .remove("outputSchemas")
            .as_deref()
            .and_then(OutputSchemas::parse)
            .ok_or("outputSchemas must be on or off")?;
        let preference = fields
            .remove("preferredOutputContentFormat")
            .map(|value| {
                OUTPUT_CONTENT_FORMATS
                    .iter()
                    .copied()
                    .find(|f| f.as_str() == value)
                    .ok_or("invalid preferredOutputContentFormat")
            })
            .transpose()?;
        let operation = match fields.remove("op").as_deref() {
            Some("list") => StdioOperation::List {
                cursor: fields.remove("cursor"),
            },
            Some("resolve") => StdioOperation::Resolve {
                name: fields.remove("name").ok_or("resolve requires a name")?,
            },
            Some("describe") => {
                let service = fields
                    .remove("targetService")
                    .filter(|s| is_service_name(s))
                    .ok_or("describe requires a targetService")?;
                let action = fields
                    .remove("action")
                    .filter(|a| is_action_name(a))
                    .ok_or("describe requires an action")?;
                if view.service().is_some_and(|s| s != service) {
                    return Err("service is outside this MCP view");
                }
                StdioOperation::Describe { service, action }
            }
            _ => return Err("stdio-v1 requires op=list, resolve or describe"),
        };
        if !fields.is_empty() {
            return Err("unexpected option for this stdio operation");
        }
        query.stdio = Some(StdioRequest {
            view,
            schemas,
            preference,
            operation,
        });
        Ok(query)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stdio_options_belong_only_to_the_caller_catalog_and_selected_operation() {
        let query = "format=stdio-v1&op=list&outputSchemas=off";
        let plain =
            SpecQuery::parse(Some("additional=&auth=omit&format=json&"), "catalog").unwrap();
        assert_eq!(plain.auth.as_deref(), Some("omit"));
        assert!(plain.stdio.is_none());
        assert!(SpecQuery::parse(Some(&format!("additional=x&{query}")), "catalog").is_err());
        for doc in ["openapi.json", "send-schema.json"] {
            assert!(SpecQuery::parse(Some(query), doc).is_err());
        }
        for extra in [
            "&auth=false",
            "&visibility=all",
            "&name=read",
            "&action=read",
            "&service=one&service=two",
            "&foo=value",
            "&cursor=",
            "&format=json",
            "&%6fp=list",
            "&preferredOutputContentFormat=bad",
        ] {
            assert!(
                SpecQuery::parse(Some(&format!("{query}{extra}")), "catalog").is_err(),
                "{extra}"
            );
        }
        for fields in [
            "op=list",
            "format=stdio-v1",
            "format=stdio-v1&op=list",
            "format=stdio-v1&op=resolve&outputSchemas=on",
            "format=stdio-v1&op=describe&outputSchemas=off&service=a&targetService=b&action=x",
        ] {
            assert!(
                SpecQuery::parse(Some(fields), "catalog").is_err(),
                "{fields}"
            );
        }
        assert!(
            SpecQuery::parse(Some(query), "catalog")
                .unwrap()
                .stdio
                .is_some()
        );
        assert!(
            SpecQuery::parse(Some("format=json&visibility=caller"), "catalog")
                .unwrap()
                .stdio
                .is_none()
        );
    }
}

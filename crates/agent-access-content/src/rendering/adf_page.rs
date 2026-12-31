//! ADF rules specific to the current Confluence page. Both readable selection
//! and optional inspection visit exactly one branch of each extension.
use super::*;
mod source;
use source::page_source;

const CORE: &str = "com.atlassian.confluence.macro.core";
const MIGRATION: &str = "com.atlassian.confluence.migration";

/// Names must be validated by the provider and consumed by at least one
/// eligible occurrence. Native ADF has no substitutions.
pub fn select_confluence_page_adf_bounded_with_budget(
    source: &str,
    format: OutputContentFormat,
    max_source_bytes: u64,
    max_output_bytes: u64,
    budget: &mut RenderBudget,
    names: &BTreeMap<String, String>,
) -> Result<SelectedContent, ContentRenderError> {
    if format == OutputContentFormat::Adf {
        if !names.is_empty() {
            return Err(ContentRenderError::MalformedDocument);
        }
        return select_confluence_adf_bounded_with_budget(
            source,
            format,
            max_source_bytes,
            max_output_bytes,
            budget,
        );
    }
    let (value, _) = render_adf_document(
        &page_source(source, max_source_bytes)?,
        format,
        max_source_bytes,
        max_output_bytes,
        DEFAULT_RENDER_LIMITS,
        budget,
        Some(PageState::render(names)),
    )?;
    selected_text(format, value)
}

/// Inspect the same source in plain text with a separate budget. The caller
/// supplies the Atlassian account validator shared with the directory client.
pub fn inspect_confluence_page_adf(
    source: &str,
    max_source_bytes: u64,
    valid_account: fn(&str) -> bool,
) -> Result<ConfluencePageInspection, ContentRenderError> {
    let (_, inspection) = render_adf_document(
        &page_source(source, max_source_bytes)?,
        OutputContentFormat::Text,
        max_source_bytes,
        max_source_bytes,
        DEFAULT_RENDER_LIMITS,
        &mut RenderBudget::default(),
        Some(PageState::inspect(valid_account)),
    )?;
    inspection.ok_or(ContentRenderError::MalformedDocument)
}

pub(super) fn cell_kind(cell: &Value) -> CellKind {
    if ["colspan", "rowspan"].iter().any(|span| {
        cell.get("attrs")
            .and_then(|attrs| attrs.get(span))
            .is_some_and(|n| n.as_u64() != Some(1))
    }) {
        return CellKind::Invalid;
    }
    match cell.get("type").and_then(Value::as_str) {
        Some("tableHeader") => CellKind::Header,
        Some("tableCell") => CellKind::Data,
        _ => CellKind::Invalid,
    }
}

impl<'a> AdfRenderer<'a> {
    fn page_state(&mut self) -> &mut PageState<'a> {
        self.page.as_mut().expect("current page traversal")
    }

    pub(super) fn render_page_node(
        &mut self,
        kind: &str,
        object: &Map<String, Value>,
        attrs: Option<&Map<String, Value>>,
        children: Option<&[Value]>,
        depth: usize,
    ) -> Result<BoundedString, ContentRenderError> {
        match kind {
            "extension" | "bodiedExtension" | "inlineExtension" => {
                self.page_state().non_key();
                let extension = attr_string(attrs, "extensionType");
                let key = attr_string(attrs, "extensionKey");
                let children = children.unwrap_or_default();
                let params = attrs.and_then(|attrs| attrs.get("parameters"));
                self.add_work(3)?;
                match (kind, extension, key) {
                    ("extension", Some(MIGRATION), Some("legacy-content")) => {
                        return self.render_legacy(params, children, depth);
                    }
                    ("bodiedExtension", Some(CORE), Some("details")) => {
                        return self.render_page_details(params, children, depth);
                    }
                    (_, Some(CORE), Some("detailssummary")) => {
                        return self.unsupported_page_content();
                    }
                    _ if children.is_empty() => return self.unsupported_page_content(),
                    _ => {}
                }
            }
            "mention" => return self.render_page_mention(attrs),
            "hardBreak" => self.page_state().hard_break(),
            "text" => {
                let text = self.render_text(object)?;
                self.page_state().text(text.as_str());
                return Ok(text);
            }
            "status" | "date" | "emoji" | "inlineCard" | "blockCard" | "media" | "mediaInline"
            | "rule" | "codeBlock" => {
                let text = self.render_contents(kind, object, attrs, children, depth)?;
                if text.is_empty() && kind != "codeBlock" {
                    return self.unsupported_page_content();
                }
                let state = self.page_state();
                state.non_key();
                if kind == "codeBlock" {
                    state.line_break();
                }
                state.text(text.as_str());
                if kind == "codeBlock" {
                    state.line_break();
                }
                return Ok(text);
            }
            "doc" | "paragraph" | "heading" | "blockquote" | "bulletList" | "orderedList"
            | "listItem" | "table" | "tableRow" | "tableHeader" | "tableCell" | "taskItem"
            | "decisionItem" | "expand" | "nestedExpand" | "panel" | "taskList"
            | "decisionList" | "mediaGroup" | "mediaSingle" | "layoutSection" | "layoutColumn" => {}
            _ if children.is_none_or(<[_]>::is_empty) => return self.unsupported_page_content(),
            _ => self.page_state().non_key(),
        }
        // Only recognized transparent wrappers pass a table through to the
        // current macro. Other wrappers may still contain independent macros.
        let opaque = !matches!(kind, "doc" | "layoutSection" | "layoutColumn" | "table");
        let block = matches!(
            kind,
            "paragraph" | "heading" | "listItem" | "taskItem" | "decisionItem"
        );
        if opaque {
            self.page_state().block_tables();
        }
        if block {
            self.page_state().line_break();
        }
        let result = self.render_contents(kind, object, attrs, children, depth)?;
        if block {
            self.page_state().line_break();
        }
        if opaque {
            self.page_state().allow_tables();
        }
        Ok(result)
    }

    fn unsupported_page_content(&mut self) -> Result<BoundedString, ContentRenderError> {
        self.page_state().unsupported();
        self.fragment("[unsupported content]")
    }

    fn render_legacy(
        &mut self,
        params: Option<&Value>,
        children: &[Value],
        depth: usize,
    ) -> Result<BoundedString, ContentRenderError> {
        if !children.is_empty() {
            return self.render_blocks(children, depth);
        }
        self.add_work(4)?;
        if let Some(doc) = params.and_then(|params| params.get("nestedContent"))
            && doc.get("type").and_then(Value::as_str) == Some("doc")
            && doc.get("version").and_then(Value::as_u64) == Some(1)
            && doc
                .get("content")
                .and_then(Value::as_array)
                .is_some_and(|items| !items.is_empty())
        {
            let checkpoint = self.page_state().checkpoint();
            match self.render_node(doc, depth + 1) {
                // Validity depends on the source, even when a renderer
                // produces no characters for the nonempty document.
                Ok(body) => return Ok(body),
                Err(ContentRenderError::MalformedDocument) => {
                    self.page_state().rollback(checkpoint);
                }
                Err(error) => return Err(error),
            }
        }
        self.page_state().partial();
        self.page_state().unsupported();
        self.fragment("[unsupported legacy content]")
    }

    fn render_page_details(
        &mut self,
        params: Option<&Value>,
        children: &[Value],
        depth: usize,
    ) -> Result<BoundedString, ContentRenderError> {
        self.add_work(5)?;
        let Some((id, hidden)) = details_params(params) else {
            self.page_state().partial();
            self.page_state().text("[unsupported page properties]");
            return self.fragment("[unsupported page properties]");
        };
        if hidden {
            self.page_state().hidden();
            self.page_state().text("[hidden page properties]");
            return self.fragment("[hidden page properties]");
        }
        self.page_state().start_details(id);
        let mut output = self.render_blocks(children, depth)?;
        if self.page_state().end_details() {
            output.push_joined("[unsupported page properties]", "\n\n")?;
        }
        Ok(output)
    }

    fn render_page_mention(
        &mut self,
        attrs: Option<&Map<String, Value>>,
    ) -> Result<BoundedString, ContentRenderError> {
        self.add_work(4)?;
        let id = account_id(attrs);
        if let Some(label) =
            attr_string(attrs, "text").filter(|text| !matches!(text.trim(), "" | "@"))
        {
            self.page_state().mention(id, Some(label));
            return self.fragment_for_format(label);
        }
        let label = attr_string(attrs, "displayName")
            .map(|s| s.trim().trim_start_matches('@').trim_start())
            .filter(|s| !s.is_empty())
            .map(|s| format!("@{s}"));
        let name = self.page_state().mention(id, label.as_deref());
        if let Some(label) = label {
            self.fragment_for_format(&label)
        } else if let Some(name) = name {
            self.fragment_for_format(&format!("@{name}"))
        } else {
            self.fragment("[user]")
        }
    }
}

fn details_params(params: Option<&Value>) -> Option<(Option<&str>, bool)> {
    let Some(params) = params.filter(|v| !v.is_null()) else {
        return Some((None, false));
    };
    let Some(values) = params
        .as_object()?
        .get("macroParams")
        .filter(|v| !v.is_null())
    else {
        return Some((None, false));
    };
    let values = values.as_object()?;
    let hidden = match values.get("hidden") {
        None | Some(Value::Null) => false,
        Some(Value::Object(flag)) if flag.is_empty() => false,
        Some(Value::Object(flag)) => match flag.get("value")? {
            Value::Null if flag.len() == 1 => false,
            Value::String(value) => page::hidden_flag(value)?,
            _ => return None,
        },
        _ => return None,
    };
    let id = match values.get("id") {
        None | Some(Value::Null) => None,
        Some(id) => match id.as_object()?.get("value") {
            None | Some(Value::Null) => None,
            Some(value) => Some(value.as_str()?),
        },
    };
    Some((id, hidden))
}

fn account_id(attrs: Option<&Map<String, Value>>) -> Option<&str> {
    let attrs = attrs?;
    if attrs
        .get("userType")
        .is_some_and(|kind| kind.as_str() != Some("DEFAULT"))
    {
        return None;
    }
    let id = attrs.get("id")?.as_str()?;
    let collection = ["all", "here", "everyone"]
        .iter()
        .any(|s| id.eq_ignore_ascii_case(s))
        || id.split_once(':').is_some_and(|(prefix, _)| {
            prefix.eq_ignore_ascii_case("group") || prefix.eq_ignore_ascii_case("team")
        });
    (!collection).then_some(id)
}

#[cfg(test)]
mod tests;

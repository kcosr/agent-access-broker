//! Blog and comment storage keeps ordinary formatting. Inspect and substitute
//! through the same strict traversal, suppressing observation below any
//! element whose visible children cannot be identified unambiguously.

use super::*;
use page::MAX_CANDIDATES;

/// The eligible directory candidates in one returned blog or comment body.
#[derive(Default)]
pub struct ConfluenceStorageMentions {
    /// IDs in first eligible occurrence order within this body.
    pub candidates: Vec<String>,
    /// Another eligible ID would have exceeded the response-wide batch cap.
    pub candidates_limited: bool,
}

/// Inspect one authorized source with a shared request budget. Pass the
/// distinct IDs already retained from preceding bodies in `previous`. Once
/// full, the batch still recognizes later occurrences of those IDs.
pub fn inspect_confluence_storage_mentions(
    source: &str,
    format: OutputContentFormat,
    max_source_bytes: u64,
    budget: &mut RenderBudget,
    valid_account: fn(&str) -> bool,
    previous: &[String],
) -> Result<ConfluenceStorageMentions, ContentRenderError> {
    let format = match format {
        OutputContentFormat::Storage => OutputContentFormat::Text,
        OutputContentFormat::Text | OutputContentFormat::Markdown => format,
        _ => return Err(ContentRenderError::UnsupportedFormat),
    };
    let mut result = ConfluenceStorageMentions::default();
    let tracker = MentionTracker::Inspect {
        result: &mut result,
        valid_account,
        previous,
        remaining: MAX_CANDIDATES
            .checked_sub(previous.len())
            .ok_or(ContentRenderError::MalformedDocument)?,
    };
    let (projected, _) = render_storage_fragment(
        source,
        format,
        max_source_bytes,
        max_source_bytes,
        DEFAULT_RENDER_LIMITS,
        budget,
        StoragePass::Mentions(tracker),
    )?;
    // HTML repairs can change otherwise readable content. Decline the
    // optional batch before publishing any candidates if the two trees
    // produce different output, even on an earlier or later comment.
    let ordinary = render_confluence_storage_with_limits_and_budget(
        source,
        format,
        max_source_bytes,
        max_source_bytes,
        DEFAULT_RENDER_LIMITS,
        budget,
    )?;
    if projected != ordinary {
        return Err(ContentRenderError::MalformedDocument);
    }
    Ok(result)
}

/// Apply a body-local subset of the provider's validated directory results.
/// The provider has checked projection parity during inspection. Every hint
/// must be used at an eligible occurrence in this exact source.
pub fn select_confluence_storage_with_mentions_bounded_with_budget(
    source: &str,
    format: OutputContentFormat,
    max_source_bytes: u64,
    max_output_bytes: u64,
    budget: &mut RenderBudget,
    names: &BTreeMap<String, String>,
) -> Result<SelectedContent, ContentRenderError> {
    if names.is_empty() {
        return select_confluence_storage_bounded_with_budget(
            source,
            format,
            max_source_bytes,
            max_output_bytes,
            budget,
        );
    }
    if format == OutputContentFormat::Storage || names.len() > MAX_CANDIDATES {
        return Err(ContentRenderError::MalformedDocument);
    }
    let (value, _) = render_storage_fragment(
        source,
        format,
        max_source_bytes,
        max_output_bytes,
        DEFAULT_RENDER_LIMITS,
        budget,
        StoragePass::Mentions(MentionTracker::Render {
            names,
            used: Vec::new(),
        }),
    )?;
    selected_text(format, value)
}

pub(super) enum MentionTracker<'a> {
    Inspect {
        result: &'a mut ConfluenceStorageMentions,
        valid_account: fn(&str) -> bool,
        previous: &'a [String],
        remaining: usize,
    },
    Render {
        names: &'a BTreeMap<String, String>,
        used: Vec<&'a str>,
    },
}

impl<'a> MentionTracker<'a> {
    fn user(&mut self, target: &Handle) -> Option<&'a str> {
        let NodeData::Element { attrs, .. } = &target.data else {
            return None;
        };
        let attrs = attrs.borrow();
        if !target.children.borrow().is_empty()
            || hidden(&attrs)
            || attr_value(&attrs, "ri:display-name").is_some_and(|s| !blank(s))
        {
            return None;
        }
        let id = storage_account_id(&attrs)?;
        match self {
            Self::Inspect {
                result,
                valid_account,
                previous,
                remaining,
            } => {
                if !valid_account(id) || result.candidates.iter().any(|v| v == id) {
                    return None;
                }
                if !previous.iter().any(|v| v == id) {
                    if *remaining == 0 {
                        result.candidates_limited = true;
                        return None;
                    }
                    *remaining -= 1;
                }
                result.candidates.push(id.to_owned());
                None
            }
            Self::Render { names, used } => {
                let (key, name) = names.get_key_value(id)?;
                if !used.contains(&key.as_str()) {
                    used.push(key);
                }
                Some(name)
            }
        }
    }

    pub(super) fn finish(self) -> Result<(), ContentRenderError> {
        if let Self::Render { names, used } = self
            && used.len() != names.len()
        {
            return Err(ContentRenderError::MalformedDocument);
        }
        Ok(())
    }
}

fn blank(value: &str) -> bool {
    matches!(value.trim(), "" | "@")
}

pub(super) fn hidden(attrs: &[html5ever::Attribute]) -> bool {
    attr_value(attrs, "hidden").is_some()
        || attr_value(attrs, "aria-hidden").is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
}

// Only supported prose containers propagate the tracker. In particular,
// links, images, macros (including details), code and unknown wrappers
// never pass it to descendants chosen by the ordinary recursive renderer.
pub(super) fn prose(name: &str, attrs: &[html5ever::Attribute]) -> bool {
    if hidden(attrs) {
        return false;
    }
    match name {
        "html"
        | "div"
        | "article"
        | "section"
        | "header"
        | "footer"
        | "main"
        | "aside"
        | "nav"
        | "p"
        | "h1"
        | "h2"
        | "h3"
        | "h4"
        | "h5"
        | "h6"
        | "blockquote"
        | "ul"
        | "ol"
        | "li"
        | "table"
        | "thead"
        | "tbody"
        | "tfoot"
        | "tr"
        | "th"
        | "td"
        | "ac:inline-comment-marker" => true,
        "a" | "code" | "img" => false,
        _ => html_inline_element(name),
    }
}

impl StorageRenderer<'_> {
    pub(super) fn render_mention_boundary(
        &mut self,
        node: &Handle,
        depth: usize,
        name: &str,
    ) -> Result<BoundedString, ContentRenderError> {
        let mut tracker = self.mentions.take().expect("active mention traversal");
        let resolved = match name {
            "ri:user" => tracker.user(node),
            "ac:link" => self
                .direct_user_link(node, depth)?
                .and_then(|target| tracker.user(&target)),
            _ => None,
        };
        let result = match resolved {
            Some(label) => self.render_named_fallback("user", Some(label)),
            None => self.render_storage_node(node, depth),
        };
        self.mentions = Some(tracker);
        result
    }

    // Defer observation until every sibling is checked. A later second
    // target, hidden label or nested link must leave no speculative ID.
    fn direct_user_link(
        &mut self,
        node: &Handle,
        depth: usize,
    ) -> Result<Option<Handle>, ContentRenderError> {
        if let NodeData::Element { attrs, .. } = &node.data
            && hidden(&attrs.borrow())
        {
            return Ok(None);
        }
        let mut target = None;
        let mut has_body = false;
        for child in node.children.borrow().iter() {
            self.visit_node(depth + 1)?;
            match &child.data {
                NodeData::Text { contents } if contents.borrow().trim().is_empty() => {}
                NodeData::Element { name, .. }
                    if target.is_none() && name.local.as_ref() == "ri:user" =>
                {
                    target = Some(child.clone());
                }
                NodeData::Element { name, attrs, .. }
                    if !has_body
                        && matches!(
                            name.local.as_ref(),
                            "ac:link-body" | "ac:plain-text-link-body"
                        )
                        && !hidden(&attrs.borrow()) =>
                {
                    has_body = true;
                    let contents = child.children.borrow();
                    if !contents.is_empty() {
                        self.visit_node(depth + 2)?;
                        if contents.len() != 1
                            || !matches!(&contents[0].data, NodeData::Text { contents } if blank(&contents.borrow()))
                        {
                            return Ok(None);
                        }
                    }
                }
                _ => return Ok(None),
            }
        }
        Ok(target)
    }
}

#[cfg(test)]
mod tests;

//! Current-page storage selection and inspection use the same html5ever tree
//! traversal. Other storage consumers retain their existing presentation.

use super::*;

// html5ever normally repairs HTML by closing paragraphs before tables and
// moving invalid table children elsewhere in the tree. That can move a user
// outside a hidden macro or parameter. Parse paired HTML tags as ordinary
// elements in page mode. No HTML element starts with z, including raw text
// and void elements. Charge one byte per prefix, including original z names.
const TAG_PREFIX: &str = "z";

pub(super) fn tag_prefix(name: &str, page: bool) -> &'static str {
    if page
        && !name.contains(':')
        && !is_html_void_element(name)
        && !is_raw_text_storage_element(name)
        && !name.eq_ignore_ascii_case("plaintext")
    {
        TAG_PREFIX
    } else {
        ""
    }
}

pub(super) fn tag_name(name: &str, page: bool) -> &str {
    if page && !name.contains(':') {
        name.strip_prefix(TAG_PREFIX).unwrap_or(name)
    } else {
        name
    }
}

// A comment marker carries inline content. Other namespaces may contain
// hidden bodies, alternate branches, parameters or reference metadata.
pub(super) fn opaque_inline(name: &str) -> bool {
    name.contains(':') && name != "ac:inline-comment-marker"
}

/// Apply provider-validated names to eligible page mentions. Native storage
/// retains its exact bytes and never accepts directory hints.
pub fn select_confluence_page_storage_bounded_with_budget(
    source: &str,
    format: OutputContentFormat,
    max_source_bytes: u64,
    max_output_bytes: u64,
    budget: &mut RenderBudget,
    names: &BTreeMap<String, String>,
) -> Result<SelectedContent, ContentRenderError> {
    if format == OutputContentFormat::Storage {
        if !names.is_empty() {
            return Err(ContentRenderError::MalformedDocument);
        }
        return select_confluence_storage_bounded_with_budget(
            source,
            format,
            max_source_bytes,
            max_output_bytes,
            budget,
        );
    }
    let (value, _) = render_storage_fragment(
        source,
        format,
        max_source_bytes,
        max_output_bytes,
        DEFAULT_RENDER_LIMITS,
        budget,
        Some(PageState::render(names)),
    )?;
    selected_text(format, value)
}

/// Collect visible properties and account candidates under a fresh budget,
/// using the caller's shared Atlassian account validator.
pub fn inspect_confluence_page_storage(
    source: &str,
    max_source_bytes: u64,
    valid_account: fn(&str) -> bool,
) -> Result<ConfluencePageInspection, ContentRenderError> {
    let (_, inspection) = render_storage_fragment(
        source,
        OutputContentFormat::Text,
        max_source_bytes,
        max_source_bytes,
        DEFAULT_RENDER_LIMITS,
        &mut RenderBudget::default(),
        Some(PageState::inspect(valid_account)),
    )?;
    inspection.ok_or(ContentRenderError::MalformedDocument)
}

pub(super) fn is_inline(node: &Handle) -> bool {
    let NodeData::Element { name, attrs, .. } = &node.data else {
        return false;
    };
    match tag_name(name.local.as_ref(), true) {
        "ac:macro" | "ac:structured-macro" => {
            attr_value(&attrs.borrow(), "ac:name") == Some("status")
        }
        "ac:link"
        | "ac:image"
        | "ac:inline-comment-marker"
        | "ri:user"
        | "ri:attachment"
        | "ri:page"
        | "ri:blog-post"
        | "time" => true,
        _ => false,
    }
}

pub(super) fn is_primary_container(node: &Handle) -> bool {
    matches!(&node.data, NodeData::Element { name,.. }
        if matches!(tag_name(name.local.as_ref(), true),
            "ac:adf-node" | "ac:layout" | "ac:layout-section" | "ac:layout-cell" | "div" | "section"))
}

pub(super) fn cell_kind(cell: &Handle) -> CellKind {
    let NodeData::Element { name, attrs, .. } = &cell.data else {
        return CellKind::Invalid;
    };
    let attrs = attrs.borrow();
    if ["rowspan", "colspan"]
        .iter()
        .any(|name| attr_value(&attrs, name).is_some_and(|value| value.trim() != "1"))
    {
        CellKind::Invalid
    } else if tag_name(name.local.as_ref(), true) == "th" {
        CellKind::Header
    } else {
        CellKind::Data
    }
}

impl<'a> StorageRenderer<'a> {
    fn page_state(&mut self) -> &mut PageState<'a> {
        self.page.as_mut().expect("current page traversal")
    }

    pub(super) fn unsupported_storage_content(
        &mut self,
    ) -> Result<BoundedString, ContentRenderError> {
        if let Some(page) = self.page.as_mut() {
            page.unsupported();
        }
        self.fragment("[unsupported content]")
    }

    pub(super) fn render_page_element(
        &mut self,
        node: &Handle,
        depth: usize,
        name: &str,
        attrs: &[html5ever::Attribute],
    ) -> Result<BoundedString, ContentRenderError> {
        if self.in_link_label {
            return match name {
                "ac:image" => self.render_confluence_image(node, depth),
                _ if opaque_inline(name) || is_active_storage_element(name) => self.empty(),
                _ if html_inline_element(name) => self.render_storage_node(node, depth),
                _ => self.render_children_inline(node, depth),
            };
        }
        let macro_name = if matches!(name, "ac:structured-macro" | "ac:macro") {
            self.page_state().non_key();
            attr_value(attrs, "ac:name")
        } else {
            None
        };
        match macro_name {
            Some("details") => return self.render_page_details(node, depth),
            Some("status") => return self.render_page_status(node, depth),
            Some("detailssummary") => return self.unsupported_storage_content(),
            _ => {}
        }
        match name {
            // The extension renderer selects the fallback itself, only when
            // the primary is missing. Other walks must never enter it.
            "ac:adf-fallback" | "ac:default-parameter" | "ac:macro-id" => return self.empty(),
            "ac:inline-comment-marker" => return self.render_children_inline(node, depth),
            "ri:user" => return self.render_page_user(attrs, None),
            "ac:link" => return self.render_page_link(node, depth),
            "time" => {
                self.page_state().non_key();
                if node.children.borrow().is_empty()
                    && let Some(date) = attr_value(attrs, "datetime").filter(|s| valid_date(s))
                {
                    self.page_state().text(date);
                    return self.fragment(date);
                }
                return self.unsupported_storage_content();
            }
            "br" => self.page_state().hard_break(),
            "hr" => {
                self.page_state().non_key();
                self.page_state().line_break();
                self.page_state().text("—");
                self.page_state().line_break();
            }
            "img" | "ac:image" | "ri:attachment" | "ri:page" | "ri:blog-post" => {
                self.page_state().non_key();
                let value = self.render_storage_node(node, depth)?;
                self.page_state().text(value.as_str());
                return Ok(value);
            }
            _ => {}
        }

        // Ordinary wrappers can contribute readable content and nested
        // properties, but only layout and transparent containers can pass a
        // table through to an enclosing properties macro.
        let opaque = !matches!(
            name,
            "table"
                | "html"
                | "div"
                | "section"
                | "ac:layout"
                | "ac:layout-section"
                | "ac:layout-cell"
                | "ac:adf-extension"
                | "ac:adf-node"
                | "ac:adf-content"
                | "ac:rich-text-body"
        );
        let block = matches!(
            name,
            "p" | "div"
                | "section"
                | "pre"
                | "blockquote"
                | "ul"
                | "ol"
                | "li"
                | "h1"
                | "h2"
                | "h3"
                | "h4"
                | "h5"
                | "h6"
                | "ac:task"
                | "ac:layout-cell"
        ) || matches!(macro_name, Some("code" | "noformat"));
        if opaque {
            self.page_state().block_tables();
        }
        if block {
            self.page_state().line_break();
        }
        let value = self.render_storage_node(node, depth)?;
        if block {
            self.page_state().line_break();
        }
        if opaque {
            self.page_state().allow_tables();
        }
        Ok(value)
    }

    // These are the only scalar macro fields admitted as plain text. Even
    // nested markup with readable text makes a visibility flag ambiguous.
    fn page_parameter(
        &mut self,
        node: &Handle,
        depth: usize,
    ) -> Result<Option<String>, ContentRenderError> {
        let mut text = String::new();
        for child in node.children.borrow().iter() {
            self.add_work(1)?;
            self.visit_node(depth + 1)?;
            let NodeData::Text { contents } = &child.data else {
                return Ok(None);
            };
            // Each text node is copied once from this bounded source.
            text.push_str(&contents.borrow());
        }
        Ok(Some(text))
    }

    fn unsupported_details(&mut self) -> Result<BoundedString, ContentRenderError> {
        self.page_state().partial();
        self.page_state().text("[unsupported page properties]");
        self.fragment("[unsupported page properties]")
    }

    fn render_page_details(
        &mut self,
        node: &Handle,
        depth: usize,
    ) -> Result<BoundedString, ContentRenderError> {
        let mut id = None;
        let mut hidden = None;
        let mut body = None;
        for child in node.children.borrow().iter() {
            self.add_work(1)?;
            self.visit_node(depth + 1)?;
            let NodeData::Element { name, attrs, .. } = &child.data else {
                continue;
            };
            match name.local.as_ref() {
                "ac:parameter" => match attr_value(&attrs.borrow(), "ac:name") {
                    Some("hidden") => {
                        if hidden.is_some() {
                            return self.unsupported_details();
                        }
                        hidden = self
                            .page_parameter(child, depth + 1)?
                            .as_deref()
                            .and_then(page::hidden_flag);
                        if hidden.is_none() {
                            return self.unsupported_details();
                        }
                    }
                    Some("id") => {
                        if id.is_some() {
                            return self.unsupported_details();
                        }
                        id = self.page_parameter(child, depth + 1)?;
                        if id.is_none() {
                            return self.unsupported_details();
                        }
                    }
                    _ => {}
                },
                "ac:rich-text-body" if body.is_some() => return self.unsupported_details(),
                "ac:rich-text-body" => body = Some(child.clone()),
                _ => {}
            }
        }
        if hidden == Some(true) {
            self.page_state().hidden();
            self.page_state().text("[hidden page properties]");
            return self.fragment("[hidden page properties]");
        }
        let Some(body) = body else {
            return self.unsupported_details();
        };
        self.page_state().start_details(id.as_deref());
        let mut output = self.render_children_block(&body, depth + 1)?;
        if self.page_state().end_details() {
            output.push_joined("[unsupported page properties]", "\n\n")?;
        }
        Ok(output)
    }

    fn render_page_status(
        &mut self,
        node: &Handle,
        depth: usize,
    ) -> Result<BoundedString, ContentRenderError> {
        let mut title = None;
        for child in node.children.borrow().iter() {
            self.add_work(1)?;
            self.visit_node(depth + 1)?;
            if let NodeData::Element { name, attrs, .. } = &child.data
                && name.local.as_ref() == "ac:parameter"
                && attr_value(&attrs.borrow(), "ac:name") == Some("title")
            {
                if title.is_some() {
                    return self.unsupported_storage_content();
                }
                title = self.page_parameter(child, depth + 1)?;
                if title.is_none() {
                    return self.unsupported_storage_content();
                }
            }
        }
        let Some(title) = title.filter(|title| !title.trim().is_empty()) else {
            return self.unsupported_storage_content();
        };
        let plain = self.fragment(&title)?;
        self.format_plain_prose(plain)
    }

    fn render_page_user(
        &mut self,
        attrs: &[html5ever::Attribute],
        explicit: Option<&str>,
    ) -> Result<BoundedString, ContentRenderError> {
        let account = attr_value(attrs, "ri:account-id");
        if let Some(label) = explicit {
            self.page_state().mention(account, Some(label));
            let mut output = self.empty()?;
            if self.format == OutputContentFormat::Markdown {
                output.push_markdown_escaped(label)?;
            } else {
                output.push_normalized(label)?;
            }
            return Ok(output);
        }
        let display = attr_value(attrs, "ri:display-name")
            .map(|name| name.trim().trim_start_matches('@').trim_start())
            .filter(|name| !name.is_empty());
        let label = display.map(|name| format!("@{name}"));
        let resolved = self.page_state().mention(account, label.as_deref());
        self.render_named_fallback("user", display.or(resolved))
    }

    fn render_page_link(
        &mut self,
        node: &Handle,
        depth: usize,
    ) -> Result<BoundedString, ContentRenderError> {
        let mut target = None;
        let mut ambiguous = false;
        let mut label = None;
        for child in node.children.borrow().iter() {
            self.add_work(1)?;
            self.visit_node(depth + 1)?;
            let NodeData::Element { name, .. } = &child.data else {
                continue;
            };
            if name.local.as_ref().starts_with("ri:") {
                ambiguous |= target.replace(child.clone()).is_some();
            } else if matches!(
                name.local.as_ref(),
                "ac:link-body" | "ac:plain-text-link-body"
            ) && label.is_none()
            {
                label = Some(child.clone());
            }
        }
        let target = target.filter(|_| !ambiguous);
        if let Some(target) = target.as_ref()
            && let NodeData::Element { name, attrs, .. } = &target.data
            && name.local.as_ref() == "ri:user"
        {
            let plain = label
                .as_ref()
                .map(|body| self.collect_plain_descendants(body, depth + 1))
                .transpose()?;
            let explicit = plain
                .as_ref()
                .map(BoundedString::as_str)
                .filter(|value| !matches!(value.trim(), "" | "@"));
            return self.render_page_user(&attrs.borrow(), explicit);
        }
        if let Some(body) = label {
            if element_named(&body, "ac:plain-text-link-body") {
                let plain = self.collect_plain_descendants(&body, depth + 1)?;
                if !plain.as_str().trim().is_empty() {
                    return self.format_plain_prose(plain);
                }
            } else {
                // Record only the chosen label. A blank or suppressed body
                // must leave no fragments before the target fallback.
                self.in_link_label = true;
                let rendered = self.render_children_inline(&body, depth + 1);
                self.in_link_label = false;
                let rendered = rendered?;
                if !rendered.as_str().trim().is_empty() {
                    self.page_state().text(rendered.as_str());
                    return Ok(rendered);
                }
            }
        }
        self.page_state().non_key();
        let value = match target.as_deref().map(|target| &target.data) {
            Some(NodeData::Element { name, attrs, .. }) => match name.local.as_ref() {
                "ri:attachment" => self.render_attachment(&attrs.borrow())?,
                "ri:page" | "ri:blog-post" => self.render_content_reference(&attrs.borrow())?,
                _ => self.fragment("[link]")?,
            },
            _ => self.fragment("[link]")?,
        };
        self.page_state().text(value.as_str());
        Ok(value)
    }
}

fn valid_date(date: &str) -> bool {
    date.len() == 10
        && date.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 4 | 7) {
                byte == b'-'
            } else {
                byte.is_ascii_digit()
            }
        })
        && !date.starts_with("0000")
        && chrono::NaiveDate::parse_from_str(date, "%Y-%m-%d").is_ok()
}

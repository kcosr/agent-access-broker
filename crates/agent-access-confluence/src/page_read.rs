//! Read one current page and, on request, inspect the same authorized body.
use super::*;
use agent_access_content::{
    ConfluencePageInspection, ContentRenderError, inspect_confluence_page_adf,
    inspect_confluence_page_storage,
};
use agent_access_provider::presentation::{
    OutputContentFormat, RenderBudget, ResolvedPresentation, ResponseOptions, present_result,
    resolve_response_options,
};

mod resolution;

pub(super) fn locator_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "pageId": { "type": "string", "description": "Page ID. Give exactly one of pageId or url." },
            "url": { "type": "string", "description": "Current page browser URL, not a resource identity URI. Give exactly one of pageId or url." }
        },
        "additionalProperties": false
    })
}

pub(super) fn page_schema() -> Value {
    let mut schema = locator_schema();
    schema["properties"]["includePageProperties"] = json!({
        "type": "boolean", "description": "Include ordered visible Content Properties from this page when available."
    });
    schema["properties"]["resolveMentions"] = json!({
        "type": "boolean", "description": "Request names for unlabeled mentions with page.mentions.view access."
    });
    schema
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct MentionInputs {
    page_id: Option<String>,
    url: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PageViewInputs {
    page_id: Option<String>,
    url: Option<String>,
    #[serde(default)]
    include_page_properties: bool,
    #[serde(default)]
    resolve_mentions: bool,
}

#[derive(Debug)]
pub(super) struct PageRead {
    pub(super) locator: PageLocator,
    direct: bool,
    resolve_mentions: bool,
    include_page_properties: bool,
}

pub(super) fn parse(
    action: &str,
    inputs: &Value,
    config: &ConfluenceProviderConfig,
) -> Result<PageRead, ProviderError> {
    let invalid = |_| {
        ProviderError::deny(
            ReasonCode::InputInvalid,
            format!("confluence.{action} inputs are invalid"),
        )
    };
    let direct = action == "page.mentions.view";
    let inputs: PageViewInputs = if direct {
        let locator: MentionInputs = serde_json::from_value(inputs.clone()).map_err(invalid)?;
        PageViewInputs {
            page_id: locator.page_id,
            url: locator.url,
            include_page_properties: false,
            resolve_mentions: true,
        }
    } else {
        serde_json::from_value(inputs.clone()).map_err(invalid)?
    };
    let locator = required_page_locator(
        inputs.page_id,
        inputs.url,
        config,
        &format!("confluence.{action}"),
        ("pageId", "url"),
    )?;
    Ok(PageRead {
        locator,
        direct,
        resolve_mentions: inputs.resolve_mentions,
        include_page_properties: inputs.include_page_properties,
    })
}

impl ConfluenceProvider {
    pub(super) async fn invoke_page_view(
        &self,
        request: ProviderInvocation,
    ) -> Result<ProviderResult, ProviderError> {
        let credential = &self.execution_credential(request.admitted())?;
        let authorized_space = admitted_space(request.admitted())?;
        let read = parse(request.action(), request.inputs(), &self.config)?;
        if read.direct && !request.companion_read_authorized("page.view") {
            return Err(ProviderError::deny(
                ReasonCode::ServiceActionDenied,
                "confluence.page.mentions.view requires page.view access to this page",
            ));
        }
        let locator = &read.locator;
        let authorized_page = locator.page_id.as_str();

        let space = ContentOperationState::admitted_space_for(&request)?;
        let body_format =
            present::page_body_format(&self.config.content, request.output_content_format())?;
        let response = self
            .backend
            .page(authorized_page, body_format, space, credential)
            .await
            .map_err(confluence_backend_error)?;
        let page = response.value;
        if page.id != authorized_page || page.space != authorized_space {
            return Err(ProviderError::deny(
                ReasonCode::ScopeUnresolved,
                "Confluence page response no longer matches the authorized scope",
            ));
        }
        require_current_page(&page)?;
        enforce_page_body_sizes(
            &page,
            &self.config.content.page_formats,
            self.config.content.max_body_bytes,
        )?;
        let max = self.limits.max_upstream_response_bytes;
        let source = body_format
            .and_then(|format| page.bodies.get(format).map(|body| (format, body.as_str())));
        let mut url_fallbacks = BrowserUrlFallbacks::default();
        let mut audit = json!({
            "provider": "confluence",
            "operation": request.action(),
            "pageId": page.id,
            "space": page.space,
            "credentialMode": request.credential_mode(),
            "egressProxy": self.backend.egress_proxy_audit(credential),
        });
        let mut result = if read.direct {
            validate_source(source, self.config.content.max_body_bytes)?;
            json!({"id":page.id, "version":page.version})
        } else {
            audit["returnedUrlFields"] = json!(["webUrl", "spaceUrl"]);
            page_view_result(
                &page,
                &self.config.content.page_formats,
                &self.config,
                &mut url_fallbacks,
            )?
        };
        enforce_result_size(&result, max)?;
        if read.include_page_properties || read.resolve_mentions {
            let reserve = ProviderState::require::<ContentOperationState>(request.state())?
                .location_elapsed
                .max(Duration::from_millis(500));
            let late = source.is_some() && !has_time(reserve);
            let trial = if read.direct {
                let raw = compact_len(&result).ok_or(ProviderStateError::TypeMismatch)?;
                Some((max.saturating_sub(raw), None))
            } else if late {
                // Do not attempt extra rendering when the release check needs
                // the remaining time. Only the host can deliver the base.
                None
            } else {
                self.page_room(&request, &result)
                    .map(|(room, selected)| (room, Some(selected)))
            };
            if let Some((mut room, selection)) = trial {
                let scan = if source.is_some() && !has_time(reserve) {
                    Scan::Timeout
                } else {
                    inspect(source, self.config.content.max_body_bytes)
                };
                if read.include_page_properties {
                    add_properties(&mut result, &mut room, &scan);
                }
                if read.resolve_mentions {
                    let lookup = resolution::Lookup {
                        provider: self,
                        credential,
                        reserve,
                        selection,
                        room,
                        authorized: read.direct
                            || request.companion_read_authorized("page.mentions.view"),
                    };
                    audit["mentionResolution"] = json!(lookup.apply(&mut result, &scan).await?);
                }
            } else if read.resolve_mentions {
                audit["mentionResolution"] = json!(if late { "timeout" } else { "limited" });
            }
        }
        if read.direct {
            enforce_result_size(&result, max)?;
        }
        Ok(ProviderResult::new(result)
            .with_audit(url_fallbacks.into_audit(audit))
            .with_upstream(Some(response.status), Some(response.duration_ms))
            .with_object_ids(json!({"pageId": page.id})))
    }

    // A sibling adds exactly the same compact bytes before and after body selection.
    // Render once to measure the real escaped representation. The host still owns
    // validation and delivery of the base if any part of this trial fails.
    fn page_room(
        &self,
        request: &ProviderInvocation,
        result: &Value,
    ) -> Option<(u64, ResolvedPresentation)> {
        let max = self.limits.max_upstream_response_bytes;
        let raw = compact_len(result)?;
        let resolved = resolve_response_options(
            present::presentation("page.view", &self.config.content),
            self.config.content.preferred_output_format,
            ResponseOptions::new(request.output_content_format(), None),
        )
        .ok()?;
        let mut selected = result.clone();
        present_result(
            &resolved,
            &mut selected,
            self.config.content.max_body_bytes,
            max,
        )
        .ok()?;
        Some((max.checked_sub(raw.max(compact_len(&selected)?))?, resolved))
    }
}

fn has_time(reserve: Duration) -> bool {
    current_provider_finalization()
        .and_then(|context| context.deadline())
        .is_none_or(|deadline| {
            deadline.saturating_duration_since(tokio::time::Instant::now()) > reserve
        })
}

fn validate_source(source: Option<(&str, &str)>, cap: u64) -> Result<(), ProviderError> {
    let Some((format, body)) = source else {
        return Ok(());
    };
    let validate = match format {
        "atlas_doc_format" => agent_access_content::validate_confluence_adf_bounded_with_budget,
        "storage" => agent_access_content::validate_confluence_storage_bounded_with_budget,
        _ => return Err(ProviderStateError::TypeMismatch.into()),
    };
    validate(body, cap, &mut RenderBudget::default()).map_err(|_| {
        ProviderError::error(
            ReasonCode::UpstreamProtocolFailed,
            "Confluence returned an invalid page body",
        )
    })
}

enum Scan {
    Timeout,
    NoBody,
    Inspected(ConfluencePageInspection),
    Malformed,
    Limited,
}

fn inspect(source: Option<(&str, &str)>, cap: u64) -> Scan {
    let Some((format, body)) = source else {
        return Scan::NoBody;
    };
    let inspect_body = match format {
        "atlas_doc_format" => inspect_confluence_page_adf,
        "storage" => inspect_confluence_page_storage,
        _ => return Scan::Malformed,
    };
    match inspect_body(body, cap, agent_access_atlassian::known_account_id) {
        Ok(page) => Scan::Inspected(page),
        Err(ContentRenderError::MalformedDocument | ContentRenderError::UnsupportedFormat) => {
            Scan::Malformed
        }
        Err(_) => Scan::Limited,
    }
}

fn compact_len(value: &Value) -> Option<u64> {
    struct Counter(u64);
    impl std::io::Write for Counter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 = self
                .0
                .checked_add(bytes.len() as u64)
                .ok_or_else(|| std::io::Error::other("size overflow"))?;
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut counter = Counter(0);
    serde_json::to_writer(&mut counter, value).ok()?;
    Some(counter.0)
}

// Merge two non-empty JSON objects by replacing two braces with one comma.
fn sibling_bytes(fields: &Value) -> Option<u64> {
    compact_len(fields)?.checked_sub(1)
}

fn add_properties(result: &mut Value, room: &mut u64, scan: &Scan) {
    let (status, hidden, blocks) = match scan {
        Scan::NoBody => ("unavailable", 0, vec![]),
        Scan::Malformed => ("partial", 0, vec![]),
        Scan::Limited | Scan::Timeout => ("limited", 0, vec![]),
        Scan::Inspected(page) => match page.property_blocks(&BTreeMap::new()) {
            Some(blocks) => (page.status, page.hidden_count, blocks),
            None => ("limited", page.hidden_count, vec![]),
        },
    };
    let mut fields = json!({
        "pageProperties": [],
        "pagePropertiesStatus": status,
        "hiddenPagePropertiesCount": hidden,
    });
    let Some(mut left) = sibling_bytes(&fields).and_then(|size| room.checked_sub(size)) else {
        return;
    };
    let mut admitted = Vec::new();
    for block in blocks {
        let Some(remaining) = compact_len(&block)
            .and_then(|bytes| bytes.checked_add(u64::from(!admitted.is_empty())))
            .and_then(|size| left.checked_sub(size))
        else {
            // "limited" is no longer than any successful scan status.
            fields["pagePropertiesStatus"] = json!("limited");
            left += (status.len() - "limited".len()) as u64;
            break;
        };
        left = remaining;
        admitted.push(block);
    }
    fields["pageProperties"] = Value::Array(admitted);
    if let (Some(base), Value::Object(extra)) = (result.as_object_mut(), fields) {
        base.extend(extra);
        *room = left;
    }
}

//! Optional enrichment of one already authorized, verified Confluence result.
//! All paths return through the ordinary final content location check.
use super::*;
use agent_access_content::{
    ConfluencePageInspection, ContentRenderError, inspect_confluence_page_adf,
    inspect_confluence_page_storage, inspect_confluence_storage_mentions,
};
use agent_access_provider::presentation::{
    OutputContentFormat, RenderBudget, ResolvedPresentation, ResponseOptions, present_result,
    resolve_response_options,
};
use present::BodyKind;

mod resolution;

pub(super) const PERMISSION: &str = "mentions.resolve";

pub(super) fn permission() -> SupplementalPermissionDescriptor {
    SupplementalPermissionDescriptor::new(
        PERMISSION,
        "Resolve mentions",
        "Automatically fill in missing names on pages, blogs, comments and replies the reader can access.",
        present::mention_reads().map(|(action, _)| action),
    )
}

impl ConfluenceProvider {
    pub(super) async fn finish_read(
        &self,
        request: &ProviderInvocation,
        credential: &AtlassianCredential,
        mut response: ProviderResult,
        include_properties: bool,
    ) -> Result<ProviderResult, ProviderError> {
        let result = &mut response.result;
        let max = self.limits.max_upstream_response_bytes;
        let raw = compact_len(result).ok_or(ProviderStateError::TypeMismatch)?;
        let room = max.checked_sub(raw).ok_or_else(|| {
            ProviderError::error(
                ReasonCode::UpstreamProtocolFailed,
                "provider response exceeded the configured byte cap",
            )
        })?;
        let authorized = request.supplemental_permission_authorized(PERMISSION);
        let audit = response.audit.get_or_insert_with(|| json!({}));
        if !authorized {
            audit["mentionResolution"] = json!("unproved");
            if !include_properties {
                return Ok(response);
            }
        }
        let (_, kind) = present::mention_reads()
            .find(|(action, _)| *action == request.action())
            .ok_or(ProviderStateError::TypeMismatch)?;
        let reserve = ProviderState::require::<ContentOperationState>(request.state())?
            .location_elapsed
            .max(Duration::from_millis(500));
        // Trial only the normal selection, including all escaped bytes. If
        // even that fails the host still owns the ordinary presentation error.
        let trial = has_time(reserve)
            .then(|| self.read_room(request, result, room))
            .flatten();
        if let Some((mut room, selected)) = trial {
            let scan = inspect(kind, result, selected, &self.config.content, reserve);
            if include_properties {
                add_properties(result, &mut room, &scan);
            }
            if authorized {
                let lookup = resolution::Lookup {
                    provider: self,
                    credential,
                    reserve,
                    selected,
                    room,
                };
                audit["mentionResolution"] = json!(lookup.apply(result, &scan).await?);
            }
        } else if authorized {
            audit["mentionResolution"] = json!(if has_time(reserve) {
                "limited"
            } else {
                "timeout"
            });
        }
        Ok(response)
    }

    // Extra sibling fields occupy the same space before and after selection.
    fn read_room(
        &self,
        request: &ProviderInvocation,
        result: &Value,
        raw_room: u64,
    ) -> Option<(u64, ResolvedPresentation)> {
        let max = self.limits.max_upstream_response_bytes;
        let resolved = resolve_response_options(
            present::presentation(request.action(), &self.config.content),
            self.config.content.preferred_output_format,
            ResponseOptions::new(request.output_content_format(), None),
        )
        .ok()?;
        if resolved.output_content_format().is_none() {
            return Some((raw_room, resolved));
        }
        let mut selected = result.clone();
        present_result(
            &resolved,
            &mut selected,
            self.config.content.max_body_bytes,
            max,
        )
        .ok()?;
        Some((
            raw_room.min(max.checked_sub(compact_len(&selected)?)?),
            resolved,
        ))
    }
}

fn has_time(reserve: Duration) -> bool {
    current_provider_finalization()
        .and_then(|context| context.deadline())
        .is_none_or(|deadline| {
            deadline.saturating_duration_since(tokio::time::Instant::now()) > reserve
        })
}

enum Skip {
    Timeout,
    NoBody,
    Malformed,
    Limited,
}

impl From<ContentRenderError> for Skip {
    fn from(error: ContentRenderError) -> Self {
        match error {
            ContentRenderError::MalformedDocument | ContentRenderError::UnsupportedFormat => {
                Self::Malformed
            }
            _ => Self::Limited,
        }
    }
}

// Body paths are provider-generated, never supplied by the caller or upstream.
// Per-body entries contain only indices into the bounded, ordered request.
#[derive(Default)]
struct Batch {
    ids: Vec<String>,
    limited: bool,
    bodies: Vec<(String, Vec<usize>)>,
    page: Option<ConfluencePageInspection>,
}

type Scan = Result<Batch, Skip>;

fn inspect(
    kind: BodyKind,
    result: &Value,
    selected: ResolvedPresentation,
    config: &ConfluenceContentConfig,
    reserve: Duration,
) -> Scan {
    let format = selected.output_content_format().ok_or(Skip::NoBody)?;
    let cap = config.max_body_bytes;
    let mut batch = Batch::default();
    let mut budget = RenderBudget::default();
    let mut storage = |pointer: String, value: &Value| -> Result<(), Skip> {
        if !has_time(reserve) {
            return Err(Skip::Timeout);
        }
        let inspection = inspect_confluence_storage_mentions(
            value.as_str().ok_or(Skip::NoBody)?,
            format,
            cap,
            &mut budget,
            agent_access_atlassian::known_account_id,
            &batch.ids,
        )?;
        batch.limited |= inspection.candidates_limited;
        let mut positions = Vec::new();
        for id in inspection.candidates {
            if let Some(index) = batch.ids.iter().position(|candidate| *candidate == id) {
                positions.push(index);
            } else if batch.ids.len() < MAX_DIRECTORY_USERS {
                positions.push(batch.ids.len());
                batch.ids.push(id);
            } else {
                batch.limited = true;
            }
        }
        if !positions.is_empty() {
            batch.bodies.push((pointer, positions));
        }
        Ok(())
    };
    match kind {
        BodyKind::Page => {
            if !has_time(reserve) {
                return Err(Skip::Timeout);
            }
            let representation = present::page_body_format(config, Some(format))
                .map_err(|_| Skip::Malformed)?
                .ok_or(Skip::NoBody)?;
            let body = result["body"][representation]["value"]
                .as_str()
                .ok_or(Skip::NoBody)?;
            let inspect_body = match representation {
                "atlas_doc_format" => inspect_confluence_page_adf,
                "storage" => inspect_confluence_page_storage,
                _ => return Err(Skip::Malformed),
            };
            let mut page = inspect_body(body, cap, agent_access_atlassian::known_account_id)?;
            batch.limited = page.candidates_limited;
            batch.ids = std::mem::take(&mut page.candidates);
            batch
                .bodies
                .push(("/body".into(), (0..batch.ids.len()).collect()));
            batch.page = Some(page);
        }
        BodyKind::Blog => storage("/body".into(), &result["body"]["storage"])?,
        BodyKind::CommentRead => storage(
            "/comment/body".into(),
            &result["comment"]["body"]["storage"]["value"],
        )?,
        BodyKind::Comments => {
            for (index, comment) in result["comments"]
                .as_array()
                .ok_or(Skip::Malformed)?
                .iter()
                .enumerate()
            {
                storage(
                    format!("/comments/{index}/body"),
                    &comment["body"]["storage"]["value"],
                )?;
            }
        }
        BodyKind::Draft | BodyKind::CommentWrite => return Err(Skip::Malformed),
    }
    Ok(batch)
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
        Ok(Batch { page: None, .. }) => return,
        Err(Skip::NoBody) => ("unavailable", 0, vec![]),
        Err(Skip::Malformed) => ("partial", 0, vec![]),
        Err(Skip::Limited | Skip::Timeout) => ("limited", 0, vec![]),
        Ok(Batch {
            page: Some(page), ..
        }) => match page.property_blocks(&BTreeMap::new()) {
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

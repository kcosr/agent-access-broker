//! Apply the one directory batch atomically. Authorization, credential and
//! routing failures from the backend still withhold the whole response.
use super::*;

pub(super) struct Lookup<'a> {
    pub provider: &'a ConfluenceProvider,
    pub credential: &'a AtlassianCredential,
    pub reserve: Duration,
    pub selected: ResolvedPresentation,
    pub room: u64,
}

fn unavailable(reason: &str) -> Value {
    json!({"status":"unavailable","reason":reason,"users":[]})
}

fn resolution_size(resolution: &Value) -> Option<u64> {
    compact_len(resolution)?.checked_add(r#","mentionResolution":"#.len() as u64)
}

fn fits(room: u64, resolution: &Value) -> bool {
    resolution_size(resolution).is_some_and(|size| size <= room)
}

impl Lookup<'_> {
    fn report(&self, result: &mut Value, resolution: Value, audit: &'static str) -> &'static str {
        if fits(self.room, &resolution) {
            result["mentionResolution"] = resolution;
            return audit;
        }
        let limited = unavailable("limited");
        if fits(self.room, &limited) {
            result["mentionResolution"] = limited;
        }
        "limited"
    }

    pub(super) async fn apply(
        &self,
        result: &mut Value,
        scan: &Scan,
    ) -> Result<&'static str, ProviderError> {
        use ConfluenceDirectoryOutcome::*;
        let failure = |target: &mut Value, reason| self.report(target, unavailable(reason), reason);
        let denied = |target: &mut Value, audit| {
            self.report(target, unavailable("insufficient_permissions"), audit)
        };
        let batch = match scan {
            Err(Skip::NoBody) => return Ok(failure(result, "no_body")),
            Err(Skip::Malformed) => return Ok(failure(result, "unresolved")),
            Err(Skip::Limited) => return Ok(failure(result, "limited")),
            Err(Skip::Timeout) => return Ok(failure(result, "timeout")),
            Ok(batch) => batch,
        };
        if batch.ids.is_empty() {
            return Ok(self.report(
                result,
                json!({"status":"not_needed","users":[]}),
                "not_needed",
            ));
        }
        // Reserve even the longest empty status before sending any IDs.
        if !fits(self.room, &unavailable("insufficient_permissions")) {
            return Ok(failure(result, "limited"));
        }
        if directory_timeout(&self.provider.limits, self.reserve).is_none() {
            return Ok(failure(result, "timeout"));
        }
        let outcome = self
            .provider
            .backend
            .resolve_mentions(self.credential, &batch.ids, self.reserve)
            .await
            .map_err(confluence_backend_error)?;
        Ok(match outcome {
            ScopeMissing => denied(result, "scope_missing"),
            Denied => denied(result, "upstream_denied"),
            Limited => failure(result, "limited"),
            Timeout => failure(result, "timeout"),
            RateLimited => failure(result, "rate_limited"),
            UpstreamUnavailable => failure(result, "upstream_unavailable"),
            Users(names) if names.is_empty() => failure(
                result,
                if batch.limited {
                    "limited"
                } else {
                    "unresolved"
                },
            ),
            Users(_) if !has_time(self.reserve) => failure(result, "timeout"),
            Users(names)
                if names.iter().any(|(id, name)| {
                    !batch.ids.contains(id) || !agent_access_atlassian::valid_display_name(name)
                }) =>
            {
                failure(result, "upstream_unavailable")
            }
            Users(names) => self.enrich(result, batch, &names).unwrap_or_else(|| {
                failure(
                    result,
                    if has_time(self.reserve) {
                        "limited"
                    } else {
                        "timeout"
                    },
                )
            }),
        })
    }

    fn enrich(
        &self,
        result: &mut Value,
        batch: &Batch,
        names: &BTreeMap<String, String>,
    ) -> Option<&'static str> {
        let users = batch
            .ids
            .iter()
            .filter_map(|id| {
                names
                    .get(id)
                    .map(|name| json!({"accountId":id, "displayName":name}))
            })
            .collect::<Vec<_>>();
        let reason = if batch.limited {
            Some("limited")
        } else if users.len() < batch.ids.len() {
            Some("unresolved")
        } else {
            None
        };
        let status = if reason.is_some() {
            "partial"
        } else {
            "complete"
        };
        let mut resolution = json!({"status":status});
        resolution["users"] = Value::Array(users);
        if let Some(reason) = reason {
            resolution["reason"] = json!(reason);
        }
        let max = self.provider.limits.max_upstream_response_bytes;
        let mut raw_room = max.checked_sub(compact_len(result)?)?;
        let mut room = self.room;
        let blocks = if let Some(local) = result["pageProperties"].as_array() {
            let mut blocks = batch.page.as_ref()?.property_blocks(names)?;
            blocks.truncate(local.len());
            let projected = Value::Array(blocks);
            let prior = compact_len(&result["pageProperties"])?;
            let next = compact_len(&projected)?;
            room = room.checked_add(prior)?.checked_sub(next)?;
            raw_room = raw_room.checked_add(prior)?.checked_sub(next)?;
            Some(projected)
        } else {
            None
        };
        if !fits(room, &resolution) {
            return None;
        }

        // Native bodies never receive conversion hints. The only changes
        // there are sibling fields already charged to both encodings above.
        if matches!(
            self.selected.output_content_format(),
            Some(OutputContentFormat::Markdown | OutputContentFormat::Text)
        ) {
            let remaining = raw_room.checked_sub(resolution_size(&resolution)?)?;
            let hints = plan_hints(batch, &resolution, remaining)?;
            if !has_time(self.reserve) {
                return None;
            }
            let mut trial = result.clone();
            if let Some(blocks) = &blocks {
                trial["pageProperties"] = blocks.clone();
            }
            trial["mentionResolution"] = resolution.clone();
            for (pointer, rows) in &hints {
                trial.pointer_mut(pointer)?["resolvedUsers"] =
                    Value::Array(rows.iter().copied().cloned().collect());
            }
            present_result(
                &self.selected,
                &mut trial,
                self.provider.config.content.max_body_bytes,
                max,
            )
            .ok()?;
            if !has_time(self.reserve) {
                return None;
            }
            // The same paths were just validated on this unmodified result.
            for (pointer, rows) in hints {
                result.pointer_mut(pointer).expect("verified body")["resolvedUsers"] =
                    Value::Array(rows.into_iter().cloned().collect());
            }
        }
        if let Some(blocks) = blocks {
            result["pageProperties"] = blocks;
        }
        result["mentionResolution"] = resolution;
        Some(status)
    }
}

// The public mapping is the only source of hints. Before cloning any part
// of the result, count each body-local array, its key and all escaped rows.
fn plan_hints<'a>(
    batch: &'a Batch,
    resolution: &'a Value,
    mut remaining: u64,
) -> Option<Vec<(&'a str, Vec<&'a Value>)>> {
    let mut rows = BTreeMap::new();
    for user in resolution["users"].as_array()? {
        rows.insert(user["accountId"].as_str()?, (user, compact_len(user)?));
    }
    let mut hints = Vec::new();
    for (pointer, indices) in &batch.bodies {
        let mut local = Vec::new();
        for index in indices {
            if let Some(&(user, size)) = rows.get(batch.ids.get(*index)?.as_str()) {
                let overhead = if local.is_empty() {
                    r#","resolvedUsers":[]"#.len() as u64
                } else {
                    1
                };
                remaining = remaining.checked_sub(overhead)?.checked_sub(size)?;
                local.push(user);
            }
        }
        if !local.is_empty() {
            hints.push((pointer.as_str(), local));
        }
    }
    Some(hints)
}

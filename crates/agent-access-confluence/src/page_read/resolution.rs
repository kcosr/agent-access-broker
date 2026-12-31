//! Optional profile information is considered only after page admission. Never
//! turn a credential, transport authorization or location error into a soft miss.
use super::*;

pub(super) struct Lookup<'a> {
    pub provider: &'a ConfluenceProvider,
    pub credential: &'a AtlassianCredential,
    pub reserve: Duration,
    pub selection: Option<ResolvedPresentation>,
    pub room: u64,
    pub authorized: bool,
}

fn unavailable(reason: &str) -> Value {
    json!({"status":"unavailable","reason":reason,"users":[]})
}

fn fits(room: u64, resolution: &Value) -> bool {
    sibling_bytes(&json!({"mentionResolution":resolution})).is_some_and(|size| size <= room)
}

impl Lookup<'_> {
    // A direct response must carry a status even if its minimal representation
    // exceeds the configured cap. The final size check will fail in that case.
    fn report(&self, result: &mut Value, resolution: Value, audit: &'static str) -> &'static str {
        if fits(self.room, &resolution) {
            result["mentionResolution"] = resolution;
            return audit;
        }
        let limited = unavailable("limited");
        if self.selection.is_none() || fits(self.room, &limited) {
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
        let page = match scan {
            Scan::NoBody => return Ok(failure(result, "no_body")),
            Scan::Malformed => return Ok(failure(result, "unresolved")),
            Scan::Limited => return Ok(failure(result, "limited")),
            Scan::Timeout => return Ok(failure(result, "timeout")),
            Scan::Inspected(page) => page,
        };
        if page.candidates.is_empty() {
            return Ok(self.report(
                result,
                json!({"status":"not_needed","users":[]}),
                "not_needed",
            ));
        }
        if !self.authorized {
            return Ok(denied(result, "companion_unproved"));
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
            .resolve_page_mentions(self.credential, &page.candidates, self.reserve)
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
                if page.candidates_limited {
                    "limited"
                } else {
                    "unresolved"
                },
            ),
            Users(_) if !has_time(self.reserve) => failure(result, "timeout"),
            Users(names) => self
                .enrich(result, page, &names)
                .unwrap_or_else(|| failure(result, "limited")),
        })
    }

    // Commit all changes together. A failed trial leaves the local property
    // projection and body intact. Native bodies never carry conversion hints.
    fn enrich(
        &self,
        result: &mut Value,
        page: &ConfluencePageInspection,
        names: &BTreeMap<String, String>,
    ) -> Option<&'static str> {
        let users: Vec<_> = page
            .candidates
            .iter()
            .filter_map(|id| {
                names
                    .get(id)
                    .map(|name| json!({"accountId":id, "displayName":name}))
            })
            .collect();
        let reason = if page.candidates_limited {
            Some("limited")
        } else if users.len() < page.candidates.len() {
            Some("unresolved")
        } else {
            None
        };
        let status = if reason.is_some() {
            "partial"
        } else {
            "complete"
        };
        let mut resolution = json!({"status":status,"users":users});
        if let Some(reason) = reason {
            resolution["reason"] = json!(reason);
        }
        let mut room = self.room;
        let blocks = if let Some(local) = result["pageProperties"].as_array() {
            let mut blocks = page.property_blocks(names)?;
            blocks.truncate(local.len());
            let projected = Value::Array(blocks);
            room = room
                .checked_add(compact_len(&result["pageProperties"])?)?
                .checked_sub(compact_len(&projected)?)?;
            Some(projected)
        } else {
            None
        };
        if !fits(room, &resolution) {
            return None;
        }
        let conversion = self.selection.filter(|s| {
            matches!(
                s.output_content_format(),
                Some(OutputContentFormat::Markdown | OutputContentFormat::Text)
            )
        });
        if let Some(selected) = conversion {
            let max = self.provider.limits.max_upstream_response_bytes;
            let mut trial = result.clone();
            if let Some(blocks) = &blocks {
                trial["pageProperties"] = blocks.clone();
            }
            trial["mentionResolution"] = resolution.clone();
            trial["body"]["resolvedUsers"] = resolution["users"].clone();
            if compact_len(&trial)? > max || !has_time(self.reserve) {
                return None;
            }
            present_result(
                &selected,
                &mut trial,
                self.provider.config.content.max_body_bytes,
                max,
            )
            .ok()?;
            result["body"]["resolvedUsers"] = resolution["users"].clone();
        }
        if let Some(blocks) = blocks {
            result["pageProperties"] = blocks;
        }
        result["mentionResolution"] = resolution;
        Some(status)
    }
}

//! Confluence v2 attachment collections. Published content and drafts share
//! a typed collection, but only published reads use a status filter.
use super::*;

#[derive(Clone, Copy)]
pub(crate) enum AttachmentOwner<'a> {
    Page(&'a str),
    Blog(&'a str),
}

impl<'a> AttachmentOwner<'a> {
    fn id(self) -> &'a str {
        match self {
            Self::Page(id) | Self::Blog(id) => id,
        }
    }

    fn collection(self) -> &'static str {
        match self {
            Self::Page(_) => "pages",
            Self::Blog(_) => "blogposts",
        }
    }

    fn check(self, item: &Value) -> Result<(), ConfluenceBackendError> {
        let (required, other) = match self {
            Self::Page(_) => ("pageId", "blogPostId"),
            Self::Blog(_) => ("blogPostId", "pageId"),
        };
        if item.get(required).and_then(Value::as_str) != Some(self.id())
            || [other, "customContentId", "container"]
                .iter()
                .any(|key| item.get(*key).is_some_and(|value| !value.is_null()))
        {
            return Err(ConfluenceBackendError::Protocol(
                "Confluence attachment parent did not match the requested collection".to_string(),
            ));
        }
        Ok(())
    }
}

impl HttpConfluenceBackend {
    /// Internal membership and post-publication checks consume the whole
    /// collection. A missing attachment is conclusive only after the last page.
    pub(super) async fn published_attachments(
        &self,
        owner: AttachmentOwner<'_>,
        credential: &AtlassianCredential,
    ) -> Result<ConfluenceBackendResponse<Vec<ConfluenceAttachment>>, ConfluenceBackendError> {
        let operation = match owner {
            AttachmentOwner::Page(_) => "attachment.list",
            AttachmentOwner::Blog(_) => "blog.attachment.lookup",
        };
        let mut attachments = Vec::new();
        let mut cursor = None;
        let mut seen = BTreeSet::new();
        let started = Instant::now();
        for attempt in 1..=MAX_ATTACHMENT_LOOKUP_PAGES {
            let response = self
                .attachment_page(
                    owner,
                    ConfluenceContentStatus::Current,
                    ATTACHMENT_LOOKUP_PAGE_SIZE,
                    cursor.as_deref(),
                    credential,
                    UpstreamCall::new(operation).with_attempt(attempt),
                )
                .await?;
            attachments.extend(response.value.attachments);
            let Some(next) = response.value.next_position else {
                return Ok(ConfluenceBackendResponse {
                    value: attachments,
                    status: response.status,
                    duration_ms: elapsed_ms(started),
                });
            };
            if !seen.insert(next.clone()) {
                return Err(ConfluenceBackendError::Protocol(
                    "Confluence attachment pagination repeated a cursor".to_string(),
                ));
            }
            cursor = Some(next);
        }
        Err(ConfluenceBackendError::Protocol(
            "Confluence attachment pagination limit exceeded".to_string(),
        ))
    }

    pub(super) async fn attachment_page(
        &self,
        owner: AttachmentOwner<'_>,
        status: ConfluenceContentStatus,
        limit: u32,
        cursor: Option<&str>,
        credential: &AtlassianCredential,
        call: UpstreamCall<'_>,
    ) -> Result<ConfluenceBackendResponse<ConfluenceAttachmentListPage>, ConfluenceBackendError>
    {
        if !is_page_id(owner.id()) || !(1..=MAX_ATTACHMENT_PAGE_SIZE).contains(&limit) {
            return Err(ConfluenceBackendError::Protocol(
                "Confluence attachment collection request is invalid".to_string(),
            ));
        }
        let mut url = self
            .api_v2_base(credential)?
            .join(&format!(
                "{}/{}/attachments",
                owner.collection(),
                owner.id()
            ))
            .map_err(|error| ConfluenceBackendError::Protocol(error.to_string()))?;
        {
            // Rebuild every request on the credential's own route. Only the
            // opaque cursor comes from a previous page.
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("limit", &limit.to_string());
            if status == ConfluenceContentStatus::Current {
                pairs.append_pair("status", "current");
            }
            if let Some(cursor) = cursor {
                validate_page_cursor(cursor)?;
                pairs.append_pair("cursor", cursor);
            }
        }
        let site = self.site_base(credential)?;
        let started = Instant::now();
        let client = self.request_client(credential)?;
        let response = send_confluence_request(
            client,
            credential,
            client
                .request(Method::GET, url.clone())
                .header("Accept", "application/json"),
            call,
        )
        .await?;
        let http_status = response.status().as_u16();
        let header_links = next_links_from_headers(response.headers());
        let value =
            confluence_response_value(response, self.limits.max_upstream_response_bytes).await?;
        let page = attachment_page_from_value(&value, owner, status, limit)?;
        let next_position =
            reconcile_next_cursor(page.next_link.as_deref(), &header_links?, |raw| {
                next_page_cursor(
                    &url,
                    &site,
                    raw,
                    &self.config.allowed_upstream_hosts,
                    "attachment",
                    &["limit", "status", "sort", "filename", "mediaType"],
                )
            })?;
        if let Some(next) = &next_position {
            validate_page_cursor(next)?;
            if next.len() as u64 > self.limits.max_upstream_response_bytes {
                return Err(ConfluenceBackendError::ResponseTooLarge);
            }
            if Some(next.as_str()) == cursor {
                return Err(ConfluenceBackendError::Protocol(
                    "Confluence attachment pagination repeated a cursor".to_string(),
                ));
            }
        }
        Ok(ConfluenceBackendResponse {
            value: ConfluenceAttachmentListPage {
                attachments: page.attachments,
                next_position,
            },
            status: http_status,
            duration_ms: elapsed_ms(started),
        })
    }
}

pub(crate) fn attachment_page_from_value(
    value: &Value,
    owner: AttachmentOwner<'_>,
    status: ConfluenceContentStatus,
    limit: u32,
) -> Result<ConfluenceAttachmentPage, ConfluenceBackendError> {
    let results = value
        .get("results")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            ConfluenceBackendError::Protocol("attachment results missing".to_string())
        })?;
    if results.len() > limit as usize {
        return Err(ConfluenceBackendError::Protocol(
            "Confluence attachment list returned more attachments than requested".to_string(),
        ));
    }
    let attachments = results
        .iter()
        .map(|item| {
            owner.check(item)?;
            if status == ConfluenceContentStatus::Current
                && item.get("status").and_then(Value::as_str) != Some("current")
            {
                return Err(ConfluenceBackendError::Protocol(
                    "Confluence attachment status is not current".to_string(),
                ));
            }
            attachment_metadata(
                owner.id(),
                item.get("id"),
                item.get("title"),
                item.get("mediaType"),
                item.get("fileSize"),
            )
        })
        .collect::<Result<_, _>>()?;
    let invalid_links = || {
        ConfluenceBackendError::Protocol(
            "Confluence attachment pagination links are malformed".to_string(),
        )
    };
    let next_link = match value.get("_links") {
        None => None,
        Some(links) => links
            .as_object()
            .ok_or_else(invalid_links)?
            .get("next")
            .map(|next| next.as_str().map(str::to_owned).ok_or_else(invalid_links))
            .transpose()?,
    };
    Ok(ConfluenceAttachmentPage {
        attachments,
        next_link,
    })
}

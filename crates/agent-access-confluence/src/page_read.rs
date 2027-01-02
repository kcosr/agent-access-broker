//! Read the selected native source of a single current page.
use super::*;

pub(super) fn page_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "pageId": { "type": "string", "description": "Page ID. Give exactly one of pageId or url." },
            "url": { "type": "string", "description": "Current page browser URL, not a resource identity URI. Give exactly one of pageId or url." },
            "includePageProperties": { "type": "boolean", "description": "Include ordered visible Content Properties from this page when available." }
        },
        "additionalProperties": false
    })
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PageViewInputs {
    page_id: Option<String>,
    url: Option<String>,
    #[serde(default)]
    include_page_properties: bool,
}

#[derive(Debug)]
pub(super) struct PageRead {
    pub(super) locator: PageLocator,
    include_page_properties: bool,
}

pub(super) fn parse(
    inputs: &Value,
    config: &ConfluenceProviderConfig,
) -> Result<PageRead, ProviderError> {
    let inputs: PageViewInputs = serde_json::from_value(inputs.clone()).map_err(|_| {
        ProviderError::deny(
            ReasonCode::InputInvalid,
            "confluence.page.view inputs are invalid",
        )
    })?;
    let locator = required_page_locator(
        inputs.page_id,
        inputs.url,
        config,
        "confluence.page.view",
        ("pageId", "url"),
    )?;
    Ok(PageRead {
        locator,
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
        let read = parse(request.inputs(), &self.config)?;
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
        let mut url_fallbacks = BrowserUrlFallbacks::default();
        let result = page_view_result(
            &page,
            &self.config.content.page_formats,
            &self.config,
            &mut url_fallbacks,
        )?;
        let audit = json!({
            "provider": "confluence",
            "operation": request.action(),
            "pageId": page.id,
            "space": page.space,
            "returnedUrlFields": ["webUrl","spaceUrl"],
            "credentialMode": request.credential_mode(),
            "egressProxy": self.backend.egress_proxy_audit(credential),
        });
        let response = ProviderResult::new(result)
            .with_audit(url_fallbacks.into_audit(audit))
            .with_upstream(Some(response.status), Some(response.duration_ms))
            .with_object_ids(json!({"pageId": page.id}));
        self.finish_read(&request, credential, response, read.include_page_properties)
            .await
    }
}

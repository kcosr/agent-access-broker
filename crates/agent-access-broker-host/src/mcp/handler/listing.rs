use super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rmcp::model::Tool;
use sha2::{Digest, Sha256};

impl Handler {
    pub(super) async fn tools(
        &self,
        request: &Admitted,
        selection: &DiscoverySelection<'_>,
        cursor: Option<&str>,
    ) -> Result<ListToolsResult, ErrorData> {
        let projection = Self::project(request, selection, None).await?;
        let tools = projection.registry.tools();
        let config = &selection.runtime().config().mcp;
        let fingerprint = catalog_fingerprint(
            tools
                .iter()
                .map(|tool| (tool.encoded_len(), tool.fingerprint())),
            config.max_catalog_bytes,
        )?;
        let invalid = || {
            ErrorData::invalid_params("Invalid or stale catalog cursor; restart tools/list", None)
        };
        // Bind cursors to authority without exporting the credential
        // fingerprint, and to this request's projection: its view and its
        // output-schema selection, so a cursor never crosses modes.
        let signature_input = |bytes: &[u8]| {
            serde_json::to_vec(&(
                &request.owner,
                request.context.as_str(),
                &request.view,
                request.output_schemas,
                request.preferred_output_content_format,
                bytes,
            ))
            .unwrap()
        };
        let offset = if let Some(cursor) = cursor {
            if cursor.len() > 1024 {
                return Err(invalid());
            }
            let (encoded, signature) = cursor.split_once('.').ok_or_else(invalid)?;
            let bytes = URL_SAFE_NO_PAD.decode(encoded).map_err(|_| invalid())?;
            if !self
                .endpoint
                .valid_signature(&signature_input(&bytes), signature)
            {
                return Err(invalid());
            }
            let (expected, offset): (String, usize) =
                serde_json::from_slice(&bytes).map_err(|_| invalid())?;
            if expected != fingerprint || offset == 0 || offset >= tools.len() {
                return Err(invalid());
            }
            offset
        } else {
            0
        };
        let total = tools.len();
        let mut result = ListToolsResult::with_all_items(Vec::new());
        // Reserve the tools/cursor wrapper in addition to JSON-RPC/SSE framing.
        // The cursor is capped at 1024 bytes and does not contain arbitrary text.
        let page_budget = config
            .max_response_bytes
            .saturating_sub(output::WIRE_RESERVE + 1024);
        result.tools = page(
            &tools[offset..],
            page_budget,
            |tool| tool.encoded_len(),
            |tool| tool.encode(),
        )?;
        let end = offset + result.tools.len();
        if end < total {
            let bytes = serde_json::to_vec(&(&fingerprint, end)).unwrap();
            result.next_cursor = Some(format!(
                "{}.{}",
                URL_SAFE_NO_PAD.encode(&bytes),
                self.endpoint.signature(&signature_input(&bytes))
            ));
        }
        // Final defense against future SDK envelope changes; checked only once.
        output::check_size(
            &result,
            config
                .max_response_bytes
                .saturating_sub(output::WIRE_RESERVE),
        )
        .map_err(|_| {
            ErrorData::internal_error("Broker tool page exceeds MCP response limit", None)
        })?;
        Ok(result)
    }
}

/// The registry already charged every eligible raw definition. Independently
/// charge the full sorted SDK view, even on a cursor or a one-tool page.
fn catalog_fingerprint(
    tools: impl Iterator<Item = (usize, [u8; 32])>,
    mut remaining: usize,
) -> Result<String, ErrorData> {
    let mut hash = Sha256::new();
    for (len, digest) in tools {
        remaining = remaining
            .checked_sub(len)
            .and_then(|n| n.checked_sub(1))
            .ok_or_else(|| {
                ErrorData::internal_error("Broker catalog exceeds MCP work limit", None)
            })?;
        hash.update((len as u64).to_be_bytes());
        hash.update(digest);
    }
    Ok(format!("{:x}", hash.finalize()))
}

fn page<T>(
    tools: &[T],
    mut remaining: usize,
    len: impl Fn(&T) -> usize,
    mut encode: impl FnMut(&T) -> Vec<u8>,
) -> Result<Vec<Tool>, ErrorData> {
    let mut page = Vec::new();
    for tool in tools.iter().take(100) {
        let Some(next) = remaining
            .checked_sub(len(tool))
            .and_then(|n| n.checked_sub(1))
        else {
            if page.is_empty() {
                return Err(ErrorData::internal_error(
                    "A Broker tool definition exceeds MCP response limit",
                    None,
                ));
            }
            break;
        };
        remaining = next;
        page.push(
            serde_json::from_slice(&encode(tool))
                .map_err(|_| ErrorData::internal_error("Invalid Broker tool schema", None))?,
        );
    }
    Ok(page)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sdk_charge_and_cursor_cover_the_complete_ordered_catalog() {
        let entries = [(5, [1; 32]), (7, [2; 32])];
        // The old listing charge is one byte per SDK tool in addition to
        // its canonical JSON. A page of just the first entry costs six.
        let exact = 14;
        let fingerprint = catalog_fingerprint(entries.into_iter(), exact).unwrap();
        assert_eq!(
            fingerprint,
            catalog_fingerprint(entries.into_iter(), exact + 1).unwrap()
        );
        for limit in [6, exact - 1] {
            assert!(catalog_fingerprint(entries.into_iter(), limit).is_err());
        }
        for changed in [
            [entries[1], entries[0]],
            [entries[0], (7, [3; 32])],
            [entries[0], (6, [2; 32])],
        ] {
            assert_ne!(
                fingerprint,
                catalog_fingerprint(changed.into_iter(), exact).unwrap()
            );
        }
        assert!(catalog_fingerprint([(usize::MAX, [0; 32])].into_iter(), usize::MAX).is_err());
    }

    #[test]
    fn sdk_conversion_stops_before_an_off_page_or_over_budget_definition() {
        let bytes = serde_json::to_vec(&json!({
            "name":"echo", "description":"document", "inputSchema":{"type":"object"},
            "outputSchema":{"type":"object"}
        }))
        .unwrap();
        let charge = bytes.len() + 1;
        let tools = (0..200).collect::<Vec<_>>();
        for (expected, budget) in [
            (0, charge - 1),
            (1, charge),
            (1, charge + 1),
            (87, charge * 87),
            (100, usize::MAX),
        ] {
            let mut converted = Vec::new();
            let result = page(
                &tools[21..],
                budget,
                |_| bytes.len(),
                |index| {
                    converted.push(*index);
                    bytes.clone()
                },
            );
            assert_eq!(converted, tools[21..21 + expected]);
            if expected == 0 {
                assert!(result.is_err());
            } else {
                let result = ListToolsResult::with_all_items(result.unwrap());
                assert_eq!(result.tools.len(), expected);
                let delivered = result.clone();
                for (source, copy) in result.tools.iter().zip(&delivered.tools) {
                    assert!(std::sync::Arc::ptr_eq(
                        &source.input_schema,
                        &copy.input_schema
                    ));
                    assert!(std::sync::Arc::ptr_eq(
                        source.output_schema.as_ref().unwrap(),
                        copy.output_schema.as_ref().unwrap()
                    ));
                }
                let exact = serde_json::to_vec(&delivered).unwrap().len();
                assert!(output::check_size(&delivered, exact).is_ok());
                assert!(output::check_size(&delivered, exact - 1).is_err());
            }
        }
    }
}

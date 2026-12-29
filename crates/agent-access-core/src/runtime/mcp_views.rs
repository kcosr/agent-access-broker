//! Scoped MCP readiness belongs to the immutable runtime publication. It never
//! rejects an otherwise valid aggregate catalog or resolves credentials.
use super::*;
impl BrokerRuntime {
    /// Derive an accepted or preview name using the registered adapter's pure
    /// source-identity rule. This is not a normalization or alias operation.
    pub fn imported_scoped_mcp_name(
        &self,
        definition: &ImportedServiceDefinition,
        action: &ImportedActionDefinition,
    ) -> Result<String, String> {
        self.config
            .providers
            .registry()
            .imported_adapter(&definition.adapter_kind)
            .ok_or_else(|| "import adapter is unavailable".to_owned())?
            .scoped_mcp_name(action)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn builtin_only_runtime_computes_readiness_with_http_disabled() {
        let config = crate::runtime::tests::base_fake_config();
        assert!(!config.mcp.enabled);
        let runtime = BrokerRuntime::new(config).await.unwrap();
        assert!(runtime.scoped_mcp_diagnostics("fake").ready);
        assert!(!runtime.scoped_mcp_diagnostics("unknown").ready);
        assert!(runtime.api_services_all()[0].scoped_mcp_ready);
        let visible = runtime
            .api_services_for_identity(
                &IdentityContext::anonymous(),
                &ExecutionContext::new(DEFAULT_EXECUTION_CONTEXT).unwrap(),
            )
            .await;
        assert!(visible[0].scoped_mcp_ready);
        assert!(
            visible[0]
                .actions
                .iter()
                .all(|a| a.scoped_mcp_name.as_deref() == Some(&a.action))
        );
    }

    #[tokio::test]
    async fn scoped_budget_failure_does_not_reject_builtin_startup_or_aggregate_catalog() {
        let mut config = crate::runtime::tests::base_fake_config();
        // Disabled HTTP still computes readiness with the configured bound.
        config.mcp.max_catalog_bytes = 1;
        let runtime = BrokerRuntime::new(config).await.unwrap();
        let state = runtime.scoped_mcp_diagnostics("fake");
        assert!(!state.ready);
        assert_eq!(
            serde_json::to_value(&state).unwrap()["issues"][0]["code"],
            "projection_budget"
        );
        assert!(!runtime.api_services_all()[0].actions.is_empty());
    }
}

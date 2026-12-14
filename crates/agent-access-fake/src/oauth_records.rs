//! The development `oauth_stub` records backend: typed resources and
//! delegated OAuth reads against the independent OAuth test server.
use agent_access_provider::host::UpstreamClientFactory;
use agent_access_provider::{
    ActionDescriptor, ActionResultSchemas, BackendConfig, BackendRegistration, BodyReadError,
    BuildContext, ClientProfile, CredentialDescriptor, DelegatedAccess, EgressDeclaration,
    EgressProxyConfig, Provider, ProviderBuildError, ProviderError, ProviderInvocation,
    ProviderLimits, ProviderResult, ReasonCode, ResourceScopeCapabilities, ResourceScopes,
    ResourceType, ResourceTypeDescriptor, ScopeRequest, ScopeResolution, ServiceDescriptor,
    UpstreamAuthority, UpstreamCall, UpstreamClient, UpstreamClientSpec, ValidationContext,
    complete_upstream_trace, is_literal_loopback, parse_backend_config, read_bounded_body,
    take_upstream_trace,
};
use async_trait::async_trait;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;
use url::Url;

/// The development OAuth test-records backend. Its per-user credential is
/// the caller's delegated OAuth connection, configured separately under
/// `[credentials.per_user.oauth_stub]` and `[oauth.registrations]`.
pub static OAUTH_STUB_BACKEND: BackendRegistration = BackendRegistration::new(
    agent_access_provider::module_metadata!(),
    "oauth_stub",
    parse_backend_config::<OAuthStubProviderConfig>,
)
.with_resource_types(&[&OAUTH_COLLECTION_RESOURCE])
.development_only();

/// Collections served by the development OAuth test provider.
pub static OAUTH_COLLECTION_RESOURCE: ResourceTypeDescriptor = ResourceTypeDescriptor::new(
    ResourceType::from_static("oauth_collection"),
    "OAuth test collection",
    "OAuth test collections",
    "alpha",
    is_oauth_collection,
    &[],
);

fn is_oauth_collection(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// `[providers.oauth_stub]`: where the test server's records API listens.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuthStubProviderConfig {
    /// The records API origin. It must be a literal-IP loopback URL, which
    /// the backend reaches directly rather than through an egress proxy.
    pub base_url: String,
}

impl OAuthStubProviderConfig {
    /// The records API origin, with a trailing slash so routes join below it.
    fn base(&self) -> Result<Url, String> {
        let base = Url::parse(&self.base_url)
            .map_err(|_| "providers.oauth_stub.base_url must be a URL".to_string())?;
        if !matches!(base.scheme(), "http" | "https")
            || !is_literal_loopback(&base)
            || !base.username().is_empty()
            || base.password().is_some()
        {
            return Err(
                "providers.oauth_stub.base_url must be an http or https literal-IP loopback URL"
                    .into(),
            );
        }
        if base.path() != "/" || base.query().is_some() || base.fragment().is_some() {
            return Err(
                "providers.oauth_stub.base_url must be an origin with no path, query or fragment"
                    .into(),
            );
        }
        Ok(base)
    }
}

impl BackendConfig for OAuthStubProviderConfig {
    fn deployment_settings(&self) -> serde_json::Value {
        let Self { base_url } = self;
        serde_json::json!({"base_url": base_url})
    }

    fn kind(&self) -> &'static str {
        "oauth_stub"
    }

    fn validate(&self, _context: &ValidationContext<'_>, errors: &mut Vec<String>) {
        if let Err(error) = self.base() {
            errors.push(error);
        }
    }

    /// The records service acts on the test server at `base_url`.
    fn descriptor(&self) -> ServiceDescriptor {
        let descriptor = oauth_stub_descriptor();
        match self
            .base()
            .ok()
            .and_then(|base| UpstreamAuthority::from_base_url(base.as_str()).ok())
        {
            Some(authority) => descriptor.with_upstream_authority(authority),
            None => descriptor,
        }
    }

    fn egress_proxies(&self) -> Vec<(String, &EgressProxyConfig)> {
        Vec::new()
    }

    fn build(&self, host: &BuildContext<'_>) -> Result<Arc<dyn Provider>, ProviderBuildError> {
        let base = self.base().map_err(ProviderBuildError::invalid)?;
        Ok(Arc::new(OAuthRecordsProvider::new(
            &base,
            host.clients(),
            host.limits(),
        )?))
    }
}

/// The OAuth test-records service. Its per-user credential is the caller's
/// delegated OAuth connection.
fn oauth_stub_descriptor() -> ServiceDescriptor {
    let collection = || json!({"type":"string","pattern":"^[a-z0-9_-]{1,64}$"});
    let schema = |required: Value, properties: Value| json!({"type":"object","required":required,"properties":properties,"additionalProperties":false});
    // The records API's JSON is passed through verbatim, including scalar,
    // array and null roots: an explicit opaque leaf.
    let passthrough =
        |description: &str| ActionResultSchemas::new(json!({"description": description}));
    ServiceDescriptor::new("oauth_stub", "OAuth Test Records")
        .with_resource_scopes(BTreeMap::from([(
            "collection".into(),
            ResourceScopeCapabilities::new(
                OAUTH_COLLECTION_RESOURCE.id().clone(),
                vec!["exact".into(), "all".into()],
            ),
        )]))
        .with_actions(vec![
            ActionDescriptor::new(
                "record.list",
                "List records in an authorized test collection",
                schema(json!(["collection"]), json!({"collection": collection()})),
            )
            .documentation(action_documentation("record.list"))
            .result_schemas(passthrough(
                "The records API's collection response, passed through verbatim.",
            ))
            .read_only()
            .scope("collection")
            .credential_modes(["per_user"])
            .audit_input("collection", "Collection"),
            ActionDescriptor::new(
                "record.view",
                "Read one record in an authorized test collection",
                schema(
                    json!(["collection", "id"]),
                    json!({
                        "collection": collection(),
                        "id": {"type":"string","pattern":"^[a-zA-Z0-9_-]{1,128}$"}
                    }),
                ),
            )
            .documentation(action_documentation("record.view"))
            .result_schemas(passthrough(
                "The records API's record, passed through verbatim.",
            ))
            .read_only()
            .scope("collection")
            .credential_modes(["per_user"])
            .audit_input("collection", "Collection")
            .audit_input("id", "Record ID"),
            ActionDescriptor::new(
                "account.view",
                "Read the connected test account identity",
                schema(json!([]), json!({})),
            )
            .documentation(action_documentation("account.view"))
            .result_schemas(passthrough(
                "The records API's account identity, passed through verbatim.",
            ))
            .read_only()
            .credential_modes(["per_user"]),
        ])
        .with_credentials(
            CredentialDescriptor::default()
                .delegated("Lets agents read the test records your account can reach."),
        )
}

fn action_documentation(action: &str) -> Value {
    let mut documentation = json!({
        "fixture":"Optional development fixture only; use these actions when the caller-filtered catalog advertises oauth_stub. The human owner connects the test account in the Broker portal. All actions use per_user delegated OAuth held by the Broker; never obtain upstream tokens or pass them as action inputs.",
        "recovery":"For oauth_reconnect_required or oauth_refresh_uncertain, ask the account owner to reconnect in the portal; agent invocation tokens cannot complete browser consent. An operator resolves oauth_application_credential or persistent oauth_request_rejected. Do not loop on transient failures: refresh attempts have a persisted cooldown. The provider can recover once after an upstream 401 using the Broker's delegated connection; callers do not substitute credentials.",
        "limits":"Responses are bounded by the smaller of the configured upstream response limit and 1 MiB. These actions accept no pageToken, cursor, offset or maxResults; do not invent pagination inputs."
    });
    match action {
        "account.view" => {
            documentation["typedCommand"] = json!(
                "Typed CLI wrapper: agent-access oauth-stub account [OPTIONS]; run agent-access oauth-stub account --help for flags and input alternatives."
            );
            documentation["account"] = json!(
                "Reads the connected test account identity with empty inputs. It requires its own account.view action grant and has no collection selector; collection access alone does not grant this read."
            );
            documentation["inputExamples"] =
                json!([{"label":"Connected test account","inputs":{}}]);
        }
        "record.list" | "record.view" => {
            documentation["collection"] = json!(
                "Pass the collection's canonical name, not its Broker policy resource ID. Both list and view require collection: 1–64 lowercase ASCII letters, digits, underscores or hyphens. Authorization uses oauth_collection resources and groups; it is checked for every read and does not follow from possessing a record ID."
            );
            if action == "record.list" {
                documentation["typedCommand"] = json!(
                    "Typed CLI wrapper: agent-access oauth-stub record list [OPTIONS] --collection <COLLECTION>; run agent-access oauth-stub record list --help for flags and input alternatives."
                );
                documentation["listing"] = json!(
                    "Reads one bounded collection response from the connected test account. The only input is collection; use a returned record ID with separately granted record.view and the same collection."
                );
                documentation["inputExamples"] =
                    json!([{"label":"List test records","inputs":{"collection":"alpha"}}]);
            } else {
                documentation["typedCommand"] = json!(
                    "Typed CLI wrapper: agent-access oauth-stub record view [OPTIONS] --collection <COLLECTION> <ID>; run agent-access oauth-stub record view --help for flags and input alternatives."
                );
                documentation["record"] = json!(
                    "Requires collection and id. The record ID is 1–128 ASCII letters, digits, underscores or hyphens. The upstream request includes the authorized collection as well as the ID, so an ID cannot bypass collection policy."
                );
                documentation["inputExamples"] = json!([{"label":"Read one test record","inputs":{"collection":"alpha","id":"alice-alpha-1"}}]);
            }
        }
        _ => unreachable!("declared OAuth fixture action"),
    }
    documentation
}

/// The records API at the configured base URL. The runtime lends each
/// invocation the caller's delegated OAuth access; the provider only
/// presents it.
struct OAuthRecordsProvider {
    client: UpstreamClient,
    max_bytes: u64,
}

impl OAuthRecordsProvider {
    fn new(
        base: &Url,
        clients: &dyn UpstreamClientFactory,
        limits: &ProviderLimits,
    ) -> Result<Self, ProviderBuildError> {
        // Like an OAuth authorization server, the literal-IP loopback records
        // API is reached directly. The host grants that route only because
        // this registration is development-only and the deployment enables
        // it; it rejects the client otherwise.
        let client = UpstreamClient::build(
            UpstreamClientSpec::new(
                "providers.oauth_stub",
                "oauth_stub",
                base,
                EgressDeclaration::LiteralLoopback,
                &[format!("{base}**")],
                ClientProfile::Request,
            ),
            clients,
        )?;
        Ok(Self {
            client,
            max_bytes: limits.max_upstream_response_bytes.min(1024 * 1024),
        })
    }

    async fn send(
        &self,
        url: &Url,
        access: &DelegatedAccess,
        attempt: u32,
    ) -> Result<reqwest::Response, ProviderError> {
        let authorization = access.authorization();
        let request = self
            .client
            .request(reqwest::Method::GET, url.clone())
            .header("X-Stub-Target", access.target())
            .header("X-Stub-Audience", access.audience());
        self.client
            .send(
                request,
                UpstreamCall::new("records.read")
                    .with_attempt(attempt)
                    .with_authorization(&authorization),
            )
            .await
            .map_err(|error| match error {
                agent_access_provider::UpstreamError::Authorization(failure) => *failure,
                other => {
                    ProviderError::error(other.reason_code(), "OAuth records upstream unavailable")
                }
            })
    }

    async fn read_body(&self, mut response: reqwest::Response) -> Result<Value, ProviderError> {
        if !response.status().is_success() {
            complete_upstream_trace(&mut response, Some(ReasonCode::UpstreamFailed.into()));
            return Err(ProviderError::error(
                ReasonCode::UpstreamFailed,
                "OAuth records request failed",
            ));
        }
        let trace = take_upstream_trace(&mut response);
        let finish = |reason: Option<ReasonCode>| {
            if let Some(trace) = trace {
                trace.complete(reason.map(Into::into));
            }
        };
        let bytes = match read_bounded_body(response, self.max_bytes, None).await {
            Ok(bytes) => bytes,
            Err(BodyReadError::TooLarge) => {
                finish(Some(ReasonCode::UpstreamProtocolFailed));
                return Err(ProviderError::error(
                    ReasonCode::UpstreamProtocolFailed,
                    "OAuth records response exceeds limit",
                ));
            }
            Err(_) => {
                finish(Some(ReasonCode::UpstreamConnectionFailed));
                return Err(ProviderError::error(
                    ReasonCode::UpstreamConnectionFailed,
                    "OAuth records response unavailable",
                ));
            }
        };
        match serde_json::from_slice(&bytes) {
            Ok(value) => {
                finish(None);
                Ok(value)
            }
            Err(_) => {
                finish(Some(ReasonCode::UpstreamProtocolFailed));
                Err(ProviderError::error(
                    ReasonCode::UpstreamProtocolFailed,
                    "OAuth records response is invalid",
                ))
            }
        }
    }
}

impl OAuthRecordsProvider {
    fn local_scopes(&self, action: &str, inputs: &Value) -> Result<ResourceScopes, ProviderError> {
        let invalid = || {
            ProviderError::deny(
                ReasonCode::InputInvalid,
                "Invalid OAuth records action inputs",
            )
        };
        let object = inputs.as_object().ok_or_else(invalid)?;
        if action == "account.view" {
            return if object.is_empty() {
                Ok(BTreeMap::new())
            } else {
                Err(invalid())
            };
        }
        if !matches!(action, "record.list" | "record.view") {
            return Err(invalid());
        }
        let collection = object
            .get("collection")
            .and_then(Value::as_str)
            .ok_or_else(invalid)?;
        if !is_oauth_collection(collection) {
            return Err(invalid());
        }
        if object
            .keys()
            .any(|k| k != "collection" && (k != "id" || action != "record.view"))
        {
            return Err(invalid());
        }
        if action == "record.view" {
            let id = object
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(invalid)?;
            if id.is_empty()
                || id.len() > 128
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Err(invalid());
            }
        }
        Ok(BTreeMap::from([(
            "collection".into(),
            vec![collection.into()],
        )]))
    }
}

#[async_trait]
impl Provider for OAuthRecordsProvider {
    // The runtime performs all action, resource and credential-mode admission
    // and lends the invocation its delegated credential only after policy.
    async fn resolve_scopes(
        &self,
        request: ScopeRequest<'_>,
    ) -> Result<ScopeResolution, ProviderError> {
        self.local_scopes(request.action(), request.inputs())
            .map(ScopeResolution::resources)
    }

    async fn invoke(&self, request: ProviderInvocation) -> Result<ProviderResult, ProviderError> {
        self.local_scopes(request.action(), request.inputs())?;
        let delegated = request.execution().delegated().ok_or_else(|| {
            ProviderError::deny(
                ReasonCode::CredentialNotProvisioned,
                "OAuth records need the caller's delegated OAuth connection",
            )
        })?;
        let mut url = self
            .client
            .base()
            .join(match request.action() {
                "account.view" => "me",
                _ => "api/records",
            })
            .map_err(|_| ProviderError::error(ReasonCode::InputInvalid, "Invalid records route"))?;
        if request.action() == "record.view" {
            url.path_segments_mut()
                .map_err(|_| {
                    ProviderError::error(ReasonCode::InputInvalid, "Invalid records route")
                })?
                .push(request.inputs()["id"].as_str().unwrap());
        }
        if let Some(collection) = request.inputs().get("collection").and_then(Value::as_str) {
            url.query_pairs_mut().append_pair("collection", collection);
        }
        let started = Instant::now();
        let access = delegated.access();
        let mut response = self.send(&url, &access, 1).await?;
        if response.status() == reqwest::StatusCode::UNAUTHORIZED {
            complete_upstream_trace(&mut response, Some(ReasonCode::CredentialInvalid.into()));
            drop(response);
            delegated.mark_rejected(access.version()).await?;
            let replacement = delegated.recover_after_unauthorized().await?;
            response = self.send(&url, &replacement, 2).await?;
            if response.status() == reqwest::StatusCode::UNAUTHORIZED {
                delegated.mark_rejected(replacement.version()).await?;
            }
        }
        let status = response.status().as_u16();
        let result = self.read_body(response).await?;
        Ok(ProviderResult::new(result)
            .with_audit(json!({"provider":"oauth_stub","operation":request.action()}))
            .with_upstream(Some(status), Some(started.elapsed().as_millis() as u64)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(base_url: &str) -> OAuthStubProviderConfig {
        OAuthStubProviderConfig {
            base_url: base_url.into(),
        }
    }

    #[test]
    fn base_url_must_be_a_literal_loopback_origin() {
        for accepted in [
            "http://127.0.0.1:8099",
            "http://127.0.0.1:8099/",
            "https://127.0.0.2",
            "http://[::1]:8099",
        ] {
            let base = config(accepted).base().unwrap();
            assert_eq!(base.path(), "/", "{accepted}");
        }
        for rejected in [
            "http://localhost:8099",
            "https://localhost",
            "https://records.example.test",
            "http://10.0.0.1:8099",
            "ftp://127.0.0.1",
            "http://user:secret@127.0.0.1:8099",
            "http://127.0.0.1:8099/api",
            "http://127.0.0.1:8099/?tenant=one",
            "http://127.0.0.1:8099/#records",
            "127.0.0.1:8099",
        ] {
            assert!(config(rejected).base().is_err(), "{rejected}");
        }
    }

    #[test]
    fn the_records_client_requests_the_literal_loopback_route() {
        let host = agent_access_provider::test_support::TestHost::default();
        config("http://127.0.0.1:8099")
            .build(&host.context())
            .unwrap();
        let clients = host.built_clients();
        assert_eq!(clients.len(), 1);
        let client = &clients[0];
        assert_eq!(client.label, "providers.oauth_stub");
        assert_eq!(client.provider, "oauth_stub");
        assert_eq!(client.base.as_str(), "http://127.0.0.1:8099/");
        assert_eq!(client.profile, ClientProfile::Request);
        assert!(client.literal_loopback);
        // A table that skipped validation still never builds a client.
        assert!(
            config("http://localhost:8099")
                .build(&host.context())
                .is_err()
        );
        assert_eq!(host.built_clients().len(), 1);
    }

    #[test]
    fn the_descriptor_validates_and_audits_the_collection_and_record() {
        let descriptor = oauth_stub_descriptor();
        assert_eq!(descriptor.validate(), Ok(()));
        let audited = |name: &str| {
            descriptor
                .action(name)
                .unwrap()
                .audit_inputs
                .iter()
                .map(|input| (input.input(), input.label()))
                .collect::<Vec<_>>()
        };
        assert_eq!(audited("record.list"), [("collection", "Collection")]);
        assert_eq!(
            audited("record.view"),
            [("collection", "Collection"), ("id", "Record ID")]
        );
        assert!(audited("account.view").is_empty());
    }

    #[test]
    fn passthrough_result_schemas_preserve_every_json_root_kind() {
        let descriptor = oauth_stub_descriptor();
        descriptor.validate().unwrap();
        for action in &descriptor.actions {
            for value in [
                json!({"record": {"custom": [true, null, 7]}}),
                json!([{"id": "record-one"}, "opaque"]),
                json!("opaque"),
                json!(17),
                json!(1.5),
                json!(false),
                Value::Null,
            ] {
                agent_access_provider::test_support::assert_result_conforms(
                    action,
                    &Ok(ProviderResult::new(value)),
                );
            }
        }
    }

    #[test]
    fn documentation_examples_use_the_real_scope_parser_without_pagination() {
        let host = agent_access_provider::test_support::TestHost::default();
        let provider = OAuthRecordsProvider::new(
            &Url::parse("http://127.0.0.1:8099/").unwrap(),
            &host,
            &host.limits,
        )
        .unwrap();
        let descriptor = oauth_stub_descriptor();
        assert_eq!(descriptor.validate(), Ok(()));
        for action in &descriptor.actions {
            let examples = action.documentation.as_ref().unwrap()["inputExamples"]
                .as_array()
                .unwrap();
            assert_eq!(examples.len(), 1);
            let inputs = &examples[0]["inputs"];
            let scopes = provider.local_scopes(&action.action, inputs).unwrap();
            if action.action == "account.view" {
                assert!(scopes.is_empty());
                assert_eq!(inputs, &json!({}));
            } else {
                assert_eq!(
                    scopes,
                    BTreeMap::from([("collection".into(), vec!["alpha".into()])])
                );
            }
            for field in ["pageToken", "cursor", "offset", "maxResults"] {
                let mut invalid = inputs.clone();
                invalid[field] = json!(1);
                assert!(provider.local_scopes(&action.action, &invalid).is_err());
            }
        }
    }

    #[test]
    fn the_table_is_strict_and_requires_base_url() {
        assert!(
            serde_json::from_value::<OAuthStubProviderConfig>(json!({
                "base_url": "http://127.0.0.1:8099",
                "allow_insecure_loopback": true
            }))
            .is_err()
        );
        assert!(serde_json::from_value::<OAuthStubProviderConfig>(json!({})).is_err());
    }

    #[test]
    fn the_registration_is_a_development_fixture_owning_oauth_collections() {
        assert!(OAUTH_STUB_BACKEND.is_development_only());
        assert_eq!(OAUTH_STUB_BACKEND.kind(), "oauth_stub");
        assert_eq!(
            OAUTH_STUB_BACKEND
                .resource_types()
                .iter()
                .map(|descriptor| descriptor.id().as_str())
                .collect::<Vec<_>>(),
            ["oauth_collection"]
        );
        assert!(is_oauth_collection("alpha_1-b"));
        assert!(!is_oauth_collection("Alpha"));
        assert!(!is_oauth_collection(&"a".repeat(65)));
        let descriptor = config("http://127.0.0.1:8099").descriptor();
        assert_eq!(
            descriptor
                .actions
                .iter()
                .map(|action| action.action.as_str())
                .collect::<Vec<_>>(),
            ["record.list", "record.view", "account.view"]
        );
        assert_eq!(
            descriptor.upstream_authority,
            Some(UpstreamAuthority::from_base_url("http://127.0.0.1:8099").unwrap())
        );
        assert!(
            config("http://localhost:8099")
                .descriptor()
                .upstream_authority
                .is_none()
        );
    }
}

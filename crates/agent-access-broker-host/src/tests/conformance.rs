//! Backend-contract acceptance: the test-only conformance backend
//! (`agent-access-conformance`) is registered beside the linked backends and
//! served by every broker surface: configuration, validation, discovery,
//! runtime specs, invocation (JSON with selected bodies, raw download, multipart
//! upload), MCP, private resource attributes under managed policy, and the
//! portal's resource, grant, and attribute helpers. Nothing outside its crate
//! and the registration list knows about it.
use super::mcp;
use super::*;
use agent_access_conformance::{
    CONFORMANCE_BACKEND, CONFORMANCE_ENDPOINT_RESOURCE, CONFORMANCE_ITEM_RESOURCE,
    ConformanceConfig,
};
use agent_access_core::{
    BackendRegistry, ConfigError, ProvidersConfig, parse_broker_config_raw, validate_broker_config,
};
use sha2::{Digest, Sha256};
use wiremock::matchers::{body_bytes, header as header_is, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const UPSTREAM_TOKEN: &str = "conformance-upstream-token";
const IDENTITY_TOKEN: &str = "conformance-identity-token";
const PORTAL_FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../apps/portal/unit/conformance.fixture.json"
);

/// The linked backends plus the conformance backend.
fn registry() -> Arc<BackendRegistry> {
    Arc::new(conformance_registry())
}

fn conformance_registry() -> BackendRegistry {
    let linked = crate::backend_registry();
    let registrations = linked
        .registrations()
        .chain([&CONFORMANCE_BACKEND])
        .collect::<Vec<_>>();
    BackendRegistry::new(registrations)
        .and_then(|registry| registry.with_gateways(linked.gateway_registrations()))
        .unwrap()
}

/// A broker serving the conformance backend at `base_url`, with its secrets
/// in `dir`.
fn broker_toml(base_url: &str, dir: &Path) -> String {
    format!(
        r#"
[deployment]
environment = "development"
enable_fake_service = true

[identity]
mode = "required"
authority = "toml"

[[identity.sources]]
name = "conformance"
type = "static_principals"
header = "Authorization"
scheme = "Bearer"

[[identity.sources.principals]]
principal = "conformance-user"
token_refs = ["file:{dir}/identity-token"]

[providers.conformance]
base_url = "{base_url}"
allowed_upstream_hosts = ["{base_url}/**"]
max_upload_bytes = 4096

[credentials.service.conformance]
type = "bearer_token"
token_ref = "file:{dir}/upstream-token"

[policy]
authority = "toml"
default_decision = "deny"

[[policy.resources]]
id = "shelf-one"
resource_type = "conformance_item"
selector = {{ kind = "namespace", value = "shelf-one" }}
allowed_execution_contexts = ["default"]

[[policy.grants]]
subjects = ["user:conformance-user"]
service = "conformance"
actions = ["item.view", "item.download", "item.upload", "item.list", "item.note.view"]
resources = {{ resource_ids = ["shelf-one"] }}
credential_mode = "service"

[limits]
upload_spool_dir = "{dir}/spool"
"#,
        dir = dir.display()
    )
}

fn validation_errors(config: &BrokerConfig) -> Vec<String> {
    match validate_broker_config(config) {
        Err(ConfigError::Invalid { errors }) => errors,
        other => panic!("expected invalid configuration, got {other:?}"),
    }
}

struct Conformance {
    _dir: tempfile::TempDir,
    _broker: TestBroker,
    server: MockServer,
    app: Router,
}

async fn conformance() -> Conformance {
    conformance_with_universal_reach(false).await
}

async fn conformance_with_universal_reach(universal: bool) -> Conformance {
    conformance_with_config(|config| {
        if universal {
            config.policy.resources[0].selector = agent_access_provider::ResourceSelector::All;
        }
    })
    .await
}

async fn conformance_with_config(configure: impl FnOnce(&mut BrokerConfig)) -> Conformance {
    let dir = tempfile::tempdir().unwrap();
    create_private_dir(dir.path());
    std::fs::write(dir.path().join("upstream-token"), UPSTREAM_TOKEN).unwrap();
    std::fs::write(dir.path().join("identity-token"), IDENTITY_TOKEN).unwrap();
    let server = MockServer::start().await;
    let mut config = parse_broker_config_raw(
        "conformance.toml",
        &broker_toml(&server.uri(), dir.path()),
        &registry(),
    )
    .unwrap();
    configure(&mut config);
    validate_broker_config(&config).unwrap();
    let broker = TestBroker::start_config(&config).await;
    let app = broker.app();
    Conformance {
        _dir: dir,
        _broker: broker,
        server,
        app,
    }
}

#[tokio::test]
async fn conformance_universal_reach_discloses_only_embedded_metadata_after_real_admission() {
    for universal in [false, true] {
        let fixture = conformance_with_universal_reach(universal).await;
        Mock::given(method("GET"))
            .and(path("/items/shelf-one/item-one"))
            .and(header_is(
                "authorization",
                format!("Bearer {UPSTREAM_TOKEN}").as_str(),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "title": "Source title", "body": "Source body",
                "relatedTitle": "Other resource title"
            })))
            .expect(1)
            .mount(&fixture.server)
            .await;
        let response = fixture
            .invoke(
                "item.view",
                json!({"inputs":{"item":"shelf-one/item-one"}}),
                None,
            )
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        let response = response_json(response).await;
        assert_eq!(
            response["resourceScopes"],
            json!({"item":["shelf-one/item-one"]})
        );
        assert_eq!(response["result"]["item"]["path"], "shelf-one/item-one");
        if universal {
            assert_eq!(
                response["result"]["item"]["relatedTitle"],
                "Other resource title"
            );
        } else {
            assert!(response["result"]["item"].get("relatedTitle").is_none());
            assert!(!response.to_string().contains("Other resource title"));
        }
        assert_eq!(fixture.server.received_requests().await.unwrap().len(), 1);
    }
}

#[tokio::test]
async fn conformance_companion_reads_use_real_admission_without_changing_plain_reads() {
    for companion_allowed in [false, true] {
        let fixture = conformance_with_config(|config| {
            if !companion_allowed {
                config.policy.grants[0]
                    .actions
                    .retain(|action| action != "item.note.view");
            }
        })
        .await;
        fixture
            .item("shelf-one/item-one", "Item One", "Primary *body*")
            .await;
        Mock::given(method("GET"))
            .and(path("/items/shelf-one/item-one/note"))
            .and(header_is(
                "authorization",
                format!("Bearer {UPSTREAM_TOKEN}").as_str(),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"body": "Note *body*"})))
            .expect(if companion_allowed { 3 } else { 0 })
            .mount(&fixture.server)
            .await;

        let included = response_json(
            fixture
                .invoke(
                    "item.view",
                    json!({
                        "inputs": {"item": "shelf-one/item-one", "includeNote": true},
                        "outputContentFormat": "text"
                    }),
                    None,
                )
                .await,
        )
        .await;
        if companion_allowed {
            assert_eq!(included["decision"], "allow", "{included}");
            assert_eq!(
                included["resourceScopes"],
                json!({"item": ["shelf-one/item-one"]})
            );
            assert_eq!(
                included["result"]["note"]["body"],
                json!({"format": "text", "value": "Note *body*"})
            );
            // Only the requested item and its note were fetched; proving the
            // companion did not perform another upstream operation.
            assert_eq!(fixture.server.received_requests().await.unwrap().len(), 2);
        } else {
            assert_eq!(included["decision"], "deny", "{included}");
            assert_eq!(included["reasonCode"], "service_action_denied");
            assert!(fixture.server.received_requests().await.unwrap().is_empty());
        }

        let plain = response_json(
            fixture
                .invoke(
                    "item.view",
                    json!({"inputs": {"item": "shelf-one/item-one"}, "outputContentFormat": "text"}),
                    None,
                )
                .await,
        )
        .await;
        assert_eq!(plain["decision"], "allow", "{plain}");
        assert_eq!(
            plain["resourceScopes"],
            json!({"item": ["shelf-one/item-one"]})
        );
        assert!(plain["result"].get("note").is_none());
        assert_eq!(
            plain["result"]["item"]["body"],
            json!({"format": "text", "value": "Primary *body*"})
        );

        if companion_allowed {
            let direct = response_json(
                fixture
                    .invoke(
                        "item.note.view",
                        json!({"inputs": {"item": "shelf-one/item-one"}, "outputContentFormat": "text"}),
                        None,
                    )
                    .await,
            )
            .await;
            assert_eq!(direct["decision"], "allow", "{direct}");
            assert_eq!(direct["result"]["note"], included["result"]["note"]);
            let markdown = response_json(
                fixture
                    .invoke(
                        "item.view",
                        json!({
                            "inputs": {"item": "shelf-one/item-one", "includeNote": true}
                        }),
                        None,
                    )
                    .await,
            )
            .await;
            assert_eq!(markdown["decision"], "allow", "{markdown}");
            assert_eq!(
                markdown["result"]["note"]["body"],
                json!({"format": "markdown", "value": "Note \\*body\\*"})
            );
            assert_eq!(
                markdown["result"]["item"]["body"],
                json!({"format": "markdown", "value": "Primary \\*body\\*"})
            );
        }
        assert_eq!(
            fixture.server.received_requests().await.unwrap().len(),
            if companion_allowed { 6 } else { 1 }
        );
        fixture.server.verify().await;
    }
}

impl Conformance {
    async fn item(&self, item: &str, title: &str, body: &str) {
        Mock::given(method("GET"))
            .and(path(format!("/items/{item}")))
            .and(header_is(
                "authorization",
                format!("Bearer {UPSTREAM_TOKEN}").as_str(),
            ))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"title": title, "body": body})),
            )
            .mount(&self.server)
            .await;
    }

    async fn invoke(
        &self,
        action: &str,
        request: Value,
        accept: Option<&str>,
    ) -> axum::response::Response {
        let mut builder = Request::builder()
            .method(Method::POST)
            .uri(format!("/v1/invoke/conformance/{action}"))
            .extension(ConnectInfo(
                "127.0.0.1:44100".parse::<SocketAddr>().unwrap(),
            ))
            .header(REQUEST_ID_HEADER, format!("conformance-{action}"))
            .header(AUTHORIZATION, format!("Bearer {IDENTITY_TOKEN}"))
            .header(CONTENT_TYPE, "application/json");
        if let Some(accept) = accept {
            builder = builder.header(ACCEPT, accept);
        }
        self.app
            .clone()
            .oneshot(builder.body(Body::from(request.to_string())).unwrap())
            .await
            .unwrap()
    }

    async fn get(&self, uri: &str) -> Value {
        let authorization = format!("Bearer {IDENTITY_TOKEN}");
        let response = governed_get(
            self.app.clone(),
            uri,
            "conformance-spec",
            &[("Authorization", authorization.as_str())],
        )
        .await;
        let status = response.status();
        let body = response_json(response).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }
}

#[test]
fn conformance_backend_configures_through_its_registration_alone() {
    let base = "https://conformance.example.test";
    let raw = broker_toml(base, Path::new("/nonexistent"));
    let parse = |raw: &str| parse_broker_config_raw("conformance.toml", raw, &registry());

    let config = parse(&raw).unwrap();
    assert!(config.providers.get::<ConformanceConfig>().is_some());
    validate_broker_config(&config).unwrap();

    // The linked broker does not know the kind; typed configuration rejects
    // unknown fields.
    let linked = parse_broker_config_raw(
        "conformance.toml",
        &raw,
        &Arc::new(crate::backend_registry()),
    )
    .unwrap_err();
    assert!(linked.to_string().contains("conformance"), "{linked}");
    let unknown = parse(&raw.replace(
        "max_upload_bytes = 4096",
        "max_upload_bytes = 4096\nsurprise = true",
    ))
    .unwrap_err();
    assert!(unknown.to_string().contains("surprise"), "{unknown}");

    // The backend validates its own table, under its own configuration path.
    let invalid = parse(
        &raw.replace(&format!("\"{base}\""), "\"ftp://conformance.example.test\"")
            .replace(&format!("[\"{base}/**\"]"), "[]")
            .replace("max_upload_bytes = 4096", "max_upload_bytes = 0"),
    )
    .unwrap();
    let errors = validation_errors(&invalid);
    for expected in [
        "providers.conformance.base_url must use https, except loopback http in non-production",
        "providers.conformance.allowed_upstream_hosts must not be empty",
        "providers.conformance.max_upload_bytes must be between 1 and limits.max_http_body_bytes",
    ] {
        assert!(errors.iter().any(|error| error == expected), "{errors:?}");
    }

    // Development fixtures need the development switch.
    let production =
        parse(&raw.replace("enable_fake_service = true", "enable_fake_service = false")).unwrap();
    assert!(
        validation_errors(&production).iter().any(|error| error
            == "providers.conformance is a development backend and requires deployment.enable_fake_service")
    );

    // Its resource type's grammar governs resource entries.
    let entry = parse(&raw.replace(
        "selector = { kind = \"namespace\", value = \"shelf-one\" }",
        "selector = { kind = \"exact\", value = \"shelf-one\" }",
    ))
    .unwrap();
    assert!(
        validation_errors(&entry)
            .iter()
            .any(|error| error.contains("shelf-one") && error.contains("conformance_item")),
        "{:?}",
        validation_errors(&entry)
    );

    // Its managed credential profile is the only one its personal
    // credential connection may name.
    let managed = |profile: &str| {
        let mut config = parse(&raw).unwrap();
        super::use_token_connection(&mut config, "conformance", profile, &["conformance"]);
        config
    };
    let profile_errors = |profile: &str| match validate_broker_config(&managed(profile)) {
        Err(ConfigError::Invalid { errors }) => errors,
        _ => Vec::new(),
    };
    let supported = profile_errors("api_token");
    let unsupported = profile_errors("missing")
        .into_iter()
        .filter(|error| !supported.contains(error))
        .collect::<Vec<_>>();
    assert!(
        supported.iter().all(|error| !error.contains("api_token")),
        "{supported:?}"
    );
    assert!(
        unsupported.len() == 1 && unsupported[0].contains("missing"),
        "{unsupported:?}"
    );

    // Its route-bound profile is its own: a Git gateway never consumes a
    // connection that lists it, while the plain profile may be shared.
    let shared = |profile: &str| {
        let mut config = parse(&raw).unwrap();
        let mut gateway = super::test_git_gateway_config();
        gateway.credential_modes = vec!["per_user".to_string()];
        config
            .gateways
            .insert("conformance_git".to_string(), gateway);
        super::use_token_connection(
            &mut config,
            "conformance",
            profile,
            &["conformance", "conformance_git"],
        );
        match validate_broker_config(&config) {
            Err(ConfigError::Invalid { errors }) => errors,
            _ => Vec::new(),
        }
    };
    let route_bound = "is route-bound: only the provider declaring it may present it, so the gateway conformance_git cannot consume this connection";
    assert!(
        shared("routed_token")
            .iter()
            .any(|error| error.contains("routed_token") && error.contains(route_bound)),
        "{:?}",
        shared("routed_token")
    );
    assert!(
        shared("api_token")
            .iter()
            .all(|error| !error.contains("route-bound")),
        "{:?}",
        shared("api_token")
    );
}

#[tokio::test]
async fn conformance_actions_reach_every_discovery_surface() {
    let fixture = conformance().await;

    let capabilities = fixture.get("/v1/services/conformance").await;
    assert_eq!(
        capabilities["actions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|action| action["action"] == "item.view")
            .unwrap()["companionReadActions"],
        json!(["item.note.view"])
    );
    assert_eq!(
        capabilities["actions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|action| action["action"] == "item.list")
            .unwrap()["listingOf"],
        "conformance_item"
    );
    let catalog = fixture.get("/v1/spec/catalog").await;
    assert_eq!(catalog["version"], "agent-access.catalog.v3");
    for (id, supports_exclusions) in [("conformance_item", true), ("conformance_endpoint", false)] {
        let resource_type = catalog["resourceTypes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["id"] == id)
            .unwrap();
        assert_eq!(resource_type["supportsExclusions"], supports_exclusions);
    }
    let service = catalog["services"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["service"] == "conformance")
        .unwrap();
    assert_eq!(
        service["resourceScopes"]["item"]["resourceType"],
        "conformance_item"
    );
    let action = |name: &str| {
        service["actions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["action"] == name)
            .unwrap_or_else(|| panic!("catalog lacks {name}: {service}"))
            .clone()
    };
    let view = action("item.view");
    assert_eq!(view["io"]["type"], "json");
    assert_eq!(view["outputContentFormats"], json!(["markdown", "text"]));
    assert_eq!(view["nativeOutputContentFormat"], "text");
    assert_eq!(view["defaultOutputContentFormat"], "markdown");
    assert_eq!(view["companionReadActions"], json!(["item.note.view"]));
    assert_eq!(
        view["bodyFields"],
        json!([
            {
                "ownerPath": "/result/item", "field": "body", "optional": false,
                "nullable": false, "optionalOwnerPrefixes": [], "nullableOwnerPrefixes": []
            },
            {
                "ownerPath": "/result/note", "field": "body", "optional": false,
                "nullable": false, "optionalOwnerPrefixes": ["/result/note"],
                "nullableOwnerPrefixes": []
            }
        ])
    );
    assert_eq!(
        action("item.note.view")["bodyFields"],
        json!([{
            "ownerPath": "/result/note", "field": "body", "optional": false,
            "nullable": false, "optionalOwnerPrefixes": [], "nullableOwnerPrefixes": []
        }])
    );
    assert!(view.get("responseFormats").is_none());
    assert!(view.get("readContentFormats").is_none());
    assert!(view.get("renderedBodyOwners").is_none());
    assert!(view.get("optionalRenderedBodyOwnerPrefixes").is_none());
    assert_eq!(action("item.download")["io"]["type"], "raw_download");
    assert_eq!(action("item.upload")["io"]["type"], "multipart_upload");
    assert_eq!(action("item.upload")["io"]["plan"]["maxFiles"], 1);
    assert_eq!(action("item.list")["listingOf"], "conformance_item");
    assert!(action("item.view").get("listingOf").is_none());

    // OpenAPI projects each invocation shape: JSON with presentation
    // options, a raw stream with its metadata header, and multipart upload.
    let openapi = fixture.get("/v1/spec/openapi.json").await;
    let operation =
        |action: &str| openapi["paths"][format!("/v1/invoke/conformance/{action}")]["post"].clone();
    let view = operation("item.view");
    assert_eq!(
        view["x-agent-access-companion-read-actions"],
        json!(["item.note.view"])
    );
    assert_eq!(
        operation("item.list")["x-agent-access-listing-of"],
        "conformance_item"
    );
    assert!(view.get("x-agent-access-listing-of").is_none());
    let view_request = &view["requestBody"]["content"]["application/json"]["schema"];
    assert_eq!(
        view_request["properties"]["inputs"]["required"],
        json!(["item"])
    );
    assert_eq!(
        view_request["properties"]["outputContentFormat"]["enum"],
        json!(["markdown", "text"])
    );
    assert_eq!(
        view_request["properties"]["preferredOutputContentFormat"]["enum"],
        json!(["markdown", "text", "adf", "storage"])
    );
    assert!(
        view_request["properties"]["outputContentFormat"]
            .get("default")
            .is_none()
    );
    assert!(view_request["properties"].get("responseFormat").is_none());
    assert!(
        view_request["properties"]
            .get("readContentFormat")
            .is_none()
    );
    assert!(
        view["responses"]["200"]["content"]
            .get("application/json")
            .is_some()
    );
    let download = operation("item.download");
    let download_request = &download["requestBody"]["content"]["application/json"]["schema"];
    assert!(
        download_request["properties"]
            .get("outputContentFormat")
            .is_none()
    );
    assert_eq!(
        download_request["properties"]["preferredOutputContentFormat"]["enum"],
        json!(["markdown", "text", "adf", "storage"])
    );
    let raw = &download["responses"]["200"];
    assert_eq!(
        raw["content"]["application/octet-stream"]["schema"],
        json!({"type": "string", "format": "binary"})
    );
    assert!(
        raw["headers"].get(RESULT_METADATA_HEADER).is_some(),
        "{raw}"
    );
    assert_eq!(
        raw["headers"]["Content-Disposition"]["schema"],
        json!({"type": "string", "const": "attachment"})
    );
    assert_eq!(
        raw["headers"]["X-Content-Type-Options"]["schema"],
        json!({"type": "string", "const": "nosniff"})
    );
    let upload = operation("item.upload");
    let multipart = &upload["requestBody"]["content"]["multipart/form-data"];
    assert_eq!(multipart["schema"]["required"], json!(["request"]));
    assert_eq!(
        multipart["schema"]["properties"]["request"]["contentSchema"]["properties"]["inputs"]["required"],
        json!(["item", "attachments"])
    );
    assert_eq!(multipart["x-agent-access-upload-plan"]["maxFiles"], 1);

    // The send schema accepts each shape's request and rejects its
    // malformed variants.
    let send_schema = fixture.get("/v1/spec/send-schema.json").await;
    assert_eq!(
        send_schema["oneOf"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|variant| variant.get("x-agent-access-companion-read-actions"))
            .collect::<Vec<_>>(),
        vec![&json!(["item.note.view"])]
    );
    assert_eq!(
        send_schema["oneOf"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|variant| variant.get("x-agent-access-listing-of"))
            .collect::<Vec<_>>(),
        vec![&json!("conformance_item")]
    );
    let send = jsonschema::validator_for(&send_schema).unwrap();
    let request = |action: &str, extra: Value| {
        let mut request = json!({
            "version": "agent-access.send.v2", "kind": "invoke",
            "service": "conformance", "action": action,
            "inputs": {"item": "shelf-one/item-one"}
        });
        request
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        request
    };
    let upload_file = json!({"files": [{"role": "attachment", "path": "notes.txt"}]});
    let stream = json!({"responseMode": "stream", "output": {"type": "stdout"}});
    for (valid, request) in [
        (true, request("item.list", json!({"inputs": {}}))),
        (false, request("item.list", json!({}))),
        (
            true,
            request("item.view", json!({"outputContentFormat": "markdown"})),
        ),
        (
            false,
            request("item.view", json!({"outputContentFormat": "adf"})),
        ),
        (
            true,
            request("item.view", json!({"preferredOutputContentFormat": "adf"})),
        ),
        (
            false,
            request("item.view", json!({"preferredOutputContentFormat": null})),
        ),
        (
            false,
            request("item.view", json!({"responseFormat": "markdown"})),
        ),
        (
            false,
            request("item.view", json!({"readContentFormat": "text"})),
        ),
        (
            false,
            request("item.view", json!({"version": "agent-access.send.v1"})),
        ),
        (true, request("item.download", stream.clone())),
        (false, request("item.download", json!({}))),
        (
            false,
            request(
                "item.download",
                json!({"responseMode": "stream", "output": {"type": "stdout"}, "outputContentFormat": "markdown"}),
            ),
        ),
        (
            true,
            request(
                "item.download",
                json!({"responseMode": "stream", "output": {"type": "stdout"}, "preferredOutputContentFormat": "storage"}),
            ),
        ),
        (true, request("item.upload", upload_file.clone())),
        (false, request("item.upload", json!({}))),
        (
            false,
            request(
                "item.upload",
                json!({"files": [
                    {"role": "attachment", "path": "one.txt"}, {"role": "attachment", "path": "two.txt"}
                ]}),
            ),
        ),
    ] {
        assert_eq!(send.is_valid(&request), valid, "{request}");
    }

    let actions = fixture
        .get("/v1/services/conformance/actions?resource=shelf-one%2Fitem-one")
        .await;
    assert_eq!(
        actions["actions"],
        json!([
            "item.download",
            "item.list",
            "item.note.view",
            "item.upload",
            "item.view"
        ])
    );
    let outside = fixture
        .get("/v1/services/conformance/actions?resource=shelf-two%2Fitem-one")
        .await;
    assert_eq!(outside["actions"], json!([]));
}

#[tokio::test]
async fn conformance_live_listing_uses_only_its_own_authority_and_filters_before_release() {
    let fixture = conformance().await;
    let access = fixture
        .get("/v1/services/conformance/resource-access?action=item.list")
        .await;
    assert_eq!(access["executionContext"], "default");
    assert_eq!(access["availability"]["state"], "available");
    assert_eq!(
        access["liveListings"],
        json!([{
            "service": "conformance", "action": "item.list", "resourceType": "conformance_item"
        }])
    );
    assert_eq!(access["access"][0]["enforcement"], "results");
    assert_eq!(access["registeredResources"]["items"], json!([]));
    assert!(fixture.server.received_requests().await.unwrap().is_empty());

    Mock::given(method("GET"))
        .and(path("/items"))
        .and(header_is(
            "authorization",
            format!("Bearer {UPSTREAM_TOKEN}").as_str(),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"items": [
            "shelf-one/second", "shelf-two/private", "shelf-one/first", "shelf-one/first"
        ]})))
        .expect(1)
        .mount(&fixture.server)
        .await;
    let response = fixture
        .invoke("item.list", json!({"inputs": {}}), None)
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = response_json(response).await;
    assert_eq!(
        body["result"]["items"],
        json!([
            {"path": "shelf-one/first"}, {"path": "shelf-one/second"}
        ])
    );
    assert!(!body.to_string().contains("shelf-two"));
    let response = fixture
        .invoke(
            "item.list",
            json!({"inputs": {"item": "shelf-two/private"}}),
            None,
        )
        .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let invalid = response_json(response).await;
    assert_eq!(invalid["decision"], "deny", "{invalid}");
    assert_eq!(invalid["reasonCode"], "input_invalid", "{invalid}");
    assert_eq!(fixture.server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn conformance_actions_move_selected_json_bodies_downloads_and_uploads() {
    let fixture = conformance().await;
    fixture
        .item("shelf-one/item-one", "Item One", "Body *text*")
        .await;

    let view = fixture
        .invoke(
            "item.view",
            json!({"inputs": {"item": "shelf-one/item-one"}}),
            None,
        )
        .await;
    let body = response_json(view).await;
    assert_eq!(body["decision"], "allow", "{body}");
    assert_eq!(body["result"]["item"]["title"], "Item One");
    assert_eq!(
        body["result"]["item"]["body"],
        json!({"format": "markdown", "value": "Body \\*text\\*"})
    );
    assert!(body["result"]["item"].get("renderedBody").is_none());
    let text = response_json(
        fixture
            .invoke(
                "item.view",
                json!({"inputs": {"item": "shelf-one/item-one"}, "outputContentFormat": "text"}),
                None,
            )
            .await,
    )
    .await;
    assert_eq!(
        text["result"]["item"]["body"],
        json!({"format": "text", "value": "Body *text*"})
    );
    let markdown = fixture
        .invoke(
            "item.view",
            json!({
                "inputs": {"item": "shelf-one/item-one"},
                "outputContentFormat": "markdown", "preferredOutputContentFormat": "text"
            }),
            None,
        )
        .await;
    let markdown = response_json(markdown).await;
    assert_eq!(markdown["result"]["item"], body["result"]["item"]);
    let native = response_json(
        fixture
            .invoke(
                "item.view",
                json!({
                    "inputs": {"item": "shelf-one/item-one"},
                    "preferredOutputContentFormat": "storage"
                }),
                None,
            )
            .await,
    )
    .await;
    assert_eq!(native["result"]["item"], text["result"]["item"]);

    // Exact unsupported selections and obsolete selectors fail before provider I/O.
    let requests_before = fixture.server.received_requests().await.unwrap().len();
    for (selectors, status) in [
        (
            json!({"outputContentFormat": "adf"}),
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
        ),
        (
            json!({"outputContentFormat": "native"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"outputContentFormat": null}),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"outputContentFormat": "text", "preferredOutputContentFormat": null}),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"responseFormat": "markdown"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"readContentFormat": "text"}),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let mut request = json!({"inputs": {"item": "shelf-one/item-one"}});
        request
            .as_object_mut()
            .unwrap()
            .extend(selectors.as_object().unwrap().clone());
        let response = fixture.invoke("item.view", request, None).await;
        assert_eq!(response.status(), status, "{selectors}");
    }
    assert_eq!(
        fixture.server.received_requests().await.unwrap().len(),
        requests_before
    );

    Mock::given(method("GET"))
        .and(path("/items/shelf-one/item-one/content"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/plain")
                .set_body_bytes("downloaded bytes"),
        )
        .mount(&fixture.server)
        .await;
    let download = fixture
        .invoke(
            "item.download",
            json!({"inputs": {"item": "shelf-one/item-one"}, "preferredOutputContentFormat": "storage"}),
            Some(RAW_RESULT_MIME),
        )
        .await;
    assert_eq!(download.status(), StatusCode::OK);
    assert_eq!(download.headers()[CONTENT_TYPE], "text/plain");
    assert_eq!(download.headers()["content-disposition"], "attachment");
    assert_eq!(download.headers()["x-content-type-options"], "nosniff");
    let metadata: Value = serde_json::from_slice(
        &BASE64
            .decode(download.headers()[RESULT_METADATA_HEADER].to_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(metadata["result"]["size"], 16);
    let bytes = axum::body::to_bytes(download.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(&bytes[..], b"downloaded bytes");

    let content = b"uploaded bytes";
    let sha256 = Sha256::digest(content)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    Mock::given(method("PUT"))
        .and(path("/items/shelf-one/item-one/content"))
        .and(body_bytes(content.to_vec()))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"revision": 2})))
        .mount(&fixture.server)
        .await;
    let boundary = "conformance-boundary";
    let request = json!({"preferredOutputContentFormat": "adf", "inputs": {"item": "shelf-one/item-one", "attachments": [{
        "field": "file", "filename": "notes.txt", "contentType": "text/plain",
        "size": content.len(), "sha256": sha256
    }]}});
    let multipart = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"request\"\r\nContent-Type: application/json\r\n\r\n{request}\r\n\
         --{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"notes.txt\"\r\nContent-Type: text/plain\r\n\r\n{}\r\n\
         --{boundary}--\r\n",
        std::str::from_utf8(content).unwrap()
    );
    let upload = fixture
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/invoke/conformance/item.upload")
                .extension(ConnectInfo(
                    "127.0.0.1:44100".parse::<SocketAddr>().unwrap(),
                ))
                .header(REQUEST_ID_HEADER, "conformance-upload")
                .header(AUTHORIZATION, format!("Bearer {IDENTITY_TOKEN}"))
                .header(
                    CONTENT_TYPE,
                    format!("multipart/form-data; boundary={boundary}"),
                )
                .body(Body::from(multipart))
                .unwrap(),
        )
        .await
        .unwrap();
    let upload = response_json(upload).await;
    assert_eq!(upload["decision"], "allow", "{upload}");
    assert_eq!(upload["result"]["revision"], 2);
    assert_eq!(upload["result"]["sha256"], sha256);

    // Policy covers the shelf, not its neighbours; a denied item never
    // reaches the upstream.
    let requests_before = fixture.server.received_requests().await.unwrap().len();
    let denied = response_json(
        fixture
            .invoke(
                "item.view",
                json!({"inputs": {"item": "shelf-two/item-one"}}),
                None,
            )
            .await,
    )
    .await;
    assert_eq!(denied["decision"], "deny", "{denied}");
    assert_eq!(
        fixture.server.received_requests().await.unwrap().len(),
        requests_before
    );
}

#[tokio::test]
async fn conformance_upstream_rejections_keep_their_deny_outcomes_through_enforcement() {
    let fixture = conformance().await;
    for (item, status, reason) in [
        ("shelf-one/item-one", 401, "upstream_unauthorized"),
        ("shelf-one/item-two", 403, "upstream_forbidden"),
    ] {
        Mock::given(method("GET"))
            .and(path(format!("/items/{item}")))
            .respond_with(ResponseTemplate::new(status))
            .mount(&fixture.server)
            .await;
        let response = fixture
            .invoke("item.view", json!({"inputs": {"item": item}}), None)
            .await;
        assert_eq!(response.status(), StatusCode::FAILED_DEPENDENCY);
        let body = response_json(response).await;
        assert_eq!(body["decision"], "deny", "{body}");
        assert_eq!(body["reasonCode"], reason, "{body}");
    }
}

#[tokio::test]
async fn conformance_actions_are_mcp_tools_and_resource_types_are_published() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let token = dir.path().join("token");
    std::fs::write(&token, UPSTREAM_TOKEN).unwrap();
    let base = server.uri();
    let fixture = mcp::Fixture::new(|config| {
        config.providers = ProvidersConfig::new(registry())
            .with(agent_access_fake::FakeProviderConfig::default())
            .with(ConformanceConfig {
                base_url: base.clone(),
                allowed_upstream_hosts: vec![format!("{base}/**")],
                egress_proxy: None,
                max_upload_bytes: 4096,
                endpoints: false,
                shelves: vec!["shelf-one".into(), "shelf-two".into()],
            });
        config.credentials.service.insert(
            "conformance".into(),
            CredentialConfig {
                kind: "bearer_token".into(),
                token_ref: Some(format!("file:{}", token.display())),
                username_ref: None,
                provider: None,
                path: None,
                read_only: None,
                connection: None,
                profile: None,
            },
        );
        config.policy.resources.push(ResourceDefinition {
            id: "shelf-one".into(),
            browser_url: None,
            display_name: None,
            resource_type: CONFORMANCE_ITEM_RESOURCE.id().clone(),
            selector: ResourceSelector::Namespace {
                value: "shelf-one".into(),
            },
            allowed_execution_contexts: vec!["default".into()],
            enabled: true,
        });
        config.policy.resources.push(ResourceDefinition {
            id: "item-one".into(),
            browser_url: None,
            display_name: None,
            resource_type: CONFORMANCE_ITEM_RESOURCE.id().clone(),
            selector: ResourceSelector::Exact {
                value: "shelf-one/item-one".into(),
            },
            allowed_execution_contexts: vec!["default".into()],
            enabled: true,
        });
        config.policy.grants.push(PolicyGrantConfig {
            subjects: vec!["user:mcp-user".into()],
            service: "conformance".into(),
            actions: vec!["item.view".into()],
            resources: ResourceSelection {
                resource_ids: vec!["shelf-one".into(), "item-one".into()],
                resource_group_ids: vec![],
            },
            execution_contexts: None,
            credential_mode: "service".into(),
            priority: None,
        });
        // Every item except one shelf and one item, for downloads.
        for (id, selector) in [
            ("all-items", ResourceSelector::All),
            (
                "shelf-two",
                ResourceSelector::Namespace {
                    value: "shelf-two".into(),
                },
            ),
            (
                "withheld-item",
                ResourceSelector::Exact {
                    value: "shelf-one/withheld".into(),
                },
            ),
        ] {
            config.policy.resources.push(ResourceDefinition {
                id: id.into(),
                browser_url: None,
                display_name: None,
                resource_type: CONFORMANCE_ITEM_RESOURCE.id().clone(),
                selector,
                allowed_execution_contexts: vec!["default".into()],
                enabled: true,
            });
        }
        config
            .policy
            .resource_groups
            .push(agent_access_core::ResourceGroupDefinition {
                id: "public-items".into(),
                name: "Public items".into(),
                included_resource_ids: vec!["all-items".into()],
                excluded_resource_ids: vec!["shelf-two".into(), "withheld-item".into()],
            });
        config.policy.grants.push(PolicyGrantConfig {
            subjects: vec!["user:mcp-user".into()],
            service: "conformance".into(),
            actions: vec!["item.download".into()],
            resources: ResourceSelection {
                resource_ids: vec![],
                resource_group_ids: vec!["public-items".into()],
            },
            execution_contexts: None,
            credential_mode: "service".into(),
            priority: None,
        });
    })
    .await;
    Mock::given(method("GET"))
        .and(path("/items/shelf-one/item-one"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"title": "Item One", "body": "text"})),
        )
        .mount(&server)
        .await;

    let session = fixture.initialize().await;
    let listing = fixture.rpc(&session, 2, "tools/list", json!({})).await;
    let tool = agent_access_core::mcp::tool_name("conformance", "item.view");
    let listed = listing["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["name"] == tool.as_str())
        .unwrap_or_else(|| panic!("missing conformance view tool: {listing}"));
    assert_eq!(
        listed["inputSchema"]["properties"]["outputContentFormat"]["enum"],
        json!(["markdown", "text"])
    );
    assert!(
        listed["inputSchema"]["properties"]["outputContentFormat"]
            .get("default")
            .is_none()
    );
    for omitted in [
        "responseFormat",
        "readContentFormat",
        "preferredOutputContentFormat",
    ] {
        assert!(listed["inputSchema"]["properties"].get(omitted).is_none());
    }
    let resources = fixture
        .call(
            &session,
            3,
            "resource_access_describe",
            json!({"service": "conformance"}),
        )
        .await;
    let resources = mcp::structured(&resources).clone();
    // Each action retains its own scope: downloads have exclusions while views
    // cover the whole shelf. Registered items carry their addressing inputs.
    assert_eq!(
        resources["registeredResources"],
        json!({
            "source": "broker_configuration",
            "items": [
                {"id": "item-one", "type": "conformance_item", "value": "shelf-one/item-one",
                    "inputs": {"item": "shelf-one/item-one"}},
                {"id": "withheld-item", "type": "conformance_item", "value": "shelf-one/withheld",
                    "inputs": {"item": "shelf-one/withheld"}}
            ],
            "nextCursor": null
        })
    );
    assert_eq!(resources["coverageSemantics"], "single_target");
    assert!(
        resources.get("liveListings").is_none(),
        "an unrelated read grant does not grant live enumeration"
    );
    let access = resources["access"].as_array().unwrap();
    assert_eq!(access.len(), 2);
    for (action, restricted) in [("item.download", true), ("item.view", false)] {
        let entry = access
            .iter()
            .find(|entry| entry["action"] == action)
            .unwrap();
        assert_eq!(entry["scope"], "resource");
        assert_eq!(entry["resourceType"], "conformance_item");
        assert_eq!(entry["enforcement"], "request");
        assert!(
            entry["coverage"]
                .as_array()
                .unwrap()
                .iter()
                .any(|coverage| {
                    coverage["selector"] == json!({"kind":"namespace","value":"shelf-one"})
                        && coverage["restricted"] == restricted
                })
        );
    }
    // HTTP and service-scoped MCP discovery return the same document.
    let http = fixture
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/services/conformance/resource-access")
                .extension(ConnectInfo(
                    "127.0.0.1:45000".parse::<SocketAddr>().unwrap(),
                ))
                .header(REQUEST_ID_HEADER, "conformance-resources")
                .header(AUTHORIZATION, format!("Bearer {}", mcp::TOKEN_A))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(http.status(), StatusCode::OK);
    assert_eq!(response_json(http).await, resources);
    let scoped = mcp::scoped::initialize(&fixture, "/mcp/conformance", mcp::TOKEN_A).await;
    let scoped_resources = mcp::scoped::call(
        &fixture,
        "/mcp/conformance",
        &scoped,
        2,
        "resource_access_describe",
        json!({"service": "conformance"}),
    )
    .await;
    assert_eq!(mcp::structured(&scoped_resources), &resources);
    let downloads = fixture
        .call(
            &session,
            20,
            "resource_access_describe",
            json!({"service":"conformance", "action":"item.download"}),
        )
        .await;
    let downloads = mcp::structured(&downloads);
    assert_eq!(downloads["access"].as_array().unwrap().len(), 1);
    assert_eq!(downloads["access"][0]["action"], "item.download");
    assert_eq!(
        downloads["registeredResources"]["items"],
        json!([{"id":"item-one","type":"conformance_item","value":"shelf-one/item-one",
            "inputs":{"item":"shelf-one/item-one"}}])
    );
    let filtered = mcp::scoped::call(
        &fixture,
        "/mcp/conformance",
        &scoped,
        21,
        "resource_access_describe",
        json!({"service":"conformance", "action":"item.download", "prefix":"shelf-one/withheld"}),
    )
    .await;
    assert_eq!(mcp::structured(&filtered)["access"], downloads["access"]);
    assert_eq!(
        mcp::structured(&filtered)["registeredResources"]["items"],
        json!([])
    );
    let http_filtered = fixture
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/services/conformance/resource-access?action=item.download&prefix=shelf-one%2Fwithheld")
                .extension(ConnectInfo("127.0.0.1:45000".parse::<SocketAddr>().unwrap()))
                .header(REQUEST_ID_HEADER, "conformance-resource-access-filter")
                .header(AUTHORIZATION, format!("Bearer {}", mcp::TOKEN_A))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(http_filtered.status(), StatusCode::OK);
    assert_eq!(
        &response_json(http_filtered).await,
        mcp::structured(&filtered)
    );
    let called = fixture
        .call(
            &session,
            4,
            &tool,
            json!({"inputs": {"item": "shelf-one/item-one"}}),
        )
        .await;
    assert_eq!(
        mcp::structured(&called)["result"]["item"]["title"],
        "Item One"
    );
    assert_eq!(
        mcp::structured(&called)["result"]["item"]["body"],
        json!({"format": "markdown", "value": "text"})
    );
    let called_text = fixture
        .call(
            &session,
            5,
            &tool,
            json!({"inputs": {"item": "shelf-one/item-one"}, "outputContentFormat": "text"}),
        )
        .await;
    assert_eq!(
        mcp::structured(&called_text)["result"]["item"]["body"],
        json!({"format": "text", "value": "text"})
    );

    let types = fixture
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/resource-types")
                .extension(ConnectInfo(
                    "127.0.0.1:45000".parse::<SocketAddr>().unwrap(),
                ))
                .header(REQUEST_ID_HEADER, "conformance-resource-types")
                .header(AUTHORIZATION, format!("Bearer {}", mcp::TOKEN_A))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let types = response_json(types).await;
    assert!(
        types["resourceTypes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["id"] == "conformance_endpoint"
                && entry["supportsExclusions"] == false),
        "{types}"
    );
    assert!(
        types["resourceTypes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry
                == &serde_json::to_value(CONFORMANCE_ITEM_RESOURCE.metadata()).unwrap()),
        "{types}"
    );
}

/// The portal unit tests exercise the conformance backend's resource type
/// and grant catalog from this fixture; regenerate it with
/// `UPDATE_PORTAL_FIXTURES=1`.
#[test]
fn conformance_portal_fixture_matches_the_broker() {
    let composition = crate::BrokerComposition::from_registry(conformance_registry());
    let fixture = json!({
        "resourceType": CONFORMANCE_ITEM_RESOURCE.metadata(),
        "endpointType": CONFORMANCE_ENDPOINT_RESOURCE.metadata(),
        "service": crate::test_support::portal_service_catalog(
            &composition,
            &broker_toml(
                "https://conformance.example.test",
                Path::new("/nonexistent"),
            ),
            "conformance",
        )
        .unwrap(),
    });
    let rendered = format!("{}\n", serde_json::to_string_pretty(&fixture).unwrap());
    assert_eq!(
        fixture["service"]["actions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|action| action["action"] == "item.list")
            .unwrap()["listingOf"],
        "conformance_item"
    );
    if std::env::var_os("UPDATE_PORTAL_FIXTURES").is_some() {
        std::fs::write(PORTAL_FIXTURE, &rendered).unwrap();
    }
    assert_eq!(
        std::fs::read_to_string(PORTAL_FIXTURE).unwrap_or_default(),
        rendered,
        "the portal's conformance fixture is stale; rerun with UPDATE_PORTAL_FIXTURES=1"
    );
}

const ENDPOINT_KEY: &str = "endpoint-key-sentinel-0123456789";
const REPLACED_KEY: &str = "replaced-key-sentinel-9876543210";

/// A managed-policy broker serving the conformance backend with endpoints
/// enabled: private attributes live in the managed resource catalog.
struct ManagedConformance {
    dir: tempfile::TempDir,
    _broker: TestBroker,
    server: MockServer,
    app: Router,
    admin_token: String,
    agent_token: String,
}

fn managed_toml(base_url: &str, dir: &Path, authority: &str) -> String {
    format!(
        r#"
[deployment]
environment = "development"
enable_fake_service = true

[identity]
mode = "required"
authority = "managed"

[[identity.sources]]
name = "broker"
type = "broker_tokens"
header = "Authorization"
scheme = "Bearer"

[credential_encryption]
active_key = "k1"

[[credential_encryption.keys]]
id = "k1"
provider = "file"
path = "{dir}/encryption-key"

[broker_tokens]
hash_key_ref = "file:{dir}/hash-key"

[management]
enabled = true

[audit]
type = "jsonl"
path = "{dir}/audit.jsonl"

[limits]
upload_spool_dir = "{dir}/spool"

[providers.conformance]
base_url = "{base_url}"
allowed_upstream_hosts = ["{base_url}/**"]
endpoints = true

[credentials.service.conformance]
type = "bearer_token"
token_ref = "file:{dir}/upstream-token"

[policy]
authority = "{authority}"
default_decision = "deny"
"#,
        dir = dir.display()
    )
}

async fn managed_conformance() -> ManagedConformance {
    let dir = tempfile::tempdir().unwrap();
    create_private_dir(dir.path());
    std::fs::write(dir.path().join("upstream-token"), UPSTREAM_TOKEN).unwrap();
    for (name, byte) in [("encryption-key", 41_u8), ("hash-key", 42)] {
        std::fs::write(
            dir.path().join(name),
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([byte; 32]),
        )
        .unwrap();
    }
    let server = MockServer::start().await;
    let mut config = parse_broker_config_raw(
        "managed-conformance.toml",
        &managed_toml(&server.uri(), dir.path(), "managed"),
        &registry(),
    )
    .unwrap();
    let database = agent_access_core::postgresql::test_support::ManagedFixture::new().await;
    database.configure(&mut config, false);
    validate_broker_config(&config).unwrap();
    let store = database.store();
    for principal in ["admin", "alice"] {
        store
            .create_principal(
                PrincipalWriteRequest {
                    agent_token_issuance: Default::default(),
                    role: agent_access_core::PrincipalRole::User,
                    self_service_enabled: None,
                    principal_id: principal.into(),
                    kind: "user".into(),
                    display_name: None,
                    email: None,
                    external_subject: None,
                    created_by: "test".into(),
                },
                &agent_access_core::ConfiguredExecutionContexts::from_config(None).unwrap(),
            )
            .await
            .unwrap();
    }
    store
        .patch_principal_access(
            agent_access_core::PrincipalAccessPatchRequest {
                agent_token_issuance: None,
                principal_id: ("admin").into(),
                role: Some(agent_access_core::PrincipalRole::Admin),
                self_service_enabled: None,
                actor: ("test").into(),
            },
            &agent_access_core::ConfiguredExecutionContexts::from_config(None).unwrap(),
        )
        .await
        .unwrap();
    let broker = TestBroker::start_config(&config).await;
    let runtime = broker.runtime();
    let issue = async |principal: &str, class, scopes: Value| {
        store
            .issue_broker_token(
                runtime.broker_token_hasher().unwrap(),
                agent_access_core::BrokerTokenIssueRequest {
                    principal_id: principal.into(),
                    name: "conformance".into(),
                    token_class: class,
                    scopes,
                    expires_at: None,
                    created_by: "test".into(),
                },
            )
            .await
            .unwrap()
            .token
    };
    let admin_token = issue(
        "admin",
        agent_access_core::BrokerTokenClass::Admin,
        json!({}),
    )
    .await;
    let agent_token = issue(
        "alice",
        agent_access_core::BrokerTokenClass::AgentInvoke,
        json!({"readOnly": false, "allowedExecutionContexts": ["default"]}),
    )
    .await;
    ManagedConformance {
        dir,
        app: broker.app(),
        _broker: broker,
        server,
        admin_token,
        agent_token,
    }
}

impl ManagedConformance {
    async fn request(
        &self,
        token: &str,
        method: Method,
        uri: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let response = authed_json_request(
            self.app.clone(),
            method,
            uri,
            "managed-conformance",
            "Authorization",
            format!("Bearer {token}"),
            body.map(|body| body.to_string()).as_deref(),
        )
        .await;
        (response.status(), response_json(response).await)
    }

    async fn ping(&self, endpoint: &str) -> Value {
        self.request(
            &self.agent_token,
            Method::POST,
            "/v1/invoke/conformance/endpoint.ping",
            Some(json!({"inputs": {"endpoint": endpoint, "message": "hello"}})),
        )
        .await
        .1
    }

    async fn expect_ping(&self, key: &str, receipt: &str) {
        self.server.reset().await;
        Mock::given(method("POST"))
            .and(path("/endpoints/alerts/ping"))
            .and(header_is("x-endpoint-key", key))
            .and(header_is(
                "authorization",
                format!("Bearer {UPSTREAM_TOKEN}").as_str(),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"receipt": receipt})))
            .expect(1)
            .mount(&self.server)
            .await;
    }

    /// Check the current managed rows and the complete audit file. PostgreSQL
    /// represents bytea values as hex strings in the JSON projection.
    async fn persisted(&self) -> Vec<u8> {
        let mut bytes = std::fs::read(self.dir.path().join("audit.jsonl")).unwrap();
        let runtime = self._broker.runtime();
        let client = runtime.managed_store().unwrap().pg_client().await;
        let tables = client
            .query(
                "SELECT quote_ident(tablename) FROM pg_catalog.pg_tables WHERE schemaname='main'",
                &[],
            )
            .await
            .unwrap();
        assert!(!tables.is_empty());
        for table in tables {
            let name: String = table.get(0);
            let sql = format!("SELECT row_to_json(t)::text FROM main.{name} t");
            for row in client.query(&sql, &[]).await.unwrap() {
                bytes.extend_from_slice(row.get::<_, &str>(0).as_bytes());
            }
        }
        bytes
    }
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle.as_bytes())
}

#[tokio::test]
async fn private_attributes_need_managed_policy() {
    let mut config = parse_broker_config_raw(
        "managed-conformance.toml",
        &managed_toml(
            "https://conformance.example.test",
            Path::new("/nonexistent"),
            "toml",
        ),
        &registry(),
    )
    .unwrap();
    let database = agent_access_core::postgresql::test_support::ManagedFixture::new().await;
    database.configure(&mut config, false);
    assert!(
        validation_errors(&config).iter().any(|error| error
            == "conformance.endpoint.ping private resource attributes require managed policy"),
        "{:?}",
        validation_errors(&config)
    );
}

/// A backend's private attribute is set, stored, revealed, replaced, and
/// consumed through the host's generic machinery: the key reaches the
/// upstream only for an authorized invocation of exactly its endpoint.
#[tokio::test]
async fn conformance_private_attributes_reach_only_the_authorized_invocation() {
    let fixture = managed_conformance().await;
    let admin = fixture.admin_token.clone();
    let endpoint = |id: &str, attributes: Value| {
        json!({"id": id, "resourceType": CONFORMANCE_ENDPOINT_RESOURCE.id(),
            "selector": {"kind": "exact", "value": id},
            "allowedExecutionContexts": ["default"], "attributes": attributes})
    };

    // The type's own rules: the key is required and must be well formed.
    for attributes in [
        json!({}),
        json!({"signingKey": "short"}),
        json!({"unknown": ENDPOINT_KEY}),
    ] {
        let (status, body) = fixture
            .request(
                &admin,
                Method::POST,
                "/v1/admin/policy/resources",
                Some(endpoint("alerts", attributes)),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }
    for id in ["alerts", "other"] {
        let (status, body) = fixture
            .request(
                &admin,
                Method::POST,
                "/v1/admin/policy/resources",
                Some(endpoint(id, json!({"signingKey": ENDPOINT_KEY}))),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body["result"]["record"]["configuredAttributes"],
            json!(["signingKey"])
        );
        assert!(!body.to_string().contains(ENDPOINT_KEY));
    }
    let (status, body) = fixture
        .request(
            &admin,
            Method::POST,
            "/v1/admin/policy/grants",
            Some(
                json!({"subjects": ["user:alice"], "executionContexts": ["default"],
                "service": "conformance", "actions": ["endpoint.ping"],
                "resources": {"resourceIds": ["alerts"], "resourceGroupIds": []},
                "credentialMode": "service"}),
            ),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // The authorized endpoint's key reaches the upstream, once.
    fixture.expect_ping(ENDPOINT_KEY, "r-1").await;
    let pinged = fixture.ping("alerts").await;
    assert_eq!(pinged["decision"], "allow", "{pinged}");
    assert_eq!(
        pinged["result"],
        json!({"endpoint": "alerts", "receipt": "r-1"})
    );
    fixture.server.verify().await;

    // Another endpoint's key is never resolved for a caller not granted it.
    fixture.server.reset().await;
    let denied = fixture.ping("other").await;
    assert_eq!(denied["decision"], "deny", "{denied}");
    assert!(fixture.server.received_requests().await.unwrap().is_empty());

    // Ordinary reads name the attribute but never show it; an admin reveal does.
    let (_, record) = fixture
        .request(
            &admin,
            Method::GET,
            "/v1/admin/policy/resources/alerts",
            None,
        )
        .await;
    assert!(!record.to_string().contains(ENDPOINT_KEY), "{record}");
    let (status, revealed) = fixture
        .request(
            &admin,
            Method::POST,
            "/v1/admin/policy/resources/alerts/attributes/signingKey/reveal",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{revealed}");
    assert_eq!(revealed["result"]["value"], ENDPOINT_KEY);

    // A replacement takes effect on the next invocation.
    let (status, body) = fixture
        .request(
            &admin,
            Method::PATCH,
            "/v1/admin/policy/resources/alerts",
            Some(json!({"expectedVersion": 1, "attributes": {"signingKey": REPLACED_KEY}})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    fixture.expect_ping(REPLACED_KEY, "r-2").await;
    assert_eq!(fixture.ping("alerts").await["result"]["receipt"], "r-2");
    fixture.server.verify().await;

    // Include both credentials' invocations and the denied call in the
    // persisted bytes inspected below, even with deferred audit delivery.
    let probes = require_audit_request(
        &fixture.dir.path().join("audit.jsonl"),
        "managed-conformance",
        "conformance",
        "endpoint.ping",
    );
    assert_eq!(probes.len(), 3);
    let count = |decision: &str| {
        probes
            .iter()
            .filter(|event| event["decision"] == decision)
            .count()
    };
    assert_eq!(count("allow"), 2);
    assert_eq!(count("deny"), 1);

    // Keys are encrypted at rest and never audited.
    let persisted = fixture.persisted().await;
    assert!(!persisted.is_empty());
    for key in [ENDPOINT_KEY, REPLACED_KEY] {
        assert!(!contains(&persisted, key), "{key} persisted in plaintext");
        let encoded = key
            .as_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        assert!(
            !contains(&persisted, &encoded),
            "{key} persisted as unencrypted bytes"
        );
    }
}

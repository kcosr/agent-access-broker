//! Caller-filtered action discovery and local-file adaptation. Authorization stays at the broker.
use agent_access_core::InvokeRequest;
use agent_access_core::mcp::{
    McpView, OutputSchemas, STDIO_MAX_RESPONSE_BYTES, StdioAction, StdioTarget,
};
use agent_access_provider::{ActionIo, presentation::ResponseOptions};
use anyhow::{Context, Result, bail};
use rmcp::model::{CallToolResult, ContentBlock, MetaObject};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const MAX_JSON_BYTES: u64 = STDIO_MAX_RESPONSE_BYTES as u64;
const MAX_UPLOAD_BYTES: u64 = 512 * 1024 * 1024;
const MAX_SECRET_BYTES: u64 = 1024 * 1024;

#[cfg(test)]
pub(crate) fn tool_name(service: &str, action: &str) -> String {
    agent_access_core::mcp::tool_name(service, action)
}

#[cfg(test)]
pub(crate) fn input_schema(action: &agent_access_core::ApiActionSpec) -> Value {
    agent_access_core::mcp::input_schema(action, agent_access_core::mcp::ProjectionMode::Stdio)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Arguments {
    inputs: Option<Value>,
    request_file: Option<PathBuf>,
    #[serde(default)]
    files: Vec<crate::SendFileDescriptor>,
    output_path: Option<PathBuf>,
    #[serde(default)]
    secret_sources: Vec<crate::SecretSourceBinding>,
    #[serde(default, deserialize_with = "crate::optional_content_format")]
    output_content_format: Option<agent_access_provider::presentation::OutputContentFormat>,
}

#[derive(Debug)]
pub(super) struct UnknownToolError;
impl std::fmt::Display for UnknownToolError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("tool is not available to the current caller; refresh your client's tool list and inspect service availability and setup requirements through its available discovery tools")
    }
}
impl std::error::Error for UnknownToolError {}

pub(super) async fn call_tool(
    settings: &crate::ResolvedCliSettings,
    view: &McpView,
    output_schemas: OutputSchemas,
    name: &str,
    arguments: Map<String, Value>,
    include_text_copy: bool,
) -> Result<CallToolResult> {
    if !agent_access_core::mcp::valid_scoped_name(name) {
        return Err(UnknownToolError.into());
    }
    // Aggregate helpers use their own access rules. The direct endpoints
    // validate the scoped view themselves before returning any data.
    if matches!(
        name,
        "services_describe" | "actions_describe" | "broker_whoami"
    ) || (matches!(view, McpView::Aggregate) && agent_access_core::mcp::is_helper(name))
    {
        return super::discovery::call(
            settings,
            view,
            output_schemas,
            name,
            arguments,
            include_text_copy,
        )
        .await;
    }
    let action = match super::stdio::resolve(settings, view, output_schemas, name).await? {
        StdioTarget::Unavailable => return Err(UnknownToolError.into()),
        StdioTarget::Helper(helper) => {
            return super::discovery::call(
                settings,
                view,
                output_schemas,
                &helper,
                arguments,
                include_text_copy,
            )
            .await;
        }
        StdioTarget::Action(action) => action,
    };
    action.check_declared_arguments(&arguments)?;
    if arguments.contains_key("inputs") == arguments.contains_key("requestFile") {
        bail!("provide exactly one of inputs or requestFile");
    }
    let args: Arguments = serde_json::from_value(Value::Object(arguments))
        .map_err(|_| anyhow::anyhow!("invalid tool arguments"))?;
    if let Some(output) = args.output_path.as_deref() {
        require_absolute(output)?;
    }
    let options = response_options(settings, &args, &action)?;
    let (args, action, inputs) = tokio::task::spawn_blocking(move || {
        let mut args = args;
        let inputs = resolve_inputs(&mut args, &action)?;
        Ok::<_, anyhow::Error>((args, action, inputs))
    })
    .await
    .context("local input task failed")??;
    let service = &action.service;
    let route = format!("/v1/invoke/{service}/{}", action.action);
    let endpoint = crate::endpoint(&settings.url, &route)?;
    let mut reserved = crate::output::ResponseOutput::prepare(
        args.output_path.as_deref(),
        &action.sensitive_output_pointers,
    )?;
    let (status, mut value) = match &action.io {
        ActionIo::Json => {
            if !args.files.is_empty() {
                bail!("this action does not accept files");
            }
            if args.output_path.is_some() && !action.supports_json_file_output() {
                bail!("this action does not accept outputPath");
            }
            let client = mcp_http_client(settings, false)?;
            let response = crate::request_builder(client.post(endpoint), settings)
                .json(&invoke_request(inputs, options))
                .send()
                .await
                .map_err(|error| {
                    anyhow::anyhow!(
                        crate::invocation_request_error(error, "broker request failed").to_string()
                    )
                })?;
            decode_invocation_json(response).await?
        }
        ActionIo::MultipartUpload { plan } => {
            crate::validate_upload_files(plan, &args.files, service, &action.action)?;
            let (inputs, prepared) = {
                let files = args.files.clone();
                let plan = plan.clone();
                tokio::task::spawn_blocking(move || {
                    let mut inputs = inputs;
                    let prepared = prepare_upload(&files, &plan, &mut inputs)?;
                    Ok::<_, anyhow::Error>((inputs, prepared))
                })
                .await
                .context("local upload task failed")??
            };
            let mut form = reqwest::multipart::Form::new().part(
                "request",
                reqwest::multipart::Part::text(serde_json::to_string(&invoke_request(
                    inputs, options,
                ))?)
                .mime_str("application/json")?,
            );
            for file in &prepared {
                let part = reqwest::multipart::Part::file(file.snapshot.path())
                    .await
                    .context("could not open upload snapshot")?
                    .file_name(file.filename.clone())
                    .mime_str(&file.content_type)
                    .context("invalid upload content type")?;
                form = form.part(file.field.clone(), part);
            }
            let client = mcp_http_client(settings, false)?;
            let response = crate::request_builder(client.post(endpoint), settings)
                .multipart(form)
                .send()
                .await
                .map_err(|error| {
                    anyhow::anyhow!(
                        crate::invocation_request_error(error, "broker upload request failed")
                            .to_string()
                    )
                })?;
            decode_invocation_json(response).await?
        }
        ActionIo::RawDownload {
            metadata_header, ..
        } => {
            if !args.files.is_empty() {
                bail!("downloads do not accept files");
            }
            let output = args
                .output_path
                .as_deref()
                .context("download requires outputPath")?;
            require_absolute(output)?;
            let reserved = crate::DownloadOutput::prepare(
                output,
                reserved
                    .take()
                    .map(crate::output::ResponseOutput::into_file),
            )?;
            let client = mcp_http_client(settings, true)?;
            let response = tokio::time::timeout(
                settings.request_timeout(),
                crate::request_builder(client.post(endpoint), settings)
                    .header("Accept", "application/octet-stream")
                    .json(&invoke_request(inputs, options))
                    .send(),
            )
            .await
            .map_err(|_| anyhow::anyhow!(crate::INVOCATION_TIMEOUT_MESSAGE))?
            .map_err(|error| {
                anyhow::anyhow!(
                    crate::invocation_request_error(error, "broker download request failed")
                        .to_string()
                )
            })?;
            if response.status().as_u16() >= 400 {
                decode_invocation_json(response).await?
            } else {
                crate::download_response_value(
                    response,
                    output,
                    reserved,
                    &action.sensitive_output_pointers,
                    metadata_header,
                )
                .await
                .map_err(crate::DownloadResponseError::into_error)?
            }
        }
        _ => bail!("this client does not support the action's input and output kind"),
    };
    let is_error = status >= 400 || value.get("decision").and_then(Value::as_str) != Some("allow");
    let file_receipt = args.output_path.is_some() && !is_error;
    if !is_error && action.supports_json_file_output() {
        crate::validate_invoke_result(
            status,
            &value,
            options.output_content_format,
            &action.body_fields,
            &action.sensitive_output_pointers,
        )?;
        if file_receipt {
            value = reserved
                .take()
                .expect("file output was reserved")
                .save_json(&value)?;
        }
    }
    let mut result = envelope_result(status, value, is_error, include_text_copy);
    if !file_receipt && !action.sensitive_output_pointers.is_empty() {
        result.meta.get_or_insert_with(MetaObject::new).insert(
            "agent-access/sensitive-output-pointers".into(),
            json!(action.sensitive_output_pointers),
        );
    }
    Ok(result)
}

/// A tool result with the broker envelope (or file receipt) as structured
/// content. When enabled, the text repeats it as JSON, except for broker and
/// upstream rate limits: their text is the broker's message, which names the wait.
pub(super) fn envelope_result(
    status: u16,
    value: Value,
    is_error: bool,
    include_text_copy: bool,
) -> CallToolResult {
    let content = if include_text_copy {
        let text = match crate::rate_limit_message(status, &value) {
            Some(message) if is_error => message.to_owned(),
            _ => value.to_string(),
        };
        vec![ContentBlock::text(text)]
    } else {
        Vec::new()
    };
    let mut result = if is_error {
        CallToolResult::error(content)
    } else {
        CallToolResult::success(content)
    };
    result.structured_content = Some(value);
    result
}

pub(super) fn save_json_response(path: &Path, value: &Value) -> Result<Value> {
    require_absolute(path)?;
    crate::output::ResponseOutput::prepare(Some(path), &[])
        .map_err(|error| crate::output::LocalOutputFailure::response(value, path, error, &[]))?
        .expect("absolute file path")
        .save_json(value)
}

fn invoke_request(inputs: Value, options: ResponseOptions) -> InvokeRequest {
    InvokeRequest {
        inputs,
        output_content_format: options.output_content_format,
        preferred_output_content_format: options.preferred_output_content_format,
        body_parts: vec![],
    }
}

fn response_options(
    settings: &crate::ResolvedCliSettings,
    args: &Arguments,
    action: &StdioAction,
) -> Result<ResponseOptions> {
    crate::resolve_output_formats(
        settings,
        args.output_content_format,
        Some(&action.output_content_formats),
        &action.action,
    )
    .map_err(|error| {
        anyhow::anyhow!(
            error
                .to_string()
                .replace("--output-content-format", "outputContentFormat")
        )
    })
}

fn resolve_inputs(args: &mut Arguments, action: &StdioAction) -> Result<Value> {
    resolve_inputs_with_env(args, action, |name| std::env::var(name))
}

fn resolve_inputs_with_env(
    args: &mut Arguments,
    action: &StdioAction,
    read_env: impl Fn(&str) -> std::result::Result<String, std::env::VarError>,
) -> Result<Value> {
    let inputs = match (args.inputs.take(), &args.request_file) {
        (Some(inputs), None) => inputs,
        (None, Some(path)) => serde_json::from_slice(&read_local_file(path, MAX_JSON_BYTES)?)
            .map_err(|_| anyhow::anyhow!("requestFile must contain valid JSON"))?,
        _ => bail!("provide exactly one of inputs or requestFile"),
    };
    if !inputs.is_object() {
        bail!("action inputs must be a JSON object");
    }
    let mut envelope = Value::Object(Map::from_iter([("inputs".into(), inputs)]));
    if args.request_file.is_none() {
        for pointer in &action.sensitive_input_pointers {
            if crate::json_pointer_or_descendant_exists(&envelope, pointer) {
                bail!("inline sensitive input is not allowed; use secretSources or requestFile");
            }
        }
    }
    let mut pointers = BTreeSet::new();
    for binding in &args.secret_sources {
        if !crate::sensitive_pointer_allowed(&binding.pointer, &action.sensitive_input_pointers) {
            bail!("secret source pointer is not declared sensitive by the runtime catalog");
        }
        if !pointers.insert(&binding.pointer) {
            bail!("duplicate secret source pointer");
        }
        let secret = match &binding.source {
            crate::LocalSecretSource::Env { name } => {
                let value = read_env(name).map_err(|_| {
                    anyhow::anyhow!("secret source environment variable is not set")
                })?;
                if value.len() as u64 > MAX_SECRET_BYTES {
                    bail!("secret source exceeds 1 MiB limit");
                }
                value
            }
            crate::LocalSecretSource::File { path } => {
                String::from_utf8(read_local_file(path, MAX_SECRET_BYTES)?)
                    .map_err(|_| anyhow::anyhow!("secret source must be UTF-8"))?
            }
            crate::LocalSecretSource::Stdin => {
                bail!("stdin secret sources are unavailable over MCP")
            }
        };
        crate::set_json_pointer(&mut envelope, &binding.pointer, Value::String(secret))?;
    }
    Ok(envelope["inputs"].take())
}

pub(super) fn require_absolute(path: &Path) -> Result<()> {
    if !path.is_absolute() {
        bail!("local file paths must be absolute");
    }
    Ok(())
}

fn open_local_file(path: &Path, maximum: u64) -> Result<std::fs::File> {
    require_absolute(path)?;
    // Reject special files before opening (notably FIFOs, which can block indefinitely).
    if !std::fs::metadata(path)
        .context("could not inspect local file")?
        .is_file()
    {
        bail!("local input must be a regular file");
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // A path can be replaced after metadata inspection; opening a FIFO must
        // still not block this process indefinitely.
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(path).context("could not open local file")?;
    let metadata = file
        .metadata()
        .context("could not inspect open local file")?;
    if !metadata.is_file() || metadata.len() > maximum {
        bail!("local input is not a regular file within the size limit");
    }
    Ok(file)
}

fn read_local_file(path: &Path, maximum: u64) -> Result<Vec<u8>> {
    let file = open_local_file(path, maximum)?;
    let mut bytes = Vec::new();
    file.take(maximum + 1)
        .read_to_end(&mut bytes)
        .context("could not read local file")?;
    if bytes.len() as u64 > maximum {
        bail!("local file exceeds the size limit");
    }
    Ok(bytes)
}

struct PreparedUpload {
    snapshot: tempfile::NamedTempFile,
    field: String,
    filename: String,
    content_type: String,
}

fn prepare_upload(
    files: &[crate::SendFileDescriptor],
    plan: &agent_access_provider::MultipartUploadSpec,
    inputs: &mut Value,
) -> Result<Vec<PreparedUpload>> {
    let mut prepared = Vec::new();
    let mut metadata = Vec::new();
    let mut total = 0;
    for (index, file) in files.iter().enumerate() {
        let source = open_local_file(&file.path, MAX_UPLOAD_BYTES - total)?;
        let mut snapshot =
            tempfile::NamedTempFile::new().context("could not create upload snapshot")?;
        let size = std::io::copy(
            &mut source.take(MAX_UPLOAD_BYTES - total + 1),
            &mut snapshot,
        )
        .context("could not snapshot upload file")?;
        total += size;
        if total > MAX_UPLOAD_BYTES {
            bail!("uploads exceed combined 512 MiB limit");
        }
        snapshot.seek(SeekFrom::Start(0))?;
        let mut digest = Sha256::new();
        let mut buffer = [0u8; 65536];
        loop {
            let count = snapshot.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            digest.update(&buffer[..count]);
        }
        snapshot.flush()?;
        let hash = crate::finalize_sha256(digest);
        let filename = file
            .filename
            .clone()
            .or_else(|| {
                file.path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .map(str::to_owned)
            })
            .context("upload filename must be UTF-8")?;
        let content_type = file.content_type.clone().unwrap_or_else(|| {
            mime_guess::from_path(&file.path)
                .first_or_octet_stream()
                .essence_str()
                .to_owned()
        });
        let field = format!("{}{index}", plan.field_name_prefix);
        metadata.push(crate::upload_metadata_entry(
            plan,
            crate::UploadFileMetadata {
                field: &field,
                filename: &filename,
                content_type: &content_type,
                size,
                sha256: &hash,
            },
            "MCP upload",
        )?);
        prepared.push(PreparedUpload {
            snapshot,
            field,
            filename,
            content_type,
        });
    }
    crate::set_upload_metadata(inputs, plan, metadata)?;
    Ok(prepared)
}

pub(crate) fn mcp_http_client(
    settings: &crate::ResolvedCliSettings,
    streaming: bool,
) -> Result<reqwest::Client> {
    // In particular, never forward a custom identity header to a redirect target.
    let mut builder = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none());
    if !streaming {
        builder = builder.timeout(settings.request_timeout());
    }
    crate::build_http_client(builder, &settings.tls)
}

async fn decode_invocation_json(response: reqwest::Response) -> Result<(u16, Value)> {
    decode_json_with_timeout_message(
        response,
        crate::ResponseShape::Envelope,
        crate::INVOCATION_TIMEOUT_MESSAGE,
    )
    .await
}

pub(crate) async fn decode_json(
    response: reqwest::Response,
    shape: crate::ResponseShape,
) -> Result<(u16, Value)> {
    decode_json_with_timeout_message(response, shape, "broker response stalled").await
}

async fn decode_json_with_timeout_message(
    response: reqwest::Response,
    shape: crate::ResponseShape,
    timeout_message: &'static str,
) -> Result<(u16, Value)> {
    let (status, bytes) = read_json_bytes(response, timeout_message).await?;
    let value = serde_json::from_slice(&bytes)
        .map_err(|_| anyhow::anyhow!("broker response is not valid JSON"))?;
    if !crate::response_shape_valid(status, shape, &value) {
        bail!("broker response has an invalid shape");
    }
    Ok((status, value))
}

pub(super) async fn read_json_bytes(
    mut response: reqwest::Response,
    timeout_message: &'static str,
) -> Result<(u16, Vec<u8>)> {
    let status = response.status().as_u16();
    if (300..400).contains(&status) {
        bail!("broker redirects are not supported");
    }
    let mut bytes = Vec::new();
    while let Some(chunk) =
        tokio::time::timeout(crate::CLI_STREAMING_IDLE_TIMEOUT, response.chunk())
            .await
            .map_err(|_| anyhow::anyhow!(timeout_message))?
            .map_err(|error| {
                anyhow::anyhow!(if error.is_timeout() {
                    timeout_message
                } else {
                    "could not read broker response"
                })
            })?
    {
        if (bytes.len() + chunk.len()) as u64 > MAX_JSON_BYTES {
            bail!("broker JSON response exceeds 16 MiB limit");
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok((status, bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::{stdio, tests::settings};
    use agent_access_core::{
        ApiActionSpec, ApiCatalog,
        mcp::{ProjectionMode, STDIO_MAX_CATALOG_BYTES, ToolRegistry},
    };
    use rmcp::model::Tool;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{body_json, header, method, path, query_param, query_param_is_missing},
    };

    fn project_catalog(
        catalog: &ApiCatalog,
        view: &McpView,
        output_schemas: OutputSchemas,
    ) -> Result<Vec<Tool>> {
        ToolRegistry::build(
            catalog,
            view,
            ProjectionMode::Stdio,
            output_schemas,
            STDIO_MAX_CATALOG_BYTES,
        )?
        .definitions()
        .into_iter()
        .map(|definition| {
            serde_json::from_value(definition).context("could not project runtime action")
        })
        .collect()
    }

    fn action() -> ApiActionSpec {
        serde_json::from_value(json!({
            "action":"issue.view","scopedMcpName":"issue.view","description":"Read an issue","readOnly":true,"requiredScopeTypes":[],"credentialModes":[],
            "inputSchema":{"type":"object","required":["issue"],"properties":{"issue":{"type":"string"}}},
            "io":{"type":"json"},"responseKind":"response_envelope","exitPolicy":"invoke_decision"
        })).unwrap()
    }
    fn catalog(action: ApiActionSpec) -> ApiCatalog {
        let mut catalog = agent_access_core::empty_catalog(json!({}));
        catalog.services.push(agent_access_core::ApiServiceSpec {
            availability: Some(agent_access_core::ServiceAvailability {
                state: agent_access_core::AvailabilityState::Available,
                requirements: vec![],
                message: "Locally available".into(),
            }),
            service: "jira-team".into(),
            display_name: "Team Jira".into(),
            surface: "invoke".into(),
            scoped_mcp_ready: true,
            scope_types: vec![],
            resource_scopes: Default::default(),
            actions: vec![action],
        });
        catalog
    }
    fn args(value: Value) -> Arguments {
        serde_json::from_value(value).unwrap()
    }
    fn resolution(service: Option<&str>, name: &str, target: Value) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(json!({
            "format":"stdio-v1", "service":service,
            "result":{"op":"resolve","name":name,"target":target}
        }))
    }
    async fn serve_tool(server: &MockServer, action: ApiActionSpec) {
        let name = tool_name("jira-team", &action.action);
        Mock::given(method("GET"))
            .and(path("/v1/spec/catalog"))
            .and(query_param("format", "stdio-v1"))
            .and(query_param("op", "resolve"))
            .and(query_param("name", &name))
            .and(query_param_is_missing("service"))
            .and(header("X-Agent-Access-Identity-Token", "broker-secret"))
            .respond_with(resolution(
                None,
                &name,
                json!({"action":StdioAction::new("jira-team", &action)}),
            ))
            .mount(server)
            .await;
    }
    fn allow(result: Value) -> Value {
        json!({"agentRequestId":"agent","brokerRequestId":"broker","decision":"allow","result":result})
    }

    #[tokio::test]
    async fn request_timeout_applies_to_stdio_json_upload_and_download_headers_without_retry() {
        for kind in ["json", "upload", "download"] {
            let server = MockServer::start().await;
            let directory = tempfile::tempdir().unwrap();
            let file = directory.path().join("input.txt");
            let destination = directory.path().join("output");
            std::fs::write(&file, "upload data").unwrap();
            std::fs::write(&destination, "original").unwrap();
            let mut action = action();
            action.read_only = false;
            let arguments = match kind {
                "upload" => {
                    action.io = ActionIo::MultipartUpload {
                        plan: agent_access_provider::MultipartUploadSpec::new(
                            "attachment",
                            "/attachments",
                            "upload",
                        )
                        .with_file_count(1, Some(1)),
                    };
                    json!({"inputs":{},"files":[{"role":"attachment","path":file}]})
                }
                "download" => {
                    action.io = agent_access_provider::raw_download_io();
                    json!({"inputs":{},"outputPath":destination})
                }
                _ => json!({"inputs":{}}),
            };
            serve_tool(&server, action).await;
            Mock::given(method("POST"))
                .and(path("/v1/invoke/jira-team/issue.view"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(allow(json!({})))
                        .set_delay(std::time::Duration::from_secs(1)),
                )
                .expect(1)
                .mount(&server)
                .await;
            let mut settings = settings(&server);
            settings.request_timeout_ms = 100;
            let error = call_tool(
                &settings,
                &McpView::Aggregate,
                OutputSchemas::On,
                &tool_name("jira-team", "issue.view"),
                arguments.as_object().unwrap().clone(),
                true,
            )
            .await
            .unwrap_err();
            assert_eq!(
                error.to_string(),
                crate::INVOCATION_TIMEOUT_MESSAGE,
                "{kind}"
            );
            assert_eq!(std::fs::read_to_string(destination).unwrap(), "original");
            server.verify().await;
        }
    }

    #[tokio::test]
    async fn request_timeout_includes_stdio_json_body_and_keeps_discovery_errors_distinct() {
        for invocation in [true, false] {
            let (url, task) = crate::request_timeout_tests::delayed_body_server(
                "application/json",
                "",
                serde_json::to_vec(&allow(json!({}))).unwrap(),
            )
            .await;
            let server = MockServer::start().await;
            let mut settings = settings(&server);
            settings.url = url;
            settings.request_timeout_ms = 100;
            let response = mcp_http_client(&settings, false)
                .unwrap()
                .get(&settings.url)
                .send()
                .await
                .unwrap();
            let error = if invocation {
                decode_invocation_json(response).await.unwrap_err()
            } else {
                decode_json(response, crate::ResponseShape::Object)
                    .await
                    .unwrap_err()
            };
            if invocation {
                assert_eq!(error.to_string(), crate::INVOCATION_TIMEOUT_MESSAGE);
            } else {
                assert_eq!(error.to_string(), "broker response stalled");
                assert!(!error.to_string().contains("mutation"));
            }
            task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn whoami_uses_one_direct_read_and_releases_only_the_matching_caller_block() {
        let server = MockServer::start().await;
        let settings = settings(&server);
        let access = json!({
            "asOf":"2027-01-02T20:30:00Z","nextChangeAt":null,
            "scope":"caller","service":"jira","status":"complete","incompleteSources":[],
            "profile":{"principal":"alice","authentication":"agent_token","readOnly":true,"expiresAt":null},
            "credentialSummary":{
                "total":1,
                "availability":{"available":0,"unavailable":1,"unknown":0,"setup_required":0},
                "expiration":{"unknown":1,"never":0,"scheduled":0,"expiring_soon":0,"expired":0,"managed":0,"not_applicable":0}
            },
            "credentials":[{"kind":"token","services":["jira"],"servicesTruncated":false,
                "state":"unavailable","expiration":"unknown","expiresAt":null}],
            "notificationCount":1,
            "notifications":[{"id":"n_sample12345678","message":"Replace the credential.","code":"credential_invalid",
                "severity":"error","services":["jira"],"servicesTruncated":false,"deadline":null,
                "action":{"label":"Review","href":"/ui/credentials"}}]
        });
        let response = json!({"principal":"alice","authenticated":true,"access":access,
            "groups":["private-group"],"serviceLimits":[{"service":"hidden"}]});
        let view = McpView::Service("jira".into());
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("access.json");
        let save = json!({"outputPath":output}).as_object().unwrap().clone();
        for include_text_copy in [true, false] {
            server.reset().await;
            Mock::given(method("GET"))
                .and(path("/v1/me"))
                .and(header("X-Agent-Access-Identity-Token", "broker-secret"))
                .and(query_param("include", "access"))
                .and(query_param("service", "jira"))
                .respond_with(ResponseTemplate::new(200).set_body_json(&response))
                .expect(2)
                .mount(&server)
                .await;
            for args in [Map::new(), save.clone()] {
                let to_file = args.contains_key("outputPath");
                let reply = call_tool(
                    &settings,
                    &view,
                    OutputSchemas::On,
                    "broker_whoami",
                    args,
                    include_text_copy,
                )
                .await
                .unwrap();
                let result = serde_json::to_value(reply).unwrap();
                assert_eq!(result["isError"], false);
                if to_file {
                    assert_eq!(result["structuredContent"]["operationStatus"], "succeeded");
                    assert_eq!(
                        serde_json::from_slice::<Value>(&std::fs::read(&output).unwrap()).unwrap(),
                        access
                    );
                } else {
                    assert_eq!(result["structuredContent"], access);
                }
                if include_text_copy {
                    assert_eq!(
                        serde_json::from_str::<Value>(
                            result["content"][0]["text"].as_str().unwrap()
                        )
                        .unwrap(),
                        result["structuredContent"]
                    );
                } else {
                    assert_eq!(result["content"], json!([]));
                }
                assert!(!result.to_string().contains("private-group"));
            }
            server.verify().await;
            assert_eq!(server.received_requests().await.unwrap().len(), 2);
        }

        std::fs::write(&output, "preserve").unwrap();
        for (pointer, value) in [
            ("/authenticated", json!(false)),
            ("/principal", json!("another")),
            ("/access/scope", json!("account")),
            ("/access/service", json!("hidden")),
            ("/access/service", Value::Null),
            ("/access/profile/authentication", json!("browser_session")),
            ("/access/credentials/0/services", json!(["jira", "hidden"])),
            ("/access/notifications/0/services", json!(["hidden"])),
            ("/access/notifications/0/servicesTruncated", json!(true)),
            ("/access/notifications/0/id", json!("hidden")),
            ("/access/notifications/0/message", json!("Y".repeat(385))),
            ("/access/notificationCount", json!(2)),
            ("/access/credentialSummary/total", json!(2)),
            (
                "/access/notifications/0/action/href",
                json!("/ui/credentials?credential=hidden"),
            ),
            ("/access/notifications/0/code", json!("access_key_expiring")),
            (
                "/access/notifications",
                json!(vec![access["notifications"][0].clone(); 21]),
            ),
            ("/access", Value::Null),
            ("", json!({"principal":"alice","groups":["private-group"]})),
        ] {
            server.reset().await;
            let mut invalid = response.clone();
            *invalid.pointer_mut(pointer).unwrap() = value;
            Mock::given(method("GET"))
                .and(path("/v1/me"))
                .respond_with(ResponseTemplate::new(200).set_body_json(invalid))
                .expect(1)
                .mount(&server)
                .await;
            let error = call_tool(
                &settings,
                &view,
                OutputSchemas::Off,
                "broker_whoami",
                save.clone(),
                true,
            )
            .await
            .unwrap_err();
            assert!(!error.to_string().contains("private-group"));
            assert!(!error.to_string().contains("hidden"));
            assert_eq!(std::fs::read_to_string(&output).unwrap(), "preserve");
            server.verify().await;
        }
        server.reset().await;
        for input in [
            json!({"principal":"alice"}),
            json!({"service":"jira"}),
            json!({"scope":"account"}),
        ] {
            assert!(
                call_tool(
                    &settings,
                    &view,
                    OutputSchemas::On,
                    "broker_whoami",
                    input.as_object().unwrap().clone(),
                    false
                )
                .await
                .is_err()
            );
        }
        assert!(server.received_requests().await.unwrap().is_empty());
        Mock::given(method("GET"))
            .and(path("/v1/me"))
            .respond_with(ResponseTemplate::new(403).set_body_json(json!({
                "agentRequestId":"a","brokerRequestId":"b","decision":"deny",
                "access":{"scope":"account","profile":{"principal":"private-user"}}
            })))
            .expect(1)
            .mount(&server)
            .await;
        let denied = call_tool(
            &settings,
            &view,
            OutputSchemas::Off,
            "broker_whoami",
            save,
            true,
        )
        .await
        .unwrap();
        let denied = serde_json::to_value(denied).unwrap();
        assert_eq!(denied["isError"], true);
        assert!(!denied.to_string().contains("private-user"));
        assert_eq!(std::fs::read_to_string(&output).unwrap(), "preserve");
    }

    #[tokio::test]
    async fn service_describe_preserves_limits_in_stdio_structured_and_text_output() {
        let server = MockServer::start().await;
        let detail = json!({
            "service":"jira-team", "displayName":"Example service", "surface":"invoke",
            "credentialVerificationSupported":true,
            "scopeTypes":[], "actions":[action()], "scopedMcpReady":true,
            "availability":{"state":"available","requirements":[],"message":"Locally available"},
            "limits":{
                "scope":"principal_service", "stateScope":"broker_process",
                "instanceId":"opaque-test-instance", "observedAt":"2026-10-24T12:00:00Z",
                "invocations":{"requests":2,"windowSeconds":10,"maxWaitSeconds":10,
                    "countedRequests":2,"queuedRequests":2,"availableImmediately":0,
                    "nextAdmissionAfterSeconds":20,"nextAdmissionAt":"2026-10-24T12:00:20Z"},
                "capacity":{"maxConcurrentRequests":100,"maxConcurrentRequestsPerPrincipal":10,"principalInFlightRequests":4}
            }
        });
        Mock::given(method("GET"))
            .and(path("/v1/services/jira-team"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&detail))
            .expect(3)
            .mount(&server)
            .await;
        assert_eq!(
            crate::discovery::service_describe(&settings(&server), "jira-team")
                .await
                .unwrap(),
            detail
        );
        for view in [McpView::Aggregate, McpView::Service("jira-team".into())] {
            let output = serde_json::to_value(
                call_tool(
                    &settings(&server),
                    &view,
                    OutputSchemas::On,
                    "services_describe",
                    json!({"service":"jira-team"}).as_object().unwrap().clone(),
                    true,
                )
                .await
                .unwrap(),
            )
            .unwrap();
            assert_eq!(output["structuredContent"], detail);
            let text: Value =
                serde_json::from_str(output["content"][0]["text"].as_str().unwrap()).unwrap();
            assert_eq!(text, detail);
        }
        server.verify().await;
    }

    #[tokio::test]
    async fn scoped_service_describe_fails_closed_before_saving_without_catalog_requests() {
        let server = MockServer::start().await;
        let detail = json!({
            "service":"jira-team", "displayName":"Example service", "surface":"invoke",
            "credentialVerificationSupported":true,
            "scopeTypes":[], "actions":[action()], "scopedMcpReady":true, "limits":{},
            "availability":{"state":"available","requirements":[],"message":"Locally available"}
        });
        let current = std::sync::Arc::new(std::sync::Mutex::new(detail.clone()));
        let respond = current.clone();
        Mock::given(method("GET"))
            .and(path("/v1/services/jira-team"))
            .respond_with(move |_: &wiremock::Request| {
                ResponseTemplate::new(200).set_body_json(respond.lock().unwrap().clone())
            })
            .expect(7)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/spec/catalog"))
            .respond_with(ResponseTemplate::new(503))
            .expect(0)
            .mount(&server)
            .await;
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("existing.json");
        std::fs::write(&output, "preserve").unwrap();
        for change in [
            "missing_limits",
            "missing_readiness",
            "false_readiness",
            "gateway",
            "empty_available",
            "duplicate_action",
        ] {
            let mut value = detail.clone();
            match change {
                "missing_limits" => {
                    value.as_object_mut().unwrap().remove("limits");
                }
                "missing_readiness" => {
                    value.as_object_mut().unwrap().remove("scopedMcpReady");
                }
                "false_readiness" => value["scopedMcpReady"] = json!(false),
                "gateway" => value["surface"] = json!("gateway"),
                "empty_available" => value["actions"] = json!([]),
                "duplicate_action" => value["actions"] = json!([action(), action()]),
                _ => unreachable!(),
            }
            *current.lock().unwrap() = value;
            let error = call_tool(
                &settings(&server),
                &McpView::Service("jira-team".into()),
                OutputSchemas::On,
                "services_describe",
                json!({"service":"jira-team","outputPath":output})
                    .as_object()
                    .unwrap()
                    .clone(),
                true,
            )
            .await
            .unwrap_err();
            let expected = if change == "gateway" {
                "service is not visible or does not exist"
            } else {
                "service view is unavailable"
            };
            assert_eq!(error.to_string(), expected, "{change}");
            assert_eq!(std::fs::read_to_string(&output).unwrap(), "preserve");
        }
        let error = call_tool(
            &settings(&server),
            &McpView::Service("jira-team".into()),
            OutputSchemas::On,
            "services_describe",
            json!({"service":"second","outputPath":output})
                .as_object()
                .unwrap()
                .clone(),
            true,
        )
        .await
        .unwrap_err();
        assert_eq!(error.to_string(), "service is outside this MCP view");
        assert_eq!(std::fs::read_to_string(&output).unwrap(), "preserve");
        let mut unavailable = detail;
        unavailable["availability"]["state"] = json!("unavailable");
        unavailable["actions"] = json!([]);
        *current.lock().unwrap() = unavailable;
        let result = call_tool(
            &settings(&server),
            &McpView::Service("jira-team".into()),
            OutputSchemas::On,
            "services_describe",
            json!({"service":"jira-team"}).as_object().unwrap().clone(),
            true,
        )
        .await
        .unwrap();
        assert_eq!(serde_json::to_value(result).unwrap()["isError"], false);
        server.verify().await;
    }

    #[tokio::test]
    async fn presentation_options_keep_soft_preferences_and_exact_selection_distinct() {
        use agent_access_provider::presentation::OutputContentFormat::*;
        let server = MockServer::start().await;
        let mut settings = settings(&server);
        settings.preferred_output_content_format = Some(Storage);
        let mut action = StdioAction::new("jira-team", &action());
        action.output_content_formats = vec![Markdown, Text, Adf];
        let selected = response_options(
            &settings,
            &args(json!({"inputs":{},"outputContentFormat":"adf"})),
            &action,
        )
        .unwrap();
        assert_eq!(selected.output_content_format, Some(Adf));
        assert_eq!(selected.preferred_output_content_format, Some(Storage));
        let omitted = response_options(&settings, &args(json!({"inputs":{}})), &action).unwrap();
        assert_eq!(omitted.output_content_format, None);
        assert_eq!(omitted.preferred_output_content_format, Some(Storage));
        let error = response_options(
            &settings,
            &args(json!({"inputs":{},"outputContentFormat":"storage"})),
            &action,
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("outputContentFormat"));
        assert!(!error.contains("--"));
        action.output_content_formats.clear();
        assert_eq!(
            response_options(&settings, &args(json!({"inputs":{}})), &action)
                .unwrap()
                .preferred_output_content_format,
            Some(Storage)
        );
    }

    fn gitlab_action(name: &str) -> ApiActionSpec {
        let config = serde_json::from_value(json!({
            "api_base_url":"https://gitlab.example.com/api/v4",
            "web_base_url":"https://gitlab.example.com",
            "allowed_upstream_hosts":["https://gitlab.example.com/api/v4/**"]
        }))
        .unwrap();
        agent_access_core::api_service_spec(&agent_access_gitlab::gitlab_descriptor(&config), true)
            .unwrap()
            .actions
            .into_iter()
            .find(|action| action.action == name)
            .unwrap()
    }

    #[test]
    fn real_webhook_schema_accepts_secret_only_updates_without_losing_resource_requirements() {
        let action = gitlab_action("webhook.update");
        let original = jsonschema::validator_for(&action.input_schema).unwrap();
        let projected = jsonschema::validator_for(&input_schema(&action)).unwrap();
        let temp = tempfile::tempdir().unwrap();
        let secret_file = temp.path().join("secret");
        for (field, secret) in [
            ("token", "webhook-secret".to_owned()),
            ("signingToken", format!("whsec_{}=", "A".repeat(43))),
        ] {
            std::fs::write(&secret_file, &secret).unwrap();
            let request = json!({
                "inputs":{"project":"team/project","webhookId":7},
                "secretSources":[{"pointer":format!("/inputs/{field}"),"source":{"type":"file","path":secret_file}}]
            });
            assert!(
                original.is_valid(&request["inputs"]),
                "the provider enforces the required mutation after secret injection"
            );
            assert!(
                projected.is_valid(&request),
                "secret-only {field} update is valid before injection"
            );
            let inputs = resolve_inputs(
                &mut args(request.clone()),
                &StdioAction::new("gitlab", &action),
            )
            .unwrap();
            assert_eq!(inputs[field], secret, "must inject the selected {field}");
            assert!(
                original.is_valid(&inputs),
                "injected {field} update satisfies the actual provider schema"
            );
            for resource_field in ["project", "webhookId"] {
                let mut missing = request.clone();
                missing["inputs"]
                    .as_object_mut()
                    .unwrap()
                    .remove(resource_field);
                assert!(
                    !projected.is_valid(&missing),
                    "must retain required {resource_field}"
                );
            }
        }
        assert!(projected.is_valid(
            &json!({"inputs":{"project":"team/project","webhookId":7,"name":"renamed"}})
        ));
        assert!(!projected.is_valid(
            &json!({"inputs":{"project":"team/project","webhookId":7,"events":["unknown_event"]}})
        ));
        // Both relationship rules now belong to the provider. The real CLI
        // smoke covers mutationless and token/clearToken provider denials.
        assert!(projected.is_valid(&json!({"inputs":{"project":"team/project","webhookId":7,"token":"inline","clearToken":true}})), "token/clearToken exclusion is enforced by the provider");
    }

    #[test]
    fn names_are_readable_and_keep_the_full_canonical_spelling() {
        let first = tool_name("jira-team", "issue.view");
        assert_eq!(first, "jira_team_issue_view");
        assert_eq!(first, tool_name("jira_team", "issue.view"));
        assert_eq!(first, tool_name("jira-team", "issue_view"));
        let long = tool_name(&"a".repeat(100), &"b".repeat(100));
        assert_eq!(long.len(), 201);
        assert!(
            long.chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
        );
    }

    #[test]
    fn projection_filters_surfaces_and_retains_searchable_schema_and_secret_markers() {
        let mut action = action();
        action.sensitive_output_pointers = vec!["/result/issuedToken".into()];
        action.input_schema["$defs"] = json!({"Issue":{"type":"string"}});
        action.input_schema["properties"]["issue"] = json!({"$ref":"#/$defs/Issue"});
        let mut catalog = catalog(action);
        let mut hidden = catalog.services[0].clone();
        hidden.surface = "gateway".into();
        catalog.services.push(hidden);
        let tools = project_catalog(&catalog, &McpView::Aggregate, OutputSchemas::On).unwrap();
        assert_eq!(tools.len(), 7);
        let tool = serde_json::to_value(
            tools
                .iter()
                .find(|tool| tool.name == tool_name("jira-team", "issue.view"))
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            tool["inputSchema"]["properties"]["inputs"]["properties"]["issue"]["$ref"],
            "#/properties/inputs/$defs/Issue"
        );
        assert_eq!(
            tool["_meta"]["agent-access/sensitive-output-pointers"][0],
            "/result/issuedToken"
        );
        assert!(
            tool["description"]
                .as_str()
                .unwrap()
                .contains("jira-team.issue.view")
        );
        assert!(
            tool["inputSchema"]["properties"]
                .get("outputPath")
                .is_some()
        );
        catalog.services.push(catalog.services[0].clone());
        assert!(project_catalog(&catalog, &McpView::Aggregate, OutputSchemas::On).is_err());
    }

    #[test]
    fn actual_upload_schema_advertises_locators_and_files_without_generated_metadata() {
        let action = gitlab_action("project.upload");
        assert!(
            action.input_schema["properties"]
                .get("attachments")
                .is_some()
        );
        let schema = input_schema(&action);
        assert!(
            schema["properties"]["inputs"]["properties"]
                .get("attachments")
                .is_none()
        );
        let validator = jsonschema::validator_for(&schema).unwrap();
        assert!(validator.is_valid(&json!({
            "inputs":{"project":"team/project"},
            "files":[{"role":"attachment","path":"/tmp/report.txt"}]
        })));
        assert!(
            !validator.is_valid(&json!({
                "inputs":{"project":"team/project","attachments":[]},
                "files":[{"role":"attachment","path":"/tmp/report.txt"}]
            })),
            "generated metadata is not a caller input"
        );
        assert!(
            !validator.is_valid(&json!({"inputs":{"project":"team/project"}})),
            "local files are still required"
        );
    }

    #[test]
    fn environment_secret_sources_resolve_and_fail_closed_with_bounded_values() {
        let mut action = StdioAction::new("jira-team", &action());
        action.sensitive_input_pointers = vec!["/inputs/token".into()];
        let arguments = || {
            args(json!({"inputs":{},"secretSources":[{
                "pointer":"/inputs/token","source":{"type":"env","name":"MCP_TEST_SECRET"}
            }]}))
        };
        let resolved = resolve_inputs_with_env(&mut arguments(), &action, |name| {
            assert_eq!(name, "MCP_TEST_SECRET");
            Ok("environment-secret".into())
        })
        .unwrap();
        assert_eq!(resolved["token"], "environment-secret");
        let missing = resolve_inputs_with_env(&mut arguments(), &action, |_| {
            Err(std::env::VarError::NotPresent)
        })
        .unwrap_err();
        assert_eq!(
            missing.to_string(),
            "secret source environment variable is not set"
        );
        let at_limit = resolve_inputs_with_env(&mut arguments(), &action, |_| {
            Ok("x".repeat(MAX_SECRET_BYTES as usize))
        })
        .unwrap();
        assert_eq!(
            at_limit["token"].as_str().unwrap().len(),
            MAX_SECRET_BYTES as usize
        );
        let oversized = resolve_inputs_with_env(&mut arguments(), &action, |_| {
            Ok("x".repeat(MAX_SECRET_BYTES as usize + 1))
        })
        .unwrap_err();
        assert_eq!(oversized.to_string(), "secret source exceeds 1 MiB limit");
    }

    #[test]
    fn files_are_bounded_and_input_modes_exclusive() {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("request.json");
        std::fs::write(&file, br#"{"issue":"ABC-1"}"#).unwrap();
        assert_eq!(
            resolve_inputs(
                &mut args(json!({"requestFile":file})),
                &StdioAction::new("jira-team", &action())
            )
            .unwrap()["issue"],
            "ABC-1"
        );
        assert!(read_local_file(&file, 2).is_err());
        assert!(read_local_file(temp.path(), 100).is_err());
        assert!(read_local_file(Path::new("relative.json"), 100).is_err());
        assert!(
            resolve_inputs(
                &mut args(json!({"inputs":{},"requestFile":file})),
                &StdioAction::new("jira-team", &action())
            )
            .is_err()
        );
        assert!(
            resolve_inputs(
                &mut args(json!({"inputs":null})),
                &StdioAction::new("jira-team", &action())
            )
            .is_err()
        );
    }

    #[test]
    fn sensitive_values_require_local_sources_and_stdin_is_rejected() {
        let mut action = StdioAction::new("jira-team", &action());
        action.sensitive_input_pointers = vec!["/inputs/token".into()];
        assert!(resolve_inputs(&mut args(json!({"inputs":{"token":"secret"}})), &action).is_err());
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("secret");
        std::fs::write(&file, "local-secret").unwrap();
        let source = json!({"pointer":"/inputs/token","source":{"type":"file","path":file}});
        assert_eq!(
            resolve_inputs(
                &mut args(json!({"inputs":{},"secretSources":[source.clone()]})),
                &action
            )
            .unwrap()["token"],
            "local-secret"
        );
        assert!(
            resolve_inputs(
                &mut args(json!({"inputs":{},"secretSources":[source.clone(),source]})),
                &action
            )
            .is_err()
        );
        assert!(resolve_inputs(&mut args(json!({"inputs":{},"secretSources":[{"pointer":"/inputs/token","source":{"type":"stdin"}}]})),&action).is_err());
        assert!(resolve_inputs(&mut args(json!({"inputs":{},"secretSources":[{"pointer":"/inputs/other","source":{"type":"file","path":file}}]})),&action).is_err());
    }

    #[tokio::test]
    async fn mismatched_resolution_prevents_dispatch_before_local_files() {
        let server = MockServer::start().await;
        let name = tool_name("jira-team", "issue.view");
        Mock::given(method("GET"))
            .and(path("/v1/spec/catalog"))
            .and(query_param("op", "resolve"))
            .respond_with(resolution(
                None,
                &name,
                json!({"action":StdioAction::new("other", &action())}),
            ))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/services"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
            .expect(0)
            .mount(&server)
            .await;
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("result.json");
        std::fs::write(&output, "preserve").unwrap();
        let error = call_tool(
            &settings(&server),
            &McpView::Aggregate,
            OutputSchemas::On,
            &tool_name("jira-team", "issue.view"),
            json!({"requestFile": directory.path().join("does-not-exist"), "outputPath":output})
                .as_object()
                .unwrap()
                .clone(),
            true,
        )
        .await
        .unwrap_err();
        assert_eq!(error.to_string(), "invalid broker stdio-v1 response");
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].url.query_pairs().count(), 4);
        assert!(requests[0].body.is_empty());
        assert_eq!(std::fs::read_to_string(&output).unwrap(), "preserve");
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
        server.verify().await;
    }

    #[tokio::test]
    async fn aggregate_anonymous_helper_uses_ordinary_discovery_without_catalog_probe() {
        let server = MockServer::start().await;
        let denial = json!({"agentRequestId":"a","brokerRequestId":"b","decision":"deny","reasonCode":"identity_required"});
        Mock::given(method("GET"))
            .and(path("/v1/spec/catalog"))
            .respond_with(ResponseTemplate::new(401).set_body_json(denial.clone()))
            .expect(0)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/services"))
            .and(query_param("summary", "true"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"services":[]})))
            .expect(1)
            .mount(&server)
            .await;
        let mut anonymous = settings(&server);
        anonymous.token = None;
        let result = call_tool(
            &anonymous,
            &McpView::Aggregate,
            OutputSchemas::On,
            "services_list",
            Map::new(),
            true,
        )
        .await
        .unwrap();
        let result = serde_json::to_value(result).unwrap();
        assert_eq!(result["isError"], false);
        assert_eq!(result["structuredContent"], json!({"services":[]}));
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        assert!(
            !requests[0]
                .headers
                .contains_key("X-Agent-Access-Identity-Token")
        );
        server.verify().await;
        server.reset().await;
        Mock::given(method("GET"))
            .and(path("/v1/spec/catalog"))
            .respond_with(ResponseTemplate::new(401).set_body_json(denial))
            .expect(2)
            .mount(&server)
            .await;
        for name in ["unknown".to_owned(), tool_name("jira-team", "issue.view")] {
            let error = call_tool(
                &anonymous,
                &McpView::Aggregate,
                OutputSchemas::On,
                &name,
                Map::new(),
                true,
            )
            .await
            .unwrap_err();
            assert_eq!(
                error.to_string(),
                "broker catalog request rejected (HTTP 401)"
            );
        }
        server.verify().await;
    }

    #[tokio::test]
    async fn scoped_registry_routes_identical_raw_names_and_rejects_other_names_before_local_io() {
        let server = MockServer::start().await;
        let mut spec = action();
        spec.scoped_mcp_name = Some("OriginalRead".into());
        for service in ["jira-team", "second"] {
            Mock::given(method("GET"))
                .and(path("/v1/spec/catalog"))
                .and(query_param("op", "resolve"))
                .and(query_param("service", service))
                .and(query_param("name", "OriginalRead"))
                .respond_with(resolution(
                    Some(service),
                    "OriginalRead",
                    json!({"action":StdioAction::new(service, &spec)}),
                ))
                .expect(1)
                .mount(&server)
                .await;
            Mock::given(method("POST"))
                .and(path(format!("/v1/invoke/{service}/issue.view")))
                .respond_with(
                    ResponseTemplate::new(200).set_body_json(allow(json!({"service":service}))),
                )
                .expect(1)
                .mount(&server)
                .await;
        }
        for service in ["jira-team", "second"] {
            let result = call_tool(
                &settings(&server),
                &McpView::Service(service.into()),
                OutputSchemas::On,
                "OriginalRead",
                json!({"inputs":{"issue":"ABC-1"}})
                    .as_object()
                    .unwrap()
                    .clone(),
                true,
            )
            .await
            .unwrap();
            assert_eq!(
                serde_json::to_value(result).unwrap()["structuredContent"]["result"]["service"],
                service
            );
        }
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("existing.json");
        std::fs::write(&output, "preserve").unwrap();
        for name in [
            "OtherOnly".to_owned(),
            tool_name("jira-team", "issue.view"),
            "unknown".into(),
        ] {
            Mock::given(method("GET"))
                .and(path("/v1/spec/catalog"))
                .and(query_param("service", "jira-team"))
                .and(query_param("name", &name))
                .respond_with(resolution(Some("jira-team"), &name, json!("unavailable")))
                .expect(1)
                .mount(&server)
                .await;
            let error = call_tool(
                &settings(&server),
                &McpView::Service("jira-team".into()),
                OutputSchemas::On,
                &name,
                json!({"requestFile":directory.path().join("missing"),"outputPath":output})
                    .as_object()
                    .unwrap()
                    .clone(),
                true,
            )
            .await
            .unwrap_err();
            assert!(error.is::<UnknownToolError>());
        }
        assert_eq!(std::fs::read_to_string(&output).unwrap(), "preserve");
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
        server.verify().await;
    }

    #[tokio::test]
    async fn resource_access_preserves_broker_complexity_errors_as_structured_results() {
        let server = MockServer::start().await;
        let envelope = json!({
            "agentRequestId": "agent", "brokerRequestId": "broker", "decision": "error",
            "reasonCode": "resource_access_too_complex", "result": null,
            "error": {"message": "Resource access response exceeds the result size limit."}
        });
        Mock::given(method("GET"))
            .and(path("/v1/services/confluence/resource-access"))
            .respond_with(ResponseTemplate::new(422).set_body_json(&envelope))
            .expect(1)
            .mount(&server)
            .await;
        let result = call_tool(
            &settings(&server),
            &McpView::Aggregate,
            OutputSchemas::On,
            "resource_access_describe",
            json!({"service":"confluence"}).as_object().unwrap().clone(),
            true,
        )
        .await
        .unwrap();
        let result = serde_json::to_value(result).unwrap();
        assert_eq!(result["isError"], true);
        assert_eq!(result["structuredContent"], envelope);
        assert_eq!(
            serde_json::from_str::<Value>(result["content"][0]["text"].as_str().unwrap()).unwrap(),
            envelope
        );
        server.verify().await;
    }

    #[tokio::test]
    async fn resource_access_local_mcp_wrapper_overflow_has_no_partial_result() {
        let server = MockServer::start().await;
        let result = json!({
            "service": "confluence", "executionContext":"default",
            "availability":{"state":"available","requirements":[],"message": "x".repeat(8 * 1024 * 1024)},
            "coverageSemantics":"single_target", "access":[],
            "registeredResources":{"source":"broker_configuration","items":[],"nextCursor":null}, "liveListings":[]
        });
        Mock::given(method("GET"))
            .and(path("/v1/services/confluence/resource-access"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&result))
            .expect(2)
            .mount(&server)
            .await;
        let result = call_tool(
            &settings(&server),
            &McpView::Aggregate,
            OutputSchemas::On,
            "resource_access_describe",
            json!({"service":"confluence"}).as_object().unwrap().clone(),
            true,
        )
        .await
        .unwrap();
        let result = serde_json::to_value(result).unwrap();
        assert_eq!(result["isError"], true);
        assert_eq!(result["structuredContent"]["decision"], "error");
        assert_eq!(
            result["structuredContent"]["reasonCode"],
            "resource_access_too_complex"
        );
        assert!(result["structuredContent"]["result"].is_null());
        assert!(
            result["structuredContent"]
                .get("registeredResources")
                .is_none()
        );
        assert!(serde_json::to_vec(&result).unwrap().len() < 1024);
        let without_copy = call_tool(
            &settings(&server),
            &McpView::Aggregate,
            OutputSchemas::On,
            "resource_access_describe",
            json!({"service":"confluence"}).as_object().unwrap().clone(),
            false,
        )
        .await
        .unwrap();
        let without_copy = serde_json::to_value(without_copy).unwrap();
        assert_eq!(without_copy["isError"], false);
        assert_eq!(without_copy["content"], json!([]));
        assert_eq!(
            without_copy["structuredContent"]["availability"]["message"]
                .as_str()
                .unwrap()
                .len(),
            8 * 1024 * 1024
        );
        assert!(
            serde_json::to_vec(&without_copy).unwrap().len()
                <= agent_access_core::RESOURCE_ACCESS_MAX_RESPONSE_BYTES
        );
        server.verify().await;
    }

    #[tokio::test]
    async fn scoped_helpers_restrict_forwarding_and_saved_results_and_require_readiness() {
        let server = MockServer::start().await;
        for helper in ["services_list", "resource_access_describe"] {
            Mock::given(method("GET"))
                .and(path("/v1/spec/catalog"))
                .and(query_param("op", "resolve"))
                .and(query_param("service", "jira-team"))
                .and(query_param("name", helper))
                .respond_with(resolution(
                    Some("jira-team"),
                    helper,
                    json!({"helper":helper}),
                ))
                .up_to_n_times(1)
                .expect(1)
                .mount(&server)
                .await;
        }
        Mock::given(method("GET"))
            .and(path("/v1/services"))
            .and(query_param("summary", "true"))
            .and(query_param("service","jira-team"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "services":[{"service":"jira-team","displayName":"Team Jira","surface":"invoke","actions":["issue.view"],
                    "availability":{"state":"available","requirements":[],"message":"Locally available"}}]
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/services/second/resource-access"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
        let view = McpView::Service("jira-team".into());
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("result.json");
        let result = call_tool(
            &settings(&server),
            &view,
            OutputSchemas::On,
            "services_list",
            json!({"outputPath":output}).as_object().unwrap().clone(),
            true,
        )
        .await
        .unwrap();
        assert_eq!(serde_json::to_value(result).unwrap()["isError"], false);
        let saved: Value = serde_json::from_slice(&std::fs::read(&output).unwrap()).unwrap();
        assert_eq!(saved["services"].as_array().unwrap().len(), 1);
        assert_eq!(saved["services"][0]["service"], "jira-team");
        let bytes = std::fs::read(&output).unwrap();
        let error = call_tool(
            &settings(&server),
            &view,
            OutputSchemas::On,
            "resource_access_describe",
            json!({"service":"second","outputPath":output})
                .as_object()
                .unwrap()
                .clone(),
            true,
        )
        .await
        .unwrap_err();
        assert_eq!(error.to_string(), "service is outside this MCP view");
        assert_eq!(std::fs::read(&output).unwrap(), bytes);
        Mock::given(method("GET"))
            .and(path("/v1/spec/catalog"))
            .and(query_param("op","resolve"))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "agentRequestId":"a","brokerRequestId":"b","decision":"deny","reasonCode":"input_invalid",
                "error":{"message":"service view is unavailable"}
            })))
            .expect(2)
            .mount(&server)
            .await;
        for unavailable in [McpView::Service("missing".into()), view.clone()] {
            let error = call_tool(
                &settings(&server),
                &unavailable,
                OutputSchemas::On,
                "services_list",
                json!({"outputPath":output}).as_object().unwrap().clone(),
                true,
            )
            .await
            .unwrap_err();
            assert_eq!(error.to_string(), "service view is unavailable");
            assert_eq!(std::fs::read(&output).unwrap(), bytes);
        }
        server.verify().await;
    }

    #[tokio::test]
    async fn scoped_action_detail_checks_readiness_in_one_request() {
        let server = MockServer::start().await;
        let mut fresh = action();
        fresh.scoped_mcp_name = Some("CurrentName".into());
        fresh.input_schema = json!({"type":"object","properties":{"newField":{"type":"boolean"}}});
        Mock::given(method("GET"))
            .and(path("/v1/spec/catalog"))
            .and(query_param("op", "describe"))
            .and(query_param("service", "jira-team"))
            .and(query_param("targetService", "jira-team"))
            .and(query_param("action", "issue.view"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "format":"stdio-v1","service":"jira-team","result":{
                    "op":"describe","targetService":"jira-team","action":"issue.view",
                    "detail":{
                        "service":"jira-team","action":"issue.view","inputSchema":fresh.input_schema,
                        "mcpTool":{"name":"CurrentName","inputSchema":input_schema(&fresh)}
                    }
                }
            })))
            .expect(1)
            .mount(&server)
            .await;
        let result = call_tool(
            &settings(&server),
            &McpView::Service("jira-team".into()),
            OutputSchemas::On,
            "actions_describe",
            json!({"service":"jira-team","action":"issue.view"})
                .as_object()
                .unwrap()
                .clone(),
            true,
        )
        .await
        .unwrap();
        let result = serde_json::to_value(result).unwrap();
        let detail = &result["structuredContent"];
        assert_eq!(detail["mcpTool"]["name"], "CurrentName");
        assert_eq!(detail["inputSchema"], fresh.input_schema);
        assert_eq!(detail["mcpTool"]["inputSchema"], input_schema(&fresh));
        assert!(detail.get("scopedMcpName").is_none());
        server.verify().await;
    }

    #[tokio::test]
    async fn prepared_page_still_obeys_the_json_response_limit() {
        assert_eq!(MAX_JSON_BYTES, 16 * 1024 * 1024);
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/spec/catalog"))
            .and(query_param("op", "list"))
            .and(query_param("service", "jira-team"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![
                b' ';
                MAX_JSON_BYTES as usize
                    + 1
            ]))
            .mount(&server)
            .await;
        let error = stdio::list(
            &settings(&server),
            &McpView::Service("jira-team".into()),
            OutputSchemas::On,
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(error.message, "broker JSON response exceeds 16 MiB limit");
    }

    #[tokio::test]
    async fn fresh_catalog_and_json_invocation_share_identity_and_preserve_denials() {
        let server = MockServer::start().await;
        serve_tool(&server, action()).await;
        let body =
            json!({"agentRequestId":"a","brokerRequestId":"b","decision":"deny","result":null});
        Mock::given(method("POST"))
            .and(path("/v1/invoke/jira-team/issue.view"))
            .and(header("X-Agent-Access-Identity-Token", "broker-secret"))
            .and(body_json(json!({"inputs":{"issue":"ABC-1"}})))
            .respond_with(ResponseTemplate::new(403).set_body_json(body.clone()))
            .expect(1)
            .mount(&server)
            .await;
        let result = call_tool(
            &settings(&server),
            &McpView::Aggregate,
            OutputSchemas::On,
            &tool_name("jira-team", "issue.view"),
            json!({"inputs":{"issue":"ABC-1"}})
                .as_object()
                .unwrap()
                .clone(),
            true,
        )
        .await
        .unwrap();
        let result = serde_json::to_value(result).unwrap();
        assert_eq!(result["isError"], true);
        assert_eq!(result["structuredContent"], body);
        Mock::given(method("GET"))
            .and(path("/v1/spec/catalog"))
            .and(query_param("op", "resolve"))
            .and(query_param("name", "unknown"))
            .respond_with(resolution(None, "unknown", json!("unavailable")))
            .expect(1)
            .mount(&server)
            .await;
        let missing = call_tool(
            &settings(&server),
            &McpView::Aggregate,
            OutputSchemas::On,
            "unknown",
            Map::new(),
            true,
        )
        .await
        .unwrap_err();
        assert!(missing.downcast_ref::<UnknownToolError>().is_some());
        for name in ["", "not a wire name", &"x".repeat(129)] {
            let error = call_tool(
                &settings(&server),
                &McpView::Aggregate,
                OutputSchemas::On,
                name,
                Map::new(),
                true,
            )
            .await
            .unwrap_err();
            assert!(error.is::<UnknownToolError>());
        }
        assert_eq!(server.received_requests().await.unwrap().len(), 3);
    }

    #[tokio::test]
    async fn json_file_output_saves_complete_envelope_and_returns_only_receipt() {
        let server = MockServer::start().await;
        let mut action = action();
        action.read_only = false;
        action.sensitive_output_pointers = vec!["/result/private".into()];
        serve_tool(&server, action).await;
        let body = allow(json!({"private":"sensitive-body","items":[1,2],"nextCursor":"next"}));
        Mock::given(method("POST"))
            .and(path("/v1/invoke/jira-team/issue.view"))
            .respond_with(ResponseTemplate::new(200).set_body_json(body.clone()))
            .expect(1)
            .mount(&server)
            .await;
        let temp = tempfile::tempdir().unwrap();
        let destination = temp.path().join("response.json");
        std::fs::write(&destination, "old response").unwrap();
        let result = call_tool(
            &settings(&server),
            &McpView::Aggregate,
            OutputSchemas::On,
            &tool_name("jira-team", "issue.view"),
            json!({"inputs":{"issue":"ABC-1"},"outputPath":destination})
                .as_object()
                .unwrap()
                .clone(),
            true,
        )
        .await
        .unwrap();
        let result = serde_json::to_value(result).unwrap();
        let bytes = std::fs::read(&destination).unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&bytes).unwrap(), body);
        assert!(bytes.ends_with(b"\n"));
        assert_eq!(bytes.iter().filter(|&&byte| byte == b'\n').count(), 1);
        assert!(!bytes.windows(2).any(|pair| pair == b": "));
        assert_eq!(result["isError"], false);
        assert_eq!(result["structuredContent"]["brokerRequestId"], "broker");
        assert_eq!(result["structuredContent"]["output"]["size"], bytes.len());
        assert_eq!(
            result["structuredContent"]["output"]["sha256"],
            format!("{:x}", Sha256::digest(&bytes))
        );
        assert_eq!(result["structuredContent"]["output"]["sensitive"], true);
        assert_eq!(
            result["structuredContent"]["output"]["contentType"],
            "application/json"
        );
        assert!(result["structuredContent"].get("result").is_none());
        assert!(result.get("_meta").is_none());
        assert!(
            !serde_json::to_string(&result)
                .unwrap()
                .contains("sensitive-body")
        );
    }

    #[tokio::test]
    async fn mutation_file_output_failure_retains_success_identifiers_and_invokes_once() {
        let server = MockServer::start().await;
        let mut action = action();
        action.read_only = false;
        action.sensitive_output_pointers = vec!["/result/secret".into()];
        serve_tool(&server, action).await;
        let temp = tempfile::tempdir().unwrap();
        let destination = temp.path().join("response.json");
        let race_destination = destination.clone();
        Mock::given(method("POST"))
            .and(path("/v1/invoke/jira-team/issue.view"))
            .respond_with(move |_: &wiremock::Request| {
                std::fs::create_dir(&race_destination).unwrap();
                ResponseTemplate::new(200).set_body_json(allow(json!({"secret":"not-retained"})))
            })
            .expect(1)
            .mount(&server)
            .await;
        let error = call_tool(
            &settings(&server),
            &McpView::Aggregate,
            OutputSchemas::On,
            &tool_name("jira-team", "issue.view"),
            json!({"inputs":{"issue":"ABC-1"},"outputPath":destination})
                .as_object()
                .unwrap()
                .clone(),
            true,
        )
        .await
        .unwrap_err();
        let failure = error
            .downcast_ref::<crate::output::LocalOutputFailure>()
            .unwrap();
        assert_eq!(failure.details["operationStatus"], "succeeded");
        assert_eq!(failure.details["output"]["status"], "failed");
        assert_eq!(failure.details["agentRequestId"], "agent");
        assert_eq!(failure.details["brokerRequestId"], "broker");
        assert!(!failure.to_string().contains("not-retained"));
        server.verify().await;
    }

    #[tokio::test]
    async fn unverified_mutation_outcome_survives_mcp_file_success_and_failure() {
        for save_fails in [false, true] {
            let server = MockServer::start().await;
            let mut action = action();
            action.read_only = false;
            action.sensitive_output_pointers = vec!["/result/secret".into()];
            serve_tool(&server, action).await;
            let directory = tempfile::tempdir().unwrap();
            let destination = directory.path().join("output.json");
            let race_destination = destination.clone();
            Mock::given(method("POST")).and(path("/v1/invoke/jira-team/issue.view"))
                .respond_with(move |_: &wiremock::Request| {
                    if save_fails { std::fs::create_dir(&race_destination).unwrap(); }
                    ResponseTemplate::new(200).set_body_json(allow(json!({"mutationStatus":"applied_unverified","retrySafe":false,"verificationStage":"mutation_response","safeLocators":{"job":"ci/build"},"secret":"not-retained"})))
                }).expect(1).mount(&server).await;
            let result = call_tool(
                &settings(&server),
                &McpView::Aggregate,
                OutputSchemas::On,
                &tool_name("jira-team", "issue.view"),
                json!({"inputs":{"issue":"ABC-1"},"outputPath":destination})
                    .as_object()
                    .unwrap()
                    .clone(),
                true,
            )
            .await;
            let receipt = if save_fails {
                result
                    .unwrap_err()
                    .downcast_ref::<crate::output::LocalOutputFailure>()
                    .unwrap()
                    .details
                    .clone()
            } else {
                serde_json::to_value(result.unwrap()).unwrap()["structuredContent"].clone()
            };
            assert_eq!(receipt["operationStatus"], "applied_unverified");
            assert_eq!(receipt["mutationStatus"], "applied_unverified");
            assert_eq!(receipt["retrySafe"], false);
            assert_eq!(receipt["safeLocators"]["job"], "ci/build");
            assert!(!receipt.to_string().contains("not-retained"));
            assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
            server.verify().await;
        }
    }

    #[tokio::test]
    async fn invalid_mcp_response_and_download_paths_prevent_dispatch() {
        for raw in [false, true] {
            for directory_path in [false, true] {
                let server = MockServer::start().await;
                let mut action = action();
                action.read_only = raw;
                action.sensitive_output_pointers = vec!["/result/issuedToken".into()];
                if raw {
                    action.io = agent_access_provider::raw_download_io();
                }
                serve_tool(&server, action).await;
                Mock::given(method("POST"))
                    .respond_with(ResponseTemplate::new(500))
                    .expect(0)
                    .mount(&server)
                    .await;
                let directory = tempfile::tempdir().unwrap();
                let destination = if directory_path {
                    directory.path().join("directory")
                } else {
                    directory.path().join("missing/output")
                };
                if directory_path {
                    std::fs::create_dir(&destination).unwrap();
                }
                let before = std::fs::read_dir(directory.path()).unwrap().count();
                let error = call_tool(
                    &settings(&server),
                    &McpView::Aggregate,
                    OutputSchemas::On,
                    &tool_name("jira-team", "issue.view"),
                    json!({"inputs":{"issue":"ABC-1"},"outputPath":destination})
                        .as_object()
                        .unwrap()
                        .clone(),
                    true,
                )
                .await
                .unwrap_err();
                assert!(!error.is::<crate::output::LocalOutputFailure>());
                assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), before);
                server.verify().await;
            }
        }
    }

    #[tokio::test]
    async fn json_file_output_preserves_destination_on_denied_and_malformed_responses() {
        for (status, body) in [
            (
                403,
                json!({"agentRequestId":"a","brokerRequestId":"b","decision":"deny","result":null}),
            ),
            (200, json!({"unexpected":"response"})),
        ] {
            let server = MockServer::start().await;
            serve_tool(&server, action()).await;
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(status).set_body_json(body.clone()))
                .mount(&server)
                .await;
            let temp = tempfile::tempdir().unwrap();
            let destination = temp.path().join("response.json");
            std::fs::write(&destination, "original").unwrap();
            let result = call_tool(
                &settings(&server),
                &McpView::Aggregate,
                OutputSchemas::On,
                &tool_name("jira-team", "issue.view"),
                json!({"inputs":{"issue":"ABC-1"},"outputPath":destination})
                    .as_object()
                    .unwrap()
                    .clone(),
                true,
            )
            .await;
            if status == 403 {
                let result = serde_json::to_value(result.unwrap()).unwrap();
                assert_eq!(result["isError"], true);
                assert_eq!(result["structuredContent"], body);
            } else {
                assert!(result.is_err());
            }
            assert_eq!(std::fs::read_to_string(destination).unwrap(), "original");
            assert_eq!(std::fs::read_dir(temp.path()).unwrap().count(), 1);
        }
    }

    #[tokio::test]
    async fn selected_content_file_output_keeps_json_envelope_and_rejects_invalid_body() {
        for formatted in [
            json!({"format":"markdown","value":"# Issue\nDetails\n"}),
            json!({"format":"markdown","value":42}),
        ] {
            let server = MockServer::start().await;
            let mut action = action();
            action.output_content_formats =
                vec![agent_access_provider::presentation::OutputContentFormat::Markdown];
            action.native_output_content_format =
                Some(agent_access_provider::presentation::OutputContentFormat::Markdown);
            action.default_output_content_format = action.native_output_content_format;
            action.body_fields = vec![agent_access_provider::presentation::BodyField::new(
                "/result",
                "description",
            )];
            serve_tool(&server, action).await;
            let body = allow(json!({"description":formatted.clone()}));
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(200).set_body_json(body.clone()))
                .mount(&server)
                .await;
            let temp = tempfile::tempdir().unwrap();
            let destination = temp.path().join("formatted.json");
            std::fs::write(&destination, "original").unwrap();
            let result = call_tool(&settings(&server), &McpView::Aggregate, OutputSchemas::On, &tool_name("jira-team", "issue.view"),
                json!({"inputs":{"issue":"ABC-1"},"outputContentFormat":"markdown","outputPath":destination}).as_object().unwrap().clone(), true).await;
            if formatted["value"].is_string() {
                let result = serde_json::to_value(result.unwrap()).unwrap();
                assert_eq!(
                    result["structuredContent"]["output"]["contentType"],
                    "application/json"
                );
                assert_eq!(
                    serde_json::from_slice::<Value>(&std::fs::read(destination).unwrap()).unwrap(),
                    body
                );
            } else {
                assert!(result.is_err());
                assert_eq!(std::fs::read_to_string(destination).unwrap(), "original");
            }
        }
    }

    #[tokio::test]
    async fn json_output_rejects_relative_paths_before_invocation() {
        for (read_only, output) in [(true, "relative.json"), (false, "relative-write.json")] {
            let server = MockServer::start().await;
            let mut action = action();
            action.read_only = read_only;
            serve_tool(&server, action).await;
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(500))
                .expect(0)
                .mount(&server)
                .await;
            assert!(
                call_tool(
                    &settings(&server),
                    &McpView::Aggregate,
                    OutputSchemas::On,
                    &tool_name("jira-team", "issue.view"),
                    json!({"inputs":{"issue":"ABC-1"},"outputPath":output})
                        .as_object()
                        .unwrap()
                        .clone(),
                    true
                )
                .await
                .is_err()
            );
        }
    }

    #[tokio::test]
    async fn unsupported_arguments_are_named_without_values_before_local_io_or_dispatch() {
        let server = MockServer::start().await;
        serve_tool(&server, action()).await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("result.json");
        let secret = "synthetic-secret-value";
        let accepts = "this tool accepts: inputs, outputPath, requestFile";
        for (arguments, expected) in [
            (
                json!({"inputs":{"issue":"ABC-1"},"readContentFormat":"markdown"}),
                format!("unsupported argument `readContentFormat`; {accepts}"),
            ),
            (
                json!({"issue":"ABC-1","token":secret}),
                format!("unsupported arguments `issue`, `token`; {accepts}"),
            ),
            (
                json!({"inputs":{"issue":"ABC-1"},"not an identifier":secret}),
                format!("unsupported argument; {accepts}"),
            ),
            (
                json!({"inputs":{"issue":"ABC-1"},"outputPath":output,"x-token":secret}),
                format!("unsupported argument; {accepts}"),
            ),
        ] {
            let error = call_tool(
                &settings(&server),
                &McpView::Aggregate,
                OutputSchemas::On,
                &tool_name("jira-team", "issue.view"),
                arguments.as_object().unwrap().clone(),
                true,
            )
            .await
            .unwrap_err()
            .to_string();
            assert_eq!(error, expected);
            assert!(!error.contains(secret), "{error}");
        }
        // The schema forbids only sending both input modes; omitting both is
        // still rejected at call time.
        let error = call_tool(
            &settings(&server),
            &McpView::Aggregate,
            OutputSchemas::On,
            &tool_name("jira-team", "issue.view"),
            json!({"outputPath":output}).as_object().unwrap().clone(),
            true,
        )
        .await
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "provide exactly one of inputs or requestFile"
        );
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
        server.verify().await;
    }

    #[tokio::test]
    async fn rate_limited_tool_errors_are_the_broker_message_with_the_envelope_structured() {
        let broker_limit = "Rate limit reached for service \"jira-team\": 20 requests per 1m. Retry after 12s (at 2026-09-25T14:03:12Z). The request was not executed.";
        let upstream_limit =
            "jira-team is rate limiting requests. Retry after 30s (at 2026-09-25T14:03:30Z).";
        for (reason_code, message, result, output) in [
            (
                "rate_limited",
                broker_limit,
                json!({
                    "limitScope":"principal","service":"jira-team","limit":20,"windowSeconds":60,
                    "retryAfterSeconds":12,"retryAt":"2026-09-25T14:03:12Z",
                    "executionState":"not_dispatched","retrySafe":true
                }),
                false,
            ),
            (
                "upstream_rate_limited",
                upstream_limit,
                json!({
                    "limitScope":"upstream","service":"jira-team",
                    "retryAfterSeconds":30,"retryAt":"2026-09-25T14:03:30Z"
                }),
                true,
            ),
            (
                "concurrency_limited",
                "concurrency limit exceeded (4)",
                json!(null),
                false,
            ),
        ] {
            let server = MockServer::start().await;
            serve_tool(&server, action()).await;
            let mut envelope = json!({
                "agentRequestId":"agent","brokerRequestId":"broker","decision":"error",
                "service":"jira-team","action":"issue.view","resourceScopes":{},
                "reasonCode":reason_code,"reason":message,"error":{"message":message}
            });
            if !result.is_null() {
                envelope["result"] = result;
            }
            Mock::given(method("POST"))
                .and(path("/v1/invoke/jira-team/issue.view"))
                .respond_with(
                    ResponseTemplate::new(429)
                        .insert_header("Retry-After", "12")
                        .set_body_json(&envelope),
                )
                .expect(2)
                .mount(&server)
                .await;
            let temp = tempfile::tempdir().unwrap();
            let destination = temp.path().join("issue.json");
            std::fs::write(&destination, "original").unwrap();
            let mut arguments = json!({"inputs":{"issue":"ABC-1"}});
            if output {
                arguments["outputPath"] = json!(destination);
            }
            for include_text_copy in [true, false] {
                let result = call_tool(
                    &settings(&server),
                    &McpView::Aggregate,
                    OutputSchemas::On,
                    &tool_name("jira-team", "issue.view"),
                    arguments.as_object().unwrap().clone(),
                    include_text_copy,
                )
                .await
                .unwrap();
                let result = serde_json::to_value(result).unwrap();
                assert_eq!(result["isError"], true, "{reason_code}");
                assert_eq!(result["structuredContent"], envelope, "{reason_code}");
                let text = if reason_code == "concurrency_limited" {
                    serde_json::to_string(&envelope).unwrap()
                } else {
                    message.to_owned()
                };
                assert_eq!(
                    result["content"],
                    if include_text_copy {
                        json!([{"type":"text","text":text}])
                    } else {
                        json!([])
                    },
                    "{reason_code}"
                );
                assert_eq!(std::fs::read_to_string(&destination).unwrap(), "original");
            }
            server.verify().await;
        }
    }

    #[tokio::test]
    async fn discovery_file_output_saves_result_and_preserves_destination_on_error() {
        for status in [200, 403] {
            let server = MockServer::start().await;
            let body = if status == 200 {
                json!({"services":[]})
            } else {
                json!({"agentRequestId":"a","brokerRequestId":"b","decision":"deny","reason":"forbidden"})
            };
            Mock::given(method("GET"))
                .and(path("/v1/services"))
                .respond_with(ResponseTemplate::new(status).set_body_json(body))
                .expect(1)
                .mount(&server)
                .await;
            let temp = tempfile::tempdir().unwrap();
            let destination = temp.path().join("services.json");
            std::fs::write(&destination, "original").unwrap();
            let result = call_tool(
                &settings(&server),
                &McpView::Aggregate,
                OutputSchemas::On,
                "services_list",
                json!({"outputPath":destination})
                    .as_object()
                    .unwrap()
                    .clone(),
                true,
            )
            .await
            .unwrap();
            let result = serde_json::to_value(result).unwrap();
            assert_eq!(result["isError"], status != 200);
            if status == 200 {
                assert_eq!(
                    serde_json::from_slice::<Value>(&std::fs::read(destination).unwrap()).unwrap(),
                    json!({"services":[]})
                );
                assert!(result["structuredContent"].get("services").is_none());
                assert_eq!(result["structuredContent"]["output"]["sensitive"], false);
            } else {
                assert_eq!(std::fs::read_to_string(destination).unwrap(), "original");
                assert!(result["structuredContent"].get("output").is_none());
            }
        }
    }

    #[tokio::test]
    async fn broker_redirects_never_forward_identity() {
        let target = MockServer::start().await;
        let broker = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&target)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(302).insert_header("Location", target.uri()))
            .mount(&broker)
            .await;
        assert!(
            stdio::list(
                &settings(&broker),
                &McpView::Aggregate,
                OutputSchemas::On,
                None
            )
            .await
            .unwrap_err()
            .to_string()
            .contains("redirects")
        );
    }

    #[tokio::test]
    async fn malformed_broker_json_is_safe_and_does_not_kill_the_server() {
        let broker = MockServer::start().await;
        serve_tool(&broker, action()).await;
        let mut tools =
            project_catalog(&catalog(action()), &McpView::Aggregate, OutputSchemas::On).unwrap();
        tools.sort_by(|a, b| a.name.cmp(&b.name));
        Mock::given(method("GET"))
            .and(path("/v1/spec/catalog"))
            .and(query_param("op", "list"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "format":"stdio-v1", "service":null, "result":{"op":"list","tools":tools}
            })))
            .expect(1)
            .mount(&broker)
            .await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_string("upstream-password-secret"))
            .mount(&broker)
            .await;
        let error = call_tool(
            &settings(&broker),
            &McpView::Aggregate,
            OutputSchemas::On,
            &tool_name("jira-team", "issue.view"),
            json!({"inputs":{}}).as_object().unwrap().clone(),
            true,
        )
        .await
        .unwrap_err();
        assert_eq!(error.to_string(), "broker response is not valid JSON");
        assert_eq!(
            stdio::list(
                &settings(&broker),
                &McpView::Aggregate,
                OutputSchemas::On,
                None
            )
            .await
            .unwrap()
            .tools
            .len(),
            7
        );
    }

    #[tokio::test]
    async fn downloads_verify_hash_and_preserve_destination_on_failure() {
        use base64::Engine;
        let server = MockServer::start().await;
        let mut action = action();
        action.io = ActionIo::RawDownload {
            metadata_header: agent_access_provider::RESULT_METADATA_HEADER.into(),
            metadata_encoding: agent_access_provider::HeaderEncoding::Base64Json,
        };
        serve_tool(&server, action).await;
        let metadata = allow(json!({"size":3,"sha256":"0".repeat(64)}));
        Mock::given(method("POST"))
            .and(header("Accept", "application/octet-stream"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(
                        agent_access_provider::RESULT_METADATA_HEADER,
                        base64::engine::general_purpose::STANDARD
                            .encode(serde_json::to_vec(&metadata).unwrap()),
                    )
                    .set_body_bytes(b"abc".to_vec()),
            )
            .mount(&server)
            .await;
        let temp = tempfile::tempdir().unwrap();
        let destination = temp.path().join("result");
        std::fs::write(&destination, "original").unwrap();
        let result = call_tool(
            &settings(&server),
            &McpView::Aggregate,
            OutputSchemas::On,
            &tool_name("jira-team", "issue.view"),
            json!({"inputs":{},"outputPath":destination})
                .as_object()
                .unwrap()
                .clone(),
            true,
        )
        .await;
        assert!(result.is_err());
        assert_eq!(std::fs::read_to_string(destination).unwrap(), "original");
    }

    #[tokio::test]
    async fn downloads_write_verified_bytes_and_return_structured_metadata() {
        use base64::Engine;
        let server = MockServer::start().await;
        let mut action = action();
        action.io = ActionIo::RawDownload {
            metadata_header: agent_access_provider::RESULT_METADATA_HEADER.into(),
            metadata_encoding: agent_access_provider::HeaderEncoding::Base64Json,
        };
        serve_tool(&server, action).await;
        let metadata = allow(
            json!({"size":null,"sha256":crate::finalize_sha256(Sha256::new().chain_update(b"abc"))}),
        );
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(
                        agent_access_provider::RESULT_METADATA_HEADER,
                        base64::engine::general_purpose::STANDARD
                            .encode(serde_json::to_vec(&metadata).unwrap()),
                    )
                    .set_body_bytes(b"abc".to_vec()),
            )
            .mount(&server)
            .await;
        let temp = tempfile::tempdir().unwrap();
        let destination = temp.path().join("result");
        let result = call_tool(
            &settings(&server),
            &McpView::Aggregate,
            OutputSchemas::On,
            &tool_name("jira-team", "issue.view"),
            json!({"inputs":{},"outputPath":destination})
                .as_object()
                .unwrap()
                .clone(),
            true,
        )
        .await
        .unwrap();
        let result = serde_json::to_value(result).unwrap();
        assert_eq!(result["isError"], false);
        let mut receipt = result["structuredContent"].clone();
        let output = receipt.as_object_mut().unwrap().remove("output").unwrap();
        assert_eq!(
            receipt.as_object_mut().unwrap().remove("operationStatus"),
            Some(json!("succeeded"))
        );
        assert_eq!(receipt, metadata);
        assert_eq!(output["status"], "succeeded");
        assert_eq!(output["path"], destination.to_str().unwrap());
        assert_eq!(output["size"], 3);
        assert_eq!(output["sha256"], metadata["result"]["sha256"]);
        assert_eq!(std::fs::read(destination).unwrap(), b"abc");
    }

    #[tokio::test]
    async fn failed_mutating_download_keeps_the_receipt_for_the_mcp_error_result() {
        use base64::Engine;
        let server = MockServer::start().await;
        let mut action = action();
        action.read_only = false;
        action.io = agent_access_provider::raw_download_io();
        action.sensitive_output_pointers = vec!["/result/safeLocators".into()];
        serve_tool(&server, action).await;
        let metadata = allow(json!({
            "size":3, "sha256":"0".repeat(64),
            "mutationStatus":"applied_unverified", "retrySafe":false,
            "safeLocators":{"secret":"private-locator"}
        }));
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(
                        agent_access_provider::RESULT_METADATA_HEADER,
                        base64::engine::general_purpose::STANDARD
                            .encode(serde_json::to_vec(&metadata).unwrap()),
                    )
                    .set_body_bytes(b"abc".to_vec()),
            )
            .expect(1)
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();
        let destination = dir.path().join("result");
        std::fs::write(&destination, b"original").unwrap();
        let error = call_tool(
            &settings(&server),
            &McpView::Aggregate,
            OutputSchemas::On,
            &tool_name("jira-team", "issue.view"),
            json!({"inputs":{}, "outputPath":destination})
                .as_object()
                .unwrap()
                .clone(),
            true,
        )
        .await
        .unwrap_err();
        let failure = error
            .downcast_ref::<crate::output::LocalOutputFailure>()
            .unwrap();
        let result = envelope_result(200, failure.details.clone(), true, true);
        assert_eq!(result.is_error, Some(true));
        let structured = result.structured_content.as_ref().unwrap();
        assert_eq!(structured["operationStatus"], "applied_unverified");
        assert_eq!(structured["retrySafe"], false);
        assert!(
            !serde_json::to_string(&result)
                .unwrap()
                .contains("private-locator")
        );
        assert_eq!(std::fs::read(&destination).unwrap(), b"original");
        server.verify().await;
    }

    #[test]
    fn cloudbees_ci_artifact_download_is_a_local_file_mcp_tool() {
        let mut action = action();
        action.action = "build.artifact.download".into();
        action.input_schema = json!({
            "type":"object",
            "required":["controller","job","buildNumber","artifactPath"],
            "properties":{
                "controller":{"type":"string"},
                "job":{"type":"string"},
                "buildNumber":{"type":"integer"},
                "artifactPath":{"type":"string"}
            },
            "additionalProperties":false
        });
        action.io = agent_access_provider::raw_download_io();
        assert!(matches!(action.io, ActionIo::RawDownload { .. }));

        let mut catalog = catalog(action.clone());
        catalog.services[0].service = "cloudbees_ci".into();
        let tools = project_catalog(&catalog, &McpView::Aggregate, OutputSchemas::On).unwrap();
        assert!(
            tools
                .iter()
                .any(|tool| tool.name == tool_name("cloudbees_ci", &action.action))
        );
        let schema = input_schema(&action);
        let validator = jsonschema::validator_for(&schema).unwrap();
        assert!(validator.is_valid(&json!({
            "inputs": {"controller":"team-ci","job":"payments/build-api","buildNumber":42,"artifactPath":"reports/tests.xml"},
            "outputPath":"/tmp/tests.xml"
        })));
        assert!(!validator.is_valid(&json!({
            "inputs": {"controller":"team-ci","job":"payments/build-api","buildNumber":42,"artifactPath":"reports/tests.xml"}
        })));
        assert!(!agent_access_core::mcp::action_eligible(
            &action,
            agent_access_core::mcp::ProjectionMode::Http
        ));
    }

    #[tokio::test]
    async fn multipart_uses_catalog_plan_and_injects_file_metadata() {
        let server = MockServer::start().await;
        let mut action = action();
        action.read_only = false;
        action.io = ActionIo::MultipartUpload {
            plan: agent_access_provider::MultipartUploadSpec::new(
                "attachment",
                "/attachments",
                "upload",
            )
            .with_file_count(1, Some(1))
            .with_metadata_fields(vec![
                "field".into(),
                "size".into(),
                "sha256".into(),
                "filename".into(),
            ]),
        };
        serve_tool(&server, action).await;
        Mock::given(method("POST"))
            .and(path("/v1/invoke/jira-team/issue.view"))
            .respond_with(ResponseTemplate::new(200).set_body_json(allow(json!({"uploaded":true}))))
            .expect(1)
            .mount(&server)
            .await;
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("report.txt");
        std::fs::write(&file, "file contents").unwrap();
        let destination = temp.path().join("upload-response.json");
        let result = call_tool(&settings(&server), &McpView::Aggregate,
            OutputSchemas::On,
            &tool_name("jira-team", "issue.view"),
            json!({"inputs":{"issue":"ABC-1"},"files":[{"role":"attachment","path":file}],"outputPath":destination})
                .as_object()
                .unwrap()
                .clone(),
         true)
        .await
        .unwrap();
        let result = serde_json::to_value(result).unwrap();
        assert_eq!(result["isError"], false);
        assert_eq!(result["structuredContent"]["operationStatus"], "succeeded");
        assert!(result["structuredContent"].get("result").is_none());
        assert_eq!(
            serde_json::from_slice::<Value>(&std::fs::read(destination).unwrap()).unwrap()["result"]
                ["uploaded"],
            true
        );
        let requests = server.received_requests().await.unwrap();
        let request = requests
            .iter()
            .find(|request| request.method.as_str() == "POST")
            .unwrap();
        let body = String::from_utf8_lossy(&request.body);
        assert!(body.contains("name=\"request\""));
        assert!(body.contains("name=\"upload0\""));
        assert!(body.contains("file contents"));
        assert!(body.contains("\"attachments\":[{\"field\":\"upload0\""));
        assert!(body.contains(&crate::finalize_sha256(
            Sha256::new().chain_update(b"file contents")
        )));
    }

    #[test]
    fn upload_metadata_is_from_stable_snapshot_and_sensitive_requirements_are_optional() {
        let plan = agent_access_provider::MultipartUploadSpec::new("attachment", "/files", "file")
            .with_file_count(1, Some(1))
            .with_metadata_fields(vec!["field".into(), "size".into(), "sha256".into()]);
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("file.txt");
        std::fs::write(&path, "first").unwrap();
        let files = vec![crate::SendFileDescriptor {
            role: "attachment".into(),
            path: path.clone(),
            filename: None,
            content_type: None,
        }];
        let mut inputs = json!({});
        let prepared = prepare_upload(&files, &plan, &mut inputs).unwrap();
        std::fs::write(&path, "changed").unwrap();
        assert_eq!(
            std::fs::read(prepared[0].snapshot.path()).unwrap(),
            b"first"
        );
        assert_eq!(inputs["files"][0]["size"], 5);
        assert_eq!(
            inputs["files"][0]["sha256"],
            crate::finalize_sha256(Sha256::new().chain_update(b"first"))
        );
        let mut action = action();
        action.io = ActionIo::MultipartUpload { plan };
        action.input_schema = json!({"type":"object","required":["files","token","issue"],"properties":{"files":{"type":"array"},"token":{"type":"string"},"issue":{"type":"string"}}});
        action.sensitive_input_pointers = vec!["/inputs/token".into()];
        let schema = input_schema(&action);
        assert_eq!(schema["properties"]["inputs"]["required"], json!(["issue"]));
        assert!(
            schema["properties"]["files"]["items"]["properties"]
                .get("contentType")
                .is_none()
        );
    }
    #[tokio::test]
    async fn inline_content_accepts_new_native_representation_and_omission_after_discovery() {
        use agent_access_provider::presentation::{BodyField, OutputContentFormat};
        for result in [
            json!({"description":{"format":"adf","value":{"type":"doc","version":1,"content":[]}}}),
            json!({"title":"body disabled"}),
        ] {
            let server = MockServer::start().await;
            let mut selected = action();
            selected.output_content_formats =
                vec![OutputContentFormat::Markdown, OutputContentFormat::Text];
            selected.native_output_content_format = Some(OutputContentFormat::Markdown);
            selected.default_output_content_format = Some(OutputContentFormat::Markdown);
            selected.body_fields = vec![BodyField::new("/result", "description").optional()];
            serve_tool(&server, selected).await;
            Mock::given(method("POST"))
                .and(body_json(
                    json!({"inputs":{"issue":"ABC-1"},"preferredOutputContentFormat":"adf"}),
                ))
                .respond_with(ResponseTemplate::new(200).set_body_json(allow(result.clone())))
                .expect(1)
                .mount(&server)
                .await;
            let mut settings = settings(&server);
            settings.preferred_output_content_format = Some(OutputContentFormat::Adf);
            let response = call_tool(
                &settings,
                &McpView::Aggregate,
                OutputSchemas::On,
                &tool_name("jira-team", "issue.view"),
                json!({"inputs":{"issue":"ABC-1"}})
                    .as_object()
                    .unwrap()
                    .clone(),
                true,
            )
            .await
            .unwrap();
            let response = serde_json::to_value(response).unwrap();
            assert_eq!(response["isError"], false);
            assert_eq!(response["structuredContent"]["result"], result);
            server.verify().await;
        }
    }
}

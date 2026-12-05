//! Bounded JSON tail reads of a repository job's trace.
use super::*;

const ACTION: &str = "job.trace.read";
const MIN_BYTES: usize = 1_024;
const MAX_BYTES: usize = 65_536;
const DEFAULT_BYTES: usize = 16_384;
const DEFAULT_SCAN_BYTES: u64 = 16 * 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(20);

pub(crate) static SCAN_EXCEEDED: ProviderReasonDefinition = ProviderReasonDefinition::deny(
    "gitlab_job_trace_scan_exceeded",
    ProviderFailureStatus::ContentTooLarge,
);

pub(crate) fn read_action() -> ActionDescriptor {
    let mut schema = job_object_schema("jobId");
    schema["properties"]["maxBytes"] = json!({
        "type": "integer",
        "minimum": MIN_BYTES,
        "maximum": MAX_BYTES,
        "default": DEFAULT_BYTES,
        "description": "Maximum UTF-8 bytes returned from the end of the trace."
    });
    gitlab_read_action(
        ACTION,
        "Read bounded text from the end of one GitLab CI job trace",
        schema,
    )
    .audit_input("project", "Project")
    .audit_input("jobId", "Job ID")
    .sensitive_output("/result/text")
}

pub(crate) fn parse_inputs(inputs: &Value) -> Result<(ProjectLocator, u64, usize), ProviderError> {
    const MESSAGE: &str = "gitlab job.trace.read inputs are invalid";
    let object = input_object(inputs, MESSAGE)?;
    reject_unknown_keys(object, &["project", "jobId", "maxBytes"], MESSAGE)?;
    let project = parse_required_project_locator(inputs)?;
    let job_id = required_object_u64(object, "jobId")?;
    let max_bytes = match object.get("maxBytes") {
        None => DEFAULT_BYTES,
        Some(value) => value
            .as_u64()
            .and_then(|bytes| usize::try_from(bytes).ok())
            .filter(|bytes| (MIN_BYTES..=MAX_BYTES).contains(bytes))
            .ok_or_else(|| {
                ProviderError::deny(
                    ReasonCode::InputInvalid,
                    "maxBytes must be an integer from 1024 through 65536",
                )
            })?,
    };
    Ok((project, job_id, max_bytes))
}

pub(crate) fn scan_exceeded(scanned_bytes: u64, max_scan_bytes: u64) -> ProviderError {
    ProviderError::domain(
        &SCAN_EXCEEDED,
        "GitLab job trace exceeded the scan cap before its end. An operator can raise the scan cap or authorize a raw trace download. maxBytes only limits the returned text.",
    )
    .with_result(json!({
        "scannedBytes": scanned_bytes,
        "maxLogScanBytes": max_scan_bytes,
        "reachedEnd": false,
    }))
}

impl GitlabProvider {
    pub(super) async fn invoke_job_trace_read(
        &self,
        invocation: ProviderInvocation,
    ) -> Result<ProviderResult, ProviderError> {
        let timeout = TIMEOUT.min(Duration::from_millis(self.limits.request_timeout_ms));
        let deadline = tokio::time::Instant::now() + timeout;
        let (_, job_id, max_bytes) = parse_inputs(invocation.inputs())?;
        let max_scan_bytes = self
            .config
            .content
            .max_log_scan_bytes
            .unwrap_or(DEFAULT_SCAN_BYTES)
            .min(self.limits.max_upstream_response_bytes);
        let request = GitlabJobTraceReadRequest {
            job_id,
            max_bytes,
            max_scan_bytes,
            deadline,
        };
        self.read_job_trace(invocation, request).await
    }

    async fn read_job_trace(
        &self,
        invocation: ProviderInvocation,
        request: GitlabJobTraceReadRequest,
    ) -> Result<ProviderResult, ProviderError> {
        // The backend enforces the same deadline for the GET and body. Bound
        // the preceding lookups here so a timeout after headers reaches the
        // audit record with its observed status and elapsed time.
        let (project, job, lookup) = tokio::time::timeout_at(request.deadline, async {
            let project = self
                .lookup_project_for_invoke(invocation.admitted())
                .await?;
            let lookup = self.lookup_credential(&invocation)?;
            let job = self
                .backend
                .job(project.id, request.job_id, &lookup)
                .await
                .map_err(gitlab_lookup_backend_error)?
                .value;
            Ok::<_, ProviderError>((project, job, lookup))
        })
        .await
        .map_err(|_| gitlab_backend_error(GitlabBackendError::Timeout))??;
        ensure_job_in_project(&project, &job)?;
        if job.id != request.job_id {
            return Err(ProviderError::deny(
                ReasonCode::ScopeUnresolved,
                "GitLab job was not found or not permitted",
            ));
        }
        let object_ids = json!({ "job": gitlab_job_object_id(&project, job.id) });
        let mut audit = json!({
            "gitlab": {
                "operation": ACTION,
                "project": project.path_with_namespace,
                "namespace": project.path_with_namespace.split('/').next().unwrap_or(""),
                "projectId": project.id,
                "jobId": job.id,
                "pipelineId": job.pipeline_id,
                "maxBytes": request.max_bytes,
                "maxLogScanBytes": request.max_scan_bytes,
                "credentialMode": invocation.credential_mode(),
                "egressProxy": self.backend.egress_proxy_audit(&lookup),
            }
        });
        if job
            .trace_size
            .is_some_and(|size| size > request.max_scan_bytes)
        {
            audit["gitlab"]["scannedBytes"] = json!(0);
            return Err(scan_exceeded(0, request.max_scan_bytes)
                .with_audit(audit)
                .with_object_ids(object_ids));
        }
        let credential = &self.execution_credential(&invocation)?;
        audit["gitlab"]["egressProxy"] = self.backend.egress_proxy_audit(credential);
        let response = self
            .backend
            .job_trace_read(project.id, request, credential)
            .await;
        let response = match response {
            Ok(response) => response,
            Err(failure) => {
                if let GitlabBackendError::JobTraceScanExceeded { scanned_bytes, .. } =
                    failure.error.as_ref()
                {
                    audit["gitlab"]["scannedBytes"] = json!(scanned_bytes);
                }
                let mut error = gitlab_backend_error(*failure.error);
                if let Some((status, duration_ms)) = failure.upstream {
                    error = error.with_upstream(Some(status), Some(duration_ms));
                }
                return Err(error.with_audit(audit).with_object_ids(object_ids));
            }
        };
        let trace = response.value;
        audit["gitlab"]["scannedBytes"] = json!(trace.scanned_bytes);
        audit["gitlab"]["outputBytes"] = json!(trace.text.len());
        // Only the job status label belongs in this bounded result.
        let job_status = job.status.filter(|status| {
            !status.is_empty()
                && status.len() <= 64
                && status
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
        });
        Ok(ProviderResult::new(json!({
            "project": project.path_with_namespace,
            "projectId": project.id,
            "jobId": job.id,
            "pipelineId": job.pipeline_id,
            "jobStatus": job_status,
            "text": trace.text,
            "sourceStart": trace.source_start,
            "sourceEnd": trace.source_end,
            "scannedBytes": trace.scanned_bytes,
            "leadingTextOmitted": trace.source_start > 0,
            "pendingUtf8Bytes": trace.pending_utf8_bytes,
            "reachedEnd": true,
        }))
        .with_audit(audit)
        .with_upstream(Some(response.status), Some(response.duration_ms))
        .with_object_ids(object_ids))
    }
}

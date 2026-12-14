//! Worklog mutation transport. Read the accepted body within the original
//! request deadline and preserve the observed status on timeout.
use super::*;

pub(super) async fn change(
    backend: &HttpJiraBackend,
    issue_id: &str,
    change: JiraWorklogChange<'_>,
    estimate: &str,
    credential: &AtlassianCredential,
    deadline: tokio::time::Instant,
) -> Result<JiraBackendResponse<Value>, JiraBackendError> {
    let (method, operation, id, body, expected) = match change {
        JiraWorklogChange::Add(body) => (Method::POST, "worklog.add", None, Some(body), 201),
        JiraWorklogChange::Update(id, body) => {
            (Method::PUT, "worklog.update", Some(id), Some(body), 200)
        }
        JiraWorklogChange::Delete(id) => (Method::DELETE, "worklog.delete", Some(id), None, 204),
    };
    let mut url = crate::backend::worklog_url(backend.api_base(credential)?, issue_id, id)?;
    url.query_pairs_mut()
        .append_pair("adjustEstimate", estimate);
    let client = &backend.client_for(credential)?.single_attempt_client;
    let mut request = client
        .request(method, url)
        .header("Accept", "application/json");
    if let Some(body) = body {
        request = request.json(body);
    }
    let started = Instant::now();
    let response = send_jira_request_until(
        client,
        credential,
        request,
        UpstreamCall::new(operation),
        Some(deadline),
    )
    .await?;
    let status = response.status().as_u16();
    let value = verify_response(
        response,
        expected,
        backend.limits.max_upstream_response_bytes,
        deadline,
    )
    .await?;
    Ok(JiraBackendResponse {
        value,
        status,
        duration_ms: elapsed_ms(started),
    })
}

async fn verify_response(
    mut response: reqwest::Response,
    expected: u16,
    cap: u64,
    deadline: tokio::time::Instant,
) -> Result<Value, JiraBackendError> {
    let status = response.status().as_u16();
    let trace = take_upstream_trace(&mut response);
    let value = read_acknowledgement(response, expected, cap, deadline)
        .await
        .map_err(accepted_if_success(status));
    if let Some(trace) = trace {
        trace.complete(
            value
                .as_ref()
                .err()
                .map(|error| jira_backend_reason_code(error).into()),
        );
    }
    value
}

async fn read_acknowledgement(
    response: reqwest::Response,
    expected: u16,
    cap: u64,
    deadline: tokio::time::Instant,
) -> Result<Value, JiraBackendError> {
    // A definitive rejection, including a throttle, needs no body or timer.
    if let status @ (400 | 422) = response.status().as_u16() {
        return Err(JiraBackendError::Validation {
            status,
            message: "invalid worklog change".into(),
            body_malformed: false,
        });
    }
    validate_jira_body_response(&response, cap)?;
    let invalid = || JiraBackendError::Protocol("Invalid Jira worklog acknowledgement".into());
    if response.status().as_u16() != expected
        || (expected == 204
            && response
                .headers()
                .get(reqwest::header::CONTENT_LENGTH)
                .is_some_and(|v| v.to_str().ok().and_then(|s| s.parse::<u64>().ok()) != Some(0)))
    {
        return Err(invalid());
    }
    let bytes = before_deadline(
        Some(deadline),
        jira_response_bytes_untraced(response, cap, None),
    )
    .await
    .ok_or(JiraBackendError::Timeout)??;
    if expected == 204 {
        return if bytes.is_empty() {
            Ok(Value::Null)
        } else {
            Err(invalid())
        };
    }
    serde_json::from_slice(&bytes).map_err(|_| invalid())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::Instant as Deadline;

    // A synthetic HTTP response allows malformed 204 headers and partial
    // bodies that a conforming mock server would suppress or normalize.
    async fn response(status: &str) -> (reqwest::Response, tokio::net::TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0; 4096];
            assert!(stream.read(&mut buf).await.unwrap() > 0);
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 {status}\r\nContent-Length: 32\r\nConnection: close\r\n\r\nx"
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            stream
        };
        let (response, stream) = tokio::join!(
            reqwest::Client::new().post(format!("http://{addr}")).send(),
            server
        );
        (response.unwrap(), stream)
    }

    #[tokio::test]
    async fn malformed_204_is_unverified_even_if_http_suppresses_the_body() {
        let (reply, _stream) = response("204 No Content").await;
        let result =
            verify_response(reply, 204, 128, Deadline::now() + Duration::from_secs(2)).await;
        assert!(matches!(
            result,
            Err(JiraBackendError::AcceptedUnreadable(_))
        ));
    }

    #[tokio::test]
    async fn successful_headers_before_a_stalled_body_keep_accepted_evidence() {
        let (reply, _stream) = response("201 Created").await;
        tokio::time::pause();
        let deadline = Deadline::now() + Duration::from_secs(1);
        let pending = verify_response(reply, 201, 128, deadline);
        tokio::pin!(pending);
        assert!(futures_util::poll!(&mut pending).is_pending());
        tokio::time::advance(Duration::from_secs(1)).await;
        let error = JiraWrite::new(json!({"issueId":"10042"})).failed(pending.await.unwrap_err());
        assert_eq!(error.reason_code(), ReasonCode::UpstreamTimeout);
        assert_eq!(
            error.result.unwrap()["mutationStatus"],
            "applied_unverified"
        );
    }
}

//! Consume the documented full trace response with bounded memory and work.
use super::*;
use reqwest::Version;
use reqwest::header::{
    ACCEPT, ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, TRANSFER_ENCODING,
};
use std::collections::VecDeque;

#[cfg(test)]
mod tests;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GitlabJobTraceReadRequest {
    pub job_id: u64,
    pub max_bytes: usize,
    pub max_scan_bytes: u64,
    pub deadline: tokio::time::Instant,
}

/// The text may contain secrets. Omit it from Debug output.
pub struct GitlabJobTraceTail {
    pub text: String,
    pub source_start: u64,
    pub source_end: u64,
    pub scanned_bytes: u64,
    pub pending_utf8_bytes: u8,
}

/// A trace read failure with optional facts from an observed response.
#[derive(Debug, PartialEq, Eq)]
pub struct GitlabJobTraceReadError {
    pub(crate) error: Box<GitlabBackendError>,
    pub(crate) upstream: Option<(u16, u64)>,
}

impl From<GitlabBackendError> for GitlabJobTraceReadError {
    fn from(error: GitlabBackendError) -> Self {
        Self {
            error: Box::new(error),
            upstream: None,
        }
    }
}

impl HttpGitlabBackend {
    pub(super) async fn read_job_trace(
        &self,
        project_id: u64,
        request: GitlabJobTraceReadRequest,
        credential: &GitlabCredential,
    ) -> Result<GitlabBackendResponse<GitlabJobTraceTail>, GitlabJobTraceReadError> {
        let started = Instant::now();
        let job_id = request.job_id;
        let url = self.endpoint(&format!("projects/{project_id}/jobs/{job_id}/trace"))?;
        let response = tokio::time::timeout_at(
            request.deadline,
            send_gitlab_unmapped(
                &self.client,
                credential,
                self.client
                    .request(Method::GET, url)
                    .header(ACCEPT, "text/plain")
                    .header(ACCEPT_ENCODING, "identity"),
                "job.trace.read",
            ),
        )
        .await
        .map_err(|_| GitlabBackendError::Timeout)??;
        let status = response.status().as_u16();
        let trace = async {
            let response = map_gitlab_status(response, None, request.max_scan_bytes).await?;
            scan_trace(
                response,
                request,
                Duration::from_millis(self.limits.streaming_idle_timeout_ms),
            )
            .await
        }
        .await
        .map_err(|error| GitlabJobTraceReadError {
            error: Box::new(error),
            upstream: Some((status, elapsed_ms(started))),
        })?;
        Ok(GitlabBackendResponse {
            value: trace,
            status,
            duration_ms: elapsed_ms(started),
        })
    }
}

fn validate_headers(response: &reqwest::Response) -> Result<(), GitlabBackendError> {
    if response.status() != reqwest::StatusCode::OK
        || response.headers().contains_key(CONTENT_RANGE)
    {
        return Err(GitlabBackendError::Protocol(
            "GitLab job trace response was not a full 200 response".to_string(),
        ));
    }
    let headers = response.headers();
    if MediaTypeDeclaration::from_headers(headers) != MediaTypeDeclaration::parse("text/plain") {
        return Err(GitlabBackendError::Protocol(
            "GitLab job trace response did not declare text/plain".to_string(),
        ));
    }
    let mut encodings = headers.get_all(CONTENT_ENCODING).iter();
    if encodings
        .next()
        .is_some_and(|value| !value.as_bytes().eq_ignore_ascii_case(b"identity"))
        || encodings.next().is_some()
    {
        return Err(GitlabBackendError::Protocol(
            "GitLab job trace response was content-encoded".to_string(),
        ));
    }
    if matches!(
        response.version(),
        Version::HTTP_09 | Version::HTTP_10 | Version::HTTP_11
    ) {
        // A clean socket close cannot prove a complete HTTP/1.x trace. A
        // transfer coding takes precedence over any declared length.
        let has_framing = match headers.get_all(TRANSFER_ENCODING).iter().next_back() {
            Some(value) => value
                .to_str()
                .ok()
                .and_then(|value| value.rsplit(',').next())
                .is_some_and(|coding| coding.trim().eq_ignore_ascii_case("chunked")),
            None => headers.contains_key(CONTENT_LENGTH) && response.content_length().is_some(),
        };
        if !has_framing {
            return Err(GitlabBackendError::Protocol(
                "GitLab job trace response did not declare complete body framing".to_string(),
            ));
        }
    }
    Ok(())
}

async fn scan_trace(
    mut response: reqwest::Response,
    request: GitlabJobTraceReadRequest,
    idle_timeout: Duration,
) -> Result<GitlabJobTraceTail, GitlabBackendError> {
    validate_headers(&response)?;
    let max_scan_bytes = request.max_scan_bytes;
    let expected = response.content_length();
    let scan_exceeded = |scanned_bytes| GitlabBackendError::JobTraceScanExceeded {
        scanned_bytes,
        max_scan_bytes,
    };
    let length_mismatch = || {
        GitlabBackendError::Protocol(
            "GitLab job trace response length did not match framing".into(),
        )
    };
    if expected.is_some_and(|size| size > max_scan_bytes) {
        return Err(scan_exceeded(0));
    }

    let mut tail = TextTail::new(request.max_bytes);
    let mut scanned_bytes = 0;
    loop {
        let next = tokio::time::timeout_at(
            request
                .deadline
                .min(tokio::time::Instant::now() + idle_timeout),
            response.chunk(),
        )
        .await
        .map_err(|_| GitlabBackendError::Timeout)?
        .map_err(|error| {
            if error.is_timeout() {
                GitlabBackendError::Timeout
            } else {
                GitlabBackendError::Transport("GitLab job trace body could not be read".into())
            }
        })?;
        let Some(chunk) = next else {
            if expected.is_some_and(|size| size != scanned_bytes) {
                return Err(length_mismatch());
            }
            break;
        };
        let remaining = max_scan_bytes - scanned_bytes;
        let chunk_bytes = chunk.len() as u64;
        if expected.is_some_and(|size| chunk_bytes > size - scanned_bytes) {
            return Err(length_mismatch());
        }
        let admitted = chunk_bytes.min(remaining);
        for part in chunk[..admitted as usize].chunks(16 * 1024) {
            tail.consume(part);
            tokio::task::yield_now().await;
            if tokio::time::Instant::now() >= request.deadline {
                return Err(GitlabBackendError::Timeout);
            }
        }
        scanned_bytes += admitted;
        // Let the HTTP decoder confirm framed EOF when the expected length
        // is consumed, including an end-of-stream frame on HTTP/2.
        if scanned_bytes == max_scan_bytes
            && (expected != Some(scanned_bytes) || admitted != chunk_bytes)
        {
            return Err(scan_exceeded(scanned_bytes));
        }
    }
    Ok(tail.finish(scanned_bytes))
}

struct Unit {
    character: char,
    source_bytes: u8,
}

struct TextTail {
    max_bytes: usize,
    text_bytes: usize,
    units: VecDeque<Unit>,
    source_start: u64,
    source_end: u64,
    pending: [u8; 4],
    pending_len: usize,
}

impl TextTail {
    fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            text_bytes: 0,
            units: VecDeque::new(),
            source_start: 0,
            source_end: 0,
            pending: [0; 4],
            pending_len: 0,
        }
    }

    fn consume(&mut self, mut bytes: &[u8]) {
        // If the previous block left an incomplete sequence, try just enough
        // new bytes to resolve it before processing the rest of this block.
        while self.pending_len != 0 && !bytes.is_empty() {
            let mut pending = self.pending;
            pending[self.pending_len] = bytes[0];
            self.decode(&pending[..self.pending_len + 1]);
            bytes = &bytes[1..];
        }
        if !bytes.is_empty() {
            self.decode(bytes);
        }
    }

    fn decode(&mut self, mut bytes: &[u8]) {
        self.pending_len = 0;
        while !bytes.is_empty() {
            let invalid = match std::str::from_utf8(bytes) {
                Ok(text) => {
                    self.append(text);
                    return;
                }
                Err(invalid) => invalid,
            };
            let (prefix, rest) = bytes.split_at(invalid.valid_up_to());
            self.append(std::str::from_utf8(prefix).expect("valid up to the UTF-8 error"));
            if let Some(len) = invalid.error_len() {
                self.push(char::REPLACEMENT_CHARACTER, len as u8);
                bytes = &rest[len..];
            } else {
                self.pending[..rest.len()].copy_from_slice(rest);
                self.pending_len = rest.len();
                return;
            }
        }
    }

    fn append(&mut self, text: &str) {
        for character in text.chars() {
            self.push(character, character.len_utf8() as u8);
        }
    }

    fn push(&mut self, character: char, source_bytes: u8) {
        self.source_end += u64::from(source_bytes);
        self.text_bytes += character.len_utf8();
        self.units.push_back(Unit {
            character,
            source_bytes,
        });
        while self.text_bytes > self.max_bytes {
            let first = self
                .units
                .pop_front()
                .expect("text exceeds the tail capacity");
            self.source_start += u64::from(first.source_bytes);
            self.text_bytes -= first.character.len_utf8();
        }
    }

    fn finish(self, scanned_bytes: u64) -> GitlabJobTraceTail {
        let mut text = String::with_capacity(self.text_bytes);
        text.extend(self.units.into_iter().map(|unit| unit.character));
        GitlabJobTraceTail {
            text,
            source_start: self.source_start,
            source_end: self.source_end,
            scanned_bytes,
            pending_utf8_bytes: self.pending_len as u8,
        }
    }
}

//! `http://` and `https://` remote CAS transport built on `ureq`.

use std::{
    io::Read,
    sync::{Arc, mpsc},
    time::Duration,
};

use serde::{Deserialize, Serialize};
use xqua_cas::{
    BlobKey, TreeHash, canonical_json,
    hash::{DOMAIN_BLOB, DOMAIN_TREE, hash_bytes, hex_encode, is_hex64},
    validate_tree_manifest,
};
use xqua_os::{Error, Result};

use crate::{
    ClientConfig, ObjectRef, RemoteCapabilities, RemoteCas, RemoteUrl, SharedKind,
    exec::{ExecRequest, ExecResponse, MAX_EXEC_REQUEST_BYTES, MAX_EXEC_RESPONSE_BYTES},
    frame::{
        MAX_BATCH_KEYS, MAX_RECORD_BYTES, MAX_SHARED_CANDIDATES, MAX_SHARED_ENVELOPE_BYTES,
        MAX_TREE_BYTES, SharedUnitEnvelope, validate_record_payload, verify_shared_envelope,
    },
};

const MAX_JSON_META_BYTES: u64 = 65_536;
const MAX_ERROR_BODY_BYTES: u64 = 16_384;

pub(crate) type HttpResponse = (u16, Vec<(String, String)>, Vec<u8>);

/// HTTP/1.1 remote CAS transport using `ureq` with zero redirects and per-request watchdog.
pub struct HttpTransport {
    base_url: String,
    sanitized: String,
    transport_name: &'static str,
    config: ClientConfig,
    agent: Arc<ureq::Agent>,
}

#[derive(Deserialize)]
struct HealthBody {
    protocol: String,
    #[serde(default)]
    capabilities: Vec<String>,
    #[serde(default)]
    server_version: Option<String>,
    #[serde(default)]
    exec_timeout_secs: Option<u64>,
    #[serde(default)]
    auth: Option<HealthAuth>,
}

#[derive(Deserialize)]
struct HealthAuth {
    #[serde(default)]
    read_only: Option<bool>,
}

#[derive(Serialize)]
struct FindMissingReq<'a> {
    v: u32,
    objects: &'a [ObjectRef],
}

#[derive(Deserialize)]
struct FindMissingResp {
    missing: Vec<ObjectRef>,
}

#[derive(Deserialize)]
struct ListSharedResp {
    keys: Vec<String>,
}

#[derive(Deserialize)]
struct ErrorResp {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

impl HttpTransport {
    /// Construct a lazy HTTP/HTTPS transport (zero network I/O on construction).
    pub fn new(
        tls: bool,
        host: String,
        port: Option<u16>,
        prefix: String,
        config: ClientConfig,
    ) -> Result<Self> {
        let url = RemoteUrl::Http {
            tls,
            host,
            port,
            prefix,
        };
        let sanitized = url.sanitized();
        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .timeout_connect(config.connect_timeout)
            .timeout_read(config.read_timeout)
            .timeout_write(config.read_timeout)
            .build();
        Ok(Self {
            base_url: sanitized.clone(),
            sanitized,
            transport_name: if tls { "https" } else { "http" },
            config,
            agent: Arc::new(agent),
        })
    }

    fn endpoint(&self, suffix: &str) -> String {
        format!(
            "{}/{}",
            self.base_url.trim_end_matches('/'),
            suffix.trim_start_matches('/')
        )
    }

    fn auth_headers(&self, extra: &[(&str, &str)]) -> Vec<(String, String)> {
        let mut headers = Vec::with_capacity(extra.len() + 2);
        headers.push(("Connection".to_string(), "close".to_string()));
        if let Some(token) = &self.config.token {
            headers.push((
                "Authorization".to_string(),
                format!("Bearer {}", token.expose()),
            ));
        }
        for (k, v) in extra {
            headers.push(((*k).to_string(), (*v).to_string()));
        }
        headers
    }

    /// Probe `/v1/health` and return capabilities plus optional server `exec_timeout_secs`.
    pub fn exec_health(&self) -> Result<(RemoteCapabilities, Option<u64>)> {
        let url = self.endpoint("/v1/health");
        let headers = vec![("Connection".to_string(), "close".to_string())];
        let (status, _, body) =
            self.request_with_retries("GET", &url, &headers, None, MAX_JSON_META_BYTES)?;
        if status != 200 {
            return Err(map_http_error(status, &body));
        }
        let parsed: HealthBody = serde_json::from_slice(&body).map_err(|e| {
            Error::operational("remote.protocol", format!("invalid /v1/health JSON: {e}"))
        })?;
        Ok((
            RemoteCapabilities {
                protocol: parsed.protocol,
                transport: self.transport_name.to_string(),
                capabilities: parsed.capabilities,
                server_version: parsed.server_version,
                writable: parsed.auth.and_then(|a| a.read_only).map(|ro| !ro),
            },
            parsed.exec_timeout_secs,
        ))
    }

    /// Execute a single non-retried `POST /v1/exec` call with per-call timeout sizing.
    pub fn exec(&self, req: &ExecRequest, default_timeout_secs: u64) -> Result<ExecResponse> {
        let payload = serde_json::to_vec(req)
            .map_err(|e| Error::usage("remote.exec_invalid_request", e.to_string()))?;
        if payload.len() > MAX_EXEC_REQUEST_BYTES {
            return Err(Error::operational(
                "remote.body_too_large",
                "exec-v1 request exceeds 256 KiB cap",
            ));
        }
        let exec_timeout = req
            .timeout_secs
            .unwrap_or(default_timeout_secs)
            .clamp(1, 3600);
        let read_timeout = Duration::from_secs(exec_timeout.saturating_add(15));
        let watchdog_timeout = Duration::from_secs(exec_timeout.saturating_add(20));
        let agent = Arc::new(
            ureq::AgentBuilder::new()
                .redirects(0)
                .timeout_connect(self.config.connect_timeout)
                .timeout_read(read_timeout)
                .timeout_write(self.config.read_timeout)
                .build(),
        );
        let url = self.endpoint("/v1/exec");
        let headers = self.auth_headers(&[("Content-Type", "application/json")]);
        let (status, _, body) = execute_ureq_watchdog(
            &agent,
            "POST",
            &url,
            &headers,
            Some(&payload),
            MAX_EXEC_RESPONSE_BYTES as u64,
            watchdog_timeout,
        )?;
        if status != 200 {
            return Err(map_http_error(status, &body));
        }
        let resp: ExecResponse = serde_json::from_slice(&body).map_err(|e| {
            Error::operational(
                "remote.protocol",
                format!("invalid exec-v1 response JSON: {e}"),
            )
        })?;
        if resp.v != 1 {
            return Err(Error::operational(
                "remote.protocol",
                format!("unsupported exec-v1 response version {}", resp.v),
            ));
        }
        if resp.network {
            return Err(Error::invariant(
                "remote.exec_sandbox_unverified",
                "remote worker reported network=true",
            ));
        }
        if !matches!(
            resp.state.as_str(),
            "exited" | "signaled" | "timeout" | "cancelled"
        ) {
            return Err(Error::operational(
                "remote.protocol",
                format!("invalid exec-v1 response state {:?}", resp.state),
            ));
        }
        if resp.state != "exited" && resp.exit_code == 0 {
            return Err(Error::operational(
                "remote.protocol",
                format!("non-exited state {:?} returned exit_code 0", resp.state),
            ));
        }
        if !is_hex64(&resp.stdout_blob)
            || !is_hex64(&resp.stderr_blob)
            || (!resp.output_tree.is_empty() && !is_hex64(&resp.output_tree))
        {
            return Err(Error::invariant(
                "remote.corrupt",
                "exec-v1 response contains invalid CAS hash",
            ));
        }
        Ok(resp)
    }

    fn request_with_retries(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: Option<&[u8]>,
        cap: u64,
    ) -> Result<HttpResponse> {
        let max_attempts = self.config.retries.max(1);
        let mut attempt_num = 0u32;
        loop {
            attempt_num += 1;
            let result = execute_ureq_watchdog(
                &self.agent,
                method,
                url,
                headers,
                body,
                cap,
                self.config.request_timeout,
            );
            match result {
                Ok(resp) => {
                    if retryable_status(resp.0) && attempt_num < max_attempts {
                        std::thread::sleep(backoff_delay(attempt_num, &resp.1));
                        continue;
                    }
                    return Ok(resp);
                }
                Err(err) => {
                    if retryable_error(&err) && attempt_num < max_attempts {
                        std::thread::sleep(backoff_delay(attempt_num, &[]));
                        continue;
                    }
                    return Err(err);
                }
            }
        }
    }
}

impl RemoteCas for HttpTransport {
    fn transport_name(&self) -> &'static str {
        self.transport_name
    }

    fn sanitized_url(&self) -> String {
        self.sanitized.clone()
    }

    fn health(&self) -> Result<RemoteCapabilities> {
        self.exec_health().map(|(caps, _)| caps)
    }

    fn find_missing(&self, refs: &[ObjectRef]) -> Result<Vec<ObjectRef>> {
        let url = self.endpoint("/v1/objects/find-missing");
        let headers = self.auth_headers(&[("Content-Type", "application/json")]);
        let mut missing = Vec::new();
        for chunk in refs.chunks(MAX_BATCH_KEYS) {
            let payload = serde_json::to_vec(&FindMissingReq {
                v: 1,
                objects: chunk,
            })
            .map_err(|e| Error::operational("remote.protocol", e.to_string()))?;
            let (status, _, body) = self.request_with_retries(
                "POST",
                &url,
                &headers,
                Some(&payload),
                MAX_JSON_META_BYTES,
            )?;
            if status != 200 {
                return Err(map_http_error(status, &body));
            }
            let parsed: FindMissingResp = serde_json::from_slice(&body).map_err(|e| {
                Error::operational("remote.protocol", format!("invalid find-missing JSON: {e}"))
            })?;
            missing.extend(parsed.missing);
        }
        Ok(missing)
    }

    fn get_blob(&self, key: &BlobKey) -> Result<Option<Vec<u8>>> {
        let url = self.endpoint(&format!("/v1/blobs/{}", key.as_str()));
        let headers = self.auth_headers(&[]);
        let (status, resp_headers, body) =
            self.request_with_retries("GET", &url, &headers, None, self.config.max_blob_bytes)?;
        if status == 404 {
            return Ok(None);
        }
        if status != 200 {
            return Err(map_http_error(status, &body));
        }
        if let Some(hdr) = find_header(&resp_headers, "x-xqua-blake3")
            && hdr != key.as_str()
        {
            return Err(Error::invariant(
                "remote.hash_mismatch",
                "X-Xqua-Blake3 header does not match requested blob key",
            ));
        }
        let actual = hex_encode(&hash_bytes(DOMAIN_BLOB, &body));
        if actual != key.as_str() {
            return Err(Error::invariant(
                "remote.hash_mismatch",
                format!("blob {} failed BLAKE3 verification", key.as_str()),
            ));
        }
        Ok(Some(body))
    }

    fn put_blob(&self, key: &BlobKey, bytes: &[u8]) -> Result<()> {
        if bytes.len() as u64 > self.config.max_blob_bytes {
            return Err(Error::operational(
                "remote.body_too_large",
                format!("blob exceeds {} byte cap", self.config.max_blob_bytes),
            ));
        }
        let actual = hex_encode(&hash_bytes(DOMAIN_BLOB, bytes));
        if actual != key.as_str() {
            return Err(Error::invariant(
                "remote.hash_mismatch",
                format!("blob {} BLAKE3 digest mismatch", key.as_str()),
            ));
        }
        let url = self.endpoint(&format!("/v1/blobs/{}", key.as_str()));
        let headers = self.auth_headers(&[("Content-Type", "application/octet-stream")]);
        let (status, _, body) =
            self.request_with_retries("PUT", &url, &headers, Some(bytes), MAX_JSON_META_BYTES)?;
        if matches!(status, 200 | 201) {
            Ok(())
        } else {
            Err(map_http_error(status, &body))
        }
    }

    fn get_tree(&self, key: &TreeHash) -> Result<Option<Vec<u8>>> {
        let url = self.endpoint(&format!("/v1/trees/{}", key.as_str()));
        let headers = self.auth_headers(&[]);
        let (status, resp_headers, body) =
            self.request_with_retries("GET", &url, &headers, None, MAX_TREE_BYTES as u64)?;
        if status == 404 {
            return Ok(None);
        }
        if status != 200 {
            return Err(map_http_error(status, &body));
        }
        if let Some(hdr) = find_header(&resp_headers, "x-xqua-blake3")
            && hdr != key.as_str()
        {
            return Err(Error::invariant(
                "remote.hash_mismatch",
                "X-Xqua-Blake3 header does not match requested tree key",
            ));
        }
        let actual = hex_encode(&hash_bytes(DOMAIN_TREE, &body));
        if actual != key.as_str() {
            return Err(Error::invariant(
                "remote.hash_mismatch",
                format!("tree {} failed BLAKE3 verification", key.as_str()),
            ));
        }
        validate_tree_manifest(&body).map_err(|e| Error::invariant("remote.corrupt", e.message))?;
        Ok(Some(body))
    }

    fn put_tree(&self, key: &TreeHash, bytes: &[u8]) -> Result<()> {
        if bytes.len() > MAX_TREE_BYTES {
            return Err(Error::operational(
                "remote.body_too_large",
                "tree manifest exceeds 16 MiB cap",
            ));
        }
        let actual = hex_encode(&hash_bytes(DOMAIN_TREE, bytes));
        if actual != key.as_str() {
            return Err(Error::invariant(
                "remote.hash_mismatch",
                format!("tree {} BLAKE3 digest mismatch", key.as_str()),
            ));
        }
        validate_tree_manifest(bytes).map_err(|e| Error::invariant("remote.corrupt", e.message))?;
        let url = self.endpoint(&format!("/v1/trees/{}", key.as_str()));
        let headers = self.auth_headers(&[("Content-Type", "application/json")]);
        let (status, _, body) =
            self.request_with_retries("PUT", &url, &headers, Some(bytes), MAX_JSON_META_BYTES)?;
        if matches!(status, 200 | 201) {
            Ok(())
        } else {
            Err(map_http_error(status, &body))
        }
    }

    fn get_record(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let _ = crate::frame::validate_record_key(key)?;
        let url = self.endpoint(&format!("/v1/records/{key}"));
        let headers = self.auth_headers(&[]);
        let (status, resp_headers, body) =
            self.request_with_retries("GET", &url, &headers, None, MAX_RECORD_BYTES as u64)?;
        if status == 404 {
            return Ok(None);
        }
        if status != 200 {
            return Err(map_http_error(status, &body));
        }
        let expected_digest =
            find_header(&resp_headers, "x-xqua-record-digest").ok_or_else(|| {
                Error::invariant("remote.corrupt", "missing X-Xqua-Record-Digest header")
            })?;
        let _ = validate_record_payload(key, &body, Some(expected_digest))?;
        Ok(Some(body))
    }

    fn put_record(&self, key: &str, payload: &[u8]) -> Result<()> {
        let digest = validate_record_payload(key, payload, None)?;
        let digest_hex = hex_encode(&digest);
        let url = self.endpoint(&format!("/v1/records/{key}"));
        let headers = self.auth_headers(&[
            ("Content-Type", "application/json"),
            ("X-Xqua-Record-Digest", &digest_hex),
        ]);
        let (status, _, body) =
            self.request_with_retries("PUT", &url, &headers, Some(payload), MAX_JSON_META_BYTES)?;
        if matches!(status, 200 | 201) {
            Ok(())
        } else {
            Err(map_http_error(status, &body))
        }
    }

    fn list_shared(&self, kind: SharedKind, pre: &str) -> Result<Vec<String>> {
        if !is_hex64(pre) {
            return Err(Error::usage(
                "remote.corrupt",
                "shared pre must be 64 lowercase hex",
            ));
        }
        let url = self.endpoint(&format!("/v1/shared/{}/{}", kind.as_str(), pre));
        let headers = self.auth_headers(&[]);
        let (status, _, body) =
            self.request_with_retries("GET", &url, &headers, None, MAX_JSON_META_BYTES)?;
        if status != 200 {
            return Err(map_http_error(status, &body));
        }
        let parsed: ListSharedResp = serde_json::from_slice(&body).map_err(|e| {
            Error::operational("remote.protocol", format!("invalid list_shared JSON: {e}"))
        })?;
        let mut keys: Vec<String> = parsed.keys.into_iter().filter(|k| is_hex64(k)).collect();
        keys.truncate(MAX_SHARED_CANDIDATES);
        Ok(keys)
    }

    fn get_shared(
        &self,
        kind: SharedKind,
        pre: &str,
        key: &str,
    ) -> Result<Option<SharedUnitEnvelope>> {
        if !is_hex64(pre) || !is_hex64(key) {
            return Err(Error::usage(
                "remote.corrupt",
                "shared pre and key must be 64 lowercase hex",
            ));
        }
        let url = self.endpoint(&format!("/v1/shared/{}/{}/{}", kind.as_str(), pre, key));
        let headers = self.auth_headers(&[]);
        let (status, _, body) = self.request_with_retries(
            "GET",
            &url,
            &headers,
            None,
            MAX_SHARED_ENVELOPE_BYTES as u64,
        )?;
        if status == 404 {
            return Ok(None);
        }
        if status != 200 {
            return Err(map_http_error(status, &body));
        }
        let env: SharedUnitEnvelope = serde_json::from_slice(&body).map_err(|e| {
            Error::invariant(
                "remote.corrupt",
                format!("invalid shared envelope JSON: {e}"),
            )
        })?;
        verify_shared_envelope(&env, kind, pre, key)?;
        Ok(Some(env))
    }

    fn put_shared(&self, envelope: &SharedUnitEnvelope) -> Result<()> {
        verify_shared_envelope(envelope, envelope.kind, &envelope.pre, &envelope.key)?;
        let payload = canonical_json(envelope)?;
        if payload.len() > MAX_SHARED_ENVELOPE_BYTES {
            return Err(Error::operational(
                "remote.body_too_large",
                "shared envelope exceeds 256 KiB cap",
            ));
        }
        let url = self.endpoint(&format!(
            "/v1/shared/{}/{}/{}",
            envelope.kind.as_str(),
            envelope.pre,
            envelope.key
        ));
        let headers = self.auth_headers(&[("Content-Type", "application/json")]);
        let (status, _, body) =
            self.request_with_retries("PUT", &url, &headers, Some(&payload), MAX_JSON_META_BYTES)?;
        if matches!(status, 200 | 201) {
            Ok(())
        } else {
            Err(map_http_error(status, &body))
        }
    }
}

pub(crate) fn execute_ureq_watchdog(
    agent: &Arc<ureq::Agent>,
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
    cap: u64,
    request_timeout: Duration,
) -> Result<HttpResponse> {
    let (tx, rx) = mpsc::channel();
    let agent = Arc::clone(agent);
    let method = method.to_string();
    let url_owned = url.to_string();
    let headers_owned = headers.to_vec();
    let body_owned = body.map(|b| b.to_vec());

    std::thread::Builder::new()
        .name("xqua-remote-http".to_string())
        .spawn(move || {
            let res = run_single_ureq(
                &agent,
                &method,
                &url_owned,
                &headers_owned,
                body_owned.as_deref(),
                cap,
            );
            let _ = tx.send(res);
        })
        .map_err(|e| Error::operational("remote.transport", e.to_string()))?;

    match rx.recv_timeout(request_timeout) {
        Ok(res) => res,
        Err(mpsc::RecvTimeoutError::Timeout) => Err(Error::operational(
            "remote.timeout",
            format!("request exceeded {}s timeout", request_timeout.as_secs()),
        )),
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(Error::operational(
            "remote.transport",
            "HTTP request worker exited without a response",
        )),
    }
}

fn run_single_ureq(
    agent: &ureq::Agent,
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
    cap: u64,
) -> Result<HttpResponse> {
    let mut req = agent.request(method, url);
    for (name, val) in headers {
        req = req.set(name, val);
    }
    let outcome = match body {
        Some(bytes) => req.send_bytes(bytes),
        None => req.call(),
    };
    let is_head = method.eq_ignore_ascii_case("HEAD");
    match outcome {
        Ok(resp) => {
            let status = resp.status();
            let hdrs = collect_headers(&resp);
            let data = if is_head {
                Vec::new()
            } else {
                read_capped(resp.into_reader(), cap)?
            };
            Ok((status, hdrs, data))
        }
        Err(ureq::Error::Status(status, resp)) => {
            let hdrs = collect_headers(&resp);
            let data = if is_head {
                Vec::new()
            } else {
                read_capped(resp.into_reader(), MAX_ERROR_BODY_BYTES).unwrap_or_default()
            };
            Ok((status, hdrs, data))
        }
        Err(ureq::Error::Transport(transport)) => {
            let msg = match transport.message() {
                Some(detail) => format!("{:?}: {detail}", transport.kind()),
                None => transport.to_string(),
            };
            let code = if matches!(
                transport.kind(),
                ureq::ErrorKind::Io | ureq::ErrorKind::ConnectionFailed | ureq::ErrorKind::Dns
            ) && msg.to_ascii_lowercase().contains("timed out")
            {
                "remote.timeout"
            } else {
                "remote.transport"
            };
            Err(Error::operational(code, msg))
        }
    }
}

fn collect_headers(resp: &ureq::Response) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for name in resp.headers_names() {
        for value in resp.all(&name) {
            out.push((name.clone(), value.to_string()));
        }
    }
    out
}

pub(crate) fn read_capped<R: Read>(mut reader: R, cap: u64) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| Error::operational("remote.transport", e.to_string()))?;
        if n == 0 {
            break;
        }
        let next = out.len() as u64 + n as u64;
        if next > cap {
            return Err(Error::operational(
                "remote.body_too_large",
                format!("response body exceeds {cap} byte cap"),
            ));
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

pub(crate) fn find_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

pub(crate) fn retryable_status(status: u16) -> bool {
    matches!(status, 408 | 425 | 429 | 500 | 502 | 503 | 504)
}

pub(crate) fn retryable_error(error: &Error) -> bool {
    matches!(
        error.code.as_str(),
        "remote.timeout" | "remote.transport" | "remote.unavailable"
    )
}

pub(crate) fn backoff_delay(attempt: u32, headers: &[(String, String)]) -> Duration {
    if let Some(secs) =
        find_header(headers, "retry-after").and_then(|v| v.trim().parse::<u64>().ok())
    {
        return Duration::from_secs(secs.min(30));
    }
    match attempt {
        1 => Duration::from_millis(250),
        _ => Duration::from_secs(1),
    }
}

fn map_http_error(status: u16, body: &[u8]) -> Error {
    let parsed = serde_json::from_slice::<ErrorResp>(body).ok();
    let json_code = parsed.as_ref().and_then(|e| e.code.as_deref());
    let msg = parsed
        .as_ref()
        .and_then(|e| e.message.clone())
        .filter(|m| !m.is_empty())
        .unwrap_or_else(|| format!("HTTP {status}"));

    match status {
        401 => Error::operational("remote.unauthorized", msg),
        403 => match json_code {
            Some("remote.read_only") => Error::operational("remote.read_only", msg),
            Some("remote.exec_disabled") => Error::operational("remote.exec_disabled", msg),
            _ => Error::operational("remote.forbidden", msg),
        },
        404 => Error::operational("remote.not_found", msg),
        400 => match json_code {
            Some("remote.hash_mismatch") => Error::invariant("remote.hash_mismatch", msg),
            Some("remote.corrupt") => Error::invariant("remote.corrupt", msg),
            Some(
                code @ ("remote.exec_invalid_request"
                | "remote.exec_symlink_refused"
                | "remote.exec_tool_not_found"
                | "remote.exec_missing_output"
                | "remote.exec_output_escape"),
            ) => Error::operational(code, msg),
            _ => Error::operational("remote.protocol", msg),
        },
        413 => match json_code {
            Some("remote.exec_workspace_too_large") => {
                Error::operational("remote.exec_workspace_too_large", msg)
            }
            _ => Error::operational("remote.body_too_large", msg),
        },
        507 => Error::operational("remote.quota_exceeded", msg),
        408 | 504 => Error::operational("remote.timeout", msg),
        503 => match json_code {
            Some("remote.exec_busy") => Error::operational("remote.exec_busy", msg),
            _ => Error::operational("remote.unavailable", msg),
        },
        501 => match json_code {
            Some(
                code @ ("remote.exec_sandbox_unsupported" | "remote.exec_readpatch_unsupported"),
            ) => Error::operational(code, msg),
            _ => Error::operational("remote.protocol", msg),
        },
        405 | 411 => Error::operational("remote.protocol", msg),
        500 => match json_code {
            Some(
                code @ ("remote.exec_sandbox_failed"
                | "remote.exec_readpatch_failed"
                | "remote.exec_failed"),
            ) => Error::operational(code, msg),
            _ => Error::operational("remote.transport", msg),
        },
        502 | 505..=599 => Error::operational("remote.transport", msg),
        _ => Error::operational("remote.protocol", msg),
    }
}

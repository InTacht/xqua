//! The HTTP seam: one attempt under a coordinator watchdog, plus retry and
//! backoff policy shared by index, config, and crate requests.

use std::{
    io::{self, Read},
    sync::{Arc, mpsc},
    time::Duration,
};

use xqua_home::Config;
use xqua_os::{Error, Result};

use crate::registry_url::RegistryUrl;

/// A response with a streaming body.
pub struct HttpResponse {
    /// The HTTP status.
    pub status: u16,
    /// Every response header, name and value pairs.
    pub headers: Vec<(String, String)>,
    /// The body. Callers hash and cap the stream directly.
    pub body: Box<dyn Read + Send>,
}

/// The transport seam. Production wraps ureq; tests use a scripted fake.
pub trait Transport: Send + Sync {
    /// Make one GET request. A 4xx or 5xx status is a normal response, not an
    /// error; only transport failures are errors.
    fn get(&self, url: &RegistryUrl, headers: &[(String, String)]) -> Result<HttpResponse>;
}

/// Network policy read from `[registry]`.
#[derive(Clone, Debug)]
pub struct NetworkConfig {
    /// Tokens.
    pub offline: bool,
    /// Index cache TTL.
    pub index_ttl_secs: u64,
    /// Config cache TTL.
    pub config_ttl_secs: u64,
    /// Connect timeout.
    pub connect_timeout: Duration,
    /// Read timeout.
    pub read_timeout: Duration,
    /// Total request watchdog.
    pub request_timeout: Duration,
    /// Total attempts.
    pub retries: u32,
    /// Crate byte cap.
    pub max_crate_bytes: u64,
    /// Index and config byte cap.
    pub max_index_bytes: u64,
}

impl NetworkConfig {
    /// Read the policy from the home config.
    pub fn from_config(config: &Config) -> Self {
        NetworkConfig {
            offline: config.registry_offline,
            index_ttl_secs: config.registry_index_ttl_secs,
            config_ttl_secs: config.registry_config_ttl_secs,
            connect_timeout: Duration::from_secs(config.registry_connect_timeout_secs),
            read_timeout: Duration::from_secs(config.registry_read_timeout_secs),
            request_timeout: Duration::from_secs(config.registry_request_timeout_secs),
            retries: config.registry_retries.max(1),
            max_crate_bytes: config.registry_max_crate_bytes,
            max_index_bytes: config.registry_max_index_bytes,
        }
    }
}

/// The real ureq transport: TLS only, no redirects, bounded timeouts.
pub struct UreqTransport {
    agent: ureq::Agent,
}

impl UreqTransport {
    /// Build the agent from the network policy.
    pub fn new(config: &NetworkConfig) -> Self {
        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .timeout_connect(config.connect_timeout)
            .timeout_read(config.read_timeout)
            .timeout(config.request_timeout)
            .build();
        UreqTransport { agent }
    }
}

impl Transport for UreqTransport {
    fn get(&self, url: &RegistryUrl, headers: &[(String, String)]) -> Result<HttpResponse> {
        let mut request = self.agent.get(&url.to_string());
        for (name, value) in headers {
            request = request.set(name, value);
        }
        match request.call() {
            Ok(response) => Ok(HttpResponse {
                status: response.status(),
                headers: collect_headers(&response),
                body: Box::new(response.into_reader()),
            }),
            Err(ureq::Error::Status(code, response)) => Ok(HttpResponse {
                status: code,
                headers: collect_headers(&response),
                body: Box::new(response.into_reader()),
            }),
            Err(ureq::Error::Transport(transport)) => Err(Error::operational(
                "registry.transport",
                format!(
                    "{:?}: {}",
                    transport.kind(),
                    transport.message().unwrap_or("")
                ),
            )),
        }
    }
}

fn collect_headers(response: &ureq::Response) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for name in response.headers_names() {
        for value in response.all(&name) {
            out.push((name.clone(), value.to_string()));
        }
    }
    out
}

/// One request under the coordinator watchdog. A blocked DNS lookup or read
/// cannot exceed the wall clock: the coordinator returns `registry.timeout`
/// and drops its receiver, and the detached worker exits when ureq's own read
/// timeout fires.
pub fn attempt(
    transport: &Arc<dyn Transport>,
    url: &RegistryUrl,
    headers: &[(String, String)],
    request_timeout: Duration,
) -> Result<HttpResponse> {
    let (sender, receiver) = mpsc::channel();
    let url_text = url.to_string();
    let transport = Arc::clone(transport);
    let url = url.clone();
    let headers = headers.to_vec();
    std::thread::Builder::new()
        .name("xqua-fetch-http".to_string())
        .spawn(move || {
            let _ = sender.send(transport.get(&url, &headers));
        })
        .map_err(|e| Error::operational("registry.transport", e.to_string()))?;
    match receiver.recv_timeout(request_timeout) {
        Ok(result) => result,
        Err(mpsc::RecvTimeoutError::Timeout) => Err(Error::operational(
            "registry.timeout",
            format!("{url_text} exceeded {} s", request_timeout.as_secs()),
        )),
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(Error::operational(
            "registry.transport",
            format!("{url_text}: the request worker exited without a response"),
        )),
    }
}

/// Statuses that are safe to retry.
pub fn retryable_status(status: u16) -> bool {
    matches!(status, 408 | 425 | 429 | 500 | 502 | 503 | 504)
}

/// Transport errors that are safe to retry.
pub fn retryable_error(error: &Error) -> bool {
    matches!(
        error.code.as_str(),
        "registry.timeout" | "registry.transport"
    )
}

/// The wait before the next attempt: `Retry-After` capped at 30 s when
/// present, else 250 ms then 1 s.
pub fn backoff(attempt: u32, headers: &[(String, String)]) -> Duration {
    if let Some(seconds) = retry_after(headers) {
        return Duration::from_secs(seconds.min(30));
    }
    match attempt {
        1 => Duration::from_millis(250),
        _ => Duration::from_secs(1),
    }
}

fn retry_after(headers: &[(String, String)]) -> Option<u64> {
    headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("retry-after"))
        .and_then(|(_, value)| value.trim().parse::<u64>().ok())
}

/// Read a body with a byte cap. One byte over `cap` is `registry.body_too_large`.
pub fn read_capped(mut body: Box<dyn Read + Send>, cap: u64) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = body
            .read(&mut buffer)
            .map_err(|e| Error::operational("registry.body_read", e.to_string()))?;
        if read == 0 {
            break;
        }
        if out.len() as u64 + read as u64 > cap {
            return Err(Error::operational(
                "registry.body_too_large",
                format!("the response body exceeds {cap} bytes"),
            ));
        }
        out.extend_from_slice(&buffer[..read]);
    }
    Ok(out)
}

/// A status, its headers, and a fully read body.
pub type CappedResponse = (u16, Vec<(String, String)>, Vec<u8>);

/// GET with the retry set, returning the full capped body. Used for
/// `config.json` and index files.
pub fn get_bytes(
    transport: &Arc<dyn Transport>,
    url: &RegistryUrl,
    headers: &[(String, String)],
    config: &NetworkConfig,
    cap: u64,
) -> Result<CappedResponse> {
    let mut attempt_number = 0u32;
    loop {
        attempt_number += 1;
        match attempt(transport, url, headers, config.request_timeout) {
            Ok(response) => {
                let status = response.status;
                let response_headers = response.headers.clone();
                if retryable_status(status) && attempt_number < config.retries {
                    std::thread::sleep(backoff(attempt_number, &response_headers));
                    continue;
                }
                let body = read_capped(response.body, cap)?;
                return Ok((status, response_headers, body));
            }
            Err(error) => {
                if retryable_error(&error) && attempt_number < config.retries {
                    std::thread::sleep(backoff(attempt_number, &[]));
                    continue;
                }
                return Err(error);
            }
        }
    }
}

/// Map an `io::Error` from a body read into the retryable transport code.
pub fn body_io_error(error: io::Error) -> Error {
    Error::operational("registry.transport", error.to_string())
}

//! Pure-Rust multi-threaded HTTP/1.1 `xqua server` over `ObjectStore` and `StorageIndex`.

use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use serde_json::json;
use xqua_cas::{
    BlobKey, TreeHash, canonical_json,
    hash::{DOMAIN_RECORD, hash_bytes, hex_encode, is_hex64},
};
use xqua_os::{Error, Result, install_termination_flag, termination_requested};

use crate::{
    ObjectKind, ObjectRef, SharedKind,
    frame::{
        MAX_BATCH_KEYS, MAX_RECORD_BYTES, MAX_SHARED_ENVELOPE_BYTES, MAX_TREE_BYTES,
        SharedUnitEnvelope, validate_record_payload, verify_shared_envelope,
    },
    secret::{RedactedSecret, constant_time_secrets_eq, constant_time_token_eq},
    store::{IndexedObject, ObjectStore, StorageIndex, find_missing_in_store},
    url::normalize_http_prefix,
};

/// Default server `--max-bytes` storage cap (10 GiB).
pub const DEFAULT_SERVER_MAX_BYTES: u64 = 10_737_418_240;

/// Default server `--max-connections` active connection cap.
pub const DEFAULT_SERVER_MAX_CONNECTIONS: usize = 64;

/// Maximum HTTP request line length (4 KiB).
pub const MAX_HTTP_REQUEST_LINE_BYTES: usize = 4_096;

/// Maximum total HTTP headers size (16 KiB).
pub const MAX_HTTP_HEADERS_BYTES: usize = 16_384;

/// Maximum number of HTTP headers per request.
pub const MAX_HTTP_HEADERS_COUNT: usize = 64;

/// Maximum `POST /v1/objects/find-missing` request body size (64 KiB).
pub const MAX_FIND_MISSING_BODY_BYTES: usize = 65_536;

/// Configuration for [`start_server`].
#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub listen: SocketAddr,
    pub data_dir: PathBuf,
    pub prefix: String,
    pub read_token: Option<RedactedSecret>,
    pub write_token: Option<RedactedSecret>,
    pub read_only: bool,
    pub max_bytes: u64,
    pub max_blob_bytes: u64,
    pub max_connections: usize,
    pub ui: bool,
}

/// Snapshot of live HTTP server counters (`/v1/stats`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ServerStats {
    pub v: u32,
    pub uptime_secs: u64,
    pub blobs: usize,
    pub trees: usize,
    pub records: usize,
    pub shared_entries: usize,
    pub used_bytes: u64,
    pub max_bytes: u64,
    pub requests_total: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub bytes_served: u64,
    pub bytes_received: u64,
    pub evictions: u64,
}

struct ServerMetrics {
    started_at: Instant,
    requests_total: AtomicU64,
    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
    bytes_served: AtomicU64,
    bytes_received: AtomicU64,
}

impl ServerMetrics {
    fn new() -> Self {
        Self {
            started_at: Instant::now(),
            requests_total: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            cache_misses: AtomicU64::new(0),
            bytes_served: AtomicU64::new(0),
            bytes_received: AtomicU64::new(0),
        }
    }
}

struct ServerState {
    store: ObjectStore,
    index: Arc<StorageIndex>,
    prefix: String,
    read_token: Option<RedactedSecret>,
    write_token: Option<RedactedSecret>,
    read_only: bool,
    max_bytes: u64,
    max_blob_bytes: u64,
    ui: bool,
    metrics: ServerMetrics,
}

impl ServerState {
    fn stats(&self) -> ServerStats {
        let idx = self.index.stats();
        ServerStats {
            v: 1,
            uptime_secs: self.metrics.started_at.elapsed().as_secs(),
            blobs: idx.blobs,
            trees: idx.trees,
            records: idx.records,
            shared_entries: idx.shared_entries,
            used_bytes: idx.used_bytes,
            max_bytes: self.max_bytes,
            requests_total: self.metrics.requests_total.load(Ordering::Relaxed),
            cache_hits: self.metrics.cache_hits.load(Ordering::Relaxed),
            cache_misses: self.metrics.cache_misses.load(Ordering::Relaxed),
            bytes_served: self.metrics.bytes_served.load(Ordering::Relaxed),
            bytes_received: self.metrics.bytes_received.load(Ordering::Relaxed),
            evictions: idx.evictions,
        }
    }
}

struct ConnGuard {
    active: Arc<AtomicUsize>,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Running `xqua server` handle with graceful shutdown.
pub struct ServerHandle {
    addr: SocketAddr,
    prefix: String,
    stop: Arc<AtomicBool>,
    active_conns: Arc<AtomicUsize>,
    state: Arc<ServerState>,
    accept_thread: Option<JoinHandle<()>>,
}

impl ServerHandle {
    /// Bound socket address.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Base HTTP URL of the running server.
    pub fn url(&self) -> String {
        if self.prefix.is_empty() {
            format!("http://{}", self.addr)
        } else {
            format!("http://{}/{}", self.addr, self.prefix)
        }
    }

    /// Live server statistics snapshot.
    pub fn stats(&self) -> ServerStats {
        self.state.stats()
    }

    /// True while the accept loop has not been signaled to stop.
    pub fn is_running(&self) -> bool {
        !self.stop.load(Ordering::Acquire) && !termination_requested()
    }

    /// Gracefully stop the server, wake the listener, and drain active connections up to 5s.
    pub fn shutdown(&mut self) {
        if self.stop.swap(true, Ordering::AcqRel) {
            if let Some(handle) = self.accept_thread.take() {
                let _ = handle.join();
            }
            return;
        }
        let poke_addr = match self.addr {
            SocketAddr::V4(v4) if v4.ip().is_unspecified() => {
                SocketAddr::from(([127, 0, 0, 1], v4.port()))
            }
            SocketAddr::V6(v6) if v6.ip().is_unspecified() => {
                SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], v6.port()))
            }
            other => other,
        };
        let _ = TcpStream::connect_timeout(&poke_addr, Duration::from_millis(100));
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while self.active_conns.load(Ordering::Acquire) > 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl std::fmt::Debug for ServerHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerHandle")
            .field("addr", &self.addr)
            .field("prefix", &self.prefix)
            .finish()
    }
}

/// Validate configuration, scan `<data-dir>`, bind TCP listener, and spawn the HTTP server.
pub fn start_server(config: ServerConfig) -> Result<ServerHandle> {
    if config.max_bytes < 1_024 {
        return Err(Error::usage(
            "server.bad_max_bytes",
            "max_bytes must be at least 1024",
        ));
    }
    if !(1..=512).contains(&config.max_connections) {
        return Err(Error::usage(
            "server.bad_max_bytes",
            "max_connections must be between 1 and 512",
        ));
    }
    if let (Some(r), Some(w)) = (&config.read_token, &config.write_token)
        && constant_time_secrets_eq(r, w)
    {
        return Err(Error::usage(
            "server.duplicate_tokens",
            "read token and write token must be distinct",
        ));
    }
    let prefix = normalize_http_prefix(&config.prefix)?;
    if !config.listen.ip().is_loopback() && config.write_token.is_none() && !config.read_only {
        return Err(Error::operational(
            "server.insecure_bind",
            "non-loopback bind requires --write-token-env or --read-only",
        ));
    }

    install_termination_flag();

    let store = ObjectStore::new(config.data_dir);
    let index = StorageIndex::scan_store(&store)?;

    let listener = TcpListener::bind(config.listen)
        .map_err(|e| Error::operational("server.bind_failed", format!("bind failed: {e}")))?;
    let addr = listener
        .local_addr()
        .map_err(|e| Error::operational("server.bind_failed", format!("local_addr failed: {e}")))?;
    listener.set_nonblocking(true).map_err(|e| {
        Error::operational("server.bind_failed", format!("nonblocking failed: {e}"))
    })?;

    let state = Arc::new(ServerState {
        store,
        index,
        prefix: prefix.clone(),
        read_token: config.read_token,
        write_token: config.write_token,
        read_only: config.read_only,
        max_bytes: config.max_bytes,
        max_blob_bytes: config.max_blob_bytes,
        ui: config.ui,
        metrics: ServerMetrics::new(),
    });
    let stop = Arc::new(AtomicBool::new(false));
    let active_conns = Arc::new(AtomicUsize::new(0));

    let accept_state = Arc::clone(&state);
    let accept_stop = Arc::clone(&stop);
    let accept_conns = Arc::clone(&active_conns);
    let max_conns = config.max_connections;

    let accept_thread = std::thread::Builder::new()
        .name("xqua-server-accept".to_string())
        .spawn(move || {
            accept_loop(listener, accept_state, accept_stop, accept_conns, max_conns);
        })
        .map_err(|e| Error::operational("server.bind_failed", e.to_string()))?;

    Ok(ServerHandle {
        addr,
        prefix,
        stop,
        active_conns,
        state,
        accept_thread: Some(accept_thread),
    })
}

fn accept_loop(
    listener: TcpListener,
    state: Arc<ServerState>,
    stop: Arc<AtomicBool>,
    active_conns: Arc<AtomicUsize>,
    max_conns: usize,
) {
    while !stop.load(Ordering::Acquire) && !termination_requested() {
        match listener.accept() {
            Ok((stream, _)) => {
                // Winsock2 inherits nonblocking mode from the listener; reset explicitly.
                let _ = stream.set_nonblocking(false);
                if stop.load(Ordering::Acquire) || termination_requested() {
                    break;
                }
                let prev = active_conns.fetch_add(1, Ordering::AcqRel);
                if prev >= max_conns {
                    active_conns.fetch_sub(1, Ordering::AcqRel);
                    reject_503(stream);
                    continue;
                }
                let guard = ConnGuard {
                    active: Arc::clone(&active_conns),
                };
                let conn_state = Arc::clone(&state);
                let _ = std::thread::Builder::new()
                    .name("xqua-server-conn".to_string())
                    .spawn(move || {
                        let _guard = guard;
                        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            handle_connection(stream, &conn_state);
                        }));
                    });
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => {
                std::thread::sleep(Duration::from_millis(25));
            }
        }
    }
}

fn reject_503(mut stream: TcpStream) {
    let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
    let body =
        br#"{"v":1,"code":"remote.unavailable","message":"server connection limit reached"}"#;
    let resp = format!(
        "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 1\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

struct ParsedRequest {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    content_length: Option<u64>,
}

fn handle_connection(stream: TcpStream, state: &ServerState) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_nodelay(true);

    let Ok(write_stream) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(stream);
    let mut writer = write_stream;

    state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);

    let req = match parse_http_request(&mut reader) {
        Ok(req) => req,
        Err((status, code, msg)) => {
            let _ = write_json_error(&mut writer, status, code, &msg, false);
            return;
        }
    };

    let is_head = req.method == "HEAD";
    let Some(route) = strip_prefix(&req.target, &state.prefix) else {
        let _ = write_json_error(&mut writer, 404, "remote.not_found", "not found", is_head);
        return;
    };

    if (req.method == "GET" || is_head) && route == "/v1/health" {
        let body = serde_json::to_vec(&json!({
            "v": 1,
            "status": "ok",
            "server_version": env!("CARGO_PKG_VERSION"),
            "protocol": "xqua-remote-v1",
            "capabilities": ["cas-v1", "shared-v1"],
            "auth": {
                "read_auth_required": state.read_token.is_some(),
                "write_auth_required": state.write_token.is_some(),
                "read_only": state.read_only || (state.write_token.is_none() && state.read_token.is_some()),
            }
        }))
        .unwrap_or_default();
        let _ = write_response(&mut writer, 200, "application/json", &[], &body, is_head);
        return;
    }

    if let Err((status, code, msg)) = authorize(&req, state) {
        let _ = write_json_error(&mut writer, status, code, msg, is_head);
        return;
    }

    dispatch_route(&req, &route, &mut reader, &mut writer, state, is_head);
}

fn parse_http_request<R: BufRead>(
    reader: &mut R,
) -> std::result::Result<ParsedRequest, (u16, &'static str, String)> {
    let raw_lines = read_header_lines(reader)?;
    let Some(request_line) = raw_lines.first() else {
        return Err((400, "remote.protocol", "empty HTTP request".to_string()));
    };
    if request_line.len() > MAX_HTTP_REQUEST_LINE_BYTES {
        return Err((
            400,
            "remote.protocol",
            "HTTP request line exceeds 4 KiB cap".to_string(),
        ));
    }

    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("");
    if parts.next().is_some() || method.is_empty() || target.is_empty() || version.is_empty() {
        return Err((
            400,
            "remote.protocol",
            "malformed HTTP request line".to_string(),
        ));
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err((
            400,
            "remote.protocol",
            "unsupported HTTP version".to_string(),
        ));
    }
    validate_request_target(target)?;

    let header_lines = &raw_lines[1..];
    if header_lines.len() > MAX_HTTP_HEADERS_COUNT {
        return Err((400, "remote.protocol", "too many HTTP headers".to_string()));
    }
    let headers_bytes: usize = header_lines.iter().map(|l| l.len() + 2).sum();
    if headers_bytes > MAX_HTTP_HEADERS_BYTES {
        return Err((
            400,
            "remote.protocol",
            "HTTP headers exceed 16 KiB cap".to_string(),
        ));
    }

    let mut headers = Vec::with_capacity(header_lines.len());
    let mut has_transfer_encoding = false;
    let mut content_length: Option<u64> = None;

    for line in header_lines {
        if line.starts_with([' ', '\t']) {
            return Err((
                400,
                "remote.protocol",
                "obs-fold header continuation is forbidden".to_string(),
            ));
        }
        let Some((name, val)) = line.split_once(':') else {
            return Err((400, "remote.protocol", "malformed HTTP header".to_string()));
        };
        if name.is_empty() || name.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return Err((
                400,
                "remote.protocol",
                "invalid HTTP header name".to_string(),
            ));
        }
        let val_trimmed = val.trim_matches(|c| c == ' ' || c == '\t');
        if name.eq_ignore_ascii_case("transfer-encoding") {
            has_transfer_encoding = true;
        } else if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err((
                    400,
                    "remote.protocol",
                    "duplicate Content-Length header".to_string(),
                ));
            }
            if val_trimmed.is_empty() || !val_trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err((
                    400,
                    "remote.protocol",
                    "invalid Content-Length header".to_string(),
                ));
            }
            let parsed = val_trimmed.parse::<u64>().map_err(|_| {
                (
                    400,
                    "remote.protocol",
                    "Content-Length overflow".to_string(),
                )
            })?;
            content_length = Some(parsed);
        }
        headers.push((name.to_string(), val_trimmed.to_string()));
    }

    if has_transfer_encoding {
        if content_length.is_some() {
            return Err((
                400,
                "remote.protocol",
                "Transfer-Encoding combined with Content-Length is forbidden".to_string(),
            ));
        }
        return Err((
            501,
            "remote.protocol",
            "Transfer-Encoding is not implemented".to_string(),
        ));
    }

    match method {
        "PUT" | "POST" => {
            if content_length.is_none() {
                return Err((
                    411,
                    "remote.protocol",
                    "Content-Length required on PUT/POST".to_string(),
                ));
            }
        }
        "GET" | "HEAD" if content_length.is_some_and(|n| n > 0) => {
            return Err((
                400,
                "remote.protocol",
                "non-zero Content-Length forbidden on GET/HEAD".to_string(),
            ));
        }
        _ => {}
    }

    Ok(ParsedRequest {
        method: method.to_string(),
        target: target.to_string(),
        headers,
        content_length,
    })
}

fn read_header_lines<R: BufRead>(
    reader: &mut R,
) -> std::result::Result<Vec<String>, (u16, &'static str, String)> {
    let max_total = MAX_HTTP_REQUEST_LINE_BYTES + MAX_HTTP_HEADERS_BYTES + 64;
    let mut lines = Vec::new();
    let mut total_bytes = 0usize;

    loop {
        let mut line = Vec::new();
        loop {
            let available = reader.fill_buf().map_err(|e| {
                (
                    400,
                    "remote.protocol",
                    format!("failed reading HTTP header: {e}"),
                )
            })?;
            if available.is_empty() {
                return Err((
                    400,
                    "remote.protocol",
                    "unexpected EOF in HTTP headers".to_string(),
                ));
            }
            if let Some(pos) = available.iter().position(|&b| b == b'\n') {
                total_bytes += pos + 1;
                if total_bytes > max_total {
                    return Err((
                        400,
                        "remote.protocol",
                        "HTTP header section exceeds cap".to_string(),
                    ));
                }
                line.extend_from_slice(&available[..pos]);
                reader.consume(pos + 1);
                break;
            }
            total_bytes += available.len();
            if total_bytes > max_total {
                return Err((
                    400,
                    "remote.protocol",
                    "HTTP header section exceeds cap".to_string(),
                ));
            }
            let len = available.len();
            line.extend_from_slice(available);
            reader.consume(len);
        }

        if line.ends_with(b"\r") {
            line.pop();
        }
        if line
            .iter()
            .any(|&b| b == b'\r' || (b < 0x20 && b != b'\t') || b == 0x7f)
        {
            return Err((
                400,
                "remote.protocol",
                "control character in HTTP header".to_string(),
            ));
        }
        let text = String::from_utf8(line).map_err(|_| {
            (
                400,
                "remote.protocol",
                "HTTP header is not valid UTF-8".to_string(),
            )
        })?;
        if text.is_empty() {
            break;
        }
        if lines.is_empty() && text.len() > MAX_HTTP_REQUEST_LINE_BYTES {
            return Err((
                400,
                "remote.protocol",
                "HTTP request line exceeds 4 KiB cap".to_string(),
            ));
        }
        lines.push(text);
        if lines.len() > MAX_HTTP_HEADERS_COUNT + 1 {
            return Err((400, "remote.protocol", "too many HTTP headers".to_string()));
        }
    }
    Ok(lines)
}

fn validate_request_target(target: &str) -> std::result::Result<(), (u16, &'static str, String)> {
    if !target.starts_with('/') {
        return Err((
            400,
            "remote.protocol",
            "request target must start with '/'".to_string(),
        ));
    }
    if target.contains(['%', '\\', '?', '#'])
        || target.contains("..")
        || target.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err((
            400,
            "remote.protocol",
            "forbidden character or traversal in request target".to_string(),
        ));
    }
    for seg in target[1..].split('/') {
        if seg == "." || seg == ".." {
            return Err((
                400,
                "remote.protocol",
                "dot segment in request target".to_string(),
            ));
        }
    }
    Ok(())
}

fn strip_prefix(target: &str, prefix: &str) -> Option<String> {
    if prefix.is_empty() {
        return Some(target.to_string());
    }
    let exact = format!("/{prefix}");
    if target == exact {
        return Some("/".to_string());
    }
    let with_slash = format!("/{prefix}/");
    target
        .strip_prefix(&with_slash)
        .map(|rest| format!("/{rest}"))
}

fn authorize<'a>(
    req: &ParsedRequest,
    state: &'a ServerState,
) -> std::result::Result<(), (u16, &'static str, &'a str)> {
    let presented = extract_bearer_token(&req.headers);
    let rt_match = state
        .read_token
        .as_ref()
        .is_some_and(|rt| presented.is_some_and(|p| constant_time_token_eq(p, rt)));
    let wt_match = state
        .write_token
        .as_ref()
        .is_some_and(|wt| presented.is_some_and(|p| constant_time_token_eq(p, wt)));

    // 401 always takes precedence over 403 when read_token is required.
    if state.read_token.is_some() && !(rt_match || wt_match) {
        return Err((401, "remote.unauthorized", "unauthorized"));
    }

    if req.method == "PUT" {
        if state.write_token.is_some() {
            if !wt_match {
                if state.read_token.is_some() {
                    if state.read_only {
                        return Err((403, "remote.read_only", "server is read-only"));
                    }
                    return Err((403, "remote.forbidden", "read-only token cannot write"));
                }
                return Err((401, "remote.unauthorized", "unauthorized"));
            }
            if state.read_only {
                return Err((403, "remote.read_only", "server is read-only"));
            }
        } else if state.read_only || state.read_token.is_some() {
            return Err((403, "remote.read_only", "server is read-only"));
        }
    }
    Ok(())
}

fn extract_bearer_token(headers: &[(String, String)]) -> Option<&str> {
    let val = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
        .map(|(_, v)| v.as_str())?;
    let (scheme, token) = val.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") && !token.is_empty() {
        Some(token.trim())
    } else {
        None
    }
}

fn dispatch_route<R: BufRead, W: Write>(
    req: &ParsedRequest,
    route: &str,
    reader: &mut R,
    writer: &mut W,
    state: &ServerState,
    is_head: bool,
) {
    if (req.method == "GET" || is_head) && route == "/" {
        if !state.ui {
            let _ = write_json_error(writer, 404, "remote.not_found", "ui disabled", is_head);
            return;
        }
        let html = render_ui_html(state);
        let headers = [
            (
                "Content-Security-Policy",
                "default-src 'none'; style-src 'unsafe-inline'",
            ),
            ("X-Content-Type-Options", "nosniff"),
            ("Cache-Control", "no-store"),
        ];
        let _ = write_response(
            writer,
            200,
            "text/html; charset=utf-8",
            &headers,
            html.as_bytes(),
            is_head,
        );
        return;
    }

    if (req.method == "GET" || is_head) && route == "/v1/stats" {
        let body = serde_json::to_vec(&state.stats()).unwrap_or_default();
        let _ = write_response(writer, 200, "application/json", &[], &body, is_head);
        return;
    }

    if req.method == "POST" && route == "/v1/objects/find-missing" {
        handle_find_missing(req, reader, writer, state);
        return;
    }

    if let Some(key) = route.strip_prefix("/v1/blobs/") {
        if !is_hex64(key) {
            let _ = write_json_error(writer, 400, "remote.corrupt", "invalid blob key", is_head);
            return;
        }
        match req.method.as_str() {
            "GET" | "HEAD" => handle_get_cas(writer, state, ObjectKind::Blob, key, is_head),
            "PUT" => handle_put_blob(req, reader, writer, state, key),
            _ => {
                let _ = write_json_error(
                    writer,
                    405,
                    "remote.protocol",
                    "method not allowed",
                    is_head,
                );
            }
        }
        return;
    }

    if let Some(key) = route.strip_prefix("/v1/trees/") {
        if !is_hex64(key) {
            let _ = write_json_error(writer, 400, "remote.corrupt", "invalid tree key", is_head);
            return;
        }
        match req.method.as_str() {
            "GET" | "HEAD" => handle_get_cas(writer, state, ObjectKind::Tree, key, is_head),
            "PUT" => handle_put_tree(req, reader, writer, state, key),
            _ => {
                let _ = write_json_error(
                    writer,
                    405,
                    "remote.protocol",
                    "method not allowed",
                    is_head,
                );
            }
        }
        return;
    }

    if let Some(key) = route.strip_prefix("/v1/records/") {
        if !is_hex64(key) {
            let _ = write_json_error(writer, 400, "remote.corrupt", "invalid record key", is_head);
            return;
        }
        match req.method.as_str() {
            "GET" | "HEAD" => handle_get_cas(writer, state, ObjectKind::Record, key, is_head),
            "PUT" => handle_put_record(req, reader, writer, state, key),
            _ => {
                let _ = write_json_error(
                    writer,
                    405,
                    "remote.protocol",
                    "method not allowed",
                    is_head,
                );
            }
        }
        return;
    }

    if let Some(rest) = route.strip_prefix("/v1/shared/") {
        handle_shared_route(req, rest, reader, writer, state, is_head);
        return;
    }

    let _ = write_json_error(writer, 404, "remote.not_found", "unknown route", is_head);
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FindMissingReq {
    v: u32,
    objects: Vec<ObjectRef>,
}

fn handle_find_missing<R: BufRead, W: Write>(
    req: &ParsedRequest,
    reader: &mut R,
    writer: &mut W,
    state: &ServerState,
) {
    let len = req.content_length.unwrap_or(0);
    if len > MAX_FIND_MISSING_BODY_BYTES as u64 {
        let _ = write_json_error(
            writer,
            413,
            "remote.body_too_large",
            "find-missing body exceeds 64 KiB cap",
            false,
        );
        return;
    }
    let body = match read_exact_body(reader, len) {
        Ok(b) => b,
        Err(msg) => {
            let _ = write_json_error(writer, 400, "remote.protocol", &msg, false);
            return;
        }
    };
    let parsed: FindMissingReq = match serde_json::from_slice::<FindMissingReq>(&body) {
        Ok(p) if p.v == 1 => p,
        _ => {
            let _ = write_json_error(
                writer,
                400,
                "remote.protocol",
                "invalid find-missing JSON",
                false,
            );
            return;
        }
    };
    if parsed.objects.len() > MAX_BATCH_KEYS {
        let _ = write_json_error(
            writer,
            400,
            "remote.protocol",
            "find-missing exceeds 256 objects",
            false,
        );
        return;
    }
    match find_missing_in_store(&state.store, &parsed.objects) {
        Ok(missing) => {
            let resp = serde_json::to_vec(&json!({"v": 1, "missing": missing})).unwrap_or_default();
            let _ = write_response(writer, 200, "application/json", &[], &resp, false);
        }
        Err(err) => {
            let _ = write_error_from_xqua(writer, &err, false);
        }
    }
}

fn handle_get_cas<W: Write>(
    writer: &mut W,
    state: &ServerState,
    kind: ObjectKind,
    key: &str,
    is_head: bool,
) {
    let idx_obj = IndexedObject::cas(kind, key);
    let _pin = if is_head {
        state.index.touch(&idx_obj);
        None
    } else {
        Some(state.index.pin_read(idx_obj))
    };

    let res = match kind {
        ObjectKind::Blob => BlobKey::parse(key).and_then(|k| state.store.get_blob(&k)),
        ObjectKind::Tree => TreeHash::parse(key).and_then(|k| state.store.get_tree(&k)),
        ObjectKind::Record => state.store.get_record(key),
    };

    match res {
        Ok(Some(bytes)) => {
            state.metrics.cache_hits.fetch_add(1, Ordering::Relaxed);
            if !is_head {
                state
                    .metrics
                    .bytes_served
                    .fetch_add(bytes.len() as u64, Ordering::Relaxed);
            }
            match kind {
                ObjectKind::Blob => {
                    let headers = [("X-Xqua-Blake3", key), ("Cache-Control", "immutable")];
                    let _ = write_response(
                        writer,
                        200,
                        "application/octet-stream",
                        &headers,
                        &bytes,
                        is_head,
                    );
                }
                ObjectKind::Tree => {
                    let headers = [("X-Xqua-Blake3", key), ("Cache-Control", "immutable")];
                    let _ =
                        write_response(writer, 200, "application/json", &headers, &bytes, is_head);
                }
                ObjectKind::Record => {
                    let digest = hex_encode(&hash_bytes(DOMAIN_RECORD, &bytes));
                    let headers = [("X-Xqua-Record-Digest", digest.as_str())];
                    let _ =
                        write_response(writer, 200, "application/json", &headers, &bytes, is_head);
                }
            }
        }
        Ok(None) => {
            state.metrics.cache_misses.fetch_add(1, Ordering::Relaxed);
            let _ = write_json_error(writer, 404, "remote.not_found", "not found", is_head);
        }
        Err(err) => {
            let _ = write_error_from_xqua(writer, &err, is_head);
        }
    }
}

fn handle_put_blob<R: BufRead, W: Write>(
    req: &ParsedRequest,
    reader: &mut R,
    writer: &mut W,
    state: &ServerState,
    key: &str,
) {
    let len = req.content_length.unwrap_or(0);
    if len > state.max_blob_bytes {
        let _ = write_json_error(
            writer,
            413,
            "remote.body_too_large",
            "blob exceeds max_blob_bytes",
            false,
        );
        return;
    }
    if len > state.max_bytes {
        let _ = write_json_error(
            writer,
            507,
            "remote.quota_exceeded",
            "blob exceeds server max_bytes limit",
            false,
        );
        return;
    }
    let Ok(blob_key) = BlobKey::parse(key) else {
        let _ = write_json_error(writer, 400, "remote.corrupt", "bad blob key", false);
        return;
    };
    match state.store.put_blob_stream(&blob_key, len, reader) {
        Ok(outcome) => {
            state
                .metrics
                .bytes_received
                .fetch_add(len, Ordering::Relaxed);
            state.index.record_put(
                IndexedObject::cas(ObjectKind::Blob, key),
                outcome.bytes,
                None,
                &[],
            );
            let _ = state.index.maybe_evict(&state.store, state.max_bytes);
            let status = if outcome.created { 201 } else { 200 };
            let body = serde_json::to_vec(&json!({
                "v": 1,
                "key": key,
                "bytes": outcome.bytes,
                "created": outcome.created,
            }))
            .unwrap_or_default();
            let _ = write_response(writer, status, "application/json", &[], &body, false);
        }
        Err(err) => {
            let _ = write_error_from_xqua(writer, &err, false);
        }
    }
}

fn handle_put_tree<R: BufRead, W: Write>(
    req: &ParsedRequest,
    reader: &mut R,
    writer: &mut W,
    state: &ServerState,
    key: &str,
) {
    let len = req.content_length.unwrap_or(0);
    if len > MAX_TREE_BYTES as u64 {
        let _ = write_json_error(
            writer,
            413,
            "remote.body_too_large",
            "tree exceeds 16 MiB cap",
            false,
        );
        return;
    }
    if len > state.max_bytes {
        let _ = write_json_error(
            writer,
            507,
            "remote.quota_exceeded",
            "tree exceeds server max_bytes limit",
            false,
        );
        return;
    }
    let body = match read_exact_body(reader, len) {
        Ok(b) => b,
        Err(msg) => {
            let _ = write_json_error(writer, 400, "remote.protocol", &msg, false);
            return;
        }
    };
    let Ok(tree_key) = TreeHash::parse(key) else {
        let _ = write_json_error(writer, 400, "remote.corrupt", "bad tree key", false);
        return;
    };
    match state.store.put_tree(&tree_key, &body) {
        Ok(outcome) => {
            state
                .metrics
                .bytes_received
                .fetch_add(len, Ordering::Relaxed);
            state.index.record_put(
                IndexedObject::cas(ObjectKind::Tree, key),
                outcome.bytes,
                None,
                &[],
            );
            let _ = state.index.maybe_evict(&state.store, state.max_bytes);
            let status = if outcome.created { 201 } else { 200 };
            let resp = serde_json::to_vec(&json!({
                "v": 1,
                "key": key,
                "bytes": outcome.bytes,
                "created": outcome.created,
            }))
            .unwrap_or_default();
            let _ = write_response(writer, status, "application/json", &[], &resp, false);
        }
        Err(err) => {
            let _ = write_error_from_xqua(writer, &err, false);
        }
    }
}

fn handle_put_record<R: BufRead, W: Write>(
    req: &ParsedRequest,
    reader: &mut R,
    writer: &mut W,
    state: &ServerState,
    key: &str,
) {
    let len = req.content_length.unwrap_or(0);
    if len > MAX_RECORD_BYTES as u64 {
        let _ = write_json_error(
            writer,
            413,
            "remote.body_too_large",
            "record exceeds 1 MiB cap",
            false,
        );
        return;
    }
    if len > state.max_bytes {
        let _ = write_json_error(
            writer,
            507,
            "remote.quota_exceeded",
            "record exceeds server max_bytes limit",
            false,
        );
        return;
    }
    let Some(header_digest) = req
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("x-xqua-record-digest"))
        .map(|(_, v)| v.as_str())
    else {
        let _ = write_json_error(
            writer,
            400,
            "remote.corrupt",
            "missing X-Xqua-Record-Digest header",
            false,
        );
        return;
    };

    let body = match read_exact_body(reader, len) {
        Ok(b) => b,
        Err(msg) => {
            let _ = write_json_error(writer, 400, "remote.protocol", &msg, false);
            return;
        }
    };
    if let Err(err) = validate_record_payload(key, &body, Some(header_digest)) {
        let _ = write_error_from_xqua(writer, &err, false);
        return;
    }
    match state.store.put_record(key, &body) {
        Ok(outcome) => {
            state
                .metrics
                .bytes_received
                .fetch_add(len, Ordering::Relaxed);
            state.index.record_put(
                IndexedObject::cas(ObjectKind::Record, key),
                outcome.bytes,
                None,
                &[],
            );
            let _ = state.index.maybe_evict(&state.store, state.max_bytes);
            let status = if outcome.created { 201 } else { 200 };
            let resp = serde_json::to_vec(&json!({
                "v": 1,
                "key": key,
                "bytes": outcome.bytes,
                "created": outcome.created,
            }))
            .unwrap_or_default();
            let _ = write_response(writer, status, "application/json", &[], &resp, false);
        }
        Err(err) => {
            let _ = write_error_from_xqua(writer, &err, false);
        }
    }
}

fn handle_shared_route<R: BufRead, W: Write>(
    req: &ParsedRequest,
    rest: &str,
    reader: &mut R,
    writer: &mut W,
    state: &ServerState,
    is_head: bool,
) {
    let segs: Vec<&str> = rest.split('/').collect();
    let kind = match segs.first().copied() {
        Some("compile") => SharedKind::Compile,
        Some("run") => SharedKind::Run,
        _ => {
            let _ = write_json_error(
                writer,
                400,
                "remote.corrupt",
                "invalid shared kind",
                is_head,
            );
            return;
        }
    };
    match segs.as_slice() {
        [_, pre] => {
            if !is_hex64(pre) {
                let _ =
                    write_json_error(writer, 400, "remote.corrupt", "invalid shared pre", is_head);
                return;
            }
            if req.method != "GET" && !is_head {
                let _ = write_json_error(
                    writer,
                    405,
                    "remote.protocol",
                    "method not allowed",
                    is_head,
                );
                return;
            }
            match state.store.list_shared(kind, pre) {
                Ok(keys) => {
                    let body = serde_json::to_vec(&json!({
                        "v": 1,
                        "kind": kind.as_str(),
                        "pre": pre,
                        "keys": keys,
                    }))
                    .unwrap_or_default();
                    let _ = write_response(writer, 200, "application/json", &[], &body, is_head);
                }
                Err(err) => {
                    let _ = write_error_from_xqua(writer, &err, is_head);
                }
            }
        }
        [_, pre, key] => {
            if !is_hex64(pre) || !is_hex64(key) {
                let _ = write_json_error(
                    writer,
                    400,
                    "remote.corrupt",
                    "invalid shared pre or key",
                    is_head,
                );
                return;
            }
            match req.method.as_str() {
                "GET" | "HEAD" => {
                    let idx_obj = IndexedObject::shared(kind, pre, key);
                    let _pin = if is_head {
                        state.index.touch(&idx_obj);
                        None
                    } else {
                        Some(state.index.pin_read(idx_obj))
                    };
                    match state.store.get_shared(kind, pre, key) {
                        Ok(Some(env)) => {
                            let body = canonical_json(&env).unwrap_or_default();
                            state.metrics.cache_hits.fetch_add(1, Ordering::Relaxed);
                            if !is_head {
                                state
                                    .metrics
                                    .bytes_served
                                    .fetch_add(body.len() as u64, Ordering::Relaxed);
                            }
                            let _ = write_response(
                                writer,
                                200,
                                "application/json",
                                &[],
                                &body,
                                is_head,
                            );
                        }
                        Ok(None) => {
                            state.metrics.cache_misses.fetch_add(1, Ordering::Relaxed);
                            let _ = write_json_error(
                                writer,
                                404,
                                "remote.not_found",
                                "not found",
                                is_head,
                            );
                        }
                        Err(err) => {
                            let _ = write_error_from_xqua(writer, &err, is_head);
                        }
                    }
                }
                "PUT" => {
                    let len = req.content_length.unwrap_or(0);
                    if len > MAX_SHARED_ENVELOPE_BYTES as u64 {
                        let _ = write_json_error(
                            writer,
                            413,
                            "remote.body_too_large",
                            "shared envelope exceeds 256 KiB cap",
                            false,
                        );
                        return;
                    }
                    if len > state.max_bytes {
                        let _ = write_json_error(
                            writer,
                            507,
                            "remote.quota_exceeded",
                            "shared envelope exceeds server max_bytes limit",
                            false,
                        );
                        return;
                    }
                    let body = match read_exact_body(reader, len) {
                        Ok(b) => b,
                        Err(msg) => {
                            let _ = write_json_error(writer, 400, "remote.protocol", &msg, false);
                            return;
                        }
                    };
                    let env: SharedUnitEnvelope = match serde_json::from_slice(&body) {
                        Ok(e) => e,
                        Err(e) => {
                            let _ = write_json_error(
                                writer,
                                400,
                                "remote.corrupt",
                                &format!("invalid shared envelope JSON: {e}"),
                                false,
                            );
                            return;
                        }
                    };
                    if let Err(err) = verify_shared_envelope(&env, kind, pre, key) {
                        let _ = write_error_from_xqua(writer, &err, false);
                        return;
                    }
                    match state.store.put_shared(&env) {
                        Ok(outcome) => {
                            state
                                .metrics
                                .bytes_received
                                .fetch_add(len, Ordering::Relaxed);
                            state.index.record_put(
                                IndexedObject::shared(kind, pre, key),
                                outcome.bytes,
                                Some((kind, pre)),
                                &outcome.pruned_shared,
                            );
                            let _ = state.index.maybe_evict(&state.store, state.max_bytes);
                            let status = if outcome.created { 201 } else { 200 };
                            let resp = serde_json::to_vec(&json!({
                                "v": 1,
                                "key": key,
                                "bytes": outcome.bytes,
                                "created": outcome.created,
                            }))
                            .unwrap_or_default();
                            let _ = write_response(
                                writer,
                                status,
                                "application/json",
                                &[],
                                &resp,
                                false,
                            );
                        }
                        Err(err) => {
                            let _ = write_error_from_xqua(writer, &err, false);
                        }
                    }
                }
                _ => {
                    let _ = write_json_error(
                        writer,
                        405,
                        "remote.protocol",
                        "method not allowed",
                        is_head,
                    );
                }
            }
        }
        _ => {
            let _ = write_json_error(writer, 404, "remote.not_found", "unknown route", is_head);
        }
    }
}

fn read_exact_body<R: Read>(reader: &mut R, len: u64) -> std::result::Result<Vec<u8>, String> {
    let size = usize::try_from(len).map_err(|_| "Content-Length overflows usize".to_string())?;
    let mut buf = vec![0u8; size];
    reader
        .read_exact(&mut buf)
        .map_err(|e| format!("premature EOF reading HTTP body: {e}"))?;
    Ok(buf)
}

fn write_error_from_xqua<W: Write>(writer: &mut W, err: &Error, is_head: bool) -> io::Result<()> {
    let status = match err.code.as_str() {
        "remote.hash_mismatch" | "remote.corrupt" => 400,
        "remote.body_too_large" => 413,
        "remote.quota_exceeded" => 507,
        "remote.unauthorized" => 401,
        "remote.forbidden" | "remote.read_only" => 403,
        "remote.not_found" => 404,
        _ => 500,
    };
    write_json_error(writer, status, &err.code, &err.message, is_head)
}

fn write_json_error<W: Write>(
    writer: &mut W,
    status: u16,
    code: &str,
    message: &str,
    is_head: bool,
) -> io::Result<()> {
    let body = serde_json::to_vec(&json!({
        "v": 1,
        "code": code,
        "message": message,
    }))
    .unwrap_or_default();
    write_response(writer, status, "application/json", &[], &body, is_head)
}

fn write_response<W: Write>(
    writer: &mut W,
    status: u16,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
    is_head: bool,
) -> io::Result<()> {
    let reason = reason_phrase(status);
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nConnection: close\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    writer.write_all(head.as_bytes())?;
    if !is_head && !body.is_empty() {
        writer.write_all(body)?;
    }
    writer.flush()
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        411 => "Length Required",
        413 => "Payload Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        507 => "Insufficient Storage",
        _ => "Error",
    }
}

fn render_ui_html(state: &ServerState) -> String {
    let s = state.stats();
    let mode = if state.read_only || (state.write_token.is_none() && state.read_token.is_some()) {
        "read-only"
    } else {
        "read-write"
    };
    let read_auth = if state.read_token.is_some() {
        "bearer required"
    } else {
        "open"
    };
    let write_auth = if state.read_only {
        "disabled"
    } else if state.write_token.is_some() {
        "bearer required"
    } else if state.read_token.is_some() {
        "disabled (read token only)"
    } else {
        "open"
    };
    format!(
        "<!DOCTYPE html>
<html lang=\"en\">
<head>
<meta charset=\"utf-8\">
<title>xqua remote CAS server</title>
<style>
body {{ font-family: ui-monospace, monospace; background: #0f172a; color: #e2e8f0; margin: 2rem; }}
h1 {{ font-size: 1.25rem; color: #38bdf8; }}
table {{ border-collapse: collapse; width: 100%; max-width: 36rem; margin-top: 1rem; }}
th, td {{ text-align: left; padding: 0.4rem 0.6rem; border-bottom: 1px solid #1e293b; }}
th {{ color: #94a3b8; font-weight: 600; }}
</style>
</head>
<body>
<h1>xqua remote CAS server (v{})</h1>
<p>Protocol: xqua-remote-v1 | Capabilities: cas-v1, shared-v1 | Mode: {mode}</p>
<table>
<tr><th>Read Auth</th><td>{read_auth}</td></tr>
<tr><th>Write Auth</th><td>{write_auth}</td></tr>
<tr><th>Uptime</th><td>{} s</td></tr>
<tr><th>Used Bytes</th><td>{} / {}</td></tr>
<tr><th>Blobs</th><td>{}</td></tr>
<tr><th>Trees</th><td>{}</td></tr>
<tr><th>Records</th><td>{}</td></tr>
<tr><th>Shared Units</th><td>{}</td></tr>
<tr><th>Requests Total</th><td>{}</td></tr>
<tr><th>Cache Hits / Misses</th><td>{} / {}</td></tr>
<tr><th>Bytes Served / Received</th><td>{} / {}</td></tr>
<tr><th>Evictions</th><td>{}</td></tr>
</table>
</body>
</html>
",
        env!("CARGO_PKG_VERSION"),
        s.uptime_secs,
        s.used_bytes,
        s.max_bytes,
        s.blobs,
        s.trees,
        s.records,
        s.shared_entries,
        s.requests_total,
        s.cache_hits,
        s.cache_misses,
        s.bytes_served,
        s.bytes_received,
        s.evictions,
    )
}

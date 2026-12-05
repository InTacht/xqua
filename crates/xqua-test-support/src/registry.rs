//! A std-only HTTP/1.1 fixture registry for tests and the toolchain e2e.
//!
//! Unit tests start it with explicit entries; the e2e binary serves a
//! directory tree. Every request is logged so a test can assert that a cache
//! hit made no request.

use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

/// One response the server can serve.
#[derive(Clone, Debug, Default)]
pub struct RegistryEntry {
    /// The request path, including a leading slash.
    pub path: String,
    /// The response body.
    pub body: Vec<u8>,
    /// The status to return.
    pub status: u16,
    /// An `ETag` and the value `If-None-Match` is compared against.
    pub etag: Option<String>,
    /// A `Last-Modified` value.
    pub last_modified: Option<String>,
    /// A delay before the response.
    pub delay_ms: u64,
    /// A `Location` for a 302 response.
    pub redirect_to: Option<String>,
    /// Send the declared `Content-Length` but only part of the body.
    pub truncate: bool,
    /// Count this request as an in-flight download for concurrency assertions.
    pub concurrent: bool,
}

impl RegistryEntry {
    /// A 200 entry with a body.
    pub fn new(path: impl Into<String>, body: impl Into<Vec<u8>>) -> Self {
        RegistryEntry {
            path: path.into(),
            body: body.into(),
            status: 200,
            ..RegistryEntry::default()
        }
    }
}

/// One logged request.
#[derive(Clone, Debug)]
pub struct RequestLog {
    /// The request method.
    pub method: String,
    /// The request path and query.
    pub path: String,
    /// The request headers.
    pub headers: Vec<(String, String)>,
}

impl RequestLog {
    /// One header value, case-insensitively.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

struct Shared {
    entries: BTreeMap<String, RegistryEntry>,
    log: Vec<RequestLog>,
    shutdown: AtomicBool,
    active_downloads: usize,
    max_downloads: usize,
}

/// A running fixture registry.
pub struct RegistryServer {
    addr: SocketAddr,
    shared: Arc<Mutex<Shared>>,
    stopped: bool,
}

impl RegistryServer {
    /// Bind `127.0.0.1:0` and serve `entries` from a background thread.
    pub fn start(entries: Vec<RegistryEntry>) -> std::io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let mut map = BTreeMap::new();
        for entry in entries {
            map.insert(entry.path.clone(), entry);
        }
        let shared = Arc::new(Mutex::new(Shared {
            entries: map,
            log: Vec::new(),
            shutdown: AtomicBool::new(false),
            active_downloads: 0,
            max_downloads: 0,
        }));
        let worker = Arc::clone(&shared);
        thread::Builder::new()
            .name("fixture-registry".to_string())
            .spawn(move || accept_loop(listener, worker, true))?;
        Ok(RegistryServer {
            addr,
            shared,
            stopped: false,
        })
    }

    /// The base URL, with a trailing slash.
    pub fn url(&self) -> String {
        format!("http://{}/", self.addr)
    }

    /// The bound port.
    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    /// Insert or replace one entry after start.
    pub fn set_entry(&self, entry: RegistryEntry) {
        self.shared
            .lock()
            .expect("registry")
            .entries
            .insert(entry.path.clone(), entry);
    }

    /// Every request seen so far.
    pub fn requests(&self) -> Vec<RequestLog> {
        self.shared.lock().expect("registry log").log.clone()
    }

    /// How many requests matched `prefix`.
    pub fn count(&self, prefix: &str) -> usize {
        self.requests()
            .iter()
            .filter(|request| request.path.starts_with(prefix))
            .count()
    }

    /// Clear the request log.
    pub fn clear(&self) {
        self.shared.lock().expect("registry log").log.clear();
    }

    /// The high-water mark of concurrent download-marked requests.
    pub fn max_concurrent_downloads(&self) -> usize {
        self.shared.lock().expect("registry").max_downloads
    }
}

/// Tracks one in-flight download for a concurrency assertion.
struct ActiveDownload {
    shared: Arc<Mutex<Shared>>,
}

impl ActiveDownload {
    fn begin(shared: &Arc<Mutex<Shared>>) -> Self {
        {
            let mut state = shared.lock().expect("registry");
            state.active_downloads += 1;
            if state.active_downloads > state.max_downloads {
                state.max_downloads = state.active_downloads;
            }
        }
        ActiveDownload {
            shared: Arc::clone(shared),
        }
    }
}

impl Drop for ActiveDownload {
    fn drop(&mut self) {
        let mut state = self.shared.lock().expect("registry");
        state.active_downloads = state.active_downloads.saturating_sub(1);
    }
}

impl Drop for RegistryServer {
    fn drop(&mut self) {
        if !self.stopped {
            self.shared
                .lock()
                .expect("registry")
                .shutdown
                .store(true, Ordering::SeqCst);
            // Wake the non-blocking accept loop.
            let _ = TcpStream::connect(self.addr);
            self.stopped = true;
        }
    }
}

fn accept_loop(listener: TcpListener, shared: Arc<Mutex<Shared>>, stop_on_flag: bool) {
    loop {
        if stop_on_flag
            && shared
                .lock()
                .expect("registry")
                .shutdown
                .load(Ordering::SeqCst)
        {
            break;
        }
        match listener.accept() {
            Ok((stream, _)) => {
                let shared = Arc::clone(&shared);
                let _ = thread::Builder::new()
                    .name("fixture-registry-conn".to_string())
                    .spawn(move || {
                        let _ = handle(stream, &shared);
                    });
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(_) => break,
        }
    }
}

fn handle(stream: TcpStream, shared: &Arc<Mutex<Shared>>) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    reader.read_line(&mut request_line)?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();
    let mut headers = Vec::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_string(), value.trim().to_string()));
        }
    }
    let path = target.split('?').next().unwrap_or(&target).to_string();
    let entry = {
        let mut shared = shared.lock().expect("registry");
        shared.log.push(RequestLog {
            method,
            path: target.clone(),
            headers: headers.clone(),
        });
        shared.entries.get(&path).cloned()
    };
    let Some(entry) = entry else {
        return write_response(stream, 404, b"not found", &[], false, &[]);
    };
    let _download = entry.concurrent.then(|| ActiveDownload::begin(shared));
    if entry.delay_ms > 0 {
        thread::sleep(Duration::from_millis(entry.delay_ms));
    }
    // Conditional GET: an ETag match is a 304 that reuses the cached body.
    if let Some(etag) = &entry.etag
        && headers
            .iter()
            .any(|(name, value)| name.eq_ignore_ascii_case("if-none-match") && value == etag)
    {
        let extra = vec![("ETag".to_string(), etag.clone())];
        return write_response(stream, 304, b"", &extra, false, b"");
    }
    if let Some(modified) = &entry.last_modified
        && headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("if-modified-since") && value == modified
        })
    {
        let extra = vec![("Last-Modified".to_string(), modified.clone())];
        return write_response(stream, 304, b"", &extra, false, b"");
    }
    let extra = build_headers(&entry, &headers);
    if let Some(location) = &entry.redirect_to {
        let mut headers = extra;
        headers.push(("Location".to_string(), location.clone()));
        return write_response(stream, 302, b"", &headers, entry.truncate, &entry.body);
    }
    write_response(
        stream,
        entry.status,
        &entry.body,
        &extra,
        entry.truncate,
        &entry.body,
    )
}

fn build_headers(
    entry: &RegistryEntry,
    request_headers: &[(String, String)],
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Some(etag) = &entry.etag {
        out.push(("ETag".to_string(), etag.clone()));
    }
    if let Some(modified) = &entry.last_modified {
        out.push(("Last-Modified".to_string(), modified.clone()));
    }
    out.push((
        "Content-Type".to_string(),
        "application/octet-stream".to_string(),
    ));
    out.push(("Connection".to_string(), "close".to_string()));
    // Handled by the caller; kept here so tests can set either.
    let _ = request_headers;
    out
}

fn write_response(
    mut stream: TcpStream,
    status: u16,
    body: &[u8],
    headers: &[(String, String)],
    truncate: bool,
    full_body: &[u8],
) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        302 => "Found",
        304 => "Not Modified",
        404 => "Not Found",
        410 => "Gone",
        451 => "Unavailable For Legal Reasons",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Status",
    };
    let mut head = format!("HTTP/1.1 {status} {reason}\r\n");
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    stream.write_all(head.as_bytes())?;
    if truncate {
        let cut = full_body.len() / 2;
        stream.write_all(&full_body[..cut])?;
    } else if status != 304 {
        stream.write_all(body)?;
    }
    stream.flush()?;
    Ok(())
}

/// Serve a directory tree blocking forever. Used by the e2e binary: a request
/// path maps to `root/<path>`, a missing file is 404, and each request is
/// appended to `log`.
pub fn serve_directory(root: &Path, addr: &str, log: &Path) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr)?;
    for stream in listener.incoming() {
        let mut stream = match stream {
            Ok(stream) => stream,
            Err(_) => continue,
        };
        let root = root.to_path_buf();
        let log = log.to_path_buf();
        let _ = thread::Builder::new()
            .name("fixture-registry-dir".to_string())
            .spawn(move || {
                if let Err(error) = handle_directory(&mut stream, &root, &log) {
                    eprintln!("registry-fixture: {error}");
                }
            });
    }
    Ok(())
}

fn handle_directory(stream: &mut TcpStream, root: &Path, log: &Path) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    reader.read_line(&mut request_line)?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("/");
    let path = target.split('?').next().unwrap_or(target);
    if let Some(parent) = log.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let mut line = format!("{method} {target}\n");
    let mut headers = Vec::new();
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header)? == 0 {
            break;
        }
        if header == "\r\n" || header == "\n" {
            break;
        }
        if let Some((name, value)) = header.split_once(':') {
            headers.push((name.trim().to_lowercase(), value.trim().to_string()));
        }
        line.push_str(&header);
    }
    let _ = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log)
        .and_then(|mut file| file.write_all(line.as_bytes()));
    let relative = path.trim_start_matches('/');
    let relative = relative.replace("%2B", "+").replace("%23", "#");
    let file = root.join(relative);
    // A `.location` sidecar makes a 302 without touching the body.
    if let Ok(location) = std::fs::read_to_string(file.with_extension("location")) {
        let head = format!(
            "HTTP/1.1 302 Found\r\nLocation: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            location.trim()
        );
        stream.write_all(head.as_bytes())?;
        return stream.flush();
    }
    let body = std::fs::read(&file).ok();
    // Conditional: a `.etag` sidecar holds the ETag.
    let etag = std::fs::read_to_string(file.with_extension("etag"))
        .ok()
        .map(|text| text.trim().to_string());
    if let (Some(etag), Some(header)) = (
        etag.as_deref(),
        headers
            .iter()
            .find(|(name, _)| name == "if-none-match")
            .map(|(_, value)| value.as_str()),
    ) && header == etag
    {
        let head = format!(
            "HTTP/1.1 304 Not Modified\r\nETag: {etag}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(head.as_bytes())?;
        return stream.flush();
    }
    match body {
        Some(body) => {
            let mut head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n",
                body.len()
            );
            if let Some(etag) = etag {
                head.push_str(&format!("ETag: {etag}\r\n"));
            }
            // A sidecar `.status` overrides the status, and `.location` makes
            // a redirect.
            let status = std::fs::read_to_string(file.with_extension("status"))
                .ok()
                .and_then(|text| text.trim().parse::<u16>().ok());
            if let Some(status) = status {
                head = format!(
                    "HTTP/1.1 {status} Status\r\nContent-Length: {}\r\nConnection: close\r\n",
                    body.len()
                );
            }
            head.push_str("\r\n");
            stream.write_all(head.as_bytes())?;
            stream.write_all(&body)?;
        }
        None => {
            let head = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            stream.write_all(head.as_bytes())?;
        }
    }
    stream.flush()
}

/// Copy one entry's body to a reader-shaped helper, for tests that need it.
pub fn body_reader(entry: &RegistryEntry) -> Box<dyn Read> {
    Box::new(std::io::Cursor::new(entry.body.clone()))
}

/// A convenience root path for the e2e fixture files.
pub fn directory_root(tag: &str) -> PathBuf {
    crate::scratch(tag)
}

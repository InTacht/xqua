//! A small GitHub on a loopback address, for tests.

use std::{
    io::{BufRead as _, BufReader},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::JoinHandle,
};

use xqua_home::MapEnv;

use super::*;

pub(crate) struct Request {
    pub(crate) method: String,
    /// Path and query.
    pub(crate) path: String,
    pub(crate) auth: String,
    pub(crate) etag: Option<String>,
    pub(crate) agent: String,
    pub(crate) body: Value,
}

#[derive(Clone)]
pub(crate) struct Reply {
    pub(crate) status: u16,
    headers: Vec<(&'static str, String)>,
    body: Vec<u8>,
}

pub(crate) fn reply(status: u16, body: Value) -> Reply {
    Reply {
        status,
        headers: Vec::new(),
        body: if status == 204 {
            Vec::new()
        } else {
            body.to_string().into_bytes()
        },
    }
}

/// A file.
pub(crate) fn file(body: Vec<u8>) -> Reply {
    Reply {
        status: 200,
        headers: Vec::new(),
        body,
    }
}

impl Reply {
    pub(crate) fn with(mut self, name: &'static str, value: impl ToString) -> Self {
        self.headers.push((name, value.to_string()));
        self
    }

    pub(crate) fn calls(self, left: u32, reset_at: u64) -> Self {
        self.with("X-RateLimit-Limit", 5000)
            .with("X-RateLimit-Remaining", left)
            .with("X-RateLimit-Reset", reset_at)
    }
}

/// Gets the path of each request and returns GitHub's time in Unix seconds.
pub(crate) type Hook = Box<dyn Fn(&str) -> u64 + Send>;

/// Answers `(method, path with query)`. Unknown paths get 404.
pub(crate) type Routes = BTreeMap<(&'static str, String), Reply>;

pub(crate) struct Server {
    pub(crate) address: SocketAddr,
    pub(crate) routes: Arc<Mutex<Routes>>,
    log: Arc<Mutex<Vec<Request>>>,
    hook: Arc<Mutex<Option<Hook>>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Server {
    pub(crate) fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address");
        let routes = Arc::new(Mutex::new(Routes::new()));
        let log = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let hook = Arc::new(Mutex::new(None::<Hook>));
        let hooked = Arc::clone(&hook);
        let (served, seen, ended) = (Arc::clone(&routes), Arc::clone(&log), Arc::clone(&stop));
        let thread = std::thread::spawn(move || {
            for stream in listener.incoming() {
                if ended.load(Ordering::SeqCst) {
                    return;
                }
                let mut stream = stream.expect("connection");
                let request = read_request(&stream);
                let secret = request.auth.trim_start_matches("Bearer ");
                let own = format!("{secret}|{}", request.path);
                let found = [&own, &request.path]
                    .into_iter()
                    .find_map(|path| find(&lock(&served), &request.method, path));
                let mut reply = found.unwrap_or_else(|| reply(404, json!({})));
                let unchanged = |(name, value): &(&str, String)| {
                    *name == "ETag" && Some(value) == request.etag.as_ref()
                };
                if reply.headers.iter().any(unchanged) {
                    reply.status = 304;
                    reply.body.clear();
                }
                if let Some(hook) = &*lock(&hooked) {
                    reply = reply.with("Date", http_date(hook(&request.path)));
                }
                lock(&seen).push(request);
                let mut text = format!(
                    "HTTP/1.1 {} Status\r\nConnection: close\r\nContent-Length: {}\r\n",
                    reply.status,
                    reply.body.len()
                );
                for (name, value) in &reply.headers {
                    text.push_str(&format!("{name}: {value}\r\n"));
                }
                text.push_str("\r\n");
                stream.write_all(text.as_bytes()).expect("answer");
                // A client that refuses the size stops reading.
                let _ = stream.write_all(&reply.body);
            }
        });
        Self {
            address,
            routes,
            log,
            hook,
            stop,
            thread: Some(thread),
        }
    }

    pub(crate) fn hook(&self, hook: Hook) {
        *lock(&self.hook) = Some(hook);
    }

    pub(crate) fn set(&self, method: &'static str, path: impl Into<String>, reply: Reply) {
        lock(&self.routes).insert((method, path.into()), reply);
    }

    /// Serve `reply` for the token `secret` only.
    pub(crate) fn set_for(&self, secret: &str, path: &str, reply: Reply) {
        self.set("GET", format!("{secret}|{path}"), reply);
    }

    /// Serve one full page of a list.
    pub(crate) fn list(&self, path: &str, key: &str, items: Value) {
        self.set("GET", first_page(path), reply(200, json!({ key: items })));
    }

    pub(crate) fn github<'a>(&self, clock: &'a dyn Clock) -> Github<'a> {
        let env = MapEnv::new().with_var(API_VARIABLE, format!("http://{}", self.address));
        Github::new(&env, clock).expect("client")
    }

    pub(crate) fn take_log(&self) -> Vec<Request> {
        std::mem::take(&mut *lock(&self.log))
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.address);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn find(routes: &Routes, method: &str, path: &str) -> Option<Reply> {
    let mut routes = routes.iter();
    routes
        .find(|((m, p), _)| *m == method && p == path)
        .map(|(_, reply)| reply.clone())
}

fn read_request(stream: &TcpStream) -> Request {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).expect("request line");
    let mut words = line.split(' ').map(String::from);
    let (method, path) = (words.next().expect("method"), words.next().expect("path"));
    let mut headers = BTreeMap::new();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).expect("header");
        let Some((name, value)) = line.trim().split_once(':') else {
            break;
        };
        headers.insert(name.to_ascii_lowercase(), value.trim().to_string());
    }
    let length = headers
        .get("content-length")
        .map_or(0, |n| n.parse().expect("length"));
    let mut body = vec![0; length];
    reader.read_exact(&mut body).expect("body");
    Request {
        method,
        path,
        auth: headers.remove("authorization").unwrap_or_default(),
        etag: headers.remove("if-none-match"),
        agent: headers.remove("user-agent").unwrap_or_default(),
        body: serde_json::from_slice(&body).unwrap_or(Value::Null),
    }
}

/// A time on 2023-11-14 or one of the days after it.
pub(crate) fn iso(seconds: u64) -> String {
    let day = 1_699_920_000; // 2023-11-14
    let rest = seconds.max(day) - day;
    let (hour, minute) = (rest / 3600, rest / 60);
    format!(
        "2023-11-{:02}T{:02}:{:02}:{:02}Z",
        14 + hour / 24,
        hour % 24,
        minute % 60,
        rest % 60
    )
}

/// The same time as a header has it.
fn http_date(seconds: u64) -> String {
    let iso = iso(seconds);
    format!("Tue, {} Nov 2023 {} GMT", &iso[8..10], &iso[11..19])
}

pub(crate) fn first_page(path: &str) -> String {
    let separator = if path.contains('?') { '&' } else { '?' };
    format!("{path}{separator}per_page=100&page=1")
}

pub(crate) fn org(name: &str, id: u64) -> GithubOrg {
    GithubOrg {
        org: name.to_string(),
        app_id: id,
        installation_id: id,
        group: "Default".to_string(),
        private_group: None,
        public_group: None,
        max_jobs: None,
    }
}

pub(crate) fn token(name: &str) -> Token {
    Token {
        org: name.to_string(),
        secret: Secret::new(format!("secret-{name}")),
        expires_at: u64::MAX,
    }
}

pub(crate) fn repo(name: &str, private: bool) -> Value {
    json!({"full_name": name, "private": private, "size": 1})
}

pub(crate) fn run(id: u64) -> Value {
    json!({"id": id, "path": ".github/workflows/ci.yml@main", "referenced_workflows": [], "event": "push",
           "repository": {"id": 1}, "head_repository": {"id": 1}})
}

pub(crate) fn job(id: u64, status: &str, labels: &[&str]) -> Value {
    json!({"id": id, "status": status, "created_at": "2026-12-26T10:00:00Z", "labels": labels})
}

pub(crate) fn token_reply(text: &str, expires_at: &str) -> Reply {
    reply(201, json!({"token": text, "expires_at": expires_at}))
}

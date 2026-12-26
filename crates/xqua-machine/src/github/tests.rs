//! Tests against a small HTTP server on a loopback address.

use std::{
    io::{BufRead as _, BufReader, Write as _},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::JoinHandle,
};

use xqua_home::MapEnv;
use xqua_os_sim::SimClock;

use super::*;

struct Request {
    method: String,
    /// Path and query.
    path: String,
    auth: String,
    etag: Option<String>,
    agent: String,
    body: Value,
}

#[derive(Clone)]
struct Reply {
    status: u16,
    headers: Vec<(&'static str, String)>,
    body: String,
}

fn reply(status: u16, body: Value) -> Reply {
    Reply {
        status,
        headers: Vec::new(),
        body: if status == 204 {
            String::new()
        } else {
            body.to_string()
        },
    }
}

impl Reply {
    fn with(mut self, name: &'static str, value: impl ToString) -> Self {
        self.headers.push((name, value.to_string()));
        self
    }

    fn calls(self, left: u32, reset_at: u64) -> Self {
        self.with("X-RateLimit-Limit", 5000)
            .with("X-RateLimit-Remaining", left)
            .with("X-RateLimit-Reset", reset_at)
    }
}

/// Answers `(method, path with query)`. Unknown paths get 404.
type Routes = BTreeMap<(&'static str, String), Reply>;

struct Server {
    address: SocketAddr,
    routes: Arc<Mutex<Routes>>,
    log: Arc<Mutex<Vec<Request>>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Server {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address");
        let routes = Arc::new(Mutex::new(Routes::new()));
        let log = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (served, seen, ended) = (Arc::clone(&routes), Arc::clone(&log), Arc::clone(&stop));
        let thread = std::thread::spawn(move || {
            for stream in listener.incoming() {
                if ended.load(Ordering::SeqCst) {
                    return;
                }
                let mut stream = stream.expect("connection");
                let request = read_request(&stream);
                let key = (request.method.as_str(), request.path.clone());
                let found = lock(&served)
                    .iter()
                    .find(|((method, path), _)| (*method, path) == (key.0, &key.1))
                    .map(|(_, reply)| reply.clone());
                let mut reply = found.unwrap_or_else(|| reply(404, json!({})));
                let unchanged = |(name, value): &(&str, String)| {
                    *name == "ETag" && Some(value) == request.etag.as_ref()
                };
                if reply.headers.iter().any(unchanged) {
                    reply.status = 304;
                    reply.body.clear();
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
                text.push_str(&reply.body);
                stream.write_all(text.as_bytes()).expect("answer");
            }
        });
        Self {
            address,
            routes,
            log,
            stop,
            thread: Some(thread),
        }
    }

    fn set(&self, method: &'static str, path: impl Into<String>, reply: Reply) {
        lock(&self.routes).insert((method, path.into()), reply);
    }

    /// Serve one full page of a list.
    fn list(&self, path: &str, key: &str, items: Value) {
        self.set("GET", first_page(path), reply(200, json!({ key: items })));
    }

    fn github<'a>(&self, clock: &'a SimClock) -> Github<'a> {
        let env = MapEnv::new().with_var(API_VARIABLE, format!("http://{}", self.address));
        Github::new(&env, clock).expect("client")
    }

    fn take_log(&self) -> Vec<Request> {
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

fn first_page(path: &str) -> String {
    let separator = if path.contains('?') { '&' } else { '?' };
    format!("{path}{separator}per_page=100&page=1")
}

fn org(name: &str, id: u64) -> GithubOrg {
    GithubOrg {
        org: name.to_string(),
        app_id: id,
        installation_id: id,
        group: "Default".to_string(),
        max_jobs: None,
    }
}

fn token(name: &str) -> Token {
    Token {
        org: name.to_string(),
        secret: Secret::new(format!("secret-{name}")),
        expires_at: u64::MAX,
    }
}

fn everything() -> Group {
    Group {
        id: 1,
        repos: None,
        public_allowed: true,
        workflows: None,
    }
}

fn config() -> MachineConfig {
    MachineConfig {
        id: "0a1b2c3d".to_string(),
        name: "m".to_string(),
        pool: "mini".to_string(),
        jobs: 1,
        job_minutes: 120,
        tools: vec!["rust".to_string()],
        github: Vec::new(),
    }
}

fn labels() -> Vec<String> {
    config().labels(Trust::Public, &[]).expect("labels")
}

fn repo(name: &str, private: bool) -> Value {
    json!({"full_name": name, "private": private, "size": 1})
}

fn run(id: u64) -> Value {
    json!({"id": id, "path": ".github/workflows/ci.yml@main", "referenced_workflows": [], "event": "push",
           "repository": {"id": 1}, "head_repository": {"id": 1}})
}

fn job(id: u64, status: &str, labels: &[&str]) -> Value {
    json!({"id": id, "status": status, "created_at": "2026-12-26T10:00:00Z", "labels": labels})
}

/// One queued run with the queued job `id` in the repository `name`.
fn add_queued(server: &Server, name: &str, id: u64) {
    let runs = format!("/repos/{name}/actions/runs");
    server.list(
        &format!("{runs}?status=queued"),
        "workflow_runs",
        json!([run(id)]),
    );
    server.list(
        &format!("{runs}?status=in_progress"),
        "workflow_runs",
        json!([]),
    );
    let jobs = json!([job(id, "queued", &["rust"])]);
    server.list(&format!("{runs}/{id}/jobs?filter=latest"), "jobs", jobs);
}

fn ids(poll: &Poll) -> Vec<u64> {
    poll.jobs.iter().map(|job| job.job_id).collect()
}

fn token_reply(text: &str, expires_at: &str) -> Reply {
    reply(201, json!({"token": text, "expires_at": expires_at}))
}

#[test]
fn jwt_has_rs256_header_and_claims() {
    let jwt = app_jwt(123, test_key::pem().as_bytes(), 1_000_000).expect("jwt");
    let parts: Vec<_> = jwt.split('.').collect();
    assert_eq!(parts.len(), 3);
    let decode =
        |part: &str| base64_decode(&part.replace('-', "+").replace('_', "/")).expect("base64");
    let json = |part| serde_json::from_slice::<Value>(&decode(part)).expect("json");
    assert_eq!(json(parts[0]), json!({"alg": "RS256", "typ": "JWT"}));
    assert_eq!(
        json(parts[1]),
        json!({"iss": 123, "iat": 999_940, "exp": 1_000_540})
    );
    let der = pem_to_der(test_key::pem().as_bytes()).expect("der");
    let key = signature::RsaKeyPair::from_der(&der).expect("key");
    signature::UnparsedPublicKey::new(
        &signature::RSA_PKCS1_2048_8192_SHA256,
        key.public().as_ref(),
    )
    .verify(
        format!("{}.{}", parts[0], parts[1]).as_bytes(),
        &decode(parts[2]),
    )
    .expect("signature");

    let damaged = test_key::pem().replacen("MII", "MIJ", 1);
    for bad in ["", "secret-text", &damaged] {
        let error = app_jwt(123, bad.as_bytes(), 1_000_000).expect_err("bad key");
        assert_eq!(error.code, "machine.bad_key");
        assert!(!error.message.contains("secret-text"), "{error}");
    }
}

#[test]
fn base64_and_time_match_known_values() {
    for (plain, coded) in [
        ("", ""),
        ("f", "Zg"),
        ("fo", "Zm8"),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg"),
    ] {
        assert_eq!(base64url(plain.as_bytes()), coded);
        assert_eq!(base64_decode(coded).as_deref(), Some(plain.as_bytes()));
    }
    assert_eq!(base64url(&[0xfb, 0xff]), "-_8");
    assert_eq!(base64_decode("+/8=\n"), Some(vec![0xfb, 0xff]));
    assert_eq!(base64_decode("a b!"), None);

    assert_eq!(unix_seconds("1970-01-01T00:00:00Z"), Some(0));
    assert_eq!(unix_seconds("2000-02-29T12:00:00Z"), Some(951_825_600));
    assert_eq!(
        unix_seconds("2026-12-26T10:00:00.123Z"),
        Some(1_798_279_200)
    );
    for bad in [
        "",
        "2026-12-26",
        "2026-13-01T00:00:00Z",
        "1970-01-01T00:00:00+01:00",
    ] {
        assert_eq!(unix_seconds(bad), None, "{bad}");
    }
}

#[test]
fn token_is_reused_until_near_expiry() {
    let server = Server::start();
    // The clock starts at 2023-11-14T22:13:20Z.
    let clock = SimClock::new();
    let github = server.github(&clock);
    let path = "/app/installations/7/access_tokens";
    server.set("POST", path, token_reply("one", "2023-11-14T23:13:20Z"));
    let pem = test_key::pem().as_bytes();
    let get = || github.installation_token(&org("a", 7), pem).expect("token");
    assert_eq!(get().secret.expose(), "one");
    clock.advance_ms(54 * 60 * 1000);
    assert_eq!(get().secret.expose(), "one");
    let log = server.take_log();
    assert_eq!(log.len(), 1);
    assert!(
        log[0].auth.starts_with("Bearer eyJ"),
        "a JWT asks for the token"
    );
    assert!(log[0].agent.starts_with("xqua/"));

    server.set("POST", path, token_reply("two", "2023-11-15T00:13:20Z"));
    clock.advance_ms(2 * 60 * 1000);
    assert_eq!(get().secret.expose(), "two");
}

#[test]
fn tokens_of_two_orgs_are_never_mixed() {
    let server = Server::start();
    let clock = SimClock::new();
    let github = server.github(&clock);
    let pem = test_key::pem().as_bytes();
    let mut tokens = Vec::new();
    for (name, id) in [("a", 1), ("b", 2)] {
        let path = format!("/app/installations/{id}/access_tokens");
        server.set(
            "POST",
            path,
            token_reply(&format!("secret-{name}"), "2999-01-01T00:00:00Z"),
        );
        tokens.push(
            github
                .installation_token(&org(name, id), pem)
                .expect("token"),
        );
    }
    server.take_log();

    // This path is the same for every organization, and so is the ETag here.
    let path = "/installation/repositories";
    let page =
        |name: &str| reply(200, json!({"repositories": [repo(name, true)]})).with("ETag", "\"x\"");
    for (token, name) in tokens.iter().zip(["a", "b"]) {
        let full_name = format!("{name}/r");
        server.set("GET", first_page(path), page(&full_name));
        add_queued(&server, &full_name, 5);
        let poll = github
            .waiting_jobs(token, name, &everything(), &config())
            .expect("poll");
        assert_eq!(poll.jobs[0].org, name);
        assert_eq!(poll.jobs[0].repo, full_name);
        for request in server.take_log() {
            assert_eq!(request.auth, format!("Bearer secret-{name}"));
            assert_eq!(request.etag, None);
        }
    }

    // A token of another organization is refused before any request.
    let request = JitRequest {
        name: "n".to_string(),
        runner_group_id: 1,
        labels: labels(),
    };
    let codes = [
        github.group(&tokens[0], "b", "Default").map(|_| ()),
        github
            .waiting_jobs(&tokens[0], "b", &everything(), &config())
            .map(|_| ()),
        github.jit_config(&tokens[0], "b", &request).map(|_| ()),
        github.runners(&tokens[0], "b").map(|_| ()),
        github.delete_runner(&tokens[0], "b", 1).map(|_| ()),
    ]
    .map(|result| result.expect_err("mixed").code);
    assert_eq!(codes, ["machine.wrong_token"; 5]);
    assert!(server.take_log().is_empty());
}

#[test]
fn waiting_jobs_include_queued_jobs_of_running_runs() {
    let server = Server::start();
    let clock = SimClock::new();
    let github = server.github(&clock);
    let gone = json!({"full_name": "o/old", "private": true, "archived": true});
    let repos = json!([repo("o/r", true), gone, repo("o/deleted", true)]);
    server.list("/installation/repositories", "repositories", repos);
    let runs = "/repos/o/r/actions/runs";
    // Run 1 started between the two requests and is in both lists.
    server.list(
        &format!("{runs}?status=queued"),
        "workflow_runs",
        json!([run(1)]),
    );
    server.list(
        &format!("{runs}?status=in_progress"),
        "workflow_runs",
        json!([run(1), run(2)]),
    );
    let own = ["MINI-private"];
    let first = json!([job(10, "queued", &own)]);
    let second = json!([
        job(20, "completed", &own),
        job(21, "in_progress", &own),
        job(22, "queued", &own),
        job(23, "waiting", &own),
        job(24, "queued", &["ubuntu-latest"]),
        job(25, "queued", &["mini-private", "android"]),
    ]);
    server.list(&format!("{runs}/1/jobs?filter=latest"), "jobs", first);
    server.list(&format!("{runs}/2/jobs?filter=latest"), "jobs", second);

    let poll = github
        .waiting_jobs(&token("o"), "o", &everything(), &config())
        .expect("poll");
    assert_eq!(ids(&poll), [10, 22, 25]);
    assert_eq!(
        config().missing_labels(&poll.jobs[2]),
        ["android"],
        "the caller can say why"
    );
    assert_eq!(poll.jobs[0].queued_at, 1_798_279_200);
    let log = server.take_log();
    assert!(log.iter().all(|request| !request.path.contains("o/old")));
}

#[test]
fn unchanged_answer_304_reuses_the_last_list() {
    let server = Server::start();
    let clock = SimClock::new();
    let github = server.github(&clock);
    server.list(
        "/installation/repositories",
        "repositories",
        json!([repo("o/r", true)]),
    );
    add_queued(&server, "o/r", 5);
    for (n, reply) in lock(&server.routes).values_mut().enumerate() {
        *reply = reply.clone().with("ETag", format!("\"{n}\""));
    }
    let poll = || {
        github
            .waiting_jobs(&token("o"), "o", &everything(), &config())
            .expect("poll")
    };
    let first = poll();
    assert_eq!(ids(&first), [5]);
    assert!(
        server
            .take_log()
            .iter()
            .all(|request| request.etag.is_none())
    );
    // Twice, because the second round must keep the lists for the third.
    for _ in 0..2 {
        assert_eq!(poll(), first);
        let log = server.take_log();
        assert_eq!(log.len(), 4);
        assert!(log.iter().all(|request| request.etag.is_some()));
    }

    let runs = "/repos/o/r/actions/runs?status=queued";
    server.list(runs, "workflow_runs", json!([]));
    assert!(
        poll().jobs.is_empty(),
        "a changed list replaces the old one"
    );
    let kept = lock(&github.pages)["o"].len();
    assert_eq!(kept, 2, "lists of finished runs are dropped");
}

#[test]
fn low_rate_limit_doubles_the_interval() {
    let poll = |calls_left| Poll {
        jobs: Vec::new(),
        calls_left,
        calls_limit: 5000,
        reset_at: 1_300,
    };
    assert_eq!(poll(1000).wait(80, 1_000), 10);
    assert_eq!(poll(999).wait(0, 1_000), 20);
    assert_eq!(poll(999).wait(10, 1_000), 20);
    assert_eq!(poll(500).wait(20, 1_000), 40);
    assert_eq!(
        poll(1).wait(200, 1_000),
        300,
        "not longer than until the reset"
    );
    assert_eq!(poll(1).wait(10, 2_000), 10);
}

#[test]
fn no_calls_left_waits_for_the_reset() {
    let server = Server::start();
    let clock = SimClock::new();
    let github = server.github(&clock);
    let now = clock.wall_ms() / 1000;
    let repos = json!({"repositories": [repo("o/r", true)]});
    let poll = || {
        github
            .waiting_jobs(&token("o"), "o", &everything(), &config())
            .expect("poll")
    };

    // The last call is used up by the first list.
    let page = first_page("/installation/repositories");
    server.set("GET", page.clone(), reply(200, repos).calls(0, now + 900));
    let first = poll();
    assert_eq!((first.calls_left, first.reset_at), (0, now + 900));
    assert_eq!(first.wait(10, now), 900);
    assert_eq!(server.take_log().len(), 1, "no further call");

    // GitHub refuses, with and without a time to wait.
    server.set(
        "GET",
        page.clone(),
        reply(403, json!({})).calls(0, now + 60),
    );
    assert_eq!(poll().wait(10, now), 60);
    let refusal = reply(403, json!({}))
        .calls(4000, now + 900)
        .with("Retry-After", 120);
    server.set("GET", page.clone(), refusal);
    assert_eq!(poll().wait(10, now), 120);
    server.set("GET", page.clone(), reply(429, json!({})));
    assert_eq!(poll().wait(10, now), 60);

    // A missing permission is not a used-up limit.
    server.set("GET", page, reply(403, json!({})).calls(4000, now + 900));
    let error = github.waiting_jobs(&token("o"), "o", &everything(), &config());
    assert_eq!(
        error.expect_err("forbidden").code,
        "machine.github_forbidden"
    );
}

#[test]
fn jobs_of_repos_outside_the_group_are_dropped() {
    let server = Server::start();
    let clock = SimClock::new();
    let github = server.github(&clock);
    let groups = json!([
        {"id": 1, "name": "Default", "visibility": "all", "allows_public_repositories": false},
        {"id": 2, "name": "Minis", "visibility": "selected", "allows_public_repositories": true,
         "restricted_to_workflows": true,
         "selected_workflows": ["O/shared/.github/workflows/build.yml@refs/heads/main"]},
    ]);
    server.list("/orgs/o/actions/runner-groups", "runner_groups", groups);
    let selected = json!([repo("O/In", true)]);
    server.list(
        "/orgs/o/actions/runner-groups/2/repositories",
        "repositories",
        selected,
    );
    let default = github.group(&token("o"), "o", "Default").expect("default");
    assert_eq!(
        default,
        Group {
            public_allowed: false,
            ..everything()
        }
    );
    let group = github.group(&token("o"), "o", "minis").expect("group");
    assert_eq!(group.id, 2);
    assert_eq!(group.repos.as_deref(), Some(&["O/In".to_string()][..]));
    let error = github
        .group(&token("o"), "o", "Other")
        .expect_err("unknown");
    assert_eq!(error.code, "machine.no_group");
    assert!(error.message.contains("\"Default\", \"Minis\""), "{error}");

    let repos = json!([repo("o/in", true), repo("o/out", true)]);
    server.list("/installation/repositories", "repositories", repos);
    add_queued(&server, "o/in", 1);
    add_queued(&server, "o/out", 2);
    server.take_log();
    let poll = |group: &Group| {
        let poll = github.waiting_jobs(&token("o"), "o", group, &config());
        ids(&poll.expect("poll"))
    };
    // The job is in the group's repository, but not in its workflow.
    assert!(poll(&group).is_empty());
    let log = server.take_log();
    assert!(
        log.iter().all(|request| !request.path.contains("o/out")),
        "no call is wasted"
    );
    let any_workflow = Group {
        workflows: None,
        ..group.clone()
    };
    assert_eq!(poll(&any_workflow), [1]);

    let mut calls = run(1);
    calls["referenced_workflows"] = json!([{"path": "o/shared/.github/workflows/build.yml@v1"}]);
    let runs = "/repos/o/in/actions/runs?status=queued";
    server.list(runs, "workflow_runs", json!([calls]));
    assert_eq!(poll(&group), [1]);
}

#[test]
fn public_repo_is_dropped_when_the_group_forbids_it() {
    let server = Server::start();
    let clock = SimClock::new();
    let github = server.github(&clock);
    let repos = json!([repo("o/private", true), repo("o/public", false)]);
    server.list("/installation/repositories", "repositories", repos);
    add_queued(&server, "o/private", 1);
    add_queued(&server, "o/public", 2);
    for (public_allowed, expected) in [(true, vec![1, 2]), (false, vec![1])] {
        let group = Group {
            public_allowed,
            ..everything()
        };
        let poll = github.waiting_jobs(&token("o"), "o", &group, &config());
        assert_eq!(ids(&poll.expect("poll")), expected);
    }
}

/// The class of one job of a public repository, whose run is changed by `change`.
fn trust_of(change: impl Fn(&mut Value)) -> Trust {
    let server = Server::start();
    let clock = SimClock::new();
    server.list(
        "/installation/repositories",
        "repositories",
        json!([repo("o/r", false)]),
    );
    add_queued(&server, "o/r", 1);
    let mut run = run(1);
    change(&mut run);
    let runs = "/repos/o/r/actions/runs?status=queued";
    server.list(runs, "workflow_runs", json!([run]));
    let github = server.github(&clock);
    let poll = github.waiting_jobs(&token("o"), "o", &everything(), &config());
    poll.expect("poll").jobs[0].trust
}

#[test]
fn fork_run_is_untrusted() {
    assert_eq!(trust_of(|_| ()), Trust::Public);
    assert_eq!(
        trust_of(|run| run["event"] = json!("pull_request")),
        Trust::Public
    );
    for event in ["pull_request", "pull_request_target"] {
        let fork = |run: &mut Value| {
            run["event"] = json!(event);
            run["head_repository"] = json!({"id": 9});
        };
        assert_eq!(trust_of(fork), Trust::Untrusted, "{event}");
    }
}

#[test]
fn workflow_run_from_a_fork_is_untrusted() {
    // Such a run has the repository's own code. Nothing in it names the fork.
    let trust = trust_of(|run| run["event"] = json!("workflow_run"));
    assert_eq!(trust, Trust::Untrusted);
}

#[test]
fn unknown_origin_is_untrusted() {
    for field in ["event", "repository", "head_repository"] {
        assert_eq!(
            trust_of(|run| run[field] = Value::Null),
            Trust::Untrusted,
            "{field}"
        );
    }
    let neither = |run: &mut Value| {
        run["repository"] = Value::Null;
        run["head_repository"] = Value::Null;
    };
    assert_eq!(trust_of(neither), Trust::Untrusted);
}

#[test]
fn private_and_public_labels_match_only_their_class() {
    let server = Server::start();
    let clock = SimClock::new();
    let github = server.github(&clock);
    let repos = json!([repo("o/private", true), repo("o/public", false)]);
    server.list("/installation/repositories", "repositories", repos);
    for (name, run) in [("private", 1), ("public", 2)] {
        add_queued(&server, &format!("o/{name}"), run);
        let jobs = json!([
            job(run * 10, "queued", &["self-hosted", "mini"]),
            job(run * 10 + 1, "queued", &["mini-private"]),
        ]);
        let path = format!("/repos/o/{name}/actions/runs/{run}/jobs?filter=latest");
        server.list(&path, "jobs", jobs);
    }
    let poll = github.waiting_jobs(&token("o"), "o", &everything(), &config());
    assert_eq!(ids(&poll.expect("poll")), [11, 20]);
}

#[test]
fn delete_422_reads_busy() {
    let server = Server::start();
    let clock = SimClock::new();
    let github = server.github(&clock);
    let path = "/orgs/o/actions/runners/9";
    let delete = || github.delete_runner(&token("o"), "o", 9);
    server.set("DELETE", path, reply(204, json!({})));
    assert_eq!(delete().expect("removed"), Removal::Removed);
    assert_eq!(server.take_log().len(), 1);

    server.set("DELETE", path, reply(422, json!({})));
    for (busy, expected) in [(true, Removal::Busy), (false, Removal::Retry)] {
        let runner = json!({"id": 9, "name": "n", "status": "online", "busy": busy, "labels": []});
        server.set("GET", path, reply(200, runner));
        assert_eq!(delete().expect("answer"), expected);
    }

    // 404 means removed only while the App can still see runners.
    server.set("DELETE", path, reply(404, json!({})));
    let error = delete().expect_err("hidden");
    assert_eq!(error.code, "machine.github_missing");
    let runners = "/orgs/o/actions/runners?per_page=1";
    server.set("GET", runners, reply(200, json!({"runners": []})));
    assert_eq!(delete().expect("gone"), Removal::Removed);
}

#[test]
fn api_override_refuses_plain_http() {
    let clock = SimClock::new();
    let new = |url: &str| {
        let env = MapEnv::new().with_var(API_VARIABLE, url);
        Github::new(&env, &clock).map(|github| github.api)
    };
    for good in [
        "https://github.example/api/v3",
        "http://127.0.0.1:80",
        "http://[::1]:80/x",
    ] {
        assert_eq!(new(good).expect(good), good);
    }
    for bad in [
        "",
        "http://api.github.com",
        "http://localhost:80",
        "http://127.0.0.1@evil.example",
        "http://127.0.0.1.evil.example",
        "http://192.168.0.1:80",
        "https://",
        "https://user:secret@github.example",
        "ftp://127.0.0.1",
    ] {
        let error = new(bad).expect_err(bad);
        assert_eq!(error.code, "machine.bad_api", "{bad}");
        assert!(!error.message.contains("secret"));
    }
    let default = Github::new(&MapEnv::new(), &clock).expect("default");
    assert_eq!(default.api, "https://api.github.com");
}

#[test]
fn jit_request_sends_name_group_and_labels() {
    let server = Server::start();
    let clock = SimClock::new();
    let github = server.github(&clock);
    let path = "/orgs/o/actions/runners/generate-jitconfig";
    let answer = json!({"runner": {"id": 9, "name": "n"}, "encoded_jit_config": "c2VjcmV0"});
    server.set("POST", path, reply(201, answer));
    let request = JitRequest {
        name: "xqua-0a1b2c3d-1".to_string(),
        runner_group_id: 3,
        labels: labels(),
    };
    let jit = github.jit_config(&token("o"), "o", &request).expect("jit");
    assert_eq!((jit.runner_id, jit.encoded.expose()), (9, "c2VjcmV0"));
    assert!(!format!("{jit:?}").contains("c2VjcmV0"));
    let sent = json!({"name": "xqua-0a1b2c3d-1", "runner_group_id": 3, "labels": labels()});
    assert_eq!(server.take_log()[0].body, sent);

    server.set("POST", path, reply(409, json!({})));
    let error = github
        .jit_config(&token("o"), "o", &request)
        .expect_err("conflict");
    assert_eq!(error.code, "machine.github_status");
}

#[test]
fn unauthorized_401_names_the_org_not_the_key() {
    let server = Server::start();
    let clock = SimClock::new();
    let github = server.github(&clock);
    let pem = test_key::pem();
    let path = "/app/installations/7/access_tokens";
    let refused = reply(401, json!({"message": "secret-echo"}));
    server.set("POST", path, refused.clone());
    let get = || github.installation_token(&org("Example-Org", 7), pem.as_bytes());
    let check = |error: Error| {
        assert_eq!(error.code, "machine.unauthorized");
        let shown = format!("{error} {error:?}");
        assert!(shown.contains("Example-Org"), "{shown}");
        for secret in ["secret", "eyJ", "BEGIN", &pem[40..60]] {
            assert!(!shown.contains(secret), "{shown}");
        }
    };
    check(get().expect_err("refused"));

    // A refused token is not used again.
    server.set(
        "POST",
        path,
        token_reply("secret-1", "2999-01-01T00:00:00Z"),
    );
    let token = get().expect("token");
    server.set(
        "GET",
        first_page("/orgs/Example-Org/actions/runners"),
        refused,
    );
    check(github.runners(&token, "Example-Org").expect_err("refused"));
    server.set(
        "POST",
        path,
        token_reply("secret-2", "2999-01-01T00:00:00Z"),
    );
    assert_eq!(get().expect("token").secret.expose(), "secret-2");
}

#[test]
fn unusable_token_is_not_repeated_in_an_error() {
    let server = Server::start();
    let clock = SimClock::new();
    let github = server.github(&clock);
    let path = "/app/installations/7/access_tokens";
    for body in [
        json!({"token": "secret\r\nX: y", "expires_at": "2999-01-01T00:00:00Z"}),
        json!({"token": "secret", "expires_at": "secret"}),
        json!({"token": {"secret": 1}, "expires_at": "2999-01-01T00:00:00Z"}),
    ] {
        server.set("POST", path, reply(201, body));
        let error = github.installation_token(&org("o", 7), test_key::pem().as_bytes());
        let error = error.expect_err("unusable");
        assert_eq!(error.code, "machine.github_answer");
        assert!(!error.message.contains("secret"), "{error}");
    }
}

#[test]
fn unreachable_github_is_an_error() {
    let clock = SimClock::new();
    let server = Server::start();
    let github = server.github(&clock);
    drop(server);
    let error = github.runners(&token("o"), "o").expect_err("unreachable");
    assert_eq!(error.code, "machine.github_unreachable");
    assert!(!error.message.contains("secret"), "{error}");
}

#[test]
fn runners_follow_pages() {
    let server = Server::start();
    let clock = SimClock::new();
    let github = server.github(&clock);
    let runner = |id: u64, busy: bool| {
        json!({"id": id, "name": format!("r{id}"), "os": "macOS", "status": "online", "busy": busy,
               "labels": [{"name": "mini", "type": "custom"}]})
    };
    // The address in the header is not followed, only the page number counts.
    let link = "<https://evil.example/?page=2>; rel=\"next\", <x>; rel=\"last\"";
    let first = reply(200, json!({"runners": [runner(1, true)]})).with("Link", link);
    let path = "/orgs/o/actions/runners?per_page=100&page=";
    server.set("GET", format!("{path}1"), first);
    let second = reply(200, json!({"runners": [runner(2, false)]}));
    server.set(
        "GET",
        format!("{path}2"),
        second.with("Link", "<x>; rel=\"prev\""),
    );
    let runners = github.runners(&token("o"), "o").expect("runners");
    let shown: Vec<_> = runners
        .iter()
        .map(|r| (r.id, r.name.as_str(), r.busy))
        .collect();
    assert_eq!(shown, [(1, "r1", true), (2, "r2", false)]);
    assert_eq!(runners[0].labels, ["mini"]);
}

#[test]
fn secret_debug_prints_redacted() {
    let secret = Secret::new("hidden");
    assert_eq!(format!("{secret:?}"), "[REDACTED]");
    assert_eq!(secret.expose(), "hidden");
    assert!(!format!("{:?}", token("o")).contains("secret-o"));
}

use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    thread::JoinHandle,
};

use serde_json::{Value, json};
use xqua_home::MapEnv;

use super::*;
use crate::{
    GithubOrg, MachineConfig,
    check::{key_path, read_key},
    github::{
        fake::{Server, org, reply, token_reply},
        test_key,
    },
    load, store,
};

const ORG: &str = "Example-Org";

/// A machine that has joined, its GitHub, and what was said.
struct World {
    home: Home,
    server: Server,
    said: Arc<Mutex<Vec<String>>>,
}

struct Running {
    address: SocketAddr,
    thread: JoinHandle<Result<Connected>>,
}

impl World {
    fn new(tag: &str) -> Self {
        let root = xqua_test_support::home(tag);
        let env = MapEnv::new().with_var("XQUA_HOME", root.to_string_lossy().into_owned());
        let home = Home::resolve(&env, &Host::real()).expect("resolve");
        let config = MachineConfig {
            id: "0a1b2c3d".to_string(),
            name: "a-machine-with-quite-a-long-name".to_string(),
            pool: "mini".to_string(),
            jobs: 2,
            job_minutes: 120,
            tools: Vec::new(),
            github: Vec::new(),
        };
        store(&home, &Host::real(), &config).expect("config");
        let server = Server::start();
        let app = json!({"id": 99, "slug": "xqua-a-1234", "owner": {"login": ORG},
                         "pem": test_key::pem(), "webhook_secret": null});
        server.set("POST", "/app-manifests/c0de/conversions", reply(201, app));
        server.set("GET", "/app", reply(200, json!({"id": 99})));
        let token = token_reply("secret", "2999-01-01T00:00:00Z");
        server.set("POST", "/app/installations/5/access_tokens", token);
        let groups = json!([
            {"id": 1, "name": "Default", "visibility": "all", "allows_public_repositories": true},
            {"id": 2, "name": "macs", "visibility": "all", "allows_public_repositories": false}
        ]);
        let path = format!("/orgs/{ORG}/actions/runner-groups");
        server.list(&path, "runner_groups", groups);
        let runner = |name: &str, label: &str| {
            json!({"id": 1, "name": name, "status": "online", "busy": false,
                   "labels": [{"name": label}]})
        };
        let runners = json!([runner("old-mini", "MINI"), runner("linux", "x")]);
        for org in [ORG, "example-org"] {
            let path = format!("/orgs/{org}/actions/runners");
            server.list(&path, "runners", runners.clone());
        }
        Self {
            home,
            server,
            said: Arc::default(),
        }
    }

    /// The App `app` is installed.
    fn install(&self, app: u64) {
        let answer = json!({"id": 5, "app_id": app, "account": {"login": ORG}});
        for org in [ORG, "example-org"] {
            let path = format!("/orgs/{org}/installation");
            self.server.set("GET", path, reply(200, answer.clone()));
        }
    }

    fn connect(&self, seconds: u64, change: impl FnOnce(&mut ConnectRequest)) -> Running {
        let mut request = ConnectRequest {
            org: ORG.to_string(),
            group: None,
            private_group: None,
            public_group: None,
            limit: Duration::from_secs(seconds),
        };
        change(&mut request);
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address");
        let (home, said) = (self.home.clone(), Arc::clone(&self.said));
        let env = format!("http://{}", self.server.address);
        let thread = std::thread::spawn(move || {
            let env = MapEnv::new().with_var("XQUA_GITHUB_API", env);
            let host = Host::real();
            let github = Github::new(&env, host.clock).expect("client");
            let say = |line: &str| said.lock().expect("said").push(line.to_string());
            connect(&home, &host, &github, &listener, &request, &say)
        });
        Running { address, thread }
    }

    fn config(&self) -> MachineConfig {
        load(&self.home, &Host::real())
            .expect("load")
            .expect("config")
    }

    /// Connect the App 1 as an earlier run did.
    fn connect_old(&self) {
        let mut config = self.config();
        config.github.push(GithubOrg {
            max_jobs: Some(1),
            group: "macs".to_string(),
            public_group: Some("Default".to_string()),
            ..org(ORG, 1)
        });
        store(&self.home, &Host::real(), &config).expect("config");
        let key = key_path(&self.home, ORG, 1);
        std::fs::create_dir_all(key.parent().expect("parent")).expect("dir");
        let host = Host::real();
        let mode = xqua_os::FileMode::Private;
        host.fs.write_new(&key, b"old key", mode).expect("key");
    }

    fn keys(&self) -> usize {
        std::fs::read_dir(self.home.path("machine/keys")).map_or(0, Iterator::count)
    }

    fn calls(&self, path: &str) -> usize {
        let log = self.server.take_log();
        log.iter().filter(|call| call.path.contains(path)).count()
    }
}

/// The status, the address that the answer leads to, and the page.
fn get(address: SocketAddr, path: &str, host: Option<&str>) -> (u16, String, String) {
    let agent = ureq::AgentBuilder::new().redirects(0).build();
    let mut request = agent.get(&format!("http://{address}{path}"));
    if let Some(host) = host {
        request = request.set("Host", host);
    }
    let answer = match request.call() {
        Ok(answer) | Err(ureq::Error::Status(_, answer)) => answer,
        Err(error) => return (0, String::new(), error.to_string()),
    };
    let to = answer.header("Location").unwrap_or("").to_string();
    (answer.status(), to, answer.into_string().expect("page"))
}

fn between<'a>(text: &'a str, from: &str, to: &str) -> &'a str {
    let (_, rest) = text.split_once(from).unwrap_or(("", ""));
    rest.split_once(to).map_or("", |(found, _)| found)
}

/// Where the form leads to, and what it sends.
fn form(running: &Running) -> (String, Value) {
    let (status, _, page) = get(running.address, "/", None);
    assert_eq!(status, 200, "{page}");
    let manifest = between(&page, "name=\"manifest\" value=\"", "\"").replace("&quot;", "\"");
    let action = between(&page, "action=\"", "\"").to_string();
    (action, serde_json::from_str(&manifest).expect("manifest"))
}

fn state(running: &Running) -> String {
    let (action, _) = form(running);
    let (_, state) = action.split_once("?state=").expect("state");
    state.to_string()
}

#[test]
fn connect_exchanges_code_and_stores_private_key_0600() {
    let world = World::new("cn-code");
    let running = world.connect(60, |_| ());
    let (action, manifest) = form(&running);
    let start = format!("https://github.com/organizations/{ORG}/settings/apps/new?state=");
    let state = action.strip_prefix(&start).expect("address");
    assert_eq!(state.len(), 32);
    let name = manifest["name"].as_str().expect("name");
    assert!(
        name.starts_with("xqua-a-machine") && name.len() <= 34,
        "{name}"
    );
    assert_eq!(manifest["public"], false);
    assert_eq!(manifest.get("hook_attributes"), None);
    let permissions = json!({"organization_self_hosted_runners": "write", "actions": "read"});
    assert_eq!(manifest["default_permissions"], permissions);
    let back = manifest["redirect_url"].as_str().expect("address");
    assert_eq!(back, format!("http://{}/created", running.address));

    let created = format!("/created?code=c0de&state={state}");
    let (status, to, _) = get(running.address, &created, None);
    let install = "https://github.com/apps/xqua-a-1234/installations/new";
    assert_eq!((status, to.as_str()), (303, install));
    // The browser asks again, for example after `back`.
    assert_eq!(get(running.address, &created, None).1, install);
    world.install(99);
    let connected = running.thread.join().expect("thread").expect("connect");
    assert_eq!(
        connected,
        Connected {
            org: ORG.to_string(),
            app_id: 99,
            installation_id: 5,
            old_app: None,
            // It has the label of this pool, so it can take the same jobs.
            other_runners: vec!["old-mini".to_string()],
        }
    );
    let entry = &world.config().github[0];
    assert_eq!((entry.app_id, entry.installation_id), (99, 5));
    assert_eq!(entry.group, "Default");
    let host = Host::real();
    let key = read_key(&world.home, &host, ORG, 99).expect("key");
    assert_eq!(key, test_key::pem().as_bytes());
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let key = std::fs::metadata(key_path(&world.home, ORG, 99)).expect("key");
        assert_eq!(key.mode() & 0o777, 0o600);
    }
    let said = world.said.lock().expect("said").join("\n");
    assert!(
        said.contains(&format!("http://{}", running.address)),
        "{said}"
    );
    assert!(
        !said.contains("PRIVATE") && !said.contains("c0de"),
        "{said}"
    );
    assert!(world.calls("/app-manifests/") == 1, "a code works once");
}

#[test]
fn connect_with_wrong_state_is_refused() {
    let world = World::new("cn-state");
    let running = world.connect(3, |_| ());
    let state = state(&running);
    let wrong = "0".repeat(32);
    for path in [
        format!("/created?code=c0de&state={wrong}"),
        "/created?code=c0de".to_string(),
        format!("/created?state={state}"),
        // The code becomes a part of a path.
        format!("/created?code=../x&state={state}"),
    ] {
        assert_eq!(get(running.address, &path, None).0, 400, "{path}");
    }
    // A page of the internet whose name was pointed at this machine.
    let other = get(running.address, "/", Some("example.com"));
    assert_eq!(other.0, 400);
    assert!(!other.2.contains(&state));
    assert_eq!(get(running.address, "/x", None).0, 404);
    let error = running.thread.join().expect("thread").expect_err("no App");
    assert_eq!(error.code, "machine.connect_timeout");
    assert_eq!(world.calls("/app-manifests/"), 0);
    assert_eq!(world.config().github, []);
}

#[test]
fn failed_reconnect_leaves_the_old_connection_working() {
    let world = World::new("cn-again");
    world.connect_old();
    let before = world.config();
    // The old App is still installed. That does not count for the new one.
    world.install(1);
    let running = world.connect(4, |_| ());
    let created = format!("/created?code=c0de&state={}", state(&running));
    assert_eq!(get(running.address, &created, None).0, 303);
    let error = running.thread.join().expect("thread");
    let error = error.expect_err("not installed");
    assert_eq!(error.code, "machine.connect_timeout");
    assert!(error.message.contains("again"), "{error}");
    let host = Host::real();
    assert_eq!(world.config(), before);
    let old = read_key(&world.home, &host, ORG, 1).expect("old key");
    assert_eq!(old, b"old key");

    // The next run goes on with the App that exists.
    world.server.take_log();
    let running = world.connect(60, |request| request.org = "example-org".to_string());
    let install = "https://github.com/apps/xqua-a-1234/installations/new";
    assert_eq!(get(running.address, "/", None).1, install);
    world.install(99);
    let connected = running.thread.join().expect("thread").expect("connect");
    assert_eq!(connected.org, ORG, "users are named after it");
    assert_eq!((connected.app_id, connected.old_app), (99, Some(1)));
    assert_eq!(world.calls("/app-manifests/"), 0);
    let entry = &world.config().github[0];
    assert_eq!((entry.app_id, entry.max_jobs), (99, Some(1)));
    assert_eq!(entry.group, "macs", "no option was given");
    assert_eq!(entry.public_group.as_deref(), Some("Default"));
    read_key(&world.home, &host, ORG, 99).expect("new key");
    let error = read_key(&world.home, &host, ORG, 1).expect_err("old key");
    assert_eq!(error.code, "machine.no_key");
}

#[test]
fn connect_for_unknown_group_lists_groups() {
    let world = World::new("cn-group");
    world.install(99);
    let running = world.connect(60, |request| {
        request.private_group = Some("nope".to_string());
    });
    let created = format!("/created?code=c0de&state={}", state(&running));
    get(running.address, &created, None);
    let error = running.thread.join().expect("thread").expect_err("group");
    assert_eq!(error.code, "machine.no_group");
    assert!(error.message.contains("\"macs\""), "{error}");
    assert_eq!(world.config().github, []);

    // The App exists already, so the next run needs no browser.
    let running = world.connect(60, |request| {
        request.private_group = Some("macs".to_string());
    });
    running.thread.join().expect("thread").expect("connect");
    let entry = &world.config().github[0];
    assert_eq!(entry.private_group.as_deref(), Some("macs"));
    assert_eq!(entry.public_group, None);
}

#[test]
fn app_of_another_owner_is_refused() {
    let world = World::new("cn-owner");
    let app =
        json!({"id": 99, "slug": "s", "owner": {"login": "somebody"}, "pem": test_key::pem()});
    let path = "/app-manifests/c0de/conversions";
    world.server.set("POST", path, reply(201, app));
    let running = world.connect(60, |_| ());
    let created = format!("/created?code=c0de&state={}", state(&running));
    assert_eq!(get(running.address, &created, None).0, 502);
    let error = running.thread.join().expect("thread").expect_err("owner");
    assert_eq!(error.code, "machine.wrong_owner");
    assert!(error.message.contains("somebody"), "{error}");
    let keys = std::fs::read_dir(world.home.path("machine/keys"));
    assert_eq!(keys.map_or(0, Iterator::count), 0);
}

#[test]
fn app_that_was_deleted_is_made_again() {
    let world = World::new("cn-deleted");
    let running = world.connect(2, |_| ());
    let created = format!("/created?code=c0de&state={}", state(&running));
    get(running.address, &created, None);
    let result = running.thread.join().expect("thread");
    assert_eq!(result.expect_err("late").code, "machine.connect_timeout");
    world.server.set("GET", "/app", reply(404, json!({})));
    let running = world.connect(1, |_| ());
    assert!(form(&running).0.contains("/settings/apps/new"));
    running.thread.join().expect("thread").expect_err("late");
    assert_eq!(world.keys(), 0, "nothing uses the old key any more");
}

/// Make the App 99 without installing it.
fn stop_half_way(world: &World) {
    let running = world.connect(2, |_| ());
    let created = format!("/created?code=c0de&state={}", state(&running));
    get(running.address, &created, None);
    let error = running.thread.join().expect("thread").expect_err("late");
    assert_eq!(error.code, "machine.connect_timeout");
    assert_eq!(world.keys(), 1);
}

#[test]
fn refused_key_does_not_make_a_second_app() {
    let world = World::new("cn-clock");
    stop_half_way(&world);
    // With a wrong clock, GitHub refuses a good key too.
    world.server.set("GET", "/app", reply(401, json!({})));
    let running = world.connect(2, |_| ());
    let error = running.thread.join().expect("thread").expect_err("refused");
    assert_eq!(error.code, "machine.unauthorized");
    assert!(error.message.contains("clock"), "{error}");
    let said = world.said.lock().expect("said").join("\n");
    assert_eq!(said.matches("Open this page").count(), 1, "{said}");
    // It goes on once the clock is right.
    world
        .server
        .set("GET", "/app", reply(200, json!({"id": 99})));
    world.install(99);
    let running = world.connect(60, |_| ());
    running.thread.join().expect("thread").expect("connect");
    assert_eq!(world.keys(), 1);

    // The same while it waits for the installation.
    let world = World::new("cn-clock2");
    let path = format!("/orgs/{ORG}/installation");
    world.server.set("GET", path, reply(401, json!({})));
    let running = world.connect(2, |_| ());
    let created = format!("/created?code=c0de&state={}", state(&running));
    get(running.address, &created, None);
    let error = running.thread.join().expect("thread").expect_err("late");
    assert_eq!(error.code, "machine.connect_timeout");
    assert!(error.message.contains("clock"), "{error}");
}

#[test]
fn key_without_a_connection_is_removed() {
    let world = World::new("cn-orphan");
    let host = Host::real();
    // Its record could not be written.
    let pending = world.home.path("machine/connecting");
    std::fs::write(&pending, "").expect("a file in the way");
    let running = world.connect(60, |_| ());
    let created = format!("/created?code=c0de&state={}", state(&running));
    assert_eq!(get(running.address, &created, None).0, 502);
    running
        .thread
        .join()
        .expect("thread")
        .expect_err("no record");
    assert_eq!(world.keys(), 0);
    std::fs::remove_file(&pending).expect("remove");

    // Of a run that was killed, next to one of another organization.
    let private = xqua_os::FileMode::Private;
    for (org, app) in [(ORG, 7), ("Example-Org-8", 9)] {
        let key = key_path(&world.home, org, app);
        host.fs.write_new(&key, b"key", private).expect("key");
    }
    let running = world.connect(2, |_| ());
    let created = format!("/created?code=c0de&state={}", state(&running));
    get(running.address, &created, None);
    running.thread.join().expect("thread").expect_err("late");
    assert!(!key_path(&world.home, ORG, 7).exists());
    assert!(key_path(&world.home, "Example-Org-8", 9).exists());

    // Somebody gives up before the App is installed.
    let left = leave(&world.home, &host, Some(ORG)).expect("leave");
    assert_eq!(left, [ORG], "its App still exists at GitHub");
    assert!(!key_path(&world.home, ORG, 99).exists());
    let error = leave(&world.home, &host, Some(ORG)).expect_err("gone");
    assert_eq!(error.code, "machine.not_connected");
}

#[test]
fn connect_needs_a_machine_and_a_name() {
    let world = World::new("cn-first");
    let running = world.connect(1, |request| request.org = "../x".to_string());
    let error = running.thread.join().expect("thread").expect_err("name");
    assert_eq!(error.code, "machine.bad_org");
    std::fs::remove_file(world.home.path("machine/machine.toml")).expect("remove");
    let running = world.connect(1, |_| ());
    let error = running.thread.join().expect("thread").expect_err("machine");
    assert_eq!(error.code, "machine.not_joined");
    assert!(error.message.contains("machine join"), "{error}");
}

#[test]
fn leave_removes_the_connection_and_its_key() {
    let world = World::new("cn-leave");
    let host = Host::real();
    world.connect_old();
    let error = leave(&world.home, &host, Some("other")).expect_err("unknown");
    assert_eq!(error.code, "machine.not_connected");

    // A job needs the key until its end.
    let jobs = world.home.path("machine/jobs");
    std::fs::create_dir_all(&jobs).expect("dir");
    let user = json!({"source": "gh", "trust": "public", "org": ORG, "slot": 1});
    let job = json!({"identity": {"user": user, "run": "r"}});
    std::fs::write(jobs.join("a.json"), job.to_string()).expect("job");
    let error = leave(&world.home, &host, None).expect_err("busy");
    assert_eq!(error.code, "machine.jobs_running");
    assert!(error.message.contains("drain"), "{error}");
    assert_eq!(world.config().github.len(), 1);

    std::fs::remove_file(jobs.join("a.json")).expect("ended");
    let left = leave(&world.home, &host, Some("example-ORG")).expect("leave");
    assert_eq!(left, [ORG]);
    assert_eq!(world.config().github, []);
    assert!(!key_path(&world.home, ORG, 1).exists());
}
